#!/usr/bin/env python3
"""container_lock_divergence.py - a list/xarray/tree whose mutators hold one
lock and whose readers hold another, or none.

WHY THIS EXISTS (a gap found by measurement, not by intuition)
--------------------------------------------------------------
Two detectors here already target the path-attached-validation class, and
NEITHER can represent the upstream defect this was built from:

  cached_ptr_across_free.py   needs capture -> free -> use in ONE function.
                              the upstream free is in another THREAD, and the
                              capture happens after the call, not before it.
  lock_discipline_divergence  tracks `base->field = value` writes. A list
                              mutation is `list_add(&chunk->node,
                              &heap->chunks)` -- an API call, not an
                              assignment -- so the field never appears.

Run on that driver, the first reports 13 candidates, all of them long-lived device
pointers, and the known defect is not among them. That is the
"SINK VOCABULARY IS A CEILING" lesson from cached_ptr's own docstring repeating
itself: a detector finds only shapes it can express.

THE SHAPE
---------
    /* mutators, under heap->lock */
    mutex_lock(&heap->lock);
    list_add(&chunk->node, &heap->chunks);     /* MUTATE, locks={heap.lock} */
    mutex_unlock(&heap->lock);

    /* reader, under a DIFFERENT lock */
    down_read(&pool->lock);
    chunk = list_first_entry(&heap->chunks, ...);   /* READ, locks={pool.lock} */
    ... chunk->bo ...

The reader is not lock-free -- it holds `pool->lock` -- so any detector that
only asks "is any lock held?" passes it. The defect is that the lock held is
DISJOINT from the one the mutators agree on. Reporting the disjoint case, not
just the empty case, is the whole point.

HEAD RESOLUTION
---------------
The container argument sits at a different position per API, and `list_del()`
names only the element:

    list_add(new, HEAD)                      head at arg 2
    list_first_entry(HEAD, type, member)     head at arg 1
    list_for_each_entry(pos, HEAD, member)   head at arg 2
    list_for_each_entry_safe(pos, n, HEAD, m) head at arg 3
    list_del(&chunk->node)                   NO head named

So the element->head map is learned first: `list_add(&chunk->node,
&heap->chunks)` teaches `chunk.node -> heap.chunks`, and every later
`list_del(&chunk->node)` is attributed to that head. Without this join, every
deletion is invisible and no list ever looks mutated.

WHAT IT DOES NOT CLAIM
----------------------
Not a bug. A reader outside the lock is fine when the container cannot be
mutated concurrently -- a single-threaded init path, or an outer lock that
excludes every mutator. The detector cannot see that, so it reports and ranks;
the outer-lock question is the first thing to check by hand on each hit.

POSITIVE CONTROL
----------------
Every run first scans a built-in fixture containing one known-positive and two
known-negative shapes. If the positive is not rediscovered, or a negative
fires, the run prints VOID and reports nothing -- a detector that cannot find
its own seed case has no standing to report an absence.
See [[feedback-positive-control-or-void]].

Usage: python3 -I container_lock_divergence.py <root> [--all] [--min=N]
                                                      [--selftest]
"""
import os
import re
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import lock_discipline_divergence as L   # noqa: E402

MIN_ACCESS = 3       # a container needs this many accesses to judge discipline
DOMINANT = 0.70      # fraction of MUTATORS that must agree on an owner lock

JUDGE_STATS = {}

# (api -> 1-based argument position of the list head, or 0 for "element only")
LIST_API = {
    # mutators
    "list_add": (2, "MUTATE"),
    "list_add_tail": (2, "MUTATE"),
    "list_move": (2, "MUTATE"),
    "list_move_tail": (2, "MUTATE"),
    "list_splice": (2, "MUTATE"),
    "list_splice_init": (2, "MUTATE"),
    "list_splice_tail": (2, "MUTATE"),
    "list_splice_tail_init": (2, "MUTATE"),
    "list_del": (0, "MUTATE"),
    "list_del_init": (0, "MUTATE"),
    "list_rotate_left": (1, "MUTATE"),
    "INIT_LIST_HEAD": (1, "INIT"),
    # readers
    "list_empty": (1, "READ"),
    "list_empty_careful": (1, "READ"),
    "list_is_singular": (1, "READ"),
    "list_first_entry": (1, "READ"),
    "list_last_entry": (1, "READ"),
    "list_first_entry_or_null": (1, "READ"),
    "list_next_entry": (0, "READ"),
    "list_prev_entry": (0, "READ"),
    "list_for_each": (2, "READ"),
    "list_for_each_safe": (3, "READ"),
    "list_for_each_entry": (2, "READ"),
    "list_for_each_entry_safe": (3, "READ"),
    "list_for_each_entry_reverse": (2, "READ"),
    "list_count_nodes": (1, "READ"),
}

XA_API = {
    "xa_store": (1, "MUTATE"),
    "xa_erase": (1, "MUTATE"),
    "xa_alloc": (1, "MUTATE"),
    "xa_alloc_cyclic": (1, "MUTATE"),
    "xa_insert": (1, "MUTATE"),
    "xa_destroy": (1, "MUTATE"),
    "xa_load": (1, "READ"),
    "xa_find": (1, "READ"),
    "xa_for_each": (1, "READ"),
    "xa_for_each_range": (1, "READ"),
    "xa_empty": (1, "READ"),
    "xa_init_flags": (1, "INIT"),
    "xa_init": (1, "INIT"),
}

API = {}
API.update(LIST_API)
API.update(XA_API)

CALL_SITE = re.compile(r"(?<![\w>.])(" + "|".join(sorted(API, key=len, reverse=True)) +
                       r")\s*\(")


def split_args(text, start):
    """Arguments of the call whose '(' is at text[start]. Returns [] if the
    parenthesis never closes on the lines given -- a macro split across lines
    would otherwise silently attribute the wrong argument."""
    depth = 0
    args, cur = [], []
    for i in range(start, len(text)):
        c = text[i]
        if c in "([{":
            depth += 1
            if depth == 1:
                continue
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return args
        if depth == 1 and c == ",":
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    return []


EXPR = re.compile(r"^&?\s*\(?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*\)?$")

# Scoped guards never produce a matching unlock, so an access inside one looks
# lock-free unless the guard itself is recognised.
GUARD = re.compile(
    r"\bguard\s*\(\s*\w+\s*\)\s*\(\s*&?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*\)")
SCOPED_GUARD = re.compile(
    r"\bscoped_guard\s*\(\s*\w+\s*,\s*&?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*\)")


def norm_container(expr, types):
    """`&heap->chunks` -> `heap_type.chunks` when the type of `heap` is
    known, else `heap.chunks`. Reuses the lock normaliser so a container and a
    lock in the same struct are spelled the same way."""
    m = EXPR.match(expr.strip())
    if not m:
        return None
    body = m.group(1)
    if "(" in body or "," in body:
        return None
    return L.norm(body, types)


def scan_sources(sources):
    """sources: iterable of (relpath, text). Returns accesses, elem_to_head."""
    accesses = defaultdict(list)
    elem_to_head = defaultdict(set)
    pending = []          # (element expression, record)
    callsites = defaultdict(list)   # callee -> [(caller, frozenset(locks))]
    by_fn = defaultdict(list)       # fname -> [record] (for inheritance)

    for rel, raw in sources:
        src = L.strip_comments(raw)
        lines = src.split("\n")
        for fname, a, b in L.functions(lines):
            body = lines[a:b + 1]
            types = L.var_types(body)

            # locks the CALLER must hold apply to the whole function
            held_fn = set()
            for ln in body:
                for m in L.LOCKDEP.finditer(ln):
                    held_fn.add(L.norm(m.group(1), types))
                for w, (kind, lk) in L.WRAPPERS.items():
                    if kind == "assert" and (w + "(") in ln:
                        held_fn.add(lk)
            held = set(held_fn)

            # PASS 1: the lock set at every line of the body. Acquisitions
            # take effect on their own line, releases after it.
            locks_at = []
            for ln in body:
                for m in L.LOCK_ACQ.finditer(ln):
                    held.add(L.norm(m.group(1), types))
                for w, (kind, lk) in L.WRAPPERS.items():
                    if kind == "acquire" and (w + "(") in ln:
                        held.add(lk)
                # newer kernel code uses scoped guards, which never
                # appear as a matching unlock. Missing these makes every
                # access inside the guard look lock-free.
                for m in GUARD.finditer(ln):
                    held.add(L.norm(m.group(1), types))
                for m in SCOPED_GUARD.finditer(ln):
                    held.add(L.norm(m.group(1), types))
                locks_at.append(frozenset(held))
                for m in L.LOCK_REL.finditer(ln):
                    held.discard(L.norm(m.group(1), types))

            # PASS 2: match over the WHOLE body so a call may span lines. A
            # per-line scan drops every multi-line call silently, which is how
            # the seed case went missing.
            joined = "\n".join(body)
            nl = [i for i, c in enumerate(joined) if c == "\n"]

            def line_of(idx):
                lo, hi = 0, len(nl)
                while lo < hi:
                    mid = (lo + hi) // 2
                    if nl[mid] < idx:
                        lo = mid + 1
                    else:
                        hi = mid
                return lo

            for m in CALL_SITE.finditer(joined):
                api = m.group(1)
                pos, kind = API[api]
                args = split_args(joined, m.end(1))
                if not args:
                    continue
                args = [re.sub(r"\s+", " ", x).strip() for x in args]
                off = line_of(m.start(1))
                rec = {
                    "kind": kind,
                    "api": api,
                    "locks": locks_at[off] if off < len(locks_at) else frozenset(),
                    "where": "%s:%d" % (rel, a + off + 1),
                    "fn": fname,
                    "line": re.sub(r"\s+", " ", body[off].strip())[:120],
                    "ctor": bool(L.CTOR.search(fname)),
                    "dtor": bool(L.DTOR.search(fname)),
                }
                by_fn[fname].append(rec)
                if pos == 0:
                    e = norm_container(args[0], types)
                    if e:
                        pending.append((e, rec))
                    continue
                if len(args) < pos:
                    continue
                head = norm_container(args[pos - 1], types)
                if not head:
                    continue
                accesses[head].append(rec)
                # learn element -> head from list_add(new, head)
                if api in ("list_add", "list_add_tail", "list_move",
                           "list_move_tail"):
                    e = norm_container(args[0], types)
                    if e and e != head:
                        elem_to_head[e].add(head)

            # call sites, for lock inheritance. Only from inside the body: the
            # signature line matches CALL for the function's own name, which
            # would record a call with an empty lock set and poison every
            # intersection.
            seen_open = False
            for off, ln in enumerate(body):
                if "{" in ln:
                    seen_open = True
                if not seen_open:
                    continue
                locks = locks_at[off] if off < len(locks_at) else frozenset()
                for m in L.CALL.finditer(ln):
                    callee = m.group(1)
                    if callee not in L.NOT_CALL and callee != fname:
                        callsites[callee].append((fname, locks))

    # An element field is a reliable key only if it was ever added to exactly
    # ONE head. Two heads means the field is reused across lists (or the
    # normaliser collapsed two variables of the same struct type), and guessing
    # either one fabricates a mutation under the wrong lock.
    # A function inherits a lock only when EVERY call site holds it. One
    # dissenting caller and it is not guaranteed, so intersection it is. Three
    # rounds carry a lock down a short helper chain.
    inherited = {}
    gained = 0
    for _round in range(3):
        changed = False
        for fname, recs in by_fn.items():
            sites = callsites.get(fname)
            if not sites:
                continue
            common = None
            for caller, locks in sites:
                eff = set(locks) | inherited.get(caller, set())
                common = set(eff) if common is None else (common & eff)
            if not common:
                continue
            if common != inherited.get(fname, set()):
                inherited[fname] = common
                changed = True
        if not changed:
            break
    for fname, recs in by_fn.items():
        inh = inherited.get(fname)
        if not inh:
            continue
        for rec in recs:
            if not (inh - rec["locks"]):
                continue
            rec["locks"] = frozenset(rec["locks"] | inh)
            rec["inherited"] = ",".join(sorted(inh))
            gained += 1

    resolved = ambiguous = unknown = 0
    for e, rec in pending:
        heads = elem_to_head.get(e, set())
        if len(heads) == 1:
            rec["via"] = e
            accesses[next(iter(heads))].append(rec)
            resolved += 1
        elif len(heads) > 1:
            ambiguous += 1
        else:
            unknown += 1
    return accesses, elem_to_head, (resolved, ambiguous, unknown, gained)


def judge(accesses, min_access=MIN_ACCESS):
    """Return [(score, head, owners, n, muts, live, exempt, disjoint)]."""
    out = []
    skipped_local = 0
    for head, recs in accesses.items():
        # A head with no `->` and no `.` is not a struct field. It is an
        # on-stack list_head or a file-scope global - not state shared through
        # an object, so lock discipline on it is not the question being asked.
        # kbase_csf_active_queue_groups_reset() declares a local
        # `evicted_groups`, mutates it under scheduler->lock and reads it
        # outside, which looks exactly like a divergence and is not one.
        if "->" not in head and "." not in head:
            skipped_local += 1
            continue
        if len(recs) < min_access:
            continue
        muts = [r for r in recs if r["kind"] == "MUTATE"]
        reads = [r for r in recs if r["kind"] == "READ"]
        if not muts or not reads:
            continue
        # CO-OWNERS, not an argmax. Several locks can each be held at every
        # mutation; picking one of them by name and reporting readers that hold
        # the others invents findings out of a tie-break.
        tally = defaultdict(int)
        for r in muts:
            for lk in r["locks"]:
                tally[lk] += 1
        need = DOMINANT * len(muts)
        owners = {lk for lk, c in tally.items() if c >= need}
        if not owners:
            continue
        n = max(tally[lk] for lk in owners)
        bad = [r for r in reads if not (owners & r["locks"])]
        if not bad:
            continue
        # An unlocked read is legitimate before the object is published and
        # after it is unreachable. Those are SEPARATED, not dropped: a
        # "constructor" that publishes early is exactly the case worth seeing.
        exempt = [r for r in bad if r["ctor"] or r["dtor"]]
        live = [r for r in bad if not (r["ctor"] or r["dtor"])]
        # rank: a reader holding SOME OTHER lock first -- that is the case every
        # "is a lock held?" check passes -- then live readers, then lopsidedness.
        disjoint = [r for r in live if r["locks"]]
        score = (len(disjoint), len(live), len(muts) - len(bad))
        out.append((score, head, owners, n, muts, live, exempt, disjoint))
    out.sort(key=lambda t: (-t[0][0], -t[0][1], -t[0][2], t[1]))
    JUDGE_STATS["skipped_local_or_global_head"] = skipped_local
    return out


# ---------------------------------------------------------------------------
# POSITIVE CONTROL
# ---------------------------------------------------------------------------
FIXTURE = """
/* Each list gets its OWN element type. Sharing one element struct across
 * several lists is the AMBIGUOUS case, which `mixed` below tests on purpose;
 * using it everywhere made the positive case untestable.
 */
struct thing { struct list_head node; };
struct item  { struct list_head node; };
struct other { struct list_head node; };

struct box {
	struct list_head items;
	struct mutex lock;
};
struct outer { struct rw_semaphore lock; };

/* POSITIVE: mutators under box->lock, reader under outer->lock only.
 * The reader DOES hold a lock, so any check of the form "is some lock held?"
 * passes it. That is the shape this detector exists for.
 */
static void box_add(struct box *b, struct thing *t)
{
	mutex_lock(&b->lock);
	list_add(&t->node, &b->items);
	mutex_unlock(&b->lock);
}

static void box_remove(struct box *b, struct thing *t)
{
	mutex_lock(&b->lock);
	list_del(&t->node);
	mutex_unlock(&b->lock);
}

static struct thing *box_peek_bad(struct outer *o, struct box *b)
{
	struct thing *t;

	down_read(&o->lock);
	t = list_first_entry(&b->items, struct thing, node);
	up_read(&o->lock);
	return t;
}

/* NEGATIVE 1: the reader holds the same lock the mutators do */
struct good {
	struct list_head items;
	struct mutex lock;
};

static void good_add(struct good *g, struct item *t)
{
	mutex_lock(&g->lock);
	list_add(&t->node, &g->items);
	mutex_unlock(&g->lock);
}

static void good_add2(struct good *g, struct item *t)
{
	mutex_lock(&g->lock);
	list_add_tail(&t->node, &g->items);
	mutex_unlock(&g->lock);
}

static struct item *good_peek(struct good *g)
{
	struct item *t;

	mutex_lock(&g->lock);
	t = list_first_entry(&g->items, struct item, node);
	mutex_unlock(&g->lock);
	return t;
}

/* NEGATIVE 2: no lock anywhere, so there is no de-facto owner to diverge from */
struct plain { struct list_head items; };

static void plain_add(struct plain *p, struct other *t)
{
	list_add(&t->node, &p->items);
}

static void plain_del(struct plain *p, struct other *t)
{
	list_del(&t->node);
}

static struct other *plain_peek(struct plain *p)
{
	return list_first_entry(&p->items, struct other, node);
}

/* AMBIGUITY GUARD: `struct shared` hangs off two different lists, so a bare
 * list_del(&s->link) cannot be attributed to either without guessing.
 */
struct shared { struct list_head link; };
struct mixed_a {
	struct list_head items;
	struct mutex lock;
};
struct mixed_b { struct list_head items; };

static void mixed_a_add(struct mixed_a *m, struct shared *s)
{
	mutex_lock(&m->lock);
	list_add(&s->link, &m->items);
	mutex_unlock(&m->lock);
}

static void mixed_b_add(struct mixed_b *m, struct shared *s)
{
	list_add(&s->link, &m->items);
}

static void mixed_drop(struct shared *s)
{
	list_del(&s->link);
}
"""


def selftest(verbose=True):
    acc, e2h, counts = scan_sources([("fixture.c", FIXTURE)])
    resolved, ambiguous, unknown, gained = counts
    hits = judge(acc, min_access=3)
    heads = {h for _s, h, _o, _n, _m, _b, _e, _d in hits}
    _ = JUDGE_STATS
    ok = True
    pos = [h for h in heads if "items" in h and "box" in h]
    if not pos:
        ok = False
        if verbose:
            print("  FAIL  positive fixture not rediscovered "
                  "(box.items mutated under box.lock, read under outer.lock)")
    elif verbose:
        print("  ok    positive fixture rediscovered: %s" % pos[0])
    for bad_name in ("good", "plain"):
        fired = [h for h in heads if bad_name in h]
        if fired:
            ok = False
            if verbose:
                print("  FAIL  negative fixture fired: %s" % fired[0])
        elif verbose:
            print("  ok    negative fixture silent: %s.items" % bad_name)
    # the join must attribute the unambiguous deletions ...
    if resolved < 2:
        ok = False
        if verbose:
            print("  FAIL  element->head join resolved %d list_del sites, want >= 2"
                  % resolved)
    elif verbose:
        print("  ok    element->head join resolved %d list_del site(s)" % resolved)
    # ... and refuse the ambiguous one rather than guessing. Without this the
    # phantom mutation it injects can ERASE a true positive by diluting the
    # owner lock below DOMINANT.
    if ambiguous < 1:
        ok = False
        if verbose:
            print("  FAIL  ambiguity guard never fired; a reused element field "
                  "would be mis-attributed")
    elif verbose:
        print("  ok    ambiguity guard refused %d reused element field(s)" % ambiguous)
    if verbose:
        print("  selftest %s" % ("PASSED" if ok else "FAILED"))
    return ok


SKIPPED_FILES = {"n": 0}


def read_tree(root, exclude=None):
    rx = re.compile(exclude) if exclude else None
    for dirpath, _d, names in os.walk(root):
        for nm in sorted(names):
            if not nm.endswith(".c") or nm.endswith(".mod.c"):
                continue
            p = os.path.join(dirpath, nm)
            rel = os.path.relpath(p, root).replace("\\", "/")
            if rx and rx.search(rel):
                SKIPPED_FILES["n"] += 1
                continue
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    yield rel, fh.read()
            except OSError:
                continue


def main():
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    flags = {x.split("=")[0]: (x.split("=", 1)[1] if "=" in x else True)
             for x in sys.argv[1:] if x.startswith("--")}

    print("=" * 78)
    print("CONTAINER LOCK DIVERGENCE  (mutators agree on L; a reader does not hold L)")
    print("=" * 78)
    print()
    print("=== POSITIVE CONTROL ===")
    gate = selftest()
    print()
    if flags.get("--selftest"):
        return 0 if gate else 1
    if not args:
        print(__doc__)
        return 2
    if not gate:
        print("VOID - the detector cannot find its own seed case, so it has no "
              "standing to report either a hit or an absence. Fix it first.")
        return 1

    root = args[0]
    L.load_struct_members(root)
    L.WRAPPERS.update(L.find_wrappers(root))

    exclude = flags.get("--exclude")
    acc, e2h, counts = scan_sources(
        read_tree(root, exclude if isinstance(exclude, str) else None))
    resolved, ambiguous, unknown, gained = counts
    total = sum(len(v) for v in acc.values())
    print("  containers seen            : %d" % len(acc))
    print("  accesses                   : %d" % total)
    print("  list_del attributed        : %d  (via the element->head join)" % resolved)
    print("  list_del refused, ambiguous: %d  (element field reused across lists)"
          % ambiguous)
    print("  list_del refused, no head  : %d  (never seen in a list_add)" % unknown)
    print("  lock wrappers learned      : %d" % len(L.WRAPPERS))
    print("  accesses given an INHERITED lock: %d  (every call site holds it)"
          % gained)
    if SKIPPED_FILES["n"]:
        print("  files excluded by --exclude : %d" % SKIPPED_FILES["n"])
    print()

    hits = judge(acc, min_access=int(flags.get("--min", MIN_ACCESS)))
    print("  heads skipped as local/global: %d  (no `->` or `.`, so not shared "
          "object state)" % JUDGE_STATS.get("skipped_local_or_global_head", 0))
    print("--- CANDIDATES (widest disagreement first; a reader holding a "
          "DIFFERENT lock ranks above one holding none) ---")
    for score, head, owners, n, muts, live, exempt, disjoint in hits:
        print()
        print("  [%s]  owner lock%s = %s  (%d/%d mutations)" % (
            head, "s" if len(owners) > 1 else "",
            ",".join(sorted(owners)), n, len(muts)))
        for r in sorted(live, key=lambda r: (not r["locks"], r["where"])):
            other = ",".join(sorted(r["locks"])) or "NO LOCK"
            tag = "READ*" if r["locks"] else "READ "
            if r.get("inherited"):
                other += "  (inherited %s)" % r["inherited"]
            print("      %s %-34s %-30s holds: %s" % (
                tag, r["where"], r["fn"] + "()", other))
            print("            %s" % r["line"])
        for r in exempt:
            other = ",".join(sorted(r["locks"])) or "NO LOCK"
            print("      (exempt: %s %-26s %-30s holds: %s)" % (
                "ctor" if r["ctor"] else "dtor", r["where"], r["fn"] + "()", other))
        if flags.get("--all"):
            for r in muts:
                print("      MUT   %-34s %-30s holds: %s%s" % (
                    r["where"], r["fn"] + "()",
                    ",".join(sorted(r["locks"])) or "NO LOCK",
                    "   (via %s)" % r["via"] if "via" in r else ""))
    print()
    print("READ* = the reader holds a DIFFERENT lock, so every "
          "'is a lock held?' check passes it.")
    print("%d candidate container(s)" % len(hits))
    return 0


if __name__ == "__main__":
    sys.exit(main())
