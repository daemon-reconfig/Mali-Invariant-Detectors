#!/usr/bin/env python3
"""lock_discipline_divergence.py - fields whose writers disagree about the lock.

THE CLASS
---------
Path-attached validation: an invariant established on one ingress path and
relied on at another path reachable without it. Lock discipline is that class in
its most machine-checkable form -- the "invariant" is "holding lock L", and the
defect is a field most of whose writers hold L while some do not.

This generalises the hand analysis that found Mali's page-metadata status byte
(one u8, three packed fields, 18 writers under migrate_lock and 12 under the
page lock, no lock in common). That was found by reading a doc comment -- but
r56p0 contains only THIRTEEN "protected by" comments in 170k lines, so comments
are not a corpus. `lockdep_assert_held` is: 606 assertions over 66 distinct
locks, plus 828 explicit acquisition sites.

WHAT IT REPORTS
---------------
For every (base, field) written anywhere, the lock-set held at each write.
A field is reported when:
  - it has >= MIN_WRITES writes, and
  - some lock L is held at >= DOMINANT of them (L is the de-facto owner), and
  - at least one write holds NO lock at all, or a set disjoint from L.

WHAT IT DELIBERATELY DOES NOT DO
--------------------------------
It does not claim a bug. An unlocked write is legitimate before an object is
published (constructors) and after it is unreachable (destructors), so those are
SEPARATED into their own bucket rather than dropped -- dropping them would hide
the real case where a "constructor" publishes early. Ranking is by how lopsided
the disagreement is, because a field with 20 locked writers and 1 unlocked one
is a far better lead than a 50/50 split (which usually means two legitimate
realms, or my parser is wrong).

Usage: python3 -I lock_discipline_divergence.py <root> [--min=N] [--all]
"""
import os
import re
import sys
from collections import defaultdict

MIN_WRITES = 4
DOMINANT = 0.70

LOCK_ACQ = re.compile(
    r"\b(?:spin_lock|spin_lock_irqsave|spin_lock_bh|spin_lock_irq|"
    r"mutex_lock|mutex_lock_interruptible|mutex_lock_nested|"
    r"down_write|down_read|raw_spin_lock|raw_spin_lock_irqsave)\s*\(\s*&?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*[,)]")
LOCK_REL = re.compile(
    r"\b(?:spin_unlock|spin_unlock_irqrestore|spin_unlock_bh|spin_unlock_irq|"
    r"mutex_unlock|up_write|up_read|raw_spin_unlock|raw_spin_unlock_irqrestore)\s*\(\s*&?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*[,)]")
LOCKDEP = re.compile(r"lockdep_assert_held(?:_once|_read|_write)?\s*\(\s*&?\s*([A-Za-z_][\w\.\[\]>\- ]*?)\s*\)")

# a write through a pointer: base->field = / += / |= / ++ / --
WRITE = re.compile(
    r"(?<![\w>])([A-Za-z_]\w*)\s*->\s*([A-Za-z_]\w*)\s*"
    r"(?:(?:\+|-|\*|/|\||&|\^|<<|>>)?=(?!=)|\+\+|--)")
# reject comparisons and the <=, >=, != that slip past
NOT_WRITE = re.compile(r"(?:==|!=|<=|>=)\s*$")

FUNC_OPEN = re.compile(r"^[A-Za-z_][\w \t\*]*\b\w+\s*\(")
CTOR = re.compile(r"^(create|alloc|new|setup|init)_|(_init|_alloc|_create|_new|_setup|_probe|_open)(_|$)")
DTOR = re.compile(r"^(free|destroy|release|term|cleanup|remove|delete)_|(_term|_free|_destroy|_release|_fini|_close|_remove|_cleanup|_delete)(_|$)")


MEMBER_TYPE = {}   # (struct, field) -> struct type of that member


def load_struct_members(root):
    """(struct, field) -> member struct type, from real struct definitions.

    Needed so one lock has ONE name. kbdev->csf.scheduler.interrupt_lock and
    scheduler->interrupt_lock are the same lock, but naming the first by its
    last member ("scheduler->interrupt_lock") and the second by its variable's
    type ("kbase_csf_scheduler->interrupt_lock") splits it in two -- which
    silently defeats both wrapper discovery and dominance counting.
    """
    sdef = re.compile(r"struct\s+(\w+)\s*\{(.*?)^\};", re.S | re.M)
    fld = re.compile(r"^\s*struct\s+(\w+)\s+\*?\s*(\w+)\s*(?:\[[^\]]*\])?\s*;", re.M)
    for dirpath, _d, names in os.walk(root):
        for nm in names:
            if not nm.endswith((".h", ".c")):
                continue
            try:
                src = strip_comments(open(os.path.join(dirpath, nm),
                                          encoding="utf-8", errors="replace").read())
            except OSError:
                continue
            for m in sdef.finditer(src):
                owner, body = m.group(1), m.group(2)
                for f in fld.finditer(body):
                    MEMBER_TYPE.setdefault((owner, f.group(2)), f.group(1))


def resolve(parts, types):
    """Walk a member path to the struct that actually owns the final field."""
    cur = (types or {}).get(parts[0])
    if not cur:
        return None
    for comp in parts[1:-1]:
        cur = MEMBER_TYPE.get((cur, comp))
        if not cur:
            return None
    return "%s->%s" % (cur, parts[-1])


DECL = re.compile(r"struct\s+(\w+)\s*\*+\s*(?:const\s+)?(\w+)")


def var_types(body):
    """var name -> struct type, from the signature and local declarations.

    WHY THIS IS REQUIRED, not a nicety: the SAME lock is spelled queue->lock in
    one function and kcpu_queue->lock in another, and the SAME field is
    queue->has_error here and kcpu_queue->has_error there. Keyed on the
    variable name, one lock becomes two and one field becomes two groups --
    which both splits write populations below the reporting threshold and
    defeats interprocedural inheritance (the callee inherits "queue->lock"
    while the dominant lock is recorded as "kcpu_queue->lock").
    """
    t = {}
    for l in body:
        for m in DECL.finditer(l):
            t.setdefault(m.group(2), m.group(1))
    return t


def norm(lock, types=None):
    """Normalise a lock expression to <struct type>-><field> where the type of
    the base variable is known, else to the last two name components."""
    s = re.sub(r"\s+", "", lock)
    s = re.sub(r"\[[^\]]*\]", "[]", s)
    parts = re.split(r"->|\.", s)
    if len(parts) == 1:
        return parts[0]
    # Resolve the variable's struct type ONLY for a direct var->field. For a
    # nested path like kbdev->csf.scheduler.lock the owner is the INNERMOST
    # struct, not kbdev's type: mapping base->type and appending the last field
    # produced "kbase_device->lock" for the scheduler lock, which then failed to
    # match the same lock asserted elsewhere and manufactured false positives
    # (sched_evict_group).
    r = resolve(parts, types)
    if r:
        return r
    return "->".join(parts[-2:])


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


CLOSE = re.compile(r"^\}\s*$")


def functions(lines):
    """Yield (name, start, end) for top-level functions.

    END IS THE FIRST LINE THAT IS EXACTLY `}` AT COLUMN 0, not a brace-balance
    of zero. Kernel style always closes a function that way, and brace counting
    is WRONG here: a function whose `#if`/`#else` arms hold different numbers of
    braces never balances, so the scan runs on into the next function.

    Not hypothetical. kbase_pm_shaders_update_state() in
    backend/gpu/mali_kbase_pm_driver.c has exactly that shape, so the old code
    swallowed kbase_pm_reset_start_locked() whole, lost its
    `lockdep_assert_held(&kbdev->hwaccess_lock)`, and reported FIVE fields
    (mcu_state, shaders_state, l2_state, hwcnt_desired, hwcnt_disabled) as
    having unlocked writers. All five were artifacts of this one mis-split.
    """
    i, n = 0, len(lines)
    while i < n:
        if lines[i] and lines[i][0] not in " \t#}/*" and FUNC_OPEN.match(lines[i]):
            j, seen = i, False
            while j < n:
                if "{" in lines[j]:
                    seen = True
                if seen and CLOSE.match(lines[j]):
                    break
                j += 1
            if seen and j < n:
                m = re.search(r"(\w+)\s*\(", lines[i])
                yield (m.group(1) if m else "?", i, j)
                i = j + 1
                continue
        i += 1

CALL = re.compile(r"(?<![\w>.])([a-z_][\w]*)\s*\(")
NOT_CALL = frozenset((
    "if", "for", "while", "switch", "return", "sizeof", "do", "else",
    "WARN_ON", "WARN", "BUG_ON", "likely", "unlikely", "dev_dbg", "dev_warn",
    "dev_err", "dev_info", "pr_err", "pr_warn", "pr_info", "memset", "memcpy"))


def find_wrappers(root):
    """Discover `static inline` helpers that are really lock asserts/acquires.

    kbase_csf_scheduler_spin_lock_assert_held(kbdev) is used 32 times and
    expands to lockdep_assert_held(&kbdev->csf.scheduler.interrupt_lock). A
    regex that only knows lockdep_assert_held sees those 32 functions as
    holding nothing. Discover the wrappers instead of hardcoding names.

    Returns name -> (kind, lock-expression-tail).
    """
    out = {}
    pat = re.compile(
        r"static\s+inline\s+(?:void|int|bool)\s+(\w+)\s*\([^)]*\)\s*\{(.*?)^\}",
        re.S | re.M)
    for dirpath, _d, names in os.walk(root):
        for nm in names:
            if not nm.endswith((".h", ".c")):
                continue
            try:
                src = strip_comments(open(os.path.join(dirpath, nm),
                                          encoding="utf-8", errors="replace").read())
            except OSError:
                continue
            for m in pat.finditer(src):
                name, body = m.group(1), m.group(2)
                if len(body) > 400:
                    continue
                wt = var_types([m.group(0)])
                a = LOCKDEP.search(body)
                if a and body.count(";") <= 2:
                    out[name] = ("assert", norm(a.group(1), wt))
                    continue
                q = LOCK_ACQ.search(body)
                if q and body.count(";") <= 3 and "unlock" not in name:
                    out[name] = ("acquire", norm(q.group(1), wt))
    return out


WRAPPERS = {}


def scan(root):
    """Collect writes, and the lock state at every CALL site, so a callee can
    inherit a lock that all of its callers hold.

    WHY: kbasep_kcpu_cqs_do_set_operation_32/64 write queue->has_error with no
    lock of their own, but their ONLY caller,
    kbase_kcpu_cqs_set_operation_process(), holds queue->lock and asserts it.
    Without inheritance every such helper is a false positive -- which is
    exactly the correction status_lock_coverage.py needed for the kernel's
    movable-page callbacks. Do it generally, not as a hardcoded name list.
    """
    writes = defaultdict(list)
    callsites = defaultdict(list)   # callee -> [frozenset(locks at the call)]
    defined = set()
    for dirpath, _d, names in os.walk(root):
        for nm in names:
            if not nm.endswith(".c") or nm.endswith(".mod.c"):
                continue
            p = os.path.join(dirpath, nm)
            try:
                src = strip_comments(open(p, encoding="utf-8", errors="replace").read())
            except OSError:
                continue
            lines = src.split("\n")
            for fname, a, b in functions(lines):
                body = lines[a:b + 1]
                # locks the CALLER must hold apply to the whole function
                types = var_types(body)
                held_fn = set()
                for l in body:
                    for m in LOCKDEP.finditer(l):
                        held_fn.add(norm(m.group(1), types))
                    for w, (kind, lk) in WRAPPERS.items():
                        if kind == "assert" and (w + "(") in l:
                            held_fn.add(lk)
                held = set(held_fn)
                in_body = False
                for off, l in enumerate(body):
                    # acquisitions take effect on this line; releases after it
                    for m in LOCK_ACQ.finditer(l):
                        held.add(norm(m.group(1), types))
                    for w, (kind, lk) in WRAPPERS.items():
                        if kind == "acquire" and (w + "(") in l:
                            held.add(lk)
                    for m in WRITE.finditer(l):
                        base, field = m.group(1), m.group(2)
                        if NOT_WRITE.search(l[:m.start(0) + len(m.group(0))]):
                            continue
                        if base in ("p", "s") and field in ("next", "prev"):
                            continue
                        key = (types.get(base, base), field)
                        writes[key].append({
                            "locks": frozenset(held),
                            "where": "%s:%d" % (os.path.relpath(p, root), a + off + 1),
                            "fn": fname,
                            "owner": fname,
                            "ctor": bool(CTOR.search(fname)),
                            "dtor": bool(DTOR.search(fname)),
                        })
                    # Only count calls from inside the BODY. The signature
                    # line matches CALL for the function's own name, which
                    # would record a call site with an empty lock set and
                    # poison the unanimity intersection -- silently disabling
                    # inheritance everywhere.
                    if "{" in l:
                        in_body = True
                    if in_body:
                        for m in CALL.finditer(l):
                            callee = m.group(1)
                            if callee not in NOT_CALL and callee != fname:
                                callsites[callee].append(frozenset(held))
                    for m in LOCK_REL.finditer(l):
                        held.discard(norm(m.group(1), types))
                defined.add(fname)
    return writes, callsites, defined


def inherit(writes, callsites, defined):
    """Give every write the locks held by ALL callers of its function.

    Only unanimity counts: if any call site reaches the function without lock
    L, the function cannot assume L. A function with no recorded caller inherits
    nothing (it may be an entry point or reached by function pointer).
    """
    common = {}
    for fn, sets in callsites.items():
        if fn in defined and sets:
            common[fn] = frozenset.intersection(*sets)
    n = 0
    for ws in writes.values():
        for w in ws:
            extra = common.get(w["owner"])
            if extra and not extra <= w["locks"]:
                w["locks"] = frozenset(w["locks"] | extra)
                w["inherited"] = True
                n += 1
    return n


def report(writes, min_writes, show_all):
    rows = []
    for (base, field), ws in writes.items():
        if len(ws) < min_writes:
            continue
        counts = defaultdict(int)
        for w in ws:
            for L in w["locks"]:
                counts[L] += 1
        if not counts:
            continue
        L, c = max(counts.items(), key=lambda kv: kv[1])
        if c / float(len(ws)) < DOMINANT:
            continue
        naked = [w for w in ws if L not in w["locks"]]
        if not naked:
            continue
        live = [w for w in naked if not (w["ctor"] or w["dtor"])]
        rows.append({
            "base": base, "field": field, "lock": L, "n": len(ws),
            "cov": c, "naked": naked, "live": live,
            # lopsidedness: many locked writers, few naked LIVE ones
            "score": (c * 1.0 / max(1, len(live))) if live else 0.0,
        })

    rows.sort(key=lambda r: (-len(r["live"]) > 0, -r["score"]))
    rows = [r for r in rows if r["live"]] + ([r for r in rows if not r["live"]] if show_all else [])

    print("=" * 78)
    print("LOCK-DISCIPLINE DIVERGENCE   min_writes=%d  dominant>=%d%%"
          % (min_writes, int(DOMINANT * 100)))
    print("=" * 78)
    hot = [r for r in rows if r["live"]]
    print("\n%d field(s) with a dominant lock AND an unlocked LIVE writer"
          " (constructors/destructors excluded from 'live')\n" % len(hot))
    for r in sorted(hot, key=lambda r: -r["score"]):
        print("  %s->%s" % (r["base"], r["field"]))
        print("      %d write(s), %d under %s  (%.0f%%)"
              % (r["n"], r["cov"], r["lock"], 100.0 * r["cov"] / r["n"]))
        print("      %d unlocked, of which %d are neither ctor nor dtor:"
              % (len(r["naked"]), len(r["live"])))
        for w in r["live"][:6]:
            print("        %-52s %s()" % (w["where"], w["fn"]))
        if len(r["live"]) > 6:
            print("        ... %d more" % (len(r["live"]) - 6))
        print()
    print("%d divergence(s)" % len(hot))
    return hot


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a.split("=")[0]: (a.split("=", 1)[1] if "=" in a else True)
             for a in sys.argv[1:] if a.startswith("--")}
    if not args:
        print(__doc__)
        raise SystemExit(2)
    mw = int(flags.get("--min", MIN_WRITES))
    load_struct_members(args[0])
    print("(struct members resolved: %d)" % len(MEMBER_TYPE))
    WRAPPERS.update(find_wrappers(args[0]))
    print("(discovered %d lock wrapper(s): %s)"
          % (len(WRAPPERS), ", ".join(sorted(WRAPPERS)[:4]) + (" ..." if len(WRAPPERS) > 4 else "")))
    w, cs, dfn = scan(args[0])
    n = inherit(w, cs, dfn)
    print("(interprocedural: %d write(s) inherited a lock held by every caller)" % n)
    report(w, mw, bool(flags.get("--all")))
