#!/usr/bin/env python3
"""
va_freed_census.py - parallel-lifecycle arm of the path-attached validation class.

v3 (2026-11-22). History of what each version got wrong is kept deliberately:
each correction came from asking whether the pointer is ACTUALLY left dangling,
and each one changed the answer on the target.

  v1  asked only "which predicate did the caller apply, anywhere in the
      function?". Flow-insensitive, member-blind. 1 hit on r52p0.
  v2  split cpu_alloc from gpu_alloc (FACT 1), and made the check order-,
      exit-, lock- and escape-sensitive (FACT 2). 8 hits -- and 4 of them were
      false positives from physical-line analysis (FACT 3).
  v3  analyses logical C statements, so a short-circuited condition reads as
      one guard. 4 hits.

----------------------------------------------------------------------------
FACT 1 - cpu_alloc CANNOT dangle on a findable zombie. Only gpu_alloc can.

kbase_free_alloced_region() (mali_kbase_reg_track.c:1485-1490) does:

    kbase_mem_phy_alloc_put(reg->cpu_alloc);   /* kref_put */
    kbase_mem_phy_alloc_put(reg->gpu_alloc);   /* kref_put */
    reg->flags |= KBASE_REG_VA_FREED;
    kbase_va_region_alloc_put(kctx, reg);      /* va_refcnt put */

Those are kref_puts, not frees. The region is only still FINDABLE in the rbtree
because something else holds its va_refcnt, and the only unprivileged holder is
a userspace mmap, struct kbase_cpu_mapping (mali_kbase_mem.h:256), which pins:

    region                                            <- why the rbtree finds it
    alloc = kbase_mem_phy_alloc_get(reg->cpu_alloc)      (mem_linux.c:2578)

cpu_alloc and nothing else. So the very reference that creates the zombie also
pins cpu_alloc: on a findable zombie reg->cpu_alloc is live BY CONSTRUCTION.
(The kernel vmap path, mem_linux.c:3183-3184, does take both krefs, but it also
holds alloc->kernel_mappings, which blocks the free path outright.)

gpu_alloc dangles only when it is a DISTINCT object. Census of all 18 sites in
the tree assigning ->cpu_alloc or ->gpu_alloc: every one aliases the two
(`gpu_alloc = kbase_mem_phy_alloc_get(cpu_alloc)` or the reverse) EXCEPT

    mali_kbase_mem.h:944/960
        reg->cpu_alloc = kbase_alloc_create(...);
        if (kbase_ctx_flag(kctx, KCTX_INFINITE_CACHE) && (reg->flags & KBASE_REG_CPU_CACHED))
                reg->gpu_alloc = kbase_alloc_create(...);   /* DISTINCT: kref == 1 */
        else
                reg->gpu_alloc = kbase_mem_phy_alloc_get(reg->cpu_alloc);  /* aliased */

so a dangling gpu_alloc needs KCTX_INFINITE_CACHE, set via a debugfs/sysfs
kstrtobool_from_user write (mali_kbase_core_linux.c:696) - outside Arm's
programme scope. Hence BENIGN_CPU_ALLOC for a cpu_alloc-only site, and a real
but config-gated hazard for a gpu_alloc one. Both are reported so the
distinction stays visible instead of being assumed.

----------------------------------------------------------------------------
FACT 2 - a check that IS present can still leave the pointer dangling.

v1 accepted all four of these as SAFE. They are not:

  CHECK_AFTER_USE   the deref happens first; the check below it is irrelevant.
  CHECK_NONEXITING  `if (invalid) dev_warn(...);` then falls through and derefs.
  AFTER_UNLOCK      the flag is set under kctx->reg_lock, so a site that
                    validates under the lock, drops it, and only then derefs
                    has validated a state that is free to change. Checked and
                    dangling.
  ESCAPES           `alloc = reg->gpu_alloc;` or `foo->reg = reg;` hands the
                    pointer out of the analysed scope; no check here can cover
                    a use that happens elsewhere, later, unlocked.

A SAFE verdict therefore means: a VA_FREED-covering predicate that EXITS or
short-circuits, strictly BEFORE the first gpu_alloc use, with kctx->reg_lock
held continuously from lookup to use, and the pointer never escaping.

----------------------------------------------------------------------------
FACT 3 - physical lines are the wrong unit, and it cost 4 false positives.

kbase's dominant validation idiom puts the check and the dereference in ONE
short-circuited condition, wrapped over two lines by the 100-column limit:

    if (kbase_is_region_invalid_or_free(reg) ||
        !kbase_mem_is_imported(reg->gpu_alloc->type)) {

The deref cannot evaluate unless the check passed - correct C - but line-based
analysis sees "check at line N, deref at line N+1, guard does not exit" and
reports it. v2 did exactly that at csf_kcpu.c:55 and :121, softjobs.c:653 and
csf.c:473. v3 merges continuation lines into logical statements and treats a
covering predicate occurring EARLIER IN THE SAME CONDITION as covering.

Known limitation, stated rather than papered over: polarity is not modelled.
`if (invalid_or_free(reg) && reg->gpu_alloc->type)` would be read as covered
although the deref runs only on a zombie. No instance exists in r52p0; a
polarity pass is the obvious v4 if one ever appears.

----------------------------------------------------------------------------
Still a CANDIDATE reporter, not a verdict machine. The enclosing function may
be a helper whose callers hold the lock and validate; lockdep_assert_held() is
honoured as a caller-held contract, but an undocumented caller contract is not
visible here, so every hit prints its function for caller triage.

Usage:
    va_freed_census.py <root> [<root> ...]
    va_freed_census.py --all <root>      # also list the non-candidate sites
"""

import os
import re
import sys

# ---------------------------------------------------------------- lookups
# Functions that hand back a struct kbase_va_region * without filtering flags.
LOOKUP_FNS = (
    "kbase_region_tracker_find_region_enclosing_address",
    "kbase_region_tracker_find_region_base_address",
    "kbase_find_region_enclosing_address",
    "kbase_find_region_base_address",
    "kbase_find_event_mem_region",
)
_LK = "|".join(LOOKUP_FNS)
LOOKUP = re.compile(r"(\w+)\s*=\s*(" + _LK + r")\s*\(")
LOOKUP_RETURNED = re.compile(r"return\s+(" + _LK + r")\s*\(")

# ------------------------------------------------------------------ locks
# kctx->reg_lock is what serialises `reg->flags |= KBASE_REG_VA_FREED`.
LOCK = re.compile(r"\bkbase_gpu_vm_lock(?:_with_pmode_sync)?\s*\(")
UNLOCK = re.compile(r"\bkbase_gpu_vm_unlock(?:_with_pmode_sync)?\s*\(")
LOCK_ASSERT = re.compile(r"lockdep_assert_held\s*\(\s*&\s*\w+\s*->\s*reg_lock\s*\)")

# An exiting guard: control leaves rather than falling through.
EXITS = re.compile(r"\b(?:return|goto|break|continue)\b|\bBUG\b|\bpanic\s*\(")

# Logical operators that make a condition short-circuit left to right.
SHORT_CIRCUIT = re.compile(r"&&|\|\|")

VA_FREED_COVERING = ("invalid_or_free", "invalid", "flag_va_freed")

# Region fields that stay valid on a zombie (va_refcnt holds the struct).
OWN_FIELDS = re.compile(r"(\w+)\s*->\s*(start_pfn|nr_pages|flags|extension|initial_commit)\b")


def predicates_for(var):
    v = re.escape(var)
    return {
        # --- reject a VA_FREED zombie
        "invalid_or_free": re.compile(r"kbase_is_region_invalid_or_free\s*\(\s*&?\s*" + v + r"\s*\)"),
        "invalid": re.compile(r"kbase_is_region_invalid\s*\(\s*&?\s*" + v + r"\s*\)"),
        "flag_va_freed": re.compile(v + r"\s*->\s*flags\s*&\s*KBASE_REG_VA_FREED"),
        # --- do NOT
        "free_only": re.compile(r"kbase_is_region_free\s*\(\s*&?\s*" + v + r"\s*\)"),
        # hand-rolled FREE flag test: the csf_csg.c:329 idiom. A site that
        # hand-rolls this has thought about validity and still omitted VA_FREED,
        # which is a stronger signal than no check at all.
        "free_only_flag": re.compile(r"!\s*\(?\s*" + v + r"\s*->\s*flags\s*&\s*KBASE_REG_FREE"),
        "null_only": re.compile(r"(?:!\s*" + v + r"\b|" + v + r"\s*==\s*NULL)"),
    }


def uses_of(var):
    v = re.escape(var)
    return {
        # Dereference of the member that CAN dangle (FACT 1).
        "deref": re.compile(v + r"\s*->\s*gpu_alloc\s*(?:->|\[)"),
        # Passed as a direct argument to something that will deref it. Must be
        # a direct argument: matching "any call on this line" made
        # `if (is_free(reg) || reg->gpu_alloc == NULL)` read as a use.
        "arg": re.compile(r"\w+\s*\(\s*&?\s*" + v + r"\s*->\s*gpu_alloc\s*[,)]"),
        # Copied out: from here the dangling pointer lives in a second variable
        # this analysis no longer follows. That is the ESCAPES hazard.
        "taken": re.compile(r"\b\w+\s*=\s*" + v + r"\s*->\s*gpu_alloc\s*;"),
    }


def cpu_uses_of(var):
    v = re.escape(var)
    return {
        "deref": re.compile(v + r"\s*->\s*cpu_alloc\s*(?:->|\[)"),
        "arg": re.compile(r"\w+\s*\(\s*&?\s*" + v + r"\s*->\s*cpu_alloc\s*[,)]"),
        "taken": re.compile(r"\b\w+\s*=\s*" + v + r"\s*->\s*cpu_alloc\s*;"),
    }


def pins_of(var):
    """Taking a reference BEFORE the pointer escapes makes the escape safe:
    the object cannot be freed while this reference is held. softjobs.c:653
    does exactly this (kbase_mem_phy_alloc_get) and v3's first run reported it.
    """
    v = re.escape(var)
    return {
        "alloc_kref": re.compile(r"kbase_mem_phy_alloc_get\s*\(\s*" + v
                                 + r"\s*->\s*(?:cpu|gpu)_alloc\s*\)"),
        "region_kref": re.compile(r"kbase_va_region_alloc_get\s*\([^;]*\b" + v + r"\b"),
    }


def alias_decls(var):
    """`alloc = reg->gpu_alloc;` / `other = reg;` - the pointer copied into a
    local. Captures the local's name so its later uses can be followed."""
    v = re.escape(var)
    return (
        re.compile(r"\b(\w+)\s*=\s*" + v + r"\s*->\s*(?:cpu|gpu)_alloc\s*;"),
        re.compile(r"\b(\w+)\s*=\s*" + v + r"\s*;"),
    )


def stores_of(name):
    """`foo->bar = name;` - stored into something that outlives this scope.
    A refcounted store (`= kbase_va_region_alloc_get(reg)`) does not match,
    because the alloc_get call sits between the '=' and the name."""
    n = re.escape(name)
    return re.compile(r"\w+\s*(?:->|\.)\s*\w+\s*=\s*" + n + r"\s*;")


def member_stores(var):
    """`foo->bar = reg->gpu_alloc;` - the member stored out directly."""
    v = re.escape(var)
    return re.compile(r"\w+\s*(?:->|\.)\s*\w+\s*=\s*" + v
                      + r"\s*->\s*(?:cpu|gpu)_alloc\s*;")


# ------------------------------------------------------- function splitting
def split_functions(lines):
    """Yield (name, start_line_index, body_lines) by brace matching.

    Kernel C puts a definition's opening brace in column 0, which makes depth
    tracking reliable enough; declarations end in ';' and never open a block,
    so they are skipped naturally.
    """
    depth = 0
    start = None
    header = ""
    buf = []
    pending = []

    for i, line in enumerate(lines):
        stripped = line.strip()
        if depth == 0:
            if stripped and not stripped.startswith(("/*", "*", "//", "#")):
                pending.append((i, stripped))
                if len(pending) > 6:
                    pending.pop(0)
            if "{" in line:
                htxt = " ".join(t for _, t in pending)
                m = re.findall(r"(\w+)\s*\(", htxt)
                header = m[-1] if m else "?"
                start = pending[0][0] if pending else i
                buf = [line]
                depth = line.count("{") - line.count("}")
                if depth <= 0:
                    depth = 0
                    pending = []
                continue
            if stripped.endswith(";"):
                pending = []
            continue

        buf.append(line)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            yield header, start, buf
            depth = 0
            start = None
            buf = []
            pending = []


# --------------------------------------------------------- logical statements
COMMENT_LINE = re.compile(r"^\s*(?:/\*|\*|//)")
C_BLOCK = re.compile(r"/\*.*?\*/")
C_OPEN = re.compile(r"/\*.*$")
C_EOL = re.compile(r"//.*$")


def strip_comments(line):
    """Remove comments before any analysis.

    Two reasons, both load-bearing. A trailing comment stops a statement from
    ending in ';', so `goto bad_handle; /* Not found */` made the merger swallow
    the next twenty lines into one mega-statement - which is how v3's first run
    reported kbase_mem_alias(). And a comment that merely MENTIONS gpu_alloc
    would otherwise match the use patterns.
    """
    line = C_BLOCK.sub(" ", line)
    line = C_OPEN.sub(" ", line)
    line = C_EOL.sub(" ", line)
    return line


def logical_statements(body):
    """Merge continuation lines into one entry per C statement (FACT 3).

    Returns a list of {phys, text, depth}, where `depth` is the brace depth
    BEFORE the statement and `phys` its first physical line index. A statement
    ends when parenthesis depth is back to zero and the text closes with ; { }
    or a label, so a condition wrapped over several lines stays one entry.
    """
    out = []
    buf, first, paren = "", None, 0
    depth = 0

    for i, raw in enumerate(body):
        if COMMENT_LINE.match(raw):
            continue
        line = strip_comments(raw.rstrip("\n"))
        stripped = line.strip()
        if not stripped:
            continue
        if first is None:
            first = i
            start_depth = depth
        buf = (buf + " " + stripped) if buf else stripped
        paren += line.count("(") - line.count(")")
        depth += line.count("{") - line.count("}")

        if paren <= 0 and stripped.endswith((";", "{", "}", ":")):
            out.append({"phys": first, "text": buf, "depth": start_depth})
            buf, first, paren = "", None, 0

    if buf:
        out.append({"phys": first, "text": buf, "depth": depth})
    return out


def find_stmt(stmts, start, rx):
    """Index of the first statement at/after `start` matching rx, else None."""
    for i in range(start, len(stmts)):
        if rx.search(stmts[i]["text"]):
            return i
    return None


def exiting_guard(stmts, i):
    """Does the guard at statement i transfer control out?"""
    txt = stmts[i]["text"]
    if EXITS.search(txt):
        return True
    if txt.endswith("{"):
        d = stmts[i]["depth"]
        for j in range(i + 1, len(stmts)):
            if stmts[j]["depth"] <= d:
                return False
            if EXITS.search(stmts[j]["text"]):
                return True
        return False
    # Brace-less guard: its body is the single next statement.
    if i + 1 < len(stmts):
        return bool(EXITS.search(stmts[i + 1]["text"]))
    return False


def covered_in_same_condition(text, pats, use_rx):
    """True if a covering predicate short-circuits before the use in ONE
    condition (FACT 3): both appear in the same statement, joined by && or ||,
    with the predicate textually first."""
    mu = use_rx.search(text)
    if not mu:
        return False
    for name in VA_FREED_COVERING:
        mc = pats[name].search(text)
        if mc and mc.start() < mu.start():
            between = text[mc.end():mu.start()]
            if SHORT_CIRCUIT.search(between):
                return True
    return False


# ------------------------------------------------------------------ analysis
def analyse_site(stmts, k, var, lookup, fname, path, fstart, caller_locked):
    pats = predicates_for(var)
    uses = uses_of(var)
    cpu = cpu_uses_of(var)

    def first_use(table):
        """First statement using the alloc that is NOT covered by a
        short-circuit in its own condition."""
        for i in range(k, len(stmts)):
            t = stmts[i]["text"]
            for rx in table.values():
                if rx.search(t):
                    if covered_in_same_condition(t, pats, rx):
                        break          # guarded in place; keep looking
                    return i
        return None

    gpu_use = first_use(uses)
    cpu_use = first_use(cpu)
    d_use = stmts[gpu_use]["depth"] if gpu_use is not None else (
        stmts[cpu_use]["depth"] if cpu_use is not None else stmts[k]["depth"])

    covering, weak = [], []
    for name, rx in pats.items():
        i = find_stmt(stmts, k, rx)
        if i is None:
            continue
        if name in VA_FREED_COVERING:
            if stmts[i]["depth"] > d_use:
                continue               # nested on a branch, does not dominate
            covering.append((i, name, exiting_guard(stmts, i)))
        else:
            weak.append((i, name))
    covering.sort()
    weak.sort()

    # Lock walk: only operations on the deref's own path count (depth <= d_use);
    # an unlock inside an exiting error guard is on a path that never gets here.
    def path_op(rx, start):
        for i in range(start, len(stmts)):
            if rx.search(stmts[i]["text"]) and stmts[i]["depth"] <= d_use:
                return i
        return None

    unlock_i = path_op(UNLOCK, k)
    relock_i = path_op(LOCK, unlock_i + 1) if unlock_i is not None else None

    pre_lock = find_stmt(stmts, 0, LOCK)
    locked = caller_locked or (pre_lock is not None and pre_lock < k)

    # --- escape analysis.
    # Copying the pointer into a local is NOT by itself a hazard: kbase does it
    # constantly and uses the copy inside the same locked critical section
    # (mem_linux.c:1840 is the canonical example). It becomes a hazard only if
    # the copy is used after reg_lock is dropped, or stored somewhere that
    # outlives this scope - and not even then if a reference was taken first.
    pin_at = [i for i in (find_stmt(stmts, k, rx) for rx in pins_of(var).values())
              if i is not None]
    first_pin = min(pin_at) if pin_at else None

    escaped = []

    def pinned_by(i):
        return first_pin is not None and first_pin <= i

    # the member stored straight out
    ms = find_stmt(stmts, k, member_stores(var))
    if ms is not None and not pinned_by(ms):
        escaped.append("alloc_stored")

    for rx in alias_decls(var):
        for i in range(k + 1, len(stmts)):
            m = rx.search(stmts[i]["text"])
            if not m:
                continue
            local = m.group(1)
            if pinned_by(i):
                continue
            # `pos->region = region;` captures the FIELD name, not a local.
            # That is a store into a longer-lived object, not an alias, and
            # mislabelling it as alias_stored(region) was simply wrong.
            before = stmts[i]["text"][:m.start(1)].rstrip()
            if before.endswith(("->", ".")):
                escaped.append("region_stored")
                continue
            # (a) stored into a longer-lived object
            if find_stmt(stmts, i, stores_of(local)) is not None:
                escaped.append("alias_stored(%s)" % local)
                continue
            # (b) used after reg_lock is dropped on this path
            unl = None
            for j in range(i + 1, len(stmts)):
                if UNLOCK.search(stmts[j]["text"]) and stmts[j]["depth"] <= d_use:
                    unl = j
                    break
            if unl is not None:
                use_rx = re.compile(r"\b" + re.escape(local) + r"\s*(?:->|\[)")
                if find_stmt(stmts, unl + 1, use_rx) is not None:
                    escaped.append("alias_used_after_unlock(%s)" % local)

    own = sorted({m.group(2) for s in stmts[k:]
                  for m in OWN_FIELDS.finditer(s["text"]) if m.group(1) == var})

    checks = [n for _, n, _ in covering] + [n for _, n in weak]
    detail = []

    if gpu_use is None and cpu_use is None:
        verdict = "NO_ALLOC_USE"
        detail.append("touches only %s" % (", ".join(own) or "nothing"))
    elif gpu_use is None:
        verdict = "BENIGN_CPU_ALLOC"
        detail.append("cpu_alloc is pinned by the mapping that makes the "
                      "zombie findable (mem_linux.c:2578)")
    else:
        good = [(i, n) for i, n, ex in covering if ex and i < gpu_use]
        if not covering:
            verdict = "DANGLE_UNCHECKED"
            detail.append("no VA_FREED-covering predicate anywhere")
        elif all(i > gpu_use for i, _, _ in covering):
            verdict = "DANGLE_CHECK_AFTER_USE"
            detail.append("check %d statement(s) after the deref"
                          % (covering[0][0] - gpu_use))
        elif not any(ex for _, _, ex in covering):
            verdict = "DANGLE_CHECK_NONEXITING"
            detail.append("guard at +%d falls through" % (covering[0][0] - k))
        elif not good:
            verdict = "DANGLE_CHECK_AFTER_USE"
            detail.append("no exiting check precedes the deref")
        elif unlock_i is not None and unlock_i < gpu_use and (
                relock_i is None or relock_i > gpu_use):
            verdict = "DANGLE_AFTER_UNLOCK"
            detail.append("checked at +%d, reg_lock dropped at +%d, deref at +%d"
                          % (good[0][0] - k, unlock_i - k, gpu_use - k))
        elif escaped:
            verdict = "DANGLE_ESCAPES"
            detail.append("pointer escapes (%s); later uses not analysable here"
                          % ", ".join(escaped))
        else:
            verdict = "SAFE"
            if not locked:
                verdict = "SAFE_UNLOCKED_LOOKUP"
                detail.append("covering+exiting check before the deref, but no "
                              "reg_lock seen at the lookup")

    if verdict in ("BENIGN_CPU_ALLOC", "NO_ALLOC_USE") and escaped:
        detail.append("escapes: %s" % ", ".join(escaped))

    return {
        "file": path, "line": fstart + stmts[k]["phys"] + 1, "func": fname,
        "var": var, "lookup": lookup, "checks": checks,
        "gpu_use": None if gpu_use is None else gpu_use - k,
        "locked": locked, "escaped": escaped, "own": own,
        "verdict": verdict, "detail": detail,
    }


def scan_file(path):
    try:
        with open(path, "r", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []

    out = []
    for fname, fstart, body in split_functions(lines):
        caller_locked = any(LOCK_ASSERT.search(l) for l in body)
        stmts = logical_statements(body)
        for k, s in enumerate(stmts):
            m = LOOKUP.search(s["text"])
            if m:
                out.append(analyse_site(stmts, k, m.group(1), m.group(2),
                                        fname, path, fstart, caller_locked))
            elif LOOKUP_RETURNED.search(s["text"]):
                out.append({
                    "file": path, "line": fstart + s["phys"] + 1, "func": fname,
                    "var": "-", "lookup": LOOKUP_RETURNED.search(s["text"]).group(1),
                    "checks": [], "gpu_use": None, "locked": caller_locked,
                    "escaped": [], "own": [], "verdict": "DELEGATED",
                    "detail": ["validation is the caller's"],
                })
    return out


SKIP_DIRS = ("platform/", "/tests/", "tests/")
SKIP_FILES = ("model_dummy", "_no_mali", "debugfs")


def in_scope(path):
    """Arm's programme excludes vendor platform code, the dummy model, test
    config and debugfs-only code. Scope filtering is part of the detector, not
    an afterthought (AUDIT-LOG Phase 8)."""
    p = path.replace("\\", "/")
    if any(s in p for s in SKIP_DIRS):
        return False
    return not any(s in os.path.basename(p) for s in SKIP_FILES)


ORDER = [
    "DANGLE_UNCHECKED",
    "DANGLE_CHECK_AFTER_USE",
    "DANGLE_CHECK_NONEXITING",
    "DANGLE_AFTER_UNLOCK",
    "DANGLE_ESCAPES",
    "SAFE_UNLOCKED_LOOKUP",
    "DELEGATED",
    "BENIGN_CPU_ALLOC",
    "NO_ALLOC_USE",
    "SAFE",
]
RANK = {v: i for i, v in enumerate(ORDER)}
CANDIDATE = tuple(v for v in ORDER if v.startswith("DANGLE_"))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    show_all = "--all" in sys.argv
    if not args:
        print(__doc__)
        return 2

    hits, scanned, skipped = [], 0, 0
    for root in args:
        for dirpath, _dirs, files in os.walk(root):
            for f in files:
                if not f.endswith(".c"):
                    continue
                full = os.path.join(dirpath, f)
                if not in_scope(full):
                    skipped += 1
                    continue
                scanned += 1
                hits.extend(scan_file(full))

    hits.sort(key=lambda h: (RANK[h["verdict"]], h["file"], h["line"]))
    cands = [h for h in hits if h["verdict"] in CANDIDATE]
    others = [h for h in hits if h["verdict"] not in CANDIDATE]

    print("va_freed_census v3: %d files scanned, %d out-of-scope skipped, "
          "%d lookup sites" % (scanned, skipped, len(hits)))
    print()

    if cands:
        print("== CANDIDATES: reg->gpu_alloc reachable on a VA_FREED zombie ==")
        for h in cands:
            print("%s  %s:%d  %s()" % (h["verdict"], h["file"], h["line"], h["func"]))
            print("      lookup : %s -> %s%s"
                  % (h["lookup"], h["var"],
                     "" if h["locked"] else "   [no reg_lock at lookup]"))
            print("      checks : %s" % (", ".join(h["checks"]) or "NONE"))
            print("      deref  : %s->gpu_alloc, +%d statement(s)"
                  % (h["var"], h["gpu_use"]))
            for d in h["detail"]:
                print("      why    : %s" % d)
            print("      triage : does every caller of %s() hold reg_lock and "
                  "reject VA_FREED?" % h["func"])
            print()

    tally = {}
    for h in hits:
        tally[h["verdict"]] = tally.get(h["verdict"], 0) + 1
    print("breakdown: " + ", ".join("%s=%d" % (k, tally[k])
                                    for k in sorted(tally, key=lambda x: RANK[x])))

    if show_all and others:
        print()
        print("== non-candidate sites ==")
        for h in others:
            extra = ("  (%s)" % "; ".join(h["detail"])) if h["detail"] else ""
            print("%-21s %s:%d %s() checks=%s%s"
                  % (h["verdict"], h["file"], h["line"], h["func"],
                     ",".join(h["checks"]) or "NONE", extra))

    # Final line: the runner parses this.
    print()
    print("%d candidate sites" % len(cands))
    return 0


if __name__ == "__main__":
    sys.exit(main())
