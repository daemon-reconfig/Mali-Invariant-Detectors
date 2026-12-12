#!/usr/bin/env python3
"""era_diff.py - cross-release validation-profile diff for Linux/Mali C.

One question: **which function LOST a guard between two releases?**

A guard present in rN and absent in rN+1 is a candidate regression - an old scar
reopened. Guards GAINED are reported separately and are intel of a different kind:
they mark where the vendor has been working, i.e. where the bugs were.

This is the parallel-builds/parallel-ABIs detector from the path-attached
validation class (AUDIT-LOG Phase 8) turned along the TIME axis instead:
two implementations of the same operation, separated by a release rather than
by an ABI.

Guard categories counted per function:
  bound     comparison against a size/count/limit (nents, nr_pages, va_pages, size,
            count, max, limit, end, PAGE_SIZE, ARRAY_SIZE ...)
  isvalid   kbase_is_region_invalid*/is_valid_addr/kbase_mem_is_*/ate_is_valid
  errexit   a `return -E...` or `goto` taken from inside an if
  lockdep   lockdep_assert_held
  lock      mutex_lock/spin_lock/down_read/down_write/rt_mutex_lock/kbase_gpu_vm_lock
  refget    *_get( / kref_get / atomic_inc / refcount_inc
  refput    *_put( / kref_put / atomic_dec / refcount_dec
  null      if (!x) / == NULL / != NULL
  statuschk PAGE_STATUS_GET / IS_PAGE_ISOLATED / (flags & KBASE_REG_...)
  warn      WARN / WARN_ON / WARN_ONCE / WARN_ON_ONCE / dev_WARN
  assert    KBASE_DEBUG_ASSERT / BUG_ON

Usage:
  era_diff.py OLD_TREE NEW_TREE [--all] [--added] [--min 1] [--cat bound,isvalid]

Honest limits, stated not hidden:
 - Function bodies are found with the kernel-style heuristic (a line that is just
   `{` at column 0 closes a signature; the body runs to the next `^}`). A function
   defined inside a macro, or K&R style, is missed.
 - Counts, not semantics. A guard that moved from the callee to the caller reads
   as a drop here; that is a triage job, which is why every drop prints its lines.
 - A function that was renamed reads as removed+added, not as a drop.
"""

import os
import re
import sys

SKIP_DIR = (
    "/tests/", "/platform/", "/thirdparty/", "/arbiter/", "/tl/", "/debug/",
    "/backend/gpu/mali_kbase_model", "/hwcnt/backend/mali_kbase_hwcnt_backend_csf_if_fw",
)
SKIP_FILE = re.compile(
    r"(mali_kbase_debug|_debugfs|_dummy_|dummy_job_wa|_no_mali|mali_kbase_mem_profile"
    r"|_fault_debug|mali_kbase_io_history|mali_kbase_trace)"
)

C_BLOCK = re.compile(r"/\*.*?\*/", re.S)
C_OPEN = re.compile(r"/\*.*$")
C_EOL = re.compile(r"//.*$")

SIZEWORDS = (
    r"nents|nr_pages|va_pages|commit_pages|num_pages|nr_entries|size|count|max|limit|"
    r"end|len|length|PAGE_SIZE|ARRAY_SIZE|BITS_PER_LONG|MASK|_NUM|_MAX|bits|order|capacity"
)

CATS = {
    # A comparison operator that is NOT part of `->`, `<<`, `>>`, `<=`/`>=` tails,
    # followed by an expression ending in a size-ish word. Getting this wrong made
    # every `foo->count` read as a bound check - see FIXTURE neg_arrow_not_bound.
    "bound": re.compile(
        r"(?<![-<>!=])(?:<=|>=|<|>)(?![<>=])\s*(?:[\w.\[\]()]|->)*(?:%s)" % SIZEWORDS,
        re.I),
    "isvalid": re.compile(
        r"kbase_is_region_invalid\w*|is_valid_addr|kbase_mem_is_\w+|ate_is_valid|"
        r"kbase_va_region_is_no_user_free|kbase_is_region_shrinkable|pte_is_valid"),
    "errexit": re.compile(r"\breturn\s+-E[A-Z]+|\bgoto\s+\w+"),
    "lockdep": re.compile(r"lockdep_assert_held"),
    "lock": re.compile(
        r"\b(?:mutex_lock|spin_lock|spin_trylock|down_read|down_write|down_read_trylock|"
        r"rt_mutex_lock|kbase_gpu_vm_lock|kbase_mem_pool_lock|read_lock|write_lock)\b"),
    "refget": re.compile(r"\w+_get\s*\(|kref_get|atomic_inc|refcount_inc|get_page"),
    "refput": re.compile(r"\w+_put\s*\(|kref_put|atomic_dec|refcount_dec|put_page"),
    "null": re.compile(r"if\s*\(\s*!\s*\w|==\s*NULL|!=\s*NULL|\bWARN_ON\s*\(\s*!"),
    # r52p0 renamed a whole flag family KBASE_REG_* -> BASEP_MEM_*. Matching only
    # the old spelling turned that rename into a batch of phantom guard losses, so
    # the families are spelled out - see FIXTURE neg_flag_family_rename.
    "statuschk": re.compile(
        r"PAGE_STATUS_GET|IS_PAGE_ISOLATED|IS_PAGE_MOVABLE|kbase_ctx_flag|"
        r"flags\s*&\s*~?\s*\(?\s*(?:KBASE_REG|BASE_MEM|BASEP_MEM|BASEP_)|"
        r"kbase_bits_to_zone|kbase_reg_zone_get"),
    "warn": re.compile(r"\bWARN(?:_ON)?(?:_ONCE)?\s*\(|\bdev_WARN\b|WARN_ONCE\s*\("),
    "assert": re.compile(r"KBASE_DEBUG_ASSERT|\bBUG_ON\s*\("),
}

# a drop in these is worth looking at; a drop in the rest is usually refactoring
HOT = ("bound", "isvalid", "errexit", "lockdep", "statuschk")

SIG_NAME = re.compile(r"([A-Za-z_]\w*)\s*\(")


def strip_comments(text):
    # Replace a block comment with a space PLUS its own newlines, so line numbers
    # survive. Collapsing them shifted every reported file:line by the number of
    # commented lines above it - 231 lines of drift by reg_track.c:1411.
    text = C_BLOCK.sub(lambda m: " " + "\n" * m.group(0).count("\n"), text)
    out = []
    for ln in text.split("\n"):
        out.append(C_EOL.sub(" ", C_OPEN.sub(" ", ln)))
    return "\n".join(out)


def functions(path):
    """{name: (start_line, [body lines])} using the kernel-style heuristic."""
    try:
        with open(path, "r", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return {}
    lines = strip_comments(raw).split("\n")
    out = {}
    i = 0
    n = len(lines)
    while i < n:
        if lines[i].rstrip() == "{" or (
                lines[i].startswith("{") and len(lines[i].strip()) == 1):
            # walk back over the signature. Skip blank lines first: kbase has
            # definitions with an empty line between the parameter list and the
            # brace (kbasep_reg_mmap), and stopping at the blank line lost them.
            j = i - 1
            while j >= 0 and not lines[j].strip():
                j -= 1
            sig = []
            while j >= 0 and lines[j].strip() and not lines[j].startswith("}"):
                sig.insert(0, lines[j])
                if lines[j] and lines[j][0] not in " \t#" and "(" in lines[j]:
                    break
                j -= 1
            sigtext = " ".join(s.strip() for s in sig)
            if "(" in sigtext and not sigtext.lstrip().startswith(
                    ("struct ", "union ", "enum ", "typedef", "#")) or (
                    "(" in sigtext and "*" in sigtext):
                names = SIG_NAME.findall(sigtext)
                if names:
                    name = names[0]
                    for cand in names:
                        if cand not in (
                                "if", "for", "while", "switch", "return", "sizeof",
                                "__maybe_unused", "static", "inline", "const"):
                            name = cand
                            break
                    # body: to the next line starting with }
                    k = i + 1
                    body = []
                    while k < n and not lines[k].startswith("}"):
                        body.append(lines[k])
                        k += 1
                    if name not in out:
                        out[name] = (i + 1, body)
                    i = k
        i += 1
    return out


def profile(body):
    prof = {}
    for cat, rx in CATS.items():
        hits = []
        for ln in body:
            hits.extend(rx.findall(ln))
        prof[cat] = len(hits)
    return prof


def guard_lines(body, cat):
    rx = CATS[cat]
    return [ln.strip() for ln in body if rx.search(ln)]


def in_scope(root, path):
    rel = path[len(root):].replace("\\", "/")
    if not rel.startswith("/"):
        rel = "/" + rel
    if any(s in rel for s in SKIP_DIR):
        return False
    if SKIP_FILE.search(os.path.basename(rel)):
        return False
    return True


def collect(root):
    """{relpath: {fn: (line, body)}} for in-scope .c files under root."""
    trees = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "tests")]
        for f in files:
            if not f.endswith(".c"):
                continue
            full = os.path.join(base, f)
            if not in_scope(root, full):
                continue
            rel = os.path.relpath(full, root).replace("\\", "/")
            fns = functions(full)
            if fns:
                trees[rel] = fns
    return trees


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    if len(args) < 2:
        print(__doc__)
        return 2
    old_root, new_root = args[0], args[1]
    show_all = "--all" in flags
    show_added = "--added" in flags
    minimum = 1
    cats = list(CATS)
    for f in flags:
        if f.startswith("--min"):
            minimum = int(f.split("=")[-1]) if "=" in f else 1
        if f.startswith("--cat="):
            cats = f.split("=", 1)[1].split(",")

    old = collect(old_root)
    new = collect(new_root)

    # index functions by name across the whole tree so a moved function still matches
    def flatten(tree):
        idx = {}
        for rel, fns in tree.items():
            for name, (line, body) in fns.items():
                idx.setdefault(name, (rel, line, body))
        return idx

    oldi, newi = flatten(old), flatten(new)
    common = sorted(set(oldi) & set(newi))

    drops = []
    adds = []
    for name in common:
        orel, oline, obody = oldi[name]
        nrel, nline, nbody = newi[name]
        op, np_ = profile(obody), profile(nbody)
        lost = {c: op[c] - np_[c] for c in cats if op[c] - np_[c] >= minimum}
        gained = {c: np_[c] - op[c] for c in cats if np_[c] - op[c] >= minimum}
        # An accessor-ified guard (`flags & KBASE_REG_X` -> `kbase_is_x(reg)`) moves
        # between categories, so a single category falling means nothing on its own.
        # Only call it HOT if the TOTAL over the hot categories fell too.
        hot_delta = sum(op[c] for c in HOT) - sum(np_[c] for c in HOT)
        # A lockdep_assert_held replaced by the function TAKING the lock is a
        # strengthening, not a loss - see FIXTURE neg_lockdep_internalised.
        internalised = ("lockdep" in lost and np_["lock"] > op["lock"])
        if lost:
            hot = sum(v for c, v in lost.items()
                      if c in HOT and not (c == "lockdep" and internalised))
            if hot_delta <= 0:
                hot = 0
            drops.append((hot, sum(lost.values()), name, nrel, nline, lost,
                          obody, nbody))
        if gained:
            hot = sum(v for c, v in gained.items() if c in HOT)
            adds.append((hot, sum(gained.values()), name, nrel, nline, gained))

    drops.sort(key=lambda t: (-t[0], -t[1], t[2]))
    adds.sort(key=lambda t: (-t[0], -t[1], t[2]))

    print("era_diff: %s -> %s" % (os.path.basename(old_root.rstrip("/")),
                                  os.path.basename(new_root.rstrip("/"))))
    print("  functions: %d old, %d new, %d matched by name" %
          (len(oldi), len(newi), len(common)))
    print("  removed entirely: %d   new entirely: %d" %
          (len(set(oldi) - set(newi)), len(set(newi) - set(oldi))))
    print()

    print("=== GUARDS LOST (candidate regressions) ===")
    shown = drops if show_all else [d for d in drops if d[0] > 0]
    for hot, tot, name, rel, line, lost, obody, nbody in shown:
        tag = "HOT" if hot else "   "
        print("%s %-52s %s:%d" % (tag, name, rel, line))
        print("      lost: " + ", ".join("%s-%d" % (c, v) for c, v in
                                         sorted(lost.items(), key=lambda kv: -kv[1])))
        for c in sorted(lost, key=lambda c: (c not in HOT, c)):
            o = guard_lines(obody, c)
            nn = guard_lines(nbody, c)
            gone = [x for x in o if x not in nn]
            for g in gone[:3]:
                print("        - [%s] %s" % (c, g[:150]))
    print("  (%d with a HOT drop, %d total)" % (len(shown), len(drops)))

    if show_added:
        print()
        print("=== GUARDS GAINED (where the vendor has been working) ===")
        for hot, tot, name, rel, line, gained in adds:
            if not hot and not show_all:
                continue
            print("    %-52s %s:%d  +%s" % (
                name, rel, line,
                ",".join("%s-%d" % (c, v) for c, v in
                         sorted(gained.items(), key=lambda kv: -kv[1]))))
        print("  (%d gained-guard functions)" % len(adds))

    print()
    print("%d candidate sites" % len(shown))
    return 0


if __name__ == "__main__":
    sys.exit(main())
