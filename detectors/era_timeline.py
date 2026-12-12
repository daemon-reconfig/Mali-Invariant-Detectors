#!/usr/bin/env python3
"""era_timeline.py - guard-count timeline per function across many releases.

era_diff.py compares two trees. This walks a whole sequence of releases and asks
the question that only a timeline can answer:

  PERMANENT  a guard appeared, then went away and never came back.
             The strongest shape: someone decided the check was needed, and a
             later refactor dropped it. An old scar, still open.
  VSHAPE     a guard went away and was restored later.
             Not a live bug, but it names the invariant maintainers keep
             breaking - and the release where it was open is shipping on devices.
  LATE       a guard only ever appeared in the newest release(s).
             Where the vendor is working right now.

Only the HOT categories are tracked (bound, isvalid, errexit, lockdep, statuschk)
and only files in the memory/MMU subsystem, because everything else is dominated
by power-management refactoring noise.

Usage:
  era_timeline.py LABEL=PATH LABEL=PATH ...     (in release order, oldest first)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from era_diff import functions, profile, guard_lines, HOT  # noqa: E402

# memory / MMU / region-lifetime surface only
KEEP = (
    "mali_kbase_mem.c", "mali_kbase_mem_linux.c", "mali_kbase_mem_pool.c",
    "mali_kbase_mem_migrate.c", "mali_kbase_reg_track.c", "mali_kbase_softjobs.c",
    "mmu/mali_kbase_mmu.c", "mali_kbase_mem_pool_group.c",
    "csf/mali_kbase_csf_tiler_heap.c", "csf/mali_kbase_csf_kcpu.c",
    "csf/mali_kbase_csf.c", "csf/mali_kbase_csf_tiler_heap_reclaim.c",
    "csf/mali_kbase_csf_mcu_shared_reg.c", "mali_kbase_gwt.c",
    "context/mali_kbase_context.c", "mali_kbase_ctx_sched.c",
)


def load(root):
    """{fn: (relpath, line, body)} for the kept files under root."""
    out = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "tests")]
        for f in files:
            if not f.endswith(".c"):
                continue
            full = os.path.join(base, f)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if not any(rel.endswith(k) for k in KEEP):
                continue
            for name, (line, body) in functions(full).items():
                if name not in out:
                    out[name] = (rel, line, body)
    return out


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    eras = []
    for a in sys.argv[1:]:
        label, _, path = a.partition("=")
        eras.append((label, load(path)))

    labels = [e[0] for e in eras]
    allfns = set()
    for _, t in eras:
        allfns |= set(t)

    permanent, vshape, late = [], [], []

    for fn in sorted(allfns):
        series = []          # (label, {cat: count}) or (label, None) if absent
        for label, tree in eras:
            if fn in tree:
                series.append((label, profile(tree[fn][2])))
            else:
                series.append((label, None))
        present = [(i, p) for i, (_, p) in enumerate(series) if p is not None]
        if len(present) < 2:
            continue

        # hot-total series, used to reject accessor-ification (a guard moving from
        # one category to another is not a loss)
        tot = [sum(p[c] for c in HOT) for _, p in present]
        locks = [p["lock"] for _, p in present]
        for cat in HOT:
            counts = [(i, p[cat]) for i, p in present]
            vals = [v for _, v in counts]
            mx = max(vals)
            if mx == 0:
                continue
            last = vals[-1]
            first_max = next(i for i, v in enumerate(vals) if v == mx)
            if cat == "lockdep" and locks[-1] > locks[0]:
                continue   # lock internalised into the function; not a loss
            if last < mx and first_max < len(vals) - 1 and tot[-1] < tot[first_max]:
                # dropped and not restored by the newest release, and the whole hot
                # budget fell with it - so the guard was not merely relocated
                drop_at = next(j for j in range(first_max + 1, len(vals))
                               if vals[j] < mx)
                permanent.append((mx - last, fn, cat, vals, counts, drop_at, present))
            elif last == mx and min(vals[:-1] or [mx]) < mx and vals[0] == mx:
                vshape.append((fn, cat, vals))
            elif vals[0] == 0 and last == mx and mx > 0 and all(
                    v == 0 for v in vals[:-1]):
                late.append((fn, cat, vals))

    rel_of = {}
    for _, tree in eras:
        for fn, (rel, line, _) in tree.items():
            rel_of[fn] = (rel, line)

    def labline(fn, vals, present):
        idx = {i: v for i, v in zip([p[0] for p in present], vals)}
        return " ".join("%s=%s" % (labels[i], idx.get(i, "-"))
                        for i in range(len(labels)))

    print("era_timeline over %d releases: %s" % (len(eras), " -> ".join(labels)))
    print("tracked functions in the memory/MMU surface: %d" % len(allfns))
    print()
    permanent.sort(key=lambda t: (-t[0], t[1]))
    print("=== PERMANENT guard loss (dropped, never restored) ===")
    for delta, fn, cat, vals, counts, drop_at, present in permanent:
        rel, line = rel_of.get(fn, ("?", 0))
        print("  -%d %-10s %-46s %s:%d" % (delta, cat, fn, rel, line))
        print("        %s" % labline(fn, vals, present))
        # show what the lines looked like at the max and now
        i_max = present[next(i for i, v in enumerate(vals) if v == max(vals))][0]
        i_now = present[-1][0]
        old_body = eras[i_max][1][fn][2]
        new_body = eras[i_now][1][fn][2]
        gone = [x for x in guard_lines(old_body, cat)
                if x not in guard_lines(new_body, cat)]
        for g in gone[:2]:
            print("        - %s" % g[:140])
    print("  (%d permanent losses)" % len(permanent))
    print()
    print("=== V-SHAPE (lost then restored - names the fragile invariant) ===")
    for fn, cat, vals in sorted(vshape):
        rel, line = rel_of.get(fn, ("?", 0))
        print("  %-10s %-46s %s  %s:%d" % (cat, fn, vals, rel, line))
    print("  (%d v-shapes)" % len(vshape))
    print()
    print("=== LATE (guard only in the newest release) ===")
    for fn, cat, vals in sorted(late):
        rel, line = rel_of.get(fn, ("?", 0))
        print("  %-10s %-46s %s  %s:%d" % (cat, fn, vals, rel, line))
    print("  (%d late additions)" % len(late))
    print()
    print("%d candidate sites" % len(permanent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
