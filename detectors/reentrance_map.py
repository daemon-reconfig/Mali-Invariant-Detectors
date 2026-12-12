#!/usr/bin/env python3
"""reentrance_map.py - map a driver by RE-ENTRANCE, not by calls.

Every map I built before this one has call edges. A call graph cannot see the
defect this tool is for, because the cycle does not stay inside the driver:

    kbase_mem_commit()
        down_read(&kbdev->csf.mmu_sync_sem)       <-- holds a device-wide lock
        kbase_alloc_phy_pages_helper()
            kbase_mem_pool_alloc_pages()
                alloc_pages(GFP_HIGHUSER, order)  <-- LEAVES the driver
                    __alloc_pages_direct_compact()      [kernel]
                        migrate_pages() ... move_to_new_folio()
                            kbase_page_migrate()  <-- RE-ENTERS the driver
                                down_read(&kbdev->csf.mmu_sync_sem)

The last edge closes a cycle on a lock, and no compiler, cscope or BFS over
`calls` contains either of the two edges that matter: the exit through
alloc_pages and the entry through movable_operations.  The orchestrator of the
cycle is a function that is not in the codebase at all.

So the graph here has three edge kinds:

  HOLDS    f --L--> site      f holds lock L at that line
  ESCAPES  f --E--> kernel    f calls a kernel service that can synchronously
                              invoke one of OUR registered callbacks
  ENTERS   kernel --> c       c is one of our callbacks, reachable from E

and a HAZARD is a closed cycle whose two ends take the same lock:

      f holds L  ->  f escapes via E  ->  E can invoke c  ->  c acquires L

If c acquires L with a trylock the cycle is GUARDED, and those rows are worth
as much as the hazards: they are the vendor's own admission that the cycle
exists.  kbase has exactly one of each on the same lock, in the same
subsystem, for the same kernel subsystem's two callbacks:

  GUARDED   kbase_mem_evictable_reclaim_scan_objects  down_read_trylock + bail
            "Can't shrink GPU memory when P.Mode entrance is in progress"
  HAZARD    kbasep_migrate_page_allocated_mapped      down_read, blocking

Usage:
  reentrance_map.py TREE [--hazards] [--guarded] [--orchestrators] [--locks]
                         [--fn NAME] [--selftest]

Honest limits, stated not hidden:
 - Lock intervals are TEXTUAL: a call site is "under L" when the nearest
   acquire of L above it has its nearest matching release below it.  kbase
   unlocks through `goto out_unlock`, so this is the only rule that survives
   the real code, and it OVER-approximates when an early return skips the
   site.  Over-approximation invents hazards, so every row is a candidate to
   be read, never a finding.  --selftest refuses to print if the known rows
   are missing or if a lock with no callback acquirer shows up as a hazard.
 - Which kernel service can invoke which callback is a TABLE, written from
   mm/page_alloc.c and mm/vmscan.c, not inferred.  It is the tool's premise.
 - A lock is identified by the last member of its expression, so
   `&kctx->reg_lock` and `&other->reg_lock` are the same lock here.  For a
   per-context lock that is deliberate: the hazard is that the callback takes
   the lock of a context it does not own a reference to.
"""

import argparse
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fn_map import build, find_entries, bfs, ENTRY_CLASSES  # noqa: E402

# ---------------------------------------------------------------- locks -----

# (regex, mode, composite) ; composite expands a wrapper into real locks
ACQ = [
    (re.compile(r"\bmutex_lock(?:_nested|_killable|_interruptible)?\s*\(([^;]*?)\)"), "block", None),
    (re.compile(r"\bmutex_trylock\s*\(([^;]*?)\)"), "try", None),
    (re.compile(r"\bdown_read\s*\(([^;]*?)\)"), "block", None),
    (re.compile(r"\bdown_write\s*\(([^;]*?)\)"), "block", None),
    (re.compile(r"\bdown_read_trylock\s*\(([^;]*?)\)"), "try", None),
    (re.compile(r"\bdown_write_trylock\s*\(([^;]*?)\)"), "try", None),
    (re.compile(r"\bspin_lock(?:_irqsave|_irq|_bh)?\s*\(([^;,]*?)[,)]"), "block", None),
    (re.compile(r"\bspin_trylock\w*\s*\(([^;,]*?)[,)]"), "try", None),
    (re.compile(r"\bkbase_gpu_vm_lock_with_pmode_sync\s*\(([^;]*?)\)"), "block",
     ["mmu_sync_sem", "reg_lock"]),
    (re.compile(r"\bkbase_gpu_vm_lock\s*\(([^;]*?)\)"), "block", ["reg_lock"]),
    (re.compile(r"\bkbase_mem_pool_lock\s*\(([^;]*?)\)"), "block", ["pool_lock"]),
    (re.compile(r"\bkbase_csf_scheduler_lock\s*\(([^;]*?)\)"), "block", ["scheduler_lock"]),
]
REL = [
    (re.compile(r"\bmutex_unlock\s*\(([^;]*?)\)"), None),
    (re.compile(r"\bup_read\s*\(([^;]*?)\)"), None),
    (re.compile(r"\bup_write\s*\(([^;]*?)\)"), None),
    (re.compile(r"\bspin_unlock(?:_irqrestore|_irq|_bh)?\s*\(([^;,]*?)[,)]"), None),
    (re.compile(r"\bkbase_gpu_vm_unlock_with_pmode_sync\s*\(([^;]*?)\)"),
     ["mmu_sync_sem", "reg_lock"]),
    (re.compile(r"\bkbase_gpu_vm_unlock\s*\(([^;]*?)\)"), ["reg_lock"]),
    (re.compile(r"\bkbase_mem_pool_unlock\s*\(([^;]*?)\)"), ["pool_lock"]),
    (re.compile(r"\bkbase_csf_scheduler_unlock\s*\(([^;]*?)\)"), ["scheduler_lock"]),
]


def lock_name(expr):
    """`&kctx->kbdev->csf.mmu_sync_sem` -> `mmu_sync_sem`."""
    e = expr.strip().lstrip("&").strip()
    e = re.sub(r"\[[^\]]*\]", "", e)
    for sep in ("->", "."):
        if sep in e:
            e = e.rsplit(sep, 1)[1]
    e = e.strip().split(",")[0].strip()
    return e if re.fullmatch(r"[A-Za-z_]\w*", e or "") else None


def lock_events(text):
    """[(lineno, 'acq'|'rel', lockname, mode)] in body order."""
    out = []
    for i, line in enumerate(text.split("\n")):
        for rx, mode, comp in ACQ:
            for m in rx.finditer(line):
                names = comp if comp else [lock_name(m.group(1))]
                for n in names:
                    if n:
                        out.append((i, "acq", n, mode))
        for rx, comp in REL:
            for m in rx.finditer(line):
                names = comp if comp else [lock_name(m.group(1))]
                for n in names:
                    if n:
                        out.append((i, "rel", n, None))
    return out


def held_at(events, line):
    """Locks textually enclosing `line`: nearest acquire above has its nearest
    matching release below.  See the limits note in the docstring."""
    held = {}
    for (ln, kind, name, mode) in events:
        if ln >= line:
            continue
        if kind == "acq":
            held[name] = mode
        else:
            held.pop(name, None)
    out = {}
    for name, mode in held.items():
        if any(ln > line and kind == "rel" and n == name
               for (ln, kind, n, _m) in events):
            out[name] = mode
    return out


# ------------------------------------------------------------- escapes ------
# What a kernel service can synchronously call back INTO us.  Written from
# mm/page_alloc.c (__alloc_pages_slowpath -> __alloc_pages_direct_compact and
# -> __alloc_pages_direct_reclaim) and mm/vmscan.c (shrink_slab).
ESCAPES = {
    "alloc": dict(
        rx=re.compile(
            r"\b(alloc_pages\w*|__alloc_pages\w*|kmalloc\w*|kzalloc|kcalloc|"
            r"vmalloc|vzalloc|kvmalloc\w*|kvzalloc|kmem_cache_alloc\w*|"
            r"dma_alloc_\w+|mgm_alloc_page|kbase_mem_pool_alloc\w*|"
            r"kbase_mem_pool_grow|kbase_alloc_phy_pages\w*|"
            r"kbase_mem_alloc_page)\s*\("),
        invokes=("shrink", "migrate"),
        why="direct reclaim calls every registered shrinker; direct compaction "
            "calls every __PageMovable migrate op"),
    "usercopy": dict(
        rx=re.compile(r"\b(copy_from_user|copy_to_user|get_user|put_user)\s*\("),
        invokes=("vm",),
        why="a user fault can run our vm_operations fault handler"),
}


# NOT escapes, even though the name matches above.  Established by READING
# the target, which is the only way: kbase_mem_pool_alloc_pages_locked() and
# kbase_alloc_phy_pages_helper_locked() run WITH pool_lock held and therefore
# never reach the page allocator - they return -ENOMEM when the pool is short
# (mali_kbase_mem_pool.c:871) and otherwise only hand out pages the pool
# already has.  Before this exclusion the tool reported four pool_lock
# hazards through page_fault_try_alloc, every one of them impossible.
NOT_ESCAPE = re.compile(r'_locked$|_nolock$')


def callback_locks(fns, start, maxdepth=4):
    """{lock: mode} acquired by `start` or anything it reaches."""
    acquired = {}
    seen = {start}
    frontier = [(start, 0)]
    sites = {}
    while frontier:
        fn, d = frontier.pop()
        info = fns.get(fn)
        if not info:
            continue
        for (ln, kind, name, mode) in lock_events(info["text"]):
            if kind != "acq":
                continue
            # a blocking acquire anywhere beats a trylock elsewhere
            if acquired.get(name) != "block":
                acquired[name] = mode
                sites[name] = (fn, info["file"], info["line"] + ln, mode)
            elif mode == "block":
                sites[name] = (fn, info["file"], info["line"] + ln, mode)
        if d >= maxdepth:
            continue
        for c in info["calls"]:
            if c not in seen:
                seen.add(c)
                frontier.append((c, d + 1))
    return acquired, sites


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tree")
    ap.add_argument("--hazards", action="store_true")
    ap.add_argument("--guarded", action="store_true")
    ap.add_argument("--orchestrators", action="store_true")
    ap.add_argument("--locks", action="store_true")
    ap.add_argument("--fn")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()

    fns, callers, raws, headers, n_ind, ind_rows = build(a.tree)
    ent = find_entries(fns, raws)
    bfs(fns, ent)

    # --- 1. every callback of ours, and the locks it takes -----------------
    cb = {}       # class -> {fn: ({lock: mode}, sites)}
    for cls in ("shrink", "migrate", "vm"):
        cb[cls] = {}
        for fn in ent.get(cls, {}):
            cb[cls][fn] = callback_locks(fns, fn)

    # --- 2. every hold-across-escape in the driver -------------------------
    hazards = []   # (lock, holder, file:line, escape kind, callsite, cb, cbsite)
    guarded = []
    for name, info in fns.items():
        if info["scope"] != "core":
            continue
        ev = lock_events(info["text"])
        if not ev:
            continue
        body = info["text"].split("\n")
        for ekind, spec in ESCAPES.items():
            for i, line in enumerate(body):
                m = spec["rx"].search(line)
                if not m or NOT_ESCAPE.search(m.group(1)):
                    continue
                held = held_at(ev, i)
                if not held:
                    continue
                for lock, hmode in held.items():
                    for cls in spec["invokes"]:
                        for cfn, (acq, sites) in cb.get(cls, {}).items():
                            if lock not in acq:
                                continue
                            row = (lock, name, "%s:%d" % (info["file"], info["line"] + i),
                                   ekind, line.strip()[:72], cls, cfn,
                                   "%s:%d" % (sites[lock][1], sites[lock][2]),
                                   acq[lock], hmode)
                            (guarded if acq[lock] == "try" else hazards).append(row)

    # --- 3. the orchestrator: which kernel service closes the most cycles --
    orch = defaultdict(set)
    for r in hazards:
        orch[r[3]].add((r[0], r[1], r[6]))
    # rank the HOLDERS, not the call text: the question a hunter asks is
    # "which unprivileged entry point gives me the widest window", and the
    # answer is the function that holds the most locks across an escape.
    inner = defaultdict(set)
    for r in hazards:
        inner[r[1]].add((r[0], r[3], r[6]))

    if a.selftest:
        ok = True

        def chk(cond, msg):
            nonlocal ok
            print(("  ok   " if cond else "  FAIL ") + msg)
            if not cond:
                ok = False

        print("reentrance_map selftest")
        sh = cb["shrink"]
        mg = cb["migrate"]
        chk(any("mmu_sync_sem" in acq and acq["mmu_sync_sem"] == "try"
                for acq, _s in sh.values()),
            "a shrinker callback takes mmu_sync_sem with a TRYLOCK")
        chk(any("mmu_sync_sem" in acq and acq["mmu_sync_sem"] == "block"
                for acq, _s in mg.values()),
            "a migrate callback takes mmu_sync_sem BLOCKING")
        chk(any("reg_lock" in acq and acq["reg_lock"] == "block"
                for acq, _s in mg.values()),
            "a migrate callback takes reg_lock BLOCKING")
        chk(any(r[1] == "kbase_mem_commit" and r[0] == "mmu_sync_sem"
                for r in hazards),
            "kbase_mem_commit holds mmu_sync_sem across an allocation escape")
        chk(any(r[0] == "reg_lock" for r in hazards),
            "reg_lock appears as a hazard lock")
        # must-NOT: a lock no callback acquires can never be a hazard
        cbl = set()
        for cls in cb:
            for acq, _s in cb[cls].values():
                cbl |= set(acq)
        chk(all(r[0] in cbl for r in hazards),
            "every hazard lock is actually acquired by a callback (no invented cycles)")
        chk(len(hazards) < 4000, "hazard count is reviewable (<4000)")
        # must-NOTs. A gate of only positive facts passes an inflated graph.
        chk(not any(r[1] == "page_fault_try_alloc" for r in hazards),
            "page_fault_try_alloc is NOT a hazard source: the _locked pool "
            "allocator cannot reach the page allocator")
        chk(not any(r[3] == "unmap" for r in hazards + guarded),
            "unmap_mapping_range is not treated as a callback escape")
        chk(any(r[0] == "mmu_sync_sem" and r[6] == "kbase_page_migrate"
                and r[3] == "alloc" for r in hazards),
            "the MEASURED cycle is present: mmu_sync_sem / kbase_page_migrate "
            "/ allocation escape")
        print("SELFTEST", "PASS" if ok else "FAIL")
        if not ok:
            sys.exit(1)

    print("\n== callbacks of ours, and the locks they take ==")
    for cls in ("migrate", "shrink", "vm"):
        for fn, (acq, sites) in sorted(cb[cls].items()):
            if not acq:
                continue
            print("  [%s] %s" % (cls, fn))
            for lock, mode in sorted(acq.items()):
                s = sites[lock]
                print("        %-18s %-5s  via %s  %s:%d" %
                      (lock, mode.upper(), s[0], s[1], s[2]))

    if a.orchestrators or a.all:
        print("\n== ORCHESTRATORS: the service each cycle passes through ==")
        for k, v in sorted(orch.items(), key=lambda kv: -len(kv[1])):
            print("  escape %-10s closes %4d distinct cycles   (%s)" %
                  (k, len(v), ESCAPES[k]["why"]))
        print("\n  holders ranked by how many cycles they open:")
        for k, v in sorted(inner.items(), key=lambda kv: -len(kv[1]))[:12]:
            print("    %-44s %2d cycles  %s" %
                  (k, len(v), fns[k]["file"] + ":" + str(fns[k]["line"])
                   if k in fns else ""))

    if a.guarded or a.all:
        print("\n== GUARDED cycles (the vendor's own mitigation) ==")
        seen = set()
        for r in sorted(set(guarded)):
            k = (r[0], r[6])
            if k in seen:
                continue
            seen.add(k)
            print("  %-16s callback %s TRYLOCKS it  (%s)" % (r[0], r[6], r[7]))
            print("        held across %s by e.g. %s at %s" % (r[3], r[1], r[2]))

    if a.hazards or a.all:
        print("\n== HAZARD cycles, grouped by (lock, callback) ==")
        g = defaultdict(list)
        for r in hazards:
            g[(r[0], r[6], r[7])].append(r)
        for (lock, cfn, csite), rows in sorted(g.items(), key=lambda kv: -len(kv[1])):
            print("\n  LOCK %s   callback %s acquires it BLOCKING at %s" %
                  (lock, cfn, csite))
            print("  held across an escape by %d sites; the ones that allocate:" % len(rows))
            shown = 0
            for r in sorted(rows, key=lambda r: r[2]):
                if r[3] != "alloc":
                    continue
                print("     %-52s %s" % (r[1], r[2]))
                print("        %s" % r[4])
                shown += 1
                if shown >= 12:
                    print("     ... %d more" % (len([x for x in rows if x[3] == 'alloc']) - shown))
                    break

    if a.locks or a.all:
        print("\n== locks that cross the driver/kernel boundary at all ==")
        per = defaultdict(set)
        for r in hazards + guarded:
            per[r[0]].add(r[6])
        for lock, cbs in sorted(per.items(), key=lambda kv: -len(kv[1])):
            print("  %-18s acquired by %d of our callbacks: %s" %
                  (lock, len(cbs), ", ".join(sorted(cbs))))

    if a.fn:
        info = fns.get(a.fn)
        if not info:
            print("no such function")
            return
        print("\n== %s  (%s:%d) ==" % (a.fn, info["file"], info["line"]))
        for (ln, kind, name, mode) in lock_events(info["text"]):
            print("   %5d  %-3s %-18s %s" % (info["line"] + ln, kind, name, mode or ""))

    print("\nsummary: %d hazard rows, %d guarded rows, %d callbacks with locks" %
          (len(hazards), len(guarded),
           sum(1 for cls in cb for f, (acq, _s) in cb[cls].items() if acq)))


if __name__ == "__main__":
    main()
