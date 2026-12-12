#!/usr/bin/env python3
"""latch_without_pin.py - the LIFETIME arm of path-attached validation.

Motivating defect (found by hand, then fixed by the vendor, then this
detector written to re-derive it):

    r52p0  mali_kbase_mem_migrate.c  kbasep_migrate_page_allocated_mapped()
        kctx = page_md->data.mapped.mmut->kctx;      <-- latch, no lock, no pin
        ...
        down_read(&kctx->kbdev->csf.mmu_sync_sem);   <-- sleep while holding it

    r56p0  same function, Arm's fix
        spin_lock(&page_md->migrate_lock);
        filp = page_md->data.mapped.mmut->kctx->filp;
        if (file_count(filp) <= 0)                   <-- liveness check
                goto early_exit;
        get_file(filp);                              <-- PIN
        spin_unlock(&page_md->migrate_lock);

Nothing refcounts a `struct kbase_context`. Its lifetime is the lifetime of
the file descriptor that created it. So any code that reaches a context (or a
queue, group, or MMU table, which are equally unrefcounted) through a
structure the fd does NOT own -- page metadata, a device-global list, a
scheduler slot, a work item -- is holding a pointer whose target can be freed
underneath it. If it then SLEEPS, the window is unbounded.

WHY A SEPARATE DETECTOR
-----------------------
The other five probes look for a missing *check*. This one looks for a missing
*pin*, which is a different failure: the code may check everything it knows how
to check and still be wrong, because the object it validated stopped existing
afterwards. On r56p0 the other five report 0 hits while `file_count()` appears
exactly ONCE in 170k lines and `get_file()` three times -- i.e. the vendor
closed the reported instance, not the shape. That gap is what this scans for.

WHAT COUNTS AS SAFE
-------------------
A latch is safe if the enclosing function does any of:

  PIN       get_file / kref_get / *_alloc_get / kbase_fence_get, or an
            atomic_inc/atomic_dec on a counter belonging to the latched
            object. The counter IS the pin: `queue->pending_kick` is what
            lets delete_queue() wait for the kthread before vfree().
  LOCKED    holds a lock that the free path also takes, so the free cannot
            proceed concurrently (migrate_lock, kcpu_queues.lock, csf.lock,
            reg_lock, scheduler->lock, hwaccess_lock, jit_lock).
  LIVENESS  performs an explicit liveness test (file_count, *_is_live).

A latch is reported only if it has NONE of those AND the function sleeps
afterwards. A latch with no sleep is a much narrower window and is counted
but not reported, so the output stays triageable.

Usage:
    python3 -I latch_without_pin.py <driver-root> [<root> ...]
"""
import os
import re
import sys

# objects with no refcount of their own: their lifetime belongs to something else
UNREFCOUNTED = (
    "kbase_context",
    "kbase_queue_group",
    "kbase_kcpu_command_queue",
    "kbase_queue",
    "kbase_mmu_table",
    "kbase_va_region",
)

# a declaration/assignment that takes a pointer to one of those
DECL = re.compile(
    r"^\s*(?:struct\s+(%s)\s*\*(?:\s*const)?\s*|)"
    r"([A-Za-z_]\w*)\s*=\s*(.+);\s*$" % "|".join(UNREFCOUNTED))

# sources NOT owned by the calling fd -- reaching the object sideways
SIDEWAYS = [
    (re.compile(r"page_md\s*->|->\s*data\.(mapped|pt_mapped)\b"), "page_metadata"),
    (re.compile(r"\bmmut\s*->\s*kctx\b"), "mmu_table_backref"),
    (re.compile(r"\blist_first_entry\b|\blist_entry\b|\blist_next_entry\b"), "global_list_pop"),
    (re.compile(r"\bcontainer_of\b"), "container_of"),
    (re.compile(r"\bas_to_kctx\s*\["), "address_space_slot"),
    (re.compile(r"\bcsg_slots\s*\[|\bresident_group\b"), "csg_slot"),
    (re.compile(r"\bscheduler\s*->|\btop_kctx\b|\btop_grp\b"), "scheduler_global"),
    (re.compile(r"\bkbdev\s*->.*\["), "device_global_array"),
]

# The fd-owned path: the SAFE way in, never reported. Deliberately narrow.
# A `->kctx;` alternative was tried here and removed: `mmut->kctx` and
# `group->kctx` are exactly the SIDEWAYS sources this detector exists to find,
# so excluding them suppressed the motivating defect. Caught by the positive
# fixture before this probe was ever pointed at real source.
FD_OWNED = re.compile(r"private_data|\bfilp\s*->|\bfile\s*->")

PIN = re.compile(
    r"\bget_file\s*\(|\bkref_get\b|\w+_alloc_get\s*\(|\bkbase_fence_get\s*\(|"
    r"\bkbase_mem_phy_alloc_get\s*\(|\bget_task_struct\s*\(")
PIN_ATOMIC = re.compile(r"\batomic_(?:inc|dec|inc_return|dec_return|add|cmpxchg)\s*\(\s*&\s*%s\s*->")
LOCKED = re.compile(
    r"migrate_lock|kcpu_queues\.lock|csf\.lock|reg_lock|jit_lock|"
    r"scheduler\s*->\s*lock|hwaccess_lock|&\s*kctx\s*->\s*(?:csf\.)?lock|"
    r"lockdep_assert_held|"
    # Added after triaging the first r56p0 run: these are the locks the
    # corresponding free paths also take, so a latch under them is pinned
    # by exclusion. event_mutex covers kbase_event_dequeue(), jit_evict_lock
    # covers kbase_jit_term(), and kbase_gpu_vm_lock IS the region lock --
    # missing it made the MMU fault handlers and the tiler-heap init path
    # look unprotected when they are the best-locked code in the driver.
    r"event_mutex|jit_evict_lock|kbase_gpu_vm_lock")

# A work_struct or timer latched via container_of is pinned by the canonical
# teardown primitives, which the FREE path calls -- cancel_work_sync() and
# del_timer_sync() both wait for an in-flight handler. That is why
# kcpu_queue_process_worker() is safe: delete_queue() calls
# cancel_work_sync(&queue->work) before vfree(queue).
TEARDOWN_PINNED = re.compile(r"\bcontainer_of\s*\(\s*(?:data|work|timer)\b")
LIVENESS = re.compile(r"\bfile_count\s*\(|_is_live\s*\(|\bkbase_ctx_flag\s*\(")

# anything that can sleep or otherwise hand the CPU away after the latch
SLEEPS = re.compile(
    r"\bmutex_lock\b|\bdown_read\b|\bdown_write\b|\bwait_event\b|"
    r"\busleep_range\b|\bmsleep\b|\bschedule\b|\bflush_work\b|"
    r"\bcancel_work_sync\b|\bsynchronize_rcu\b|\bdma_map_page\b|"
    r"\bGFP_KERNEL\b|\brt_mutex_lock\b|\bwait_for_completion\b")

FUNC_START = re.compile(r"^[A-Za-z_][A-Za-z0-9_ \t*]*\([^;]*$")


def functions(lines):
    """Yield (start, end) for every column-0 function definition."""
    i, n = 0, len(lines)
    while i < n:
        if FUNC_START.match(lines[i]):
            j, depth, opened = i, 0, False
            while j < n and j < i + 900:
                depth += lines[j].count("{") - lines[j].count("}")
                if "{" in lines[j]:
                    opened = True
                if opened and depth <= 0:
                    yield i, j
                    break
                j += 1
            i = max(j + 1, i + 1)
        else:
            i += 1


def scan(path):
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError:
        return [], 0
    out, nosleep = [], 0
    for fs, fe in functions(lines):
        body = lines[fs:fe + 1]
        joined = "\n".join(body)
        # Match on LOGICAL statements, not physical lines. A latch like
        #     kcpuq = list_first_entry(&scheduler->kcpuq_work_queues,
        #                              struct kbase_kcpu_command_queue,
        #                              high_prio_work);
        # is one statement over three lines, and that is how kbase actually
        # spells it. Matching physical lines made the probe blind to its own
        # positive fixture, so every wrapped acquisition in the real tree
        # would have been missed too.
        stmts, buf, start = [], "", 0
        for off, raw in enumerate(body):
            t = raw.strip()
            if not buf:
                start = off
            buf = (buf + " " + t).strip() if buf else t
            if t.endswith((";", "{", "}", ":")) or t.startswith("#") or not t:
                stmts.append((start, buf))
                buf = ""
        if buf:
            stmts.append((start, buf))

        for off, ln in stmts:
            m = DECL.match(ln)
            if not m:
                continue
            rhs = m.group(3)
            var = m.group(2)
            if FD_OWNED.search(rhs):
                continue
            # must be a sideways source, and must look like a pointer walk
            kind = None
            for pat, name in SIDEWAYS:
                if pat.search(rhs):
                    kind = name
                    break
            if kind is None:
                continue
            # Obvious non-pointers: a status code is never a latched object.
            if m.group(2) in ("err", "ret", "status", "rc", "ret_val", "error"):
                continue
            if not m.group(1):
                # No declared type, so the RHS itself must BE the latch: a pure
                # pointer walk, or one of the list/container accessors.
                #
                # The first r56p0 run reported
                #     err = kbase_mem_pool_grow(&kbdev->mem_pools.small[
                #                               mmut->group_id], ...);
                # an int-returning call whose ARGUMENTS merely mention mmut.
                # Requiring the latch to be the value, not a mention, removes
                # that whole false-positive family.
                rs = rhs.strip()
                pure = re.match(r"^[A-Za-z_][\w]*(?:\s*(?:->|\.)\s*[\w]+|\s*\[[^\]]*\])+$", rs)
                accessor = re.match(
                    r"^(?:list_first_entry(?:_or_null)?|list_entry|"
                    r"list_next_entry|container_of)\s*\(", rs)
                if not (pure or accessor):
                    continue
                # For an accessor, the CONTAINER type is the thing being
                # latched, and it must be one of the unrefcounted objects.
                # Without this,
                #     kbdev = container_of(faulting_as, struct kbase_device,
                #                          as[as_no]);
                # was reported -- a kbase_device, which lives as long as the
                # loaded module and cannot be the subject of this defect.
                if accessor:
                    ct = re.search(r",\s*struct\s+(\w+)", rs)
                    if not ct or ct.group(1) not in UNREFCOUNTED:
                        continue

            after = "\n".join(body[off + 1:])
            pinned = bool(PIN.search(joined)) or bool(
                re.search(PIN_ATOMIC.pattern % re.escape(var), joined))
            locked = bool(LOCKED.search(joined))
            live = bool(LIVENESS.search(joined))
            teardown = bool(TEARDOWN_PINNED.search(ln))
            if pinned or locked or live or teardown:
                continue
            if not SLEEPS.search(after):
                nosleep += 1
                continue
            sig = lines[fs].strip()[:70]
            sleeper = next((s.strip()[:58] for s in body[off + 1:]
                            if SLEEPS.search(s)), "?")
            out.append((path, fs + off + 1, var, kind, sig, ln.strip()[:74], sleeper))
    return out, nosleep


def main(roots):
    hits, nosleep, scanned = [], 0, 0
    for root in roots:
        for dirpath, _d, files in os.walk(root):
            if os.sep + "tests" in dirpath:
                continue
            for fn in files:
                if not fn.endswith(".c"):
                    continue
                scanned += 1
                h, ns = scan(os.path.join(dirpath, fn))
                hits += h
                nosleep += ns

    print("latch_without_pin: scanned %d files" % scanned)
    print("=" * 72)
    print("== CANDIDATES: unrefcounted object latched sideways, then slept on ==")
    for path, line, var, kind, sig, latch, sleeper in hits:
        print("UNPINNED_LATCH  %s:%d" % (path, line))
        print("      in      : %s" % sig)
        print("      latch   : %s" % latch)
        print("      source  : %s (not owned by the calling fd)" % kind)
        print("      var     : %s" % var)
        print("      sleeps  : %s" % sleeper)
        print("      triage  : can the owner of %s be freed during that sleep?" % var)
        print("")
    print("-" * 72)
    print("%d candidate site(s); %d sideways latch(es) with no following sleep "
          "(narrower window, not reported)" % (len(hits), nosleep))
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1:]))
