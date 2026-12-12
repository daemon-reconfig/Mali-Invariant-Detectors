#!/usr/bin/env python3
"""status_lock_coverage.py - per-STATEMENT lock coverage for the page-metadata
status byte.

WHY THIS EXISTS
---------------
`page_md->status` is a single u8 carrying THREE logically independent fields:

    PAGE_STATUS   (bits 0-5)  the union discriminant
    PAGE_MOVABLE  (a flag)
    PAGE_ISOLATE  (a flag)

Every writer goes through a full-byte read-modify-write macro:

    #define PAGE_STATUS_SET(status, value) \
            ((status & ~PAGE_STATUS_MASK) | (value & PAGE_STATUS_MASK))

so a writer that only means to touch MOVABLE still reads and rewrites the
STATUS bits, and vice versa. Two *different* locks are each individually
correct for part of this byte:

    page_md->migrate_lock   - guards the union discriminant + payload
    the struct page lock    - guards the movable/isolate flags (folio ops)

Neither realm is wrong on its own, which is exactly why the problem hides.

This matters for memory safety in r56p0, not just correctness, because
`kbase_free_pages_worker()` frees the metadata object itself --

    kmem_cache_free(kbdev->page_metadata_slab, page_md);
    set_page_private(p, 0);

-- under `lock_page(p)` ALONE, while every `migrate_lock` holder reaches the
same object as

    page_md = kbase_page_private(phys_page);   /* null-checked... */
    spin_lock(&page_md->migrate_lock);         /* ...then used */

None of `kbase_mmu_progress_migration_on_insert()`,
`kbase_mmu_progress_migration_on_teardown()` or
`kbase_set_phy_alloc_page_status()` takes the page lock. So the two realms share
NO common lock, and the null check is a TOCTOU: whether this is exploitable
reduces to whether a page can be queued on `mem_migrate->free_pages_list` while
still reachable by a `migrate_lock` writer.

WHY PER-STATEMENT, NOT PER-FUNCTION
-----------------------------------
v1 of this script asked "does the enclosing function mention migrate_lock?".
That is the wrong resolution and it produced a WRONG ANSWER. It scored
`mali_kbase_mem_migrate.c:691` as covered:

    spin_unlock(&page_md->migrate_lock);        <-- released here
    if (status_mem_pool || ...) {
            kbase_clear_page_movable(p);
            page_md->status = PAGE_MOVABLE_CLEAR(page_md->status);   <-- NO lock

The write is after the unlock, in a function that does hold the lock earlier.
Function-granularity lock analysis cannot see that, so v1 reported 1 unlocked
site when there are more. This version walks each function linearly and tracks
the lock depth at the point of each write.

The linear walk is an APPROXIMATION: a lock taken in one branch and released in
another will be miscounted. Output is therefore a triage list to verify by
hand, not a verdict - every reported site should be read before it is believed.

Usage:
    python3 -I status_lock_coverage.py <driver-root>
"""
import os
import re
import sys

STATUS_WRITE = re.compile(r"->status\s*(?:=|\|=|&=|\^=)[^=]")
FUNC_START = re.compile(r"^[A-Za-z_][A-Za-z0-9_ \t*]*\([^;]*$")

MIG_LOCK = re.compile(r"spin_lock(?:_irqsave|_bh)?\s*\([^)]*migrate_lock")
MIG_UNLOCK = re.compile(r"spin_unlock(?:_irqrestore|_bh)?\s*\([^)]*migrate_lock")
PAGE_LOCK = re.compile(r"\b(?:lock_page|trylock_page|folio_lock|__folio_lock)\s*\(")
PAGE_UNLOCK = re.compile(r"\b(?:unlock_page|folio_unlock)\s*\(")
# a function may document that a lock is held by its caller
ASSERT_MIG = re.compile(r"lockdep_assert_held\s*\([^)]*migrate_lock")
ASSERT_PAGE = re.compile(r"\bPageLocked\b|lockdep_assert_held\s*\([^)]*page")

# Functions the KERNEL calls with the page lock already held, so the lock is
# never visible in their bodies. These are the movable-page operations
# (isolate / migrate / putback) plus the PGD-page migration they drive.
# Without this list the detector reports them as unlocked, which is wrong and
# was its answer on the first per-statement run: 10 "NOLOCK" writes, 9 of
# which are simply page-lock-realm writes in a_ops callbacks.
CALLER_HOLDS_PAGE_LOCK = (
    "kbase_page_isolate",
    "kbase_page_migrate",
    "kbase_page_putback",
    "kbase_mmu_migrate_pgd_page",
    "kbase_mmu_migrate_data_page",
)

FIELD = [
    (re.compile(r"PAGE_STATUS_SET"), "STATUS"),
    (re.compile(r"PAGE_MOVABLE_(SET|CLEAR)"), "MOVABLE"),
    (re.compile(r"PAGE_ISOLATE_SET"), "ISOLATE"),
]


def functions(lines):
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


def scan(path, root):
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError:
        return []
    rows = []
    for fs, fe in functions(lines):
        body = lines[fs:fe + 1]
        head = "\n".join(body)
        # a lock the caller is documented to hold counts as held throughout
        mig = 1 if ASSERT_MIG.search(head) else 0
        pg = 1 if ASSERT_PAGE.search(head) else 0
        if any(("%s(" % f) in body[0] for f in CALLER_HOLDS_PAGE_LOCK):
            pg = 1
        for off, ln in enumerate(body):
            # lock state BEFORE this line takes effect for a write on it
            if STATUS_WRITE.search(ln):
                realm = ("BOTH" if mig > 0 and pg > 0 else
                         "MIGRATE" if mig > 0 else
                         "PAGELOCK" if pg > 0 else "NOLOCK")
                field = "?"
                for pat, name in FIELD:
                    if pat.search(ln):
                        field = name
                        break
                rows.append((realm, field, os.path.relpath(path, root),
                             fs + off + 1, lines[fs].strip()[:62], ln.strip()[:62]))
            mig += len(MIG_LOCK.findall(ln)) - len(MIG_UNLOCK.findall(ln))
            pg += len(PAGE_LOCK.findall(ln)) - len(PAGE_UNLOCK.findall(ln))
            mig = max(mig, 0)
            pg = max(pg, 0)
    return rows


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    root = sys.argv[1]
    rows = []
    for dirpath, _d, names in os.walk(root):
        if os.sep + "tests" in dirpath:
            continue
        for nm in names:
            if nm.endswith((".c", ".h")):
                rows += scan(os.path.join(dirpath, nm), root)

    # only the genuine page-metadata writers; "?" is some other struct's ->status
    real = [r for r in rows if r[1] != "?"]
    rows.sort()
    print("page_md->status writers (genuine): %d   [other ->status: %d]"
          % (len(real), len(rows) - len(real)))
    print("=" * 78)
    print("UNLOCKED WRITES -- verify each by hand before believing it")
    print("-" * 78)
    for realm, field, rel, line, fn, stmt in sorted(real):
        if realm != "NOLOCK":
            continue
        print("NOLOCK  %-8s %s:%d" % (field, rel, line))
        print("        in   %s" % fn)
        print("        stmt %s" % stmt)
    print("-" * 78)
    tally = {}
    for realm, field, _r, _l, _f, _s in real:
        tally[(realm, field)] = tally.get((realm, field), 0) + 1
    print("realm x field:")
    for k in sorted(tally):
        print("  %-9s %-8s %d" % (k[0], k[1], tally[k]))
    nolock = sum(v for k, v in tally.items() if k[0] == "NOLOCK")
    print("-" * 78)
    print("%d write(s) with NO lock held at the statement." % nolock)
    print("Each is a full-byte RMW on a byte another realm also RMWs, and the")
    print("object itself is kmem_cache_free()d by kbase_free_pages_worker().")
    return 0


if __name__ == "__main__":
    sys.exit(main())
