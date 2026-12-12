# A defect the vendor independently fixed

The strongest claim this repo can make, and it is checkable by a third party in
about ten minutes with two public downloads. **No CVE is claimed** -- see the last
section for why.

## What the detector flagged, in r52p0

`detectors/census_migrate_union.py` on Mali `kbase` r52p0 (the build tree's
`Kbuild` reports `r52p0-00eac0`).

Mali's page-migration path reads `page_md->status` -- the **discriminant** of a
five-armed union -- under `spin_lock(&page_md->migrate_lock)`. It then calls into
handlers that re-derive the **owner** from `page_md->data.<arm>` with:

- no `migrate_lock` held at the point of the union read, and
- no refcount taken on the owner that is recovered from it.

The owner is reachable from a user context that can be freed concurrently, so the
second omission is the one that bites: a latched pointer with no pin.

## What Arm shipped in r56p0

Counted directly in `mem_migrate.c` across the two official tarballs:

| property | r52p0 | r56p0 |
|---|---|---|
| `spin_lock(&page_md->migrate_lock)` occurrences | 2 | **8** |
| `get_file()` refcount on the owner | 0 | **1** |

Specifically:

1. `kbasep_migrate_page_allocated_mapped` takes `migrate_lock` **first**, reads
   only what it needs under it, and takes **`get_file(filp)`** -- a refcount on the
   owning file. The context is freed from that file's release path, so the refcount
   is what makes the latched pointer safe. r52p0 had neither.
2. `kbasep_migrate_page_pt_mapped` performs its union read **under `migrate_lock`**
   (r56p0 `mem_migrate.c` lines 4218-4238, the read at 4235). In r52p0 that read
   was unlocked.

The fix is *lock the union read, and refcount the owner* -- which is what the
detector pointed at, arrived at independently by the vendor.

Worth noting for anyone studying the history: r44p1 and r48p0 load the union as
the function prologue, i.e. Arm had moved the lock around this code before without
covering the read below it.

## Reproducing it

1. Download the **r52p0** and **r56p0** releases of the Mali 5th Gen GPU
   Architecture driver from `developer.arm.com` (search "Mali 5th Gen GPU
   Architecture"; the r56p0 artifact is `VX504X08X-SW-99002-r56p0-19eac0.tar`).
   Confirm the release in each tree's `Kbuild`, not from the directory name.
2. Run the detector on the r52p0 midgard tree:
   `python3 detectors/census_migrate_union.py <r52p0>/drivers/gpu/arm/midgard`
3. Compare `mem_migrate.c` between the two trees, and count as in the table above.

Step 1 matters. An earlier version of this work audited a tree that was four
releases stale without pinning the release string, which is how a defect that was
already fixed upstream stayed "open" in the notes for weeks.

## Why no CVE is claimed

r52p0 falls inside the affected range `r50p0-r54p3, r55p0` of the **ten CVEs in
Arm security bulletin 111552** (8 September 2026), all fixed in r56p0. Four of the
ten read *"a local non-privileged user process can perform VALID GPU memory
processing operations to access already freed memory"*: CVE-2026-0001,
CVE-2026-5729, CVE-2026-12285, CVE-2026-12387.

This defect is plausibly one of those four. **The mapping has not been confirmed**,
and an unconfirmed mapping is not a result. What is verifiable is the paragraph
above it: the detector flagged a defect in a shipping release, and the vendor's
next release fixes precisely that defect. That stands on its own and anyone can
check it.
