/* era_diff OLD fixture. Five functions lose a guard in the NEW tree (positives)
 * and six keep theirs in a rewritten form (negatives).
 */
#include <linux/mali.h>

/* POS 1 - loses a bound check against nents */
int pos_lost_bound(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx >= alloc->nents)
		return -EINVAL;
	alloc->pages[idx] = 0;
	return 0;
}

/* POS 2 - loses the region validity predicate */
int pos_lost_isvalid(struct kbase_context *kctx, u64 addr)
{
	struct kbase_va_region *reg;

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, addr);
	if (kbase_is_region_invalid_or_free(reg))
		return -EINVAL;
	return (int)reg->gpu_alloc->type;
}

/* POS 3 - loses the lockdep assertion */
void pos_lost_lockdep(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	lockdep_assert_held(&kctx->reg_lock);
	reg->flags |= KBASE_REG_FREE;
}

/* POS 4 - loses the page status check */
int pos_lost_statuschk(struct kbase_page_metadata *page_md)
{
	if (PAGE_STATUS_GET(page_md->status) != ALLOCATED_MAPPED)
		return -EINVAL;
	return page_md->vmap_count;
}

/* POS 5 - loses an error exit */
int pos_lost_errexit(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	if (!reg)
		goto out;
	return 0;
out:
	return -EINVAL;
}

/* NEG 1 - unchanged */
int neg_identical(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx >= alloc->nents)
		return -EINVAL;
	return 0;
}

/* NEG 2 - the NEW tree ADDS a bound here; that is a gain, never a drop */
int neg_gained_bound(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	alloc->pages[idx] = 0;
	return 0;
}

/* NEG 3 - same bound, rewritten form */
int neg_bound_reworded(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx >= alloc->nents)
		return -EINVAL;
	return 0;
}

/* NEG 4 - same guards, renamed variables */
int neg_renamed_var(struct kbase_context *ctx, struct kbase_va_region *region)
{
	lockdep_assert_held(&ctx->reg_lock);
	if (kbase_is_region_invalid_or_free(region))
		return -EINVAL;
	return 0;
}

/* NEG 5 - the only mention of a bound is in a comment, so dropping the comment
 * must not read as dropping a guard. Checked: idx <= alloc->nents here.
 */
int neg_comment_only(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	return (int)alloc->group_id;
}

/* NEG 6 - lock primitive swapped, still one lock */
void neg_lock_refactor(struct kbase_context *kctx)
{
	mutex_lock(&kctx->reg_lock);
	mutex_unlock(&kctx->reg_lock);
}

/* NEG 7 - `->` is not a comparison. Both trees have the same member writes and
 * one real bound; the real bound must be the ONLY thing counted.
 */
int neg_arrow_not_bound(struct kbase_context *kctx, size_t n)
{
	atomic_set(&kctx->refcount, 0);
	kctx->csf.kcpu_queues.num_cmds = 0;
	if (n >= kctx->jit_max_allocations)
		return -EINVAL;
	return 0;
}

/* NEG 8 - r52p0 renamed KBASE_REG_* to BASEP_MEM_*. A rename is not a loss. */
int neg_flag_family_rename(struct kbase_va_region *reg)
{
	if (reg->flags & KBASE_REG_DONT_NEED)
		return -EINVAL;
	if (reg->flags & KBASE_REG_ACTIVE_JIT_ALLOC)
		return -EINVAL;
	return 0;
}

/* NEG 9 - accessor-ification. The direct flag test becomes a predicate call in
 * the new tree. The category moves; the guard does not go away.
 */
int neg_accessor_ified(struct kbase_va_region *reg, struct kbase_va_region *prev)
{
	if ((reg->flags & KBASE_REG_ZONE_MASK) != (prev->flags & KBASE_REG_ZONE_MASK))
		return -EINVAL;
	if (reg->flags & KBASE_REG_NO_USER_FREE)
		return -EINVAL;
	return 0;
}

/* NEG 10 - the callee asserted the caller held the locks; the new tree takes the
 * locks itself. Strictly stronger, and must not read as a lost assertion.
 */
void neg_lockdep_internalised(struct kbase_device *kbdev, struct kbase_context *kctx)
{
	lockdep_assert_held(&kbdev->mmu_hw_mutex);
	lockdep_assert_held(&kbdev->hwaccess_lock);
	kbdev->as_to_kctx[kctx->as_nr] = NULL;
}
