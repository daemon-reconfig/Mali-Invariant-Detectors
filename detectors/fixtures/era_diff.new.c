/* era_diff NEW fixture - see era_old/mali_era.c */
#include <linux/mali.h>

/* POS 1 - bound check gone */
int pos_lost_bound(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	alloc->pages[idx] = 0;
	return 0;
}

/* POS 2 - validity predicate gone, NULL check left behind */
int pos_lost_isvalid(struct kbase_context *kctx, u64 addr)
{
	struct kbase_va_region *reg;

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, addr);
	if (!reg)
		return -EINVAL;
	return (int)reg->gpu_alloc->type;
}

/* POS 3 - lockdep assertion gone */
void pos_lost_lockdep(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	reg->flags |= KBASE_REG_FREE;
}

/* POS 4 - status check gone */
int pos_lost_statuschk(struct kbase_page_metadata *page_md)
{
	return page_md->vmap_count;
}

/* POS 5 - error exit gone */
int pos_lost_errexit(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	return 0;
}

/* NEG 1 - unchanged */
int neg_identical(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx >= alloc->nents)
		return -EINVAL;
	return 0;
}

/* NEG 2 - bound ADDED */
int neg_gained_bound(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx >= alloc->nents)
		return -EINVAL;
	alloc->pages[idx] = 0;
	return 0;
}

/* NEG 3 - same bound, different spelling */
int neg_bound_reworded(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	if (idx > alloc->nents - 1)
		return -EINVAL;
	return 0;
}

/* NEG 4 - same guards, renamed again */
int neg_renamed_var(struct kbase_context *k, struct kbase_va_region *r)
{
	lockdep_assert_held(&k->reg_lock);
	if (kbase_is_region_invalid_or_free(r))
		return -EINVAL;
	return 0;
}

/* NEG 5 - comment dropped, no guard was ever there */
int neg_comment_only(struct kbase_mem_phy_alloc *alloc, size_t idx)
{
	return (int)alloc->group_id;
}

/* NEG 6 - rt_mutex instead of mutex, still one lock */
void neg_lock_refactor(struct kbase_context *kctx)
{
	rt_mutex_lock(&kctx->reg_lock);
	rt_mutex_unlock(&kctx->reg_lock);
}

/* NEG 7 - unchanged member writes, same single bound */
int neg_arrow_not_bound(struct kbase_context *kctx, size_t n)
{
	atomic_set(&kctx->refcount, 0);
	kctx->csf.kcpu_queues.num_cmds = 0;
	if (n >= kctx->jit_max_allocations)
		return -EINVAL;
	return 0;
}

/* NEG 8 - same two guards, new flag spelling */
int neg_flag_family_rename(struct kbase_va_region *reg)
{
	if (reg->flags & BASEP_MEM_DONT_NEED)
		return -EINVAL;
	if (reg->flags & BASEP_MEM_ACTIVE_JIT_ALLOC)
		return -EINVAL;
	return 0;
}

/* NEG 9 - same two guards, now behind accessors */
int neg_accessor_ified(struct kbase_va_region *reg, struct kbase_va_region *prev)
{
	if (kbase_bits_to_zone(reg->flags) != kbase_bits_to_zone(prev->flags))
		return -EINVAL;
	if (kbase_va_region_is_no_user_free(reg))
		return -EINVAL;
	return 0;
}

/* NEG 10 - locks now taken here */
void neg_lockdep_internalised(struct kbase_device *kbdev, struct kbase_context *kctx)
{
	unsigned long flags;

	mutex_lock(&kbdev->mmu_hw_mutex);
	spin_lock_irqsave(&kbdev->hwaccess_lock, flags);
	kbdev->as_to_kctx[kctx->as_nr] = NULL;
	spin_unlock_irqrestore(&kbdev->hwaccess_lock, flags);
	mutex_unlock(&kbdev->mmu_hw_mutex);
}
