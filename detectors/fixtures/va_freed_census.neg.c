/* va_freed_census NEGATIVE fixture - Linux/Mali idiom.
 *
 * Every function below is CORRECT and must produce zero CANDIDATES.
 *
 * NEG 2 and NEG 4 are transcriptions of real kbase sites classified BY HAND as
 * benign on 2026-11-22. NEG 5 is the FACT 1 calibration: it was a POSITIVE in
 * v1, and demoting it is the whole point of v2 - cpu_alloc cannot dangle on a
 * findable zombie, so flagging it is crying wolf.
 *
 * NEG 6 is the trap for v2's own new lock logic: the overwhelmingly common real
 * idiom unlocks INSIDE the error guard, textually before the deref. A detector
 * that takes the first unlock it sees reports DANGLE_AFTER_UNLOCK on nearly
 * every correct site in the tree. If NEG 6 fires, the lock walk is worthless.
 */

#include <linux/atomic.h>

/* NEG 1: the full helper, then an alloc deref. Correct - the combined helper
 * covers KBASE_REG_VA_FREED, so the zombie never reaches the deref.
 */
static int neg_full_helper(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (kbase_is_region_invalid_or_free(reg))
		return -EINVAL;

	if (reg->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE)
		return -EINVAL;

	return 0;
}

/* NEG 2: real site, mali_kbase_mem.c:673
 * kbasep_find_enclosing_gpu_mapping_start_and_offset().
 * Weak check (`if (!region)`) but it only ever touches the region's OWN fields,
 * which stay valid on a zombie because va_refcnt holds the struct alive.
 * Must classify NO_ALLOC_USE, never a candidate.
 */
static int neg_weak_but_no_alloc(struct kbase_context *kctx, u64 gpu_addr, size_t size,
				 u64 *start, u64 *offset)
{
	struct kbase_va_region *region;

	kbase_gpu_vm_lock(kctx);

	region = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);

	if (!region) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	*start = region->start_pfn << PAGE_SHIFT;
	*offset = gpu_addr - *start;

	if (((region->start_pfn + region->nr_pages) << PAGE_SHIFT) < (gpu_addr + size)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	kbase_gpu_vm_unlock(kctx);
	return 0;
}

/* NEG 3: the flag tested explicitly instead of via the helper. Equivalent
 * protection; flagging this would be a false positive on an idiom difference.
 */
static int neg_explicit_flag(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	lockdep_assert_held(&kctx->reg_lock);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (!reg || (reg->flags & KBASE_REG_VA_FREED))
		return -EINVAL;

	if (reg->gpu_alloc->nents == 0)
		return -EINVAL;

	return 0;
}

/* NEG 4: real site, mali_kbase_mem.c:4320 find_sticky_resource_meta().
 * Uses the region only as a pointer identity for a list match - no field or
 * member access at all.
 */
static struct kbase_ctx_ext_res_meta *neg_pointer_identity_only(struct kbase_context *kctx,
								u64 gpu_addr)
{
	struct kbase_ctx_ext_res_meta *walker;
	struct kbase_va_region *reg;

	lockdep_assert_held(&kctx->reg_lock);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (!reg)
		return NULL;

	list_for_each_entry(walker, &kctx->ext_res_meta_head, ext_res_node) {
		if (walker->reg == reg)
			return walker;
	}

	return NULL;
}

/* NEG 5: FACT 1 calibration. Weak check (KBASE_REG_FREE only, which misses
 * VA_FREED) and then a cpu_alloc deref. This was POSITIVE 2 in v1.
 * It is NOT a hazard: the struct kbase_cpu_mapping whose va_refcnt is the only
 * reason this zombie is still in the rbtree also holds a kref on cpu_alloc
 * (mem_linux.c:2578), so cpu_alloc is live by construction.
 * Must classify BENIGN_CPU_ALLOC.
 */
static int neg_cpu_alloc_cannot_dangle(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	lockdep_assert_held(&kctx->reg_lock);

	reg = kbase_region_tracker_find_region_base_address(kctx, gpu_addr);
	if (kbase_is_region_free(reg))
		return -EINVAL;

	atomic_inc(&reg->cpu_alloc->kernel_mappings);

	return 0;
}

/* NEG 6: THE LOCK-WALK TRAP. The unlock on line "+4" is inside the error guard,
 * on a path that returns; the deref below it runs with the lock still held.
 * This is the dominant idiom in real kbase code. Must classify SAFE.
 */
static int neg_unlock_on_error_path_only(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;
	int err = 0;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	if (reg->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE)
		err = -EINVAL;

	kbase_gpu_vm_unlock(kctx);
	return err;
}

/* NEG 7: checked, lock dropped, re-taken, re-checked, then used. Correct, and
 * it must not trip the AFTER_UNLOCK rule just because an unlock appears
 * between the first check and the deref.
 */
static int neg_relock_and_recheck(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	kbase_gpu_vm_lock(kctx);
	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}
	kbase_gpu_vm_unlock(kctx);

	kbase_gpu_vm_lock(kctx);
	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}
	if (reg->gpu_alloc->nents == 0) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}
	kbase_gpu_vm_unlock(kctx);

	return 0;
}

/* ------------------------------------------------------------------------
 * NEG 8-10: THE SHORT-CIRCUIT IDIOM. These three are transcriptions of real
 * r52p0 sites that v2 reported and that are correct C. The check and the
 * dereference share one condition, so the deref cannot evaluate unless the
 * check passed. This is kbase's dominant validation idiom - if these fire,
 * the detector reports a quarter of the correct code in the tree.
 * ------------------------------------------------------------------------ */

/* NEG 8: real site, csf/mali_kbase_csf_kcpu.c:55 kbase_kcpu_map_import_prepare()
 * and :121. Check and deref on ONE physical line, joined by ||.
 */
static int neg_short_circuit_one_line(struct kbase_context *kctx, u64 handle)
{
	struct kbase_va_region *reg;
	int ret = 0;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, handle);

	if (kbase_is_region_invalid_or_free(reg) || !kbase_mem_is_imported(reg->gpu_alloc->type)) {
		ret = -EINVAL;
		goto out;
	}

	if (reg->gpu_alloc->type == KBASE_MEM_TYPE_IMPORTED_USER_BUF)
		ret = kbase_jd_user_buf_pin_pages(kctx, reg);

out:
	kbase_gpu_vm_unlock(kctx);
	return ret;
}

/* NEG 9: real site, csf/mali_kbase_csf.c:473 csf_queue_register_internal().
 * Same idiom, wrapped over two physical lines by the column limit. The guard
 * line itself therefore contains no `goto`, and the deref sits on the
 * continuation line - the exact pair of facts that made v2 call it
 * DANGLE_CHECK_NONEXITING.
 */
static int neg_short_circuit_wrapped(struct kbase_context *kctx, u64 queue_addr,
				     u32 queue_size)
{
	struct kbase_va_region *region;
	int ret = 0;

	kbase_gpu_vm_lock(kctx);
	region = kbase_region_tracker_find_region_enclosing_address(kctx, queue_addr);

	if (kbase_is_region_invalid_or_free(region) || kbase_is_region_shrinkable(region) ||
	    region->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE) {
		ret = -ENOENT;
		goto out_unlock_vm;
	}

	if (queue_size > (region->nr_pages - ((queue_addr >> PAGE_SHIFT) - region->start_pfn))) {
		ret = -EINVAL;
		goto out_unlock_vm;
	}

out_unlock_vm:
	kbase_gpu_vm_unlock(kctx);
	return ret;
}

/* NEG 10: real site, mali_kbase_softjobs.c:653 kbase_debug_copy_prepare().
 * Two calibrations in one: the `reg->gpu_alloc == NULL` in the guard is a
 * comparison, not a dereference (v2's loose "any call on this line" argument
 * pattern read it as one), and the genuine argument-pass below it is correctly
 * guarded AND refcounted with kbase_mem_phy_alloc_get().
 */
static int neg_comparison_is_not_a_deref(struct kbase_context *kctx, u64 ext_res,
					 struct kbase_debug_copy_buffer *buf)
{
	struct kbase_va_region *reg;
	int ret = 0;

	kbase_gpu_vm_lock(kctx);
	reg = kbase_region_tracker_find_region_enclosing_address(kctx, ext_res);

	if (kbase_is_region_invalid_or_free(reg) || reg->gpu_alloc == NULL) {
		ret = -EINVAL;
		goto out_unlock;
	}

	buf->gpu_alloc = kbase_mem_phy_alloc_get(reg->gpu_alloc);
	buf->nr_extres_pages = reg->nr_pages;

out_unlock:
	kbase_gpu_vm_unlock(kctx);
	return ret;
}

/* NEG 11: real site, mali_kbase_softjobs.c:653 kbase_debug_copy_prepare().
 * The alloc pointer IS copied into a local and the lock IS dropped around
 * get_user_pages_fast() - but a kref was taken first, so the object cannot be
 * freed underneath it. A refcounted escape is not a hazard; v3 reported this
 * before the pin rule existed.
 */
static int neg_refcounted_escape(struct kbase_context *kctx, u64 ext_res,
				 struct kbase_debug_copy_buffer *buffers, int i)
{
	struct kbase_va_region *reg;
	int ret = 0;

	kbase_gpu_vm_lock(kctx);
	reg = kbase_region_tracker_find_region_enclosing_address(kctx, ext_res);

	if (kbase_is_region_invalid_or_free(reg) || reg->gpu_alloc == NULL) {
		ret = -EINVAL;
		goto out_unlock;
	}

	buffers[i].gpu_alloc = kbase_mem_phy_alloc_get(reg->gpu_alloc);

	switch (reg->gpu_alloc->type) {
	case KBASE_MEM_TYPE_IMPORTED_USER_BUF: {
		struct kbase_mem_phy_alloc *alloc = reg->gpu_alloc;
		const unsigned long nr_pages = alloc->imported.user_buf.nr_pages;
		const unsigned long start = alloc->imported.user_buf.address;

		kbase_gpu_vm_unlock(kctx);
		ret = get_user_pages_fast(start, nr_pages, 0, buffers[i].extres_pages);
		kbase_gpu_vm_lock(kctx);
		break;
	}
	default:
		ret = -EINVAL;
	}

out_unlock:
	kbase_gpu_vm_unlock(kctx);
	return ret;
}

/* NEG 12: real site, mali_kbase_mem_linux.c:1840 kbase_mem_alias().
 * A chain of single-line guards, each with a TRAILING COMMENT after the
 * semicolon. Those comments stop the statement from ending in ';', so a
 * line-merging parser swallows the whole chain into one statement and loses
 * the fact that every guard exits. v3's first run reported this.
 */
static int neg_trailing_comments(struct kbase_context *kctx, u64 handle,
				 struct kbase_mem_phy_alloc *alias)
{
	struct kbase_va_region *aliasing_reg;
	struct kbase_mem_phy_alloc *alloc;

	lockdep_assert_held(&kctx->reg_lock);

	aliasing_reg = kbase_region_tracker_find_region_base_address(
		kctx, (handle >> PAGE_SHIFT) << PAGE_SHIFT);

	/* validate found region */
	if (kbase_is_region_invalid_or_free(aliasing_reg))
		goto bad_handle; /* Not found/already free */
	if (kbase_is_region_shrinkable(aliasing_reg))
		goto bad_handle; /* Ephemeral region */
	if (kbase_va_region_is_no_user_free(aliasing_reg))
		goto bad_handle; /* JIT regions can't be
				  * aliased. NO_USER_FREE flag
				  * covers the entire lifetime
				  * of JIT regions.
				  */
	if (!(aliasing_reg->flags & KBASE_REG_GPU_CACHED))
		goto bad_handle; /* GPU uncached memory */

	alloc = aliasing_reg->gpu_alloc;
	if (alloc->type != KBASE_MEM_TYPE_NATIVE)
		goto bad_handle; /* Not a native alloc */

	return 0;

bad_handle:
	return -EINVAL;
}
