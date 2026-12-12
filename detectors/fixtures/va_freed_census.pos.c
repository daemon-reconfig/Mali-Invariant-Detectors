/* va_freed_census POSITIVE fixture - Linux/Mali idiom.
 *
 * Each function looks a region up and then reaches reg->gpu_alloc - the one
 * member that can actually be dangling on a findable VA_FREED zombie - on a
 * path where the validation does not cover it. Expected hits: 5.
 *
 * POS 1 is the plain shape v1 already caught. POS 2-5 are the point of v2:
 * in every one of them a VA_FREED-covering predicate IS PRESENT in the
 * function, and the pointer is dangling anyway. v1 scanned the whole remainder
 * of the function for the predicate and called all four of them SAFE.
 */

#include <linux/atomic.h>

/* POS 1 - DANGLE_UNCHECKED: NULL-only check, then gpu_alloc deref. */
static int pos_null_only_then_alloc(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (!reg) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	if (reg->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	kbase_gpu_vm_unlock(kctx);
	return 0;
}

/* POS 2 - DANGLE_CHECK_AFTER_USE: the deref happens first. The check below it
 * is real, correct, and useless - the read already happened.
 */
static int pos_check_after_use(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;
	u64 nents;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);

	nents = reg->gpu_alloc->nents;

	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	kbase_gpu_vm_unlock(kctx);
	return (int)nents;
}

/* POS 3 - DANGLE_CHECK_NONEXITING: the guard warns and falls straight through
 * into the deref. A WARN is not a bounds check; this is the exact shape that
 * makes assert-only validation worthless in a production build.
 */
static int pos_check_does_not_exit(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);

	if (kbase_is_region_invalid_or_free(reg))
		dev_warn(kctx->kbdev->dev, "region %llx is not valid", gpu_addr);

	if (reg->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	kbase_gpu_vm_unlock(kctx);
	return 0;
}

/* POS 4 - DANGLE_AFTER_UNLOCK: validated correctly, under the lock, before the
 * use - and then the lock is dropped before the use. kbase_free_alloced_region
 * sets KBASE_REG_VA_FREED under exactly that lock, so the verdict this site
 * obtained has expired by the time it is relied on. Checked and dangling.
 */
static int pos_check_then_unlock_then_use(struct kbase_context *kctx, u64 gpu_addr)
{
	struct kbase_va_region *reg;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	kbase_gpu_vm_unlock(kctx);

	if (reg->gpu_alloc->type != KBASE_MEM_TYPE_NATIVE)
		return -EINVAL;

	return 0;
}

/* POS 5 - DANGLE_ESCAPES: validated correctly and then the alloc pointer is
 * copied out and stashed without taking a kref. The check cannot cover a use
 * that happens in another function, later, with the lock dropped.
 */
static int pos_check_then_escape(struct kbase_context *kctx, u64 gpu_addr,
				 struct kbase_kcpu_command_queue *cmd)
{
	struct kbase_va_region *reg;
	struct kbase_mem_phy_alloc *alloc;

	kbase_gpu_vm_lock(kctx);

	reg = kbase_region_tracker_find_region_enclosing_address(kctx, gpu_addr);
	if (kbase_is_region_invalid_or_free(reg)) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	alloc = reg->gpu_alloc;
	if (alloc->nents == 0) {
		kbase_gpu_vm_unlock(kctx);
		return -EINVAL;
	}

	cmd->suspend_buf = alloc;

	kbase_gpu_vm_unlock(kctx);
	return 0;
}
