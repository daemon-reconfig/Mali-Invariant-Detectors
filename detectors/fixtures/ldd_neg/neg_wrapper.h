/* The driver's own lock-assert wrapper, used 32 times in r56p0. */
static inline void kbase_fx_sched_spin_lock_assert_held(struct kbase_device *kbdev)
{
	lockdep_assert_held(&kbdev->csf.scheduler.interrupt_lock);
}
struct kbase_csf_device {
	struct kbase_csf_scheduler scheduler;
};
struct kbase_device {
	struct kbase_csf_device csf;
};
