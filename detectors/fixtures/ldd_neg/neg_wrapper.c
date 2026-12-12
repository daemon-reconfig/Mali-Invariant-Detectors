/* NEGATIVE 5: the lock is asserted only through the driver's wrapper.
 * Without wrapper discovery these read as unlocked writes. */
static void kbase_fx_w1(struct kbase_csf_scheduler *scheduler)
{
	spin_lock(&scheduler->interrupt_lock);
	scheduler->pending_seq = 1;
	spin_unlock(&scheduler->interrupt_lock);
}
static void kbase_fx_w2(struct kbase_csf_scheduler *scheduler)
{
	spin_lock(&scheduler->interrupt_lock);
	scheduler->pending_seq = 2;
	spin_unlock(&scheduler->interrupt_lock);
}
static void kbase_fx_w3(struct kbase_csf_scheduler *scheduler)
{
	spin_lock(&scheduler->interrupt_lock);
	scheduler->pending_seq = 3;
	spin_unlock(&scheduler->interrupt_lock);
}
static void kbase_fx_irq(struct kbase_device *kbdev, struct kbase_csf_scheduler *scheduler)
{
	kbase_fx_sched_spin_lock_assert_held(kbdev);
	scheduler->pending_seq = 4;
}
