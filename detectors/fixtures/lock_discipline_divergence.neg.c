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
/* NEGATIVE 1: consistently locked -- must NOT be reported. */
static void kbase_fx_a(struct kbase_context *kctx)
{
	mutex_lock(&kctx->csf.lock);
	kctx->counter = 1;
	mutex_unlock(&kctx->csf.lock);
}
static void kbase_fx_b(struct kbase_context *kctx)
{
	mutex_lock(&kctx->csf.lock);
	kctx->counter = 2;
	mutex_unlock(&kctx->csf.lock);
}
static void kbase_fx_c(struct kbase_context *kctx)
{
	lockdep_assert_held(&kctx->csf.lock);
	kctx->counter = 3;
}
static void kbase_fx_d(struct kbase_context *kctx)
{
	mutex_lock(&kctx->csf.lock);
	kctx->counter = 4;
	mutex_unlock(&kctx->csf.lock);
}

/* NEGATIVE 2: unlocked writes exist but ONLY in a constructor and a
 * destructor, which is legitimate (object not yet / no longer published).
 * Must be counted but NOT reported as a live divergence. */
static void kbase_fx_group_init(struct kbase_queue_group *group)
{
	group->flags = 0;
}
static void kbase_fx_group_term(struct kbase_queue_group *group)
{
	group->flags = 0;
}
static void kbase_fx_group_run(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->flags = 1;
	mutex_unlock(&group->sched_lock);
}
static void kbase_fx_group_stop(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->flags = 2;
	mutex_unlock(&group->sched_lock);
}
static void kbase_fx_group_kick(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->flags = 3;
	mutex_unlock(&group->sched_lock);
}
static void kbase_fx_group_idle(struct kbase_queue_group *group)
{
	lockdep_assert_held(&group->sched_lock);
	group->flags = 4;
}

/* NEGATIVE 3: comparisons and reads must never be taken for writes. */
static int kbase_fx_check(struct kbase_queue *q)
{
	if (q->status == 1)
		return 0;
	if (q->status != 2)
		return 1;
	if (q->status <= 3)
		return 2;
	return q->status >= 4;
}
/* NEGATIVE 4 (exercises interprocedural inheritance): the helper writes
 * queue->has_error with no lock of its own, but its ONLY caller holds and
 * asserts queue->lock. This is the exact shape of
 * kbasep_kcpu_cqs_do_set_operation_32() in r56p0 and must NOT be reported. */
static void kbase_fx_helper(struct kbase_kcpu_command_queue *queue, int op)
{
	if (op < 0)
		queue->has_error = true;
}
static void kbase_fx_process(struct kbase_kcpu_command_queue *queue, int op)
{
	lockdep_assert_held(&queue->lock);
	kbase_fx_helper(queue, op);
	queue->has_error = false;
}
static void kbase_fx_run_a(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->has_error = false;
	mutex_unlock(&queue->lock);
}
static void kbase_fx_run_b(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->has_error = true;
	mutex_unlock(&queue->lock);
}
static void kbase_fx_run_c(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->has_error = false;
	mutex_unlock(&queue->lock);
}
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
