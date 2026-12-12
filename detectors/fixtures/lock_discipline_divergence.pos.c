/* POSITIVE: queue->state has a dominant lock (kcpu_queue->lock) but one LIVE
 * writer touches it with no lock held. Mali idiom throughout. */
static void kbase_fx_enqueue(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->state = 1;
	mutex_unlock(&queue->lock);
}
static void kbase_fx_dequeue(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->state = 2;
	mutex_unlock(&queue->lock);
}
static void kbase_fx_retry(struct kbase_kcpu_command_queue *queue)
{
	lockdep_assert_held(&queue->lock);
	queue->state = 3;
}
static void kbase_fx_drain(struct kbase_kcpu_command_queue *queue)
{
	mutex_lock(&queue->lock);
	queue->state = 4;
	mutex_unlock(&queue->lock);
}
/* the divergence: a live path, no lock */
static void kbase_fx_timeout_handler(struct kbase_kcpu_command_queue *queue)
{
	queue->state = 5;
}
/* POSITIVE (inheritance must NOT fire): same helper, but one of its two
 * callers does NOT hold the lock. Inheritance requires UNANIMITY, so the
 * helper keeps its naked write and the field is still reported. */
static void kbase_fx_h2(struct kbase_queue_group *group, int op)
{
	if (op < 0)
		group->trouble = true;
}
static void kbase_fx_locked_caller(struct kbase_queue_group *group, int op)
{
	lockdep_assert_held(&group->sched_lock);
	kbase_fx_h2(group, op);
}
static void kbase_fx_unlocked_caller(struct kbase_queue_group *group, int op)
{
	kbase_fx_h2(group, op);
}
static void kbase_fx_g1(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->trouble = false;
	mutex_unlock(&group->sched_lock);
}
static void kbase_fx_g2(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->trouble = true;
	mutex_unlock(&group->sched_lock);
}
static void kbase_fx_g3(struct kbase_queue_group *group)
{
	mutex_lock(&group->sched_lock);
	group->trouble = false;
	mutex_unlock(&group->sched_lock);
}
