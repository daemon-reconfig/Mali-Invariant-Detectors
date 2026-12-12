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
