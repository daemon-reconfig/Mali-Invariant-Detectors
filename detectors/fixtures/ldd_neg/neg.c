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
