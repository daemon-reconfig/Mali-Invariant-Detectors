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
