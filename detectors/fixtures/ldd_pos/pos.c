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
