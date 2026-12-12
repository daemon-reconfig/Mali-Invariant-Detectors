/* NEGATIVE 1: same read, but the value IS bounded before use. */
static void kbase_fx_ok_idx(struct kbase_queue *queue, u32 *table)
{
	u64 *input_addr = queue->user_io_addr;
	u32 slot = input_addr[4];

	if (slot >= MAX_SLOTS)
		return;
	table[slot] = 1;
}

/* NEGATIVE 2: masked to a safe range before use. */
static void kbase_fx_masked(struct kbase_queue *queue, u32 *table)
{
	u64 *input_addr = queue->user_io_addr;
	u32 slot = input_addr[4];

	slot &= (MAX_SLOTS - 1);
	table[slot] = 1;
}

/* NEGATIVE 3: the index is not tainted at all -- a kernel-side counter. */
static void kbase_fx_untainted(struct kbase_device *kbdev, u32 *table)
{
	u32 slot = kbdev->internal_counter;

	table[slot] = 1;
}

/* NEGATIVE: tainted value is the stored VALUE, not the destination. Writing an
 * attacker u64 into a kernel field the attacker already owns is not a bound
 * violation. */
void fx_tainted_value_not_dest(struct kbase_queue *queue, u32 *dst)
{
	u64 *ringbuffer = queue->user_io_addr;
	u32 val = (u32)ringbuffer[3];

	dst[0] = val;
}

/* NEGATIVE: comparison only, never a destination. */
bool fx_compare_only(struct kbase_queue *queue)
{
	u64 *ringbuffer = queue->user_io_addr;

	return ringbuffer[2] == 0;
}
