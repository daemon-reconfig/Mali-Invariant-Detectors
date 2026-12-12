/* POSITIVE 1: a value read out of the user-writable CSF I/O page is used as an
 * array index with no bound anywhere between read and use. */
static void kbase_fx_idx(struct kbase_queue *queue, u32 *table)
{
	u64 *input_addr = queue->user_io_addr;
	u32 slot = input_addr[4];

	table[slot] = 1;
}

/* POSITIVE 2: GPU-written chunk header becomes a copy length. */
static void kbase_fx_len(struct kbase_csf_tiler_heap *heap, void *dst, void *s)
{
	u64 *ctx_ptr = heap->gpu_va_map.addr;
	u64 len = ctx_ptr[0];

	memcpy(dst, s, len);
}

/* POSITIVE 3: vmapped user region supplies a loop bound. */
static void kbase_fx_loop(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	u32 i;
	u32 *p = kbase_vmap(kctx, reg, 8, NULL);
	u32 n = p[0];

	for (i = 0; i < n; i++)
		do_thing(i);
}

/* POSITIVE: tainted ring-buffer value indexes the DESTINATION of a store. */
void fx_store_index(struct kbase_queue *queue, u32 *dst)
{
	u64 *ringbuffer = queue->user_io_addr;
	u32 idx = (u32)ringbuffer[3];

	dst[idx] = 0xdead;
}

/* POSITIVE: tainted value is dereferenced as the destination pointer. */
void fx_store_ptr(struct kbase_queue *queue)
{
	u64 *ringbuffer = queue->user_io_addr;
	u32 *p = (u32 *)ringbuffer[1];

	*p = 1;
}

/* POSITIVE for INDEX, and a NEGATIVE for STORE-*: a tainted value indexing a
 * SOURCE is a real out-of-bounds READ (class INDEX), but it must never be
 * classified as a store -- on this surface a read only reaches dmesg. */
u32 fx_read_index_only(struct kbase_queue *queue, u32 *src)
{
	u64 *ringbuffer = queue->user_io_addr;
	u32 idx = (u32)ringbuffer[3];

	return src[idx];
}

