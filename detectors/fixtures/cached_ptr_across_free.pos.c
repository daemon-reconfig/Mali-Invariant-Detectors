/* POSITIVE 1: the r56p0 tiler-heap shape. The freed object is NOT an argument to
 * the freeing call -- which chunk dies is decided inside, from GPU-written data.
 * Rank must be "unlinked", tier INDIRECT. This is the case the detector exists for.
 */
static u32 fx_gpu_chosen_victim(struct heap *heap)
{
	u64 *hw_hdr;
	u64 hdr_val;
	struct chunk *chunk = find_chunk(heap, heap->first);

	hw_hdr = chunk->map.addr;
	hdr_val = *hw_hdr;

	while (hdr_val) {
		if (!delete_chunk_physical_pages(heap, hdr_val, &hdr_val))
			break;
	}

	*hw_hdr = hdr_val;
	return 0;
}

/* POSITIVE 2: arg-linked DIRECT -- the obvious form. */
static void fx_direct(struct obj *o)
{
	char *p = o->buf;

	kfree(o);
	*p = 'x';
}
