/* NEGATIVE: both siblings validate the same field. No asymmetry. */
static int fx_copy(struct ring *r, unsigned off, unsigned len)
{
	if (off > r->valid)
		return -1;
	memcpy(r->dst, r->buf + off, len);
	return 0;
}

static int fx_copy_fast(struct ring *r, unsigned off, unsigned len)
{
	if (off > r->valid)
		return -1;
	memcpy(r->dst, r->buf + off, len);
	return 0;
}

/* NEGATIVE: the subject never touches the field the oracle guards, so there is
 * nothing for it to have validated. */
static int fx_walk(struct ring *r, unsigned off)
{
	if (off > r->valid)
		return -1;
	return r->buf[off];
}

static int fx_walk_scalar(struct ring *r, unsigned off)
{
	return r->other_field + off;
}
