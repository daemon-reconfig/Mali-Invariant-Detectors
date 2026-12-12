/* POSITIVE: the CVE-2026-28920 shape (apple-zlib). The slow path validates the
 * back-reference distance against state->whave -- how many bytes of the 32 KB
 * window are actually INITIALIZED -- and fails with "invalid distance too far
 * back". The optimized fast path checks only the window BOUNDS (wsize) and
 * never whave, so it copies uninitialized heap memory into the output buffer.
 * The slow path is the oracle: it asserts in the project's own code that the
 * whave check is required.
 */
static int fx_inflate(struct inflate_state *state, unsigned distance, unsigned length)
{
	if (distance > state->whave) {
		state->mode = BAD;
		return -1;
	}
	if (distance > state->wsize)
		return -1;
	copy_out(state->window, distance, length);
	return 0;
}

static int fx_inflate_fast(struct inflate_state *state, unsigned distance, unsigned length)
{
	unsigned match_pos = state->wnext - distance;

	if (match_pos > state->wsize)
		return -1;
	copy_out(state->window, state->whave + match_pos, length);
	return 0;
}

/* POSITIVE 2: CVE-2005-1849's shape, as two named paths. The LENS builder
 * checks remaining table space; the DISTS builder reaches the same write
 * without consulting it.
 */
static int fx_build_table(struct tree *t, unsigned used)
{
	if (used >= t->enough - t->maxd)
		return 1;
	t->next[t->huff] = t->work;
	return 0;
}

static int fx_build_table_generic(struct tree *t, unsigned used)
{
	t->next[t->huff] = t->work;
	return t->enough;
}
