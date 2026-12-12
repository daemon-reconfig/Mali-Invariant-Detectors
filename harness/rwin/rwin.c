// SPDX-License-Identifier: GPL-2.0
/*
 * rwin.c - measure the width of a kernel race window, with no device.
 *
 * THE SHAPE BEING MEASURED
 * ------------------------
 * A container is guarded by a mutex that every mutator takes. Two code paths
 * reach that container while holding only a read lock on an enclosing rwsem:
 *
 *	path_grow()				path_return()
 *	  down_read(&pool->lock)		  down_read(&pool->lock)
 *	  add_item(group)			  mutex_lock(&group->lock)
 *	    mutex_lock(&group->lock)		  list_del(head item)
 *	    list_add(HEAD)			  mutex_unlock(&group->lock)
 *	    mutex_unlock(&group->lock)		  release(item)
 *	  <=== WINDOW W ===>
 *	  item = list_first_entry(head)
 *	  read item->payload
 *
 * Both hold the rwsem for READ, so they are concurrent readers and neither
 * excludes the other. The mutex is correctly taken by every mutator -- and is
 * dropped before the grower re-derives its item from the list head, because
 * the allocator returned only a status code and not the object it made. The
 * window is the interval between that unlock and the dependent read.
 *
 * This is a real and recurring shape. It is written here as an abstraction on
 * purpose: nothing in this file names a driver, a subsystem or a function in
 * anyone's tree.
 *
 * WHAT IS FAITHFUL AND WHAT IS SUBSTITUTED
 * ----------------------------------------
 * Stated up front, because measuring an analogue and reporting it as the
 * subject is the easiest way to waste a week.
 *
 *   FAITHFUL
 *     - the lock types and who takes which: mutex for mutators, rwsem held for
 *       READ by both racing paths
 *     - list_add() at the head, list_first_entry() reading the head, so the
 *       grower and the returner contend for the same element
 *     - the allocator returns an int, so the caller MUST re-derive its item
 *       from the list. That is the whole defect shape, and it is reproduced
 *       exactly: path_grow() may not look at what add_item() built.
 *     - the window contains what it contains in real code: a mutex unlock, a
 *       function return, a branch, and two dependent loads. Nothing more.
 *
 *   SUBSTITUTED
 *     - release() does NOT free the item. It sets a flag and parks it. In real
 *       code the free is a free and the grower's read is a use-after-free.
 *       Substituting the CONSEQUENCE keeps the instrument alive across the
 *       event it is measuring, and removes any dependence on allocator
 *       behaviour, KASAN, or the item still being mapped. The WINDOW is
 *       unchanged: the same instructions run between the same two points.
 *     - the payload is a cookie, not a mapped object.
 *
 * TWO BOUNDS, NOT ONE NUMBER
 * --------------------------
 * cross_lo  the grower read an item whose retired flag was already set.
 *           A reuse that clears the flag before the grower reads it hides a
 *           real crossing, so this UNDERCOUNTS: it is a lower bound.
 * cross_hi  the group's retire counter moved between add_item() returning and
 *           the end of the window. That retire may have hit a different item,
 *           so this OVERCOUNTS: it is an upper bound.
 * The true rate lies between them. Reporting one number here would be a
 * choice dressed up as a measurement.
 *
 * WHY THERE ARE TWO WIDTHS
 * ------------------------
 * w_probe   measured the obvious way: read the clock immediately before and
 *           immediately after the window.
 * w_block   measured with nothing inside the window at all: time a long run of
 *           the identical sequence as one block and divide.
 *
 * These disagree by orders of magnitude, and w_block is the honest one. A
 * clock read is tens of nanoseconds and serialising; placing one inside a
 * window of a few nanoseconds does not measure the window, it replaces it.
 * The ratio is reported, not asserted, so you can see it on your own hardware.
 * Run with probe=1 and probe=0 and compare the crossing rates: the probe makes
 * the window it is measuring wider, and the crossing rate goes up with it.
 *
 * CONTROLS
 * --------
 * mode=1 is the fixed code: the grower holds group->lock across the
 *        re-derivation. Crossings MUST be zero. If they are not, the
 *        instrument is reporting something other than this window.
 * mode=2 widens the window deliberately with a delay. Crossings MUST be
 *        frequent. If they are not, the instrument cannot see a crossing it is
 *        being handed, and every zero it has ever printed is uninterpretable.
 *
 * A run whose controls were not exercised prints UNVALIDATED. A control run
 * that fails prints VOID. Neither is a negative result; a negative result is a
 * claim and needs the same evidence a positive one does.
 */

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/sched/clock.h>
#include <linux/compiler.h>

#define RWIN_MAX_THREADS	64

static int growers = 2;
static int returners = 2;
static int duration_ms = 2000;
static int mode;		/* 0 race, 1 fixed, 2 widened */
static int probe;		/* 1: clock read inside the window */
static int widen_us = 2;	/* mode=2 only */
static int max_items = 4096;
static int block_reps = 200000;
static int seed_items = 16;
static int keep_min = 1;

module_param(growers, int, 0444);
MODULE_PARM_DESC(growers, "threads running the growing path");
module_param(returners, int, 0444);
MODULE_PARM_DESC(returners, "threads running the returning path");
module_param(duration_ms, int, 0444);
MODULE_PARM_DESC(duration_ms, "measurement duration in ms");
module_param(mode, int, 0444);
MODULE_PARM_DESC(mode, "0 = race, 1 = fixed (negative control), 2 = widened (positive control)");
module_param(probe, int, 0444);
MODULE_PARM_DESC(probe, "1 = read the clock inside the window (inflates it)");
module_param(widen_us, int, 0444);
MODULE_PARM_DESC(widen_us, "microseconds of delay inside the window when mode=2");
module_param(max_items, int, 0444);
MODULE_PARM_DESC(max_items, "size of the preallocated item pool");
module_param(block_reps, int, 0444);
MODULE_PARM_DESC(block_reps, "iterations for the block timing of the window");
module_param(seed_items, int, 0444);
MODULE_PARM_DESC(seed_items, "elements pre-linked so the list head is normally valid");
module_param(keep_min, int, 0444);
MODULE_PARM_DESC(keep_min, "returners leave at least this many elements linked");

struct rwin_item {
	struct list_head	node;
	u64			cookie;
	bool			retired;
};

struct rwin_group {
	struct mutex		lock;		/* every mutator takes this */
	struct list_head	items;
	u32			n_items;	/* under lock */
	atomic64_t		retire_seq;
	/* free pool, so a long run does not grow without bound */
	spinlock_t		free_lock;
	struct list_head	free;
};

struct rwin_pool {
	struct rw_semaphore	lock;		/* both racing paths hold this for READ */
	struct rwin_group	group;
};

static struct rwin_pool pool;
static struct rwin_item *item_arena;

static atomic64_t n_grow = ATOMIC64_INIT(0);
static atomic64_t n_return = ATOMIC64_INIT(0);
static atomic64_t n_empty = ATOMIC64_INIT(0);
static atomic64_t n_nofree = ATOMIC64_INIT(0);
static atomic64_t n_noitem = ATOMIC64_INIT(0);
static atomic64_t cross_lo = ATOMIC64_INIT(0);
static atomic64_t cross_hi = ATOMIC64_INIT(0);
static atomic64_t probe_ns = ATOMIC64_INIT(0);
static atomic64_t probe_n = ATOMIC64_INIT(0);
static atomic64_t cookie_src = ATOMIC64_INIT(0);

static struct task_struct *threads[RWIN_MAX_THREADS];
static int n_threads;

/* ---- the free pool ---------------------------------------------------- */

static struct rwin_item *item_get(struct rwin_group *g)
{
	struct rwin_item *it = NULL;

	spin_lock(&g->free_lock);
	if (!list_empty(&g->free)) {
		it = list_first_entry(&g->free, struct rwin_item, node);
		list_del_init(&it->node);
	}
	spin_unlock(&g->free_lock);
	return it;
}

static void item_put(struct rwin_group *g, struct rwin_item *it)
{
	spin_lock(&g->free_lock);
	list_add(&it->node, &g->free);
	spin_unlock(&g->free_lock);
}

/* ---- the mutator: correct, and not where the defect is ---------------- */

/*
 * Mirrors an allocator that builds an element, links it, and returns only a
 * status code. Note what it does NOT do: hand the element back. That is the
 * entire reason the caller has to re-derive it, and the reason the window
 * exists at all.
 */
static int add_item(struct rwin_group *g)
{
	struct rwin_item *it = item_get(g);

	if (!it) {
		atomic64_inc(&n_nofree);
		return -ENOMEM;
	}

	it->cookie = atomic64_inc_return(&cookie_src);
	WRITE_ONCE(it->retired, false);

	mutex_lock(&g->lock);
	list_add(&it->node, &g->items);		/* at the HEAD */
	g->n_items++;
	mutex_unlock(&g->lock);

	return 0;
}

static void release_item(struct rwin_group *g, struct rwin_item *it)
{
	/*
	 * Where real code calls free. Here: mark and park. See the header note
	 * on what is substituted -- the window is unchanged, the consequence
	 * is not reproduced.
	 */
	WRITE_ONCE(it->retired, true);
	atomic64_inc(&g->retire_seq);
	item_put(g, it);
}

/* ---- the racing paths ------------------------------------------------- */

static void path_grow(struct rwin_pool *p)
{
	struct rwin_group *g = &p->group;
	struct rwin_item *it;
	u64 seq_before, t0 = 0, t1 = 0;
	bool retired;

	down_read(&p->lock);

	seq_before = atomic64_read(&g->retire_seq);

	if (add_item(g)) {
		up_read(&p->lock);
		return;
	}

	if (mode == 1) {
		/*
		 * The fix: keep the mutex across the re-derivation, so the
		 * window never opens. Negative control.
		 */
		mutex_lock(&g->lock);
		it = list_first_entry_or_null(&g->items, struct rwin_item, node);
		retired = it ? READ_ONCE(it->retired) : false;
		if (it)
			(void)READ_ONCE(it->cookie);
		mutex_unlock(&g->lock);
	} else {
		/*
		 * ---- W1 opens: which element will we get? ----
		 * From the mutex unlock inside add_item() to the list-head
		 * read. A mutation landing here changes WHICH element the
		 * grower picks. cross_hi brackets W1 and W2 together.
		 */
		it = list_first_entry_or_null(&g->items, struct rwin_item, node);
		/* ---- W1 closes, W2 opens: is that element still alive? ----
		 * From the pick to the dependent load. A release landing here
		 * is the use-after-free in the subject, and is what cross_lo
		 * tests. This is the window the controls must widen: widening
		 * W1 does not move cross_lo at all, which is how an earlier
		 * version of this file came to report a positive control that
		 * barely fired. See METHOD.md rule 1.
		 */
		if (probe)
			t0 = local_clock();

		if (mode == 2)
			udelay(widen_us);	/* positive control, inside W2 */

		retired = it ? READ_ONCE(it->retired) : false;
		if (it)
			(void)READ_ONCE(it->cookie);

		if (probe) {
			t1 = local_clock();
			atomic64_add(t1 - t0, &probe_ns);
			atomic64_inc(&probe_n);
		}
		/* ---- W2 closes ---- */
	}

	if (!it) {
		/*
		 * No element at the head. Not a crossing and not a
		 * non-crossing: this grow never reached the read the window
		 * exists for. Counted separately so it cannot dilute a rate.
		 */
		atomic64_inc(&n_noitem);
	} else {
		if (retired)
			atomic64_inc(&cross_lo);
		if (atomic64_read(&g->retire_seq) != seq_before)
			atomic64_inc(&cross_hi);
	}

	atomic64_inc(&n_grow);
	up_read(&p->lock);
}

static void path_return(struct rwin_pool *p)
{
	struct rwin_group *g = &p->group;
	struct rwin_item *it = NULL;

	down_read(&p->lock);

	mutex_lock(&g->lock);
	if (g->n_items > (u32)keep_min) {
		/* the head: the same element the grower re-derives */
		it = list_first_entry(&g->items, struct rwin_item, node);
		list_del_init(&it->node);
		g->n_items--;
	}
	mutex_unlock(&g->lock);

	if (it) {
		release_item(g, it);		/* AFTER the unlock, as in the subject */
		atomic64_inc(&n_return);
	} else {
		atomic64_inc(&n_empty);
	}

	up_read(&p->lock);
}

/* ---- threads --------------------------------------------------------- */

static int grow_fn(void *unused)
{
	while (!kthread_should_stop()) {
		path_grow(&pool);
		cond_resched();
	}
	return 0;
}

static int return_fn(void *unused)
{
	while (!kthread_should_stop()) {
		path_return(&pool);
		cond_resched();
	}
	return 0;
}

/* ---- the honest width: nothing inside the window --------------------- */

/*
 * One clock read before a long run, one after. The per-iteration cost is then
 * the window's own cost, with no observer inside it. Run single-threaded and
 * uncontended, which is what makes it a width and not a latency.
 */
static u64 measure_w1_ns(struct rwin_pool *p, int reps)
{
	struct rwin_group *g = &p->group;
	struct rwin_item *it;
	u64 t0, t1, sink = 0;
	int i;

	if (add_item(g))
		return 0;

	t0 = local_clock();
	for (i = 0; i < reps; i++) {
		mutex_lock(&g->lock);
		mutex_unlock(&g->lock);
		it = list_first_entry_or_null(&g->items, struct rwin_item, node);
		sink += (u64)(uintptr_t)it;
	}
	t1 = local_clock();
	barrier_data(&sink);	/* keep the loop, without volatile */

	mutex_lock(&g->lock);
	it = list_first_entry_or_null(&g->items, struct rwin_item, node);
	if (it) {
		list_del_init(&it->node);
		g->n_items--;
	}
	mutex_unlock(&g->lock);
	if (it)
		item_put(g, it);

	return reps ? (t1 - t0) / reps : 0;
}

/*
 * W2 alone: the dependent load on the element already picked. A few
 * instructions, so the loop's own branch and increment are a visible share of
 * the result -- it is an upper bound on W2, and that is said rather than hidden.
 */
static u64 measure_w2_ns(struct rwin_pool *p, int reps)
{
	struct rwin_group *g = &p->group;
	struct rwin_item *it;
	u64 t0, t1, sink = 0;
	int i;

	mutex_lock(&g->lock);
	it = list_first_entry_or_null(&g->items, struct rwin_item, node);
	mutex_unlock(&g->lock);
	if (!it)
		return 0;

	t0 = local_clock();
	for (i = 0; i < reps; i++)
		sink += READ_ONCE(it->retired) + READ_ONCE(it->cookie);
	t1 = local_clock();
	barrier_data(&sink);

	return reps ? (t1 - t0) / reps : 0;
}

/* measured cost of the clock pair itself, so the inflation is derived */
static u64 measure_clock_ns(int reps)
{
	u64 t0, t1, acc = 0;
	int i;

	for (i = 0; i < reps; i++) {
		t0 = local_clock();
		t1 = local_clock();
		acc += t1 - t0;
	}
	return reps ? acc / reps : 0;
}

/* ---- setup and report ------------------------------------------------ */

static void report(u64 w1, u64 w2, u64 w_clock)
{
	s64 grows = atomic64_read(&n_grow);
	s64 lo = atomic64_read(&cross_lo);
	s64 hi = atomic64_read(&cross_hi);
	s64 pn = atomic64_read(&probe_n);
	u64 w_probe = pn ? (u64)atomic64_read(&probe_ns) / pn : 0;
	const char *verdict;

	if (mode == 2)
		verdict = lo ? "CONTROL OK (positive)" : "VOID (positive control saw nothing)";
	else if (mode == 1)
		verdict = lo ? "VOID (fixed path crossed -- instrument is wrong)"
			     : "CONTROL OK (negative)";
	else
		verdict = "UNVALIDATED (run mode=1 and mode=2 to interpret this)";

	pr_info("rwin: mode=%d probe=%d growers=%d returners=%d dur=%dms\n",
		mode, probe, growers, returners, duration_ms);
	pr_info("rwin: grows=%lld returns=%lld empty=%lld nofree=%lld noitem=%lld\n",
		grows, atomic64_read(&n_return), atomic64_read(&n_empty),
		atomic64_read(&n_nofree), atomic64_read(&n_noitem));
	if (grows > 0) {
		pr_info("rwin: cross_lo=%lld (%lld per 1e6)  cross_hi=%lld (%lld per 1e6)\n",
			lo, div64_s64(lo * 1000000, grows),
			hi, div64_s64(hi * 1000000, grows));
	} else {
		pr_info("rwin: cross_lo=%lld cross_hi=%lld (no grows -- rate undefined)\n",
			lo, hi);
	}
	pr_info("rwin: w1_block=%llu ns  w2_block<=%llu ns  (no observer inside)\n",
		w1, w2);
	pr_info("rwin: clock_pair=%llu ns (cost of one local_clock() pair)\n", w_clock);
	if (pn) {
		pr_info("rwin: w_probe=%llu ns over %lld samples -- W2 inflated %llux\n",
			w_probe, pn, w2 ? w_probe / w2 : 0);
		pr_info("rwin: the probe is the measurement's own overhead, not the window\n");
	} else {
		pr_info("rwin: w_probe not taken (probe=0) -- the window ran clean\n");
	}
	pr_info("rwin: %s\n", verdict);
}

static void stop_threads(void)
{
	int i;

	for (i = 0; i < n_threads; i++)
		if (threads[i])
			kthread_stop(threads[i]);
	n_threads = 0;
}

static int __init rwin_init(void)
{
	struct rwin_group *g = &pool.group;
	u64 w1, w2, w_clock;
	int i;

	if (growers < 0 || returners < 0 ||
	    growers + returners > RWIN_MAX_THREADS || max_items < 2 ||
	    keep_min < 0 || seed_items < 0 || seed_items > max_items) {
		pr_err("rwin: bad parameters\n");
		return -EINVAL;
	}

	init_rwsem(&pool.lock);
	mutex_init(&g->lock);
	INIT_LIST_HEAD(&g->items);
	INIT_LIST_HEAD(&g->free);
	spin_lock_init(&g->free_lock);
	atomic64_set(&g->retire_seq, 0);

	item_arena = kvcalloc(max_items, sizeof(*item_arena), GFP_KERNEL);
	if (!item_arena)
		return -ENOMEM;
	for (i = 0; i < max_items; i++) {
		INIT_LIST_HEAD(&item_arena[i].node);
		item_put(g, &item_arena[i]);
	}

	for (i = 0; i < seed_items; i++)
		if (add_item(g))
			break;

	/* widths first, uncontended, before any thread exists */
	w_clock = measure_clock_ns(10000);
	w1 = measure_w1_ns(&pool, block_reps);
	w2 = measure_w2_ns(&pool, block_reps);

	for (i = 0; i < growers; i++) {
		threads[n_threads] = kthread_run(grow_fn, NULL, "rwin_grow%d", i);
		if (IS_ERR(threads[n_threads])) {
			threads[n_threads] = NULL;
			pr_err("rwin: could not start a grower\n");
			stop_threads();
			kvfree(item_arena);
			return -EAGAIN;
		}
		n_threads++;
	}
	for (i = 0; i < returners; i++) {
		threads[n_threads] = kthread_run(return_fn, NULL, "rwin_ret%d", i);
		if (IS_ERR(threads[n_threads])) {
			threads[n_threads] = NULL;
			pr_err("rwin: could not start a returner\n");
			stop_threads();
			kvfree(item_arena);
			return -EAGAIN;
		}
		n_threads++;
	}

	msleep(duration_ms);
	stop_threads();
	report(w1, w2, w_clock);
	return 0;
}

static void __exit rwin_exit(void)
{
	stop_threads();
	kvfree(item_arena);
	pr_info("rwin: unloaded\n");
}

module_init(rwin_init);
module_exit(rwin_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Measure the width of a kernel race window, with no device");
