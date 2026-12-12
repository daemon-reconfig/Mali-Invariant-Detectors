/* NEGATIVE: the dereference happens BEFORE the free. Nothing is stale. */
static void fx_use_before_free(struct obj *o)
{
	char *p = o->buf;

	*p = 'x';
	kfree(o);
}

/* NEGATIVE: the pointer is re-derived after the free, so the cached value is
 * never the one dereferenced. */
static void fx_requalified(struct obj *o, struct obj *n)
{
	char *p = o->buf;

	*p = 'a';
	kfree(o);
	p = n->buf;
	*p = 'b';
}

/* NEGATIVE: no deallocation of any kind between capture and use. */
static u64 fx_no_free(struct obj *o)
{
	u64 *p = o->map.addr;

	compute_something(o);
	return *p;
}

/* NEGATIVE (AX r56p0 sweep, defect 1): the freeing call releases a DIFFERENT
 * object. Nothing in `info`'s derivation chain is handed to kbase_jit_free() --
 * the victim is named explicitly and it is kctx's array entry, not info. */
static int fx_frees_other_object(struct kbase_context *kctx,
				 struct jit_alloc_info *alloc_info)
{
	struct base_jit_alloc_info *info = alloc_info->info;

	kbase_jit_free(kctx, kctx->jit_alloc[info->id]);
	kctx->jit_alloc[info->id] = NULL;
	return 0;
}

/* NEGATIVE (defect 1): only a MEMBER reached through the pointer is released,
 * so the pointer itself survives and a use of a DIFFERENT member is fine. */
static void fx_frees_member_only(struct kbase_context *kctx, unsigned int id)
{
	struct kcpu_queue *queue = kctx->csf.kcpu_queues.array[id];

	kbase_kcpu_dma_fence_meta_put(queue->metadata);
	WARN_ON(queue->num_pending_cmds);
}

/* NEGATIVE (defect 1): a _prepare() stages an operation and frees nothing, even
 * though its name contains the INDIRECT keyword "unmap". */
static int fx_prepare_is_not_a_free(struct kcpu_queue *queue)
{
	struct kbase_context *owner = queue->kctx;

	kbase_kcpu_unmap_import_prepare(queue, &queue->info, queue->cmd);
	dev_dbg(owner->kbdev->dev, "staged");
	return 0;
}

/* NEGATIVE (defect 2): a kernel-version #if/#else pair spells ONE call two ways.
 * Only one arm is compiled, so this is not free-then-use. */
static int fx_preproc_arms(struct kcpu_ctx *kcpu_ctx, unsigned int queue_idx)
{
	struct kcpu_queue *kcpu_queue = kcpu_ctx->array[queue_idx];

#if KERNEL_VERSION(6, 15, 0) <= LINUX_VERSION_CODE
	int ret = timer_delete_sync(&kcpu_queue->fence_signal_timeout);
#else
	int ret = del_timer_sync(&kcpu_queue->fence_signal_timeout);
#endif
	return ret;
}

/* NEGATIVE (AX r56p0 sweep, defect 3): the callee name contains a teardown verb
 * only as part of a LONGER word -- it reports a termination and frees nothing.
 * "_term" matched inside "_termination" and this was reported as a free of the
 * group, with list_add_tail(&group->link, ...) as the use. */
static void fx_reports_a_termination(struct kbase_device *kbdev, unsigned int slot,
				     struct list_head *evicted_groups)
{
	struct kbase_queue_group *group = kbdev->csf.scheduler.csg_slots[slot].resident_group;

	report_csg_termination(group);
	list_add_tail(&group->link, evicted_groups);
}

/* NEGATIVE (defect 4): a store THROUGH an output parameter is not a capture of
 * it. `*gpu_va = 0` is this function's error path, not a stale use of reg. */
static int fx_stores_through_outparam(struct kbase_context *kctx, u64 *gpu_va)
{
	struct kbase_va_region *reg = alloc_region(kctx);

	*gpu_va = reg->start_pfn << PAGE_SHIFT;
	if (map_region(kctx, reg))
		goto bad;
	return 0;
bad:
	kfree(reg);
	*gpu_va = 0;
	return -1;
}

/* NEGATIVE (defect 5): assigning NULL to what was just freed is the correct
 * cleanup a _term() is supposed to perform. */
static void fx_nulls_after_free(struct hwcnt_iface *iface)
{
	struct hwcnt_csf_info *csf_info = (struct hwcnt_csf_info *)iface->info;

	kbase_hwcnt_metadata_destroy(csf_info->metadata);
	csf_info->metadata = NULL;
}

/* NEGATIVE (defect 6): the callee's name carries a teardown verb as a whole
 * component, so the vocabulary is right to match it -- but its body deallocates
 * nothing. term_csg_slot() is one line: halt_csg_slot(group). The group is then
 * correctly put on the evicted list. */
static void fx_halt_only(struct group *g)
{
	write_reg(g->kbdev, CSG_REQ, 0);
}

static void fx_term_slot(struct group *g)
{
	fx_halt_only(g);
}

static void fx_evict_slot(struct device *kbdev, unsigned int slot, struct list_head *ev)
{
	struct group *group = kbdev->csg_slots[slot].resident_group;

	fx_term_slot(group);
	list_add_tail(&group->link, ev);
}

/* NEGATIVE (defect 7): the pointer is invalidated between the free and the use,
 * and the use is guarded on it. gpu_device_raise_irq() does exactly this. */
static void fx_nulled_then_guarded(struct kbase_device *kbdev, int which)
{
	struct irq_data *data = kmem_cache_alloc(kbdev->irq_slab, GFP_ATOMIC);

	switch (which) {
	default:
		dev_warn(kbdev->dev, "Unknown IRQ");
		kmem_cache_free(kbdev->irq_slab, data);
		data = NULL;
		break;
	}

	if (data != NULL)
		queue_work(kbdev->irq_workq, &data->work);
}

/* NEGATIVE (defect 8): the free and the use are in different switch arms, which
 * can never both run for one allocation. */
static void fx_switch_arms(struct kbase_context *kctx, struct kbase_va_region *reg)
{
	struct kbase_mem_phy_alloc *alloc = reg->gpu_alloc;

	switch (alloc->type) {
	case KBASE_MEM_TYPE_IMPORTED_UMM:
		kbase_mem_umm_unmap(kctx, reg, alloc);
		break;
	case KBASE_MEM_TYPE_IMPORTED_USER_BUF:
		alloc->imported.user_buf.current_mapping_usage_count--;
		break;
	}
}
