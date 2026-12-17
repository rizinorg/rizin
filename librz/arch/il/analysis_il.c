// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

/**
 * \name Config, Init State, and Context
 * @{
 */

static RzILEventException get_halt_exc_options(RzCoreBind *coreb, void *core) {
	// core might be NULL for rz-asm.
	const char *exc = core ? coreb->cfgGet(core, "rzil.step.events.halt_on_exc") : NULL;
	if (RZ_STR_ISEMPTY(exc) || RZ_STR_EQ(exc, "none")) {
		return RZ_IL_EVENT_EXC_NONE;
	} else if (RZ_STR_EQ(exc, "all")) {
		return RZ_IL_EVENT_EXC_DIV_ZERO |
			RZ_IL_EVENT_EXC_FP_DIV_ZERO |
			RZ_IL_EVENT_EXC_FP_INVALID_OP |
			RZ_IL_EVENT_EXC_FP_OVERFLOW |
			RZ_IL_EVENT_EXC_FP_UNDERFLOW |
			RZ_IL_EVENT_EXC_FP_INEXACT;
	}
	RzILEventException he = 0;
	RzList *opts = rz_str_split_duplist_n(exc, ",", 0, true);
	RzListIter *it;
	const char *e;
	rz_list_foreach (opts, it, e) {
		if (RZ_STR_EQ("div0", e)) {
			he |= RZ_IL_EVENT_EXC_DIV_ZERO;
		} else if (RZ_STR_EQ("fp_div0", e)) {
			he |= RZ_IL_EVENT_EXC_FP_DIV_ZERO;
		} else if (RZ_STR_EQ("fp_inexact", e)) {
			he |= RZ_IL_EVENT_EXC_FP_INEXACT;
		} else if (RZ_STR_EQ("fp_underflow", e)) {
			he |= RZ_IL_EVENT_EXC_FP_UNDERFLOW;
		} else if (RZ_STR_EQ("fp_overflow", e)) {
			he |= RZ_IL_EVENT_EXC_FP_OVERFLOW;
		} else if (RZ_STR_EQ("fp_invalid_op", e)) {
			he |= RZ_IL_EVENT_EXC_FP_INVALID_OP;
		} else {
			RZ_LOG_WARN("Exception type '%s' in rzil.step.events.halt_on_exc is not handled!\n", e);
		}
	}
	rz_list_free(opts);
	return he;
}

static void var_state_free(void *e, void *user) {
	RzAnalysisILInitStateVar *s = e;
	if (!s) {
		return;
	}
	rz_il_value_free(s->val);
}

RZ_API RzAnalysisILInitState *rz_analysis_il_init_state_new() {
	RzAnalysisILInitState *r = RZ_NEW0(RzAnalysisILInitState);
	if (!r) {
		return NULL;
	}
	rz_vector_init(&r->vars, sizeof(RzAnalysisILInitStateVar), var_state_free, NULL);
	return r;
}

RZ_API void rz_analysis_il_init_state_free(RzAnalysisILInitState *state) {
	if (!state) {
		return;
	}
	rz_vector_fini(&state->vars);
}

/**
 * Set the value of the global variable called \p name name to \p val in the initial state \p state
 */
RZ_API void rz_analysis_il_init_state_set_var(RZ_NONNULL RzAnalysisILInitState *state,
	RZ_NONNULL const char *name, RZ_NONNULL RZ_OWN RzILVal *val) {
	rz_return_if_fail(state && name && val);
	RzAnalysisILInitStateVar *v = rz_vector_push(&state->vars, NULL);
	if (!v) {
		rz_il_value_free(val);
		return;
	}
	v->name = name;
	v->val = val;
}

/**
 * Create an IL config and initialize it with the given minimal mandatory info
 */
RZ_API RZ_OWN RzAnalysisILConfig *rz_analysis_il_config_new(ut32 pc_size, bool big_endian, ut32 mem_key_size) {
	rz_return_val_if_fail(pc_size && mem_key_size, NULL);
	RzAnalysisILConfig *r = RZ_NEW0(RzAnalysisILConfig);
	if (!r) {
		return NULL;
	}
	r->pc_size = pc_size;
	r->big_endian = big_endian;
	r->mem_key_size = mem_key_size;
	rz_pvector_init(&r->labels, (RzPVectorFree)rz_il_effect_label_free);
	return r;
}

RZ_API void rz_analysis_il_config_free(RzAnalysisILConfig *cfg) {
	if (!cfg) {
		return;
	}
	if (cfg->init_state) {
		rz_analysis_il_init_state_free(cfg->init_state);
		free(cfg->init_state);
	}
	rz_pvector_fini(&cfg->labels);
	free(cfg);
}

/**
 * Add \p label to the IL config \p cfg to describe that it is globally available in a vm
 */
RZ_API void rz_analysis_il_config_add_label(RZ_NONNULL RzAnalysisILConfig *cfg, RZ_NONNULL RZ_OWN RzILEffectLabel *label) {
	rz_return_if_fail(cfg && label);
	rz_pvector_push(&cfg->labels, label);
}

static RzILRegBinding *setup_reg_binding(RzAnalysis *a, RzAnalysisILConfig *cfg) {
	if (!a->cur->get_reg_profile) {
		return false;
	}
	RzILRegBinding *reg_binding = NULL;
	// Explicitly use a new reg here!
	// The a->reg might be changed by the user, but plugins expect exactly
	// the register profile they supplied. Syncing will later adjust the register
	// contents if necessary.
	RzReg *reg = rz_reg_new();
	if (!reg) {
		return false;
	}
	char *profile = a->cur->get_reg_profile(a);
	bool succ;
	if (!profile) {
		goto new_real;
	}
	succ = rz_reg_set_profile_string(reg, profile);

	free(profile);
	if (!succ) {
		goto new_real;
	}
	if (cfg->reg_bindings) {
		size_t count = 0;
		while (cfg->reg_bindings[count]) {
			count++;
		}
		reg_binding = rz_il_reg_binding_exactly(reg, count, cfg->reg_bindings);
	} else {
		reg_binding = rz_il_reg_binding_derive(reg);
	}
	if (!reg_binding) {
		goto new_real;
	}
new_real:
	rz_reg_free(reg);
	return reg_binding;
}

static void analysis_il_mem_free(void *e, void *user) {
	RzAnalysisILMem *mem = e;
	rz_buf_free(mem->base_buf);
}

static RzAnalysisILContext *analysis_il_context_resolve(RzAnalysis *a, bool isolated_io_cache) {
	rz_return_val_if_fail(a && a->cur && a->cur->il_config, NULL);
	RzAnalysisILContext *ctx = RZ_NEW0(RzAnalysisILContext);
	if (!ctx) {
		return NULL;
	}
	ctx->config = a->cur->il_config(a);
	if (!ctx->config) {
		goto err_ctx;
	}
	ctx->reg_binding = setup_reg_binding(a, ctx->config);
	if (!ctx->reg_binding) {
		goto err_config;
	}

	rz_vector_init(&ctx->memory, sizeof(RzAnalysisILMem), analysis_il_mem_free, NULL);

	// Currently only a single memory bound to io is supported. More could be added here.
	RzAnalysisILMem *io_mem = rz_vector_push(&ctx->memory, NULL);
	if (!io_mem) {
		goto err_reg_binding;
	}
	io_mem->type = RZ_ANALYSIS_IL_MEM_TYPE_IO;
	io_mem->key_size = ctx->config->mem_key_size;
	io_mem->base_buf = isolated_io_cache ? rz_buf_new_with_io_cache(&a->iob) : rz_buf_new_with_io(&a->iob);
	if (!io_mem->base_buf) {
		goto err_memory;
	}
	return ctx;
err_memory:
	rz_vector_fini(&ctx->memory);
err_reg_binding:
	rz_il_reg_binding_free(ctx->reg_binding);
err_config:
	rz_analysis_il_config_free(ctx->config);
err_ctx:
	free(ctx);
	return NULL;
}

/**
 * \brief Resolve a concrete IL context backed directly by `RZ_BUFFER_IO`
 *
 * Uses `rz_buf_new_with_io(&a->iob)`, so writes go straight through `a->iob`
 * (including global `io.cache` if enabled). Accepts an unbound `a->iob` with
 * `io == NULL`, which callers such as `rz-asm` rely on when validating IL
 * without an `RzIO` instance. Use `rz_analysis_il_context_resolve_isolated()`
 * when writes must stay private to one VM.
 *
 * \param a Pointer to the RzAnalysis instance
 * \return Newly allocated IL context, or NULL on error
 */
RZ_API RZ_OWN RzAnalysisILContext *rz_analysis_il_context_resolve(RzAnalysis *a) {
	return analysis_il_context_resolve(a, false);
}

/**
 * \brief Resolve a concrete IL context backed by an isolated per-VM IO write cache
 *
 * Uses `rz_buf_new_with_io_cache(&a->iob)` (`RZ_BUFFER_IO_CACHE`), which requires
 * a bound `a->iob` with non-NULL `io` (unlike `rz_analysis_il_context_resolve()`,
 * which allows `io == NULL` for headless IL validation in tools like `rz-asm`).
 * The overlay is copy-on-write per written range, not a snapshot: unwritten bytes
 * still read live from `RzIO` (including global `io.cache` if enabled). Writes stay
 * local to this context, and writes to unmapped ranges are rejected without emitting
 * a `mem_write` event; guest permissions are not enforced by `RzIO`.
 *
 * \param a Pointer to the RzAnalysis instance
 * \return Newly allocated isolated IL context, or NULL on error
 */
RZ_API RZ_OWN RzAnalysisILContext *rz_analysis_il_context_resolve_isolated(RZ_NONNULL RzAnalysis *a) {
	return analysis_il_context_resolve(a, true);
}

RZ_API void rz_analysis_il_context_free(RzAnalysisILContext *ctx) {
	if (!ctx) {
		return;
	}
	rz_analysis_il_config_free(ctx->config);
	rz_il_reg_binding_free(ctx->reg_binding);
	rz_vector_fini(&ctx->memory);
	free(ctx);
}

/// @}

/////////////////////////////////////////////////////////
/**
 * \name Analysis IL VM
 * @{
 */

static void setup_vm_from_context(RzAnalysis *analysis, RzAnalysisILVM *vm, RZ_OWN RzAnalysisILContext *ctx);
static void setup_vm_init_state(RzAnalysisILVM *vm, RZ_NULLABLE RzAnalysisILInitState *is, RZ_NULLABLE RzReg *reg);

static RzAnalysisILVM *analysis_il_vm_new(RzAnalysis *a, RZ_NULLABLE RzReg *init_state_reg, bool isolated_io_cache) {
	rz_return_val_if_fail(a && a->cur && a->cur->il_config, NULL);
	RzAnalysisILContext *context = analysis_il_context_resolve(a, isolated_io_cache);
	if (!context) {
		return NULL;
	}
	RzAnalysisILVM *r = RZ_NEW0(RzAnalysisILVM);
	if (!r) {
		goto ruby_pool;
	}
	setup_vm_from_context(a, r, context);
	if (!r->vm) {
		free(r);
		r = NULL;
		goto ruby_pool;
	}
	setup_vm_init_state(r, context->config->init_state, init_state_reg);
	return r;
ruby_pool:
	rz_analysis_il_context_free(context);
	return NULL;
}

/**
 * \brief Create and initialize an RzAnalysisILVM backed directly by `RZ_BUFFER_IO`
 *
 * Uses the current arch/cpu/bits configuration and plugin. Memory writes go
 * directly to `a->iob` (or global `io.cache` if enabled), and `a->iob.io` may be
 * NULL (relied on by `rz-asm` when validating IL without an `RzIO` instance).
 * Use `rz_analysis_il_vm_new_isolated()` when running independent VMs whose writes
 * must not affect `RzIO` or each other.
 *
 * \param a Pointer to the RzAnalysis instance
 * \param init_state_reg optional RzReg to take variable values from, unless the plugin overrides them using RzAnalysisILInitState
 * \return Pointer to the new RzAnalysisILVM instance, or NULL on error
 */
RZ_API RZ_OWN RzAnalysisILVM *rz_analysis_il_vm_new(RzAnalysis *a, RZ_NULLABLE RzReg *init_state_reg) {
	return analysis_il_vm_new(a, init_state_reg, false);
}

/**
 * \brief Create and initialize an RzAnalysisILVM with an isolated per-VM IO write cache.
 *
 * Uses `rz_buf_new_with_io_cache()` (`RZ_BUFFER_IO_CACHE`), which requires a
 * non-NULL `a->iob.io` (unlike `rz_analysis_il_vm_new()`). Multiple isolated VMs
 * can execute over the same `RzIO` without enabling global `io.cache` or
 * interfering with each other's memory writes. The overlay is copy-on-write per
 * written range, not a snapshot: unwritten bytes still read live from `RzIO`
 * (including global `io.cache` if enabled). Writes to unmapped ranges are rejected
 * without altering the cache, `RzIO`, or emitting a `mem_write` event; guest
 * permissions are not enforced by `RzIO`.
 *
 * \param a Pointer to the RzAnalysis instance
 * \param init_state_reg optional RzReg to take variable values from, unless the plugin overrides them using RzAnalysisILInitState
 * \return Pointer to the new RzAnalysisILVM instance, or NULL on error
 */
RZ_API RZ_OWN RzAnalysisILVM *rz_analysis_il_vm_new_isolated(RZ_NONNULL RzAnalysis *a, RZ_NULLABLE RzReg *init_state_reg) {
	return analysis_il_vm_new(a, init_state_reg, true);
}

/**
 * Frees an RzAnalysisILVM instance
 */
RZ_API void rz_analysis_il_vm_free(RZ_NULLABLE RzAnalysisILVM *vm) {
	if (!vm) {
		return;
	}
	rz_il_vm_free(vm->vm);
	rz_analysis_il_context_free(vm->ctx);
	free(vm);
}

struct rz_analysis_il_vm_snapshot_t {
	ut32 pc_len;
	RzILVMSnapshot *vm_snap;
	RzBufIOCacheSnapshot *io_snap;
};

static RzBuffer *analysis_il_vm_get_io_cache_buf(RzAnalysisILVM *vm) {
	RzILMem *mem0 = rz_il_vm_get_mem(vm->vm, 0);
	if (!mem0 || !mem0->buf || rz_buf_type(mem0->buf) != RZ_BUFFER_IO_CACHE) {
		return NULL;
	}
	return mem0->buf;
}

/**
 * \brief Capture a checkpoint snapshot of \p vm's CPU state and isolated IO write cache.
 *
 * When \p vm was created with rz_analysis_il_vm_new_isolated(), both its RzILVM
 * registers/PC and its RZ_BUFFER_IO_CACHE write overlay are snapshotted together.
 * For non-isolated VMs, only the RzILVM state is snapshotted.
 */
RZ_API RZ_OWN RzAnalysisILVMSnapshot *rz_analysis_il_vm_snapshot_new(RZ_NONNULL RzAnalysisILVM *vm) {
	rz_return_val_if_fail(vm && vm->vm, NULL);
	RzAnalysisILVMSnapshot *snap = RZ_NEW0(RzAnalysisILVMSnapshot);
	if (!snap) {
		return NULL;
	}
	snap->pc_len = rz_il_vm_get_pc_len(vm->vm);
	snap->vm_snap = rz_il_vm_snapshot_new(vm->vm);
	RzBuffer *io_cache = analysis_il_vm_get_io_cache_buf(vm);
	snap->io_snap = (snap->vm_snap && io_cache) ? rz_buf_io_cache_snapshot_new(io_cache) : NULL;
	if (!snap->vm_snap || (io_cache && !snap->io_snap)) {
		rz_analysis_il_vm_snapshot_free(snap);
		return NULL;
	}
	return snap;
}

/**
 * \brief Roll back \p vm's CPU state and isolated IO write cache to \p snap atomically.
 *
 * Prepares the replacement IO cache overlay before restoring CPU state and commits
 * it only after CPU restore succeeds, so errors leave both CPU and memory untouched.
 * Callers mirroring VM registers into an external RzReg should call
 * rz_analysis_il_vm_sync_to_reg() after a successful restore.
 */
RZ_API bool rz_analysis_il_vm_snapshot_restore(RZ_NONNULL RzAnalysisILVM *vm, RZ_NONNULL const RzAnalysisILVMSnapshot *snap) {
	rz_return_val_if_fail(vm && vm->vm && snap && snap->vm_snap, false);
	if (rz_il_vm_get_pc_len(vm->vm) != snap->pc_len) {
		return false;
	}
	RzBuffer *io_cache = analysis_il_vm_get_io_cache_buf(vm);
	if ((io_cache != NULL) != (snap->io_snap != NULL)) {
		return false;
	}
	RzBufIOCachePrepared *prepared = NULL;
	if (io_cache) {
		prepared = rz_buf_io_cache_snapshot_prepare(io_cache, snap->io_snap);
		if (!prepared) {
			return false;
		}
	}
	if (!rz_il_vm_snapshot_restore(vm->vm, snap->vm_snap)) {
		rz_buf_io_cache_prepared_free(prepared);
		return false;
	}
	if (prepared) {
		rz_buf_io_cache_snapshot_commit(io_cache, prepared);
	}
	return true;
}

/**
 * \brief Free an RzAnalysisILVMSnapshot created by rz_analysis_il_vm_snapshot_new().
 */
RZ_API void rz_analysis_il_vm_snapshot_free(RZ_NULLABLE RzAnalysisILVMSnapshot *snap) {
	if (!snap) {
		return;
	}
	rz_il_vm_snapshot_free(snap->vm_snap);
	rz_buf_io_cache_snapshot_free(snap->io_snap);
	free(snap);
}

/**
 * \brief Export coalesced dirty memory regions written by an isolated RzAnalysisILVM.
 *
 * Returns a sorted vector of RzBufIOCacheDirtyRegion entries for isolated VMs,
 * or NULL if \p vm is not backed by an RZ_BUFFER_IO_CACHE buffer.
 */
RZ_API RZ_OWN RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *rz_analysis_il_vm_get_dirty_mem(RZ_NONNULL RzAnalysisILVM *vm) {
	rz_return_val_if_fail(vm && vm->vm, NULL);
	RzBuffer *io_cache = analysis_il_vm_get_io_cache_buf(vm);
	if (!io_cache) {
		return NULL;
	}
	return rz_buf_io_cache_get_dirty_regions(io_cache);
}

static void setup_vm_from_context(RzAnalysis *analysis, RzAnalysisILVM *vm, RZ_OWN RzAnalysisILContext *ctx) {
	vm->vm = rz_il_vm_new(0, ctx->config->pc_size, ctx->config->big_endian, get_halt_exc_options(&analysis->coreb, analysis->core));
	if (!vm->vm) {
		return;
	}
	vm->ctx = ctx;
	rz_il_vm_setup_reg_binding(vm->vm, ctx->reg_binding);
	for (RzILMemIndex i = 0; i < (RzILMemIndex)rz_vector_len(&ctx->memory); i++) {
		RzAnalysisILMem *analysis_mem = rz_vector_index_ptr(&ctx->memory, i);
		if (!analysis_mem->base_buf) {
			// Memories without a backing buffer are supported by the API, but not yet the implementation
			rz_warn_if_reached();
			continue;
		}
		rz_il_vm_add_mem(vm->vm, 0, rz_il_mem_new_borrowed(analysis_mem->base_buf, analysis_mem->key_size));
	}
	void **it;
	rz_pvector_foreach (&ctx->config->labels, it) {
		RzILEffectLabel *lbl = *it;
		rz_il_vm_add_label(vm->vm, rz_il_effect_label_dup(lbl));
	}
}

static void setup_vm_init_state(RzAnalysisILVM *vm, RZ_NULLABLE RzAnalysisILInitState *is, RZ_NULLABLE RzReg *reg) {
	if (reg) {
		rz_il_vm_sync_from_reg(vm->vm, vm->ctx->reg_binding, reg);
	}
	if (is) {
		RzAnalysisILInitStateVar *v;
		rz_vector_foreach (&is->vars, v) {
			rz_il_vm_set_global_var(vm->vm, v->name, rz_il_value_dup(v->val));
		}
		if (is->cb) {
			is->cb(vm, reg);
		}
	}
}

/**
 * Set the values of all variables in \p vm that are bound to registers and PC to the respective contents from \p reg.
 *
 * This is like the low-level `rz_il_vm_sync_from_reg()`, but uses the binding that is part of \p vm.
 * See its documentation for details.
 */
RZ_API void rz_analysis_il_vm_sync_from_reg(RzAnalysisILVM *vm, RZ_NONNULL RzReg *reg) {
	rz_return_if_fail(vm && reg);
	rz_il_vm_sync_from_reg(vm->vm, vm->ctx->reg_binding, reg);
}

/**
 * Set the values of all bound regs in \p reg to the respective variable or PC contents in \p vm.
 *
 * This is like the low-level `rz_il_vm_sync_to_reg()`, but uses the binding that is part of \p vm.
 * See its documentation for details.
 *
 * \return whether the sync was cleanly applied without errors or adjustments
 */
RZ_API bool rz_analysis_il_vm_sync_to_reg(RzAnalysisILVM *vm, RZ_NONNULL RzReg *reg) {
	rz_return_val_if_fail(vm && reg, false);
	return rz_il_vm_sync_to_reg(vm->vm, vm->ctx->reg_binding, reg);
}

static void il_events(RzILVM *vm, RzStrBuf *sb) {
	void **it;
	rz_pvector_foreach (vm->events, it) {
		RzILEvent *evt = *it;
		rz_il_event_stringify(evt, sb);
		rz_strbuf_append(sb, "\n");
	}
}

static void analysis_il_vm_fetch_code(RzAnalysis *analysis, RzAnalysisILVM *vm, ut64 addr, ut8 *code, size_t len) {
	// Memory index 0 is assumed to hold the VM's code space (currently the only
	// memory registered by setup_vm_from_context()).
	// Only route through mem0->buf for non-RZ_BUFFER_IO backends (e.g. isolated
	// IO cache); standard RZ_BUFFER_IO VMs keep using analysis->cb.read_at to
	// preserve unbound a->iob compatibility and > ST64_MAX addresses.
	RzILMem *mem0 = rz_il_vm_get_mem(vm->vm, 0);
	if (mem0 && mem0->buf && rz_buf_type(mem0->buf) != RZ_BUFFER_IO) {
		rz_buf_read_at(mem0->buf, addr, code, len);
	} else {
		analysis->cb.read_at(analysis, addr, code, len);
	}
}

static RzAnalysisILStepResult analysis_il_vm_step_while(
	RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisILVM *vm, RZ_NULLABLE RzReg *reg,
	bool with_events, RZ_NONNULL RzCons *cons, RZ_NONNULL RzAnalysisILVMCondCallback cond, RZ_NULLABLE void *user) {

	rz_return_val_if_fail(analysis && vm, false);
	RzAnalysisPlugin *cur = analysis->cur;
	if (!cur || !analysis->cb.read_at) {
		return RZ_ANALYSIS_IL_STEP_RESULT_NOT_SET_UP;
	}

	if (reg) {
		rz_analysis_il_vm_sync_from_reg(vm, reg);
	}

	RzAnalysisOp op = { 0 };
	RzAnalysisILStepResult res = RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS;
	while (cond(vm, user)) {
		ut64 addr = rz_bv_to_ut64(vm->vm->pc);
		ut8 code[32] = { 0 };
		analysis_il_vm_fetch_code(analysis, vm, addr, code, sizeof(code));
		int r = rz_analysis_op(analysis, &op, addr, code, sizeof(code), RZ_ANALYSIS_OP_MASK_IL | RZ_ANALYSIS_OP_MASK_HINT | RZ_ANALYSIS_OP_MASK_DISASM);

		if (r < 0) {
			res = RZ_ANALYSIS_IL_STEP_INVALID_OP;
			break;
		} else if (!op.il_op) {
			res = RZ_ANALYSIS_IL_STEP_UNIMPLEMENTED_IL;
			break;
		} else if (!rz_il_vm_step(vm->vm, op.il_op, addr + (op.size > 0 ? op.size : 1))) {
			res = RZ_ANALYSIS_IL_STEP_IL_RUNTIME_ERROR;
			break;
		}

		if (!with_events) {
			rz_analysis_op_fini(&op);
			continue;
		}

		RzStrBuf sb = { 0 };
		rz_strbuf_init(&sb);
		rz_il_op_effect_stringify(op.il_op, &sb, false);
		rz_strbuf_append(&sb, "\n");
		il_events(vm->vm, &sb);

		rz_cons_printf(cons, "0x%08" PFMT64x " [", addr);
		for (int i = 0; i < op.size; ++i) {
			rz_cons_printf(cons, "%02x", code[i]);
		}
		rz_cons_printf(cons, "] %s\n%s\n", op.mnemonic, rz_strbuf_get(&sb));
		rz_cons_flush(cons);
		rz_strbuf_fini(&sb);
		rz_analysis_op_fini(&op);
	}
	rz_analysis_op_fini(&op);
	if (reg) {
		rz_analysis_il_vm_sync_to_reg(vm, reg);
	}
	return res;
}

/**
 * \brief Repeatedly perform steps in the VM until the \p cond callback returns false
 *
 * \param analysis Pointer to an RzAnalysis struct, likely representing the analysis context.
 * \param vm Pointer to an RzAnalysisILVM struct, representing the IL virtual machine to be stepped.
 * \param reg Optional pointer to an RzReg struct, potentially holding register values to be used during the step.
 * \param cond Pointer to a function that determines the loop's continuation condition. This function takes two arguments:
 *          * vm: Pointer to the same RzAnalysisILVM struct passed to rz_analysis_il_vm_step_while.
 *          * user: Pointer to user-provided data that can be used by the condition function.
 * \param user Pointer to user-defined data that can be passed to the condition function.
 *
 * \return RZ_ANALYSIS_IL_STEP_RESULT: Enumeration value indicating the outcome of the stepping operation.
 *         Possible values (implementation specific):
 *             - RZ_ANALYSIS_IL_STEP_OK: Successful execution of the while loop step.
 *             - RZ_ANALYSIS_IL_STEP_ERROR: Encountered an error during execution.
 *             - RZ_ANALYSIS_IL_STEP_INVALID: Invalid arguments or state resulted in undefined behavior.
 */
RZ_API RzAnalysisILStepResult rz_analysis_il_vm_step_while(
	RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisILVM *vm, RZ_NULLABLE RzReg *reg, RZ_NONNULL RZ_BORROW RzCons *cons,
	RZ_NONNULL RzAnalysisILVMCondCallback cond, RZ_NULLABLE void *user) {
	return analysis_il_vm_step_while(analysis, vm, reg, false, cons, cond, user);
}

/**
 * \brief Repeatedly perform steps in the VM until the \p cond callback returns false
 *        and output VM changes (read & write)
 *
 * \param analysis Pointer to an RzAnalysis struct, likely representing the analysis context.
 * \param vm Pointer to an RzAnalysisILVM struct, representing the IL virtual machine to be stepped.
 * \param reg Optional pointer to an RzReg struct, potentially holding register values to be used during the step.
 * \param cond Pointer to a function that determines the loop's continuation condition. This function takes two arguments:
 *          * vm: Pointer to the same RzAnalysisILVM struct passed to rz_analysis_il_vm_step_while.
 *          * user: Pointer to user-provided data that can be used by the condition function.
 * \param user Pointer to user-defined data that can be passed to the condition function.
 *
 * \return RZ_ANALYSIS_IL_STEP_RESULT: Enumeration value indicating the outcome of the stepping operation.
 *         Possible values (implementation specific):
 *             - RZ_ANALYSIS_IL_STEP_OK: Successful execution of the while loop step.
 *             - RZ_ANALYSIS_IL_STEP_ERROR: Encountered an error during execution.
 *             - RZ_ANALYSIS_IL_STEP_INVALID: Invalid arguments or state resulted in undefined behavior.
 */
RZ_API RzAnalysisILStepResult rz_analysis_il_vm_step_while_with_events(
	RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisILVM *vm, RZ_NULLABLE RzReg *reg, RZ_NONNULL RZ_BORROW RzCons *cons,
	RZ_NONNULL RzAnalysisILVMCondCallback cond, RZ_NULLABLE void *user) {
	return analysis_il_vm_step_while(analysis, vm, reg, true, cons, cond, user);
}

static bool step_cond_once(RzAnalysisILVM *vm, void *user) {
	bool *stepped = user;
	if (*stepped) {
		return false;
	}
	*stepped = true;
	return true;
}

/**
 * Perform a single step in the VM
 *
 * If given, this syncs the contents of \p reg into the vm.
 * Then it disassembles an instruction at the program counter of the vm and executes it.
 * Finally the contents are optionally synced back to \p reg.
 *
 * \return an indicator for which error occurred, if any
 */
RZ_API RzAnalysisILStepResult rz_analysis_il_vm_step(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisILVM *vm, RZ_NULLABLE RzReg *reg, RZ_NONNULL RZ_BORROW RzCons *cons) {
	bool stepped = false;
	return rz_analysis_il_vm_step_while(analysis, vm, reg, cons, step_cond_once, &stepped);
}

/// @}

/////////////////////////////////////////////////////////
/**
 * \name Global, user-faced VM setup
 * @{
 */

/**
 * (Re)initialize the global user-faced vm
 * \return whether the init succeeded
 */
RZ_API bool rz_analysis_il_vm_setup(RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, false);
	rz_analysis_il_vm_cleanup(analysis);
	if (!analysis->cur || !analysis->cur->il_config) {
		RZ_LOG_WARN("Could not set up VM. Analysis plugin or RZIL config was NULL.\n");
		return false;
	}
	analysis->il_vm = rz_analysis_il_vm_new(analysis, analysis->reg);
	if (analysis->il_vm) {
		// rz_analysis_il_vm_new merges the contents of analysis->reg with the plugin's optional RzAnalysisILInitState
		// Now sync the merged state back:
		rz_il_vm_sync_to_reg(analysis->il_vm->vm, analysis->il_vm->ctx->reg_binding, analysis->reg);
	}
	return !!analysis->il_vm;
}

/**
 * Destroy the global user-faced vm
 */
RZ_API void rz_analysis_il_vm_cleanup(RzAnalysis *analysis) {
	rz_return_if_fail(analysis);
	rz_analysis_il_vm_free(analysis->il_vm);
	analysis->il_vm = NULL;
}

static bool analysis_il_vm_set(RzAnalysis *analysis, const char *var_name, RzILVal *val) {
	if (!val) {
		return false;
	}

	rz_il_vm_set_global_var(analysis->il_vm->vm, var_name, val);
	rz_analysis_il_vm_sync_to_reg(analysis->il_vm, analysis->reg);
	return true;
}

/**
 * \brief Set a vm variable to a given unsigned value
 * \return whether the set succeeded
 *
 * Sets the given var, or "PC" to the given value.
 * The type of the variable is handled dynamically.
 * This is intended for setting from user input only.
 */
RZ_API bool rz_analysis_il_vm_set_unsigned(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const char *var_name, ut64 value) {
	rz_return_val_if_fail(analysis, false);
	if (!analysis->il_vm || RZ_STR_ISEMPTY(var_name)) {
		return false;
	}

	if (RZ_STR_EQ(var_name, "PC")) {
		RzILVM *vm = analysis->il_vm->vm;
		rz_bv_set_from_ut64(vm->pc, value);
		return true;
	}

	RzILVar *var = rz_il_vm_get_var(analysis->il_vm->vm, RZ_IL_VAR_KIND_GLOBAL, var_name);
	if (!var || var->sort.type != RZ_IL_TYPE_PURE_BITVECTOR) {
		RZ_LOG_ERROR("RzIL: cannot set non-bitvector var with a bitvector\n");
		return false;
	}

	RzILVal *val = rz_il_value_new_bitv(rz_bv_new_from_ut64(var->sort.props.bv.length, value));
	return analysis_il_vm_set(analysis, var_name, val);
}

/**
 * \brief Set a vm variable to a given boolean value
 * \return whether the set succeeded
 */
RZ_API bool rz_analysis_il_vm_set_bool(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const char *var_name, bool value) {
	rz_return_val_if_fail(analysis && var_name, false);
	if (!analysis->il_vm || RZ_STR_ISEMPTY(var_name)) {
		return false;
	}

	RzILVar *var = rz_il_vm_get_var(analysis->il_vm->vm, RZ_IL_VAR_KIND_GLOBAL, var_name);
	if (!var || var->sort.type != RZ_IL_TYPE_PURE_BOOL) {
		RZ_LOG_ERROR("RzIL: cannot set non-bool var with a bool\n");
		return false;
	}

	RzILVal *val = rz_il_value_new_bool(rz_il_bool_new(value));
	return analysis_il_vm_set(analysis, var_name, val);
}

/**
 * \brief Set a vm variable to a given float value
 * \return whether the set succeeded
 */
RZ_API bool rz_analysis_il_vm_set_float(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const char *var_name, long double value) {
	rz_return_val_if_fail(analysis && var_name, false);
	if (!analysis->il_vm || RZ_STR_ISEMPTY(var_name)) {
		return false;
	}

	RzILVar *var = rz_il_vm_get_var(analysis->il_vm->vm, RZ_IL_VAR_KIND_GLOBAL, var_name);
	if (!var || var->sort.type != RZ_IL_TYPE_PURE_FLOAT) {
		RZ_LOG_ERROR("RzIL: cannot set non-float var with a float\n");
		return false;
	}

	RzFloat *vfloat = NULL;
	switch (var->sort.props.f.format) {
	case RZ_FLOAT_IEEE754_BIN_32:
		vfloat = rz_float_new_from_f32(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_64:
		vfloat = rz_float_new_from_f64(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_80:
		vfloat = rz_float_new_from_f80(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_128:
		vfloat = rz_float_new_from_f128(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_16:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_BIN_16 is not supported\n");
		return false;
	case RZ_FLOAT_IEEE754_DEC_64:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_DEC_64 is not supported\n");
		return false;
	case RZ_FLOAT_IEEE754_DEC_128:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_DEC_128 is not supported\n");
		return false;
	default:
		RZ_LOG_ERROR("RzIL: Set float var from %u supported\n", (ut32)var->sort.props.f.format);
		return false;
	}

	RzILVal *val = rz_il_value_new_float(vfloat);
	return analysis_il_vm_set(analysis, var_name, val);
}

/// @}
