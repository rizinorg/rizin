// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "core_private.h"

typedef enum rz_il_unicode_colorify_state_t {
	UNICODE_COLORIFY_STATE_DEFAULT,
	UNICODE_COLORIFY_STATE_VARNAME,
	UNICODE_COLORIFY_STATE_NUMBER,
	UNICODE_COLORIFY_STATE_IL_OP,
	UNICODE_COLORIFY_STATE_PARENTHESIS
} RzILUnicodeColorifyState;

typedef struct il_print_t {
	RzOutputMode mode;
	const char *name;
	void *ptr;
} ILPrint;

#define p_sb(x)  ((RzStrBuf *)x)
#define p_tbl(x) ((RzTable *)x)
#define p_pj(x)  ((PJ *)x)

static void rzil_print_register_bool(RzCons *cons, bool value, ILPrint *p) {
	switch (p->mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		rz_strbuf_appendf(p_sb(p->ptr), " %s: %s", p->name, rz_str_bool(value));
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(p_tbl(p->ptr), "sss", p->name, "bool", rz_str_bool(value));
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_kb(p_pj(p->ptr), p->name, value);
		break;
	default:
		rz_cons_printf(cons, "%s\n", rz_str_bool(value));
		break;
	}
}

static void rzil_print_register_bitv(RzCons *cons, RzBitVector *number, ILPrint *p) {
	char *hex = rz_bv_as_hex_string(number, true);
	switch (p->mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		rz_strbuf_appendf(p_sb(p->ptr), " %s: %s", p->name, hex);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(p_tbl(p->ptr), "sss", p->name, "bitv", hex);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_ks(p_pj(p->ptr), p->name, hex);
		break;
	default:
		rz_cons_printf(cons, "%s\n", hex);
		break;
	}
	free(hex);
}

static void rzil_print_register_float(RzCons *cons, RzFloat *number, ILPrint *p) {
	char *hex = rz_float_as_hex_string(number, true);
	switch (p->mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		rz_strbuf_appendf(p_sb(p->ptr), " %s: %s", p->name, hex);
		break;
	case RZ_OUTPUT_MODE_TABLE:
		rz_table_add_rowf(p_tbl(p->ptr), "sss", p->name, "float", hex);
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_ks(p_pj(p->ptr), p->name, hex);
		break;
	default:
		rz_cons_printf(cons, "%s\n", hex);
		break;
	}
	free(hex);
}

static int compare_strings(const RzILVar *v1, const RzILVar *v2, RZ_UNUSED void *user) {
	return strcmp(v1->name, v2->name);
}

/**
 * \brief Print the current RzIL VM variable state (or a single variable).
 *
 * \param core RzCore instance
 * \param var_name Optional variable name to print, or NULL for all variables
 * \param mode Output formatting mode
 * \return true on success, or false if the RzIL VM is not initialized
 */
RZ_IPI bool rz_core_analysis_il_vm_status(RzCore *core, const char *var_name, RzOutputMode mode) {
	RzAnalysisILVM *vm = rz_analysis_get_il_vm(core->analysis);
	if (!vm) {
		RZ_LOG_ERROR("RzIL: Run 'aezi' first to initialize the VM\n");
		return false;
	}

	ILPrint p = { 0 };
	p.mode = mode;

	switch (mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		p.ptr = rz_strbuf_new("");
		break;
	case RZ_OUTPUT_MODE_TABLE:
		p.ptr = rz_table_new();
		rz_table_set_columnsf(p_tbl(p.ptr), "sss", "variable", "type", "value");
		break;
	case RZ_OUTPUT_MODE_JSON:
		p.ptr = pj_new();
		pj_o(p_pj(p.ptr));
		break;
	default:
		break;
	}

	if (!var_name || !strcmp(var_name, "PC")) {
		p.name = "PC";
		rzil_print_register_bitv(core->cons, vm->vm->pc, &p);
	}

	RzPVector *global_vars = rz_il_vm_get_all_vars(vm->vm, RZ_IL_VAR_KIND_GLOBAL);
	rz_pvector_sort(global_vars, (RzPVectorComparator)compare_strings, NULL);
	if (global_vars) {
		void **it;
		rz_pvector_foreach (global_vars, it) {
			RzILVar *var = *it;
			if (var_name && strcmp(var_name, var->name)) {
				continue;
			}
			p.name = var->name;
			RzILVal *val = rz_il_vm_get_var_value(vm->vm, RZ_IL_VAR_KIND_GLOBAL, var->name);
			if (!val) {
				continue;
			}
			switch (val->type) {
			case RZ_IL_TYPE_PURE_BITVECTOR:
				rzil_print_register_bitv(core->cons, val->data.bv, &p);
				break;
			case RZ_IL_TYPE_PURE_BOOL:
				rzil_print_register_bool(core->cons, val->data.b->b, &p);
				break;
			case RZ_IL_TYPE_PURE_FLOAT:
				rzil_print_register_float(core->cons, val->data.f, &p);
				break;
			default:
				rz_warn_if_reached();
				break;
			}
			if (var_name) {
				break;
			}
			if (rz_strbuf_length(p_sb(p.ptr)) > 95) {
				rz_cons_printf(core->cons, "%s\n", rz_strbuf_get(p_sb(p.ptr)));
				rz_strbuf_fini(p_sb(p.ptr));
			}
		}
		rz_pvector_free(global_vars);
	}

	char *out = NULL;
	switch (mode) {
	case RZ_OUTPUT_MODE_STANDARD:
		if (rz_strbuf_length(p_sb(p.ptr)) > 0) {
			out = rz_strbuf_drain(p_sb(p.ptr));
		} else {
			rz_strbuf_free(p_sb(p.ptr));
			return true;
		}
		break;
	case RZ_OUTPUT_MODE_TABLE:
		out = rz_table_tostring((RzTable *)p.ptr);
		rz_table_free(p_tbl(p.ptr));
		break;
	case RZ_OUTPUT_MODE_JSON:
		pj_end(p_pj(p.ptr));
		out = pj_drain(p_pj(p.ptr));
		break;
	default:
		return true;
	}

	rz_cons_printf(core->cons, "%s\n", out);
	free(out);
	return true;
}
#undef p_sb
#undef p_tbl
#undef p_pj

static bool step_assert_vm(RzCore *core) {
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	if (!il_vm) {
		RZ_LOG_ERROR("RzIL: Run 'aezi' first to initialize the VM\n");
		return false;
	}
	return true;
}

static bool step_handle_result(RzCore *core, RzAnalysisILStepResult r) {
	if (r == RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS) {
		rz_core_reg_update_flags(core);
		return true;
	}
	// Report the PC of the VM, which is where it stopped. The PC register can be
	// stale: when an architecture binds it as an IL variable, the sync from the
	// VM overwrites it with the old value of that variable.
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	ut64 pc = il_vm ? rz_bv_to_ut64(il_vm->vm->pc)
			: rz_reg_get_value_by_role(rz_analysis_get_reg(core->analysis), RZ_REG_NAME_PC);
	switch (r) {
	case RZ_ANALYSIS_IL_STEP_UNIMPLEMENTED_IL:
		RZ_LOG_ERROR("RzIL: lifting not implemented at address 0x%08" PFMT64x "\n", pc);
		break;
	case RZ_ANALYSIS_IL_STEP_INVALID_OP:
		RZ_LOG_ERROR("RzIL: invalid instruction at address 0x%08" PFMT64x "\n", pc);
		break;
	default:
		RZ_LOG_ERROR("RzIL: stepping failed with PC at 0x%" PFMT64x ".\n", pc);
		break;
	}
	return false;
}

typedef struct step_cond_ctx_t {
	RzCore *core;
	ut64 val;
	/// Only used in `step_until` functions; initialized to `max_steps + 1`
	/// so `0` unambiguously means the step limit was exceeded.
	ut64 remaining;
	/// Only used in `step_until` functions.
	bool has_limit;
} StepCondCtx;

static bool step_cond_n(RzAnalysisILVM *vm, void *user) {
	StepCondCtx *ctx = (StepCondCtx *)user;
	if (rz_interrupt_is_breaked(ctx->core->intr)) {
		rz_cons_printf(ctx->core->cons, "Stepping was interrupted.\n");
		return false;
	}
	if (!ctx->val) {
		return false;
	}
	ctx->val--;
	return true;
}

/**
 * Perform \p n steps starting at the PC given by analysis->reg in RzIL
 * \return false if an error occurred (e.g. invalid op)
 */
RZ_API bool rz_core_il_step(RZ_NONNULL RzCore *core, ut64 n) {
	rz_return_val_if_fail(core && n, false);
	if (!step_assert_vm(core)) {
		return false;
	}
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	RzReg *rreg = rz_analysis_get_reg(core->analysis);
	StepCondCtx ctx = {
		.core = core,
		.val = n
	};
	RzAnalysisILStepResult r = rz_analysis_il_vm_step_while(core->analysis, il_vm, rreg, core->cons,
		step_cond_n, &ctx);
	return step_handle_result(core, r);
}

/**
 * \brief Step condition callback enforcing destination PC, interrupt flag, and `rzil.step.max`.
 */
static bool step_cond_until(RzAnalysisILVM *vm, void *user) {
	StepCondCtx *ctx = (StepCondCtx *)user;
	if (rz_interrupt_is_breaked(ctx->core->intr)) {
		rz_cons_printf(ctx->core->cons, "Stepping was interrupted.\n");
		return false;
	}
	ut64 pc = rz_bv_to_ut64(vm->vm->pc);
	if (pc == ctx->val) {
		return false;
	}
	if (ctx->has_limit && !--ctx->remaining) {
		return false;
	}
	return true;
}

/**
 * \brief Step the RzIL VM until \p until is reached or \c rzil.step.max is exceeded.
 */
static bool core_il_step_until(RZ_NONNULL RzCore *core, ut64 until, bool with_events) {
	if (!step_assert_vm(core)) {
		return false;
	}
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	RzReg *rreg = rz_analysis_get_reg(core->analysis);
	st64 max_steps = (st64)rz_config_get_i(core->config, "rzil.step.max");
	StepCondCtx ctx = {
		.core = core,
		.val = until,
		.remaining = max_steps > 0 ? (ut64)max_steps + 1 : 0,
		.has_limit = max_steps > 0,
	};
	RzAnalysisILStepResult r;
	if (with_events) {
		r = rz_analysis_il_vm_step_while_with_events(core->analysis, il_vm, rreg, core->cons,
			step_cond_until, &ctx);
	} else {
		r = rz_analysis_il_vm_step_while(core->analysis, il_vm, rreg, core->cons,
			step_cond_until, &ctx);
	}
	if (!step_handle_result(core, r)) {
		return false;
	}
	if (ctx.has_limit && !ctx.remaining) {
		RZ_LOG_ERROR("RzIL: reached rzil.step.max limit (%" PFMT64u ") before reaching 0x%" PFMT64x "\n",
			(ut64)max_steps, until);
		return false;
	}
	return true;
}

/**
 * \brief Perform zero or more steps starting at the PC given by analysis->reg in RzIL
 * until reaching the given PC.
 *
 * Stepping stops with an error if \c rzil.step.max (when greater than 0) is reached
 * before \p until.
 *
 * \param core RzCore instance
 * \param until destination address where to stop
 * \return false if an error occurred (e.g. invalid op or \c rzil.step.max exceeded)
 */
RZ_API bool rz_core_il_step_until(RZ_NONNULL RzCore *core, ut64 until) {
	rz_return_val_if_fail(core && until, false);
	return core_il_step_until(core, until, false);
}

/**
 * \brief Perform zero or more steps starting at the PC given by analysis->reg in RzIL
 * until reaching the given PC and output VM changes (read & write).
 *
 * Stepping stops with an error if \c rzil.step.max (when greater than 0) is reached
 * before \p until.
 *
 * \param core RzCore instance
 * \param until destination address where to stop
 * \return false if an error occurred (e.g. invalid op or \c rzil.step.max exceeded)
 */
RZ_API bool rz_core_il_step_until_with_events(RZ_NONNULL RzCore *core, ut64 until) {
	rz_return_val_if_fail(core && until, false);
	return core_il_step_until(core, until, true);
}

/**
 * Perform a single step at the PC given by analysis->reg in RzIL and print any events that happened
 * \return false if an error occurred (e.g. invalid op)
 */
RZ_IPI bool rz_core_analysis_il_step_with_events(RzCore *core, PJ *pj) {
	if (!step_assert_vm(core)) {
		return false;
	}
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);

	if (!rz_core_il_step(core, 1)) {
		return false;
	}

	RzILVM *vm = il_vm->vm;

	RzStrBuf *sb = NULL;
	void **it;
	RzILEvent *evt;

	bool evt_read = rz_config_get_b(core->config, "rzil.step.events.read");
	bool evt_write = rz_config_get_b(core->config, "rzil.step.events.write");

	if (!evt_read && !evt_write) {
		RZ_LOG_ERROR("RzIL: cannot print events when all the events are disabled.\n");
		RZ_LOG_ERROR("RzIL: please set 'rzil.step.events.read' or/and 'rzil.step.events.write' to true and try again.\n");
		return false;
	}

	if (!pj) {
		sb = rz_strbuf_new("");
	}
	rz_pvector_foreach (vm->events, it) {
		evt = *it;
		if (!evt_read && (evt->type == RZ_IL_EVENT_MEM_READ || evt->type == RZ_IL_EVENT_VAR_READ)) {
			continue;
		} else if (!evt_write && (evt->type != RZ_IL_EVENT_MEM_READ && evt->type != RZ_IL_EVENT_VAR_READ)) {
			continue;
		}
		if (!pj) {
			rz_il_event_stringify(evt, sb);
			rz_strbuf_append(sb, "\n");
		} else {
			rz_il_event_json(evt, pj);
		}
	}
	if (!pj) {
		rz_cons_print(core->cons, rz_strbuf_get(sb));
		rz_strbuf_free(sb);
	}
	return true;
}

#define RZ_CORE_IL_SNIPPET_OP_BUF_SIZE     32
#define RZ_CORE_IL_SNIPPET_IL_CACHE_MAX    4096
#define RZ_CORE_IL_SNIPPET_CACHE_PROBE_MAX 64

typedef struct snippet_il_cache_entry_t {
	RzILOpEffect *il_op;
	ut64 jump;
	ut32 type;
	ut32 size;
} SnippetILCacheEntry;

typedef struct snippet_il_cache_t {
	HtUP /*<SnippetILCacheEntry *>*/ *entries;
	ut64 min_addr; ///< Inclusive lower bound across all cached entries
	ut64 max_end; ///< Inclusive upper bound (`addr + size - 1`) across all cached entries
	ut32 max_op_size; ///< Largest instruction size currently in the cache (0 when empty)
	ut32 max_entries; ///< Maximum cached entries retained before flushing
} SnippetILCache;

static void snippet_il_cache_entry_free(SnippetILCacheEntry *entry) {
	if (!entry) {
		return;
	}
	rz_il_op_effect_free(entry->il_op);
	free(entry);
}

static bool snippet_il_cache_init(SnippetILCache *cache, ut32 max_entries) {
	cache->entries = ht_up_new(NULL, (HtUPFreeValue)snippet_il_cache_entry_free);
	if (!cache->entries) {
		return false;
	}
	cache->min_addr = UT64_MAX;
	cache->max_end = 0;
	cache->max_op_size = 0;
	cache->max_entries = max_entries;
	return true;
}

static void snippet_il_cache_reset(SnippetILCache *cache) {
	ht_up_clear(cache->entries);
	cache->min_addr = UT64_MAX;
	cache->max_end = 0;
	cache->max_op_size = 0;
}

static void snippet_il_cache_fini(SnippetILCache *cache) {
	ht_up_free(cache->entries);
	cache->entries = NULL;
	cache->min_addr = UT64_MAX;
	cache->max_end = 0;
	cache->max_op_size = 0;
}

static inline ut64 snippet_range_end_inclusive(ut64 start, ut64 len) {
	rz_return_val_if_fail(len > 0, start);
	return (len - 1 > UT64_MAX - start) ? UT64_MAX : start + (len - 1);
}

static SnippetILCacheEntry *snippet_il_cache_put(SnippetILCache *cache, ut64 addr, RZ_OWN RzILOpEffect *il_op, ut64 jump, ut32 type, ut32 size) {
	if (cache->max_entries && ht_up_size(cache->entries) >= cache->max_entries) {
		snippet_il_cache_reset(cache);
	}
	SnippetILCacheEntry *entry = RZ_NEW0(SnippetILCacheEntry);
	if (!entry) {
		rz_il_op_effect_free(il_op);
		return NULL;
	}
	entry->il_op = il_op;
	entry->jump = jump;
	entry->type = type;
	entry->size = size;
	if (!ht_up_update(cache->entries, addr, entry)) {
		snippet_il_cache_entry_free(entry);
		return NULL;
	}
	ut64 end = snippet_range_end_inclusive(addr, size);
	if (addr < cache->min_addr) {
		cache->min_addr = addr;
	}
	if (end > cache->max_end) {
		cache->max_end = end;
	}
	if (size > cache->max_op_size) {
		cache->max_op_size = size;
	}
	return entry;
}

static void snippet_il_cache_invalidate_range(SnippetILCache *cache, ut64 w_start, ut64 w_len) {
	if (!w_len || !ht_up_size(cache->entries)) {
		return;
	}
	ut64 w_end = snippet_range_end_inclusive(w_start, w_len);
	if (w_end < cache->min_addr || w_start > cache->max_end) {
		return;
	}
	ut64 back = cache->max_op_size > 1 ? (ut64)(cache->max_op_size - 1) : 0;
	ut64 probe_start = w_start > back ? w_start - back : 0;
	if (w_end - probe_start >= RZ_CORE_IL_SNIPPET_CACHE_PROBE_MAX) {
		snippet_il_cache_reset(cache);
		return;
	}
	for (ut64 pc = probe_start;; pc++) {
		SnippetILCacheEntry *entry = ht_up_find(cache->entries, pc, NULL);
		if (entry && snippet_range_end_inclusive(pc, entry->size) >= w_start) {
			ht_up_delete(cache->entries, pc);
		}
		if (pc == w_end) {
			break;
		}
	}
	if (!ht_up_size(cache->entries)) {
		cache->min_addr = UT64_MAX;
		cache->max_end = 0;
		cache->max_op_size = 0;
	}
}

/*
 * Invalidate cached entries overlapping memory writes recorded on mem 0 during
 * the last step. Relies on vm->events capturing RZ_IL_EVENT_MEM_WRITE events.
 */
static void snippet_il_cache_invalidate_from_events(SnippetILCache *cache, const RzILVM *vm) {
	if (!vm->events || !ht_up_size(cache->entries)) {
		return;
	}
	void **it;
	rz_pvector_foreach (vm->events, it) {
		const RzILEvent *evt = *it;
		if (evt->type != RZ_IL_EVENT_MEM_WRITE || evt->data.mem_write.index != 0) {
			continue;
		}
		ut64 w_start = rz_bv_to_ut64(evt->data.mem_write.address);
		ut64 w_len = rz_bv_len_bytes(evt->data.mem_write.new_value);
		snippet_il_cache_invalidate_range(cache, w_start, w_len);
		if (!ht_up_size(cache->entries)) {
			break;
		}
	}
}

static void snippet_reg_free(RzCoreILSnippetReg *reg) {
	free(reg->name);
	free(reg->value);
	free(reg);
}

static void snippet_call_free(RzCoreILSnippetCall *call) {
	free(call->name);
	free(call);
}

static inline bool snippet_op_is_call(ut32 op_type) {
	ut32 base = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_CALL || base == RZ_ANALYSIS_OP_TYPE_UCALL ||
		base == RZ_ANALYSIS_OP_TYPE_CCALL || base == RZ_ANALYSIS_OP_TYPE_UCCALL;
}

static inline bool snippet_op_is_uncond_call(ut32 op_type) {
	ut32 base = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_CALL || base == RZ_ANALYSIS_OP_TYPE_UCALL;
}

static inline bool snippet_op_is_ret(ut32 op_type) {
	ut32 base = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_RET || base == RZ_ANALYSIS_OP_TYPE_CRET;
}

static char *snippet_resolve_call_name(RzCore *core, ut64 target) {
	if (target == UT64_MAX) {
		return NULL;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, target);
	if (fcn && fcn->name) {
		return rz_str_dup(fcn->name);
	}
	RzFlagItem *flag = rz_flag_get_at(core->flags, target, false);
	if (flag && flag->name) {
		return rz_str_dup(flag->name);
	}
	return NULL;
}

static bool snippet_record_call(RzCore *core, RzPVector /*<RzCoreILSnippetCall *>*/ *calls, ut64 from, ut64 to) {
	RzCoreILSnippetCall *call = RZ_NEW0(RzCoreILSnippetCall);
	if (!call) {
		return false;
	}
	call->from = from;
	call->to = to;
	call->name = snippet_resolve_call_name(core, to);
	if (!rz_pvector_push(calls, call)) {
		snippet_call_free(call);
		return false;
	}
	return true;
}

static bool snippet_val_is_nonzero(const RzILVal *val) {
	switch (val->type) {
	case RZ_IL_TYPE_PURE_BITVECTOR:
		return !rz_bv_is_zero_vector(val->data.bv);
	case RZ_IL_TYPE_PURE_BOOL:
		return val->data.b->b;
	case RZ_IL_TYPE_PURE_FLOAT:
		return !rz_float_is_zero(val->data.f);
	default:
		rz_warn_if_reached();
		return false;
	}
}

static char *snippet_val_to_str(const RzILVal *val) {
	switch (val->type) {
	case RZ_IL_TYPE_PURE_BITVECTOR:
		return rz_bv_as_hex_string(val->data.bv, true);
	case RZ_IL_TYPE_PURE_BOOL:
		return rz_str_dup(rz_str_bool(val->data.b->b));
	case RZ_IL_TYPE_PURE_FLOAT:
		return rz_float_as_hex_string(val->data.f, true);
	default:
		rz_warn_if_reached();
		return NULL;
	}
}

static void snippet_init_vars_fini_kv(HtSPKv *kv, RZ_UNUSED void *user) {
	free(kv->key);
	rz_il_value_free(kv->value);
}

static HtSP /*<char *, RzILVal *>*/ *snippet_capture_init_vars(RzILVM *vm) {
	RzPVector /*<RzILVar *>*/ *vars = rz_il_vm_get_all_vars(vm, RZ_IL_VAR_KIND_GLOBAL);
	if (!vars) {
		return NULL;
	}
	HtSPOptions opt = {
		.cmp = (HtSPComparator)strcmp,
		.dupkey = (HtSPDupKey)rz_str_dup,
		.calcsizeK = (HtSPCalcSizeK)strlen,
		.finiKV = snippet_init_vars_fini_kv,
	};
	ut32 initial_size = (ut32)RZ_MIN(rz_pvector_len(vars), (size_t)UT32_MAX);
	HtSP /*<char *, RzILVal *>*/ *map = ht_sp_new_opt_size(&opt, initial_size);
	if (!map) {
		rz_pvector_free(vars);
		return NULL;
	}
	void **it;
	rz_pvector_foreach (vars, it) {
		const RzILVar *var = *it;
		RzILVal *val = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var->name);
		if (!val) {
			continue;
		}
		RzILVal *dup = rz_il_value_dup(val);
		if (!dup || !ht_sp_insert(map, var->name, dup)) {
			rz_il_value_free(dup);
			rz_pvector_free(vars);
			ht_sp_free(map);
			return NULL;
		}
	}
	rz_pvector_free(vars);
	return map;
}

static RzPVector /*<RzCoreILSnippetReg *>*/ *snippet_collect_regs(RzILVM *vm, HtSP /*<char *, RzILVal *>*/ *init_vars) {
	RzPVector /*<RzCoreILSnippetReg *>*/ *out = rz_pvector_new((RzPVectorFree)snippet_reg_free);
	RzPVector /*<RzILVar *>*/ *vars = out ? rz_il_vm_get_all_vars(vm, RZ_IL_VAR_KIND_GLOBAL) : NULL;
	if (!vars) {
		rz_pvector_free(out);
		return NULL;
	}
	rz_pvector_sort(vars, (RzPVectorComparator)compare_strings, NULL);
	void **it;
	rz_pvector_foreach (vars, it) {
		const RzILVar *var = *it;
		RzILVal *cur = rz_il_vm_get_var_value(vm, RZ_IL_VAR_KIND_GLOBAL, var->name);
		if (!cur) {
			continue;
		}
		RzILVal *init = ht_sp_find(init_vars, var->name, NULL);
		bool changed = !init || !rz_il_value_eq(init, cur);
		if (!changed && !snippet_val_is_nonzero(cur)) {
			continue;
		}
		char *val_str = snippet_val_to_str(cur);
		if (!val_str) {
			rz_pvector_free(vars);
			rz_pvector_free(out);
			return NULL;
		}
		RzCoreILSnippetReg *reg = RZ_NEW0(RzCoreILSnippetReg);
		char *name_dup = reg ? rz_str_dup(var->name) : NULL;
		if (!name_dup) {
			free(reg);
			free(val_str);
			rz_pvector_free(vars);
			rz_pvector_free(out);
			return NULL;
		}
		reg->name = name_dup;
		reg->value = val_str;
		reg->changed = changed;
		if (!rz_pvector_push(out, reg)) {
			snippet_reg_free(reg);
			rz_pvector_free(vars);
			rz_pvector_free(out);
			return NULL;
		}
	}
	rz_pvector_free(vars);
	return out;
}

static char *snippet_bytes_to_hex(const ut8 *data, ut64 size) {
	if (size >= (ut64)((INT_MAX - 1) / 2)) {
		return NULL;
	}
	return rz_hex_bin2strdup(data, (int)size);
}

static char *snippet_bytes_to_ascii(const ut8 *data, ut64 size) {
	if (size >= SIZE_MAX) {
		return NULL;
	}
	char *ascii = malloc((size_t)size + 1);
	if (!ascii) {
		return NULL;
	}
	for (ut64 i = 0; i < size; i++) {
		ascii[i] = IS_PRINTABLE(data[i]) ? (char)data[i] : '.';
	}
	ascii[size] = '\0';
	return ascii;
}

/**
 * \brief Convert an RzCoreILSnippetStopReason to its canonical string name.
 */
RZ_API const char *rz_core_il_snippet_stop_reason_str(RzCoreILSnippetStopReason reason) {
	switch (reason) {
	case RZ_CORE_IL_SNIPPET_STOP_UNTIL_ADDR:
		return "until_addr";
	case RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS:
		return "max_steps";
	case RZ_CORE_IL_SNIPPET_STOP_RET:
		return "ret";
	case RZ_CORE_IL_SNIPPET_STOP_CALL:
		return "call";
	case RZ_CORE_IL_SNIPPET_STOP_UNIMPLEMENTED:
		return "unimplemented";
	case RZ_CORE_IL_SNIPPET_STOP_FAULT:
		return "fault";
	case RZ_CORE_IL_SNIPPET_STOP_INTERRUPTED:
		return "interrupted";
	default:
		rz_warn_if_reached();
		return "unknown";
	}
}

/**
 * \brief Free an RzCoreILSnippetResult returned by rz_core_il_run_snippet().
 */
RZ_API void rz_core_il_snippet_result_free(RZ_NULLABLE RzCoreILSnippetResult *res) {
	if (!res) {
		return;
	}
	rz_pvector_free(res->regs);
	rz_pvector_free(res->dirty_mem);
	rz_pvector_free(res->calls_hit);
	free(res);
}

/**
 * \brief Execute a bounded RzIL code snippet inside an isolated VM without mutating RzIO or RzReg.
 *
 * When \p opts->vm is NULL, creates a fresh isolated RzAnalysisILVM seeded from
 * \p core->analysis->reg and frees it on return. When \p opts->vm is provided and
 * \p opts->rollback is true, checkpoints \p opts->vm with rz_analysis_il_vm_snapshot_new()
 * before stepping and rolls it back after exporting registers, dirty memory, and calls.
 *
 * Stop semantics: unconditional `RET` (`stop_on_ret`) and unconditional `CALL`/`UCALL`
 * (`stop_on_call`) stop pre-execution before stepping the instruction, whereas conditional
 * `CRET` and `CCALL`/`UCCALL` step first and stop post-execution only when taken
 * (`next_pc != fallthrough`).
 */
RZ_API RZ_OWN RzCoreILSnippetResult *rz_core_il_run_snippet(RZ_NONNULL RzCore *core, RZ_NULLABLE const RzCoreILSnippetOptions *opts) {
	rz_return_val_if_fail(core && core->analysis, NULL);
	RzAnalysis *analysis = core->analysis;
	const RzAnalysisPlugin *plugin = rz_analysis_plugin_current(analysis);
	if (!plugin || !plugin->il_config || !core->io) {
		RZ_LOG_ERROR("RzIL: current architecture does not support RzIL emulation\n");
		return NULL;
	}

	RzCoreILSnippetOptions cfg = {
		.start_addr = core->offset,
		.until_addr = UT64_MAX,
		.max_steps = 0,
		.stop_on_ret = true,
		.stop_on_call = false,
		.vm = NULL,
		.rollback = false,
	};
	if (opts) {
		cfg = *opts;
		if (!cfg.vm && cfg.start_addr == UT64_MAX) {
			cfg.start_addr = core->offset;
		}
	}
	if (!cfg.max_steps) {
		st64 cfg_max = (st64)rz_config_get_integer(core->config, "rzil.step.max");
		cfg.max_steps = cfg_max > 0 ? (ut64)cfg_max : RZ_CORE_IL_SNIPPET_DEFAULT_MAX_STEPS;
	}

	RzAnalysisILVM *vm = cfg.vm;
	bool owns_vm = false;
	RzAnalysisILVMSnapshot *rollback_snap = NULL;
	HtSP /*<char *, RzILVal *>*/ *init_vars = NULL;
	RzCoreILSnippetResult *res = NULL;
	SnippetILCache il_cache = { 0 };

	if (vm) {
		if (!vm->vm || !vm->vm->pc) {
			return NULL;
		}
		if (cfg.rollback) {
			rollback_snap = rz_analysis_il_vm_snapshot_new(vm);
			if (!rollback_snap) {
				return NULL;
			}
		}
		if (cfg.start_addr != UT64_MAX) {
			rz_bv_set_from_ut64(vm->vm->pc, cfg.start_addr);
		}
	} else {
		vm = rz_analysis_il_vm_new_isolated(analysis, rz_analysis_get_reg(analysis));
		if (!vm) {
			return NULL;
		}
		owns_vm = true;
		rz_bv_set_from_ut64(vm->vm->pc, cfg.start_addr);
	}
	cfg.start_addr = rz_bv_to_ut64(vm->vm->pc);

	res = RZ_NEW0(RzCoreILSnippetResult);
	init_vars = res ? snippet_capture_init_vars(vm->vm) : NULL;
	if (res) {
		res->calls_hit = rz_pvector_new((RzPVectorFree)snippet_call_free);
	}
	if (!res || !init_vars || !res->calls_hit || !snippet_il_cache_init(&il_cache, RZ_CORE_IL_SNIPPET_IL_CACHE_MAX)) {
		goto err;
	}

	RzILMem *mem0 = rz_il_vm_get_mem(vm->vm, 0);
	bool use_io_cache = mem0 && mem0->buf && rz_buf_type(mem0->buf) == RZ_BUFFER_IO_CACHE;

	RzCoreILSnippetStopReason reason = RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS;
	ut64 steps = 0;
	RzAnalysisOp op = { 0 };
	while (true) {
		if (rz_interrupt_is_breaked(core->intr)) {
			reason = RZ_CORE_IL_SNIPPET_STOP_INTERRUPTED;
			break;
		}
		if (vm->vm->halt) {
			reason = RZ_CORE_IL_SNIPPET_STOP_FAULT;
			break;
		}
		ut64 addr = rz_bv_to_ut64(vm->vm->pc);
		if (cfg.until_addr != UT64_MAX && addr == cfg.until_addr) {
			reason = RZ_CORE_IL_SNIPPET_STOP_UNTIL_ADDR;
			break;
		}
		if (steps >= cfg.max_steps) {
			reason = RZ_CORE_IL_SNIPPET_STOP_MAX_STEPS;
			break;
		}

		SnippetILCacheEntry *cached = ht_up_find(il_cache.entries, addr, NULL);
		ut32 op_type;
		ut32 op_size;
		ut64 jump_target;
		RzILOpEffect *il_op;

		if (cached) {
			op_type = cached->type;
			op_size = cached->size;
			jump_target = cached->jump;
			il_op = cached->il_op;
		} else {
			if (!rz_io_has_range_perm(core->io, addr, 1, RZ_PERM_R)) {
				reason = RZ_CORE_IL_SNIPPET_STOP_FAULT;
				break;
			}

			ut8 code[RZ_CORE_IL_SNIPPET_OP_BUF_SIZE] = { 0 };
			bool fetched = false;
			if (use_io_cache) {
				fetched = rz_buf_read_at(mem0->buf, addr, code, sizeof(code)) > 0;
			} else {
				fetched = rz_io_read_at_mapped(core->io, addr, code, sizeof(code));
			}
			if (!fetched) {
				reason = RZ_CORE_IL_SNIPPET_STOP_FAULT;
				break;
			}

			rz_analysis_op_init(&op);
			int r = rz_analysis_op(analysis, &op, addr, code, sizeof(code),
				RZ_ANALYSIS_OP_MASK_IL | RZ_ANALYSIS_OP_MASK_HINT);
			op_type = op.type;
			ut32 base_type = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
			if (r <= 0 || base_type == RZ_ANALYSIS_OP_TYPE_ILL) {
				reason = RZ_CORE_IL_SNIPPET_STOP_FAULT;
				rz_analysis_op_fini(&op);
				break;
			}

			if (cfg.stop_on_ret && base_type == RZ_ANALYSIS_OP_TYPE_RET) {
				reason = RZ_CORE_IL_SNIPPET_STOP_RET;
				rz_analysis_op_fini(&op);
				break;
			}
			if (cfg.stop_on_call && snippet_op_is_uncond_call(op_type)) {
				ut64 target = op.jump;
				rz_analysis_op_fini(&op);
				if (!snippet_record_call(core, res->calls_hit, addr, target)) {
					goto err;
				}
				reason = RZ_CORE_IL_SNIPPET_STOP_CALL;
				break;
			}
			if (!op.il_op) {
				reason = RZ_CORE_IL_SNIPPET_STOP_UNIMPLEMENTED;
				rz_analysis_op_fini(&op);
				break;
			}

			op_size = op.size > 0 ? (ut32)op.size : 1;
			jump_target = op.jump;
			il_op = op.il_op;
			op.il_op = NULL;
			rz_analysis_op_fini(&op);

			if (!snippet_il_cache_put(&il_cache, addr, il_op, jump_target, op_type, op_size)) {
				goto err;
			}
		}

		ut64 fallthrough = addr + (ut64)op_size;
		bool stepped = rz_il_vm_step(vm->vm, il_op, fallthrough);
		if (!stepped) {
			reason = RZ_CORE_IL_SNIPPET_STOP_FAULT;
			break;
		}
		snippet_il_cache_invalidate_from_events(&il_cache, vm->vm);
		steps++;

		if (snippet_op_is_call(op_type)) {
			ut64 next_pc = rz_bv_to_ut64(vm->vm->pc);
			if (snippet_op_is_uncond_call(op_type) || next_pc != fallthrough) {
				ut64 target = jump_target != UT64_MAX ? jump_target : next_pc;
				if (!snippet_record_call(core, res->calls_hit, addr, target)) {
					goto err;
				}
				if (cfg.stop_on_call) {
					reason = RZ_CORE_IL_SNIPPET_STOP_CALL;
					break;
				}
			}
		} else if (cfg.stop_on_ret && snippet_op_is_ret(op_type)) {
			if (rz_bv_to_ut64(vm->vm->pc) != fallthrough) {
				reason = RZ_CORE_IL_SNIPPET_STOP_RET;
				break;
			}
		}
	}

	res->stop_reason = reason;
	res->start_addr = cfg.start_addr;
	res->end_addr = rz_bv_to_ut64(vm->vm->pc);
	res->steps = steps;
	res->regs = snippet_collect_regs(vm->vm, init_vars);
	if (use_io_cache) {
		res->dirty_mem = rz_analysis_il_vm_get_dirty_mem(vm);
	} else {
		res->dirty_mem = rz_pvector_new((RzPVectorFree)rz_buf_io_cache_dirty_region_free);
	}
	if (!res->regs || !res->dirty_mem) {
		goto err;
	}
	goto cleanup;

err:
	rz_core_il_snippet_result_free(res);
	res = NULL;

cleanup:
	snippet_il_cache_fini(&il_cache);
	ht_sp_free(init_vars);
	if (rollback_snap) {
		if (!rz_analysis_il_vm_snapshot_restore(vm, rollback_snap)) {
			RZ_LOG_ERROR("RzIL: failed to restore VM snapshot during snippet rollback\n");
			rz_core_il_snippet_result_free(res);
			res = NULL;
		}
		rz_analysis_il_vm_snapshot_free(rollback_snap);
	}
	if (owns_vm) {
		rz_analysis_il_vm_free(vm);
	}
	return res;
}

static bool snippet_print_json(RzCore *core, const RzCoreILSnippetResult *res) {
	PJ *pj = pj_new();
	if (!pj) {
		return false;
	}
	pj_o(pj);
	pj_ks(pj, "stop_reason", rz_core_il_snippet_stop_reason_str(res->stop_reason));
	pj_kn(pj, "start_addr", res->start_addr);
	pj_kn(pj, "end_addr", res->end_addr);
	pj_kn(pj, "steps", res->steps);

	pj_ko(pj, "regs");
	void **it;
	rz_pvector_foreach (res->regs, it) {
		const RzCoreILSnippetReg *reg = *it;
		pj_ks(pj, reg->name, reg->value);
	}
	pj_end(pj);

	pj_ka(pj, "dirty_mem");
	rz_pvector_foreach (res->dirty_mem, it) {
		const RzBufIOCacheDirtyRegion *region = *it;
		char *hex = snippet_bytes_to_hex(region->data, region->size);
		char *ascii = snippet_bytes_to_ascii(region->data, region->size);
		pj_o(pj);
		pj_kn(pj, "addr", region->addr);
		pj_kn(pj, "size", region->size);
		pj_ks(pj, "hex", hex ? hex : "");
		pj_ks(pj, "ascii", ascii ? ascii : "");
		pj_end(pj);
		free(hex);
		free(ascii);
	}
	pj_end(pj);

	pj_ka(pj, "calls_hit");
	rz_pvector_foreach (res->calls_hit, it) {
		const RzCoreILSnippetCall *call = *it;
		pj_o(pj);
		pj_kn(pj, "from", call->from);
		if (call->to == UT64_MAX) {
			pj_knull(pj, "to");
		} else {
			pj_kn(pj, "to", call->to);
		}
		pj_ks(pj, "name", call->name ? call->name : "");
		pj_end(pj);
	}
	pj_end(pj);

	pj_end(pj);
	rz_cons_println(core->cons, pj_string(pj));
	pj_free(pj);
	return true;
}

static void snippet_print_standard(RzCore *core, const RzCoreILSnippetResult *res) {
	rz_cons_printf(core->cons, "stop_reason: %s\n", rz_core_il_snippet_stop_reason_str(res->stop_reason));
	rz_cons_printf(core->cons, "start_addr: 0x%08" PFMT64x "\n", res->start_addr);
	rz_cons_printf(core->cons, "end_addr: 0x%08" PFMT64x "\n", res->end_addr);
	rz_cons_printf(core->cons, "steps: %" PFMT64u "\n", res->steps);

	void **it;
	if (!rz_pvector_empty(res->regs)) {
		rz_cons_println(core->cons, "regs:");
		rz_pvector_foreach (res->regs, it) {
			const RzCoreILSnippetReg *reg = *it;
			rz_cons_printf(core->cons, "  %s = %s\n", reg->name, reg->value);
		}
	}
	if (!rz_pvector_empty(res->dirty_mem)) {
		rz_cons_println(core->cons, "dirty_mem:");
		rz_pvector_foreach (res->dirty_mem, it) {
			const RzBufIOCacheDirtyRegion *region = *it;
			char *hex = snippet_bytes_to_hex(region->data, region->size);
			char *ascii = snippet_bytes_to_ascii(region->data, region->size);
			rz_cons_printf(core->cons, "  0x%08" PFMT64x " (%" PFMT64u " bytes): %s | %s\n",
				region->addr, region->size, hex ? hex : "", ascii ? ascii : "");
			free(hex);
			free(ascii);
		}
	}
	if (!rz_pvector_empty(res->calls_hit)) {
		rz_cons_println(core->cons, "calls_hit:");
		rz_pvector_foreach (res->calls_hit, it) {
			const RzCoreILSnippetCall *call = *it;
			if (call->to == UT64_MAX) {
				rz_cons_printf(core->cons, "  0x%08" PFMT64x " -> <unresolved>\n", call->from);
			} else if (call->name) {
				rz_cons_printf(core->cons, "  0x%08" PFMT64x " -> 0x%08" PFMT64x " (%s)\n",
					call->from, call->to, call->name);
			} else {
				rz_cons_printf(core->cons, "  0x%08" PFMT64x " -> 0x%08" PFMT64x "\n",
					call->from, call->to);
			}
		}
	}
}

/**
 * \brief Run a bounded RzIL snippet and print the structured result in standard or JSON format.
 */
RZ_IPI bool rz_core_analysis_il_run_snippet(RZ_NONNULL RzCore *core, RZ_NULLABLE const RzCoreILSnippetOptions *opts, RzOutputMode mode) {
	rz_return_val_if_fail(core, false);
	RzCoreILSnippetResult *res = rz_core_il_run_snippet(core, opts);
	if (!res) {
		return false;
	}
	bool ok = true;
	if (mode == RZ_OUTPUT_MODE_JSON) {
		ok = snippet_print_json(core, res);
	} else {
		snippet_print_standard(core, res);
	}
	rz_core_il_snippet_result_free(res);
	return ok;
}

static inline void emit_span(RzCons *cons, const char *s, size_t n, const char *color) {
	if (n < 1) {
		return;
	}
	if (color) {
		rz_cons_printf(cons, "%s%.*s" Color_RESET, color, (int)n, s);
	} else {
		rz_cons_printf(cons, "%.*s", (int)n, s);
	}
}

static inline void emit_span_to_strbuf(const char *s, size_t n, const char *color, RzStrBuf *sb) {
	if (n < 1) {
		return;
	}
	if (color) {
		rz_strbuf_appendf(sb, "%s%.*s" Color_RESET, color, (int)n, s);
	} else {
		rz_strbuf_append_n(sb, s, n);
	}
}

/**
 * \brief Colorize a stringified RzIL effect body to the cons buffer.
 *
 * Emits only the body (no address prefix, no newline) with the same palette
 * as \c plf. A NULL or empty \p il_stmt emits nothing.
 */
RZ_IPI void rz_core_il_colorize_body(RZ_NONNULL RzConsContext *ctx, RZ_NULLABLE const char *il_stmt, RZ_NONNULL RZ_BORROW RzCons *cons) {
	rz_return_if_fail(ctx && cons);
	if (RZ_STR_ISEMPTY(il_stmt)) {
		return;
	}

	const char *color = NULL;
	size_t prev = 0, len = strlen(il_stmt);

	for (size_t i = 0; i < len; ++i) {
		const char ch = il_stmt[i];

		if (ch == '(' || ch == ')') {
			emit_span(cons, il_stmt + prev, i - prev, color);
			rz_cons_printf(cons, "%s%c" Color_RESET, ctx->pal.meta, ch);
			prev = i + 1;
			color = (ch == '(') ? ctx->pal.flow : NULL;
		} else if (ch == ' ') {
			emit_span(cons, il_stmt + prev, i - prev, color);
			rz_cons_printf(cons, " ");
			prev = i + 1;
			color = NULL;
		} else if (i == prev && prev > 0 && il_stmt[prev - 1] == ' ') {
			color = IS_DIGIT(ch) ? ctx->pal.num : ctx->pal.comment;
		}
	}

	emit_span(cons, il_stmt + prev, len - prev, color);
}

static void core_colorify_il_statement(RzCons *cons, RzConsContext *ctx, const char *il_stmt, const char delim, ut64 addr) {
	rz_cons_printf(cons, "%s0x%" PFMT64x Color_RESET "%c", ctx->pal.label, addr, delim);
	rz_core_il_colorize_body(ctx, il_stmt, cons);
	rz_cons_newline(cons);
}

static void core_colorify_il_statement_to_strbuf(RzConsContext *ctx, const char *il_stmt, const char delim, ut64 addr, RzStrBuf *sb) {
	rz_strbuf_appendf(sb, "%s0x%" PFMT64x Color_RESET "%c", ctx->pal.label, addr, delim);
	if (RZ_STR_ISEMPTY(il_stmt)) {
		rz_strbuf_appendf(sb, "\n");
		return;
	}

	const char *color = NULL;
	size_t prev = 0, len = strlen(il_stmt);

	for (size_t i = 0; i < len; ++i) {
		const char ch = il_stmt[i];

		if (ch == '(' || ch == ')') {
			emit_span_to_strbuf(il_stmt + prev, i - prev, color, sb);
			rz_strbuf_appendf(sb, "%s%c" Color_RESET, ctx->pal.meta, ch);
			prev = i + 1;
			color = (ch == '(') ? ctx->pal.flow : NULL;
		} else if (ch == ' ') {
			emit_span_to_strbuf(il_stmt + prev, i - prev, color, sb);
			rz_strbuf_appendf(sb, " ");
			prev = i + 1;
			color = NULL;
		} else if (i == prev && prev > 0 && il_stmt[prev - 1] == ' ') {
			color = IS_DIGIT(ch) ? ctx->pal.num : ctx->pal.comment;
		}
	}

	emit_span_to_strbuf(il_stmt + prev, len - prev, color, sb);
}

static bool unicode_colorify_state_is_varname(RzILUnicodeColorifyState state) {
	return state == UNICODE_COLORIFY_STATE_VARNAME;
}

static bool unicode_colorify_state_is_number(RzILUnicodeColorifyState state) {
	return state == UNICODE_COLORIFY_STATE_NUMBER;
}

static bool is_varname(RzILUnicodeColorifyState state, RzCodePoint c) {
	const bool is_varname = unicode_colorify_state_is_varname(state);
	return (c == '_') || IS_ALPHA(c) || (is_varname && IS_DIGIT(c));
}

static bool is_number(RzILUnicodeColorifyState state, RzCodePoint c) {
	const RzCodePoint subscript_0 = 0x2080;
	const RzCodePoint subscript_9 = 0x2089;
	const bool is_subscript_num = RZ_BETWEEN(subscript_0, c, subscript_9);
	const bool is_varname = unicode_colorify_state_is_varname(state);
	const bool is_num = unicode_colorify_state_is_number(state);
	return (IS_DIGIT(c) && !is_varname) || (is_num && (IS_HEXCHAR(c) || c == 'x' || c == 'X' || c == '.' || is_subscript_num));
}

RzILUnicodeColorifyState unicode_colorify_state_next(RzILUnicodeColorifyState state, RzCodePoint c) {
	if (is_number(state, c)) {
		return UNICODE_COLORIFY_STATE_NUMBER;
	}
	if (is_varname(state, c)) {
		return UNICODE_COLORIFY_STATE_VARNAME;
	}
	if (IS_PARANTHESIS(c)) {
		return UNICODE_COLORIFY_STATE_PARENTHESIS;
	}
	if (IS_WHITECHAR(c)) {
		return UNICODE_COLORIFY_STATE_DEFAULT;
	}
	return UNICODE_COLORIFY_STATE_IL_OP;
}

static const char *core_il_get_token_color(RzILUnicodeColorifyState state, const char *prev_color, RZ_NONNULL RzConsContext *ctx) {
	rz_return_val_if_fail(ctx, NULL);
	const char *color = prev_color;
	switch (state) {
	default: break;
	case UNICODE_COLORIFY_STATE_DEFAULT:
		color = NULL;
		break;
	case UNICODE_COLORIFY_STATE_PARENTHESIS:
		color = ctx->pal.meta;
		break;
	case UNICODE_COLORIFY_STATE_VARNAME:
		color = ctx->pal.comment;
		break;
	case UNICODE_COLORIFY_STATE_NUMBER:
		color = ctx->pal.num;
		break;
	case UNICODE_COLORIFY_STATE_IL_OP:
		color = ctx->pal.flow;
		break;
	}
	return color;
}

static void core_colorify_il_statement_unicode(RzCons *cons, RzConsContext *ctx, const char *il_stmt, const char delim, ut64 addr) {
	rz_cons_printf(cons, "%s0x%" PFMT64x Color_RESET "%c", ctx->pal.label, addr, delim);
	if (RZ_STR_ISEMPTY(il_stmt)) {
		rz_cons_newline(cons);
		return;
	}

	size_t prev_i = 0;
	const size_t len = strlen(il_stmt);
	const char *color = NULL;
	RzILUnicodeColorifyState prev_state = UNICODE_COLORIFY_STATE_DEFAULT;
	for (size_t i = 0; i < len;) {
		RzCodePoint cp = 0;
		const size_t utf_size = rz_utf8_decode((const ut8 *)il_stmt + i, len - i, &cp, false);
		RzILUnicodeColorifyState state = unicode_colorify_state_next(prev_state, cp);
		if (state != prev_state) {
			const int plen = i - prev_i;
			if (color) {
				rz_cons_printf(cons, "%s%.*s" Color_RESET, color, plen, il_stmt + prev_i);
			} else {
				rz_cons_printf(cons, "%.*s", plen, il_stmt + prev_i);
			}

			color = core_il_get_token_color(state, color, ctx);

			prev_state = state;
			prev_i = i;
		}
		i += utf_size > 0 ? utf_size : 1;
	}
	if (prev_i < len) {
		const int plen = len - prev_i;
		if (color) {
			rz_cons_printf(cons, "%s%.*s" Color_RESET, color, plen, il_stmt + prev_i);
		} else {
			rz_cons_printf(cons, "%.*s", plen, il_stmt + prev_i);
		}
	}
	rz_cons_newline(cons);
}

static void core_colorify_il_statement_unicode_to_strbuf(RzConsContext *ctx, const char *il_stmt, const char delim, ut64 addr, RzStrBuf *sb) {
	rz_return_if_fail(sb);
	rz_strbuf_appendf(sb, "%s0x%" PFMT64x Color_RESET "%c", ctx->pal.label, addr, delim);
	if (RZ_STR_ISEMPTY(il_stmt)) {
		rz_strbuf_appendf(sb, "\n");
		return;
	}
	size_t prev_i = 0;
	const size_t len = strlen(il_stmt);
	const char *color = NULL;
	RzILUnicodeColorifyState prev_state = UNICODE_COLORIFY_STATE_DEFAULT;
	for (size_t i = 0; i < len;) {
		RzCodePoint cp = 0;
		const size_t utf_size = rz_utf8_decode((const ut8 *)il_stmt + i, len - i, &cp, false);
		RzILUnicodeColorifyState state = unicode_colorify_state_next(prev_state, cp);
		if (state == prev_state) {
			i += utf_size > 0 ? utf_size : 1;
			continue;
		}
		const int plen = i - prev_i;
		if (color) {
			rz_strbuf_appendf(sb, "%s%.*s" Color_RESET, color, plen, il_stmt + prev_i);
		} else {
			rz_strbuf_appendf(sb, "%.*s", plen, il_stmt + prev_i);
		}

		color = core_il_get_token_color(state, color, ctx);

		prev_state = state;
		prev_i = i;
		i += utf_size > 0 ? utf_size : 1;
	}
	if (prev_i >= len) {
		rz_strbuf_appendf(sb, "\n");
		return;
	}
	const int plen = len - prev_i;
	if (color) {
		rz_strbuf_appendf(sb, "%s%.*s" Color_RESET, color, plen, il_stmt + prev_i);
	} else {
		rz_strbuf_appendf(sb, "%.*s", plen, il_stmt + prev_i);
	}
	rz_strbuf_appendf(sb, "\n");
}

static ut64 core_il_get_refline_at(ut64 vat, RZ_NONNULL RzPVector /*<RzAnalysisRefline *>*/ *reflines) {
	rz_return_val_if_fail(reflines, UT64_MAX);
	void **iter;
	rz_pvector_foreach (reflines, iter) {
		RzAnalysisRefline *ref = *iter;
		if (ref->from == vat) {
			return ref->to;
		}
	}
	return UT64_MAX;
}

static void init_asmqjmps(RZ_NONNULL RzCore *core) {
	rz_return_if_fail(core);
	if (core->keep_asmqjmps) {
		return;
	}
	core->asmqjmps_count = 0;
	ut64 *p = realloc(core->asmqjmps, RZ_CORE_ASMQJMPS_NUM * sizeof(ut64));
	if (p) {
		core->asmqjmps_size = RZ_CORE_ASMQJMPS_NUM;
		core->asmqjmps = p;
		memset(core->asmqjmps, 0xff, RZ_CORE_ASMQJMPS_NUM * sizeof(ut64));
	}
}

typedef struct il_state_t {
	RzCore *core;
	RzCoreILPrintOptions *options;

	ut64 addr;
	ut64 current;
	ut64 vat;

	ut8 *buf;
	ut8 *addbuf;
	size_t len;

	size_t idx;
	size_t inc;
	size_t ops_count;
	size_t n_lines;
	ut8 min_op_size;

	RzStrBuf *sb;
	RzAnalysisDisasmText *dst;

	RzPVector /*<RzAnalysisRefline *>*/ *reflines;
} RzILState;

static RzILState *il_state_init(RZ_NONNULL RzCore *core) {
	RzILState *ils = RZ_NEW0(RzILState);
	ils->core = core;
	ils->sb = RZ_NEW0(RzStrBuf);
	rz_strbuf_init(ils->sb);
	return ils;
}

static void il_state_reflines_init(RzILState *ils) {
	rz_return_if_fail(ils && ils->core && ils->buf && (ils->len || ils->n_lines));
	ils->reflines = rz_analysis_reflines_get(ils->core->analysis,
		ils->addr, ils->buf, ils->len, ils->n_lines,
		rz_config_get_i(ils->core->config, "asm.lines.out"),
		rz_config_get_b(ils->core->config, "asm.lines") ? rz_config_get_b(ils->core->config, "asm.lines.call") : false);
	rz_analysis_set_reflines(ils->core->analysis, ils->reflines);
}

static void core_il_stringify_single_il(RzILState *ils) {
	const char *il_stmt = NULL;
	const char delim = ils->options->pretty ? '\n' : ' ';
	RzAnalysisOp op;

	ils->current = ils->addr + ils->idx;
	ils->vat = rz_core_pava(ils->core, ils->current);

	ils->dst = RZ_NEW0(RzAnalysisDisasmText);
	ils->dst->arrow = UT64_MAX;

	rz_strbuf_fini(ils->sb);
	rz_strbuf_init(ils->sb);
	if (ils->core->print->flags & RZ_PRINT_FLAGS_UNALLOC) {
		if (!rz_io_is_valid_offset(ils->core->io, ils->current, 0)) {
			rz_strbuf_appendf(ils->sb, "0x%" PFMT64x "%cunmapped", ils->current, delim);
			ils->inc = 1;
			goto finish_str;
		}
	}
	rz_core_seek_arch_bits(ils->core, ils->current);
	rz_analysis_op_init(&op);
	if (rz_analysis_op(ils->core->analysis, &op, ils->current, ils->buf + ils->idx, (int)(ils->len - ils->idx), RZ_ANALYSIS_OP_MASK_IL) < 1) {
		rz_strbuf_appendf(ils->sb, "0x%" PFMT64x "%cinvalid", ils->current, delim);
		ils->inc = 1;
		goto finalize;
	}
	ils->inc = op.size;
	if (!op.il_op) {
		RZ_LOG_DEBUG("Empty IL at 0x%08" PFMT64x "...", op.addr);
		rz_strbuf_appendf(ils->sb, "0x%" PFMT64x "%cempty il", op.addr, delim);
		goto finalize;
	}
	if (ils->options->unicode) {
		const int addr_len = snprintf(NULL, 0, "0x%" PFMT64x, op.addr);
		RzILStringifyCtx ctx = { .indent = addr_len + 1, .indent_inc = 2 };
		if (!rz_il_op_effect_stringify_unicode(&ctx, op.il_op, ils->sb)) {
			RZ_LOG_ERROR("Failed to stringify unicode IL at 0x%08" PFMT64x "\n", op.addr);
			rz_strbuf_appendf(ils->sb, "0x%" PFMT64x "%c ustringify failed", op.addr, delim);
			goto finalize;
		}
	} else {
		rz_il_op_effect_stringify(op.il_op, ils->sb, ils->options->pretty);
	}

	il_stmt = rz_strbuf_drain_nofree(ils->sb);
	rz_strbuf_init(ils->sb);
	if (ils->options->colorize) {
		if (ils->options->unicode) {
			core_colorify_il_statement_unicode_to_strbuf(ils->core->cons->context, il_stmt, delim, op.addr, ils->sb);
		} else {
			core_colorify_il_statement_to_strbuf(ils->core->cons->context, il_stmt, delim, op.addr, ils->sb);
		}
	} else {
		rz_strbuf_appendf(ils->sb, "0x%" PFMT64x "%c%s", op.addr, delim, il_stmt);
	}
	RZ_FREE(il_stmt);
	ils->dst->arrow = core_il_get_refline_at(ils->vat, ils->reflines);
finalize:
	rz_analysis_op_fini(&op);
finish_str:
	ils->dst->offset = ils->vat;
	ils->dst->text = rz_strbuf_drain_nofree(ils->sb);
	if (!ils->inc)
		ils->inc = RZ_MAX(1, ils->min_op_size);
}

static void il_state_reflines_fini(RzILState *ils) {
	if (ils) {
		rz_analysis_set_reflines(ils->core->analysis, NULL);
		rz_pvector_free(ils->reflines);
		ils->reflines = NULL;
	}
}

static void il_state_free(RzILState *ils) {
	rz_strbuf_free(ils->sb);
	il_state_reflines_fini(ils);
	RZ_FREE(ils->addbuf);
	free(ils);
}

static bool il_state_complete(RzILState *ils) {
	if (!ils->options->cbytes && ils->ops_count < ils->n_lines) {
		ils->addr = ils->current + ils->inc;
		if (ils->len < 16) {
			ils->len = 16;
		}
		free(ils->addbuf);
		ils->buf = ils->addbuf = malloc(ils->len);
		if (ils->addbuf) {
			rz_io_read_at_mapped(ils->core->io, ils->addr, ils->buf, ils->len);
			return false;
		}
	}
	return true;
}

/* \brief Format instructions and add generated RzIL code to an analysis text vector.
 *
 * Decode instructions starting at the specified address, format their
 * RzIL equivalents into printable strings, using optional pretty printing,
 * unicode conversion and syntax highlighting, then store the strings as
 * RzAnalysisDisasmText entries in the vector provided.
 *
 * \param core      Pointer to the current RzCore instance.
 * \param addr      Starting address for instruction decoding.
 * \param buf       Pointer to memory buffer that contains instructions.
 * \param len       Length of \p buf in bytes.
 * \param n_lines   Maximum number of instructions to decode. Uses
 *                  core->blocksize if value is 0.
 * \param options   Formatting parameters and vector for storing results.
 *
 * \return Number of instructions decoded successfully.
 */
RZ_API int rz_core_il_print_rzil(RZ_NONNULL RzCore *core, ut64 addr, RZ_NONNULL ut8 *buf, size_t len, size_t n_lines, RZ_NONNULL RzCoreILPrintOptions *options) {
	rz_return_val_if_fail(core && buf && options && (n_lines || len), 0);

	if (!options->vec) {
		return 0;
	}
	if (!n_lines) {
		n_lines = core->blocksize;
	}

	RzILState *ils = il_state_init(core);
	ils->addr = addr;
	ils->buf = buf;
	ils->len = len;
	ils->n_lines = n_lines;
	ils->options = options;
	ils->min_op_size = rz_analysis_archinfo(core->analysis, RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE);

	do {
		il_state_reflines_init(ils);
		init_asmqjmps(core);

		for (ils->idx = 0; ils->ops_count < ils->n_lines && ils->idx < ils->len; ils->ops_count++, ils->idx += ils->inc) {

			core_il_stringify_single_il(ils);

			if (!rz_pvector_push(ils->options->vec, ils->dst)) {
				free(ils->dst->text);
				free(ils->dst);
				ils->dst = NULL;
			}
		}
		il_state_reflines_fini(ils);
	} while (!il_state_complete(ils));

	const int ops_count = ils->ops_count;

	il_state_free(ils);
	return ops_count;
}

RZ_IPI void rz_core_il_cons_print(RZ_NONNULL RzCore *core, RZ_NONNULL RZ_BORROW RzIterator *iter, bool pretty, bool unicode) {
	rz_return_if_fail(core && iter);
	bool colorize = rz_config_get_i(core->config, "scr.color") > 0;
	const char *il_stmt = NULL;
	const char delim = pretty ? '\n' : ' ';
	RzStrBuf sb;

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, NULL);
	RzILValidateGlobalContext *ctx = vm ? rz_il_validate_global_context_new_from_vm(vm->vm)
					    : NULL;

	RzAnalysisOp *op = NULL;
	rz_iterator_foreach(iter, op) {
		if (!op->il_op) {
			RZ_LOG_DEBUG("Empty IL at 0x%08" PFMT64x "...\n", op->addr);
			break;
		}

		rz_strbuf_init(&sb);
		if (unicode) {
			const int addr_len = snprintf(NULL, 0, "0x%" PFMT64x, op->addr);
			RzILStringifyCtx ctx = { .indent = addr_len + 1, .indent_inc = 2 };
			if (!rz_il_op_effect_stringify_unicode(&ctx, op->il_op, &sb)) {
				RZ_LOG_ERROR("Failed to stringify IL at 0x%08" PFMT64x "\n", op->addr);
				rz_strbuf_fini(&sb);
				break;
			}
		} else {
			rz_il_op_effect_stringify(op->il_op, &sb, pretty);
		}

		il_stmt = rz_strbuf_get(&sb);
		if (colorize) {
			if (unicode) {
				core_colorify_il_statement_unicode(core->cons, core->cons->context, il_stmt, delim, op->addr);
			} else {
				core_colorify_il_statement(core->cons, core->cons->context, il_stmt, delim, op->addr);
			}
		} else {
			rz_cons_printf(core->cons, "0x%" PFMT64x "%c%s\n", op->addr, delim, il_stmt);
		}

		if (ctx) {
			RzILTypeEffect t;
			char *report;
			rz_il_validate_effect(op->il_op, ctx, NULL, &t, &report);
			if (report) {
				rz_cons_println(core->cons, report);
				free(report);
			}
		}
		rz_strbuf_fini(&sb);
	}
	rz_analysis_il_vm_free(vm);
	rz_il_validate_global_context_free(ctx);
}
