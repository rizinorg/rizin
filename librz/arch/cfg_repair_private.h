// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Internal shared declarations for RzIL abstract-evaluation CFG repair modules
 */

#ifndef RZ_CFG_REPAIR_PRIVATE_H
#define RZ_CFG_REPAIR_PRIVATE_H

#include "analysis_private.h"
#include <rz_il/rz_il_abstract.h>
#include <rz_types_overflow.h>
#include <rz_util/ht_up.h>

#define CFG_REPAIR_MAX_INSN_BYTES      32
#define CFG_REPAIR_DEFAULT_WINDOW      32
#define CFG_REPAIR_MAX_WINDOW          256
#define CFG_REPAIR_MAX_ROUNDS          32
#define CFG_REPAIR_MAX_PREDS           8
#define CFG_REPAIR_MAX_TARGETS         16
#define CFG_REPAIR_MAX_ENUM_CASES      64
#define CFG_REPAIR_MAX_SELECTS         3
#define CFG_REPAIR_MAX_INV_REGS        12
#define CFG_REPAIR_MAX_INV_SLOTS       8
#define CFG_REPAIR_MAX_INV_BBS         2048
#define CFG_REPAIR_MAX_INV_OPS         32768
#define CFG_REPAIR_MAX_DOMAIN_UNK_BITS 5
#define CFG_REPAIR_MAX_DOMAIN_CANDS    4

typedef struct cfg_repair_lifted_insn_t {
	RzAnalysisOp op;
	bool valid;
} CfgRepairLiftedInsn;

typedef enum cfg_repair_empty_op_kind_t {
	CFG_EMPTY_OP_UNKNOWN = 0,
	CFG_EMPTY_OP_SIMD_REG,
	CFG_EMPTY_OP_SIMD_STORE,
	CFG_EMPTY_OP_SETCC,
} CfgRepairEmptyOpKind;

typedef struct cfg_repair_const_reg_t {
	char name[16];
	ut64 val;
	ut32 width;
} CfgRepairConstReg;

typedef struct cfg_repair_const_stack_slot_t {
	st64 rel_sp_delta;
	ut64 val;
	ut32 width;
} CfgRepairConstStackSlot;

typedef struct cfg_repair_fcn_invariants_t {
	bool computed;
	ut64 entry_bb_addr;
	ut64 entry_bb_size;
	int entry_bb_ninstr;
	size_t scanned_ops;
	HtUP /*<void *>*/ *scanned_bbs; ///< bb->addr -> (void *)(uintptr_t)bb->ninstr
	CfgRepairConstReg regs[CFG_REPAIR_MAX_INV_REGS];
	size_t count;
	CfgRepairConstStackSlot slots[CFG_REPAIR_MAX_INV_SLOTS];
	size_t slot_count;
	bool has_fp;
	char fp_name[16];
	st64 fp_rel_sp_delta;
} CfgRepairFcnInvariants;

typedef struct cfg_repair_pred_list_t {
	RzPVector /*<const RzAnalysisBlock *>*/ preds;
	bool has_self_loop;
	bool has_switch_pred;
} CfgRepairPredList;

typedef struct cfg_repair_resolve_prov_t {
	bool used_preds;
	bool used_invariants;
} CfgRepairResolveProv;

static inline bool cfg_repair_is_indirect_call_type(ut32 masked_type) {
	return masked_type == RZ_ANALYSIS_OP_TYPE_UCALL ||
		masked_type == RZ_ANALYSIS_OP_TYPE_CCALL ||
		masked_type == RZ_ANALYSIS_OP_TYPE_UCCALL;
}

static inline bool cfg_repair_is_swi_or_trap_type(ut32 masked_type) {
	return masked_type == RZ_ANALYSIS_OP_TYPE_SWI ||
		masked_type == RZ_ANALYSIS_OP_TYPE_CSWI ||
		masked_type == RZ_ANALYSIS_OP_TYPE_TRAP;
}

/* cfg_repair.c */
RZ_IPI bool cfg_repair_is_pe_obj(RZ_NULLABLE const RzBinObject *obj);
RZ_IPI bool cfg_repair_has_writable_pe_rdata(RZ_NONNULL RzAnalysis *analysis);
RZ_IPI bool cfg_repair_lift_op_at(RZ_NONNULL RzAnalysis *analysis, ut64 addr, RzAnalysisOpMask mask, RZ_OUT RZ_NONNULL RzAnalysisOp *op_out);
RZ_IPI bool cfg_repair_lift_insn_at(RZ_NONNULL RzAnalysis *analysis, ut64 addr, RZ_OUT RZ_NONNULL RzAnalysisOp *op_out);
RZ_IPI bool cfg_repair_get_bb_term_op(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisBlock *bb, RZ_OUT RZ_NONNULL RzAnalysisOp *op_out);
RZ_IPI RZ_OWN RZ_NULLABLE RzILAbsState *cfg_repair_new_seeded_state(RZ_NONNULL RzAnalysis *analysis, ut32 pc_bits, bool allow_rw_rdata_tbl);
RZ_IPI bool cfg_repair_state_invalidate_stack(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzILAbsState *st, ut32 pc_bits, bool known_stack, bool is_fp, st64 delta, ut32 nbytes);
RZ_IPI bool cfg_repair_try_eval_getpc_thunk(RZ_NONNULL RzAnalysis *analysis, RZ_INOUT RZ_NONNULL RzILAbsState **st_ptr, RZ_NONNULL const RzAnalysisOp *call_op);
RZ_IPI void cfg_repair_lifted_insn_fini(void *e, void *user);
RZ_IPI bool cfg_repair_lift_bb_prefix_ops(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisBlock *bb, ut64 stop_addr, ut32 max_win, RZ_INOUT RZ_NONNULL RzVector /*<CfgRepairLiftedInsn>*/ *ops_out);
RZ_IPI bool cfg_repair_eval_lifted_op_into_state_ex(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn, RZ_NULLABLE const CfgRepairFcnInvariants *inv, RZ_INOUT RZ_NONNULL RzILAbsState **st_ptr, RZ_NONNULL const CfgRepairLiftedInsn *item, ut32 pc_bits, bool preserve_callee_saved, bool allow_rw_rdata_tbl);
RZ_IPI bool cfg_repair_eval_ops_range_into_state_ex(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn, RZ_NULLABLE const CfgRepairFcnInvariants *inv, RZ_INOUT RZ_NONNULL RzILAbsState **st_ptr, RZ_NONNULL const RzVector /*<CfgRepairLiftedInsn>*/ *ops, size_t start_idx, size_t end_idx, ut32 pc_bits, bool preserve_callee_saved, bool allow_rw_rdata_tbl);
RZ_IPI bool cfg_repair_eval_bb_prefix_into_state_ex(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn, RZ_NULLABLE const CfgRepairFcnInvariants *inv, RZ_INOUT RZ_NONNULL RzILAbsState **st_ptr, RZ_NONNULL const RzAnalysisBlock *bb, ut64 stop_addr, ut32 pc_bits, ut32 max_win, bool preserve_callee_saved, bool allow_rw_rdata_tbl);
RZ_IPI bool cfg_repair_eval_term_op_in_state(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzILAbsState *st, RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzILAbsStepResult *res_out);

/* cfg_repair_invariants.c */
RZ_IPI RZ_OWN RZ_NULLABLE CfgRepairFcnInvariants *cfg_repair_invariants_new(void);
RZ_IPI void cfg_repair_invariants_reset(RZ_NULLABLE CfgRepairFcnInvariants *inv);
RZ_IPI void cfg_repair_invariants_free(RZ_NULLABLE CfgRepairFcnInvariants *inv);
RZ_IPI size_t cfg_repair_get_callee_saved_candidates(RZ_NONNULL const RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn, ut32 pc_bits, const char *out[CFG_REPAIR_MAX_INV_REGS]);
RZ_IPI void cfg_repair_save_callee_saved_consts(RZ_NONNULL const RzAnalysis *analysis, RZ_NULLABLE const RzAnalysisFunction *fcn, RZ_NONNULL const RzILAbsState *st, ut32 pc_bits, RZ_OUT RZ_NONNULL CfgRepairFcnInvariants *saved_out);
RZ_IPI bool cfg_repair_seed_invariants_into_state(RZ_NONNULL const RzAnalysis *analysis, RZ_NONNULL RzILAbsState *st, ut32 pc_bits, RZ_NULLABLE const CfgRepairFcnInvariants *inv);
RZ_IPI CfgRepairEmptyOpKind cfg_repair_classify_empty_il_op(RZ_NONNULL RzAnalysis *analysis, ut64 addr, ut32 pc_bits, RZ_NULLABLE char *setcc_parent_out, size_t setcc_sz, RZ_NULLABLE st64 *store_sp_delta_out, RZ_NULLABLE ut32 *store_bytes_out, RZ_NULLABLE bool *store_is_fp_out);
RZ_IPI void cfg_repair_collect_fcn_invariants(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisFunction *fcn, ut32 pc_bits, ut32 max_win, RZ_INOUT RZ_NONNULL CfgRepairFcnInvariants *inv_out);

/* cfg_repair_indirect.c */
RZ_IPI RZ_OWN RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *cfg_repair_pred_map_build(RZ_NONNULL const RzAnalysisFunction *fcn);
RZ_IPI void cfg_repair_pred_map_free(RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map);
RZ_IPI bool cfg_repair_resolve_indirect_intrablock(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb, RZ_NONNULL const RzAnalysisOp *term_op, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out);
RZ_IPI bool cfg_repair_resolve_indirect_cached(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const RzAnalysisFunction *fcn, RZ_NONNULL const RzAnalysisBlock *bb, RZ_NONNULL const RzAnalysisOp *term_op, RZ_NULLABLE HtUP /*<CfgRepairPredList *>*/ *pred_map, RZ_INOUT RZ_NULLABLE CfgRepairFcnInvariants *inv_cache, RZ_OUT RZ_NONNULL RzVector /*<ut64>*/ *targets_out, RZ_NULLABLE RZ_OUT CfgRepairResolveProv *prov_out);

#endif // RZ_CFG_REPAIR_PRIVATE_H
