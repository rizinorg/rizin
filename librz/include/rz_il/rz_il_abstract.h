// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Bounded known-bits and stack-slot abstract evaluator for RzIL
 */

#ifndef RZ_IL_ABSTRACT_H
#define RZ_IL_ABSTRACT_H

#include <rz_il/rz_il_opcodes.h>
#include <rz_util/rz_bitvector.h>
#include <rz_util/rz_strbuf.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RZ_IL_ABS_MAX_DEPTH       64
#define RZ_IL_ABS_MAX_NODES       4096
#define RZ_IL_ABS_MAX_SPLITS      32
#define RZ_IL_ABS_MAX_VARS        256
#define RZ_IL_ABS_MAX_STACK_BYTES 256
#define RZ_IL_ABS_MAX_STACK_PTRS  16

typedef enum rz_il_abs_kind_t {
	RZ_IL_ABS_TOP = 0, ///< Unknown value
	RZ_IL_ABS_KNOWN_BITS, ///< Bitvector with per-bit known-zero and known-one masks
	RZ_IL_ABS_STACK_OFF, ///< Symbolic stack-pointer offset: SP_0 + delta
	RZ_IL_ABS_BOOL ///< Boolean tristate (may_be_false / may_be_true)
} RzILAbsKind;

/**
 * \brief Abstract value supporting known-bits bitvectors, symbolic SP offsets, and booleans.
 *
 * For bitwidths <= 64, known-bits masks are stored inline with zero heap allocation.
 * Call rz_il_abs_val_fini() before discarding values that may exceed 64 bits.
 */
typedef struct rz_il_abs_val_t {
	RzILAbsKind kind; ///< Active representation kind
	ut32 width; ///< Bit width (for KNOWN_BITS and STACK_OFF; 1 for BOOL; 0 if untyped TOP)
	union {
		struct {
			ut64 zeros; ///< Inline mask of bits proven to be 0 (width <= 64)
			ut64 ones; ///< Inline mask of bits proven to be 1 (width <= 64)
			RzBitVector *bv_zeros; ///< Heap known-zeros for width > 64 (NULL when width <= 64)
			RzBitVector *bv_ones; ///< Heap known-ones for width > 64 (NULL when width <= 64)
		} bits;
		st64 stack_delta; ///< Byte offset from initial stack pointer SP_0
		struct {
			bool may_be_true; ///< Concrete set contains true
			bool may_be_false; ///< Concrete set contains false
		} b;
	} data;
} RzILAbsVal;

/**
 * \brief Read-only memory callback for concrete loads during abstract evaluation.
 *
 * Implementations MUST return false if any byte in [addr, addr + len) is writable or unmapped.
 */
typedef bool (*RzILAbsReadRoCb)(ut64 addr, RZ_OUT RZ_NONNULL ut8 *buf, size_t len, RZ_NULLABLE void *user);

typedef struct rz_il_abs_state_t RzILAbsState;

/**
 * \brief Control-flow observations produced by evaluating one RzIL effect.
 */
typedef struct rz_il_abs_step_result_t {
	bool has_jmp; ///< True if an RZ_IL_OP_JMP was executed on at least one reachable path
	bool jmp_is_const; ///< True if all reachable JMP paths resolved to one concrete target
	ut64 jmp_target; ///< Proven concrete jump target when jmp_is_const is true
	bool has_branch; ///< True if a control-flow RZ_IL_OP_BRANCH was encountered
	bool branch_known; ///< True if branch condition resolved to a single boolean
	bool branch_taken; ///< Proven condition value when branch_known is true
	bool unmodeled; ///< True if an unmodeled effect/op degraded precision
} RzILAbsStepResult;

/* Value constructors & helpers */
RZ_API void rz_il_abs_val_init_top(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width);
RZ_API void rz_il_abs_val_init_const(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, ut64 c);
RZ_API void rz_il_abs_val_init_known_bits(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, ut64 zeros, ut64 ones);
RZ_API bool rz_il_abs_val_init_bv(RZ_OUT RZ_NONNULL RzILAbsVal *val, RZ_NONNULL const RzBitVector *bv);
RZ_API void rz_il_abs_val_init_bool(RZ_OUT RZ_NONNULL RzILAbsVal *val, bool may_be_false, bool may_be_true);
RZ_API void rz_il_abs_val_init_const_bool(RZ_OUT RZ_NONNULL RzILAbsVal *val, bool b);
RZ_API void rz_il_abs_val_init_stack_off(RZ_OUT RZ_NONNULL RzILAbsVal *val, ut32 width, st64 delta);
RZ_API void rz_il_abs_val_fini(RZ_NULLABLE RzILAbsVal *val);
RZ_API bool rz_il_abs_val_copy(RZ_OUT RZ_NONNULL RzILAbsVal *dst, RZ_NONNULL const RzILAbsVal *src);

/* Value queries */
RZ_API bool rz_il_abs_val_is_top(RZ_NONNULL const RzILAbsVal *val);
RZ_API bool rz_il_abs_val_is_const_u64(RZ_NONNULL const RzILAbsVal *val, RZ_NULLABLE RZ_OUT ut64 *out);
RZ_API bool rz_il_abs_val_to_bv(RZ_NONNULL const RzILAbsVal *val, RZ_NULLABLE RZ_OUT RzBitVector *out);
RZ_API bool rz_il_abs_val_may_be_bool(RZ_NONNULL const RzILAbsVal *val, bool target);
RZ_API bool rz_il_abs_val_as_str(RZ_NONNULL const RzILAbsVal *val, RZ_NONNULL RZ_OUT RzStrBuf *sb);
RZ_API bool rz_il_op_pure_struct_eq(RZ_NULLABLE const RzILOpPure *a, RZ_NULLABLE const RzILOpPure *b, ut32 max_depth);

/* Lattice & known-bits transfer functions */
RZ_API bool rz_il_abs_val_join(RZ_INOUT RZ_NONNULL RzILAbsVal *a, RZ_NONNULL const RzILAbsVal *b);
RZ_API void rz_il_abs_val_eval_unop(RzILOpPureCode code, RZ_INOUT RZ_NONNULL RzILAbsVal *val);
RZ_API void rz_il_abs_val_eval_binop(RzILOpPureCode code, RZ_INOUT RZ_NONNULL RzILAbsVal *x, RZ_NONNULL const RzILAbsVal *y);
RZ_API void rz_il_abs_val_eval_cast(ut32 length, RZ_NONNULL const RzILAbsVal *fill, RZ_INOUT RZ_NONNULL RzILAbsVal *val);
RZ_API void rz_il_abs_val_eval_shift(bool right, RZ_INOUT RZ_NONNULL RzILAbsVal *x, RZ_NONNULL const RzILAbsVal *y, RZ_NONNULL const RzILAbsVal *fill_bit);

/* Abstract state lifecycle & evaluation */
RZ_API RZ_OWN RZ_NULLABLE RzILAbsState *rz_il_abs_state_new(ut32 pc_width, bool big_endian);
RZ_API void rz_il_abs_state_free(RZ_NULLABLE RzILAbsState *st);
RZ_API RZ_OWN RZ_NULLABLE RzILAbsState *rz_il_abs_state_clone(RZ_NONNULL const RzILAbsState *st);
RZ_API bool rz_il_abs_state_join(RZ_INOUT RZ_NONNULL RzILAbsState *dst, RZ_NONNULL const RzILAbsState *src);
RZ_API void rz_il_abs_state_set_ro_mem(RZ_NONNULL RzILAbsState *st, RZ_NULLABLE RzILAbsReadRoCb cb, RZ_NULLABLE void *user);
RZ_API bool rz_il_abs_state_set_global(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const char *name, RZ_NONNULL const RzILAbsVal *val);
RZ_API bool rz_il_abs_state_seed_sp(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const char *sp_name, ut32 width);
RZ_API RZ_BORROW RZ_NULLABLE const RzILAbsVal *rz_il_abs_state_get_global(RZ_NONNULL const RzILAbsState *st, RZ_NONNULL const char *name);
RZ_API void rz_il_abs_state_eval_pure(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const RzILOpPure *op, RZ_OUT RZ_NONNULL RzILAbsVal *out);
RZ_API bool rz_il_abs_state_eval_effect(RZ_NONNULL RzILAbsState *st, RZ_NONNULL const RzILOpEffect *eff, RZ_NULLABLE RZ_OUT RzILAbsStepResult *res_out);

#ifdef __cplusplus
}
#endif

#endif // RZ_IL_ABSTRACT_H
