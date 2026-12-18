// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <cil/cil_il.h>
#include <limits.h>
#include <rz_endian.h>

#include <rz_il/rz_il_opbuilder_begin.h>

#define CIL_SLOT_BITS           64u
#define CIL_SLOT_BYTES          8u
#define CIL_TWO_SLOT_BYTES      (CIL_SLOT_BYTES * 2u)
#define CIL_THREE_SLOT_BYTES    (CIL_SLOT_BYTES * 3u)
#define CIL_SLOT_SHIFT_BITS     6u
#define CIL_MAX_SLOTS           0x10000u
#define CIL_ARG_FRAME_OFFSET    ((ut64)CIL_MAX_SLOTS * CIL_SLOT_BYTES)
#define CIL_IL_MAX_SWITCH_CASES 256u

#define CIL_BITS_I1 8u
#define CIL_BITS_I2 16u
#define CIL_BITS_I4 32u
#define CIL_BITS_I8 64u

#define CIL_OP_SINGLE_SIZE    1u
#define CIL_OP_DOUBLE_SIZE    2u
#define CIL_IMM8_OP_MIN_SIZE  (CIL_OP_SINGLE_SIZE + sizeof(ut8))
#define CIL_IMM32_OP_MIN_SIZE (CIL_OP_SINGLE_SIZE + sizeof(ut32))
#define CIL_IMM64_OP_MIN_SIZE (CIL_OP_SINGLE_SIZE + sizeof(ut64))
#define CIL_VAR16_OP_MIN_SIZE (CIL_OP_DOUBLE_SIZE + sizeof(ut16))
#define CIL_SWITCH_HDR_SIZE   (CIL_OP_SINGLE_SIZE + sizeof(ut32))

static const char *cil_reg_bindings[] = {
	"sp", "fp",
	NULL
};

/**
 * \brief Push a 64-bit evaluation-stack value onto the descending `sp` stack
 */
static RZ_OWN RzILOpEffect *cil_push(RZ_OWN RzILOpBitVector *val) {
	return SEQ2(
		SETG("sp", SUB(VARG("sp"), U64(CIL_SLOT_BYTES))),
		STOREW(VARG("sp"), val));
}

/**
 * \brief Compute the frame-relative address of local or argument slot \p idx
 *
 * Locals occupy `[fp + 0, fp + 0x7fff8]` and arguments occupy
 * `[fp + 0x80000, fp + 0xffff8]`, keeping `ldloc`/`stloc`/`ldloca` and
 * `ldarg`/`starg`/`ldarga` coherent across the full `ut16` index range.
 */
static RZ_OWN RzILOpBitVector *cil_frame_slot_addr(ut16 idx, bool is_arg) {
	ut64 off = (is_arg ? CIL_ARG_FRAME_OFFSET : 0) + (ut64)idx * CIL_SLOT_BYTES;
	return ADD(VARG("fp"), U64(off));
}

/**
 * \brief Push the 64-bit value stored in local or argument slot \p idx
 */
static RZ_OWN RzILOpEffect *cil_load_var(ut16 idx, bool is_arg) {
	return cil_push(LOADW(CIL_SLOT_BITS, cil_frame_slot_addr(idx, is_arg)));
}

/**
 * \brief Pop the top evaluation-stack slot into local or argument slot \p idx
 */
static RZ_OWN RzILOpEffect *cil_store_var(ut16 idx, bool is_arg) {
	return SEQ3(
		SETL("v", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES))),
		STOREW(cil_frame_slot_addr(idx, is_arg), VARL("v")));
}

/**
 * \brief Compute an array element address `arr + idx * stride` from local IL vars
 *
 * `arr` is modeled as a raw pointer to element 0 (no CLR object/array header offset).
 */
static RZ_OWN RzILOpBitVector *cil_elem_addr(ut32 stride) {
	switch (stride) {
	case 1:
		return ADD(VARL("arr"), VARL("idx"));
	case 2:
		return ADD(VARL("arr"), SHIFTL0(VARL("idx"), U8(1)));
	case 4:
		return ADD(VARL("arr"), SHIFTL0(VARL("idx"), U8(2)));
	case 8:
		return ADD(VARL("arr"), SHIFTL0(VARL("idx"), U8(3)));
	default:
		return ADD(VARL("arr"), MUL(VARL("idx"), U64(stride)));
	}
}

/**
 * \brief Lift `ldelem.*` to pop `(arr, idx)` and push the loaded element
 *
 * `arr` is modeled as a raw pointer to element 0 (no CLR object/array header offset).
 */
static RZ_OWN RzILOpEffect *cil_ldelem(ut32 bits, bool sign_ext) {
	RzILOpBitVector *ea = cil_elem_addr(bits / CHAR_BIT);
	RzILOpBitVector *val = NULL;
	if (bits == CIL_BITS_I1) {
		val = sign_ext ? LET("v", LOAD(ea), SIGNED(CIL_SLOT_BITS, VARLP("v")))
			       : UNSIGNED(CIL_SLOT_BITS, LOAD(ea));
	} else if (bits == CIL_BITS_I8) {
		val = LOADW(CIL_SLOT_BITS, ea);
	} else {
		val = sign_ext ? LET("v", LOADW(bits, ea), SIGNED(CIL_SLOT_BITS, VARLP("v")))
			       : UNSIGNED(CIL_SLOT_BITS, LOADW(bits, ea));
	}
	return SEQ4(
		SETL("idx", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETL("arr", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES))),
		STOREW(VARG("sp"), val));
}

/**
 * \brief Lift `stelem.*` to pop `(arr, idx, val)` and store the truncated element
 *
 * `arr` is modeled as a raw pointer to element 0 (no CLR object/array header offset).
 */
static RZ_OWN RzILOpEffect *cil_stelem(ut32 bits) {
	RzILOpBitVector *ea = cil_elem_addr(bits / CHAR_BIT);
	RzILOpEffect *store = NULL;
	if (bits == CIL_BITS_I1) {
		store = STORE(ea, UNSIGNED(CIL_BITS_I1, VARL("val")));
	} else if (bits == CIL_BITS_I8) {
		store = STOREW(ea, VARL("val"));
	} else {
		store = STOREW(ea, UNSIGNED(bits, VARL("val")));
	}
	return SEQ5(
		SETL("val", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETL("idx", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_SLOT_BYTES)))),
		SETL("arr", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_TWO_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_THREE_SLOT_BYTES))),
		store);
}

/**
 * \brief Check that \p buf contains at least \p min_size bytes starting at `cilop->op_offset`
 */
static bool cil_has_op_bytes(RZ_NONNULL const CILOp *cilop, int len, size_t min_size) {
	return cilop->op_offset >= 0 && cilop->size >= cilop->op_offset &&
		cilop->size <= len && (size_t)(cilop->size - cilop->op_offset) >= min_size;
}

/**
 * \brief Compute the absolute target address of a decoded CIL branch instruction
 */
static ut64 cil_branch_target(ut64 addr, RZ_NONNULL const CILOp *cilop) {
	return addr + (ut64)cilop->size + (st64)cilop->target;
}

/**
 * \brief Build a balanced binary search tree of RzIL branches for switch cases `[lo, hi)`
 */
static RZ_OWN RzILOpEffect *cil_switch_bst(RZ_NONNULL const ut8 *buf, size_t table_off, ut64 next_pc, ut32 lo, ut32 hi) {
	if (lo + 1 == hi) {
		st32 rel = (st32)rz_read_at_le32(buf, table_off + (size_t)lo * sizeof(ut32));
		return JMP(U64(next_pc + (st64)rel));
	}
	ut32 mid = lo + (hi - lo) / 2;
	return BRANCH(
		ULE(VARL("idx"), U32(mid - 1)),
		cil_switch_bst(buf, table_off, next_pc, lo, mid),
		cil_switch_bst(buf, table_off, next_pc, mid, hi));
}

/**
 * \brief Lift a CIL `switch` jump-table instruction to a balanced RzIL branch tree
 */
static RZ_NULLABLE RZ_OWN RzILOpEffect *cil_lift_switch(RZ_NONNULL const CILOp *cilop, ut64 addr, RZ_NONNULL const ut8 *buf, int len) {
	if (!cil_has_op_bytes(cilop, len, CIL_SWITCH_HDR_SIZE)) {
		return NULL;
	}
	const size_t op_off = (size_t)cilop->op_offset;
	ut32 count = rz_read_at_le32(buf, op_off + CIL_OP_SINGLE_SIZE);
	ut32 avail = (ut32)(cilop->size - cilop->op_offset - (int)CIL_SWITCH_HDR_SIZE) / (ut32)sizeof(ut32);
	if (count > CIL_IL_MAX_SWITCH_CASES || count > avail) {
		return NULL;
	}
	if (count == 0) {
		return SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES)));
	}
	ut64 next_pc = addr + (ut64)cilop->size;
	RzILOpEffect *dispatch = BRANCH(
		ULE(VARL("idx"), U32(count - 1)),
		cil_switch_bst(buf, op_off + CIL_SWITCH_HDR_SIZE, next_pc, 0, count),
		EMPTY());
	return SEQ3(
		SETL("idx", UNSIGNED(CIL_BITS_I4, LOADW(CIL_SLOT_BITS, VARG("sp")))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES))),
		dispatch);
}

/**
 * \brief Pop two stack operands into `a` (deeper) and `b` (top) and push \p res_expr
 */
static RZ_OWN RzILOpEffect *cil_binop_effect(RZ_OWN RzILOpBitVector *res_expr) {
	return SEQ4(
		SETL("b", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETL("a", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES))),
		STOREW(VARG("sp"), res_expr));
}

/**
 * \brief Read the top stack operand into `a` and replace it with \p res_expr
 */
static RZ_OWN RzILOpEffect *cil_unop_effect(RZ_OWN RzILOpBitVector *res_expr) {
	return SEQ2(
		SETL("a", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		STOREW(VARG("sp"), res_expr));
}

/**
 * \brief Pop two stack operands into `a` and `b` and jump to \p target when \p cond holds
 */
static RZ_OWN RzILOpEffect *cil_branch_binop(RZ_OWN RzILOpBool *cond, ut64 target) {
	return SEQ4(
		SETL("b", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETL("a", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_TWO_SLOT_BYTES))),
		BRANCH(cond, JMP(U64(target)), EMPTY()));
}

/**
 * \brief Pop the top stack operand into `a` and jump to \p target when \p cond holds
 */
static RZ_OWN RzILOpEffect *cil_branch_unop(RZ_OWN RzILOpBool *cond, ut64 target) {
	return SEQ3(
		SETL("a", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES))),
		BRANCH(cond, JMP(U64(target)), EMPTY()));
}

/**
 * \brief Lift `stind.*` to pop `(addr, val)` and store \p bits at `addr`
 */
static RZ_OWN RzILOpEffect *cil_stind(ut32 bits) {
	RzILOpEffect *store = NULL;
	if (bits == CIL_BITS_I1) {
		store = STORE(VARL("addr"), UNSIGNED(CIL_BITS_I1, VARL("val")));
	} else if (bits == CIL_BITS_I8) {
		store = STOREW(VARL("addr"), VARL("val"));
	} else {
		store = STOREW(VARL("addr"), UNSIGNED(bits, VARL("val")));
	}
	return SEQ4(
		SETL("val", LOADW(CIL_SLOT_BITS, VARG("sp"))),
		SETL("addr", LOADW(CIL_SLOT_BITS, ADD(VARG("sp"), U64(CIL_SLOT_BYTES)))),
		SETG("sp", ADD(VARG("sp"), U64(CIL_TWO_SLOT_BYTES))),
		store);
}

/**
 * \brief Read a trailing 8-bit immediate or short local/arg index from \p buf
 */
static bool cil_read_trailing_u8(RZ_NONNULL const CILOp *cilop, RZ_NONNULL const ut8 *buf, int len, RZ_NONNULL RZ_OUT ut8 *out) {
	if (!cil_has_op_bytes(cilop, len, CIL_IMM8_OP_MIN_SIZE)) {
		return false;
	}
	*out = buf[(size_t)cilop->size - sizeof(ut8)];
	return true;
}

/**
 * \brief Read a trailing 16-bit local/arg index from a two-byte CIL instruction
 */
static bool cil_read_trailing_u16(RZ_NONNULL const CILOp *cilop, RZ_NONNULL const ut8 *buf, int len, RZ_NONNULL RZ_OUT ut16 *out) {
	if (!cil_has_op_bytes(cilop, len, CIL_VAR16_OP_MIN_SIZE)) {
		return false;
	}
	*out = rz_read_at_le16(buf, (size_t)cilop->size - sizeof(ut16));
	return true;
}

/**
 * \brief Lift a two-byte (`0xFE`-prefixed) CIL instruction to RzIL
 */
static RZ_NULLABLE RZ_OWN RzILOpEffect *cil_lift_double(RZ_NONNULL const CILOp *cilop, RZ_NONNULL const ut8 *buf, int len) {
	ut16 idx = 0;
	switch (cilop->byte2) {
	case CIL_OP2_CEQ:
		return cil_binop_effect(BOOL_TO_BV(EQ(VARL("a"), VARL("b")), CIL_SLOT_BITS));
	case CIL_OP2_CGT:
		return cil_binop_effect(BOOL_TO_BV(SGT(VARL("a"), VARL("b")), CIL_SLOT_BITS));
	case CIL_OP2_CGT_UN:
		return cil_binop_effect(BOOL_TO_BV(UGT(VARL("a"), VARL("b")), CIL_SLOT_BITS));
	case CIL_OP2_CLT:
		return cil_binop_effect(BOOL_TO_BV(INV(SLE(VARL("b"), VARL("a"))), CIL_SLOT_BITS));
	case CIL_OP2_CLT_UN:
		return cil_binop_effect(BOOL_TO_BV(INV(ULE(VARL("b"), VARL("a"))), CIL_SLOT_BITS));
	case CIL_OP2_LDARG:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_load_var(idx, true) : NULL;
	case CIL_OP2_LDARGA:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_push(cil_frame_slot_addr(idx, true)) : NULL;
	case CIL_OP2_STARG:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_store_var(idx, true) : NULL;
	case CIL_OP2_LDLOC:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_load_var(idx, false) : NULL;
	case CIL_OP2_LDLOCA:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_push(cil_frame_slot_addr(idx, false)) : NULL;
	case CIL_OP2_STLOC:
		return cil_read_trailing_u16(cilop, buf, len, &idx) ? cil_store_var(idx, false) : NULL;
	default:
		return NULL;
	}
}

/**
 * \brief Lift a decoded CIL instruction into an RzIL effect
 *
 * Models the CLI evaluation stack as uniform 64-bit slots addressed by `sp`
 * and stores all locals and arguments in `fp`-relative frame memory so direct
 * and address-of (`ldloca`/`ldarga`) accesses remain coherent.
 *
 * Stateless 64-bit model caveats:
 * - Native integers and object references (`native int`/`I`/`U`/`ref`) use
 *   64-bit slots regardless of PE32 vs PE32+ image width.
 * - Without static stack type tracking, `ldc.i4*` (including `ldc.i4.m1`),
 *   `ldind.i*`, `ldelem.i*`, and `conv.i*` sign-extend `int32` to 64 bits
 *   (while `conv.u4`, `ldind.u4`, and `ldelem.u4` zero-extend to 64 bits), so
 *   `div.un`, `rem.un`, `shr.un`, `b*.un`, and `c*.un` on sign-extended
 *   negative `int32` values observe `0xffffffff...` (e.g., `(int32)-1 >>u 1`
 *   yields `0x7fffffffffffffff`).
 * - Checked overflow arithmetic (`*.ovf`, `*.ovf.un`) and `conv.ovf.*` wrap
 *   or truncate like their unchecked counterparts without raising
 *   `OverflowException`.
 * - `leave` and `leave.s` emit `JMP` without emptying the evaluation stack
 *   (ECMA-335 III.3.42).
 * - Method-terminating, trap, call, and floating-point opcodes (`ret`,
 *   `endfinally`, `endfilter`, `break`, `call*`, `throw`, `ldc.r*`, `ldind.r*`,
 *   `stind.r*`, `ldelem.r*`, `stelem.r*`, `conv.r*`) return NULL so stepping
 *   halts cleanly.
 *
 * \param cilop Decoded CIL instruction metadata from `cil_dis()`
 * \param addr Virtual address of the instruction
 * \param buf Raw instruction bytes
 * \param len Byte length of \p buf
 * \return Newly allocated RzIL effect, or NULL if the opcode is unsupported or truncated
 */
RZ_IPI RZ_NULLABLE RZ_OWN RzILOpEffect *rz_cil_il_lift(RZ_NONNULL const CILOp *cilop, ut64 addr, RZ_NONNULL const ut8 *buf, int len) {
	rz_return_val_if_fail(cilop && buf && len > 0, NULL);

	ut8 imm8 = 0;

	switch (cilop->byte1) {
	case CIL_OP_NOP:
		return NOP();
	case CIL_OP_DUP:
		return SEQ2(
			SETL("top", LOADW(CIL_SLOT_BITS, VARG("sp"))),
			cil_push(VARL("top")));
	case CIL_OP_POP:
		return SETG("sp", ADD(VARG("sp"), U64(CIL_SLOT_BYTES)));

	/* Constants */
	case CIL_OP_LDNULL:
	case CIL_OP_LDC_I4_0:
		return cil_push(U64(0));
	case CIL_OP_LDC_I4_M1:
		return cil_push(S64(-1));
	case CIL_OP_LDC_I4_1:
		return cil_push(U64(1));
	case CIL_OP_LDC_I4_2:
		return cil_push(U64(2));
	case CIL_OP_LDC_I4_3:
		return cil_push(U64(3));
	case CIL_OP_LDC_I4_4:
		return cil_push(U64(4));
	case CIL_OP_LDC_I4_5:
		return cil_push(U64(5));
	case CIL_OP_LDC_I4_6:
		return cil_push(U64(6));
	case CIL_OP_LDC_I4_7:
		return cil_push(U64(7));
	case CIL_OP_LDC_I4_8:
		return cil_push(U64(8));
	case CIL_OP_LDC_I4_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_push(S64((st8)imm8)) : NULL;
	case CIL_OP_LDC_I4:
		if (!cil_has_op_bytes(cilop, len, CIL_IMM32_OP_MIN_SIZE)) {
			return NULL;
		}
		return cil_push(S64((st32)rz_read_at_le32(buf, (size_t)cilop->size - sizeof(ut32))));
	case CIL_OP_LDC_I8:
		if (!cil_has_op_bytes(cilop, len, CIL_IMM64_OP_MIN_SIZE)) {
			return NULL;
		}
		return cil_push(U64(rz_read_at_le64(buf, (size_t)cilop->size - sizeof(ut64))));

	/* Arguments and locals */
	case CIL_OP_LDARG_0:
		return cil_load_var(0, true);
	case CIL_OP_LDARG_1:
		return cil_load_var(1, true);
	case CIL_OP_LDARG_2:
		return cil_load_var(2, true);
	case CIL_OP_LDARG_3:
		return cil_load_var(3, true);
	case CIL_OP_LDARG_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_load_var(imm8, true) : NULL;
	case CIL_OP_LDARGA_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_push(cil_frame_slot_addr(imm8, true)) : NULL;
	case CIL_OP_STARG_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_store_var(imm8, true) : NULL;
	case CIL_OP_LDLOC_0:
		return cil_load_var(0, false);
	case CIL_OP_LDLOC_1:
		return cil_load_var(1, false);
	case CIL_OP_LDLOC_2:
		return cil_load_var(2, false);
	case CIL_OP_LDLOC_3:
		return cil_load_var(3, false);
	case CIL_OP_LDLOC_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_load_var(imm8, false) : NULL;
	case CIL_OP_LDLOCA_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_push(cil_frame_slot_addr(imm8, false)) : NULL;
	case CIL_OP_STLOC_0:
		return cil_store_var(0, false);
	case CIL_OP_STLOC_1:
		return cil_store_var(1, false);
	case CIL_OP_STLOC_2:
		return cil_store_var(2, false);
	case CIL_OP_STLOC_3:
		return cil_store_var(3, false);
	case CIL_OP_STLOC_S:
		return cil_read_trailing_u8(cilop, buf, len, &imm8) ? cil_store_var(imm8, false) : NULL;

	/* Array element loads and stores */
	case CIL_OP_LDELEM_I1:
		return cil_ldelem(CIL_BITS_I1, true);
	case CIL_OP_LDELEM_U1:
		return cil_ldelem(CIL_BITS_I1, false);
	case CIL_OP_LDELEM_I2:
		return cil_ldelem(CIL_BITS_I2, true);
	case CIL_OP_LDELEM_U2:
		return cil_ldelem(CIL_BITS_I2, false);
	case CIL_OP_LDELEM_I4:
		return cil_ldelem(CIL_BITS_I4, true);
	case CIL_OP_LDELEM_U4:
		return cil_ldelem(CIL_BITS_I4, false);
	case CIL_OP_LDELEM_I8:
	case CIL_OP_LDELEM_I:
	case CIL_OP_LDELEM_REF:
		return cil_ldelem(CIL_BITS_I8, false);
	case CIL_OP_STELEM_I1:
		return cil_stelem(CIL_BITS_I1);
	case CIL_OP_STELEM_I2:
		return cil_stelem(CIL_BITS_I2);
	case CIL_OP_STELEM_I4:
		return cil_stelem(CIL_BITS_I4);
	case CIL_OP_STELEM_I8:
	case CIL_OP_STELEM_I:
	case CIL_OP_STELEM_REF:
		return cil_stelem(CIL_BITS_I8);

	/* Indirect memory loads and stores */
	case CIL_OP_LDIND_I1:
		return cil_unop_effect(LET("v", LOAD(VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("v"))));
	case CIL_OP_LDIND_U1:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, LOAD(VARL("a"))));
	case CIL_OP_LDIND_I2:
		return cil_unop_effect(LET("v", LOADW(CIL_BITS_I2, VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("v"))));
	case CIL_OP_LDIND_U2:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, LOADW(CIL_BITS_I2, VARL("a"))));
	case CIL_OP_LDIND_I4:
		return cil_unop_effect(LET("v", LOADW(CIL_BITS_I4, VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("v"))));
	case CIL_OP_LDIND_U4:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, LOADW(CIL_BITS_I4, VARL("a"))));
	case CIL_OP_LDIND_I8:
	case CIL_OP_LDIND_I:
	case CIL_OP_LDIND_REF:
		return cil_unop_effect(LOADW(CIL_SLOT_BITS, VARL("a")));
	case CIL_OP_STIND_I1:
		return cil_stind(CIL_BITS_I1);
	case CIL_OP_STIND_I2:
		return cil_stind(CIL_BITS_I2);
	case CIL_OP_STIND_I4:
		return cil_stind(CIL_BITS_I4);
	case CIL_OP_STIND_I8:
	case CIL_OP_STIND_I:
	case CIL_OP_STIND_REF:
		return cil_stind(CIL_BITS_I8);

	/* Arithmetic and bitwise operations (64-bit uniform stack slots) */
	case CIL_OP_ADD:
	case CIL_OP_ADD_OVF:
	case CIL_OP_ADD_OVF_UN:
		return cil_binop_effect(ADD(VARL("a"), VARL("b")));
	case CIL_OP_SUB:
	case CIL_OP_SUB_OVF:
	case CIL_OP_SUB_OVF_UN:
		return cil_binop_effect(SUB(VARL("a"), VARL("b")));
	case CIL_OP_MUL:
	case CIL_OP_MUL_OVF:
	case CIL_OP_MUL_OVF_UN:
		return cil_binop_effect(MUL(VARL("a"), VARL("b")));
	case CIL_OP_DIV:
		return cil_binop_effect(SDIV(VARL("a"), VARL("b")));
	case CIL_OP_DIV_UN:
		return cil_binop_effect(DIV(VARL("a"), VARL("b")));
	case CIL_OP_REM:
		/* rz_bv_smod() returns neg(x % neg(y)) for x >= 0, y < 0, which differs from ECMA-335 III.3.55. */
		return cil_binop_effect(SUB(VARL("a"), MUL(SDIV(VARL("a"), VARL("b")), VARL("b"))));
	case CIL_OP_REM_UN:
		return cil_binop_effect(MOD(VARL("a"), VARL("b")));
	case CIL_OP_AND:
		return cil_binop_effect(LOGAND(VARL("a"), VARL("b")));
	case CIL_OP_OR:
		return cil_binop_effect(LOGOR(VARL("a"), VARL("b")));
	case CIL_OP_XOR:
		return cil_binop_effect(LOGXOR(VARL("a"), VARL("b")));
	/* Shifts operate on 64-bit slots (low 6 bits, 0..63); without stack type tracking, int32 vs int64 width is not distinguished. */
	case CIL_OP_SHL:
		return cil_binop_effect(SHIFTL0(VARL("a"), UNSIGNED(CIL_SLOT_SHIFT_BITS, VARL("b"))));
	case CIL_OP_SHR:
		return cil_binop_effect(SHIFTRA(VARL("a"), UNSIGNED(CIL_SLOT_SHIFT_BITS, VARL("b"))));
	case CIL_OP_SHR_UN:
		return cil_binop_effect(SHIFTR0(VARL("a"), UNSIGNED(CIL_SLOT_SHIFT_BITS, VARL("b"))));
	case CIL_OP_NEG:
		return cil_unop_effect(NEG(VARL("a")));
	case CIL_OP_NOT:
		return cil_unop_effect(LOGNOT(VARL("a")));

	/* Integer narrowing / sign-extension conversions */
	case CIL_OP_CONV_I1:
	case CIL_OP_CONV_OVF_I1:
	case CIL_OP_CONV_OVF_I1_UN:
		return cil_unop_effect(LET("t", UNSIGNED(CIL_BITS_I1, VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("t"))));
	case CIL_OP_CONV_U1:
	case CIL_OP_CONV_OVF_U1:
	case CIL_OP_CONV_OVF_U1_UN:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, UNSIGNED(CIL_BITS_I1, VARL("a"))));
	case CIL_OP_CONV_I2:
	case CIL_OP_CONV_OVF_I2:
	case CIL_OP_CONV_OVF_I2_UN:
		return cil_unop_effect(LET("t", UNSIGNED(CIL_BITS_I2, VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("t"))));
	case CIL_OP_CONV_U2:
	case CIL_OP_CONV_OVF_U2:
	case CIL_OP_CONV_OVF_U2_UN:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, UNSIGNED(CIL_BITS_I2, VARL("a"))));
	case CIL_OP_CONV_I4:
	case CIL_OP_CONV_OVF_I4:
	case CIL_OP_CONV_OVF_I4_UN:
		return cil_unop_effect(LET("t", UNSIGNED(CIL_BITS_I4, VARL("a")), SIGNED(CIL_SLOT_BITS, VARLP("t"))));
	case CIL_OP_CONV_U4:
	case CIL_OP_CONV_OVF_U4:
	case CIL_OP_CONV_OVF_U4_UN:
		return cil_unop_effect(UNSIGNED(CIL_SLOT_BITS, UNSIGNED(CIL_BITS_I4, VARL("a"))));
	/*
	 * 64-bit/native-width conversions preserve the full 64-bit slot (ECMA-335 III.3.27).
	 * Truncating `conv.u8`/`conv.u` to 32 bits would corrupt `int64 -> uint64` values;
	 * exact `int32 -> uint64` zero-extension requires static CLI stack type inference.
	 */
	case CIL_OP_CONV_I8:
	case CIL_OP_CONV_U8:
	case CIL_OP_CONV_I:
	case CIL_OP_CONV_U:
	case CIL_OP_CONV_OVF_I8:
	case CIL_OP_CONV_OVF_U8:
	case CIL_OP_CONV_OVF_I8_UN:
	case CIL_OP_CONV_OVF_U8_UN:
	case CIL_OP_CONV_OVF_I:
	case CIL_OP_CONV_OVF_U:
	case CIL_OP_CONV_OVF_I_UN:
	case CIL_OP_CONV_OVF_U_UN:
		return NOP();

	/* Branches */
	case CIL_OP_BR_S:
	case CIL_OP_BR:
	case CIL_OP_LEAVE_S:
	case CIL_OP_LEAVE:
		return JMP(U64(cil_branch_target(addr, cilop)));
	case CIL_OP_BRFALSE_S:
	case CIL_OP_BRFALSE:
		return cil_branch_unop(IS_ZERO(VARL("a")), cil_branch_target(addr, cilop));
	case CIL_OP_BRTRUE_S:
	case CIL_OP_BRTRUE:
		return cil_branch_unop(NON_ZERO(VARL("a")), cil_branch_target(addr, cilop));
	case CIL_OP_BEQ_S:
	case CIL_OP_BEQ:
		return cil_branch_binop(EQ(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BNE_UN_S:
	case CIL_OP_BNE_UN:
		return cil_branch_binop(NE(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BGE_S:
	case CIL_OP_BGE:
		return cil_branch_binop(SLE(VARL("b"), VARL("a")), cil_branch_target(addr, cilop));
	case CIL_OP_BGE_UN_S:
	case CIL_OP_BGE_UN:
		return cil_branch_binop(ULE(VARL("b"), VARL("a")), cil_branch_target(addr, cilop));
	case CIL_OP_BGT_S:
	case CIL_OP_BGT:
		return cil_branch_binop(SGT(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BGT_UN_S:
	case CIL_OP_BGT_UN:
		return cil_branch_binop(UGT(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BLE_S:
	case CIL_OP_BLE:
		return cil_branch_binop(SLE(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BLE_UN_S:
	case CIL_OP_BLE_UN:
		return cil_branch_binop(ULE(VARL("a"), VARL("b")), cil_branch_target(addr, cilop));
	case CIL_OP_BLT_S:
	case CIL_OP_BLT:
		return cil_branch_binop(INV(SLE(VARL("b"), VARL("a"))), cil_branch_target(addr, cilop));
	case CIL_OP_BLT_UN_S:
	case CIL_OP_BLT_UN:
		return cil_branch_binop(INV(ULE(VARL("b"), VARL("a"))), cil_branch_target(addr, cilop));
	case CIL_OP_SWITCH:
		return cil_lift_switch(cilop, addr, buf, len);

	case CIL_OP_TWO_BYTE_PREFIX:
		return cil_lift_double(cilop, buf, len);
	default:
		return NULL;
	}
}

/**
 * \brief Create the RzIL configuration for the CIL analysis plugin
 *
 * \param analysis Active analysis instance
 * \return Newly allocated RzAnalysisILConfig, or NULL on allocation failure
 */
RZ_IPI RZ_NULLABLE RZ_OWN RzAnalysisILConfig *rz_cil_il_config(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(CIL_SLOT_BITS, false, CIL_SLOT_BITS);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = cil_reg_bindings;
	return cfg;
}

/**
 * \brief Return the register profile string for the CIL analysis plugin
 *
 * \param analysis Active analysis instance
 * \return Newly allocated register profile string, or NULL on allocation failure
 */
RZ_IPI RZ_NULLABLE RZ_OWN char *rz_cil_get_reg_profile(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	const char *prof =
		"=PC pc\n"
		"=SP sp\n"
		"=BP fp\n"
		"=A0 sp\n" /* required by rz_reg_profile_to_cc() */
		"gpr pc .64 0  0\n"
		"gpr sp .64 8  0\n"
		"gpr fp .64 16 0\n";
	return rz_str_dup(prof);
}

#include <rz_il/rz_il_opbuilder_end.h>
