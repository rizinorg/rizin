// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "xap2/xap2.h"
#include "xap2/xap2_il.h"

/**
 * \brief Returns the condition of a conditional branch.
 *
 * bcc, bcs and bcz are the unsigned >=, < and <= branches the compiler emits.
 */
static RzTypeCond xap2_branch_cond(Xap2Opcode opcode) {
	switch (opcode) {
	case XAP2_OP_BEQ: return RZ_TYPE_COND_EQ;
	case XAP2_OP_BNE: return RZ_TYPE_COND_NE;
	case XAP2_OP_BLT: return RZ_TYPE_COND_LT;
	case XAP2_OP_BGE: return RZ_TYPE_COND_GE;
	case XAP2_OP_BGT: return RZ_TYPE_COND_GT;
	case XAP2_OP_BLE: return RZ_TYPE_COND_LE;
	case XAP2_OP_BPL: return RZ_TYPE_COND_PL;
	case XAP2_OP_BMI: return RZ_TYPE_COND_MI;
	case XAP2_OP_BCC: return RZ_TYPE_COND_HS;
	case XAP2_OP_BCS: return RZ_TYPE_COND_LO;
	case XAP2_OP_BCZ: return RZ_TYPE_COND_LS;
	default: return RZ_TYPE_COND_AL;
	}
}

/**
 * \brief Fills \p op for a branch, a conditional branch or a call.
 *
 * Relative branches have a known target. `@address` and `@(offset, Y)` jump
 * through data memory, `offset, X` jumps to X + offset.
 */
static void xap2_analysis_branch(RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Xap2Insn *insn) {
	bool is_call = insn->opcode == XAP2_OP_BSR;
	bool is_cond = !is_call && insn->opcode != XAP2_OP_BRA;
	switch (insn->mode) {
	case XAP2_OPERAND_RELATIVE:
		op->type = is_call ? RZ_ANALYSIS_OP_TYPE_CALL : (is_cond ? RZ_ANALYSIS_OP_TYPE_CJMP : RZ_ANALYSIS_OP_TYPE_JMP);
		op->jump = insn->target;
		break;
	case XAP2_OPERAND_X_RELATIVE:
		op->type = is_call ? RZ_ANALYSIS_OP_TYPE_RCALL : (is_cond ? RZ_ANALYSIS_OP_TYPE_RCJMP : RZ_ANALYSIS_OP_TYPE_RJMP);
		op->reg = "X";
		break;
	default:
		op->type = is_call ? RZ_ANALYSIS_OP_TYPE_ICALL : (is_cond ? RZ_ANALYSIS_OP_TYPE_MCJMP : RZ_ANALYSIS_OP_TYPE_MJMP);
		break;
	}
	if (is_call || is_cond) {
		op->fail = op->addr + op->size;
	} else {
		op->eob = true;
	}
	op->cond = xap2_branch_cond(insn->opcode);
}

/**
 * \brief Sets the stack change of `add Y, #n` and `sub Y, #n`, Y being the stack pointer.
 */
static void xap2_analysis_stack_arith(RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Xap2Insn *insn, bool is_sub) {
	if (insn->reg != XAP2_REG_Y || insn->mode != XAP2_OPERAND_IMMEDIATE) {
		return;
	}
	op->stackop = RZ_ANALYSIS_STACK_INC;
	op->stackptr = is_sub ? insn->value : -(st64)insn->value;
}

/**
 * \brief Fills \p op with the type of an instruction that reads or writes data.
 */
static void xap2_analysis_data(RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Xap2Insn *insn, ut32 type) {
	op->type = type;
	switch (insn->mode) {
	case XAP2_OPERAND_IMMEDIATE:
		op->val = insn->value;
		break;
	case XAP2_OPERAND_INDEXED:
		op->disp = insn->value;
		break;
	default:
		break;
	}
}

/**
 * \brief Returns the value of the register \p reg, or NULL when the profile has no such register.
 */
static RzAnalysisValue *xap2_value_reg(RZ_NONNULL RzAnalysis *analysis, Xap2Register reg) {
	const char *name = xap2_register_name(reg);
	RzRegItem *item = name ? rz_reg_get(analysis->reg, name, RZ_REG_TYPE_ANY) : NULL;
	if (!item) {
		return NULL;
	}
	RzAnalysisValue *val = rz_analysis_value_new();
	if (!val) {
		return NULL;
	}
	val->type = RZ_ANALYSIS_VAL_REG;
	val->reg = item;
	return val;
}

/**
 * \brief Returns the value of the immediate or memory operand of \p insn.
 *
 * `@address` operands in the register window are the register; the memory
 * operands read or write one word. The `@(offset, Y)` operands have no
 * register: Y counts words, while the stack variables of rizin count bytes.
 */
static RzAnalysisValue *xap2_value_operand(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	RzAnalysisValue *val = NULL;
	switch (insn->mode) {
	case XAP2_OPERAND_IMMEDIATE:
		val = rz_analysis_value_new();
		if (!val) {
			return NULL;
		}
		val->type = RZ_ANALYSIS_VAL_IMM;
		val->imm = insn->value;
		return val;
	case XAP2_OPERAND_DIRECT: {
		Xap2Register reg = xap2_window_register(insn->value, model);
		if (reg != XAP2_REG_NONE) {
			return xap2_value_reg(analysis, reg);
		}
		val = rz_analysis_value_new();
		if (!val) {
			return NULL;
		}
		val->type = RZ_ANALYSIS_VAL_MEM;
		val->base = (ut32)insn->value;
		val->memref = XAP2_WORD_SIZE;
		return val;
	}
	case XAP2_OPERAND_INDEXED:
		val = insn->index == XAP2_REG_Y ? rz_analysis_value_new() : xap2_value_reg(analysis, insn->index);
		if (!val) {
			return NULL;
		}
		val->type = RZ_ANALYSIS_VAL_MEM;
		val->delta = insn->value;
		val->memref = XAP2_WORD_SIZE;
		return val;
	default:
		return NULL;
	}
}

/**
 * \brief Fills the source and destination values of \p op, from which rizin finds
 * the registers that a function reads before writing them (its arguments).
 *
 * The two operand instructions read the register (but ld) and write it (but st,
 * cmp and tst); multiplications, divisions and shifts use AH:AL.
 */
static void xap2_analysis_values(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Xap2Insn *insn, Xap2MemoryModel model) {
	switch (insn->opcode) {
	case XAP2_OP_LD:
		op->dst = xap2_value_reg(analysis, insn->reg);
		op->src[0] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_ST:
		op->dst = xap2_value_operand(analysis, insn, model);
		op->src[0] = xap2_value_reg(analysis, insn->reg);
		break;
	case XAP2_OP_ADD:
	case XAP2_OP_ADDC:
	case XAP2_OP_SUB:
	case XAP2_OP_SUBC:
	case XAP2_OP_NADD:
	case XAP2_OP_OR:
	case XAP2_OP_AND:
	case XAP2_OP_XOR:
		op->dst = xap2_value_reg(analysis, insn->reg);
		op->src[0] = xap2_value_reg(analysis, insn->reg);
		op->src[1] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_CMP:
		op->src[0] = xap2_value_reg(analysis, insn->reg);
		op->src[1] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_TST:
		op->src[0] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_SMULT:
	case XAP2_OP_UMULT:
		op->dst = xap2_value_reg(analysis, XAP2_REG_AL);
		op->src[0] = xap2_value_reg(analysis, XAP2_REG_AL);
		op->src[1] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_SDIV:
	case XAP2_OP_UDIV:
	case XAP2_OP_ASL:
	case XAP2_OP_ASR:
	case XAP2_OP_LSR:
	case XAP2_OP_ROL:
	case XAP2_OP_ROR:
		op->dst = xap2_value_reg(analysis, XAP2_REG_AL);
		op->src[0] = xap2_value_reg(analysis, XAP2_REG_AH);
		op->src[1] = xap2_value_reg(analysis, XAP2_REG_AL);
		op->src[2] = xap2_value_operand(analysis, insn, model);
		break;
	case XAP2_OP_BC:
	case XAP2_OP_BC2:
		op->src[0] = xap2_value_reg(analysis, XAP2_REG_X);
		op->src[1] = xap2_value_reg(analysis, insn->opcode == XAP2_OP_BC ? XAP2_REG_Y : XAP2_REG_AH);
		op->src[2] = xap2_value_reg(analysis, XAP2_REG_AL);
		break;
	case XAP2_OP_BRXL:
		op->src[0] = xap2_value_reg(analysis, XAP2_REG_X);
		break;
	default:
		break;
	}
}

static int xap2_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, RzAnalysisOpMask mask) {
	Xap2Insn insn;
	if (len < XAP2_WORD_SIZE || !xap2_decode(&insn, buf, len, addr)) {
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		return -1;
	}
	op->addr = addr;
	op->size = insn.size;
	op->type = RZ_ANALYSIS_OP_TYPE_UNK;

	Xap2MemoryModel model = xap2_memory_model_from_cpu(rz_analysis_get_cpu(analysis));
	// XAP2+ moves between registers through data addresses
	bool is_window = insn.mode == XAP2_OPERAND_DIRECT && xap2_window_register(insn.value, model) != XAP2_REG_NONE;
	if (mask & RZ_ANALYSIS_OP_MASK_IL) {
		op->il_op = xap2_il_op(&insn, addr, model);
	}

	if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		xap2_insn_to_string(&insn, &sb);
		op->mnemonic = rz_strbuf_drain_nofree(&sb);
	}

	switch (insn.opcode) {
	case XAP2_OP_INVALID:
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		break;
	case XAP2_OP_NOP:
		op->type = RZ_ANALYSIS_OP_TYPE_NOP;
		break;
	case XAP2_OP_BRK:
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
		break;
	case XAP2_OP_PRINT:
		// debug output of the simulator
		op->type = RZ_ANALYSIS_OP_TYPE_IO;
		break;
	case XAP2_OP_TRAP:
		// call of a firmware function of the BlueLab VM, which returns to the next instruction
		op->type = RZ_ANALYSIS_OP_TYPE_SWI;
		op->val = insn.value;
		break;
	case XAP2_OP_BC:
	case XAP2_OP_BC2:
		// block copy, which the compiler uses for memcpy()
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		break;
	case XAP2_OP_RTS:
	case XAP2_OP_RTI:
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
		op->eob = true;
		break;
	case XAP2_OP_BRXL:
		op->type = RZ_ANALYSIS_OP_TYPE_RJMP;
		op->reg = "X";
		op->eob = true;
		break;
	case XAP2_OP_ENTER:
	case XAP2_OP_ENTERL:
		// stores X (and XH) below Y, then subtracts the frame size from Y
		op->type = RZ_ANALYSIS_OP_TYPE_PUSH;
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = insn.value;
		op->val = insn.value;
		break;
	case XAP2_OP_LEAVE:
	case XAP2_OP_LEAVEL:
		// adds the frame size to Y, then returns to the saved X
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = -(st64)insn.value;
		op->val = insn.value;
		op->eob = true;
		break;
	case XAP2_OP_LD:
		xap2_analysis_data(op, &insn, insn.mode == XAP2_OPERAND_IMMEDIATE || is_window ? RZ_ANALYSIS_OP_TYPE_MOV : RZ_ANALYSIS_OP_TYPE_LOAD);
		break;
	case XAP2_OP_ST:
		xap2_analysis_data(op, &insn, is_window ? RZ_ANALYSIS_OP_TYPE_MOV : RZ_ANALYSIS_OP_TYPE_STORE);
		break;
	case XAP2_OP_ADD:
	case XAP2_OP_ADDC:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_ADD);
		xap2_analysis_stack_arith(op, &insn, false);
		break;
	case XAP2_OP_SUB:
	case XAP2_OP_SUBC:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_SUB);
		xap2_analysis_stack_arith(op, &insn, true);
		break;
	case XAP2_OP_NADD:
		// reg = operand - reg
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_SUB);
		break;
	case XAP2_OP_CMP:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_CMP);
		break;
	case XAP2_OP_TST:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_CMP);
		break;
	case XAP2_OP_OR:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_OR);
		break;
	case XAP2_OP_AND:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_AND);
		break;
	case XAP2_OP_XOR:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_XOR);
		break;
	case XAP2_OP_SMULT:
	case XAP2_OP_UMULT:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_MUL);
		break;
	case XAP2_OP_SDIV:
	case XAP2_OP_UDIV:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_DIV);
		break;
	case XAP2_OP_ASL:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_SHL);
		break;
	case XAP2_OP_ASR:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_SAR);
		break;
	case XAP2_OP_LSR:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_SHR);
		break;
	case XAP2_OP_ROL:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_ROL);
		break;
	case XAP2_OP_ROR:
		xap2_analysis_data(op, &insn, RZ_ANALYSIS_OP_TYPE_ROR);
		break;
	case XAP2_OP_BRA:
	case XAP2_OP_BLT:
	case XAP2_OP_BPL:
	case XAP2_OP_BMI:
	case XAP2_OP_BNE:
	case XAP2_OP_BEQ:
	case XAP2_OP_BCC:
	case XAP2_OP_BCS:
	case XAP2_OP_BGT:
	case XAP2_OP_BGE:
	case XAP2_OP_BLE:
	case XAP2_OP_BCZ:
	case XAP2_OP_BSR:
		xap2_analysis_branch(op, &insn);
		break;
	default:
		// sleep, sif, and the prefix or unsigned words that modify nothing
		break;
	}
	if (mask & RZ_ANALYSIS_OP_MASK_VAL) {
		xap2_analysis_values(analysis, op, &insn, model);
	}
	return op->size;
}

/**
 * \brief Returns the register profile of XAP2.
 *
 * Y is the stack and frame pointer, `bsr` stores the return address in XH:X,
 * the first two arguments are in AL and AH and the result is in AL, like the
 * code of CSR's compiler with -mxap2-mode (the `xap2` calling convention);
 * without it, the arguments are in AH and AL and the result is in AH (the
 * `xap2_ah` calling convention). The Z, N, C and V flags are separate;
 * `ld`/`st FLAGS` pack them into bits 0 to 3.
 */
static char *xap2_get_reg_profile(RzAnalysis *analysis) {
	const char *p =
		"=PC	PC\n"
		"=SP	Y\n"
		"=BP	Y\n"
		"=A0	AL\n"
		"=A1	AH\n"
		"=R0	AL\n"
		"gpr	AH	.16	0	0\n"
		"gpr	AL	.16	2	0\n"
		"gpr	X	.16	4	0\n"
		"gpr	Y	.16	6	0\n"
		"gpr	XH	.8	8	0\n"
		"gpr	UX	.16	10	0\n"
		"gpr	UY	.16	12	0\n"
		"flg	Z	.1	.112	0\n"
		"flg	N	.1	.113	0\n"
		"flg	C	.1	.114	0\n"
		"flg	V	.1	.115	0\n"
		"gpr	PC	.32	16	0\n";
	return rz_str_dup(p);
}

static int xap2_archinfo(RzAnalysis *analysis, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
		return XAP2_WORD_SIZE;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		return XAP2_INSN_MAX_SIZE;
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
		return XAP2_WORD_SIZE;
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return XAP2_WORD_SIZE;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return false;
	default:
		return -1;
	}
}

RzAnalysisPlugin rz_analysis_plugin_xap2 = {
	.name = "xap2",
	.desc = "XAP2 code analysis plugin",
	.license = "LGPL3",
	.arch = "xap2",
	.bits = 16,
	.op = &xap2_op,
	.archinfo = xap2_archinfo,
	.get_reg_profile = xap2_get_reg_profile,
	.il_config = xap2_il_config,
};
