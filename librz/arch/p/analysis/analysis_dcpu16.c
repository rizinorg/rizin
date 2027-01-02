// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <dcpu16/dcpu16.h>
#include <dcpu16/dcpu16_il.h>

/** \brief Rizin's PC is a byte offset. Instructions see a 16-bit word index. */
static RZ_OWN char *dcpu16_reg_profile(RzAnalysis *analysis) {
	return rz_str_dup(
		"=PC pc\n"
		"=SP sp\n"
		"=A0 a\n"
		"=A1 b\n"
		"=A2 c\n"
		"=R0 a\n"
		"gpr a  .16  0 0\n"
		"gpr b  .16  2 0\n"
		"gpr c  .16  4 0\n"
		"gpr x  .16  6 0\n"
		"gpr y  .16  8 0\n"
		"gpr z  .16 10 0\n"
		"gpr i  .16 12 0\n"
		"gpr j  .16 14 0\n"
		"gpr sp .16 16 0\n"
		"gpr o  .16 18 0\n"
		"gpr pc .17 20 0\n");
}

static int dcpu16_archinfo(RzAnalysis *analysis, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return DCPU16_WORD_BYTES;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		return DCPU16_MAX_SIZE;
	case RZ_ANALYSIS_ARCHINFO_BYTE_BITS:
		return 16;
	default:
		return -1;
	}
}

static ut32 set_type(const Dcpu16Instruction *insn) {
	if (insn->a.type == DCPU16_PUSH) {
		return RZ_ANALYSIS_OP_TYPE_PUSH;
	}
	if (insn->b.type == DCPU16_POP) {
		return RZ_ANALYSIS_OP_TYPE_POP;
	}
	if (dcpu16_is_memory(insn->a.type)) {
		return RZ_ANALYSIS_OP_TYPE_STORE;
	}
	if (dcpu16_is_memory(insn->b.type)) {
		return RZ_ANALYSIS_OP_TYPE_LOAD;
	}
	return RZ_ANALYSIS_OP_TYPE_MOV;
}

/** \brief JSR and writes to PC encode targets in words. Only SET PC, POP is a return. */
static void control_flow(RzAnalysisOp *op, const Dcpu16Instruction *insn, ut16 next) {
	const Dcpu16Operand *src = &insn->b;
	bool call = insn->opcode == DCPU16_JSR;
	op->direction = RZ_ANALYSIS_OP_DIR_EXEC;
	op->eob = !call;
	if (call) {
		op->fail = dcpu16_byte_addr(next);
	}
	if (!call && insn->opcode != DCPU16_SET) {
		if (src->type == DCPU16_LITERAL &&
			(insn->opcode == DCPU16_ADD || insn->opcode == DCPU16_SUB)) {
			int delta = insn->opcode == DCPU16_ADD ? src->value : -src->value;
			op->type = RZ_ANALYSIS_OP_TYPE_JMP;
			// PC is read before the source consumes its extension word.
			ut16 pc = op->addr / DCPU16_WORD_BYTES + 1;
			op->jump = dcpu16_byte_addr(pc + delta);
		} else {
			op->type = RZ_ANALYSIS_OP_TYPE_UJMP;
		}
	} else if (!call && src->type == DCPU16_POP) {
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
	} else if (src->type == DCPU16_LITERAL || src->type == DCPU16_PC) {
		op->type = call ? RZ_ANALYSIS_OP_TYPE_CALL : RZ_ANALYSIS_OP_TYPE_JMP;
		op->jump = dcpu16_byte_addr(src->type == DCPU16_PC ? next : src->value);
	} else if (dcpu16_is_memory(src->type)) {
		op->type = call ? RZ_ANALYSIS_OP_TYPE_ICALL : RZ_ANALYSIS_OP_TYPE_IJMP;
	} else {
		op->type = call ? RZ_ANALYSIS_OP_TYPE_RCALL : RZ_ANALYSIS_OP_TYPE_RJMP;
		op->reg = src->reg;
	}
}

/**
 * \brief The taken edge skips exactly one instruction when the IF test fails.
 * A basic block can end at the IF itself. Read just the following header from IO
 * in that case, leaving the target unknown if the next word is unavailable.
 */
static int conditional_skip(RzAnalysis *analysis, RzAnalysisOp *op, const ut8 *buf, int len,
	RzAnalysisOpMask mask, ut16 next) {
	static const RzTypeCond skip_cond[] = {
		RZ_TYPE_COND_NE, RZ_TYPE_COND_EQ, RZ_TYPE_COND_LS, RZ_TYPE_COND_EQ
	};
	op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
	op->cond = skip_cond[op->id - DCPU16_IFE];
	op->direction = RZ_ANALYSIS_OP_DIR_EXEC;
	op->eob = true;
	op->fail = dcpu16_byte_addr(next);
	op->failcycles = op->cycles;
	op->cycles++;
	ut8 header[DCPU16_WORD_BYTES];
	bool contiguous = op->fail == op->addr + op->size;
	if (contiguous && len - op->size >= DCPU16_WORD_BYTES) {
		buf += op->size;
	} else if (contiguous && (mask & RZ_ANALYSIS_OP_MASK_INPUT_SIZE)) {
		return -(op->size + DCPU16_WORD_BYTES);
	} else {
		RzIOBind *io = rz_analysis_get_io_bind(analysis);
		if (!io->nread_at || io->nread_at(io->io, op->fail, header, sizeof(header)) != sizeof(header)) {
			return op->size;
		}
		buf = header;
	}
	int size = dcpu16_instruction_size(rz_read_le16(buf));
	op->jump = dcpu16_byte_addr(next + size / DCPU16_WORD_BYTES);
	return op->size;
}

static int stack_words(Dcpu16OperandType type) {
	return type == DCPU16_PUSH ? 1 : type == DCPU16_POP ? -1
							    : 0;
}

/** \brief Stack depth increases as SP decreases. Rizin tracks the depth in bytes. */
static void stack_effect(RzAnalysisOp *op, const Dcpu16Instruction *insn) {
	int words = stack_words(insn->a.type) + stack_words(insn->b.type);
	if (insn->opcode == DCPU16_JSR) {
		words++;
	} else if (insn->a.type == DCPU16_SP && !dcpu16_is_conditional(insn->opcode)) {
		if (insn->b.type == DCPU16_LITERAL &&
			(insn->opcode == DCPU16_ADD || insn->opcode == DCPU16_SUB)) {
			words = insn->opcode == DCPU16_SUB ? insn->b.value : -insn->b.value;
		} else {
			return;
		}
	}
	if (words) {
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = words * DCPU16_WORD_BYTES;
	}
}

static st64 operand_disp(const Dcpu16Operand *arg) {
	if (arg->type == DCPU16_PUSH) {
		return -DCPU16_WORD_BYTES;
	}
	return dcpu16_byte_addr(arg->value);
}

static void memory_access(RzAnalysisOp *op, const Dcpu16Operand *arg, RzAnalysisOpDirection access) {
	if (!dcpu16_is_memory(arg->type)) {
		return;
	}
	op->direction |= access;
	op->ptrsize = DCPU16_WORD_BYTES;
	if (arg->type == DCPU16_MEMORY) {
		op->ptr = dcpu16_byte_addr(arg->value);
		op->refptr = DCPU16_WORD_BYTES;
	} else {
		op->ireg = arg->reg;
		op->scale = DCPU16_WORD_BYTES;
		op->disp = operand_disp(arg);
	}
}

static RZ_OWN RzAnalysisValue *operand_value(RZ_NONNULL RzReg *reg,
	RZ_NONNULL const Dcpu16Operand *arg, RzAnalysisValueAccess access) {
	RzAnalysisValue *v = rz_analysis_value_new();
	if (!v) {
		return NULL;
	}
	v->access = access;
	if (arg->type == DCPU16_LITERAL) {
		v->type = RZ_ANALYSIS_VAL_IMM;
		v->imm = arg->value;
	} else if (dcpu16_is_memory(arg->type)) {
		v->type = RZ_ANALYSIS_VAL_MEM;
		v->memref = DCPU16_WORD_BYTES;
		v->absolute = arg->type == DCPU16_MEMORY;
		if (v->absolute) {
			v->base = dcpu16_byte_addr(arg->value);
		} else {
			v->regdelta = rz_reg_get(reg, arg->reg, RZ_REG_TYPE_GPR);
			v->mul = DCPU16_WORD_BYTES;
			v->delta = operand_disp(arg);
		}
	} else {
		v->type = RZ_ANALYSIS_VAL_REG;
		v->reg = rz_reg_get(reg, arg->reg, RZ_REG_TYPE_GPR);
	}
	return v;
}

static void analysis_values(RzAnalysis *analysis, RzAnalysisOp *op, const Dcpu16Instruction *insn) {
	RzReg *reg = rz_analysis_get_reg(analysis);
	bool binary = insn->opcode != DCPU16_SET && insn->opcode != DCPU16_JSR;
	if (binary) {
		op->src[0] = operand_value(reg, &insn->a, RZ_ANALYSIS_ACC_R);
	}
	op->src[binary ? 1 : 0] = operand_value(reg, &insn->b, RZ_ANALYSIS_ACC_R);
	if (insn->opcode != DCPU16_JSR && !dcpu16_is_conditional(insn->opcode) &&
		insn->a.type != DCPU16_LITERAL) {
		op->dst = operand_value(reg, &insn->a, RZ_ANALYSIS_ACC_W);
	}
}

static bool add_operand(RzStructuredData *operands, const Dcpu16Operand *arg, const char *access) {
	RzStructuredData *item = rz_structured_data_array_add_map(operands);
	if (!item || !rz_structured_data_map_add_string(item, "access", access)) {
		return false;
	}
	if (arg->type == DCPU16_LITERAL) {
		return rz_structured_data_map_add_string(item, "type", "imm") &&
			rz_structured_data_map_add_unsigned(item, "value", arg->value, true);
	}
	if (!dcpu16_is_memory(arg->type)) {
		return rz_structured_data_map_add_string(item, "type", "reg") &&
			rz_structured_data_map_add_string(item, "value", arg->reg);
	}
	if (!rz_structured_data_map_add_string(item, "type", "mem") ||
		!rz_structured_data_map_add_unsigned(item, "size", DCPU16_WORD_BYTES, false)) {
		return false;
	}
	if (arg->type == DCPU16_MEMORY) {
		return rz_structured_data_map_add_unsigned(item, "address", dcpu16_byte_addr(arg->value), true);
	}
	return rz_structured_data_map_add_string(item, "base", arg->reg) &&
		rz_structured_data_map_add_unsigned(item, "scale", DCPU16_WORD_BYTES, false) &&
		rz_structured_data_map_add_signed(item, "disp", operand_disp(arg));
}

static RZ_OWN RzStructuredData *dcpu16_opex(RZ_NONNULL const Dcpu16Instruction *insn) {
	RzStructuredData *root = rz_structured_data_new_map();
	RzStructuredData *map = root ? rz_structured_data_map_add_map(root, "opex") : NULL;
	RzStructuredData *args = map ? rz_structured_data_map_add_array(map, "operands") : NULL;
	bool read_only = dcpu16_is_conditional(insn->opcode) || insn->a.type == DCPU16_LITERAL;
	const char *access = read_only ? "r" : insn->opcode == DCPU16_SET ? "w"
									  : "rw";
	if (!args || (insn->opcode != DCPU16_JSR && !add_operand(args, &insn->a, access)) ||
		!add_operand(args, &insn->b, "r")) {
		rz_structured_data_free(root);
		return NULL;
	}
	return root;
}

static int dcpu16_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *buf,
	int len, RzAnalysisOpMask mask) {
	static const struct {
		ut32 type;
		ut8 cycles;
	} ops[] = {
		[DCPU16_SET] = { RZ_ANALYSIS_OP_TYPE_MOV, 1 },
		[DCPU16_ADD] = { RZ_ANALYSIS_OP_TYPE_ADD, 2 },
		[DCPU16_SUB] = { RZ_ANALYSIS_OP_TYPE_SUB, 2 },
		[DCPU16_MUL] = { RZ_ANALYSIS_OP_TYPE_MUL, 2 },
		[DCPU16_DIV] = { RZ_ANALYSIS_OP_TYPE_DIV, 3 },
		[DCPU16_MOD] = { RZ_ANALYSIS_OP_TYPE_MOD, 3 },
		[DCPU16_SHL] = { RZ_ANALYSIS_OP_TYPE_SHL, 2 },
		[DCPU16_SHR] = { RZ_ANALYSIS_OP_TYPE_SHR, 2 },
		[DCPU16_AND] = { RZ_ANALYSIS_OP_TYPE_AND, 1 },
		[DCPU16_BOR] = { RZ_ANALYSIS_OP_TYPE_OR, 1 },
		[DCPU16_XOR] = { RZ_ANALYSIS_OP_TYPE_XOR, 1 },
		[DCPU16_IFE] = { RZ_ANALYSIS_OP_TYPE_CJMP, 2 },
		[DCPU16_IFN] = { RZ_ANALYSIS_OP_TYPE_CJMP, 2 },
		[DCPU16_IFG] = { RZ_ANALYSIS_OP_TYPE_CJMP, 2 },
		[DCPU16_IFB] = { RZ_ANALYSIS_OP_TYPE_CJMP, 2 },
		[DCPU16_JSR] = { RZ_ANALYSIS_OP_TYPE_CALL, 2 },
	};
	Dcpu16Instruction insn = { 0 };
	int size = dcpu16_decode(&insn, buf, len);
	op->addr = addr;
	op->nopcode = DCPU16_WORD_BYTES;
	if (size < 0) {
		op->size = RZ_MIN(len, DCPU16_WORD_BYTES);
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		return mask & RZ_ANALYSIS_OP_MASK_INPUT_SIZE ? size : -1;
	}
	op->family = RZ_ANALYSIS_OP_FAMILY_CPU;
	op->size = size;
	op->id = insn.opcode;
	op->type = ops[insn.opcode].type;
	op->cycles = ops[insn.opcode].cycles + size / DCPU16_WORD_BYTES - 1;
	if (insn.b.type == DCPU16_LITERAL) {
		op->val = insn.b.value;
	}
	stack_effect(op, &insn);
	memory_access(op, &insn.b, RZ_ANALYSIS_OP_DIR_READ);
	ut16 next = (addr + size) / DCPU16_WORD_BYTES;
	if (dcpu16_is_conditional(insn.opcode)) {
		memory_access(op, &insn.a, RZ_ANALYSIS_OP_DIR_READ);
		int ret = conditional_skip(analysis, op, buf, len, mask, next);
		if (ret < 0) {
			return ret;
		}
	} else if (insn.opcode == DCPU16_JSR || insn.a.type == DCPU16_PC) {
		control_flow(op, &insn, next);
	} else if (insn.opcode == DCPU16_SET) {
		op->type = set_type(&insn);
		memory_access(op, &insn.a, RZ_ANALYSIS_OP_DIR_WRITE);
	} else {
		memory_access(op, &insn.a, RZ_ANALYSIS_OP_DIR_READ | RZ_ANALYSIS_OP_DIR_WRITE);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
		RzStrBuf sb = { 0 };
		dcpu16_format(&sb, &insn);
		op->mnemonic = rz_strbuf_drain_nofree(&sb);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_OPEX) {
		op->opex = dcpu16_opex(&insn);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_VAL) {
		analysis_values(analysis, op, &insn);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_IL) {
		op->il_op = dcpu16_lift(&insn, op);
	}
	return size;
}

static RZ_OWN RzAnalysisILConfig *dcpu16_il_config(RzAnalysis *analysis) {
	return rz_analysis_il_config_new(DCPU16_ADDR_BITS, false, DCPU16_ADDR_BITS);
}

RzAnalysisPlugin rz_analysis_plugin_dcpu16 = {
	.name = "dcpu16",
	.arch = "dcpu16",
	.bits = 16,
	.desc = "DCPU-16 v1.1 analysis",
	.license = "LGPL3",
	.archinfo = dcpu16_archinfo,
	.get_reg_profile = dcpu16_reg_profile,
	.op = dcpu16_op,
	.il_config = dcpu16_il_config,
};
