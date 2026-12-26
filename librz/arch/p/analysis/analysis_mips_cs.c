// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <mips/mips_internal.h>

// http://www.mrc.uidaho.edu/mrc/people/jff/digital/MIPSir.html

#if CS_NEXT_VERSION >= 6
#define IS_REG_RA(r) ((r) == MIPS_REG_RA || (r) == MIPS_REG_RA_64 || (r) == MIPS_REG_RA_NM)
#define IS_REG_GP(r) ((r) == MIPS_REG_GP || (r) == MIPS_REG_GP_64 || (r) == MIPS_REG_GP_NM)
#define IS_REG_SP(r) ((r) == MIPS_REG_SP || (r) == MIPS_REG_SP_64 || (r) == MIPS_REG_SP_NM)
#define IS_REG_T9(r) ((r) == MIPS_REG_T9 || (r) == MIPS_REG_T9_64 || (r) == MIPS_REG_T9_NM)
#else
#define IS_REG_RA(r) ((r) == MIPS_REG_RA)
#define IS_REG_GP(r) ((r) == MIPS_REG_GP)
#define IS_REG_SP(r) ((r) == MIPS_REG_SP)
#define IS_REG_T9(r) ((r) == MIPS_REG_25)
#endif

#define SET_VAL(op, i) \
	if ((i) < OPCOUNT() && OPERAND(i).type == MIPS_OP_IMM) { \
		(op)->val = OPERAND(i).imm; \
	}

#define CREATE_SRC_DST_3(op) \
	(op)->src[0] = rz_analysis_value_new(); \
	(op)->src[1] = rz_analysis_value_new(); \
	(op)->dst = rz_analysis_value_new();

#define CREATE_SRC_DST_2(op) \
	(op)->src[0] = rz_analysis_value_new(); \
	(op)->dst = rz_analysis_value_new();

#define SET_SRC_DST_3_REGS(op) \
	CREATE_SRC_DST_3(op); \
	(op)->dst->reg = rz_reg_get(analysis->reg, REG(0), RZ_REG_TYPE_GPR); \
	(op)->dst->type = RZ_ANALYSIS_VAL_REG; \
	(op)->src[0]->reg = rz_reg_get(analysis->reg, REG(1), RZ_REG_TYPE_GPR); \
	(op)->src[0]->type = RZ_ANALYSIS_VAL_REG; \
	(op)->src[1]->reg = rz_reg_get(analysis->reg, REG(2), RZ_REG_TYPE_GPR); \
	(op)->src[1]->type = RZ_ANALYSIS_VAL_REG;

#define SET_SRC_DST_3_IMM(op) \
	CREATE_SRC_DST_3(op); \
	(op)->dst->reg = rz_reg_get(analysis->reg, REG(0), RZ_REG_TYPE_GPR); \
	(op)->dst->type = RZ_ANALYSIS_VAL_REG; \
	(op)->src[0]->reg = rz_reg_get(analysis->reg, REG(1), RZ_REG_TYPE_GPR); \
	(op)->src[0]->type = RZ_ANALYSIS_VAL_REG; \
	(op)->src[1]->imm = IMM(2); \
	(op)->src[1]->type = RZ_ANALYSIS_VAL_IMM;

#define SET_SRC_DST_2_REGS(op) \
	CREATE_SRC_DST_2(op); \
	(op)->dst->reg = rz_reg_get(analysis->reg, REG(0), RZ_REG_TYPE_GPR); \
	(op)->src[0]->reg = rz_reg_get(analysis->reg, REG(1), RZ_REG_TYPE_GPR);

#define SET_SRC_DST_2_REG_OR_IMM(op) \
	if (OPERAND(0).type == MIPS_OP_REG) { \
		CREATE_SRC_DST_2(op); \
		(op)->dst->reg = rz_reg_get(analysis->reg, REG(0), RZ_REG_TYPE_GPR); \
		if (OPERAND(1).type == MIPS_OP_REG) { \
			(op)->src[0]->reg = rz_reg_get(analysis->reg, REG(1), RZ_REG_TYPE_GPR); \
		} else if (OPERAND(1).type == MIPS_OP_IMM) { \
			(op)->src[0]->imm = IMM(1); \
			(op)->src[0]->type = RZ_ANALYSIS_VAL_IMM; \
		} \
	}

#define SET_SRC_DST_3_REG_OR_IMM(op) \
	if (OPERAND(2).type == MIPS_OP_IMM) { \
		SET_SRC_DST_3_IMM(op); \
	} else if (OPERAND(2).type == MIPS_OP_REG) { \
		SET_SRC_DST_3_REGS(op); \
	}

static RzStructuredData *mips_opex(csh handle, cs_insn *insn) {
	if (!insn->detail) {
		return NULL;
	}

	RzStructuredData *root = rz_structured_data_new_map();
	if (!root) {
		return NULL;
	}

	RzStructuredData *opex = rz_structured_data_map_add_map(root, "opex");
	if (!opex) {
		rz_structured_data_free(root);
		return NULL;
	}

	RzStructuredData *operands = rz_structured_data_map_add_array(opex, "operands");
	cs_mips *x = &insn->detail->mips;
	for (st32 i = 0; i < x->op_count; i++) {
		cs_mips_op *op = x->operands + i;
		RzStructuredData *operand = rz_structured_data_array_add_map(operands);
		switch (op->type) {
		case MIPS_OP_REG:
			rz_structured_data_map_add_string(operand, "type", "reg");
			rz_structured_data_map_add_string(operand, "value", cs_reg_name(handle, op->reg));
			break;
		case MIPS_OP_IMM:
			rz_structured_data_map_add_string(operand, "type", "imm");
			rz_structured_data_map_add_signed(operand, "value", op->imm);
			break;
		case MIPS_OP_MEM:
			rz_structured_data_map_add_string(operand, "type", "mem");
			if (op->mem.base != MIPS_REG_INVALID) {
				rz_structured_data_map_add_string(operand, "base", cs_reg_name(handle, op->mem.base));
			}
			rz_structured_data_map_add_signed(operand, "disp", op->mem.disp);
			break;
		default:
			rz_structured_data_map_add_string(operand, "type", "invalid");
			break;
		}
	}

	return root;
}

static int parse_reg_name(RzRegItem *reg, csh handle, cs_insn *insn, int reg_num) {
	if (!reg) {
		return -1;
	}
	switch (OPERAND(reg_num).type) {
	case MIPS_OP_REG:
		reg->name = (char *)cs_reg_name(handle, OPERAND(reg_num).reg);
		break;
	case MIPS_OP_MEM:
		if (OPERAND(reg_num).mem.base != MIPS_REG_INVALID) {
			reg->name = (char *)cs_reg_name(handle, OPERAND(reg_num).mem.base);
		}
	default:
		break;
	}
	return 0;
}

typedef struct {
	RzRegItem reg;
	ut64 t9_pre; ///< address of the GOT slot $t9 points through (UT64_MAX if unknown)
	/// For each register (indexed by capstone mips_reg id), the address of the
	/// gp-relative GOT slot it was last loaded from, or UT64_MAX when it does
	/// not currently hold such a value. This drives both PIC call resolution
	/// (`lw vX, %call16(sym)(gp); move t9, vX; jalr t9`) and "GOT page + offset"
	/// data addressing (`lw vX, %got(sym)(gp); addiu rD, vX, %lo(sym)`).
	ut64 gp_load_slot[MIPS_REG_ENDING];
} MIPSContext;

/// Forget the GOT slot tracked for register \p reg (if any).
static inline void mips_gp_slot_clear(MIPSContext *ctx, mips_reg reg) {
	if (reg > MIPS_REG_INVALID && reg < MIPS_REG_ENDING) {
		ctx->gp_load_slot[reg] = UT64_MAX;
	}
}

/// Record that register \p reg now holds the value of gp-relative GOT slot \p slot.
static inline void mips_gp_slot_set(MIPSContext *ctx, mips_reg reg, ut64 slot) {
	if (reg > MIPS_REG_INVALID && reg < MIPS_REG_ENDING) {
		ctx->gp_load_slot[reg] = slot;
	}
}

/// \return the GOT slot tracked for register \p reg, or UT64_MAX if none.
static inline ut64 mips_gp_slot_get(MIPSContext *ctx, mips_reg reg) {
	return (reg > MIPS_REG_INVALID && reg < MIPS_REG_ENDING) ? ctx->gp_load_slot[reg] : UT64_MAX;
}

/// Drop all gp-load tracking (e.g. at init).
static inline void mips_gp_slot_reset(MIPSContext *ctx) {
	for (size_t i = 0; i < MIPS_REG_ENDING; i++) {
		ctx->gp_load_slot[i] = UT64_MAX;
	}
}

static bool mips_init(void **user) {
	MIPSContext *ctx = RZ_NEW0(MIPSContext);
	rz_return_val_if_fail(ctx, false);
	ctx->t9_pre = UT64_MAX;
	mips_gp_slot_reset(ctx);
	*user = ctx;
	return true;
}

/**
 * \brief Read the pointer-sized value stored at \p addr (e.g. a MIPS GOT entry).
 *
 * \return the stored value, or UT64_MAX when it cannot be read.
 */
static ut64 mips_read_pointer(RzAnalysis *analysis, ut64 addr) {
	if (addr == 0 || addr == UT64_MAX || !analysis->iob.read_at) {
		return UT64_MAX;
	}
	ut8 buf[8] = { 0 };
	int wordsize = analysis->bits == 64 ? 8 : 4;
	if (!analysis->iob.read_at(analysis->iob.io, addr, buf, wordsize)) {
		return UT64_MAX;
	}
	return wordsize == 8
		? rz_read_ble64(buf, analysis->big_endian)
		: (ut64)rz_read_ble32(buf, analysis->big_endian);
}

/**
 * \brief Resolve the target of a PIC call/tail-call made through $t9.
 *
 * In MIPS PIC code the callee address is loaded from the GOT into $t9 (either
 * directly via `lw t9, %call16(sym)(gp)` or via `lw vX, ...(gp)` followed by
 * `move t9, vX`) and then reached with `jalr t9` / `jr t9`. \p got_slot is the
 * address of that GOT slot (tracked in MIPSContext); dereferencing it yields
 * the actual function address (the imported symbol / lazy-binding stub).
 * In microMIPS the bit 0 of that address is the ISA bit (set for the functions of
 * microMIPS), which the jump clears: it is not part of the target.
 *
 * \param analysis The analysis.
 * \param got_slot The address of the GOT slot.
 * \param micro True when the code is microMIPS.
 * \return the resolved target address, or UT64_MAX when it cannot be
 * determined, in which case the caller leaves the op unresolved as before.
 */
static ut64 mips_pic_call_target(RZ_NONNULL RzAnalysis *analysis, ut64 got_slot, bool micro) {
	ut64 target = mips_read_pointer(analysis, got_slot);
	if (!target || target == UT64_MAX) {
		return UT64_MAX;
	}
	return micro ? target & ~(ut64)1 : target;
}

static void op_fillval(RzAnalysis *analysis, RzAnalysisOp *op, csh *handle, cs_insn *insn) {
	MIPSContext *ctx = (MIPSContext *)analysis->plugin_data;
	switch (op->type & RZ_ANALYSIS_OP_TYPE_MASK) {
	case RZ_ANALYSIS_OP_TYPE_LOAD:
		if (OPERAND(1).type == MIPS_OP_MEM) {
			ZERO_FILL(ctx->reg);
			op->src[0] = rz_analysis_value_new();
			op->src[0]->type = RZ_ANALYSIS_VAL_MEM;
			op->src[0]->reg = &ctx->reg;
			parse_reg_name(op->src[0]->reg, *handle, insn, 1);
			op->src[0]->delta = OPERAND(1).mem.disp;
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_STORE:
		if (OPERAND(1).type == MIPS_OP_MEM) {
			ZERO_FILL(ctx->reg);
			op->dst = rz_analysis_value_new();
			op->dst->type = RZ_ANALYSIS_VAL_MEM;
			op->dst->reg = &ctx->reg;
			parse_reg_name(op->dst->reg, *handle, insn, 1);
			op->dst->delta = OPERAND(1).mem.disp;
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_SHL:
	case RZ_ANALYSIS_OP_TYPE_SHR:
	case RZ_ANALYSIS_OP_TYPE_SAR:
	case RZ_ANALYSIS_OP_TYPE_XOR:
	case RZ_ANALYSIS_OP_TYPE_SUB:
	case RZ_ANALYSIS_OP_TYPE_AND:
	case RZ_ANALYSIS_OP_TYPE_ADD:
	case RZ_ANALYSIS_OP_TYPE_OR:
		if (OPCOUNT() == 2) {
			SET_SRC_DST_2_REG_OR_IMM(op);
		} else {
			SET_SRC_DST_3_REG_OR_IMM(op);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_MOV:
		if (OPCOUNT() == 2) {
			SET_SRC_DST_2_REG_OR_IMM(op);
		} else {
			SET_SRC_DST_3_REG_OR_IMM(op);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_DIV: // UDIV
		if (OPERAND(0).type == MIPS_OP_REG && OPERAND(1).type == MIPS_OP_REG && OPERAND(2).type == MIPS_OP_REG) {
			SET_SRC_DST_3_REGS(op);
		} else if (OPERAND(0).type == MIPS_OP_REG && OPERAND(1).type == MIPS_OP_REG) {
			SET_SRC_DST_2_REGS(op);
		} else {
			RZ_LOG_ERROR("mips: unknown div opcode at 0x%08" PFMT64x "\n", op->addr);
		}
		break;
	}
	if (insn && (insn->id == MIPS_INS_SLTI || insn->id == MIPS_INS_SLTIU)) {
		SET_SRC_DST_3_IMM(op);
	}
}

static void set_opdir(RzAnalysisOp *op) {
	switch (op->type & RZ_ANALYSIS_OP_TYPE_MASK) {
	case RZ_ANALYSIS_OP_TYPE_LOAD:
		op->direction = RZ_ANALYSIS_OP_DIR_READ;
		break;
	case RZ_ANALYSIS_OP_TYPE_STORE:
		op->direction = RZ_ANALYSIS_OP_DIR_WRITE;
		break;
	case RZ_ANALYSIS_OP_TYPE_LEA:
		op->direction = RZ_ANALYSIS_OP_DIR_REF;
		break;
	case RZ_ANALYSIS_OP_TYPE_CALL:
	case RZ_ANALYSIS_OP_TYPE_JMP:
	case RZ_ANALYSIS_OP_TYPE_UJMP:
	case RZ_ANALYSIS_OP_TYPE_UCALL:
		op->direction = RZ_ANALYSIS_OP_DIR_EXEC;
		break;
	default:
		break;
	}
}

#if CS_NEXT_VERSION >= 6
static void mips_set_family(csh handle, cs_insn *insn, RzAnalysisOp *op) {
	if (cs_insn_group(handle, insn, MIPS_GRP_PRIVILEGE)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_PRIV;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_ISFP64BIT)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_FPU;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_ISSINGLEFLOAT)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_FPU;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASMIPS3D)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_MMX;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASDSP)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_MMX;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASDSPR2)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_MMX;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASDSPR3)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_MMX;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASMSA)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_MMX;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASVIRT)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_VIRT;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASEVA)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_VIRT;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASMT)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_THREAD;
	} else if (cs_insn_group(handle, insn, MIPS_FEATURE_HASCRC)) {
		op->family = RZ_ANALYSIS_OP_FAMILY_CRYPTO;
	} else {
		op->family = RZ_ANALYSIS_OP_FAMILY_CPU;
	}
}
#endif

static int mips_analyze_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *buf, int len, RzAnalysisOpMask mask) {
	MIPSContext *ctx = (MIPSContext *)analysis->plugin_data;

	int n = 0, opsize = -1;
	csh hndl = 0;
	cs_insn *insn = NULL;
	cs_mode mode = 0;
	ut32 gpr_size = 0;
	// Register whose gp-load tracking this instruction (re)establishes; used to
	// avoid the post-switch write-invalidation clobbering it again.
	int gp_tracked_reg = MIPS_REG_INVALID;
	if (!cs_mode_from_cpu(rz_analysis_get_cpu(analysis), analysis->bits, analysis->big_endian, &mode, &gpr_size)) {
		return -1;
	}

	op->addr = addr;
	// the instructions of microMIPS can be 16 bits: capstone checks the size of the others.
	if (len < 2) {
		return -1;
	}
	op->size = 4;

	if (cs_open(CS_ARCH_MIPS, mode, &hndl) != CS_ERR_OK) {
		return -1;
	}
	cs_option(hndl, CS_OPT_DETAIL, CS_OPT_ON);

	n = cs_disasm(hndl, (ut8 *)buf, len, addr, 1, &insn);
	if (n < 1 || insn->size < 1) {
		if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
			op->mnemonic = rz_str_dup("invalid");
		}
		goto beach;
	}
#if CS_NEXT_VERSION >= 6
	mips_fix_branch_target(insn, mode, analysis->bits == 64);
#endif
	if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
		op->mnemonic = rz_str_newf("%s%s%s",
			insn->mnemonic,
			insn->op_str[0] ? " " : "",
			insn->op_str);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_IL) {
		op->il_op = mips_il(&hndl, insn, gpr_size, mode);
	}
#if CS_NEXT_VERSION >= 6
	mips_set_family(hndl, insn, op);
#endif

	op->id = insn->id;
	opsize = op->size = insn->size;
	op->refptr = 0;
	switch (insn->id) {
	case MIPS_INS_INVALID:
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		break;
	case MIPS_INS_LB:
	case MIPS_INS_LBU:
	case MIPS_INS_LBUX:
		op->refptr = 1;
		/* fallthrough */
	case MIPS_INS_LW:
	case MIPS_INS_LWC1:
	case MIPS_INS_LWC2:
	case MIPS_INS_LWL:
	case MIPS_INS_LWR:
	case MIPS_INS_LWXC1:
		if (!op->refptr) {
			op->refptr = 4;
		}
		/* fallthrough */
	case MIPS_INS_LD:
	case MIPS_INS_LDC1:
	case MIPS_INS_LDC2:
	case MIPS_INS_LDL:
	case MIPS_INS_LDR:
	case MIPS_INS_LDXC1:
		op->delay = 1;
		op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
		if (!op->refptr) {
			op->refptr = 8;
		}
		switch (OPERAND(1).type) {
		case MIPS_OP_MEM:
			if (IS_REG_GP(OPERAND(1).mem.base)) {
				op->ptr = analysis->gp + OPERAND(1).mem.disp;
				// Remember this gp-relative load: a following `move t9, <reg>`
				// (PIC call setup) or `addiu rD, <reg>, ofst` (GOT page+offset
				// data addressing) can then recover/resolve the real target.
				mips_gp_slot_set(ctx, REGID(0), op->ptr);
				gp_tracked_reg = REGID(0);
				if (IS_REG_T9(REGID(0))) {
					ctx->t9_pre = op->ptr;
				}
			} else {
				if (IS_REG_T9(REGID(0))) {
					ctx->t9_pre = UT64_MAX;
				}
				// A non-gp load into the register invalidates its tracking; this
				// is handled by the post-switch write-invalidation.
			}
			break;
		case MIPS_OP_IMM:
			op->ptr = OPERAND(1).imm;
			break;
		case MIPS_OP_REG:
			break;
		default:
			break;
		}
		break;
	case MIPS_INS_SD:
	case MIPS_INS_SW:
	case MIPS_INS_SB:
	case MIPS_INS_SH:
	case MIPS_INS_SWC1:
	case MIPS_INS_SWC2:
	case MIPS_INS_SWL:
	case MIPS_INS_SWR:
	case MIPS_INS_SWXC1:
		op->delay = 1;
		op->type = RZ_ANALYSIS_OP_TYPE_STORE;
		break;
	case MIPS_INS_NOP:
		op->type = RZ_ANALYSIS_OP_TYPE_NOP;
		break;
	case MIPS_INS_SYSCALL:
		op->type = RZ_ANALYSIS_OP_TYPE_SWI;
		break;
#if CS_NEXT_VERSION >= 6
	case MIPS_INS_BREAK16:
#endif
	case MIPS_INS_BREAK:
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
		break;
#if CS_NEXT_VERSION >= 6
	case MIPS_INS_SAVE:
		// nanoMIPS: save frame, registers; stores the registers below sp, then sp -= frame
		if (OPCOUNT() < 1 || !IS_IMM(0)) {
			break;
		}
		op->type = RZ_ANALYSIS_OP_TYPE_PUSH;
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = IMM(0);
		break;
	case MIPS_INS_RESTORE:
	case MIPS_INS_RESTORE_JRC:
		// nanoMIPS: restore frame, registers; loads them, then sp += frame (and returns)
		if (OPCOUNT() < 1 || !IS_IMM(0)) {
			break;
		}
		if (insn->id == MIPS_INS_RESTORE) {
			op->type = RZ_ANALYSIS_OP_TYPE_POP;
		} else {
			op->type = RZ_ANALYSIS_OP_TYPE_RET;
		}
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = -IMM(0);
		break;
	case MIPS_INS_MOVE_BALC:
		// nanoMIPS: move.balc rd, rt, target
		if (OPCOUNT() < 3 || !IS_IMM(2)) {
			break;
		}
		op->type = RZ_ANALYSIS_OP_TYPE_CALL;
		op->jump = IMM(2);
		op->fail = addr + insn->size;
		break;
#endif
#if CS_NEXT_VERSION > 5
	case MIPS_INS_JALR_HB:
	case MIPS_INS_JALRC:
	case MIPS_INS_JALRC_HB:
	case MIPS_INS_JALRS:
	case MIPS_INS_JALRS16:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_JALR:
		op->delay = 1;
#if CS_NEXT_VERSION > 5
		if (insn->id == MIPS_INS_JALRC || insn->id == MIPS_INS_JALRC_HB) {
			// compact versions (no delay)
			op->delay = 0;
		}
#endif
		op->type = RZ_ANALYSIS_OP_TYPE_UCALL;
		if (IS_REG_T9(REGID(0))) {
			op->type = RZ_ANALYSIS_OP_TYPE_RCALL;
			// Resolve the PIC callee: $t9 holds (a copy of) the GOT slot
			// address; dereference it so the call points at the imported
			// function. For (R|U)CALL ops the core builds the CALL xref from
			// op->ptr, so set that (and op->jump) to the resolved target.
			ut64 target = mips_pic_call_target(analysis, ctx->t9_pre, mode & CS_MODE_MICRO);
			if (target != UT64_MAX) {
				op->ptr = target;
				op->jump = target;
			}
			ctx->t9_pre = UT64_MAX;
		}
		break;
#if CS_NEXT_VERSION >= 6
	case MIPS_INS_JRCADDIUSP:
#endif
	case MIPS_INS_JRADDIUSP:
		// microMIPS: sp = sp + imm, then jr ra without a delay slot, i.e. the return of
		// a function (the immediate is the size of the frame, not a target)
		op->delay = 0;
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
		ctx->t9_pre = UT64_MAX;
		if (OPCOUNT() < 1 || !IS_IMM(0)) {
			break;
		}
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = -IMM(0);
		break;
	case MIPS_INS_JAL:
	case MIPS_INS_JALS:
	case MIPS_INS_JALX:
	case MIPS_INS_BAL:
		op->delay = 1;
		op->type = RZ_ANALYSIS_OP_TYPE_CALL;
		op->jump = IMM(0);
		break;
	case MIPS_INS_JIALC:
		op->delay = 0;
		op->type = RZ_ANALYSIS_OP_TYPE_CALL;
		op->jump = IMM(0);
		break;
	case MIPS_INS_BGEZAL: // Branch on >=0 and link
	case MIPS_INS_BLTZAL: // Branch on <0 and link
	case MIPS_INS_BLTZALL: // "likely" versions
	case MIPS_INS_BGEZALL:
		op->delay = 1;
		if (OPERAND(0).type == MIPS_OP_IMM) {
			// this is a JAL
			op->jump = IMM(0);
			op->type = RZ_ANALYSIS_OP_TYPE_CALL;
		} else {
			op->jump = IMM(1);
			op->fail = addr + (insn->size << 1);
			op->type = RZ_ANALYSIS_OP_TYPE_CCALL;
		}
		break;
	case MIPS_INS_BGEZALC:
	case MIPS_INS_BLTZALC:
	case MIPS_INS_BLEZALC:
	case MIPS_INS_BGTZALC:
		// compact versions
		op->delay = 0;
		if (OPERAND(0).type == MIPS_OP_IMM) {
			// this is a JAL
			op->jump = IMM(0);
			op->type = RZ_ANALYSIS_OP_TYPE_CALL;
		} else {
			op->jump = IMM(1);
			op->fail = addr + (insn->size << 1);
			op->type = RZ_ANALYSIS_OP_TYPE_CCALL;
		}
		break;
	case MIPS_INS_LI:
	case MIPS_INS_LUI:
		SET_VAL(op, 1);
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		break;
	case MIPS_INS_MOVE:
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		if (IS_REG_T9(REGID(0))) {
			// `move t9, vX` right after `lw vX, %call16(sym)(gp)` is the
			// canonical PIC call sequence; carry the GOT slot over to $t9 so
			// the upcoming jalr can be resolved to the imported function.
			ctx->t9_pre = mips_gp_slot_get(ctx, REGID(1));
		}
		break;
	case MIPS_INS_ADD:
	case MIPS_INS_ADDI:
	case MIPS_INS_ADDU:
	case MIPS_INS_ADDIU:
	case MIPS_INS_DADD:
	case MIPS_INS_DADDI:
	case MIPS_INS_DADDIU:
		SET_VAL(op, 2);
		op->sign = (insn->id == MIPS_INS_ADDI || insn->id == MIPS_INS_ADD || insn->id == MIPS_INS_DADD);
		op->type = RZ_ANALYSIS_OP_TYPE_ADD;
		// MIPS PIC "GOT page + offset" addressing of a local symbol:
		//   lw    vX, %got(sym)(gp)   ; vX = GOT page base
		//   addiu rD, vX, %lo(sym)    ; rD = &sym
		// When vX still holds a gp-loaded GOT slot, dereference it and apply the
		// immediate to recover &sym, so string/data xref detection (which reads
		// op->ptr) can pick up the real target instead of the bare immediate.
		// Never do this for $t9: an `addiu t9, t9, %lo(func)` computes a PIC
		// tail-call *code* address, which the following jr/jalr resolves on its
		// own and must not be turned into a data pointer. See issue #5203.
		if (OPCOUNT() == 3 && OPERAND(2).type == MIPS_OP_IMM && !IS_REG_T9(REGID(0))) {
			ut64 slot = mips_gp_slot_get(ctx, REGID(1));
			if (slot != UT64_MAX) {
				ut64 page = mips_read_pointer(analysis, slot);
				if (page != UT64_MAX) {
					op->ptr = page + IMM(2);
				}
			}
		}
		if (IS_REG_T9(REGID(0))) {
			ut64 slot = mips_gp_slot_get(ctx, REGID(1));
			if (insn->id == MIPS_INS_ADDU && OPCOUNT() == 2 && slot != UT64_MAX) {
				// `move t9, vX` may be emitted as the 2-operand `addu t9, vX`
				// alias; carry the GOT slot over like MIPS_INS_MOVE does.
				ctx->t9_pre = slot;
			} else {
				ctx->t9_pre += IMM(2);
			}
		}
		if (IS_REG_SP(REGID(0))) {
			op->stackop = RZ_ANALYSIS_STACK_INC;
			op->stackptr = -IMM(2);
		}
		break;
#if CS_NEXT_VERSION >= 6
	case MIPS_INS_ADDIUSP:
		// microMIPS: sp = sp + imm (the frame of the function)
		if (OPCOUNT() < 1 || !IS_IMM(0)) {
			break;
		}
		op->type = RZ_ANALYSIS_OP_TYPE_ADD;
		op->val = IMM(0);
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = -IMM(0);
		break;
#endif
	case MIPS_INS_SUB:
	case MIPS_INS_SUBU:
	case MIPS_INS_DSUBU:
	case MIPS_INS_DSUB:
#if CS_NEXT_VERSION < 6
	case MIPS_INS_SUBV:
	case MIPS_INS_SUBVI:
	case MIPS_INS_FSUB:
	case MIPS_INS_FMSUB:
	case MIPS_INS_SUBS_S:
	case MIPS_INS_SUBS_U:
	case MIPS_INS_SUBUH:
	case MIPS_INS_SUBUH_R:
#else
	case MIPS_INS_SUBV_B:
	case MIPS_INS_SUBV_D:
	case MIPS_INS_SUBV_H:
	case MIPS_INS_SUBV_W:
	case MIPS_INS_SUBVI_B:
	case MIPS_INS_SUBVI_D:
	case MIPS_INS_SUBVI_H:
	case MIPS_INS_SUBVI_W:
	case MIPS_INS_FSUB_D:
	case MIPS_INS_FSUB_W:
	case MIPS_INS_FMSUB_D:
	case MIPS_INS_FMSUB_W:
	case MIPS_INS_SUBS_S_B:
	case MIPS_INS_SUBS_S_D:
	case MIPS_INS_SUBS_S_H:
	case MIPS_INS_SUBS_S_W:
	case MIPS_INS_SUBS_U_B:
	case MIPS_INS_SUBS_U_D:
	case MIPS_INS_SUBS_U_H:
	case MIPS_INS_SUBS_U_W:
	case MIPS_INS_SUBUH_QB:
	case MIPS_INS_SUBUH_R_QB:
#endif /* CS_NEXT_VERSION */
		SET_VAL(op, 2);
		op->sign = insn->id == MIPS_INS_SUB;
		op->type = RZ_ANALYSIS_OP_TYPE_SUB;
		break;
#if CS_NEXT_VERSION < 6
	case MIPS_INS_MULV:
	case MIPS_INS_MULSA:
	case MIPS_INS_FMUL:
#else
	case MIPS_INS_MULV_B:
	case MIPS_INS_MULV_D:
	case MIPS_INS_MULV_H:
	case MIPS_INS_MULV_W:
	case MIPS_INS_MULSA_W_PH:
	case MIPS_INS_MULSAQ_S_W_PH:
	case MIPS_INS_FMUL_D:
	case MIPS_INS_FMUL_W:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_MULT:
	case MIPS_INS_MUL:
	case MIPS_INS_DMULT:
	case MIPS_INS_DMULTU:
		op->type = RZ_ANALYSIS_OP_TYPE_MUL;
		break;
	case MIPS_INS_XOR:
	case MIPS_INS_XORI:
		SET_VAL(op, 2);
		op->type = RZ_ANALYSIS_OP_TYPE_XOR;
		break;
	case MIPS_INS_AND:
	case MIPS_INS_ANDI:
		SET_VAL(op, 2);
		op->type = RZ_ANALYSIS_OP_TYPE_AND;
		if (IS_REG_SP(REGID(0))) {
			op->stackop = RZ_ANALYSIS_STACK_ALIGN;
		}
		break;
	case MIPS_INS_NOT:
		op->type = RZ_ANALYSIS_OP_TYPE_NOT;
		break;
	case MIPS_INS_OR:
	case MIPS_INS_ORI:
		SET_VAL(op, 2);
		op->type = RZ_ANALYSIS_OP_TYPE_OR;
		if (IS_REG_T9(REGID(0))) {
			ut64 slot = mips_gp_slot_get(ctx, REGID(1));
			if (insn->id == MIPS_INS_OR && OPCOUNT() == 2 && slot != UT64_MAX) {
				// capstone emits `move t9, vX` as the 2-operand `or t9, vX`
				// alias (`or t9, vX, $zero`); carry the GOT slot over so the
				// following jalr/jr resolves to the imported function.
				ctx->t9_pre = slot;
			} else {
				// any other write to $t9 invalidates the tracked slot
				ctx->t9_pre = UT64_MAX;
			}
		}
		break;
	case MIPS_INS_DIV:
	case MIPS_INS_DIVU:
	case MIPS_INS_DDIV:
	case MIPS_INS_DDIVU:
#if CS_NEXT_VERSION < 6
	case MIPS_INS_FDIV:
	case MIPS_INS_DIV_U:
#else
	case MIPS_INS_FDIV_D:
	case MIPS_INS_FDIV_W:
	case MIPS_INS_DIV_U_B:
	case MIPS_INS_DIV_U_D:
	case MIPS_INS_DIV_U_H:
	case MIPS_INS_DIV_U_W:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_DIV_S:
		op->type = RZ_ANALYSIS_OP_TYPE_DIV;
		break;
#if CS_NEXT_VERSION < 6
	case MIPS_INS_CMPU:
	case MIPS_INS_CMPGU:
	case MIPS_INS_CMPGDU:
#else
	case MIPS_INS_CMPU_EQ_QB:
	case MIPS_INS_CMPGU_EQ_QB:
	case MIPS_INS_CMPGDU_EQ_QB:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_CMPI:
	case MIPS_INS_CMP:
		op->type = RZ_ANALYSIS_OP_TYPE_CMP;
		break;
	case MIPS_INS_JIC:
		op->delay = 0;
		op->type = RZ_ANALYSIS_OP_TYPE_RJMP;
		op->jump = IMM(0);
		break;
	case MIPS_INS_J:
		op->delay = 1;
		op->jump = IMM(0);
		op->type = RZ_ANALYSIS_OP_TYPE_JMP;
		break;
#if CS_NEXT_VERSION < 6
	case MIPS_INS_BZ:
	case MIPS_INS_BNZ:
	case MIPS_INS_BNEG:
	case MIPS_INS_BNEGI:
#else
	case MIPS_INS_BZ_B:
	case MIPS_INS_BZ_D:
	case MIPS_INS_BZ_H:
	case MIPS_INS_BZ_V:
	case MIPS_INS_BZ_W:
	case MIPS_INS_BNZ_B:
	case MIPS_INS_BNZ_D:
	case MIPS_INS_BNZ_H:
	case MIPS_INS_BNZ_V:
	case MIPS_INS_BNZ_W:
	case MIPS_INS_BNEG_B:
	case MIPS_INS_BNEG_D:
	case MIPS_INS_BNEG_H:
	case MIPS_INS_BNEG_W:
	case MIPS_INS_BNEGI_B:
	case MIPS_INS_BNEGI_D:
	case MIPS_INS_BNEGI_H:
	case MIPS_INS_BNEGI_W:
	case MIPS_INS_BGE:
	case MIPS_INS_BGEL:
	case MIPS_INS_BGEU:
	case MIPS_INS_BGEUL:
	case MIPS_INS_BGT:
	case MIPS_INS_BGTL:
	case MIPS_INS_BGTU:
	case MIPS_INS_BGTUL:
	case MIPS_INS_BLE:
	case MIPS_INS_BLEL:
	case MIPS_INS_BLEU:
	case MIPS_INS_BLEUL:
	case MIPS_INS_BLT:
	case MIPS_INS_BLTL:
	case MIPS_INS_BLTU:
	case MIPS_INS_BLTUL:
	case MIPS_INS_B16:
	case MIPS_INS_BALC:
	case MIPS_INS_BALRSC:
	case MIPS_INS_BBEQZC:
	case MIPS_INS_BBIT0:
	case MIPS_INS_BBIT032:
	case MIPS_INS_BBIT1:
	case MIPS_INS_BBIT132:
	case MIPS_INS_BBNEZC:
	case MIPS_INS_BC:
	case MIPS_INS_BC16:
	case MIPS_INS_BC1EQZ:
	case MIPS_INS_BC1EQZC:
	case MIPS_INS_BC1F:
	case MIPS_INS_BC1FL:
	case MIPS_INS_BC1NEZ:
	case MIPS_INS_BC1NEZC:
	case MIPS_INS_BC1T:
	case MIPS_INS_BC1TL:
	case MIPS_INS_BC2EQZ:
	case MIPS_INS_BC2EQZC:
	case MIPS_INS_BC2NEZ:
	case MIPS_INS_BC2NEZC:
	case MIPS_INS_BEQC:
	case MIPS_INS_BEQIC:
	case MIPS_INS_BEQZ16:
	case MIPS_INS_BEQZALC:
	case MIPS_INS_BEQZC:
	case MIPS_INS_BEQZC16:
	case MIPS_INS_BGEC:
	case MIPS_INS_BGEIC:
	case MIPS_INS_BGEIUC:
	case MIPS_INS_BGEUC:
	case MIPS_INS_BGEZALS:
	case MIPS_INS_BLTC:
	case MIPS_INS_BLTIC:
	case MIPS_INS_BLTIUC:
	case MIPS_INS_BLTUC:
	case MIPS_INS_BLTZALS:
	case MIPS_INS_BNEC:
	case MIPS_INS_BNEIC:
	case MIPS_INS_BNEZ16:
	case MIPS_INS_BNEZALC:
	case MIPS_INS_BNEZC:
	case MIPS_INS_BNEZC16:
	case MIPS_INS_BNVC:
	case MIPS_INS_BOVC:
	case MIPS_INS_BPOSGE32:
	case MIPS_INS_BPOSGE32C:
	case MIPS_INS_BRSC:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_B:
	case MIPS_INS_BEQ:
	case MIPS_INS_BNE:
	case MIPS_INS_BNEL:
	case MIPS_INS_BEQL:
	case MIPS_INS_BEQZ:
	case MIPS_INS_BNEZ:
	case MIPS_INS_BTEQZ:
	case MIPS_INS_BTNEZ:
	case MIPS_INS_BLTZ:
	case MIPS_INS_BLTZL:
	case MIPS_INS_BLEZ:
	case MIPS_INS_BLEZL:
	case MIPS_INS_BGEZ:
	case MIPS_INS_BGEZL:
	case MIPS_INS_BGTZ:
	case MIPS_INS_BGTZL:
	case MIPS_INS_BLEZC:
	case MIPS_INS_BGEZC:
	case MIPS_INS_BLTZC:
	case MIPS_INS_BGTZC:
		// the target is the last immediate (i.e. beqic rt, imm, target and bbeqzc rt, bit, target)
		for (ut32 i = OPCOUNT(); i > 0; i--) {
			if (OPERAND(i - 1).type == MIPS_OP_IMM) {
				op->jump = IMM(i - 1);
				break;
			}
		}
		op->fail = addr + insn->size;
		op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
		op->delay = 1;

		switch (insn->id) {
#if CS_NEXT_VERSION >= 6
		case MIPS_INS_B16:
#endif
		case MIPS_INS_B:
			op->fail = UT64_MAX;
			op->type = RZ_ANALYSIS_OP_TYPE_JMP;
			break;
		case MIPS_INS_BEQ:
			if (OPCOUNT() == 1) {
				// BEQ $zero $zero is B
				op->fail = UT64_MAX;
				op->type = RZ_ANALYSIS_OP_TYPE_JMP;
			}
			break;
#if CS_NEXT_VERSION >= 6
		case MIPS_INS_BC:
		case MIPS_INS_BC16:
			// compact branch (no delay)
			op->delay = 0;
			op->fail = UT64_MAX;
			op->type = RZ_ANALYSIS_OP_TYPE_JMP;
			break;
		case MIPS_INS_BALC:
			// compact call (no delay)
			op->delay = 0;
			op->type = RZ_ANALYSIS_OP_TYPE_CALL;
			break;
		case MIPS_INS_BRSC:
		case MIPS_INS_BALRSC:
			// nanoMIPS: to PC + 4 + (rs << 1), the jump of a switch (BALRSC also links)
			op->delay = 0;
			op->jump = UT64_MAX;
			if (insn->id == MIPS_INS_BRSC) {
				op->fail = UT64_MAX;
				op->type = RZ_ANALYSIS_OP_TYPE_RJMP;
			} else {
				op->type = RZ_ANALYSIS_OP_TYPE_RCALL;
			}
			break;
		case MIPS_INS_BBEQZC:
		case MIPS_INS_BBNEZC:
		case MIPS_INS_BC1EQZC:
		case MIPS_INS_BC1NEZC:
		case MIPS_INS_BC2EQZC:
		case MIPS_INS_BC2NEZC:
		case MIPS_INS_BPOSGE32C:
		case MIPS_INS_BEQC:
		case MIPS_INS_BEQIC:
		case MIPS_INS_BEQZALC:
		case MIPS_INS_BEQZC:
		case MIPS_INS_BGEC:
		case MIPS_INS_BGEIC:
		case MIPS_INS_BGEIUC:
		case MIPS_INS_BGEUC:
		case MIPS_INS_BLTC:
		case MIPS_INS_BLTIC:
		case MIPS_INS_BLTIUC:
		case MIPS_INS_BLTUC:
		case MIPS_INS_BNEC:
		case MIPS_INS_BNEIC:
		case MIPS_INS_BNEZALC:
		case MIPS_INS_BNEZC:
		case MIPS_INS_BNVC:
		case MIPS_INS_BOVC:
		case MIPS_INS_BEQZC16:
		case MIPS_INS_BNEZC16:
#endif
		case MIPS_INS_BLEZC:
		case MIPS_INS_BGEZC:
		case MIPS_INS_BLTZC:
		case MIPS_INS_BGTZC:
			// compact versions (no delay)
			op->delay = 0;
			break;
		default:
			break;
		}

		break;
#if CS_NEXT_VERSION >= 6
	case MIPS_INS_JRC16:
	case MIPS_INS_JR16:
	case MIPS_INS_JR_HB:
#endif
	case MIPS_INS_JR:
	case MIPS_INS_JRC:
#if CS_NEXT_VERSION < 6
		if (insn->id == MIPS_INS_JRC) {
#else
		if (insn->id == MIPS_INS_JRC ||
			insn->id == MIPS_INS_JRC16) {
#endif
			// compact versions (no delay)
			op->delay = 0;
		} else {
			op->delay = 1;
		}
		op->type = RZ_ANALYSIS_OP_TYPE_RJMP;
		// register is $ra, so jmp is a return
		if (IS_REG_RA(REGID(0))) {
			op->type = RZ_ANALYSIS_OP_TYPE_RET;
			ctx->t9_pre = UT64_MAX;
		}
		if (IS_REG_T9(REGID(0))) {
			// PIC tail-call through $t9: resolve it like the jalr case above.
			// For RJMP the core builds the xref from op->ptr.
			ut64 target = mips_pic_call_target(analysis, ctx->t9_pre, mode & CS_MODE_MICRO);
			if (target != UT64_MAX) {
				op->ptr = target;
				op->jump = target;
			}
			ctx->t9_pre = UT64_MAX;
		}

		break;
	case MIPS_INS_SLT:
	case MIPS_INS_SLTI:
		op->sign = true;
		SET_VAL(op, 2);
		break;
	case MIPS_INS_SLTIU:
		SET_VAL(op, 2);
		break;
	case MIPS_INS_SRA:
#if CS_NEXT_VERSION < 6
	case MIPS_INS_SHRAV:
	case MIPS_INS_SHRAV_R:
	case MIPS_INS_SHRA:
	case MIPS_INS_SHRA_R:
#else
	case MIPS_INS_SHRA_PH:
	case MIPS_INS_SHRA_QB:
	case MIPS_INS_SHRA_R_PH:
	case MIPS_INS_SHRA_R_QB:
	case MIPS_INS_SHRA_R_W:
	case MIPS_INS_SHRAV_PH:
	case MIPS_INS_SHRAV_QB:
	case MIPS_INS_SHRAV_R_PH:
	case MIPS_INS_SHRAV_R_QB:
	case MIPS_INS_SHRAV_R_W:
	case MIPS_INS_SRA_B:
	case MIPS_INS_SRA_D:
	case MIPS_INS_SRA_H:
	case MIPS_INS_SRA_W:
	case MIPS_INS_SRAI_B:
	case MIPS_INS_SRAI_D:
	case MIPS_INS_SRAI_H:
	case MIPS_INS_SRAI_W:
	case MIPS_INS_SRAR_B:
	case MIPS_INS_SRAR_D:
	case MIPS_INS_SRAR_H:
	case MIPS_INS_SRAR_W:
	case MIPS_INS_SRARI_B:
	case MIPS_INS_SRARI_D:
	case MIPS_INS_SRARI_H:
	case MIPS_INS_SRARI_W:
	case MIPS_INS_SRAV:
#endif /* CS_NEXT_VERSION */
		op->type = RZ_ANALYSIS_OP_TYPE_SAR;
		SET_VAL(op, 2);
		break;
#if CS_NEXT_VERSION < 6
	case MIPS_INS_SHRL:
#else
	case MIPS_INS_SHRL_PH:
	case MIPS_INS_SHRL_QB:
	case MIPS_INS_SHRLV_PH:
	case MIPS_INS_SHRLV_QB:
#endif /* CS_NEXT_VERSION */
	case MIPS_INS_SRLV:
	case MIPS_INS_SRL:
		op->type = RZ_ANALYSIS_OP_TYPE_SHR;
		SET_VAL(op, 2);
		break;
	case MIPS_INS_SLLV:
	case MIPS_INS_SLL:
#if CS_NEXT_VERSION >= 6
		op->delay = 0;
		if (REGID(0) == MIPS_REG_INVALID) {
			// NOP
			op->type = RZ_ANALYSIS_OP_TYPE_NOP;
			break;
		}
#endif /* CS_NEXT_VERSION */
		op->type = RZ_ANALYSIS_OP_TYPE_SHL;
		SET_VAL(op, 2);
		break;
	}
#if CS_NEXT_VERSION >= 6
	if (mode & CS_MODE_NANOMIPS) {
		// nanoMIPS has no delay slots
		op->delay = 0;
	}
#endif
	// Any instruction that writes a register clobbers the GOT page base it may
	// have held, so drop stale gp-load tracking for the written register
	// (operand 0 for these ALU/load/move forms). The gp-relative load above
	// re-establishes tracking for the value it just loaded, so the register it
	// set (gp_tracked_reg) is skipped here. Keeping this tracking precise avoids
	// a later `addiu rD, rX, ofst` resolving against a stale base.
	if (insn && OPERAND(0).type == MIPS_OP_REG && REGID(0) != gp_tracked_reg) {
		switch (op->type & RZ_ANALYSIS_OP_TYPE_MASK) {
		case RZ_ANALYSIS_OP_TYPE_LOAD:
		case RZ_ANALYSIS_OP_TYPE_MOV:
		case RZ_ANALYSIS_OP_TYPE_ADD:
		case RZ_ANALYSIS_OP_TYPE_SUB:
		case RZ_ANALYSIS_OP_TYPE_AND:
		case RZ_ANALYSIS_OP_TYPE_OR:
		case RZ_ANALYSIS_OP_TYPE_XOR:
		case RZ_ANALYSIS_OP_TYPE_NOT:
		case RZ_ANALYSIS_OP_TYPE_SHL:
		case RZ_ANALYSIS_OP_TYPE_SHR:
		case RZ_ANALYSIS_OP_TYPE_SAR:
		case RZ_ANALYSIS_OP_TYPE_ROL:
		case RZ_ANALYSIS_OP_TYPE_ROR:
			mips_gp_slot_clear(ctx, REGID(0));
			break;
		default:
			break;
		}
	}
beach:
	set_opdir(op);
	if (insn && mask & RZ_ANALYSIS_OP_MASK_OPEX) {
		op->opex = mips_opex(hndl, insn);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_ESIL) {
		if (analyze_op_esil(analysis, op, addr, buf, len, &hndl, insn) != 0) {
			rz_strbuf_fini(&op->esil);
		}
	}
	if (mask & RZ_ANALYSIS_OP_MASK_VAL) {
		op_fillval(analysis, op, &hndl, insn);
	}

	cs_free(insn, n);
	cs_close(&hndl);
	return opsize;
}

#if CS_NEXT_VERSION >= 6
/**
 * \brief The register profile of nanoMIPS (32 bits), with the names of the registers of the
 * nanoMIPS ABI, which capstone uses for it: by number, zero, at, t4, t5, a0-a7, t0-t3, s0-s7,
 * t8, t9, k0, k1, gp, sp, fp and ra (the layout is the one of MIPS32, by number).
 *
 * The calling convention p32 passes the arguments in a0-a7 and returns the result in a0 (and
 * a1); Linux takes the number of a syscall in t4.
 */
static const char *nanomips_reg_profile =
	"=PC    pc\n"
	"=SP    sp\n"
	"=BP    fp\n"
	"=SN    t4\n"
	"=A0    a0\n"
	"=A1    a1\n"
	"=A2    a2\n"
	"=A3    a3\n"
	"=A4    a4\n"
	"=A5    a5\n"
	"=A6    a6\n"
	"=A7    a7\n"
	"=R0    a0\n"
	"=R1    a1\n"
	"gpr	zero      .32	?	0\n"
	"gpr	at        .32	4	0\n"
	"gpr	t4        .32	8	0\n"
	"gpr	t5        .32	12	0\n"
	"gpr	a0        .32	16	0\n"
	"gpr	a1        .32	20	0\n"
	"gpr	a2        .32	24	0\n"
	"gpr	a3        .32	28	0\n"
	"gpr	a4        .32	32	0\n"
	"gpr	a5        .32	36	0\n"
	"gpr	a6        .32	40	0\n"
	"gpr	a7        .32	44	0\n"
	"gpr	t0        .32	48	0\n"
	"gpr	t1        .32	52	0\n"
	"gpr	t2        .32	56	0\n"
	"gpr	t3        .32	60	0\n"
	"gpr	s0        .32	64	0\n"
	"gpr	s1        .32	68	0\n"
	"gpr	s2        .32	72	0\n"
	"gpr	s3        .32	76	0\n"
	"gpr	s4        .32	80	0\n"
	"gpr	s5        .32	84	0\n"
	"gpr	s6        .32	88	0\n"
	"gpr	s7        .32	92	0\n"
	"gpr	t8        .32	96	0\n"
	"gpr	t9        .32	100	0\n"
	"gpr	k0        .32	104	0\n"
	"gpr	k1        .32	108	0\n"
	"gpr	gp        .32	112	0\n"
	"gpr	sp        .32	116	0\n"
	"gpr	fp        .32	120	0\n"
	"gpr	ra        .32	124	0\n"
	"gpr	lo        .32	128	0\n"
	"gpr	hi        .32	132	0\n"
	"gpr	pc        .32	136	0\n"
	"gpr	badvaddr  .32	140	0\n"
	"gpr	status    .32	144	0\n"
	"gpr	cause     .32	148	0\n"
	"fpu	f0        .32	152	0\n"
	"fpu	f1        .32	156	0\n"
	"fpu	f2        .32	160	0\n"
	"fpu	f3        .32	164	0\n"
	"fpu	f4        .32	168	0\n"
	"fpu	f5        .32	172	0\n"
	"fpu	f6        .32	176	0\n"
	"fpu	f7        .32	180	0\n"
	"fpu	f8        .32	184	0\n"
	"fpu	f9        .32	188	0\n"
	"fpu	f10       .32	192	0\n"
	"fpu	f11       .32	196	0\n"
	"fpu	f12       .32	200	0\n"
	"fpu	f13       .32	204	0\n"
	"fpu	f14       .32	208	0\n"
	"fpu	f15       .32	212	0\n"
	"fpu	f16       .32	216	0\n"
	"fpu	f17       .32	220	0\n"
	"fpu	f18       .32	224	0\n"
	"fpu	f19       .32	228	0\n"
	"fpu	f20       .32	232	0\n"
	"fpu	f21       .32	236	0\n"
	"fpu	f22       .32	240	0\n"
	"fpu	f23       .32	244	0\n"
	"fpu	f24       .32	248	0\n"
	"fpu	f25       .32	252	0\n"
	"fpu	f26       .32	256	0\n"
	"fpu	f27       .32	260	0\n"
	"fpu	f28       .32	264	0\n"
	"fpu	f29       .32	268	0\n"
	"fpu	f30       .32	272	0\n"
	"fpu	f31       .32	276	0\n"
	"fpu	fcsr      .32	280	0\n"
	"fpu	fir       .32	284	0\n"
	"fpu	restart   .32	288	0\n"
	"gpr	t         .32	292	0\n";
#endif /* CS_NEXT_VERSION */

static char *mips_get_reg_profile(RzAnalysis *analysis) {
	cs_mode mode = 0;
	ut32 gpr_size = 0;
	if (!cs_mode_from_cpu(rz_analysis_get_cpu(analysis), analysis->bits, analysis->big_endian, &mode, &gpr_size)) {
		return NULL;
	}

	const char *p = NULL;
#if CS_NEXT_VERSION >= 6
	if (mode & CS_MODE_NANOMIPS) {
		return rz_str_dup(nanomips_reg_profile);
	}
#endif
	switch (gpr_size) {
	default:
	case 32:
		p =
			"=PC    pc\n"
			"=SP    sp\n"
			"=BP    fp\n"
			"=SN    v0\n"
			"=A0    a0\n"
			"=A1    a1\n"
			"=A2    a2\n"
			"=A3    a3\n"
			"=R0    v0\n"
			"=R1    v1\n"
			"gpr	zero      .32	?	0\n"
			"gpr	at        .32	4	0\n"
			"gpr	v0        .32	8	0\n"
			"gpr	v1        .32	12	0\n"
			"gpr	a0        .32	16	0\n"
			"gpr	a1        .32	20	0\n"
			"gpr	a2        .32	24	0\n"
			"gpr	a3        .32	28	0\n"
			"gpr	t0        .32	32	0\n"
			"gpr	t1        .32	36	0\n"
			"gpr	t2        .32	40	0\n"
			"gpr	t3        .32	44	0\n"
			"gpr	t4        .32	48	0\n"
			"gpr	t5        .32	52	0\n"
			"gpr	t6        .32	56	0\n"
			"gpr	t7        .32	60	0\n"
			"gpr	s0        .32	64	0\n"
			"gpr	s1        .32	68	0\n"
			"gpr	s2        .32	72	0\n"
			"gpr	s3        .32	76	0\n"
			"gpr	s4        .32	80	0\n"
			"gpr	s5        .32	84	0\n"
			"gpr	s6        .32	88	0\n"
			"gpr	s7        .32	92	0\n"
			"gpr	t8        .32	96	0\n"
			"gpr	t9        .32	100	0\n"
			"gpr	k0        .32	104	0\n"
			"gpr	k1        .32	108	0\n"
			"gpr	gp        .32	112	0\n"
			"gpr	sp        .32	116	0\n"
			"gpr	fp        .32	120	0\n"
			"gpr	ra        .32	124	0\n"
			"gpr	lo        .32	128	0\n"
			"gpr	hi        .32	132	0\n"
			"gpr	pc        .32	136	0\n"
			"gpr	badvaddr  .32	140	0\n"
			"gpr	status    .32	144	0\n"
			"gpr	cause     .32	148	0\n"
			"fpu	f0        .32	152	0\n"
			"fpu	f1        .32	156	0\n"
			"fpu	f2        .32	160	0\n"
			"fpu	f3        .32	164	0\n"
			"fpu	f4        .32	168	0\n"
			"fpu	f5        .32	172	0\n"
			"fpu	f6        .32	176	0\n"
			"fpu	f7        .32	180	0\n"
			"fpu	f8        .32	184	0\n"
			"fpu	f9        .32	188	0\n"
			"fpu	f10       .32	192	0\n"
			"fpu	f11       .32	196	0\n"
			"fpu	f12       .32	200	0\n"
			"fpu	f13       .32	204	0\n"
			"fpu	f14       .32	208	0\n"
			"fpu	f15       .32	212	0\n"
			"fpu	f16       .32	216	0\n"
			"fpu	f17       .32	220	0\n"
			"fpu	f18       .32	224	0\n"
			"fpu	f19       .32	228	0\n"
			"fpu	f20       .32	232	0\n"
			"fpu	f21       .32	236	0\n"
			"fpu	f22       .32	240	0\n"
			"fpu	f23       .32	244	0\n"
			"fpu	f24       .32	248	0\n"
			"fpu	f25       .32	252	0\n"
			"fpu	f26       .32	256	0\n"
			"fpu	f27       .32	260	0\n"
			"fpu	f28       .32	264	0\n"
			"fpu	f29       .32	268	0\n"
			"fpu	f30       .32	272	0\n"
			"fpu	f31       .32	276	0\n"
			"fpu	fcsr      .32	280	0\n"
			"fpu	fir       .32	284	0\n"
			"fpu	restart   .32	288	0\n"
			"gpr	t         .32	292	0\n";
		break;
	case 64:
		p =
			"=PC    pc\n"
			"=SP    sp\n"
			"=BP    fp\n"
			"=A0    a0\n"
			"=A1    a1\n"
			"=A2    a2\n"
			"=A3    a3\n"
			"=SN    v0\n"
			"=R0    v0\n"
			"=R1    v1\n"
			"gpr	zero      .64	?	0\n"
			"gpr	at        .64	8	0\n"
			"gpr	v0        .64	16	0\n"
			"gpr	v1        .64	24	0\n"
			"gpr	a0        .64	32	0\n"
			"gpr	a1        .64	40	0\n"
			"gpr	a2        .64	48	0\n"
			"gpr	a3        .64	56	0\n"
			"gpr	t0        .64	64	0\n"
			"gpr	t1        .64	72	0\n"
			"gpr	t2        .64	80	0\n"
			"gpr	t3        .64	88	0\n"
			"gpr	t4        .64	96	0\n"
			"gpr	t5        .64	104	0\n"
			"gpr	t6        .64	112	0\n"
			"gpr	t7        .64	120	0\n"
			"gpr	s0        .64	128	0\n"
			"gpr	s1        .64	136	0\n"
			"gpr	s2        .64	144	0\n"
			"gpr	s3        .64	152	0\n"
			"gpr	s4        .64	160	0\n"
			"gpr	s5        .64	168	0\n"
			"gpr	s6        .64	176	0\n"
			"gpr	s7        .64	184	0\n"
			"gpr	t8        .64	192	0\n"
			"gpr	t9        .64	200	0\n"
			"gpr	k0        .64	208	0\n"
			"gpr	k1        .64	216	0\n"
			"gpr	gp        .64	224	0\n"
			"gpr	sp        .64	232	0\n"
			"gpr	fp        .64	240	0\n"
			"gpr	ra        .64	248	0\n"
			"gpr	lo        .64	256	0\n"
			"gpr	hi        .64	264	0\n"
			"gpr	pc        .64	272	0\n"
			"gpr	badvaddr  .64	280	0\n"
			"gpr	status    .64	288	0\n"
			"gpr	cause     .64	296	0\n"
			"fpu	f0        .64	304	0\n"
			"fpu	f1        .64	312	0\n"
			"fpu	f2        .64	320	0\n"
			"fpu	f3        .64	328	0\n"
			"fpu	f4        .64	336	0\n"
			"fpu	f5        .64	344	0\n"
			"fpu	f6        .64	352	0\n"
			"fpu	f7        .64	360	0\n"
			"fpu	f8        .64	368	0\n"
			"fpu	f9        .64	376	0\n"
			"fpu	f10       .64	384	0\n"
			"fpu	f11       .64	392	0\n"
			"fpu	f12       .64	400	0\n"
			"fpu	f13       .64	408	0\n"
			"fpu	f14       .64	416	0\n"
			"fpu	f15       .64	424	0\n"
			"fpu	f16       .64	432	0\n"
			"fpu	f17       .64	440	0\n"
			"fpu	f18       .64	448	0\n"
			"fpu	f19       .64	456	0\n"
			"fpu	f20       .64	464	0\n"
			"fpu	f21       .64	472	0\n"
			"fpu	f22       .64	480	0\n"
			"fpu	f23       .64	488	0\n"
			"fpu	f24       .64	496	0\n"
			"fpu	f25       .64	504	0\n"
			"fpu	f26       .64	512	0\n"
			"fpu	f27       .64	520	0\n"
			"fpu	f28       .64	528	0\n"
			"fpu	f29       .64	536	0\n"
			"fpu	f30       .64	544	0\n"
			"fpu	f31       .64	552	0\n"
			"fpu	fcsr      .32	560	0\n" // 32 bit long
			"fpu	fir       .32	564	0\n" // 32 bit long
			"fpu	restart   .64	568	0\n"
			"gpr	t         .64	576	0\n";
		break;
	}
	return rz_str_dup(p);
}

static bool mips_is_nanomips(RzAnalysis *a) {
	return rz_analysis_is_cpu(a, "nanomips") ||
		rz_analysis_is_cpu(a, "nms1") ||
		rz_analysis_is_cpu(a, "i7200");
}

static bool mips_is_op_2_byte(RzAnalysis *a) {
	return rz_analysis_is_cpu(a, "mips16") ||
		rz_analysis_is_cpu(a, "micromips") ||
		rz_analysis_is_cpu(a, "micro32r3") ||
		rz_analysis_is_cpu(a, "micro32r6") ||
		mips_is_nanomips(a);
}

static int mips_archinfo(RzAnalysis *a, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
		// mips-16, micromips, nanomips uses 16-bits
		if (mips_is_op_2_byte(a)) {
			return 2;
		}
		return 4;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		// nanomips uses 48-bits
		if (mips_is_nanomips(a)) {
			return 6;
		}
		return 4;
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
		if (mips_is_op_2_byte(a)) {
			return 2;
		}
		return 4;
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return 4;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return true;
	default:
		return -1;
	}
}

#define MIPS_BE_MOVE_ZERO_RA_BAL "\x03\xe0\x00\x21\x04\x11\x00\x00"
#define MIPS_BE_LUI_GP_IMM       "\x3c\x1c\x00\x00"
#define MIPS_BE_ADDIU_GP_GP_IMM  "\x27\x9c\x00\x00"
#define MIPS_BE_ADDU_GP_GP_T9    "\x03\x99\xe0\x21"

#define MIPS_BE_ADDIU_SP_SP_IMM "\x27\xbd\x00\x00"
#define MIPS_BE_SD_FP_ADDR      "\xff\xbe\x00\x00"
#define MIPS_BE_SW_FP_ADDR      "\xaf\xbe\x00\x0c"
#define MIPS_BE_MOVE_FP_SP      "\x03\xa0\xf0\x25"

#define MIPS_LE_MOVE_ZERO_RA_BAL "\x21\x00\xe0\x03\x00\x00\x11\x04"
#define MIPS_LE_LUI_GP_IMM       "\x00\x00\x1c\x3c"
#define MIPS_LE_ADDIU_GP_GP_IMM  "\x00\x00\x9c\x27"
#define MIPS_LE_ADDU_GP_GP_T9    "\x21\xe0\x99\x03"

#define MIPS_LE_ADDIU_SP_SP_IMM "\x00\x00\xbd\x27"
#define MIPS_LE_SD_FP_ADDR      "\x00\x00\xbe\xff"
#define MIPS_LE_SW_FP_ADDR      "\x0c\x00\xbe\xaf"
#define MIPS_LE_MOVE_FP_SP      "\x25\xf0\xa0\x03"

#define MICROMIPS_BE_LUI_GP_IMM      "\x41\xbc\x00\x00"
#define MICROMIPS_BE_ADDIU_GP_GP_IMM "\x33\x9c\x00\x00"
#define MICROMIPS_BE_ADDU_GP_GP_T9   "\x03\x3c\xe1\x50"

#define MICROMIPS_LE_LUI_GP_IMM      "\x00\x00\xbc\x41"
#define MICROMIPS_LE_ADDIU_GP_GP_IMM "\x00\x00\x9c\x33"
#define MICROMIPS_LE_ADDU_GP_GP_T9   "\x50\xe1\x3c\x03"

#define NANOMIPS_BE_SAVE_IMM_FP_RA  "\x1c\x02"
#define NANOMIPS_BE_ADDIU_FP_SP_IMM "\x80\x00\x83\xdd"
#define NANOMIPS_BE_SAVE_IMM_RA_GP  "\x83\xe2\x30\x04"

#define NANOMIPS_LE_SAVE_IMM_FP_RA  "\x02\x1c"
#define NANOMIPS_LE_ADDIU_FP_SP_IMM "\xdd\x83\x00\x80"
#define NANOMIPS_LE_SAVE_IMM_RA_GP  "\xe2\x83\x04\x30"

#define KW(d, m, s) rz_list_append(l, rz_search_keyword_new((const ut8 *)d, s, (const ut8 *)m, s, NULL))
static inline void mips32_preludes(RzList /*<RzSearchKeyword *>*/ *l, bool big_endian) {
	if (big_endian) {
		KW(MIPS_BE_MOVE_ZERO_RA_BAL, "\xff\xff\xff\xff\xff\xff\x00\x00", 8);
		KW(MIPS_BE_LUI_GP_IMM
				MIPS_BE_ADDIU_GP_GP_IMM
					MIPS_BE_ADDU_GP_GP_T9,
			"\xff\xff\xff\x00\xff\xff\x00\x00\xff\xff\xff\xff", 12);
		KW(MIPS_BE_ADDIU_SP_SP_IMM
				MIPS_BE_SW_FP_ADDR
					MIPS_BE_MOVE_FP_SP,
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff", 12);
		return;
	}

	KW(MIPS_LE_MOVE_ZERO_RA_BAL, "\xff\xff\xff\xff\x00\x00\xff\xff", 8);
	KW(MIPS_LE_LUI_GP_IMM
			MIPS_LE_ADDIU_GP_GP_IMM
				MIPS_LE_ADDU_GP_GP_T9,
		"\x00\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff", 12);
	KW(MIPS_LE_ADDIU_SP_SP_IMM
			MIPS_LE_SW_FP_ADDR
				MIPS_LE_MOVE_FP_SP,
		"\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff", 12);
}

static inline void mips64_preludes(RzList /*<RzSearchKeyword *>*/ *l, bool big_endian) {
	if (big_endian) {
		KW(MIPS_BE_MOVE_ZERO_RA_BAL, "\xff\xff\xff\xff\xff\xff\x00\x00", 8);
		KW(MIPS_BE_LUI_GP_IMM
				MIPS_BE_ADDIU_GP_GP_IMM
					MIPS_BE_ADDU_GP_GP_T9,
			"\xff\xff\xff\x00\xff\xff\x00\x00\xff\xff\xff\xff", 12);
		KW(MIPS_BE_ADDIU_SP_SP_IMM
				MIPS_BE_SD_FP_ADDR
					MIPS_BE_MOVE_FP_SP,
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff", 12);
		return;
	}

	KW(MIPS_LE_MOVE_ZERO_RA_BAL, "\xff\xff\xff\xff\x00\x00\xff\xff", 8);
	KW(MIPS_LE_LUI_GP_IMM
			MIPS_LE_ADDIU_GP_GP_IMM
				MIPS_LE_ADDU_GP_GP_T9,
		"\x00\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff", 12);
	KW(MIPS_LE_ADDIU_SP_SP_IMM
			MIPS_LE_SD_FP_ADDR
				MIPS_LE_MOVE_FP_SP,
		"\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff", 12);
}

static inline void micromips_preludes(RzList /*<RzSearchKeyword *>*/ *l, bool big_endian) {
	if (big_endian) {
		KW(MICROMIPS_BE_LUI_GP_IMM
				MICROMIPS_BE_ADDIU_GP_GP_IMM
					MICROMIPS_BE_ADDU_GP_GP_T9,
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff", 12);
		return;
	}

	KW(MICROMIPS_LE_LUI_GP_IMM
			MICROMIPS_LE_ADDIU_GP_GP_IMM
				MICROMIPS_LE_ADDU_GP_GP_T9,
		"\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff", 12);
}

static inline void nanomips_preludes(RzList /*<RzSearchKeyword *>*/ *l, bool big_endian) {
	if (big_endian) {
		KW(NANOMIPS_LE_SAVE_IMM_RA_GP, "\xff\xff\xf0\x07", 4);
		KW(NANOMIPS_LE_SAVE_IMM_FP_RA NANOMIPS_LE_ADDIU_FP_SP_IMM,
			"\xff\xff\xf0\x00\xff\xff", 6);
		return;
	}

	KW(NANOMIPS_LE_SAVE_IMM_RA_GP, "\xff\xff\x07\xf0", 4);
	KW(NANOMIPS_LE_SAVE_IMM_FP_RA NANOMIPS_LE_ADDIU_FP_SP_IMM,
		"\xff\xff\xff\xff\x00\xf0", 6);
}

static RzList /*<RzSearchKeyword *>*/ *mips_analysis_preludes(RzAnalysis *analysis) {
	RzList *l = rz_list_newf((RzListFree)rz_search_keyword_free);

	if (rz_analysis_is_cpu(analysis, "nanomips")) {
		nanomips_preludes(l, analysis->big_endian);
	} else if (rz_analysis_is_cpu(analysis, "micromips")) {
		micromips_preludes(l, analysis->big_endian);
	} else if (analysis->bits == 32) {
		mips32_preludes(l, analysis->big_endian);
	} else {
		mips64_preludes(l, analysis->big_endian);
	}
	return l;
}
#undef KW

static bool mips_fini(void *user) {
	MIPSContext *ctx = (MIPSContext *)user;
	if (ctx) {
		RZ_FREE(ctx);
	}
	return true;
}

RzAnalysisPlugin rz_analysis_plugin_mips_cs = {
	.name = "mips",
	.desc = "Capstone MIPS analyzer",
	.license = "LGPL3",
	.esil = true,
	.arch = "mips",
	.get_reg_profile = mips_get_reg_profile,
	.archinfo = mips_archinfo,
	.preludes = mips_analysis_preludes,
	.bits = 16 | 32 | 64,
	.op = &mips_analyze_op,
	.init = mips_init,
	.fini = mips_fini,
	.il_config = mips_il_config,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ANALYSIS,
	.data = &rz_analysis_plugin_mips_cs,
	.version = RZ_VERSION
};
#endif
