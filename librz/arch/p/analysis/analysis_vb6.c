// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "vb6/vb6.h"
#include "vb6/vb6_il.h"

/** \brief On GoTo and On GoSub use one-based indices. Out-of-range selectors fall through. */
static void vb6_switch(RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Vb6Instruction *insn, ut64 addr) {
	op->fail = addr + insn->size;
	if (!insn->count) {
		return;
	}
	RzAnalysisSwitchOp *sw = rz_analysis_switch_op_new(addr, 1, insn->count, op->fail);
	if (!sw) {
		return;
	}
	for (ut32 i = 0; i < insn->count; i++) {
		ut64 entry = insn->list_offset + sizeof(ut16) * i;
		ut64 target = vb6_branch_target(insn, 'L', rz_read_le16(insn->list + sizeof(ut16) * i));
		if (target != UT64_MAX &&
			!rz_analysis_switch_op_add_case(sw, addr + entry, i + 1, target)) {
			rz_analysis_switch_op_free(sw);
			return;
		}
	}
	op->switch_op = sw;
}

/// BranchF* jump when their operand is false and BranchT* when it is true.
static RzTypeCond branch_condition(RZ_NONNULL const Vb6Instruction *insn) {
	if (rz_str_startswith(insn->opcode->name, "BranchF")) {
		return RZ_TYPE_COND_EQ;
	}
	if (rz_str_startswith(insn->opcode->name, "BranchT")) {
		return RZ_TYPE_COND_NE;
	}
	// For/Next use the sign of the loop step and do not have one fixed condition.
	return RZ_TYPE_COND_AL;
}

static void vb6_flow(RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL const Vb6Instruction *insn, ut64 addr) {
	const char *fmt = insn->opcode->format;
	switch (op->type) {
	case RZ_ANALYSIS_OP_TYPE_CJMP:
	case RZ_ANALYSIS_OP_TYPE_CALL:
		op->fail = addr + insn->size;
		op->cond = branch_condition(insn);
		// fall through
	case RZ_ANALYSIS_OP_TYPE_JMP: {
		size_t fields = strlen(fmt);
		if (!fields) {
			break;
		}
		// Loop opcodes put the branch target after their counter and type operands.
		op->jump = vb6_branch_target(insn, fmt[fields - 1], insn->args[fields - 1]);
		if (op->jump == UT64_MAX) {
			if (op->type == RZ_ANALYSIS_OP_TYPE_CALL) {
				op->type = RZ_ANALYSIS_OP_TYPE_UCALL;
			} else {
				op->type = op->type == RZ_ANALYSIS_OP_TYPE_CJMP
					? RZ_ANALYSIS_OP_TYPE_UCJMP
					: RZ_ANALYSIS_OP_TYPE_UJMP;
			}
		}
		break;
	}
	case RZ_ANALYSIS_OP_TYPE_UCALL:
		if (insn->callee != UT64_MAX) {
			op->type = RZ_ANALYSIS_OP_TYPE_CALL;
			op->jump = insn->callee;
		}
		op->fail = addr + insn->size;
		break;
	case RZ_ANALYSIS_OP_TYPE_SWITCH:
		vb6_switch(op, insn, addr);
		break;
	case RZ_ANALYSIS_OP_TYPE_TRAP:
	case RZ_ANALYSIS_OP_TYPE_RET:
		op->eob = true;
		break;
	case RZ_ANALYSIS_OP_TYPE_MOV:
		if (*fmt == 'e') {
			// Installing an error handler leaves normal execution unchanged.
			op->ptr = vb6_branch_target(insn, 'e', insn->args[0]);
		}
		break;
	case RZ_ANALYSIS_OP_TYPE_PUSH:
		if (*fmt && IS_DIGIT(*fmt)) {
			op->val = insn->args[0];
		} else if (*fmt == 'a' && IS_DIGIT(fmt[1])) {
			op->val = insn->args[1];
		}
		break;
	}
}

static int vb6_analyze(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr,
	const ut8 *buf, int len, RzAnalysisOpMask mask) {
	Vb6Instruction insn;
	int size = vb6_decode(&insn, analysis->binb.bin, addr, buf, len);
	if (size < 0 || addr > UT64_MAX - insn.size) {
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		return mask & RZ_ANALYSIS_OP_MASK_INPUT_SIZE && size < 0 ? size : -1;
	}
	op->id = insn.id;
	op->nopcode = insn.id > UT8_MAX ? 2 : 1;
	op->size = insn.size;
	op->type = insn.opcode->type;
	op->ptr = insn.ptr;
	vb6_flow(op, &insn, addr);
	if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
		RzStrBuf text;
		rz_strbuf_init(&text);
		vb6_format(&insn, &text);
		op->mnemonic = rz_strbuf_drain_nofree(&text);
	}
	if (mask & RZ_ANALYSIS_OP_MASK_IL) {
		op->il_op = vb6_il_lift(&insn, addr);
	}
	return op->size;
}

static int vb6_archinfo(RzAnalysis *analysis, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return 1;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return false;
	default:
		// Counted records use RZ_ANALYSIS_OP_MASK_INPUT_SIZE.
		return -1;
	}
}

static char *vb6_reg_profile(RzAnalysis *analysis) {
	return rz_str_dup(
		"=PC esi\n"
		"=SP esp\n"
		"=BP ebp\n"
		"=A0 esp\n"
		"=R0 eax\n"
		"gpr esi .32 0 0\n"
		"gpr esp .32 4 0\n"
		"gpr ebp .32 8 0\n"
		"gpr pr .32 12 0\n"
		"gpr eax .32 16 0\n"
		"fpu st0 .64 0 0\n"
		"fpu st1 .64 8 0\n"
		"fpu st2 .64 16 0\n"
		"fpu st3 .64 24 0\n"
		"fpu st4 .64 32 0\n"
		"fpu st5 .64 40 0\n"
		"fpu st6 .64 48 0\n"
		"fpu st7 .64 56 0\n");
}

RzAnalysisPlugin rz_analysis_plugin_vb6 = {
	.name = "vb6",
	.arch = "vb6",
	.desc = "Visual Basic 6 P-code analysis",
	.author = "xvilka",
	.license = "LGPL3",
	.bits = 32,
	.op = vb6_analyze,
	.archinfo = vb6_archinfo,
	.get_reg_profile = vb6_reg_profile,
	.il_config = vb6_il_config,
};
