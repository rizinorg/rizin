// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "assembler.h"
#include "regs.h"

extern const SHOpRaw sh_op_lookup[];
extern const ut32 OPCODE_NUM;

/**
 * \brief Get the addressing mode for \p pb
 *
 * \param pb SHParamBuilder
 * \return SHAddrMode
 */
static SHAddrMode sh_pb_get_addrmode(SHParamBuilder pb) {
	return pb.is_param ? pb.param.mode : pb.addr.mode;
}

/**
 * \brief Replace all the commas outside operands with spaces (i.e. "space out" the operands)
 *
 * \param buffer Input instruction string
 * \return char* Duplicated output "spaced out" string
 */
static char *sh_op_space_params(const char *buffer) {
	char *spaced = rz_str_dup(buffer);
	if (!spaced) {
		return NULL;
	}
	bool inside_paren = false;

	for (size_t i = 0; spaced[i] != '\0'; i++) {
		switch (spaced[i]) {
		// there won't be nested parens so the logic is trivial
		case '(':
			inside_paren = true;
			break;
		case ')':
			inside_paren = false;
			break;
		case ',':
			if (!inside_paren) {
				spaced[i] = ' ';
			}
			break;
		default:
			break;
		}
	}
	return spaced;
}

#define SH_PARAM_BITS_ERROR UT32_MAX

/**
 * \brief Failure of the assembler, reported to the caller of sh_assembler()
 */
typedef struct sh_asm_error_t {
	RzAsmAssembleStatus status; ///< RZ_ASM_ASSEMBLE_OK until a failure happens
	char **message; ///< where the failure message is stored, can be NULL
} SHAsmError;

static ut32 sh_asm_fail(RZ_NONNULL SHAsmError *err, RzAsmAssembleStatus status, RZ_NONNULL const char *fmt, ...) RZ_PRINTF_CHECK(3, 4);

/**
 * \brief Records a failure of the assembler
 *
 * \param err The error context
 * \param status Failure status
 * \param fmt printf-like format of the message
 * \return ut32 Always SH_PARAM_BITS_ERROR, to be returned by the opcode bits helpers
 */
static ut32 sh_asm_fail(RZ_NONNULL SHAsmError *err, RzAsmAssembleStatus status, RZ_NONNULL const char *fmt, ...) {
	err->status = status;
	if (!err->message) {
		return SH_PARAM_BITS_ERROR;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	va_list ap;
	va_start(ap, fmt);
	bool ok = rz_strbuf_vappendf(&sb, fmt, ap);
	va_end(ap);
	free(*err->message);
	*err->message = ok ? rz_strbuf_drain_nofree(&sb) : NULL;
	rz_strbuf_fini(&sb);
	return SH_PARAM_BITS_ERROR;
}

/**
 * \brief Get the bits corresponding to the register \p param (i.e. register number shifted at \p offset)
 *
 * \param param Register param string
 * \param offset Offset to shift the register number to (a.k.a. nibble position)
 * \param err Error context, set when \p param is not a register
 * \return ut32 Opcode bits for the given register \p param or SH_PARAM_BITS_ERROR on failure
 */
static ut32 sh_op_reg_bits(RZ_NONNULL const char *param, ut8 offset, RZ_NONNULL SHAsmError *err) {
	const int reg_num = sizeof(sh_registers) / sizeof(char *);
	for (ut8 i = 0; i < reg_num; i++) {
		if (!strcmp(sh_registers[i], param)) {
			if (i >= SH_REG_IND_R0B) {
				/* In case we encounter a banked register, we should just decode it as it's un-banked counterpart */
				i -= SH_REG_IND_R0B;
			}
			return ((ut32)i) << offset;
		}
	}
	return sh_asm_fail(err, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "sh: invalid register '%s'", param);
}

/**
 * \brief Parse an immediate operand, with or without the GNU `#` prefix (i.e. `#0x13` or `0x13`)
 *
 * \param param Immediate operand string
 * \return ut64 Value of the immediate
 */
static ut64 sh_op_parse_imm(RZ_NONNULL const char *param) {
	if (*param == '#') {
		param++;
	}
	return rz_num_get(NULL, param);
}

/**
 * \brief Get the bits of an 8 bit immediate operand (i.e. `mov #-1, r0` or `and #0xff, r0`)
 *
 * Signed immediates (SH_IMM_S) accept -128..255, since the disassembler shows them
 * as unsigned (i.e. `mov 0xff, r0`); unsigned ones (SH_IMM_U) accept 0..255.
 *
 * \param param Immediate operand string
 * \param mode SH_IMM_S or SH_IMM_U
 * \param start Start bit of the immediate in the opcode
 * \param err Error context, set when the value does not fit
 * \return ut32 Opcode bits or SH_PARAM_BITS_ERROR on failure
 */
static ut32 sh_op_imm_bits(RZ_NONNULL const char *param, SHAddrMode mode, ut8 start, RZ_NONNULL SHAsmError *err) {
	const st64 value = (st64)sh_op_parse_imm(param);
	const st64 min = mode == SH_IMM_S ? -128 : 0;
	if (value < min || value > 0xff) {
		return sh_asm_fail(err, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "sh: the immediate %" PFMT64d " is out of range (%" PFMT64d "..255)", value, min);
	}
	return ((ut32)value & 0xff) << start;
}

/**
 * \brief Get the bits of a branch displacement from its target address (i.e. `bra 0x100`)
 *
 * The displacement is (target - (pc + 4)) / 2, signed on 8 bits (SH_PC_RELATIVE8: bf, bt, bf/s, bt/s)
 * or 12 bits (SH_PC_RELATIVE12: bra, bsr).
 *
 * \param param Target address string
 * \param mode SH_PC_RELATIVE8 or SH_PC_RELATIVE12
 * \param start Start bit of the displacement in the opcode
 * \param pc Program counter
 * \param err Error context, set when the target is not reachable
 * \return ut32 Opcode bits or SH_PARAM_BITS_ERROR on failure
 */
static ut32 sh_op_branch_bits(RZ_NONNULL const char *param, SHAddrMode mode, ut8 start, ut64 pc, RZ_NONNULL SHAsmError *err) {
	const ut32 bits = mode == SH_PC_RELATIVE8 ? 8 : 12;
	const st64 min = -(1ll << (bits - 1)), max = (1ll << (bits - 1)) - 1;
	const ut64 target = sh_op_parse_imm(param);
	const ut64 base = pc + 4;
	const st64 offset = (st64)(target - base);
	if (offset % 2 || offset / 2 < min || offset / 2 > max) {
		return sh_asm_fail(err, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "sh: the target 0x%" PFMT64x " is not reachable from 0x%" PFMT64x " (must be aligned to 2 and within %" PFMT64d "..%" PFMT64d " bytes from 0x%" PFMT64x ")",
			target, pc, min * 2, max * 2, base);
	}
	return ((ut32)(offset / 2) & ((1u << bits) - 1)) << start;
}

/**
 * \brief Get the displacement bits of a PC relative load from its target address (i.e. `mov.l label, r1`)
 *
 * The displacement is computed from (pc + 4) for words and from (pc + 4) & ~3 for long words.
 *
 * \param param Target address string
 * \param scaling Instruction scaling
 * \param pc Program counter
 * \param err Error context, set when the target is not reachable
 * \return ut32 The 8 bit displacement or SH_PARAM_BITS_ERROR when the target is not reachable
 */
static ut32 sh_op_pc_relative_target(RZ_NONNULL const char *param, SHScaling scaling, ut64 pc, RZ_NONNULL SHAsmError *err) {
	const ut64 scale = sh_scaling_size[scaling];
	const ut64 target = sh_op_parse_imm(param);
	ut64 base = pc + 4;
	if (scaling == SH_SCALING_L) {
		base &= ~3ull;
	}
	if (target < base || (target - base) % scale || (target - base) / scale > 0xff) {
		return sh_asm_fail(err, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "sh: the target 0x%" PFMT64x " is not reachable from 0x%" PFMT64x " (must be aligned to %" PFMT64u " and within %" PFMT64u " bytes after 0x%" PFMT64x ")",
			target, pc, scale, 0xff * scale, base);
	}
	return (ut32)((target - base) / scale);
}

/**
 * \brief Get the opcode bits corresponding to \p param, \p scaling, \p pc and addressing mode (shb.mode)
 * This function does nothing if shb.is_param == true (i.e. there are no bits corresponding to it in the instruction opcode)
 *
 * \param shb SHParamBuilder instance to use for addressing modes
 * \param param Param string to be assembled
 * \param scaling Instruction scaling
 * \param pc Program counter
 * \param err Error context, set on failure
 * \return ut32 Opcode bits corresponding to the given \p param or SH_PARAM_BITS_ERROR on failure
 */
static ut32 sh_op_param_bits(SHParamBuilder shb, RZ_NONNULL const char *param, SHScaling scaling, ut64 pc, RZ_NONNULL SHAsmError *err) {
	if (shb.is_param) {
		return 0;
	}

	ut32 opcode = 0;
	struct sh_param_builder_addr_t shba = shb.addr;
	char *const reg = rz_str_dup(param);
	char *const dup = rz_str_dup(param);
	char *const disp = rz_str_dup(param);
	ut8 d;

	switch (shba.mode) {
	case SH_REG_DIRECT:
	case SH_PC_RELATIVE_REG:
		// %s
		opcode = sh_op_reg_bits(reg, shba.start, err);
		break;
	case SH_REG_INDIRECT:
		// @%s
		sscanf(param, "@%s", reg);
		opcode = sh_op_reg_bits(reg, shba.start, err);
		break;
	case SH_REG_INDIRECT_I: {
		// @%s+
		char *plus = strchr(dup, '+');
		if (!plus) {
			break;
		}
		*plus = '\0';
		sscanf(dup, "@%s", reg);
		opcode = sh_op_reg_bits(reg, shba.start, err);
		break;
	}
	case SH_REG_INDIRECT_D:
		// @-%s
		sscanf(param, "@-%s", reg);
		opcode = sh_op_reg_bits(reg, shba.start, err);
		break;
	case SH_REG_INDIRECT_DISP: {
		// @(%s,%s)
		char *comma = strchr(dup, ',');
		if (!comma) {
			break;
		}
		*comma = '\0';
		sscanf(dup, "@(%s", disp);

		comma++;
		char *paren = strchr(comma, ')');
		if (!paren) {
			break;
		}
		*paren = '\0';

		d = (rz_num_get(NULL, disp) / sh_scaling_size[scaling]) & 0xf;
		opcode = sh_op_reg_bits(comma, shba.start + 4, err);
		if (opcode != SH_PARAM_BITS_ERROR) {
			opcode |= d << shba.start;
		}
		break;
	}
	case SH_REG_INDIRECT_INDEXED: {
		// @(r0,%s)
		char *paren = strchr(dup, ')');
		if (!paren) {
			break;
		}
		*paren = '\0';
		paren = dup + strlen("@(r0,");
		opcode = sh_op_reg_bits(paren, shba.start, err);
		break;
	}
	case SH_GBR_INDIRECT_DISP: {
		// @(%s,gbr)
		char *comma = strchr(dup, ',');
		if (!comma) {
			break;
		}
		*comma = '\0';
		sscanf(dup, "@(%s", disp);
		d = rz_num_get(NULL, disp) / sh_scaling_size[scaling];
		opcode = d << shba.start;
		break;
	}
	case SH_PC_RELATIVE_DISP: {
		if (*param != '@') {
			// label form: the operand is the target address
			opcode = sh_op_pc_relative_target(param, scaling, pc, err);
			if (opcode != SH_PARAM_BITS_ERROR) {
				opcode <<= shba.start;
			}
			break;
		}
		// @(%s,pc)
		char *comma = strchr(dup, ',');
		if (!comma) {
			break;
		}
		*comma = '\0';
		sscanf(dup, "@(%s,pc)", disp);
		d = rz_num_get(NULL, disp) / sh_scaling_size[scaling];
		opcode = d << shba.start;
		break;
	}
	case SH_PC_RELATIVE8:
	case SH_PC_RELATIVE12:
		opcode = sh_op_branch_bits(param, shba.mode, shba.start, pc, err);
		break;
	case SH_IMM_U:
	case SH_IMM_S:
		opcode = sh_op_imm_bits(param, shba.mode, shba.start, err);
		break;
	default:
		opcode = sh_asm_fail(err, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "sh: invalid addressing mode %d", shba.mode);
		break;
	}

	free(reg);
	free(disp);
	free(dup);
	return opcode;
}

/**
 * \brief Special assembler functions for the operands of "weird" MOVL instruction
 *
 * \param reg_direct Operand string for direct register addressing mode
 * \param reg_disp_indirect Operand string for register indirect addressing mode
 * \param err Error context, set on failure
 * \return ut32 Opcode bits corresponding to the operands or SH_PARAM_BITS_ERROR on failure
 */
static ut32 sh_op_movl_param_bits(RZ_NONNULL const char *reg_direct, RZ_NONNULL const char *reg_disp_indirect, RZ_NONNULL SHAsmError *err) {
	ut32 opcode = sh_op_reg_bits(reg_direct, NIB1, err);
	if (opcode == SH_PARAM_BITS_ERROR) {
		return opcode;
	}

	char *const dup = rz_str_dup(reg_disp_indirect);
	char *comma = strchr(dup, ',');
	if (!comma) {
		goto fail;
	}
	*comma = '\0';
	char *reg = comma + 1;
	char *paren = strchr(reg, ')');
	if (!paren) {
		goto fail;
	}
	*paren = '\0';

	char *const disp = rz_str_dup(reg_disp_indirect);
	sscanf(dup, "@(%s", disp);
	ut8 d = (rz_num_get(NULL, disp) / sh_scaling_size[SH_SCALING_L]) & 0xf;
	ut32 reg_bits = sh_op_reg_bits(reg, NIB2, err);
	opcode = reg_bits == SH_PARAM_BITS_ERROR ? reg_bits : opcode | (d << NIB0) | reg_bits;

	free(disp);
fail:
	free(dup);
	return opcode;
}

typedef struct sh_addr_dissassembler_helper_t {
	SHAddrMode mode;
	SHRegisterIndex reg;
} SHAddrHelper;

/* This function is NOT robust. It is incapable of detecting invalid operand inputs.
If you provide an invalid operand, the behavior is, for all practical purposes, undefined.
The resulting assembled instruction will be complete gibberish and should not be used. */
/**
 * \brief Get the addressing mode being used in \p param
 *
 * \param param Param string
 * \return SHAddrHelper The mode is SH_ADDR_INVALID when \p param is not a valid operand
 */
static SHAddrHelper sh_op_get_addr_mode(RZ_NONNULL const char *param) {
	SHAddrHelper ret;
	// Assume that we don't care about the register index
	ret.reg = SH_REG_IND_SIZE;

	const ut8 reg_num = sizeof(sh_registers) / sizeof(char *);
	/* Check if it is a register or not by iterating through all the register names.
	This could also have been SH_PC_RELATIVE_REG, and we have no way to know.
	But we can take care of this case in sh_op_compare, since no instruction
	can have both SH_REG_DIRECT and SH_PC_RELATIVE_REG as its addressing modes */
	for (ut8 i = 0; i < reg_num; i++) {
		if (!strcmp(param, sh_registers[i])) {
			ret.mode = SH_REG_DIRECT;
			/* Well in case of `SH_REG_DIRECT` addressing mode, we do care about the register index.
			This is because there are instructions (like `LDC` and `STC`) which have different
			opcodes for the same addressing mode but different registers.
			But, such ambiguous instructions have different opcodes only for non-gpr registers
			(like sr, gbr, vbr, ssr, spc, dbr), hence we will only set ret.reg if the index is really non-gpr.
			We will also store if we found a banked register, since we can that way find the correct instruction
			which corresponds to banked register as a param */
			if ((i > SH_REG_IND_PC && i < SH_REG_IND_FR0) || i >= SH_REG_IND_R0B) {
				ret.reg = i;
			}
			return ret;
		}
	}

	switch (param[0]) {
	case '@':
		switch (param[1]) {
		case 'r':
			if (rz_str_endswith(param, "+")) {
				ret.mode = SH_REG_INDIRECT_I;
			} else {
				ret.mode = SH_REG_INDIRECT;
			}
			break;
		case '-':
			ret.mode = SH_REG_INDIRECT_D;
			break;
		case '(':
			if (strcmp(param, "@(r0,gbr)") == 0) {
				ret.mode = SH_GBR_INDIRECT_INDEXED;
			} else if (rz_str_startswith(param, "@(r0,")) {
				ret.mode = SH_REG_INDIRECT_INDEXED;
			} else if (rz_str_endswith(param, ",gbr)")) {
				ret.mode = SH_GBR_INDIRECT_DISP;
			} else if (rz_str_endswith(param, ",pc)")) {
				ret.mode = SH_PC_RELATIVE_DISP;
			} else {
				ret.mode = SH_REG_INDIRECT_DISP;
			}
			break;
		default:
			ret.mode = SH_ADDR_INVALID;
			break;
		}
		break;
	default: {
		/* If none of the above checks pass, we can assume it is a number
		In this case, it could be any one of the following:
		  - SH_PC_RELATIVE8
		  - SH_PC_RELATIVE12
		  - SH_IMM_U
		  - SH_IMM_S
		Again, we will just return SH_IMM_U, and take care of it in sh_op_compare
		by considering all the above addressing modes to be equal.
		Anything else (i.e. an unknown register name) is not a valid operand.
		*/
		const char *number = param[0] == '#' ? param + 1 : param;
		if (*number == '-') {
			number++;
		}
		ret.mode = rz_num_is_int_literal(number, NULL, NULL) ? SH_IMM_U : SH_ADDR_INVALID;
		break;
	}
	}

	return ret;
}

/**
 * \brief Check whether \p raw and instruction to be formed using \p mnem and \p modes will be equivalent
 *
 * \param raw SHOpRaw
 * \param mnem Mnemonic for the instruction to be formed
 * \param modes Addressing modes and register to be used
 * \return bool True if equivalent; false otherwise
 */
static bool sh_op_compare(SHOpRaw raw, const char *mnem, SHAddrHelper modes[]) {
	bool x = true;
	x &= (strcmp(mnem, raw.str_mnem) == 0);

	// Quick return
	if (!x) {
		return x;
	}

	for (ut8 i = 0; i < 2; i++) {
		SHAddrMode md = sh_pb_get_addrmode(raw.param_builder[i]);
		switch (md) {
		case SH_REG_DIRECT:
		case SH_PC_RELATIVE_REG:
			md = SH_REG_DIRECT;
			break;
		case SH_PC_RELATIVE8:
		case SH_PC_RELATIVE12:
		case SH_IMM_U:
		case SH_IMM_S:
			md = SH_IMM_U;
			break;
		default:
			break;
		}

		/* A bare address is also the label form of the PC relative loads (i.e. `mov.l label, r1`).
		The instructions with this addressing mode (mov.w, mov.l and mova) have no immediate variant */
		x &= (modes[i].mode == md || (modes[i].mode == SH_IMM_U && md == SH_PC_RELATIVE_DISP));

		/* We also need to make sure that we got the instruction corresponding
		to the correct register by checking the register index in the SHAddrHelper
		and the register in the SHOpRaw */
		if (modes[i].reg < SH_REG_IND_R0B) {
			/* We can only compare the registers if the param_builder is a param, and not an an addr
			Also, the addressing mode has to be SH_REG_DIRECT, since the ambiguous instructions (`LDC` and `STC`)
			are only ambiguous for params with direct register addressing */
			if (raw.param_builder[i].is_param && raw.param_builder[i].param.mode == SH_REG_DIRECT) {
				x &= (modes[i].reg == raw.param_builder[i].param.param[0]);
			} else {
				/* In any other case, we did not get what we expected, so we can conclude that the instructions are not the same */
				x &= false;
			}
		}

		/* Check whether this instruction really has banked register as its param */
		if (modes[i].reg >= SH_REG_IND_R0B && modes[i].reg != SH_REG_IND_SIZE) {
			/* If it has a banked register, then it must be a addr
			(at least in case of all implemented instructions) */
			if (!raw.param_builder[i].is_param) {
				/* The number of bits to be used for a banked register must be 3
				(at least in case of all implemented instructions) */
				x &= (raw.param_builder[i].addr.bits == 3);
			} else {
				x &= false;
			}
		}
	}

	return x;
}

/**
 * \brief Assemble instruction from SuperH ISA
 * FPU instructions not implemented yet
 *
 * \param buffer Instruction string buffer
 * \param pc Current value of program counter
 * \param cpu SuperH CPU model to assemble for (instructions not available on it will fail)
 * \param opcode Set to the opcode of the instruction on success
 * \param error Set to the failure reason, when not NULL
 * \return RzAsmAssembleStatus RZ_ASM_ASSEMBLE_OK on success, otherwise the failure reason
 */
RZ_IPI RzAsmAssembleStatus sh_assembler(RZ_NONNULL const char *buffer, ut64 pc, SHCpu cpu, RZ_NONNULL RZ_OUT ut16 *opcode, RZ_NULLABLE RZ_OUT char **error) {
	rz_return_val_if_fail(buffer && opcode, RZ_ASM_ASSEMBLE_INTERNAL_ERROR);
	SHAsmError err = { RZ_ASM_ASSEMBLE_OK, error };
	*opcode = 0;

	char *mnem = NULL;
	char *spaced = sh_op_space_params(buffer);
	RzList *tokens = spaced ? rz_str_split_duplist(spaced, " ", true) : NULL;
	free(spaced);
	if (!tokens) {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "sh: cannot split the operands");
		goto bye;
	}
	RzListIter *itr, *tmp;
	char *tok;
	rz_list_foreach_safe (tokens, itr, tmp, tok) {
		if (rz_str_is_whitespace(tok)) {
			rz_list_delete(tokens, itr);
		}
	}
	ut32 token_num = rz_list_length(tokens);
	if (token_num == 0) {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "sh: empty instruction");
		goto bye;
	} else if (token_num > 3) {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "sh: too many operands (%u, at most 2)", token_num - 1);
		goto bye;
	}

	mnem = (char *)rz_list_pop_head(tokens);
	SHAddrHelper sham[2] = { { SH_ADDR_INVALID, SH_REG_IND_SIZE }, { SH_ADDR_INVALID, SH_REG_IND_SIZE } };
	ut8 j = 0;
	rz_list_foreach (tokens, itr, tok) {
		sham[j] = sh_op_get_addr_mode(tok);
		if (sham[j].mode == SH_ADDR_INVALID) {
			sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "sh: invalid operand '%s'", tok);
			goto bye;
		}
		j++;
	}

	SHArch want = (cpu == SH_CPU_SH3) ? SH_ARCH_SH3 : SH_ARCH_SH4;
	bool known_mnem = false, other_cpu = false;
	for (ut16 i = 0; i < OPCODE_NUM; i++) {
		known_mnem |= !strcmp(mnem, sh_op_lookup[i].str_mnem);
		if (!sh_op_compare(sh_op_lookup[i], mnem, sham)) {
			continue;
		}
		if (!(sh_op_lookup[i].arch & want)) {
			// instruction is not available on the selected CPU
			other_cpu = true;
			continue;
		}

		SHOpRaw raw = sh_op_lookup[i];
		ut32 bits = raw.opcode ^ raw.mask;
		/* Now the opcode only has the bits corresponding to the instruction
		The bits corresponding to the operands are supposed to be calculated */

		// check for "weird" MOVL
		if (raw.opcode == MOVL) {
			char *reg_direct = rz_list_pop_head(tokens);
			char *reg_disp_indirect = rz_list_pop_head(tokens);
			ut32 param_bits = sh_op_movl_param_bits(reg_direct, reg_disp_indirect, &err);
			free(reg_direct);
			free(reg_disp_indirect);
			if (param_bits == SH_PARAM_BITS_ERROR) {
				goto bye;
			}
			bits |= param_bits;
			goto return_opcode;
		}

		RzListIter *itr;
		char *param;
		j = 0;
		rz_list_foreach (tokens, itr, param) {
			ut32 param_bits = sh_op_param_bits(raw.param_builder[j], param, raw.scaling, pc, &err);
			if (param_bits == SH_PARAM_BITS_ERROR) {
				goto bye;
			}
			bits |= param_bits;
			j++;
		}

	return_opcode:
		*opcode = (ut16)bits;
		rz_list_free(tokens);
		free(mnem);
		return RZ_ASM_ASSEMBLE_OK;
	}

	if (other_cpu) {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_UNSUPPORTED, "sh: '%s' is not available on %s", buffer, cpu == SH_CPU_SH3 ? "sh3" : "sh4");
	} else if (known_mnem) {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "sh: invalid operands for '%s'", mnem);
	} else {
		sh_asm_fail(&err, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "sh: unknown instruction '%s'", mnem);
	}

bye:
	rz_list_free(tokens);
	free(mnem);
	return err.status != RZ_ASM_ASSEMBLE_OK ? err.status : RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
}
