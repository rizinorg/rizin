// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "m68k/m68k_cs.h"

#include <string.h>

#include <rz_endian.h>
#include <rz_util/rz_assert.h>

#define M68K_FPU_EXT_DST(ext) (((ext) >> 7) & 7)

RZ_IPI bool rz_m68k_reg_is_dreg(m68k_reg reg) {
	return reg >= M68K_REG_D0 && reg <= M68K_REG_D7;
}

RZ_IPI bool rz_m68k_reg_is_areg(m68k_reg reg) {
	return reg >= M68K_REG_A0 && reg <= M68K_REG_A7;
}

RZ_IPI bool rz_m68k_reg_is_gpr(m68k_reg reg) {
	return rz_m68k_reg_is_dreg(reg) || rz_m68k_reg_is_areg(reg);
}

RZ_IPI bool rz_m68k_reg_is_control(m68k_reg reg) {
	switch (reg) {
	case M68K_REG_SFC:
	case M68K_REG_DFC:
	case M68K_REG_USP:
	case M68K_REG_VBR:
	case M68K_REG_CACR:
	case M68K_REG_CAAR:
	case M68K_REG_MSP:
	case M68K_REG_ISP:
	case M68K_REG_TC:
	case M68K_REG_ITT0:
	case M68K_REG_ITT1:
	case M68K_REG_DTT0:
	case M68K_REG_DTT1:
	case M68K_REG_MMUSR:
	case M68K_REG_URP:
	case M68K_REG_SRP:
		return true;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_op_is_control_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_control(op->reg);
}

RZ_IPI bool rz_m68k_mode_is_coldfire(cs_mode mode) {
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	return mode == CS_MODE_M68K_CFV1 ||
		mode == CS_MODE_M68K_CFV2 ||
		mode == CS_MODE_M68K_CFV3 ||
		mode == CS_MODE_M68K_CFV4 ||
		mode == CS_MODE_M68K_CFV4E ||
		mode == CS_MODE_M68K_CFV5 ||
		mode == CS_MODE_M68K_COLDFIRE;
#else
	(void)mode;
	return false;
#endif
}

RZ_IPI bool rz_m68k_mode_has_fsave(cs_mode mode) {
	return mode == CS_MODE_M68K_020 || mode == CS_MODE_M68K_030 ||
		mode == CS_MODE_M68K_040 || mode == CS_MODE_M68K_060;
}

RZ_IPI bool rz_m68k_mode_has_emac(cs_mode mode) {
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	return mode == CS_MODE_M68K_CFV4E || mode == CS_MODE_M68K_CFV5;
#else
	(void)mode;
	return false;
#endif
}

RZ_IPI bool rz_m68k_control_reg_implemented(cs_mode mode, m68k_reg reg) {
	if (rz_m68k_mode_is_coldfire(mode)) {
		return reg == M68K_REG_CACR || reg == M68K_REG_VBR;
	}
	switch (reg) {
	case M68K_REG_SFC:
	case M68K_REG_DFC:
	case M68K_REG_USP:
	case M68K_REG_VBR:
		return mode == CS_MODE_M68K_010 || mode == CS_MODE_M68K_020 ||
			mode == CS_MODE_M68K_030 || mode == CS_MODE_M68K_040 ||
			mode == CS_MODE_M68K_060
#ifdef RZ_CAPSTONE_HAS_M68K_CPU32
			|| mode == CS_MODE_M68K_CPU32
#endif
			;
	case M68K_REG_CACR:
		return mode == CS_MODE_M68K_020 || mode == CS_MODE_M68K_030 ||
			mode == CS_MODE_M68K_040 || mode == CS_MODE_M68K_060;
	case M68K_REG_CAAR:
		return mode == CS_MODE_M68K_020 || mode == CS_MODE_M68K_030;
	case M68K_REG_MSP:
	case M68K_REG_ISP:
		return mode == CS_MODE_M68K_020 || mode == CS_MODE_M68K_030 ||
			mode == CS_MODE_M68K_040;
	case M68K_REG_TC:
	case M68K_REG_ITT0:
	case M68K_REG_ITT1:
	case M68K_REG_DTT0:
	case M68K_REG_DTT1:
	case M68K_REG_URP:
	case M68K_REG_SRP:
		return mode == CS_MODE_M68K_040 || mode == CS_MODE_M68K_060;
	case M68K_REG_MMUSR:
		return mode == CS_MODE_M68K_040;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_reg_name_is_mmu_root_pointer(RZ_NULLABLE const char *name) {
	return RZ_STR_EQ(name, "srp") || RZ_STR_EQ(name, "crp");
}

RZ_IPI bool rz_m68k_reg_is_fpu(m68k_reg reg) {
	return reg >= M68K_REG_FP0 && reg <= M68K_REG_FP7;
}

RZ_IPI bool rz_m68k_op_is_fpu_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_fpu(op->reg);
}

RZ_IPI bool rz_m68k_reg_is_fpu_control(m68k_reg reg) {
	return reg == M68K_REG_FPCR || reg == M68K_REG_FPSR || reg == M68K_REG_FPIAR;
}

RZ_IPI bool rz_m68k_reg_is_acc(m68k_reg reg) {
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	return reg == M68K_REG_ACC || (reg >= M68K_REG_ACC0 && reg <= M68K_REG_ACC3);
#else
	return false;
#endif
}

RZ_IPI bool rz_m68k_op_is_predec_areg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->address_mode != M68K_AM_REGI_ADDR_PRE_DEC) {
		return false;
	}
	return rz_m68k_reg_is_areg(op->reg);
}

RZ_IPI bool rz_m68k_op_is_data_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_dreg(op->reg);
}

RZ_IPI bool rz_m68k_op_is_addr_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_areg(op->reg);
}

RZ_IPI bool rz_m68k_op_is_gpr(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_gpr(op->reg);
}

RZ_IPI bool rz_m68k_op_is_status_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return op->reg == M68K_REG_CCR || op->reg == M68K_REG_SR;
}

RZ_IPI bool rz_m68k_op_is_acc_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_acc(op->reg);
}

RZ_IPI bool rz_m68k_op_is_fpu_control_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG) {
		return false;
	}
	return rz_m68k_reg_is_fpu_control(op->reg);
}

RZ_IPI bool rz_m68k_insn_uses_fpu_operand(RZ_NONNULL const cs_m68k *m68k) {
	rz_return_val_if_fail(m68k, false);
	for (ut8 i = 0; i < m68k->op_count; i++) {
		const cs_m68k_op *op = &m68k->operands[i];
		switch (op->type) {
		case M68K_OP_INVALID:
			// Capstone can leave M68K_OP_INVALID on malformed FPU encodings.
			continue;
		case M68K_OP_FP_SINGLE:
		case M68K_OP_FP_DOUBLE:
#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
		case M68K_OP_FP_EXTENDED:
		case M68K_OP_FP_PACKED:
#endif
			return true;
		case M68K_OP_REG:
			if (rz_m68k_reg_is_fpu(op->reg)) {
				return true;
			}
			break;
		case M68K_OP_REG_PAIR:
			if (rz_m68k_reg_is_fpu(op->reg_pair.reg_0) && rz_m68k_reg_is_fpu(op->reg_pair.reg_1)) {
				return true;
			}
			break;
		default:
			break;
		}
	}
	return false;
}

RZ_IPI bool rz_m68k_insn_is_pmmu_branch(RZ_NONNULL const cs_insn *insn) {
	rz_return_val_if_fail(insn, false);
	/* Older Capstone versions decode MC68851 PBcc as FBcc even on CPUs
	 * without the external PMMU. Match CpID 0 and its 16 conditions. */
	return insn->id != M68K_INS_INVALID && insn->size >= M68K_MIN_OP_SIZE &&
		insn->bytes[0] == 0xf0 && (insn->bytes[1] & 0xb0) == 0x80;
}

RZ_IPI ut32 rz_m68k_detail_op_bits(RZ_NONNULL const cs_m68k *m68k, ut32 fallback_bits) {
	rz_return_val_if_fail(m68k, fallback_bits);
	if (m68k->op_size.type == M68K_SIZE_TYPE_CPU) {
		switch (m68k->op_size.cpu_size) {
		case M68K_CPU_SIZE_BYTE:
			return 8;
		case M68K_CPU_SIZE_WORD:
			return 16;
		case M68K_CPU_SIZE_LONG:
			return 32;
		default:
			break;
		}
	}
	if (m68k->op_size.type == M68K_SIZE_TYPE_FPU) {
		switch (m68k->op_size.fpu_size) {
		case M68K_FPU_SIZE_SINGLE:
			return 32;
		case M68K_FPU_SIZE_DOUBLE:
			return 64;
		case M68K_FPU_SIZE_EXTENDED:
			return 80;
#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
		case M68K_FPU_SIZE_PACKED:
			return 80;
#endif
		default:
			break;
		}
	}
	return fallback_bits;
}

RZ_IPI ut32 rz_m68k_bits_access_bytes(ut32 bits) {
	return RZ_MAX(1, bits / 8);
}

RZ_IPI ut32 rz_m68k_reg_stack_access_bytes(cs_mode mode, m68k_reg reg, ut32 bits) {
	ut32 bytes = rz_m68k_bits_access_bytes(bits);
	// A7 is 32 bits; this is the address-register delta, not its width. A
	// byte-sized predecrement/postincrement adjusts A7 by 2 bytes to preserve
	// stack word alignment on classic M680x0. ColdFire treats A7 like every
	// other address register and adjusts it by one for byte operands (CFPRM).
	return reg == M68K_REG_A7 && bytes == 1 && !rz_m68k_mode_is_coldfire(mode) ? 2 : bytes;
}

RZ_IPI m68k_reg rz_m68k_op_base_reg(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, M68K_REG_INVALID);
	// Capstone 4 and 5 store An in the register/immediate union for these
	// modes. Do not interpret an absolute address in that union as a register.
	if (op->mem.base_reg == M68K_REG_INVALID &&
		(op->address_mode == M68K_AM_REGI_ADDR || op->address_mode == M68K_AM_REGI_ADDR_POST_INC ||
			op->address_mode == M68K_AM_REGI_ADDR_PRE_DEC) &&
		rz_m68k_reg_is_areg(op->reg)) {
		return op->reg;
	}
	return op->mem.base_reg;
}

RZ_IPI ut32 rz_m68k_op_absolute_address(RZ_NONNULL const cs_m68k_op *op, bool short_addr) {
	rz_return_val_if_fail(op, 0);
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	st64 address = op->mem.address;
#else
	st64 address = op->imm ? op->imm : op->mem.disp;
#endif
	return short_addr ? (ut32)(st32)(st16)address : (ut32)address;
}

RZ_IPI bool rz_m68k_op_is_mem_addr(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	switch (op->address_mode) {
	case M68K_AM_REGI_ADDR:
	case M68K_AM_REGI_ADDR_POST_INC:
	case M68K_AM_REGI_ADDR_PRE_DEC:
	case M68K_AM_REGI_ADDR_DISP:
	case M68K_AM_AREGI_INDEX_8_BIT_DISP:
	case M68K_AM_AREGI_INDEX_BASE_DISP:
	case M68K_AM_MEMI_PRE_INDEX:
	case M68K_AM_MEMI_POST_INDEX:
	case M68K_AM_PCI_DISP:
	case M68K_AM_PCI_INDEX_8_BIT_DISP:
	case M68K_AM_PCI_INDEX_BASE_DISP:
	case M68K_AM_PC_MEMI_PRE_INDEX:
	case M68K_AM_PC_MEMI_POST_INDEX:
	case M68K_AM_ABSOLUTE_DATA_SHORT:
	case M68K_AM_ABSOLUTE_DATA_LONG:
		return true;
	default:
		return op->type == M68K_OP_MEM;
	}
}

enum {
	M68K_EA_MASK = 0x003f,
	M68K_EA_DISP_AN = 0x0028,
	M68K_EA_INDEX_AN = 0x0030,
	M68K_EA_ABS_WORD = 0x0038,
	M68K_EA_ABS_LONG = 0x0039,
	M68K_EA_PC_DISP = 0x003a,
	M68K_EA_INDEX_PC = 0x003b,
	M68K_EA_IMMEDIATE = 0x003c,
	M68K_SYSTEM_GROUP = 0x4e40,
	M68K_BRIEF_UNUSED_HI = 0x07, // Bits 10:8 in the high byte
	M68K_MOVE_DST_MODE = 0x01c0,
	M68K_MOVE_DST_INDEX = 0x0180,
	M68K_SIZE_MASK = 0x00c0,
	M68K_SIZE_LONG = 0x0080,
	M68K_MOVEM_MASK_BIT = 0x0080,
	M68K_BITFIELD_MASK = 0xf8c0,
	M68K_BITFIELD_OPCODE = 0xe8c0,
	M68K_CPGEN_MASK = 0xf1c0,
	M68K_CPGEN_OPCODE = 0xf000,
	M68K_INDEX_FULL = 0x0100,
	M68K_INDEX_BD_SIZE = 0x0030,
	M68K_INDEX_BD_WORD = 0x0020,
	M68K_INDEX_BD_LONG = 0x0030,
};

/**
 * \brief Locate the first EA extension word from the opcode (M68000PRM, ch. 4).
 *
 * A PC-relative EA is a source. Its extension follows the opcode and any
 * immediate, mask or command word. Matching a displacement in the byte stream
 * is ambiguous, e.g. MOVEM can have identical mask and displacement words.
 */
static ut32 first_ea_offset(ut16 opcode) {
	switch (opcode >> 8) {
	case 0x00: // ORI, CMP2, CHK2
	case 0x02: // ANDI, CMP2, CHK2
	case 0x04: // SUBI, CMP2, CHK2
	case 0x06: // ADDI, CALLM
	case 0x0a: // EORI
	case 0x0c: // CMPI
		return (opcode & M68K_SIZE_MASK) == M68K_SIZE_LONG ? 6 : 4;
	case 0x08: // Static bit number
	case 0x0e: // MOVES
	case 0x4c: // Long multiply/divide or MOVEM from memory
		return 4;
	case 0x48: // MOVEM to memory, but not PEA
		return (opcode & M68K_MOVEM_MASK_BIT) ? 4 : 2;
	default:
		// Bit field and coprocessor general instructions carry a command word.
		if ((opcode & M68K_BITFIELD_MASK) == M68K_BITFIELD_OPCODE ||
			(opcode & M68K_CPGEN_MASK) == M68K_CPGEN_OPCODE) {
			return 4;
		}
		return 2;
	}
}

/** \brief Size of a MOVE source EA extension on a 68000 or 68010. */
static ut32 brief_move_source_bytes(ut16 opcode) {
	ut16 ea = opcode & M68K_EA_MASK;
	if (ea == M68K_EA_IMMEDIATE) {
		return (opcode >> 12) == 2 ? 4 : 2; // MOVE.L has a long immediate.
	}
	if (ea == M68K_EA_ABS_LONG) {
		return 4;
	}
	// Modes 0 to 4 use no extension. Mode 5 starts at (d16,An).
	return ea < M68K_EA_DISP_AN ? 0 : 2;
}

static bool is_an_index(ut16 ea) {
	return ea >= M68K_EA_INDEX_AN && ea < M68K_EA_ABS_WORD;
}

/**
 * \brief Mask the unused bits in 68000/68010 brief index words (M68000PRM 2.4).
 * Capstone otherwise reads bit 8 as a full-format marker and bits 10:9 as a scale.
 * MOVE is the only instruction that can have a second indexed EA.
 */
static void normalize_brief_indexes(ut8 *bytes, ut32 len) {
	ut16 opcode = rz_read_be16(bytes);
	ut16 ea = opcode & M68K_EA_MASK;
	ut16 group = opcode >> 12;
	if (group == 0x6 || group == 0x7 || group == 0xa || group == 0xf) {
		return; // Branches, MOVEQ, line A and line F have no such EA.
	}
	// STOP, RTD and MOVEC use the low six bits as part of their opcode.
	if ((opcode & ~M68K_EA_MASK) == M68K_SYSTEM_GROUP) {
		return;
	}
	if (is_an_index(ea) || ea == M68K_EA_INDEX_PC) {
		ut32 off = first_ea_offset(opcode);
		if (off + 2 <= len) {
			bytes[off] &= (ut8)~M68K_BRIEF_UNUSED_HI;
		}
	}
	if (group >= 0x1 && group <= 0x3 &&
		(opcode & M68K_MOVE_DST_MODE) == M68K_MOVE_DST_INDEX) {
		ut32 off = 2 + brief_move_source_bytes(opcode);
		if (off + 2 <= len) {
			bytes[off] &= (ut8)~M68K_BRIEF_UNUSED_HI;
		}
	}
}

#ifndef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
/**
 * \brief Recover the encoded displacement before computing VAL, OPEX or IL.
 *
 * Capstone 4 and 5 sometimes label a PC full extension as An-based, and a
 * zero-displacement brief index as full. They also zero-extend word base
 * displacements. Alpha10 folds preceding words into the signed displacement,
 * which can wrap or incorrectly bias a suppressed PC.
 */
static void normalize_legacy_ea(cs_insn *insn) {
	ut16 opcode = rz_read_be16(insn->bytes);
	ut16 ea = opcode & M68K_EA_MASK;
	if (!is_an_index(ea) && ea != M68K_EA_PC_DISP && ea != M68K_EA_INDEX_PC) {
		return;
	}
	ut32 off = first_ea_offset(opcode);
	ut32 size = RZ_MIN(insn->size, sizeof(insn->bytes));
	if (off + 2 > size) {
		return;
	}
	cs_m68k *m68k = &insn->detail->m68k;
	for (ut8 i = 0; i < m68k->op_count; i++) {
		cs_m68k_op *op = &m68k->operands[i];
		if (op->type != M68K_OP_MEM) {
			continue;
		}
		ut16 ext = rz_read_be16(insn->bytes + off);
		if (is_an_index(ea)) {
			if ((ext & M68K_INDEX_FULL) &&
				(ext & M68K_INDEX_BD_SIZE) == M68K_INDEX_BD_WORD &&
				op->address_mode == M68K_AM_AREGI_INDEX_BASE_DISP) {
				op->mem.in_disp = (st16)op->mem.in_disp;
			}
			return;
		}
		if (ea == M68K_EA_INDEX_PC && op->address_mode == M68K_AM_AREGI_INDEX_BASE_DISP) {
			op->address_mode = M68K_AM_PCI_INDEX_BASE_DISP;
		}
		if (!rz_m68k_address_mode_is_pc_relative(op->address_mode)) {
			return;
		}
		if (ea == M68K_EA_PC_DISP) {
			op->mem.disp = (st16)ext;
		} else if (!(ext & M68K_INDEX_FULL)) {
			op->address_mode = M68K_AM_PCI_INDEX_8_BIT_DISP;
			op->mem.disp = (st8)ext;
		} else {
			ut16 bd = ext & M68K_INDEX_BD_SIZE;
			if (bd == M68K_INDEX_BD_LONG && off + 6 <= size) {
				op->mem.in_disp = (st32)rz_read_be32(insn->bytes + off + 2);
			} else if (bd == M68K_INDEX_BD_WORD && off + 4 <= size) {
				op->mem.in_disp = (st16)rz_read_be16(insn->bytes + off + 2);
			} else {
				op->mem.in_disp = 0;
			}
		}
		return;
	}
}
#endif

/** \brief Decode one instruction with identical EA handling for disassembly and analysis. */
RZ_IPI size_t rz_m68k_cs_disasm(csh handle, cs_mode mode, RZ_NONNULL const ut8 *buf,
	ut32 len, ut64 addr, RZ_NONNULL cs_insn **insn) {
	rz_return_val_if_fail(buf && insn && len >= M68K_MIN_OP_SIZE, 0);
	ut8 brief[M68K_MAX_OP_SIZE];
	if (mode == CS_MODE_M68K_000 || mode == CS_MODE_M68K_010) {
		len = RZ_MIN(len, sizeof(brief));
		memcpy(brief, buf, len);
		normalize_brief_indexes(brief, len);
		buf = brief;
	}
	size_t count = cs_disasm(handle, buf, len, addr, 1, insn);
#ifndef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	if (count && *insn && (*insn)->detail && (*insn)->size >= M68K_MIN_OP_SIZE) {
		normalize_legacy_ea(*insn);
	}
#endif
	return count;
}

/**
 * \brief Return the PC contribution to an effective address (M68000PRM 2.2.11–15).
 * The base is the address of the first EA extension word, or zero for ZPC.
 * Branch displacements follow a separate Capstone convention.
 */
RZ_IPI ut32 rz_m68k_pc_relative_base(RZ_NONNULL const cs_insn *insn,
	RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(insn && insn->detail && op, 0);
#ifdef RZ_CAPSTONE_HAS_M68K_PC_OFFSET
	return op->mem.pc_offset ? (ut32)(insn->address + op->mem.pc_offset) : 0;
#else
	if (op->address_mode != M68K_AM_PCI_DISP &&
		op->address_mode != M68K_AM_PCI_INDEX_8_BIT_DISP &&
		op->mem.base_reg == M68K_REG_INVALID) {
		return 0;
	}
	return (ut32)(insn->address + first_ea_offset(rz_read_be16(insn->bytes)));
#endif
}

RZ_IPI ut64 rz_m68k_op_absolute_mem_address(RZ_NONNULL const cs_m68k_op *operand) {
	rz_return_val_if_fail(operand, 0);
	if (operand->type != M68K_OP_MEM) {
		return 0;
	}
	// M68000PRM 2.2.16: an absolute short address is sign-extended to 32 bits.
	if (operand->address_mode == M68K_AM_ABSOLUTE_DATA_SHORT) {
		return rz_m68k_op_absolute_address(operand, true);
	}
	// A full-format EA with both base and index suppressed consists solely
	// of the signed base displacement (M68000PRM, section 2.2.8).
	if (operand->address_mode == M68K_AM_AREGI_INDEX_BASE_DISP) {
		return (ut32)operand->mem.in_disp;
	}
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	return operand->mem.address;
#else
	if (operand->imm) {
		return operand->imm;
	}
	return (ut64)(st64)(operand->mem.disp + operand->mem.in_disp + operand->mem.out_disp);
#endif
}

RZ_IPI bool rz_m68k_op_is_absolute_mem(RZ_NONNULL const cs_m68k_op *operand) {
	rz_return_val_if_fail(operand, false);
	if (operand->type != M68K_OP_MEM) {
		return false;
	}
	switch (operand->address_mode) {
	case M68K_AM_ABSOLUTE_DATA_SHORT:
	case M68K_AM_ABSOLUTE_DATA_LONG:
		return true;
	case M68K_AM_MEMI_PRE_INDEX:
	case M68K_AM_MEMI_POST_INDEX:
		return false;
	default:
		break;
	}
	return !rz_m68k_address_mode_is_pc_relative(operand->address_mode) &&
		rz_m68k_op_base_reg(operand) == M68K_REG_INVALID &&
		operand->mem.index_reg == M68K_REG_INVALID &&
		operand->mem.in_base_reg == M68K_REG_INVALID;
}

RZ_IPI bool rz_m68k_insn_cache_requires_address(ut32 insn_id) {
	switch (insn_id) {
#ifdef RZ_CAPSTONE_HAS_M68K_COLDFIRE
	case M68K_INS_INTOUCH:
#endif
	case M68K_INS_CINVL:
	case M68K_INS_CINVP:
	case M68K_INS_CPUSHL:
	case M68K_INS_CPUSHP:
		return true;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_op_is_data_reg_pair(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG_PAIR) {
		return false;
	}
	return rz_m68k_reg_is_dreg(op->reg_pair.reg_0) && rz_m68k_reg_is_dreg(op->reg_pair.reg_1);
}

RZ_IPI bool rz_m68k_op_is_gpr_reg_pair(RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(op, false);
	if (op->type != M68K_OP_REG_PAIR) {
		return false;
	}
	m68k_reg r0 = op->reg_pair.reg_0;
	m68k_reg r1 = op->reg_pair.reg_1;
	return rz_m68k_reg_is_gpr(r0) && rz_m68k_reg_is_gpr(r1);
}

#ifdef RZ_CAPSTONE_HAS_M68K_CPU32
RZ_IPI bool rz_m68k_tbl_insn_is_signed(m68k_insn insn) {
	return insn == M68K_INS_TBLS || insn == M68K_INS_TBLSN;
}

RZ_IPI bool rz_m68k_tbl_insn_is_unrounded(m68k_insn insn) {
	return insn == M68K_INS_TBLSN || insn == M68K_INS_TBLUN;
}
#endif

RZ_IPI bool rz_m68k_fpu_insn_extension_word(RZ_NONNULL const cs_insn *insn, RZ_NONNULL ut16 *extension) {
	rz_return_val_if_fail(insn && extension, false);
	if (insn->size < 4) {
		return false;
	}
	*extension = ((ut16)insn->bytes[2] << 8) | insn->bytes[3];
	return true;
}

RZ_IPI m68k_reg rz_m68k_fpu_insn_extension_dst_reg(RZ_NONNULL const cs_insn *insn) {
	rz_return_val_if_fail(insn, M68K_REG_INVALID);
	ut16 extension = 0;
	if (!rz_m68k_fpu_insn_extension_word(insn, &extension)) {
		return M68K_REG_INVALID;
	}
	return M68K_REG_FP0 + M68K_FPU_EXT_DST(extension);
}

// Capstone collapses some FPU read-modify-write instructions to one operand
// when source and destination are the same (for example "frem fp0"). The
// destination remains encoded in the FPU extension word; materialize it as a
// synthetic second operand so analysis and IL can use a uniform two-operand
// form.

RZ_IPI bool rz_m68k_fpu_insn_hidden_dst_op(RZ_NONNULL const cs_insn *insn, RZ_NONNULL cs_m68k_op *dst) {
	rz_return_val_if_fail(insn && dst, false);
	m68k_reg reg = rz_m68k_fpu_insn_extension_dst_reg(insn);
	if (!rz_m68k_reg_is_fpu(reg)) {
		return false;
	}
	memset(dst, 0, sizeof(*dst));
	dst->type = M68K_OP_REG;
	dst->reg = reg;
	return true;
}

RZ_IPI bool rz_m68k_fpu_op_from_reg(RZ_NONNULL cs_m68k_op *op, m68k_reg reg) {
	rz_return_val_if_fail(op, false);
	if (!rz_m68k_reg_is_fpu(reg)) {
		return false;
	}
	memset(op, 0, sizeof(*op));
	op->type = M68K_OP_REG;
	op->reg = reg;
	return true;
}

RZ_IPI RZ_NULLABLE const cs_m68k_op *rz_m68k_fpu_insn_second_op_or_hidden_dst(RZ_NONNULL const cs_insn *insn, RZ_NONNULL cs_m68k_op *hidden_dst) {
	rz_return_val_if_fail(insn && insn->detail && hidden_dst, NULL);
	const cs_m68k *m68k = &insn->detail->m68k;
	if (m68k->op_count > 1) {
		return &m68k->operands[1];
	}
	return rz_m68k_fpu_insn_hidden_dst_op(insn, hidden_dst) ? hidden_dst : NULL;
}

RZ_IPI RZ_NULLABLE const cs_m68k_op *rz_m68k_fpu_insn_unary_dst_op(RZ_NONNULL const cs_insn *insn, RZ_NONNULL const cs_m68k_op *src, RZ_NONNULL cs_m68k_op *hidden_dst) {
	rz_return_val_if_fail(insn && insn->detail && src && hidden_dst, NULL);
	const cs_m68k *m68k = &insn->detail->m68k;
	if (m68k->op_count > 1) {
		return &m68k->operands[1];
	}
	if (rz_m68k_op_is_fpu_reg(src)) {
		m68k_reg reg = rz_m68k_fpu_insn_extension_dst_reg(insn);
		if (rz_m68k_reg_is_fpu(reg) && reg != src->reg && rz_m68k_fpu_insn_hidden_dst_op(insn, hidden_dst)) {
			return hidden_dst;
		}
		return src;
	}
	return rz_m68k_fpu_insn_hidden_dst_op(insn, hidden_dst) ? hidden_dst : NULL;
}

RZ_IPI bool rz_m68k_fpu_insn_has_data_dst(ut32 insn_id) {
	switch (insn_id) {
	case M68K_INS_FMOVECR:
	case M68K_INS_FABS:
	case M68K_INS_FSABS:
	case M68K_INS_FDABS:
	case M68K_INS_FACOS:
	case M68K_INS_FASIN:
	case M68K_INS_FATAN:
	case M68K_INS_FATANH:
	case M68K_INS_FCOS:
	case M68K_INS_FCOSH:
	case M68K_INS_FETOX:
	case M68K_INS_FETOXM1:
	case M68K_INS_FLOG10:
	case M68K_INS_FLOG2:
	case M68K_INS_FLOGN:
	case M68K_INS_FLOGNP1:
	case M68K_INS_FNEG:
	case M68K_INS_FSNEG:
	case M68K_INS_FDNEG:
	case M68K_INS_FSIN:
	case M68K_INS_FSINH:
	case M68K_INS_FSQRT:
	case M68K_INS_FSSQRT:
	case M68K_INS_FDSQRT:
	case M68K_INS_FTAN:
	case M68K_INS_FTANH:
	case M68K_INS_FTENTOX:
	case M68K_INS_FTWOTOX:
	case M68K_INS_FINT:
	case M68K_INS_FINTRZ:
	case M68K_INS_FGETEXP:
	case M68K_INS_FGETMAN:
	case M68K_INS_FADD:
	case M68K_INS_FSADD:
	case M68K_INS_FDADD:
	case M68K_INS_FSUB:
	case M68K_INS_FSSUB:
	case M68K_INS_FDSUB:
	case M68K_INS_FMUL:
	case M68K_INS_FSMUL:
	case M68K_INS_FDMUL:
	case M68K_INS_FSGLMUL:
	case M68K_INS_FDIV:
	case M68K_INS_FSDIV:
	case M68K_INS_FDDIV:
	case M68K_INS_FSGLDIV:
	case M68K_INS_FMOD:
	case M68K_INS_FREM:
	case M68K_INS_FSCALE:
	case M68K_INS_FCMP:
		return true;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_fpu_insn_single_op_is_complete(RZ_NONNULL const cs_insn *insn) {
	rz_return_val_if_fail(insn && insn->detail, false);
	if (insn->detail->m68k.op_count != 1) {
		return false;
	}
	const cs_m68k_op *operand = &insn->detail->m68k.operands[0];
	if (!rz_m68k_op_is_fpu_reg(operand)) {
		return false;
	}
	switch (insn->id) {
	case M68K_INS_FABS:
	case M68K_INS_FSABS:
	case M68K_INS_FDABS:
	case M68K_INS_FACOS:
	case M68K_INS_FASIN:
	case M68K_INS_FATAN:
	case M68K_INS_FATANH:
	case M68K_INS_FCOS:
	case M68K_INS_FCOSH:
	case M68K_INS_FETOX:
	case M68K_INS_FETOXM1:
	case M68K_INS_FLOG10:
	case M68K_INS_FLOG2:
	case M68K_INS_FLOGN:
	case M68K_INS_FLOGNP1:
	case M68K_INS_FNEG:
	case M68K_INS_FSNEG:
	case M68K_INS_FDNEG:
	case M68K_INS_FSIN:
	case M68K_INS_FSINH:
	case M68K_INS_FSQRT:
	case M68K_INS_FSSQRT:
	case M68K_INS_FDSQRT:
	case M68K_INS_FTAN:
	case M68K_INS_FTANH:
	case M68K_INS_FTENTOX:
	case M68K_INS_FTWOTOX:
	case M68K_INS_FINT:
	case M68K_INS_FINTRZ:
	case M68K_INS_FGETEXP:
	case M68K_INS_FGETMAN:
	case M68K_INS_FTST:
		return rz_m68k_fpu_insn_extension_dst_reg(insn) == operand->reg;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_fpu_insn_needs_hidden_dst(RZ_NONNULL const cs_insn *insn) {
	rz_return_val_if_fail(insn && insn->detail, false);
	if (insn->detail->m68k.op_count != 1 || !rz_m68k_fpu_insn_has_data_dst(insn->id)) {
		return false;
	}
	if (rz_m68k_fpu_insn_single_op_is_complete(insn)) {
		return false;
	}
	return rz_m68k_reg_is_fpu(rz_m68k_fpu_insn_extension_dst_reg(insn));
}

RZ_IPI bool rz_m68k_fpu_size_is_extended(RZ_NONNULL const cs_m68k *m68k) {
	rz_return_val_if_fail(m68k, false);
	return m68k->op_size.type == M68K_SIZE_TYPE_FPU && m68k->op_size.fpu_size == M68K_FPU_SIZE_EXTENDED;
}

#ifdef RZ_CAPSTONE_HAS_M68K_FP_FORMATS
RZ_IPI bool rz_m68k_fpu_size_is_packed(RZ_NONNULL const cs_m68k *m68k) {
	rz_return_val_if_fail(m68k, false);
	return m68k->op_size.type == M68K_SIZE_TYPE_FPU && m68k->op_size.fpu_size == M68K_FPU_SIZE_PACKED;
}
#endif

RZ_IPI bool rz_m68k_op_detail_is_invalid(RZ_NULLABLE const cs_m68k_op *op) {
	return !op ||
		op->type == M68K_OP_INVALID ||
		(op->type == M68K_OP_REG && op->reg == M68K_REG_INVALID) ||
		(op->type == M68K_OP_MEM && op->address_mode == M68K_AM_NONE);
}

RZ_IPI bool rz_m68k_fpu_op_is_illegal_read(RZ_NONNULL const cs_m68k *m68k, RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(m68k && op, false);
	if (rz_m68k_op_is_fpu_reg(op)) {
		return false;
	}
	// Capstone produced no usable operand data; there is nothing to read.
	if (rz_m68k_op_detail_is_invalid(op)) {
		return true;
	}
	// Only single-precision real operands fit in a data register.
	if (m68k->op_size.type == M68K_SIZE_TYPE_FPU && rz_m68k_op_is_gpr(op)) {
		return !rz_m68k_reg_is_dreg(op->reg) || m68k->op_size.fpu_size != M68K_FPU_SIZE_SINGLE;
	}
	// FP immediates use dedicated M68K_OP_FP_* types; an integer immediate
	// cannot encode an FPU-sized value.
	if (m68k->op_size.type == M68K_SIZE_TYPE_FPU && op->type == M68K_OP_IMM) {
		return true;
	}
	// An immediate cannot encode an 80-bit extended precision value.
	if (op->type == M68K_OP_IMM && rz_m68k_detail_op_bits(m68k, 80) == 80) {
		return true;
	}
	return false;
}

RZ_IPI bool rz_m68k_address_mode_is_pc_relative(m68k_address_mode mode) {
	switch (mode) {
	case M68K_AM_PCI_DISP:
	case M68K_AM_PCI_INDEX_8_BIT_DISP:
	case M68K_AM_PCI_INDEX_BASE_DISP:
	case M68K_AM_PC_MEMI_PRE_INDEX:
	case M68K_AM_PC_MEMI_POST_INDEX:
		return true;
	default:
		return false;
	}
}

RZ_IPI bool rz_m68k_fpu_op_is_illegal_write(RZ_NONNULL const cs_m68k *m68k, RZ_NONNULL const cs_m68k_op *op) {
	rz_return_val_if_fail(m68k && op, false);
	if (rz_m68k_op_is_fpu_reg(op)) {
		return false;
	}
	if (rz_m68k_op_detail_is_invalid(op)) {
		return true;
	}
	// PC-relative addressing is never alterable and cannot be a destination.
	if (rz_m68k_address_mode_is_pc_relative(op->address_mode)) {
		return true;
	}
	if (rz_m68k_op_is_data_reg(op)) {
		return m68k->op_size.type == M68K_SIZE_TYPE_FPU && m68k->op_size.fpu_size != M68K_FPU_SIZE_SINGLE;
	}
	return !rz_m68k_op_is_mem_addr(op);
}
