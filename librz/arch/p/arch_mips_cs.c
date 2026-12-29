// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <deprecated_arch_helper.h>
#include <capstone/capstone.h>

/**
 * The MIPS32 and MIPS64 ISAs are a common source of confusion.
 *
 * The MIPS64 ISA level is actually a superset of the MIPS5 ISA, so it includes all instructions from MIPS5 and earlier ISAs.
 * The MIPS5 ISA level was designed by Silicon Graphics back in 1994, but never actually got used in a real life CPU.
 * It lives on as part of the MIPS64 ISA.
 *
 * MIPS32 is the 32-bit subset of MIPS64, it exists because most applications only require 32-bit processing.
 * MIPS3 can also run at 32-bit mode.
 *
 * | MIPS ISA | bits   | CPUs Covered                                                        |
 * + -------- + ------ + ------------------------------------------------------------------- +
 * | MIPS 1   | 32-bit | r2000, r3000                                                        |
 * | MIPS 2   | 32-bit | r6000                                                               |
 * | MIPS 3   | 64-bit | r4000, r4400, r4600, r4700                                          |
 * | MIPS 4   | 64-bit | r5000, rm5000, rm7000, r8000, r9000, r10000, r12000, r14000, r16000 |
 * | MIPS 5   | 64-bit | None ?                                                              |
 * | MIPS32   | 32-bit | AMD Alchemy series, 4kc, 4km... MIPS32 (r2-r6) ISA.                 |
 * | MIPS64   | 64-bit | Broadcom SiByte SB1, 5kc... MIPS64 (r2-r6) ISA.                     |
 *
 * Source: https://wiki.gentoo.org/wiki/Handbook:MIPS/Blocks/HWReqs
 */

#define EXTRA_CPUS_32 "r2300,r2600,r2800,r2000a,r2000,r3000a,r3000,r6000"
#define EXTRA_CPUS_64 "r4000,r4400,r4600,r4700,r5000,rm5000,rm7000,r8000,r9000,r10000,r12000,r14000,r16000"
#define EXTRA_CPUS    EXTRA_CPUS_32 "," EXTRA_CPUS_64

#if CS_NEXT_VERSION < 6
// first cpu is default
#define CAPSTONE_CPUS     "mips32,mips1,mips2,mips3,mips4,mips16,mips32r6,mips64,micromips"
#define CAPSTONE_FEATURES ""
#else
// first cpu is default
#define CAPSTONE_CPUS     "mips32,mips1,mips2,mips32r2,mips32r3,mips32r5,mips32r6,mips3,mips4,mips5,mips64r2,mips64r3,mips64r5,mips64r6,octeon,octeonp,nanomips,nms1,i7200,micromips,micro32r3,micro32r6"
#define CAPSTONE_FEATURES "+noptr64,+nofloat,+gpr32,+gpr64"
#endif

#define MIPS_CPUS     CAPSTONE_CPUS "," EXTRA_CPUS "," CAPSTONE_FEATURES
#define MIPS_FEATURES CAPSTONE_FEATURES

#define has_special_cpu_flag(cpu, flagname) \
	RZ_STR_ISNOTEMPTY(cpu) && strstr(cpu, flagname)

#define return_on_cpu(cpu_name, mode_flag, gprlen) \
	do { \
		if (!strcmp(cpu, cpu_name)) { \
			*mode = _mode | mode_flag; \
			if (gpr_size) { \
				*gpr_size = gprlen; \
			} \
			return true; \
		} \
	} while (0)

static bool cs_mode_from_cpu(const char *cpu, int bits, bool big_endian, cs_mode *mode, ut32 *gpr_size) {
	cs_mode _mode = (big_endian) ? CS_MODE_BIG_ENDIAN : CS_MODE_LITTLE_ENDIAN;

#if CS_NEXT_VERSION < 6
	switch (bits) {
	case 64:
		_mode |= CS_MODE_MIPS64;
		break;
	case 32:
		_mode |= CS_MODE_MIPS32;
		break;
	default:
		return false;
	}
	*mode = _mode;

	if (RZ_STR_ISNOTEMPTY(cpu)) {
		// microMIPS32 or microMIPS64, as the file
		return_on_cpu("micromips", CS_MODE_MICRO, bits == 64 ? 64 : 32);
		return_on_cpu("mips1", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("mips2", CS_MODE_MIPS2, 32);
		return_on_cpu("mips3", CS_MODE_MIPS3, 64);
		return_on_cpu("mips4", CS_MODE_MIPS64, 64); // old capstone uses the same
		return_on_cpu("mips5", CS_MODE_MIPS64, 64); // old capstone uses the same
		return_on_cpu("mips16", CS_MODE_MIPS32, 32); // old capstone uses the same
		return_on_cpu("mips32", CS_MODE_MIPS32, 32);
		return_on_cpu("mips32r6", CS_MODE_MIPS32R6, 32);
		return_on_cpu("mips64", CS_MODE_MIPS64, 64);
		return_on_cpu("mips64r2", CS_MODE_MIPS64, 64); // fallback to mips64
		return_on_cpu("mips64r3", CS_MODE_MIPS64, 64); // fallback to mips64
		return_on_cpu("mips64r5", CS_MODE_MIPS64, 64); // fallback to mips64
		return_on_cpu("mips64r6", CS_MODE_MIPS64, 64); // fallback to mips64

		// extra cpus
		return_on_cpu("r2300", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r2600", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r2800", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r2000a", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r2000", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r3000a", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r3000", CS_MODE_MIPS2, 32); // mips1 is subset of mips2
		return_on_cpu("r6000", CS_MODE_MIPS2, 32);
		return_on_cpu("r4000", CS_MODE_MIPS3, 64);
		return_on_cpu("r4400", CS_MODE_MIPS3, 64);
		return_on_cpu("r4600", CS_MODE_MIPS3, 64);
		return_on_cpu("r4700", CS_MODE_MIPS3, 64);
		return_on_cpu("r5000", CS_MODE_MIPS64, 64);
		return_on_cpu("rm5000", CS_MODE_MIPS64, 64);
		return_on_cpu("rm7000", CS_MODE_MIPS64, 64);
		return_on_cpu("r8000", CS_MODE_MIPS64, 64);
		return_on_cpu("r9000", CS_MODE_MIPS64, 64);
		return_on_cpu("r10000", CS_MODE_MIPS64, 64);
		return_on_cpu("r12000", CS_MODE_MIPS64, 64);
		return_on_cpu("r14000", CS_MODE_MIPS64, 64);
		return_on_cpu("r16000", CS_MODE_MIPS64, 64);
	}

#else // CS_NEXT_VERSION >= 6
	ut32 _add_gpr_size = bits > 0 ? bits : 32;
	bool force_gpr32 = has_special_cpu_flag(cpu, "+gpr32");
	bool force_gpr64 = has_special_cpu_flag(cpu, "+gpr64");

#define return_or_add_on_cpu(cpu_name, mode_flag, gprlen) \
	do { \
		if (!strcmp(cpu, cpu_name)) { \
			*mode = _mode | mode_flag; \
			if (!gpr_size) { \
				return true; \
			} else if (force_gpr32) { \
				*gpr_size = 32; \
			} else if (force_gpr64) { \
				*gpr_size = 64; \
			} else { \
				*gpr_size = gprlen; \
			} \
			return true; \
		} \
		const size_t cpu_name_len = strlen(cpu_name); \
		const char *p = strstr(cpu, cpu_name); \
		if (p && (p[cpu_name_len] == '\0' || p[cpu_name_len] == ' ')) { \
			_add_mode |= mode_flag; \
			_add_gpr_size = RZ_MAX(gprlen, _add_gpr_size); \
		} \
	} while (0)

	bool is_noptr64 = has_special_cpu_flag(cpu, "+noptr64");
	if (!is_noptr64 && bits > 16) {
		_mode |= CS_MODE_MIPS_PTR64;
	}

	bool is_nofloat = has_special_cpu_flag(cpu, "+nofloat");
	if (is_nofloat) {
		_mode |= CS_MODE_MIPS_NOFLOAT;
	}

	if (RZ_STR_ISNOTEMPTY(cpu)) {
		cs_mode _add_mode = 0;
		// microMIPS32 or microMIPS64, as the file
		return_or_add_on_cpu("micromips", CS_MODE_MICRO, bits == 64 ? 64 : 32);
		return_or_add_on_cpu("mips1", CS_MODE_MIPS1, 32);
		return_or_add_on_cpu("mips2", CS_MODE_MIPS2, 32);
		return_or_add_on_cpu("mips16", CS_MODE_MIPS16, 32);
		return_or_add_on_cpu("mips32", CS_MODE_MIPS3, 32); // we always map the generic mips32 as mips3 32bits
		return_or_add_on_cpu("mips32r2", CS_MODE_MIPS32R2, 32);
		return_or_add_on_cpu("mips32r3", CS_MODE_MIPS32R3, 32);
		return_or_add_on_cpu("mips32r5", CS_MODE_MIPS32R5, 32);
		return_or_add_on_cpu("mips32r6", CS_MODE_MIPS32R6, 32);
		return_or_add_on_cpu("mips3", CS_MODE_MIPS3, 64); // implements mips64
		return_or_add_on_cpu("mips4", CS_MODE_MIPS4, 64); // implements mips64
		return_or_add_on_cpu("mips5", CS_MODE_MIPS5, 64); // implements mips64
		return_or_add_on_cpu("mips64", CS_MODE_MIPS64, 64);
		return_or_add_on_cpu("mips64r2", CS_MODE_MIPS64, 64); // fallback to mips64
		return_or_add_on_cpu("mips64r3", CS_MODE_MIPS64R3, 64);
		return_or_add_on_cpu("mips64r5", CS_MODE_MIPS64R5, 64);
		return_or_add_on_cpu("mips64r6", CS_MODE_MIPS64R6, 64);
		return_or_add_on_cpu("octeon", CS_MODE_OCTEON, 64);
		return_or_add_on_cpu("octeonp", CS_MODE_OCTEONP, 64);
		return_or_add_on_cpu("nanomips", CS_MODE_NANOMIPS, 32);
		return_or_add_on_cpu("nms1", CS_MODE_NMS1, 32);
		return_or_add_on_cpu("i7200", CS_MODE_I7200, 32);
#undef return_or_add_on_cpu

		if (_add_mode) {
			*mode = _add_mode;
			goto success;
		}

		// special cpus.
		return_on_cpu("micro32r3", CS_MODE_MICRO32R3, 32);
		return_on_cpu("micro32r6", CS_MODE_MICRO32R6, 32);

		// extra cpus
		return_on_cpu("r2300", CS_MODE_MIPS1, 32);
		return_on_cpu("r2600", CS_MODE_MIPS1, 32);
		return_on_cpu("r2800", CS_MODE_MIPS1, 32);
		return_on_cpu("r2000a", CS_MODE_MIPS1, 32);
		return_on_cpu("r2000", CS_MODE_MIPS1, 32);
		return_on_cpu("r3000a", CS_MODE_MIPS1, 32);
		return_on_cpu("r3000", CS_MODE_MIPS1, 32);
		return_on_cpu("r6000", CS_MODE_MIPS2, 32);
		return_on_cpu("r4000", CS_MODE_MIPS3, 64);
		return_on_cpu("r4400", CS_MODE_MIPS3, 64);
		return_on_cpu("r4600", CS_MODE_MIPS3, 64);
		return_on_cpu("r4700", CS_MODE_MIPS3, 64);
		return_on_cpu("r5000", CS_MODE_MIPS4, 64);
		return_on_cpu("rm5000", CS_MODE_MIPS4, 64);
		return_on_cpu("rm7000", CS_MODE_MIPS4, 64);
		return_on_cpu("r8000", CS_MODE_MIPS4, 64);
		return_on_cpu("r9000", CS_MODE_MIPS4, 64);
		return_on_cpu("r10000", CS_MODE_MIPS4, 64);
		return_on_cpu("r12000", CS_MODE_MIPS4, 64);
		return_on_cpu("r14000", CS_MODE_MIPS4, 64);
		return_on_cpu("r16000", CS_MODE_MIPS4, 64);
	}

	switch (bits) {
	case 64: // generic mips64
		*mode = _mode | CS_MODE_MIPS64;
		break;
	case 32: // generic mips32
		*mode = _mode | CS_MODE_MIPS2;
		break;
	case 16: // generic mips16
		*mode = _mode | CS_MODE_MIPS16;
		break;
	default:
		return false;
	}

success:
	if (gpr_size) {
		if (force_gpr32) {
			*gpr_size = 32;
		} else if (force_gpr64) {
			*gpr_size = 64;
		} else {
			*gpr_size = _add_gpr_size;
		}
	}
#endif /* CS_NEXT_VERSION */
	return true;
}
#undef return_on_cpu

#if CS_NEXT_VERSION >= 6
/**
 * \brief Fixes the targets that capstone decodes wrongly for some branches of microMIPS.
 *
 * The offset of a branch of microMIPS is shifted left by 1 bit and added to the address of
 * the instruction after the branch (PC + 2 after a 16-bit one, PC + 4 after a 32-bit one),
 * but capstone (as the disassembler of LLVM, whose assembler encodes them right) computes:
 * - PC + offset for the 16-bit branches: B16, BEQZ16, BNEZ16, BC16, BEQZC16 and BNEZC16;
 * - PC + offset for BC and BALC of microMIPS R6 (26-bit offset);
 * - PC + 4 + (offset << 2) for BEQZC and BNEZC of microMIPS R6 (21-bit offset).
 *
 * The target is decoded again from the bytes of the instruction, then written in its
 * immediate operand (when the details are on) and in the text of its operands, so that the
 * disassembly, the analysis, the ESIL and the IL agree.
 *
 * \param insn The decoded instruction, changed in place.
 * \param mode The mode of capstone used to decode it.
 * \param is_64 True for 64-bit code (microMIPS64 does not set CS_MODE_64), whose targets
 * do not wrap around at 32 bits.
 */
static void mips_fix_branch_target(RZ_NONNULL cs_insn *insn, cs_mode mode, bool is_64) {
	if (!(mode & CS_MODE_MICRO) || insn->size < 2) {
		return;
	}
	const bool big_endian = mode & CS_MODE_BIG_ENDIAN;
	const ut16 first = rz_read_ble16(insn->bytes, big_endian);
	const ut16 second = insn->size < 4 ? 0 : rz_read_ble16(insn->bytes + 2, big_endian);
	const ut32 word = ((ut32)first << 16) | second;
	const ut32 major = first >> 10;
	st64 offset = 0;
	switch (insn->id) {
	case MIPS_INS_B16:
	case MIPS_INS_BC16:
		offset = (st64)rz_bits_sign_ext32(first & 0x3ff, 10) * 2;
		break;
	case MIPS_INS_BEQZ16:
	case MIPS_INS_BNEZ16:
	case MIPS_INS_BEQZC16:
	case MIPS_INS_BNEZC16:
		offset = (st64)rz_bits_sign_ext32(first & 0x7f, 7) * 2;
		break;
	case MIPS_INS_BC:
	case MIPS_INS_BALC:
		// BC and BALC of microMIPS R6
		if (insn->size != 4 || (major != 0x25 && major != 0x2d)) {
			return;
		}
		offset = (st64)rz_bits_sign_ext32(word & 0x3ffffff, 26) * 2;
		break;
	case MIPS_INS_BEQZC:
	case MIPS_INS_BNEZC:
		// BEQZC and BNEZC of microMIPS R6; the ones of microMIPS R3 (16-bit offset) are right
		if (insn->size != 4 || (major != 0x20 && major != 0x28)) {
			return;
		}
		offset = (st64)rz_bits_sign_ext32(word & 0x1fffff, 21) * 2;
		break;
	default:
		return;
	}

	ut64 target = insn->address + insn->size + offset;
	if (insn->address <= UT32_MAX && !is_64) {
		// 32-bit code wraps around
		target &= UT32_MAX;
	}
	if (insn->detail) {
		cs_mips *mips = &insn->detail->mips;
		for (size_t i = mips->op_count; i > 0; i--) {
			if (mips->operands[i - 1].type == MIPS_OP_IMM) {
				mips->operands[i - 1].imm = (st64)target;
				break;
			}
		}
	}

	// the target is the last operand: the registers before it are kept
	char *last = strrchr(insn->op_str, ' ');
	char *start = last ? last + 1 : insn->op_str;
	size_t avail = sizeof(insn->op_str) - (size_t)(start - insn->op_str);
	snprintf(start, avail, "0x%" PFMT64x, target);
}
#endif /* CS_NEXT_VERSION */

#include "analysis/analysis_mips_cs.c"
#include "asm/asm_mips_cs.c"
#include "parse/parse_mips_pseudo.c"

RZ_ARCH_WITH_PARSE_PLUGIN_DEFINE_DEPRECATED(mips_cs);
