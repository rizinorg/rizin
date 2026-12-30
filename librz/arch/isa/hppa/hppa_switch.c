// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include "hppa_registers.h"

#define HPPA_INSN_SIZE 4

/// Instructions searched before a switch dispatch for the compare of its index
#define HPPA_SWITCH_WINDOW 8

#define HPPA_OPCODE_ARITH   0x02
#define HPPA_OPCODE_LDIL    0x08
#define HPPA_OPCODE_LDO     0x0d
#define HPPA_OPCODE_COMBT   0x20
#define HPPA_OPCODE_COMIBF  0x23
#define HPPA_OPCODE_COMICLR 0x24
#define HPPA_EXT6_COMCLR    0x22

/// \p len bits of \p w from bit \p lsb
#define HPPA_FIELD(w, lsb, len) (((w) >> (lsb)) & ((1u << (len)) - 1))

/// Immediate of \p len bits whose sign is the lowest one
static st32 hppa_low_sign_ext(ut32 x, int len) {
	st32 v = (st32)(x >> 1);
	return x & 1 ? v - (1 << (len - 1)) : v;
}

typedef enum {
	HPPA_CMP_NONE,
	HPPA_CMP_LTU,
	HPPA_CMP_LEU,
	HPPA_CMP_GTU,
	HPPA_CMP_GEU,
} HppaCmp;

/// The unsigned condition \p c of a compare, negated with \p neg
static HppaCmp hppa_cmp_cond(ut32 c, bool neg) {
	switch (c) {
	case 4:
		return neg ? HPPA_CMP_GEU : HPPA_CMP_LTU;
	case 5:
		return neg ? HPPA_CMP_GTU : HPPA_CMP_LEU;
	default:
		return HPPA_CMP_NONE;
	}
}

/**
 * \brief Count the cases a dispatch running while "lhs cmp rhs" reaches.
 *
 * \param index_lhs Whether the index is lhs, the other side being \p bound
 */
static ut64 hppa_cmp_count(HppaCmp cmp, bool index_lhs, ut32 bound) {
	if (!index_lhs) {
		// the bound above the index
		switch (cmp) {
		case HPPA_CMP_GTU:
			cmp = HPPA_CMP_LTU;
			break;
		case HPPA_CMP_GEU:
			cmp = HPPA_CMP_LEU;
			break;
		default:
			return 0;
		}
	}
	switch (cmp) {
	case HPPA_CMP_LTU:
		return bound;
	case HPPA_CMP_LEU:
		return (ut64)bound + 1;
	default:
		return 0;
	}
}

typedef struct {
	ut32 word;
	bool flow;
	bool writes_reg;
	ut64 jump;
} HppaGuardInsn;

static bool hppa_guard_insn(RzAnalysis *analysis, ut64 addr, ut32 reg, HppaGuardInsn *insn) {
	ut8 buf[HPPA_INSN_SIZE];
	if (!analysis->iob.read_at(analysis->iob.io, addr, buf, sizeof(buf))) {
		return false;
	}
	RzAnalysisOp op;
	int size = rz_analysis_op(analysis, &op, addr, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ACCESS);
	bool valid = size == sizeof(buf) && op.type != RZ_ANALYSIS_OP_TYPE_ILL && op.access;
	if (valid) {
		insn->word = rz_read_ble32(buf, analysis->big_endian);
		insn->jump = op.jump;
		insn->flow = rz_analysis_op_is_eob(&op) || rz_analysis_op_is_call(&op) ||
			op.type == RZ_ANALYSIS_OP_TYPE_SWI || (op.type & RZ_ANALYSIS_OP_TYPE_COND);
		insn->writes_reg = false;
		RzListIter *it;
		RzAnalysisValue *value;
		rz_list_foreach (op.access, it, value) {
			if ((value->access & RZ_ANALYSIS_ACC_W) && value->reg && !strcmp(value->reg->name, hppa_gpr_names[reg])) {
				insn->writes_reg = true;
				break;
			}
		}
	}
	rz_analysis_op_fini(&op);
	return valid;
}

/// Find the ldi setting \p reg before \p at on the path to it
static bool hppa_scan_ldi(RzAnalysis *analysis, ut64 at, ut32 reg, ut32 *value) {
	for (int k = 0; k < HPPA_SWITCH_WINDOW && at >= HPPA_INSN_SIZE; k++) {
		at -= HPPA_INSN_SIZE;
		HppaGuardInsn insn;
		if (!hppa_guard_insn(analysis, at, reg, &insn) || insn.flow) {
			return false;
		}
		ut32 w = insn.word;
		if (HPPA_FIELD(w, 26, 6) == HPPA_OPCODE_LDO && !HPPA_FIELD(w, 21, 5) && HPPA_FIELD(w, 16, 5) == reg) {
			*value = (ut32)hppa_low_sign_ext(HPPA_FIELD(w, 0, 14), 14);
			return true;
		}
		if (insn.writes_reg) {
			return false;
		}
	}
	return false;
}

/**
 * \brief Count the cases of the switch on \p index from the compare
 * bounding it on the path falling through to \p at.
 *
 * The compare branches to the default, or skips the branch to it.
 *
 * \return The count, or 0 if unknown
 */
static ut64 hppa_switch_bound(RzAnalysis *analysis, ut64 at, ut32 index, ut64 *def) {
	for (int k = 0; k < HPPA_SWITCH_WINDOW && at >= HPPA_INSN_SIZE; k++) {
		at -= HPPA_INSN_SIZE;
		HppaGuardInsn insn;
		if (!hppa_guard_insn(analysis, at, index, &insn)) {
			return 0;
		}
		ut32 w = insn.word;
		ut64 jump = insn.jump;
		ut32 opc = HPPA_FIELD(w, 26, 6);
		HppaCmp cmp;
		ut32 rhs = HPPA_FIELD(w, 21, 5);
		ut32 lhs = HPPA_FIELD(w, 16, 5);
		bool lhs_imm = false;
		if (opc >= HPPA_OPCODE_COMBT && opc <= HPPA_OPCODE_COMIBF) {
			// cmpb and cmpib branch when the condition holds, or fails for the F forms
			cmp = hppa_cmp_cond(HPPA_FIELD(w, 13, 3), !(opc & 2));
			lhs_imm = opc & 1;
			if (lhs_imm) {
				lhs = (ut32)hppa_low_sign_ext(lhs, 5);
			}
		} else if (insn.flow) {
			// only cmpclr and cmpiclr skipping the branch to the default lead here
			if (at < HPPA_INSN_SIZE) {
				return 0;
			}
			at -= HPPA_INSN_SIZE;
			// b,l default,r0
			if ((w & ~(0x3ffu << 16 | 0xfffu << 1 | 1u)) != 0xe8000000 || HPPA_FIELD(w, 21, 5) ||
				!hppa_guard_insn(analysis, at, index, &insn)) {
				return 0;
			}
			w = insn.word;
			opc = HPPA_FIELD(w, 26, 6);
			rhs = HPPA_FIELD(w, 21, 5);
			if (opc == HPPA_OPCODE_COMICLR) {
				lhs = (ut32)hppa_low_sign_ext(HPPA_FIELD(w, 0, 11), 11);
				lhs_imm = true;
				if (HPPA_FIELD(w, 16, 5) == index) {
					return 0;
				}
			} else if (opc == HPPA_OPCODE_ARITH && HPPA_FIELD(w, 6, 6) == HPPA_EXT6_COMCLR) {
				lhs = HPPA_FIELD(w, 16, 5);
				if (HPPA_FIELD(w, 0, 5) == index) {
					return 0;
				}
			} else {
				return 0;
			}
			cmp = hppa_cmp_cond(HPPA_FIELD(w, 13, 3), HPPA_FIELD(w, 12, 1));
		} else {
			if (!insn.writes_reg) {
				continue;
			}
			if ((w & 0xffe0ffe0) == 0x08000240 && (w & 0x1f) == index) {
				// copy
				index = HPPA_FIELD(w, 16, 5);
				continue;
			}
			return 0;
		}
		ut32 bound;
		bool index_lhs;
		if (lhs_imm) {
			if (rhs != index) {
				return 0;
			}
			bound = lhs;
			index_lhs = false;
		} else {
			if (lhs == index) {
				index_lhs = true;
			} else if (rhs == index) {
				index_lhs = false;
			} else {
				return 0;
			}
			if (!hppa_scan_ldi(analysis, at, index_lhs ? rhs : lhs, &bound)) {
				return 0;
			}
		}
		*def = jump;
		return hppa_cmp_count(cmp, index_lhs, bound);
	}
	return 0;
}

static bool hppa_switch_target_valid(RzAnalysis *analysis, ut64 target) {
	if (target & (HPPA_INSN_SIZE - 1)) {
		return false;
	}
	RzIOMap *map = analysis->iob.map_get(analysis->iob.io, target);
	return map && (map->perm & RZ_PERM_X);
}

/**
 * \brief Recover the cases of a switch dispatched by bv through a table.
 *
 * GCC loads the target from an absolute table placed with ldil and ldo, or
 * in PIC adds the entry to the table address taken from b,l .+8, the table
 * then following the bv. The compare of the index bounds the table, else
 * in PIC the first case after the table ends it.
 */
RZ_IPI RZ_OWN RzAnalysisSwitchOp *rz_analysis_hppa_switch(RZ_NONNULL RzAnalysis *analysis, ut64 addr, ut32 bv) {
	// bv[,n] r0(rT)
	if ((bv & 0xfc1ffffd) != 0xe800c000 || addr < 3 * HPPA_INSN_SIZE) {
		return NULL;
	}
	ut32 target = HPPA_FIELD(bv, 21, 5);
	ut8 buf[3 * HPPA_INSN_SIZE];
	ut64 start = addr - sizeof(buf);
	if (!analysis->iob.read_at(analysis->iob.io, start, buf, sizeof(buf))) {
		return NULL;
	}
	const bool be = analysis->big_endian;
	ut32 first = rz_read_ble32(buf, be);
	ut32 middle = rz_read_ble32(buf + HPPA_INSN_SIZE, be);
	ut32 last = rz_read_ble32(buf + 2 * HPPA_INSN_SIZE, be);
	bool pic = (last & 0xfc00ffe0) == 0x08000a00; // add,l
	ut32 load = pic ? middle : last;
	ut32 ldo = pic ? first : middle;
	ut32 base = HPPA_FIELD(load, 21, 5);
	ut32 index = HPPA_FIELD(load, 16, 5);
	// ldo disp(base),base followed by ldw,s index(base),target
	if (!base || !index || index == base || (load & 0xfc00ffff) != (0x0c002080 | target) ||
		HPPA_FIELD(ldo, 26, 6) != HPPA_OPCODE_LDO || HPPA_FIELD(ldo, 21, 5) != base ||
		HPPA_FIELD(ldo, 16, 5) != base) {
		return NULL;
	}
	st32 disp = hppa_low_sign_ext(HPPA_FIELD(ldo, 0, 14), 14);
	ut64 table;
	if (pic) {
		ut32 lhs = HPPA_FIELD(last, 21, 5);
		ut32 rhs = HPPA_FIELD(last, 16, 5);
		ut8 prefix[2 * HPPA_INSN_SIZE];
		if (base == target || (last & 0x1f) != target ||
			!((lhs == base && rhs == target) || (lhs == target && rhs == base)) ||
			start < sizeof(prefix)) {
			return NULL;
		}
		start -= sizeof(prefix);
		if (!analysis->iob.read_at(analysis->iob.io, start, prefix, sizeof(prefix))) {
			return NULL;
		}
		// The link supplies the PC. depwi clears its privilege bits in the delay slot.
		if (rz_read_ble32(prefix, be) != (0xe8000000 | (base << 21)) ||
			rz_read_ble32(prefix + HPPA_INSN_SIZE, be) != (0xd4001c1e | (base << 21))) {
			return NULL;
		}
		table = (ut32)(start + sizeof(prefix) + disp);
	} else {
		if (HPPA_FIELD(first, 26, 6) != HPPA_OPCODE_LDIL || HPPA_FIELD(first, 21, 5) != base) {
			return NULL;
		}
		RzAnalysisOp op;
		int size = rz_analysis_op(analysis, &op, start, buf, HPPA_INSN_SIZE, RZ_ANALYSIS_OP_MASK_BASIC);
		bool valid = size == HPPA_INSN_SIZE && op.type == RZ_ANALYSIS_OP_TYPE_MOV;
		table = (ut32)(op.val + disp);
		rz_analysis_op_fini(&op);
		if (!valid) {
			return NULL;
		}
	}
	ut64 def = UT64_MAX;
	ut64 count = hppa_switch_bound(analysis, start, index, &def);
	ut64 max = analysis->opt.jmptbl_maxcount > 0 ? analysis->opt.jmptbl_maxcount : 512;
	if (count > max || (!pic && count < 2) || (table & (HPPA_INSN_SIZE - 1))) {
		return NULL;
	}
	RzAnalysisSwitchOp *sw = rz_analysis_switch_op_new(addr, 0, 0, def);
	if (!sw) {
		return NULL;
	}
	ut64 end = table + (count ? count : max) * HPPA_INSN_SIZE;
	bool bounded = count != 0;
	ut64 n = 0;
	for (ut64 at = table; at < end; at += HPPA_INSN_SIZE) {
		ut8 entry[HPPA_INSN_SIZE];
		if (at > UT32_MAX || !analysis->iob.read_at(analysis->iob.io, at, entry, sizeof(entry))) {
			goto invalid;
		}
		ut32 value = rz_read_ble32(entry, be);
		ut64 dst = pic ? (ut32)(table + value) : value;
		if (!hppa_switch_target_valid(analysis, dst)) {
			goto invalid;
		}
		if (pic && dst >= table && dst <= end) {
			// Without a guard, the first case following the inline table bounds it.
			if (dst <= at || (count && dst < end)) {
				goto invalid;
			}
			end = dst;
			bounded = true;
		}
		if (!rz_analysis_switch_op_add_case(sw, at, n++, dst)) {
			goto invalid;
		}
	}
	if (bounded && n >= 2) {
		sw->max_val = n - 1;
		return sw;
	}
invalid:
	rz_analysis_switch_op_free(sw);
	return NULL;
}
