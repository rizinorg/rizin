// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file a64_assembler.c
 * \brief Encoder of A64 (AArch64) instructions.
 *
 * The syntax is the one printed by the disassembler: `#` before the
 * immediates is optional, the registers can be named fp (x29) and lr (x30)
 * and the aliases (mov, cmp, lsl, ubfx, cset, ...) are accepted. Like GNU as,
 * a load or store whose offset cannot be scaled uses the unscaled form (ldur)
 * and an immediate that does not fit the operation uses the opposite one
 * (i.e. `add x0, x0, -1` is `sub x0, x0, 1`).
 */

#include <rz_util.h>
#include "arm_assembler.h"
#include "a64_sysregs.h"

#define A64_MAX_ARGS 8
#define A64_SF       (1u << 31) ///< 64 bit operation

typedef enum {
	A64_ADDSUB, ///< add, adds, sub, subs
	A64_CMP, ///< cmp, cmn
	A64_NEG, ///< neg, negs
	A64_LOGIC, ///< and, orr, eor, ands, bic, orn, eon, bics
	A64_TST, ///< tst
	A64_MVN, ///< mvn
	A64_MOV, ///< mov
	A64_MOVW, ///< movz, movn, movk
	A64_BFM, ///< sbfm, bfm, ubfm
	A64_BFX, ///< sbfx, ubfx, bfxil: Rd, Rn, \#lsb, \#width
	A64_BFIZ, ///< sbfiz, ubfiz, bfi: Rd, Rn, \#lsb, \#width
	A64_BFC, ///< bfc: Rd, \#lsb, \#width
	A64_SHIFT, ///< lsl, lsr, asr, ror: by register or immediate
	A64_EXTEND, ///< sxtb, sxth, sxtw, uxtb, uxth
	A64_EXTR, ///< extr
	A64_DP1, ///< rbit, rev16, rev32, rev, clz, cls
	A64_DP2, ///< udiv, sdiv, lslv, lsrv, asrv, rorv
	A64_DP3, ///< madd, msub: Rd, Rn, Rm, Ra
	A64_DP3L, ///< smaddl, smsubl, umaddl, umsubl: Xd, Wn, Wm, Xa
	A64_MULH, ///< smulh, umulh
	A64_MUL, ///< mul, mneg
	A64_MULL, ///< smull, smnegl, umull, umnegl
	A64_ADC, ///< adc, adcs, sbc, sbcs
	A64_NGC, ///< ngc, ngcs
	A64_CSEL, ///< csel, csinc, csinv, csneg
	A64_CINC, ///< cinc, cinv, cneg
	A64_CSET, ///< cset, csetm
	A64_CCMP, ///< ccmp, ccmn
	A64_B, ///< b, bl
	A64_BCOND, ///< b.cond
	A64_CBZ, ///< cbz, cbnz
	A64_TBZ, ///< tbz, tbnz
	A64_BR, ///< br, blr
	A64_RET, ///< ret
	A64_ADR, ///< adr
	A64_ADRP, ///< adrp
	A64_LDST, ///< ldr, str and the byte, halfword and signed variants
	A64_LDUR, ///< ldur, stur and variants: unscaled offset only
	A64_LDTR, ///< ldtr, sttr and variants: unprivileged
	A64_LDP, ///< ldp, stp, ldpsw, ldnp, stnp
	A64_LDXR, ///< ldxr, ldaxr, ldar, stlr: Rt, [Xn]
	A64_STXR, ///< stxr, stlxr: Ws, Rt, [Xn]
	A64_LDXP, ///< ldxp, ldaxp: Rt, Rt2, [Xn]
	A64_STXP, ///< stxp, stlxp: Ws, Rt, Rt2, [Xn]
	A64_EXC, ///< svc, hvc, smc, brk, hlt: \#imm16
	A64_HINT, ///< nop, yield, wfe, wfi, sev, sevl, hint
	A64_BTI, ///< bti
	A64_BARRIER, ///< dmb, dsb, isb, clrex
	A64_MRS, ///< mrs
	A64_MSR, ///< msr
	A64_ADDG, ///< addg, subg
	A64_SUBP, ///< subp, subps
	A64_CMPP, ///< cmpp: subps xzr, Xn|SP, Xm|SP
	A64_IRG, ///< irg
	A64_GMI, ///< gmi
	A64_LDG, ///< ldg
	A64_STG, ///< stg, stzg, st2g, stz2g
	A64_TAGM, ///< ldgm, stgm, stzgm
	A64_STGP, ///< stgp
} A64Kind;

#define G_W    (1u << 0) ///< the transfer register is a W register
#define G_X    (1u << 1) ///< the transfer register is a X register
#define G_SIGN (1u << 2) ///< signed load: opc is 10 for X and 11 for W
#define G_LOAD (1u << 3) ///< load (pairs and tags)
#define G_SIZE (1u << 4) ///< the size comes from the transfer register (W or X)
#define G_N    (1u << 5) ///< logical: negates the second operand (bic, orn, eon, bics)

typedef struct {
	const char *name;
	A64Kind kind;
	ut32 code;
	ut32 flags;
} A64Op;

static const A64Op a64_ops[] = {
	{ "add", A64_ADDSUB, 0x00000000, 0 },
	{ "adds", A64_ADDSUB, 0x20000000, 0 },
	{ "sub", A64_ADDSUB, 0x40000000, 0 },
	{ "subs", A64_ADDSUB, 0x60000000, 0 },
	{ "cmn", A64_CMP, 0x20000000, 0 },
	{ "cmp", A64_CMP, 0x60000000, 0 },
	{ "neg", A64_NEG, 0x40000000, 0 },
	{ "negs", A64_NEG, 0x60000000, 0 },
	{ "and", A64_LOGIC, 0x00000000, 0 },
	{ "bic", A64_LOGIC, 0x00000000, G_N },
	{ "orr", A64_LOGIC, 0x20000000, 0 },
	{ "orn", A64_LOGIC, 0x20000000, G_N },
	{ "eor", A64_LOGIC, 0x40000000, 0 },
	{ "eon", A64_LOGIC, 0x40000000, G_N },
	{ "ands", A64_LOGIC, 0x60000000, 0 },
	{ "bics", A64_LOGIC, 0x60000000, G_N },
	{ "tst", A64_TST, 0x60000000, 0 },
	{ "mvn", A64_MVN, 0x20000000, G_N },
	{ "mov", A64_MOV, 0, 0 },
	{ "movn", A64_MOVW, 0x12800000, 0 },
	{ "movz", A64_MOVW, 0x52800000, 0 },
	{ "movk", A64_MOVW, 0x72800000, 0 },
	{ "sbfm", A64_BFM, 0x13000000, 0 },
	{ "bfm", A64_BFM, 0x33000000, 0 },
	{ "ubfm", A64_BFM, 0x53000000, 0 },
	{ "sbfx", A64_BFX, 0x13000000, 0 },
	{ "bfxil", A64_BFX, 0x33000000, 0 },
	{ "ubfx", A64_BFX, 0x53000000, 0 },
	{ "sbfiz", A64_BFIZ, 0x13000000, 0 },
	{ "bfi", A64_BFIZ, 0x33000000, 0 },
	{ "ubfiz", A64_BFIZ, 0x53000000, 0 },
	{ "bfc", A64_BFC, 0x33000000, 0 },
	{ "lsl", A64_SHIFT, 0x1ac02000, 0 },
	{ "lsr", A64_SHIFT, 0x1ac02400, 0 },
	{ "asr", A64_SHIFT, 0x1ac02800, 0 },
	{ "ror", A64_SHIFT, 0x1ac02c00, 0 },
	{ "sxtb", A64_EXTEND, 0x13001c00, 0 },
	{ "sxth", A64_EXTEND, 0x13003c00, 0 },
	{ "sxtw", A64_EXTEND, 0x13007c00, G_X },
	{ "uxtb", A64_EXTEND, 0x53001c00, G_W },
	{ "uxth", A64_EXTEND, 0x53003c00, G_W },
	{ "extr", A64_EXTR, 0x13800000, 0 },
	{ "rbit", A64_DP1, 0x5ac00000, 0 },
	{ "rev16", A64_DP1, 0x5ac00400, 0 },
	{ "rev32", A64_DP1, 0x5ac00800, G_X },
	{ "rev", A64_DP1, 0x5ac00800, G_SIZE },
	{ "clz", A64_DP1, 0x5ac01000, 0 },
	{ "cls", A64_DP1, 0x5ac01400, 0 },
	{ "udiv", A64_DP2, 0x1ac00800, 0 },
	{ "sdiv", A64_DP2, 0x1ac00c00, 0 },
	{ "lslv", A64_DP2, 0x1ac02000, 0 },
	{ "lsrv", A64_DP2, 0x1ac02400, 0 },
	{ "asrv", A64_DP2, 0x1ac02800, 0 },
	{ "rorv", A64_DP2, 0x1ac02c00, 0 },
	{ "madd", A64_DP3, 0x1b000000, 0 },
	{ "msub", A64_DP3, 0x1b008000, 0 },
	{ "mul", A64_MUL, 0x1b007c00, 0 },
	{ "mneg", A64_MUL, 0x1b00fc00, 0 },
	{ "smaddl", A64_DP3L, 0x9b200000, 0 },
	{ "smsubl", A64_DP3L, 0x9b208000, 0 },
	{ "umaddl", A64_DP3L, 0x9ba00000, 0 },
	{ "umsubl", A64_DP3L, 0x9ba08000, 0 },
	{ "smull", A64_MULL, 0x9b207c00, 0 },
	{ "smnegl", A64_MULL, 0x9b20fc00, 0 },
	{ "umull", A64_MULL, 0x9ba07c00, 0 },
	{ "umnegl", A64_MULL, 0x9ba0fc00, 0 },
	{ "smulh", A64_MULH, 0x9b407c00, 0 },
	{ "umulh", A64_MULH, 0x9bc07c00, 0 },
	{ "adc", A64_ADC, 0x1a000000, 0 },
	{ "adcs", A64_ADC, 0x3a000000, 0 },
	{ "sbc", A64_ADC, 0x5a000000, 0 },
	{ "sbcs", A64_ADC, 0x7a000000, 0 },
	{ "ngc", A64_NGC, 0x5a000000, 0 },
	{ "ngcs", A64_NGC, 0x7a000000, 0 },
	{ "csel", A64_CSEL, 0x1a800000, 0 },
	{ "csinc", A64_CSEL, 0x1a800400, 0 },
	{ "csinv", A64_CSEL, 0x5a800000, 0 },
	{ "csneg", A64_CSEL, 0x5a800400, 0 },
	{ "cinc", A64_CINC, 0x1a800400, 0 },
	{ "cinv", A64_CINC, 0x5a800000, 0 },
	{ "cneg", A64_CINC, 0x5a800400, 0 },
	{ "cset", A64_CSET, 0x1a800400, 0 },
	{ "csetm", A64_CSET, 0x5a800000, 0 },
	{ "ccmn", A64_CCMP, 0x3a400000, 0 },
	{ "ccmp", A64_CCMP, 0x7a400000, 0 },
	{ "b", A64_B, 0x14000000, 0 },
	{ "bl", A64_B, 0x94000000, 0 },
	{ "cbz", A64_CBZ, 0x34000000, 0 },
	{ "cbnz", A64_CBZ, 0x35000000, 0 },
	{ "tbz", A64_TBZ, 0x36000000, 0 },
	{ "tbnz", A64_TBZ, 0x37000000, 0 },
	{ "br", A64_BR, 0xd61f0000, 0 },
	{ "blr", A64_BR, 0xd63f0000, 0 },
	{ "ret", A64_RET, 0xd65f0000, 0 },
	{ "adr", A64_ADR, 0x10000000, 0 },
	{ "adrp", A64_ADRP, 0x90000000, 0 },
	// loads and stores: size << 30 | opc << 22
	{ "strb", A64_LDST, 0x00000000, G_W },
	{ "ldrb", A64_LDST, 0x00400000, G_W },
	{ "ldrsb", A64_LDST, 0x00000000, G_SIGN },
	{ "strh", A64_LDST, 0x40000000, G_W },
	{ "ldrh", A64_LDST, 0x40400000, G_W },
	{ "ldrsh", A64_LDST, 0x40000000, G_SIGN },
	{ "str", A64_LDST, 0x00000000, G_SIZE },
	{ "ldr", A64_LDST, 0x00400000, G_SIZE },
	{ "ldrsw", A64_LDST, 0x80800000, G_X },
	{ "sturb", A64_LDUR, 0x00000000, G_W },
	{ "ldurb", A64_LDUR, 0x00400000, G_W },
	{ "ldursb", A64_LDUR, 0x00000000, G_SIGN },
	{ "sturh", A64_LDUR, 0x40000000, G_W },
	{ "ldurh", A64_LDUR, 0x40400000, G_W },
	{ "ldursh", A64_LDUR, 0x40000000, G_SIGN },
	{ "stur", A64_LDUR, 0x00000000, G_SIZE },
	{ "ldur", A64_LDUR, 0x00400000, G_SIZE },
	{ "ldursw", A64_LDUR, 0x80800000, G_X },
	{ "sttrb", A64_LDTR, 0x00000000, G_W },
	{ "ldtrb", A64_LDTR, 0x00400000, G_W },
	{ "ldtrsb", A64_LDTR, 0x00000000, G_SIGN },
	{ "sttrh", A64_LDTR, 0x40000000, G_W },
	{ "ldtrh", A64_LDTR, 0x40400000, G_W },
	{ "ldtrsh", A64_LDTR, 0x40000000, G_SIGN },
	{ "sttr", A64_LDTR, 0x00000000, G_SIZE },
	{ "ldtr", A64_LDTR, 0x00400000, G_SIZE },
	{ "ldtrsw", A64_LDTR, 0x80800000, G_X },
	// pairs: opc << 30 | L, the type (offset, pre, post) is added
	{ "stp", A64_LDP, 0x00000000, G_SIZE },
	{ "ldp", A64_LDP, 0x00400000, G_SIZE | G_LOAD },
	{ "ldpsw", A64_LDP, 0x40400000, G_X | G_LOAD },
	{ "stnp", A64_LDP, 0x00000001, G_SIZE },
	{ "ldnp", A64_LDP, 0x00400001, G_SIZE | G_LOAD },
	// exclusive, acquire and release
	{ "ldxrb", A64_LDXR, 0x085f7c00, G_W },
	{ "ldxrh", A64_LDXR, 0x485f7c00, G_W },
	{ "ldxr", A64_LDXR, 0x085f7c00, G_SIZE },
	{ "ldaxrb", A64_LDXR, 0x085ffc00, G_W },
	{ "ldaxrh", A64_LDXR, 0x485ffc00, G_W },
	{ "ldaxr", A64_LDXR, 0x085ffc00, G_SIZE },
	{ "ldarb", A64_LDXR, 0x08dffc00, G_W },
	{ "ldarh", A64_LDXR, 0x48dffc00, G_W },
	{ "ldar", A64_LDXR, 0x08dffc00, G_SIZE },
	{ "stlrb", A64_LDXR, 0x089ffc00, G_W },
	{ "stlrh", A64_LDXR, 0x489ffc00, G_W },
	{ "stlr", A64_LDXR, 0x089ffc00, G_SIZE },
	{ "stxrb", A64_STXR, 0x08007c00, G_W },
	{ "stxrh", A64_STXR, 0x48007c00, G_W },
	{ "stxr", A64_STXR, 0x08007c00, G_SIZE },
	{ "stlxrb", A64_STXR, 0x0800fc00, G_W },
	{ "stlxrh", A64_STXR, 0x4800fc00, G_W },
	{ "stlxr", A64_STXR, 0x0800fc00, G_SIZE },
	{ "ldxp", A64_LDXP, 0x887f0000, 0 },
	{ "ldaxp", A64_LDXP, 0x887f8000, 0 },
	{ "stxp", A64_STXP, 0x88200000, 0 },
	{ "stlxp", A64_STXP, 0x88208000, 0 },
	// system
	{ "svc", A64_EXC, 0xd4000001, 0 },
	{ "hvc", A64_EXC, 0xd4000002, 0 },
	{ "smc", A64_EXC, 0xd4000003, 0 },
	{ "brk", A64_EXC, 0xd4200000, 0 },
	{ "hlt", A64_EXC, 0xd4400000, 0 },
	{ "nop", A64_HINT, 0xd503201f, 0 },
	{ "yield", A64_HINT, 0xd503203f, 0 },
	{ "wfe", A64_HINT, 0xd503205f, 0 },
	{ "wfi", A64_HINT, 0xd503207f, 0 },
	{ "sev", A64_HINT, 0xd503209f, 0 },
	{ "sevl", A64_HINT, 0xd50320bf, 0 },
	{ "hint", A64_HINT, 0xd503201f, G_SIZE },
	{ "bti", A64_BTI, 0xd503241f, 0 },
	{ "clrex", A64_BARRIER, 0xd503305f, 0 },
	{ "dsb", A64_BARRIER, 0xd503309f, 0 },
	{ "dmb", A64_BARRIER, 0xd50330bf, 0 },
	{ "isb", A64_BARRIER, 0xd50330df, 0 },
	{ "mrs", A64_MRS, 0xd5200000, 0 },
	{ "msr", A64_MSR, 0xd5000000, 0 },
	// memory tagging
	{ "addg", A64_ADDG, 0x91800000, 0 },
	{ "subg", A64_ADDG, 0xd1800000, 0 },
	{ "subp", A64_SUBP, 0x9ac00000, 0 },
	{ "subps", A64_SUBP, 0xbac00000, 0 },
	{ "cmpp", A64_CMPP, 0xbac0001f, 0 },
	{ "irg", A64_IRG, 0x9ac01000, 0 },
	{ "gmi", A64_GMI, 0x9ac01400, 0 },
	{ "ldg", A64_LDG, 0xd9600000, 0 },
	{ "stg", A64_STG, 0xd9200000, 0 },
	{ "stzg", A64_STG, 0xd9600000, 0 },
	{ "st2g", A64_STG, 0xd9a00000, 0 },
	{ "stz2g", A64_STG, 0xd9e00000, 0 },
	{ "ldgm", A64_TAGM, 0xd9e00000, 0 },
	{ "stgm", A64_TAGM, 0xd9a00000, 0 },
	{ "stzgm", A64_TAGM, 0xd9200000, 0 },
	{ "stgp", A64_STGP, 0x68000000, 0 },
};

typedef enum {
	A64_REG_GPR, ///< x0-x30, w0-w30
	A64_REG_ZR, ///< xzr, wzr
	A64_REG_SP, ///< sp, wsp
} A64RegType;

typedef struct {
	A64RegType type;
	ut32 num; ///< the number in the encoding (31 for sp and zr)
	bool x; ///< 64 bit register
} A64Reg;

typedef enum {
	A64_MEM_OFFSET, ///< [Xn, \#imm]
	A64_MEM_PRE, ///< [Xn, \#imm]!
	A64_MEM_POST, ///< [Xn], \#imm
	A64_MEM_REG, ///< [Xn, Rm{, extend}]
	A64_MEM_LITERAL, ///< address, relative to pc
} A64MemMode;

typedef struct {
	A64MemMode mode;
	ut32 rn; ///< the base register (31 for sp)
	st64 imm; ///< the offset
	A64Reg rm; ///< the offset register
	ut32 option; ///< the extend of the offset register (2 uxtw, 3 lsl, 6 sxtw, 7 sxtx)
	st64 amount; ///< the shift of the offset register, -1 when missing
	ut64 target; ///< the address of a literal
} A64Mem;

typedef struct {
	const A64Op *op;
	ut32 code; ///< the encoding being built
	ut64 pc; ///< the address of the instruction
	char *argv[A64_MAX_ARGS]; ///< the operands
	int argc; ///< the number of operands
} A64Insn;

/**
 * \brief Parses the general purpose register \p s.
 *
 * \param s The register, i.e. `x3`, `w4`, `sp`, `wzr`, `fp` or `lr`
 * \param r Where to store the register
 * \return false when \p s is not a register.
 */
static bool a64_reg(RZ_NULLABLE const char *s, RZ_NONNULL RZ_OUT A64Reg *r) {
	if (!s) {
		return false;
	}
	if (!strcmp(s, "sp") || !strcmp(s, "wsp")) {
		*r = (A64Reg){ A64_REG_SP, 31, s[0] == 's' };
		return true;
	} else if (!strcmp(s, "xzr") || !strcmp(s, "wzr")) {
		*r = (A64Reg){ A64_REG_ZR, 31, s[0] == 'x' };
		return true;
	} else if (!strcmp(s, "fp") || !strcmp(s, "lr")) {
		*r = (A64Reg){ A64_REG_GPR, s[0] == 'f' ? 29 : 30, true };
		return true;
	} else if ((s[0] != 'x' && s[0] != 'w') || !isdigit((ut8)s[1])) {
		return false;
	}
	char *end = NULL;
	long n = strtol(s + 1, &end, 10);
	if (*end || n > 30) {
		return false;
	}
	*r = (A64Reg){ A64_REG_GPR, (ut32)n, s[0] == 'x' };
	return true;
}

/**
 * \brief Parses the register \p s, that must be a general purpose register,
 * the zero register (\p zr) or the stack pointer (\p sp).
 *
 * \return false when \p s is not a register accepted in the position.
 */
static bool a64_reg_in(RZ_NULLABLE const char *s, bool zr, bool sp, RZ_NONNULL RZ_OUT A64Reg *r) {
	if (!a64_reg(s, r)) {
		return false;
	}
	return r->type == A64_REG_GPR || (r->type == A64_REG_ZR && zr) || (r->type == A64_REG_SP && sp);
}

/**
 * \brief Parses the integer \p s, with an optional sign, as a 64 bit value.
 *
 * \return false when \p s is not a number.
 */
static bool a64_num(RZ_NULLABLE const char *s, RZ_NONNULL RZ_OUT st64 *out) {
	if (!s) {
		return false;
	}
	bool neg = *s == '-';
	if (*s == '-' || *s == '+') {
		s++;
	}
	if (!isdigit((ut8)*s)) {
		return false;
	}
	char *end = NULL;
	errno = 0;
	ut64 value = strtoull(s, &end, 0);
	if (*end || errno) {
		return false;
	}
	*out = neg ? -(st64)value : (st64)value;
	return true;
}

/**
 * \brief Parses the integer \p s and checks that it is between \p min and \p max.
 */
static bool a64_num_range(RZ_NULLABLE const char *s, st64 min, st64 max, RZ_NONNULL RZ_OUT st64 *out) {
	return a64_num(s, out) && *out >= min && *out <= max;
}

/**
 * \brief Returns the number of the condition \p s (i.e. 0 for `eq`), or -1.
 */
static int a64_cond(RZ_NULLABLE const char *s) {
	static const char *conds[] = {
		"eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
		"hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
	};
	if (!s) {
		return -1;
	}
	for (int i = 0; i < RZ_ARRAY_SIZE(conds); i++) {
		if (!strcmp(s, conds[i])) {
			return i;
		}
	}
	if (!strcmp(s, "cs")) {
		return 2;
	} else if (!strcmp(s, "cc")) {
		return 3;
	}
	return -1;
}

/**
 * \brief Splits \p s at the commas outside of brackets.
 *
 * \param s    The operands, changed in place
 * \param argv Where to store the operands, trimmed
 * \return The number of operands, or -1 when there are too many or one is empty.
 */
static int a64_split(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT char **argv) {
	int argc = 0, depth = 0;
	s = (char *)rz_str_trim_head_ro(s);
	if (!*s) {
		return 0;
	}
	argv[argc++] = s;
	for (; *s; s++) {
		if (*s == '[' || *s == '{') {
			depth++;
		} else if (*s == ']' || *s == '}') {
			depth--;
		} else if (*s == ',' && !depth) {
			if (argc == A64_MAX_ARGS) {
				return -1;
			}
			*s = '\0';
			argv[argc++] = s + 1;
		}
	}
	for (int i = 0; i < argc; i++) {
		argv[i] = (char *)rz_str_trim_head_ro(argv[i]);
		rz_str_trim_tail(argv[i]);
		if (!*argv[i]) {
			return -1;
		}
	}
	return argc;
}

/**
 * \brief Parses an operand made of a keyword and an optional amount (i.e. `lsl 12` or `uxtw`).
 *
 * \param s       The operand
 * \param names   The accepted keywords
 * \param n_names The number of keywords
 * \param amount  Where to store the amount, -1 when missing
 * \return The index of the keyword, or -1.
 */
static int a64_keyword(RZ_NULLABLE const char *s, RZ_NONNULL const char **names, int n_names, RZ_NONNULL RZ_OUT st64 *amount) {
	*amount = -1;
	if (!s) {
		return -1;
	}
	for (int i = 0; i < n_names; i++) {
		size_t len = strlen(names[i]);
		if (!names[i][0] || strncmp(s, names[i], len)) {
			continue;
		}
		if (!s[len]) {
			return i;
		} else if (IS_WHITECHAR(s[len]) && a64_num(rz_str_trim_head_ro(s + len), amount) && *amount >= 0) {
			return i;
		}
	}
	return -1;
}

static const char *a64_shifts[] = { "lsl", "lsr", "asr", "ror" };
static const char *a64_extends[] = { "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx" };

static bool a64_is_shifted_mask(ut64 x) {
	if (!x) {
		return false;
	}
	ut64 filled = (x - 1) | x;
	return !((filled + 1) & filled);
}

static ut32 a64_ctz(ut64 x) {
	ut32 n = 0;
	while (n < 64 && !(x & (1ull << n))) {
		n++;
	}
	return n;
}

static ut32 a64_cto(ut64 x) {
	return a64_ctz(~x);
}

static ut32 a64_clo(ut64 x) {
	ut32 n = 0;
	while (n < 64 && (x & (1ull << (63 - n)))) {
		n++;
	}
	return n;
}

/**
 * \brief Encodes \p imm as the bitmask immediate of the logical instructions.
 *
 * \param imm   The value
 * \param is64  The operation is on 64 bits
 * \param enc   Where to store N (bit 22), immr (21:16) and imms (15:10)
 * \return false when the value cannot be encoded.
 */
static bool a64_bitmask(ut64 imm, bool is64, RZ_NONNULL RZ_OUT ut32 *enc) {
	if (!is64) {
		imm &= UT32_MAX;
		imm |= imm << 32;
	}
	if (!imm || imm == UT64_MAX) {
		return false;
	}
	// the smallest element that is repeated
	ut32 size = 64;
	do {
		size /= 2;
		ut64 mask = (1ull << size) - 1;
		if ((imm & mask) != ((imm >> size) & mask)) {
			size *= 2;
			break;
		}
	} while (size > 2);
	ut64 mask = UT64_MAX >> (64 - size);
	imm &= mask;
	ut32 rotation, ones;
	if (a64_is_shifted_mask(imm)) {
		rotation = a64_ctz(imm);
		ones = a64_cto(imm >> rotation);
	} else {
		imm |= ~mask;
		if (!a64_is_shifted_mask(~imm)) {
			return false;
		}
		ut32 leading = a64_clo(imm);
		rotation = 64 - leading;
		ones = leading + a64_cto(imm) - (64 - size);
	}
	ut32 immr = (size - rotation) & (size - 1);
	ut32 nimms = (~(size - 1) << 1) | (ones - 1);
	ut32 n = ((nimms >> 6) & 1) ^ 1;
	*enc = n << 22 | immr << 16 | (nimms & 0x3f) << 10;
	return true;
}

/**
 * \brief Parses the address of a load or store, starting at the argument \p first.
 *
 * \param in    The instruction
 * \param first The index of the address
 * \param m     Where to store the address
 * \return false when the address is not valid.
 */
static bool a64_mem(RZ_NONNULL A64Insn *in, int first, RZ_NONNULL RZ_OUT A64Mem *m) {
	memset(m, 0, sizeof(*m));
	m->amount = -1;
	if (first >= in->argc) {
		return false;
	}
	char *s = in->argv[first];
	int post = in->argc - first - 1;
	if (*s != '[') {
		st64 target;
		if (post || !a64_num(s, &target)) {
			return false;
		}
		m->mode = A64_MEM_LITERAL;
		m->target = (ut64)target;
		return true;
	}
	size_t len = strlen(s);
	bool bang = s[len - 1] == '!';
	if (bang) {
		s[--len] = '\0';
		rz_str_trim_tail(s);
		len = strlen(s);
	}
	if (len < 3 || s[len - 1] != ']') {
		return false;
	}
	s[len - 1] = '\0';
	char *argv[A64_MAX_ARGS];
	int argc = a64_split(s + 1, argv);
	A64Reg rn;
	if (argc < 1 || argc > 3 || !a64_reg_in(argv[0], false, true, &rn) || !rn.x) {
		return false;
	}
	m->rn = rn.num;
	if (argc == 1) {
		if (post) {
			if (bang || post != 1 || !a64_num(in->argv[first + 1], &m->imm)) {
				return false;
			}
			m->mode = A64_MEM_POST;
			return true;
		}
		m->mode = bang ? A64_MEM_PRE : A64_MEM_OFFSET;
		return true;
	}
	if (post) {
		return false;
	}
	if (a64_num(argv[1], &m->imm)) {
		m->mode = bang ? A64_MEM_PRE : A64_MEM_OFFSET;
		return argc == 2;
	}
	if (bang || !a64_reg_in(argv[1], true, false, &m->rm)) {
		return false;
	}
	m->mode = A64_MEM_REG;
	m->option = 3;
	if (argc == 3) {
		static const char *extends[] = { "", "", "uxtw", "lsl", "", "", "sxtw", "sxtx" };
		int option = a64_keyword(argv[2], extends, RZ_ARRAY_SIZE(extends), &m->amount);
		if (option < 0 || (option == 3 && m->amount < 0)) {
			return false;
		}
		m->option = (ut32)option;
	}
	// uxtw and sxtw take a W register, lsl and sxtx a X register
	return m->rm.x == ((m->option & 1) == 1);
}

/**
 * \brief Encodes a branch offset to \p target_s of \p bits bits, in instructions, at \p shift.
 *
 * \return false when the target is not valid, not aligned or out of range.
 */
static bool a64_branch(RZ_NONNULL A64Insn *in, RZ_NULLABLE const char *target_s, ut32 bits, ut32 shift) {
	st64 target;
	if (!a64_num(target_s, &target)) {
		return false;
	}
	st64 offset = (st64)((ut64)target - in->pc);
	if (offset & 3) {
		RZ_LOG_ERROR("assembler: arm64: the branch target 0x%" PFMT64x " is not aligned\n", (ut64)target);
		return false;
	}
	offset >>= 2;
	if (offset < -(1ll << (bits - 1)) || offset >= (1ll << (bits - 1))) {
		RZ_LOG_ERROR("assembler: arm64: the branch target 0x%" PFMT64x " is out of range\n", (ut64)target);
		return false;
	}
	in->code |= ((ut32)offset & ((1u << bits) - 1)) << shift;
	return true;
}

/**
 * \brief Encodes the add/sub with immediate \p value, switching between add
 * and sub for negative values and shifting by 12 when needed.
 *
 * \param code  The encoding with sf, op and S, changed in place
 * \param value The immediate
 * \param shift The explicit `lsl 12` (12) or 0
 * \return false when the value cannot be encoded.
 */
static bool a64_addsub_imm(RZ_NONNULL RZ_INOUT ut32 *code, st64 value, st64 shift) {
	if (value < 0 && !shift) {
		*code ^= 1u << 30;
		value = -value;
	}
	if (shift == 12) {
		if (value > 0xfff) {
			return false;
		}
		*code |= 1u << 22;
	} else if (shift > 0) {
		return false;
	} else if (value > 0xfff) {
		if (value & 0xfff || value > 0xfff000) {
			return false;
		}
		*code |= 1u << 22;
		value >>= 12;
	}
	*code |= 0x11000000 | (ut32)value << 10;
	return true;
}

/**
 * \brief Encodes the second operand of add, sub and their aliases, from the
 * argument \p first: immediate, shifted register or extended register.
 *
 * Register 31 is the stack pointer in the immediate and extended forms (for
 * Rd, only without flags) and the zero register in the shifted form: the
 * registers decide which forms are possible.
 *
 * \param in     The instruction, in->code holds sf, op and S
 * \param first  The index of the operand
 * \param rd     The destination
 * \param rn     The first source
 * \return false when the operand is not valid.
 */
static bool a64_addsub_operand(RZ_NONNULL A64Insn *in, int first, A64Reg rd, A64Reg rn) {
	const bool is64 = in->code & A64_SF;
	const bool flags = in->code & (1u << 29);
	const bool rd_sp = rd.type == A64_REG_SP, rn_sp = rn.type == A64_REG_SP;
	// the immediate and extended forms: Rn can be sp, Rd sp without flags or zr with flags
	const bool sp_forms = rn.type != A64_REG_ZR && (flags ? !rd_sp : rd.type != A64_REG_ZR);
	int count = in->argc - first;
	A64Reg rm;
	st64 value, amount = 0;
	if (count < 1 || count > 2 || rd.x != is64 || rn.x != is64) {
		return false;
	}
	in->code |= rn.num << 5 | rd.num;
	if (a64_num(in->argv[first], &value)) {
		if (!sp_forms) {
			return false;
		}
		if (count == 2 && a64_keyword(in->argv[first + 1], a64_shifts, 1, &amount) != 0) {
			return false;
		}
		return a64_addsub_imm(&in->code, value, count == 2 ? amount : 0);
	}
	if (!a64_reg_in(in->argv[first], true, false, &rm)) {
		return false;
	}
	int option = -1;
	if (count == 2) {
		option = a64_keyword(in->argv[first + 1], a64_extends, RZ_ARRAY_SIZE(a64_extends), &amount);
	}
	if (option < 0 && (rd_sp || rn_sp)) {
		// with the stack pointer, `lsl` is the extend uxtx (uxtw on 32 bits)
		if (count == 2 && a64_keyword(in->argv[first + 1], a64_shifts, 1, &amount) != 0) {
			return false;
		}
		option = is64 ? 3 : 2;
	}
	if (option >= 0) {
		if (amount < 0) {
			amount = 0;
		}
		if (!sp_forms) {
			return false;
		}
		// the register is X only for uxtx and sxtx on 64 bits
		bool x = is64 && (option & 3) == 3;
		if (amount > 4 || rm.x != x) {
			return false;
		}
		in->code |= 0x0b200000 | rm.num << 16 | (ut32)option << 13 | (ut32)amount << 10;
		return true;
	}
	if (rd_sp || rn_sp || rm.x != is64) {
		return false;
	}
	int shift = 0;
	if (count == 2) {
		shift = a64_keyword(in->argv[first + 1], a64_shifts, 3, &amount);
		if (shift < 0 || amount < 0 || amount > (is64 ? 63 : 31)) {
			return false;
		}
	}
	in->code |= 0x0b000000 | (ut32)shift << 22 | rm.num << 16 | (ut32)amount << 10;
	return true;
}

/**
 * \brief Encodes the second operand of the logical instructions, from the
 * argument \p first: bitmask immediate or shifted register.
 *
 * \param in    The instruction, in->code holds sf, opc, Rn and Rd
 * \param first The index of the operand
 * \param neg   The operation negates the operand (bic, orn, eon, bics, mvn)
 * \param rd    The destination: register 31 is the stack pointer with an
 * immediate (without flags) and the zero register otherwise
 * \return false when the operand is not valid.
 */
static bool a64_logic_operand(RZ_NONNULL A64Insn *in, int first, bool neg, A64Reg rd) {
	const bool flags = (in->code >> 29) == 3 || (in->code >> 29) == 7;
	const bool rd_sp = rd.type == A64_REG_SP;
	const bool is64 = in->code & A64_SF;
	int count = in->argc - first;
	A64Reg rm;
	st64 value, amount = 0;
	if (count < 1 || count > 2) {
		return false;
	}
	if (a64_num(in->argv[first], &value)) {
		ut32 enc;
		if (count != 1 || (rd.type == A64_REG_ZR && !flags) || (rd_sp && flags) ||
			!a64_bitmask(neg ? ~(ut64)value : (ut64)value, is64, &enc) || (!is64 && enc & (1u << 22))) {
			return false;
		}
		in->code |= 0x12000000 | enc;
		return true;
	}
	if (rd_sp || !a64_reg_in(in->argv[first], true, false, &rm) || rm.x != is64) {
		return false;
	}
	int shift = 0;
	if (count == 2) {
		shift = a64_keyword(in->argv[first + 1], a64_shifts, RZ_ARRAY_SIZE(a64_shifts), &amount);
		if (shift < 0 || amount < 0 || amount > (is64 ? 63 : 31)) {
			return false;
		}
	}
	in->code |= 0x0a000000 | (ut32)shift << 22 | (neg ? 1u << 21 : 0) | rm.num << 16 | (ut32)amount << 10;
	return true;
}

/**
 * \brief Encodes `mov Rd, \#imm` as movz, movn or orr, the first one that can
 * hold the value, like GNU as.
 *
 * \return false when the value cannot be encoded.
 */
static bool a64_mov_imm(RZ_NONNULL A64Insn *in, A64Reg rd, ut64 value) {
	const ut32 sf = rd.x ? A64_SF : 0;
	const ut32 chunks = rd.x ? 4 : 2;
	if (!rd.x) {
		if (value > UT32_MAX && value < 0xffffffff80000000ull) {
			return false;
		}
		value &= UT32_MAX;
	}
	if (rd.type != A64_REG_SP) {
		for (int movn = 0; movn < 2; movn++) {
			ut64 v = movn ? ~value : value;
			if (!rd.x) {
				v &= UT32_MAX;
			}
			for (ut32 hw = 0; hw < chunks; hw++) {
				if (!(v & ~(0xffffull << (16 * hw)))) {
					in->code = sf | (movn ? 0x12800000 : 0x52800000) | hw << 21 | (ut32)((v >> (16 * hw)) & 0xffff) << 5 | rd.num;
					return true;
				}
			}
		}
	}
	ut32 enc;
	if (!a64_bitmask(value, rd.x, &enc)) {
		return false;
	}
	in->code = sf | 0x32000000 | enc | 31 << 5 | rd.num;
	return true;
}

/**
 * \brief Returns the encoding (op0, op1, CRn, CRm, op2) of the system register
 * \p s, i.e. `sp_el0`, `s3_0_c4_c1_0` or a number, or -1.
 */
static st32 a64_sysreg(RZ_NULLABLE const char *s) {
	if (!s) {
		return -1;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(a64_sysregs); i++) {
		if (!rz_str_casecmp(s, a64_sysregs[i].name)) {
			return a64_sysregs[i].val;
		}
	}
	ut32 op0, op1, crn, crm, op2;
	char tail;
	if (sscanf(s, "s%u_%u_c%u_c%u_%u%c", &op0, &op1, &crn, &crm, &op2, &tail) == 5) {
		if (op0 < 2 || op0 > 3 || op1 > 7 || crn > 15 || crm > 15 || op2 > 7) {
			return -1;
		}
		return (st32)(op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2);
	}
	st64 value;
	if (a64_num_range(s, 0x8000, 0xffff, &value)) {
		return (st32)value;
	}
	return -1;
}

/**
 * \brief Reads the registers of \p in at the bit positions \p shifts; all
 * of the size \p x, general purpose or zero registers.
 *
 * \return false when a register is missing or not valid.
 */
static bool a64_regs(RZ_NONNULL A64Insn *in, int count, bool x, RZ_NONNULL const int *shifts) {
	if (in->argc != count) {
		return false;
	}
	for (int i = 0; i < count; i++) {
		A64Reg r;
		if (!a64_reg_in(in->argv[i], true, false, &r) || r.x != x) {
			return false;
		}
		in->code |= r.num << shifts[i];
	}
	return true;
}

/**
 * \brief Returns the size of the transfer register of a load or store (0 to 3), or -1.
 *
 * \param in The instruction
 * \param rt The transfer register
 */
static int a64_ldst_size(RZ_NONNULL const A64Insn *in, const A64Reg *rt) {
	const ut32 flags = in->op->flags;
	if ((flags & G_W && rt->x) || (flags & G_X && !rt->x)) {
		return -1;
	}
	if (flags & G_SIZE) {
		return rt->x ? 3 : 2;
	}
	return (int)(in->op->code >> 30);
}

/**
 * \brief Encodes a load or store of a single register (ldr, str, ldur, ldtr and variants).
 *
 * \return false when the operands are not valid.
 */
static bool a64_ldst(RZ_NONNULL A64Insn *in) {
	const A64Op *op = in->op;
	A64Reg rt;
	A64Mem m;
	if (in->argc < 2 || !a64_reg_in(in->argv[0], true, false, &rt) || !a64_mem(in, 1, &m)) {
		return false;
	}
	int size = a64_ldst_size(in, &rt);
	if (size < 0) {
		return false;
	}
	ut32 code = (op->code & 0x00c00000) | (ut32)size << 30 | rt.num;
	if (op->flags & G_SIGN) {
		code = (op->code & 0xc0000000) | (rt.x ? 2u : 3u) << 22 | rt.num;
	}
	if (m.mode == A64_MEM_LITERAL) {
		// only ldr and ldrsw
		bool ldr = op->flags & G_SIZE && op->code & 0x00400000;
		if (op->kind != A64_LDST || (!ldr && op->code != 0x80800000)) {
			return false;
		}
		in->code = (op->flags & G_X ? 0x98000000 : (rt.x ? 0x58000000 : 0x18000000)) | rt.num;
		char target[32];
		snprintf(target, sizeof(target), "0x%" PFMT64x, m.target);
		return a64_branch(in, target, 19, 5);
	}
	code |= m.rn << 5;
	if (m.mode == A64_MEM_REG) {
		if (op->kind != A64_LDST || (m.amount >= 0 && m.amount != 0 && m.amount != size) || (size == 0 && m.amount > 0)) {
			return false;
		}
		bool s = m.amount >= 0 && (size == 0 || m.amount == size);
		in->code = 0x38200800 | code | m.rm.num << 16 | m.option << 13 | (s ? 1u << 12 : 0);
		return true;
	}
	ut32 mode;
	switch (m.mode) {
	case A64_MEM_PRE:
		mode = 3;
		break;
	case A64_MEM_POST:
		mode = 1;
		break;
	default:
		if (op->kind == A64_LDTR) {
			mode = 2;
		} else if (op->kind == A64_LDST && m.imm >= 0 && !(m.imm & ((1 << size) - 1)) && (m.imm >> size) < 0x1000) {
			// scaled unsigned offset
			in->code = 0x39000000 | code | (ut32)(m.imm >> size) << 10;
			return true;
		} else {
			mode = 0;
		}
		break;
	}
	if ((op->kind != A64_LDST && m.mode != A64_MEM_OFFSET) || m.imm < -256 || m.imm > 255) {
		return false;
	}
	in->code = 0x38000000 | code | ((ut32)m.imm & 0x1ff) << 12 | mode << 10;
	return true;
}

/**
 * \brief Encodes a load or store of a pair of registers (ldp, stp, ldpsw, ldnp, stnp).
 *
 * \return false when the operands are not valid.
 */
static bool a64_ldp(RZ_NONNULL A64Insn *in) {
	const A64Op *op = in->op;
	A64Reg rt, rt2;
	A64Mem m;
	if (in->argc < 3 || !a64_reg_in(in->argv[0], true, false, &rt) || !a64_reg_in(in->argv[1], true, false, &rt2) ||
		rt.x != rt2.x || !a64_mem(in, 2, &m)) {
		return false;
	}
	if ((op->flags & G_X && !rt.x)) {
		return false;
	}
	bool nontemporal = op->code & 1;
	ut32 type;
	switch (m.mode) {
	case A64_MEM_OFFSET:
		type = nontemporal ? 0 : 2;
		break;
	case A64_MEM_PRE:
		type = 3;
		break;
	case A64_MEM_POST:
		type = 1;
		break;
	default:
		return false;
	}
	if (nontemporal && type) {
		return false;
	}
	ut32 opc = op->flags & G_X ? 1 : (rt.x ? 2 : 0);
	int scale = op->flags & G_X ? 2 : (rt.x ? 3 : 2);
	if (m.imm & ((1 << scale) - 1) || (m.imm >> scale) < -64 || (m.imm >> scale) > 63) {
		return false;
	}
	in->code = opc << 30 | 0x28000000 | type << 23 | (op->code & 0x00400000) | ((ut32)(m.imm >> scale) & 0x7f) << 15 |
		rt2.num << 10 | m.rn << 5 | rt.num;
	return true;
}

/**
 * \brief Checks that the argument \p first of \p in is an address without offset: `[Xn]` or `[Xn, 0]`.
 *
 * \return The base register, or -1.
 */
static int a64_base_only(RZ_NONNULL A64Insn *in, int first) {
	A64Mem m;
	if (in->argc != first + 1 || !a64_mem(in, first, &m) || m.mode != A64_MEM_OFFSET || m.imm) {
		return -1;
	}
	return (int)m.rn;
}

/**
 * \brief Encodes the bitfield move \p in with \p immr and \p imms.
 *
 * \param in   The instruction, in->code holds the operation
 * \param rd   The destination
 * \param rn   The source
 * \param immr The rotation
 * \param imms The last bit
 */
static void a64_bfm_encode(RZ_NONNULL A64Insn *in, A64Reg rd, A64Reg rn, ut32 immr, ut32 imms) {
	in->code |= (rd.x ? A64_SF | 1u << 22 : 0) | immr << 16 | imms << 10 | rn.num << 5 | rd.num;
}

/**
 * \brief Encodes the operands of \p in.
 *
 * \return false when the operands are not valid for the operation.
 */
static bool a64_encode(RZ_NONNULL A64Insn *in) {
	const A64Op *op = in->op;
	char **argv = in->argv;
	const int argc = in->argc;
	A64Reg rd, rn, rm, ra;
	st64 a, b;
	int cond;

	in->code = op->code;
	switch (op->kind) {
	case A64_ADDSUB:
		if (argc < 3 || !a64_reg(argv[0], &rd) || !a64_reg(argv[1], &rn)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		return a64_addsub_operand(in, 2, rd, rn);
	case A64_CMP:
		if (argc < 2 || !a64_reg(argv[0], &rn)) {
			return false;
		}
		in->code |= rn.x ? A64_SF : 0;
		return a64_addsub_operand(in, 1, (A64Reg){ A64_REG_ZR, 31, rn.x }, rn);
	case A64_NEG:
		if (argc < 2 || !a64_reg_in(argv[0], true, false, &rd) || a64_num(argv[1], &a)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		return a64_addsub_operand(in, 1, rd, (A64Reg){ A64_REG_ZR, 31, rd.x });
	case A64_LOGIC:
		if (argc < 3 || !a64_reg(argv[0], &rd) || !a64_reg_in(argv[1], true, false, &rn) || rd.x != rn.x) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | rn.num << 5 | rd.num;
		return a64_logic_operand(in, 2, op->flags & G_N, rd);
	case A64_TST:
		if (argc < 2 || !a64_reg_in(argv[0], true, false, &rn)) {
			return false;
		}
		in->code |= (rn.x ? A64_SF : 0) | rn.num << 5 | 31;
		return a64_logic_operand(in, 1, false, (A64Reg){ A64_REG_ZR, 31, rn.x });
	case A64_MVN:
		if (argc < 2 || !a64_reg_in(argv[0], true, false, &rd) || a64_num(argv[1], &a)) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | 31 << 5 | rd.num;
		return a64_logic_operand(in, 1, true, rd);
	case A64_MOV:
		if (argc != 2 || !a64_reg(argv[0], &rd)) {
			return false;
		}
		if (a64_num(argv[1], &a)) {
			return a64_mov_imm(in, rd, (ut64)a);
		} else if (!a64_reg(argv[1], &rn) || rn.x != rd.x) {
			return false;
		} else if (rd.type == A64_REG_SP || rn.type == A64_REG_SP) {
			// add Rd, Rn, #0
			if (rd.type == A64_REG_ZR || rn.type == A64_REG_ZR) {
				return false;
			}
			in->code = (rd.x ? A64_SF : 0) | 0x11000000 | rn.num << 5 | rd.num;
			return true;
		}
		// orr Rd, zr, Rm
		in->code = (rd.x ? A64_SF : 0) | 0x2a0003e0 | rn.num << 16 | rd.num;
		return true;
	case A64_MOVW: {
		st64 shift = 0;
		if (argc < 2 || argc > 3 || !a64_reg_in(argv[0], true, false, &rd) || !a64_num_range(argv[1], 0, 0xffff, &a) ||
			(argc == 3 && a64_keyword(argv[2], a64_shifts, 1, &shift) != 0) || shift % 16 || shift > (rd.x ? 48 : 16)) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | (ut32)(shift / 16) << 21 | (ut32)a << 5 | rd.num;
		return true;
	}
	case A64_BFM:
	case A64_BFX:
	case A64_BFIZ:
	case A64_BFC: {
		int first = op->kind == A64_BFC ? 1 : 2;
		if (argc != first + 2 || !a64_reg_in(argv[0], true, false, &rd)) {
			return false;
		}
		if (op->kind == A64_BFC) {
			rn = (A64Reg){ A64_REG_ZR, 31, rd.x };
		} else if (!a64_reg_in(argv[1], true, false, &rn) || rn.x != rd.x) {
			return false;
		}
		const st64 size = rd.x ? 64 : 32;
		if (!a64_num_range(argv[first], 0, size - 1, &a)) {
			return false;
		}
		if (op->kind == A64_BFM) {
			if (!a64_num_range(argv[first + 1], 0, size - 1, &b)) {
				return false;
			}
			a64_bfm_encode(in, rd, rn, (ut32)a, (ut32)b);
		} else if (!a64_num_range(argv[first + 1], 1, size - a, &b)) {
			return false;
		} else if (op->kind == A64_BFX) {
			a64_bfm_encode(in, rd, rn, (ut32)a, (ut32)(a + b - 1));
		} else {
			a64_bfm_encode(in, rd, rn, (ut32)((size - a) % size), (ut32)(b - 1));
		}
		return true;
	}
	case A64_SHIFT: {
		if (argc != 3 || !a64_reg_in(argv[0], true, false, &rd) || !a64_reg_in(argv[1], true, false, &rn) || rd.x != rn.x) {
			return false;
		}
		if (!a64_num(argv[2], &a)) {
			// lslv, lsrv, asrv, rorv
			in->code |= rd.x ? A64_SF : 0;
			return a64_regs(in, 3, rd.x, (const int[]){ 0, 5, 16 });
		}
		const st64 size = rd.x ? 64 : 32;
		if (a < 0 || a >= size) {
			return false;
		}
		ut32 type = (op->code >> 10) & 3;
		switch (type) {
		case 0: // lsl: ubfm Rd, Rn, #(-a mod size), #(size - 1 - a)
			in->code = 0x53000000;
			a64_bfm_encode(in, rd, rn, (ut32)((size - a) % size), (ut32)(size - 1 - a));
			return true;
		case 1: // lsr: ubfm Rd, Rn, #a, #(size - 1)
		case 2: // asr: sbfm Rd, Rn, #a, #(size - 1)
			in->code = type == 1 ? 0x53000000 : 0x13000000;
			a64_bfm_encode(in, rd, rn, (ut32)a, (ut32)(size - 1));
			return true;
		default: // ror: extr Rd, Rn, Rn, #a
			in->code = (rd.x ? A64_SF | 1u << 22 : 0) | 0x13800000 | rn.num << 16 | (ut32)a << 10 | rn.num << 5 | rd.num;
			return true;
		}
	}
	case A64_EXTEND:
		if (argc != 2 || !a64_reg_in(argv[0], true, false, &rd) || !a64_reg_in(argv[1], true, false, &rn) || rn.x ||
			(op->flags & G_X && !rd.x) || (op->flags & G_W && rd.x)) {
			return false;
		}
		// the code holds imms: sbfm or ubfm Rd, Rn, #0, #imms
		a64_bfm_encode(in, rd, rn, 0, 0);
		return true;
	case A64_EXTR:
		if (argc != 4 || !a64_reg_in(argv[0], true, false, &rd) || !a64_num_range(argv[3], 0, rd.x ? 63 : 31, &a)) {
			return false;
		}
		in->argc = 3;
		in->code |= (rd.x ? A64_SF | 1u << 22 : 0) | (ut32)a << 10;
		return a64_regs(in, 3, rd.x, (const int[]){ 0, 5, 16 });
	case A64_DP1:
		if (!a64_reg(argv[0], &rd) || (op->flags & G_X && !rd.x)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		if (op->flags & G_SIZE && rd.x) {
			in->code |= 1u << 10; // rev on 64 bits
		}
		return a64_regs(in, 2, rd.x, (const int[]){ 0, 5 });
	case A64_DP2:
	case A64_ADC:
	case A64_CSEL:
		if (!a64_reg(argv[0], &rd)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		if (op->kind == A64_CSEL) {
			if (argc != 4 || (cond = a64_cond(argv[3])) < 0) {
				return false;
			}
			in->code |= (ut32)cond << 12;
			in->argc = 3;
		}
		return a64_regs(in, 3, rd.x, (const int[]){ 0, 5, 16 });
	case A64_DP3:
		if (!a64_reg(argv[0], &rd)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		return a64_regs(in, 4, rd.x, (const int[]){ 0, 5, 16, 10 });
	case A64_MUL:
		if (!a64_reg(argv[0], &rd)) {
			return false;
		}
		in->code |= rd.x ? A64_SF : 0;
		return a64_regs(in, 3, rd.x, (const int[]){ 0, 5, 16 });
	case A64_DP3L:
	case A64_MULL: {
		int count = op->kind == A64_DP3L ? 4 : 3;
		if (argc != count || !a64_reg_in(argv[0], true, false, &rd) || !rd.x || !a64_reg_in(argv[1], true, false, &rn) || rn.x ||
			!a64_reg_in(argv[2], true, false, &rm) || rm.x || (count == 4 && (!a64_reg_in(argv[3], true, false, &ra) || !ra.x))) {
			return false;
		}
		in->code |= rm.num << 16 | rn.num << 5 | rd.num | (count == 4 ? ra.num << 10 : 0);
		return true;
	}
	case A64_MULH:
		return a64_regs(in, 3, true, (const int[]){ 0, 5, 16 });
	case A64_NGC:
		if (!a64_reg(argv[0], &rd)) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | 31 << 5;
		return a64_regs(in, 2, rd.x, (const int[]){ 0, 16 });
	case A64_CINC:
	case A64_CSET: {
		int count = op->kind == A64_CINC ? 2 : 1;
		cond = argc == count + 1 ? a64_cond(argv[count]) : -1;
		if (cond < 0 || cond >= 14 || !a64_reg(argv[0], &rd)) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | (ut32)(cond ^ 1) << 12;
		in->argc = count;
		if (count == 1) {
			in->code |= 31 << 16 | 31 << 5;
			return a64_regs(in, 1, rd.x, (const int[]){ 0 });
		}
		// cinc Rd, Rn, cond is csinc Rd, Rn, Rn, !cond
		if (!a64_reg_in(argv[1], true, false, &rn)) {
			return false;
		}
		in->code |= rn.num << 16;
		return a64_regs(in, 2, rd.x, (const int[]){ 0, 5 });
	}
	case A64_CCMP:
		if (argc != 4 || !a64_reg_in(argv[0], true, false, &rn) || !a64_num_range(argv[2], 0, 15, &a) || (cond = a64_cond(argv[3])) < 0) {
			return false;
		}
		in->code |= (rn.x ? A64_SF : 0) | (ut32)cond << 12 | rn.num << 5 | (ut32)a;
		if (a64_num_range(argv[1], 0, 31, &b)) {
			in->code |= 1u << 11 | (ut32)b << 16;
			return true;
		} else if (!a64_reg_in(argv[1], true, false, &rm) || rm.x != rn.x) {
			return false;
		}
		in->code |= rm.num << 16;
		return true;
	case A64_B:
		return argc == 1 && a64_branch(in, argv[0], 26, 0);
	case A64_BCOND:
		return argc == 1 && a64_branch(in, argv[0], 19, 5);
	case A64_CBZ:
		if (argc != 2 || !a64_reg_in(argv[0], true, false, &rd)) {
			return false;
		}
		in->code |= (rd.x ? A64_SF : 0) | rd.num;
		return a64_branch(in, argv[1], 19, 5);
	case A64_TBZ:
		if (argc != 3 || !a64_reg_in(argv[0], true, false, &rd) || !a64_num_range(argv[1], 0, rd.x ? 63 : 31, &a)) {
			return false;
		}
		in->code |= ((ut32)a >> 5) << 31 | ((ut32)a & 0x1f) << 19 | rd.num;
		return a64_branch(in, argv[2], 14, 5);
	case A64_BR:
	case A64_RET:
		if (op->kind == A64_RET && !argc) {
			in->code |= 30 << 5;
			return true;
		}
		return a64_regs(in, 1, true, (const int[]){ 5 });
	case A64_ADR:
	case A64_ADRP: {
		if (argc != 2 || !a64_reg_in(argv[0], true, false, &rd) || !rd.x || !a64_num(argv[1], &a)) {
			return false;
		}
		st64 offset = (st64)((ut64)a - in->pc);
		if (op->kind == A64_ADRP) {
			offset = (st64)(((ut64)a & ~0xfffull) - (in->pc & ~0xfffull)) >> 12;
		}
		if (offset < -(1ll << 20) || offset >= (1ll << 20)) {
			return false;
		}
		in->code |= ((ut32)offset & 3) << 29 | (((ut32)offset >> 2) & 0x7ffff) << 5 | rd.num;
		return true;
	}
	case A64_LDST:
	case A64_LDUR:
	case A64_LDTR:
		return a64_ldst(in);
	case A64_LDP:
		return a64_ldp(in);
	case A64_LDXR:
	case A64_STXR:
	case A64_LDXP:
	case A64_STXP: {
		int first = op->kind == A64_STXR || op->kind == A64_STXP ? 1 : 0;
		int count = op->kind == A64_LDXP || op->kind == A64_STXP ? 2 : 1;
		int rn_num = a64_base_only(in, first + count);
		A64Reg rs = { 0 }, rt2 = { 0 };
		if (rn_num < 0 || !a64_reg_in(argv[first], true, false, &rd) ||
			(count == 2 && (!a64_reg_in(argv[first + 1], true, false, &rt2) || rt2.x != rd.x)) ||
			(first && (!a64_reg_in(argv[0], true, false, &rs) || rs.x))) {
			return false;
		}
		if (count == 2) {
			in->code |= (rd.x ? 1u << 30 : 0) | rt2.num << 10;
		} else {
			int size = a64_ldst_size(in, &rd);
			if (size < 0) {
				return false;
			}
			in->code = (in->code & 0x3fffffff) | (ut32)size << 30;
		}
		in->code |= (first ? rs.num << 16 : 0) | (ut32)rn_num << 5 | rd.num;
		return true;
	}
	case A64_EXC:
		if (argc > 1 || (argc == 1 && !a64_num_range(argv[0], 0, 0xffff, &a)) || (!argc && op->code != 0xd4200000)) {
			return false;
		}
		in->code |= argc ? (ut32)a << 5 : 0;
		return true;
	case A64_HINT:
		if (op->flags & G_SIZE) {
			if (argc != 1 || !a64_num_range(argv[0], 0, 127, &a)) {
				return false;
			}
			in->code |= (ut32)a << 5;
			return true;
		}
		return !argc;
	case A64_BTI: {
		static const char *targets[] = { "", "c", "j", "jc" };
		if (!argc) {
			return true;
		}
		for (ut32 i = 1; argc == 1 && i < RZ_ARRAY_SIZE(targets); i++) {
			if (!strcmp(argv[0], targets[i])) {
				in->code |= i << 6;
				return true;
			}
		}
		return false;
	}
	case A64_BARRIER: {
		static const char *options[] = {
			NULL, "oshld", "oshst", "osh", NULL, "nshld", "nshst", "nsh",
			NULL, "ishld", "ishst", "ish", NULL, "ld", "st", "sy"
		};
		if (!argc) {
			// clrex and isb default to 15, the others need the option
			if (op->code == 0xd503309f || op->code == 0xd50330bf) {
				return false;
			}
			in->code |= 0xf << 8;
			return true;
		} else if (argc != 1) {
			return false;
		}
		for (ut32 i = 0; i < RZ_ARRAY_SIZE(options); i++) {
			if (options[i] && !strcmp(argv[0], options[i])) {
				in->code |= i << 8;
				return true;
			}
		}
		if (!a64_num_range(argv[0], 0, 15, &a)) {
			return false;
		}
		in->code |= (ut32)a << 8;
		return true;
	}
	case A64_MRS: {
		st32 sys = argc == 2 ? a64_sysreg(argv[1]) : -1;
		if (sys < 0 || !a64_reg_in(argv[0], true, false, &rd) || !rd.x) {
			return false;
		}
		in->code |= (ut32)sys << 5 | rd.num;
		return true;
	}
	case A64_MSR: {
		if (argc != 2) {
			return false;
		}
		static const struct {
			const char *name;
			ut32 op1, op2;
		} pstate[] = { { "spsel", 0, 5 }, { "daifset", 3, 6 }, { "daifclr", 3, 7 } };
		if (a64_num_range(argv[1], 0, 15, &a)) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(pstate); i++) {
				if (!strcmp(argv[0], pstate[i].name)) {
					in->code = 0xd500401f | pstate[i].op1 << 16 | (ut32)a << 8 | pstate[i].op2 << 5;
					return true;
				}
			}
			return false;
		}
		st32 sys = a64_sysreg(argv[0]);
		if (sys < 0 || !a64_reg_in(argv[1], true, false, &rd) || !rd.x) {
			return false;
		}
		in->code |= (ut32)sys << 5 | rd.num;
		return true;
	}
	case A64_ADDG:
		if (argc != 4 || !a64_reg_in(argv[0], false, true, &rd) || !rd.x || !a64_reg_in(argv[1], false, true, &rn) || !rn.x ||
			!a64_num_range(argv[2], 0, 1008, &a) || a & 15 || !a64_num_range(argv[3], 0, 15, &b)) {
			return false;
		}
		in->code |= (ut32)(a / 16) << 16 | (ut32)b << 10 | rn.num << 5 | rd.num;
		return true;
	case A64_CMPP:
		// cmpp Xn|SP, Xm|SP is subps xzr, Xn|SP, Xm|SP
		if (argc != 2 || !a64_reg_in(argv[0], false, true, &rn) || !rn.x || !a64_reg_in(argv[1], false, true, &rm) || !rm.x) {
			return false;
		}
		in->code |= rm.num << 16 | rn.num << 5;
		return true;
	case A64_SUBP:
	case A64_GMI:
	case A64_IRG: {
		// subp Xd, Xn|SP, Xm|SP; gmi Xd, Xn|SP, Xm; irg Xd|SP, Xn|SP{, Xm}
		bool irg = op->kind == A64_IRG;
		rm = (A64Reg){ A64_REG_ZR, 31, true };
		if (argc < 2 || argc > 3 || (argc == 2 && !irg) || !a64_reg_in(argv[0], !irg, irg, &rd) || !rd.x ||
			!a64_reg_in(argv[1], false, true, &rn) || !rn.x ||
			(argc == 3 && (!a64_reg_in(argv[2], op->kind != A64_SUBP, op->kind == A64_SUBP, &rm) || !rm.x))) {
			return false;
		}
		in->code |= rm.num << 16 | rn.num << 5 | rd.num;
		return true;
	}
	case A64_LDG:
	case A64_STG:
	case A64_STGP: {
		A64Mem m;
		int first = op->kind == A64_STGP ? 2 : 1;
		bool stg = op->kind != A64_LDG;
		if (argc < first + 1 || !a64_reg_in(argv[0], op->kind != A64_STG, op->kind == A64_STG, &rd) || !rd.x ||
			(first == 2 && (!a64_reg_in(argv[1], true, false, &rm) || !rm.x)) || !a64_mem(in, first, &m) ||
			m.mode == A64_MEM_REG || m.mode == A64_MEM_LITERAL || (!stg && m.mode != A64_MEM_OFFSET) || m.imm & 15) {
			return false;
		}
		ut32 mode = m.mode == A64_MEM_POST ? 1 : (m.mode == A64_MEM_PRE ? 3 : 2);
		if (op->kind == A64_STGP) {
			if (m.imm / 16 < -64 || m.imm / 16 > 63) {
				return false;
			}
			in->code |= mode << 23 | ((ut32)(m.imm / 16) & 0x7f) << 15 | rm.num << 10 | m.rn << 5 | rd.num;
			return true;
		}
		if (m.imm / 16 < -256 || m.imm / 16 > 255) {
			return false;
		}
		in->code |= ((ut32)(m.imm / 16) & 0x1ff) << 12 | (stg ? mode << 10 : 0) | m.rn << 5 | rd.num;
		return true;
	}
	case A64_TAGM: {
		int rn_num = a64_base_only(in, 1);
		if (rn_num < 0 || !a64_reg_in(argv[0], true, false, &rd) || !rd.x) {
			return false;
		}
		in->code |= (ut32)rn_num << 5 | rd.num;
		return true;
	}
	}
	return false;
}

/**
 * \brief Encodes the A64 instruction \p str.
 *
 * \param str  The instruction, i.e. `add x0, x1, x2, lsl 2`
 * \param pc   The address of the instruction
 * \param code Where to store the encoding
 * \return false when \p str is not a valid instruction.
 */
RZ_IPI bool a64_assemble(RZ_NONNULL const char *str, ut64 pc, RZ_NONNULL RZ_OUT ut32 *code) {
	rz_return_val_if_fail(str && code, false);
	char buf[256];
	size_t len = 0;
	for (const char *p = rz_str_trim_head_ro(str); *p && len < sizeof(buf) - 1; p++) {
		if (*p != '#') {
			buf[len++] = (char)tolower((ut8)*p);
		}
	}
	buf[len] = '\0';
	rz_str_trim_tail(buf);
	char *operands = buf;
	while (*operands && !IS_WHITECHAR(*operands)) {
		operands++;
	}
	if (*operands) {
		*operands++ = '\0';
	}
	A64Insn in = { .pc = pc };
	static const A64Op bcond = { "b.", A64_BCOND, 0x54000000, 0 };
	if (rz_str_startswith(buf, "b.")) {
		int cond = a64_cond(buf + 2);
		if (cond < 0) {
			return false;
		}
		in.op = &bcond;
		in.argc = a64_split(operands, in.argv);
		if (in.argc < 0 || !a64_encode(&in)) {
			return false;
		}
		*code = in.code | (ut32)cond;
		return true;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(a64_ops); i++) {
		if (!strcmp(buf, a64_ops[i].name)) {
			in.op = &a64_ops[i];
			break;
		}
	}
	if (!in.op) {
		return false;
	}
	in.argc = a64_split(operands, in.argv);
	if (in.argc < 0 || !a64_encode(&in)) {
		return false;
	}
	*code = in.code;
	return true;
}
