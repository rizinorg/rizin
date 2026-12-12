// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file x86_assembler.c
 * Table driven x86 assembler (16, 32 and 64 bits).
 *
 * It reads the Intel syntax printed by the disassembler (and the common
 * variants of the GNU and NASM Intel syntax) and, when an instruction has
 * more than one encoding, it chooses the one that GNU as chooses, so the
 * output of the disassembler is assembled back into the same bytes.
 *
 * Every form of an instruction is described by its operand types and by
 * its encoding, i.e. `{ "add", "rmv,s8", "o 83 /0 ib" }`; the forms of an
 * instruction are tried in order and the first one which matches is used.
 *
 * Operand types (see x86_type_names):
 * - `r8` `r16` `r32` `r64`: general purpose register of the given size;
 *   `rv` (16, 32 or 64 bits: the operand size), `ry` (32 or 64 bits),
 *   `rn` (32 bits, 64 in 64 bit mode).
 * - `rm8` ... `rmv` `rmy`: register or memory; `rvm16`: register of the
 *   operand size or 16 bit memory; `rxm16`: any register or 16 bit memory;
 *   `rym8` `rym16` `r32m8` `r32m16`: 32 (or 64) bit register or memory.
 * - `al` `ax` `eax` `rax` `acc` (ax, eax or rax) `cl` `dx` `st0` `xmm0`
 *   `es` `cs` `ss` `ds` `fs` `gs` `one` (the number 1): implicit operands.
 * - `m` (any size) `m8` ... `m256` `mv` `my` `mxy` (16 or 32 bytes, from
 *   the vector length) `mfar` (far pointer in memory) `moffs` (absolute
 *   address of mov al/ax/eax/rax).
 * - `i8` `i16`: immediate of 8 or 16 bits; `s8`: immediate that fits in
 *   8 bits sign extended to the operand size; `iz`: immediate of the
 *   operand size (32 bits sign extended for 64 bit operations); `iv`:
 *   immediate of the operand size; `rel`: branch target; `far`: `sel:off`.
 * - `sreg` `cr` `dr` `st` `mm` `mmm32` `mmm64` `x` `xm8` ... `xm128` `y`
 *   `ym256` `xy` (xmm or ymm) `xym` (xmm/m128 or ymm/m256).
 *
 * Encoding tokens (see x86_parse_enc):
 * - hexadecimal bytes: the opcode; a leading 66, f2 or f3 is a mandatory
 *   prefix and a leading 9b is the wait prefix; `+r` adds the register
 *   number and `+cc` the condition code to the last byte (i.e. `b8+r`).
 * - `/0` ... `/7`: ModRM with an opcode extension, `/r`: ModRM with a register.
 * - `o`: operand size prefix (66 or REX.W) from the operand size; `d64`:
 *   like `o`, but 64 bits is the default in 64 bit mode; `os16` `os32`
 *   `os64`: fixed operand size; `w`: REX.W; `as16` `as32` `as64`: fixed
 *   address size; `no64` `only64`: invalid in or only valid in 64 bit mode.
 * - `ib` `iw` `id` `iz` `iv`: immediate; `rel8` `relz`: relative branch
 *   target; `farp`: far pointer; `moff`: memory offset.
 * - `vex` / `xop` with `l0` `l1` `lv` (L from the operands), `p66` `pf3`
 *   `pf2`, `m0f` `m0f38` `m0f3a` `m08` `m09` `m0a`, `w0` `w1` and the
 *   operand encoded in VEX.vvvv (`v0` ... `v3`) or in imm8[7:4] (`s2` `s3`).
 * - `R0` ... `M0` ...: the operands in ModRM.reg and ModRM.rm, when the
 *   automatic choice is not the right one.
 * - `@n` `@n1` `@m` `@m1` `@d` `@c`: the SSE form has a VEX form (the same
 *   name with a `v` prefix): with (`n`) or without (`m`) a non destructive
 *   source, for 128 bits only (`1`), with the destination in VEX.vvvv (`d`)
 *   or with the shift count in xmm (`c`).
 */

#include <rz_util.h>
#include "x86_assembler.h"

#define X86_MAX_OPS   4
#define X86_MODRM_REG 8

typedef enum {
	X86_OP_NONE = 0,
	X86_OP_REG, ///< register
	X86_OP_MEM, ///< memory
	X86_OP_IMM, ///< immediate
	X86_OP_FAR, ///< far pointer `sel:off`
} X86OpKind;

typedef enum {
	X86_RC_GP = 0, ///< general purpose register
	X86_RC_SEG, ///< segment register
	X86_RC_CR, ///< control register
	X86_RC_DR, ///< debug register
	X86_RC_ST, ///< x87 register
	X86_RC_MM, ///< mmx register
	X86_RC_XMM, ///< xmm register
	X86_RC_YMM, ///< ymm register
	X86_RC_IP, ///< eip / rip
} X86RegClass;

typedef struct {
	X86RegClass cls; ///< register class
	ut8 num; ///< register number
	ut8 size; ///< size in bytes (general purpose and ip registers)
	bool rex; ///< spl, bpl, sil, dil, r8b-r15b: needs a REX prefix
	bool high; ///< ah, ch, dh, bh: cannot be used with a REX prefix
} X86Reg;

typedef struct {
	X86OpKind kind; ///< operand kind
	ut8 size; ///< size keyword (byte, word, ...) or register size, 0 when not given
	bool far; ///< `far` keyword
	bool shrt; ///< `short` keyword
	bool near; ///< `near` keyword
	X86Reg reg; ///< register
	st8 base; ///< memory: base register or -1
	st8 index; ///< memory: index register or -1
	ut8 scale; ///< memory: scale of the index
	ut8 asize; ///< memory: address size from the registers, 0 when there are none
	bool rip; ///< memory: rip relative
	bool rel; ///< memory: `rel` keyword, disp is the target address
	st8 seg; ///< memory: segment override or -1
	st64 disp; ///< memory: displacement
	ut64 imm; ///< immediate or far pointer offset
	ut16 sel; ///< far pointer selector
} X86Op;

typedef enum {
	X86_T_NONE = 0,
	X86_T_R8,
	X86_T_R16,
	X86_T_R32,
	X86_T_R64,
	X86_T_RV,
	X86_T_RY,
	X86_T_RN,
	X86_T_RM8,
	X86_T_RM16,
	X86_T_RM32,
	X86_T_RM64,
	X86_T_RMV,
	X86_T_RMY,
	X86_T_RVM16,
	X86_T_RXM16,
	X86_T_RYM8,
	X86_T_RYM16,
	X86_T_R32M8,
	X86_T_R32M16,
	X86_T_AL,
	X86_T_AX,
	X86_T_EAX,
	X86_T_RAX,
	X86_T_ACC,
	X86_T_CL,
	X86_T_DX,
	X86_T_M,
	X86_T_M8,
	X86_T_M16,
	X86_T_M32,
	X86_T_M64,
	X86_T_M80,
	X86_T_M128,
	X86_T_M256,
	X86_T_MV,
	X86_T_MY,
	X86_T_MXY,
	X86_T_MFAR,
	X86_T_MOFFS,
	X86_T_ONE,
	X86_T_I8,
	X86_T_S8,
	X86_T_I16,
	X86_T_IZ,
	X86_T_IV,
	X86_T_REL,
	X86_T_FAR,
	X86_T_SREG,
	X86_T_ES,
	X86_T_CS,
	X86_T_SS,
	X86_T_DS,
	X86_T_FS,
	X86_T_GS,
	X86_T_CR,
	X86_T_DR,
	X86_T_ST0,
	X86_T_ST,
	X86_T_MM,
	X86_T_MMM32,
	X86_T_MMM64,
	X86_T_X,
	X86_T_XM8,
	X86_T_XM16,
	X86_T_XM32,
	X86_T_XM64,
	X86_T_XM128,
	X86_T_XMM0,
	X86_T_Y,
	X86_T_YM256,
	X86_T_XY,
	X86_T_XYM,
} X86Type;

static const struct {
	const char *name;
	X86Type type;
} x86_type_names[] = {
	{ "r8", X86_T_R8 },
	{ "r16", X86_T_R16 },
	{ "r32", X86_T_R32 },
	{ "r64", X86_T_R64 },
	{ "rv", X86_T_RV },
	{ "ry", X86_T_RY },
	{ "rn", X86_T_RN },
	{ "rm8", X86_T_RM8 },
	{ "rm16", X86_T_RM16 },
	{ "rm32", X86_T_RM32 },
	{ "rm64", X86_T_RM64 },
	{ "rmv", X86_T_RMV },
	{ "rmy", X86_T_RMY },
	{ "rvm16", X86_T_RVM16 },
	{ "rxm16", X86_T_RXM16 },
	{ "rym8", X86_T_RYM8 },
	{ "rym16", X86_T_RYM16 },
	{ "r32m8", X86_T_R32M8 },
	{ "r32m16", X86_T_R32M16 },
	{ "al", X86_T_AL },
	{ "ax", X86_T_AX },
	{ "eax", X86_T_EAX },
	{ "rax", X86_T_RAX },
	{ "acc", X86_T_ACC },
	{ "cl", X86_T_CL },
	{ "dx", X86_T_DX },
	{ "m", X86_T_M },
	{ "m8", X86_T_M8 },
	{ "m16", X86_T_M16 },
	{ "m32", X86_T_M32 },
	{ "m64", X86_T_M64 },
	{ "m80", X86_T_M80 },
	{ "m128", X86_T_M128 },
	{ "m256", X86_T_M256 },
	{ "mv", X86_T_MV },
	{ "my", X86_T_MY },
	{ "mxy", X86_T_MXY },
	{ "mfar", X86_T_MFAR },
	{ "moffs", X86_T_MOFFS },
	{ "one", X86_T_ONE },
	{ "i8", X86_T_I8 },
	{ "s8", X86_T_S8 },
	{ "i16", X86_T_I16 },
	{ "iz", X86_T_IZ },
	{ "iv", X86_T_IV },
	{ "rel", X86_T_REL },
	{ "far", X86_T_FAR },
	{ "sreg", X86_T_SREG },
	{ "es", X86_T_ES },
	{ "cs", X86_T_CS },
	{ "ss", X86_T_SS },
	{ "ds", X86_T_DS },
	{ "fs", X86_T_FS },
	{ "gs", X86_T_GS },
	{ "cr", X86_T_CR },
	{ "dr", X86_T_DR },
	{ "st0", X86_T_ST0 },
	{ "st", X86_T_ST },
	{ "mm", X86_T_MM },
	{ "mmm32", X86_T_MMM32 },
	{ "mmm64", X86_T_MMM64 },
	{ "x", X86_T_X },
	{ "xm8", X86_T_XM8 },
	{ "xm16", X86_T_XM16 },
	{ "xm32", X86_T_XM32 },
	{ "xm64", X86_T_XM64 },
	{ "xm128", X86_T_XM128 },
	{ "xmm0", X86_T_XMM0 },
	{ "y", X86_T_Y },
	{ "ym256", X86_T_YM256 },
	{ "xy", X86_T_XY },
	{ "xym", X86_T_XYM },
};

typedef enum {
	X86_IMM_IB = 0, ///< 8 bit immediate
	X86_IMM_IW, ///< 16 bit immediate
	X86_IMM_ID, ///< 32 bit immediate
	X86_IMM_IZ, ///< immediate of the operand size, at most 32 bits
	X86_IMM_IV, ///< immediate of the operand size
	X86_IMM_CB, ///< 8 bit relative branch target
	X86_IMM_CZ, ///< 16 or 32 bit relative branch target
	X86_IMM_CP, ///< far pointer
	X86_IMM_MO, ///< memory offset
} X86ImmKind;

typedef enum {
	X86_OSZ_NONE = 0, ///< no operand size prefix
	X86_OSZ_V, ///< from the operand size
	X86_OSZ_D64, ///< from the operand size, 64 bits by default in 64 bit mode
	X86_OSZ_16, ///< 16 bits
	X86_OSZ_32, ///< 32 bits
	X86_OSZ_64, ///< 64 bits
} X86Osz;

typedef enum {
	X86_AVX_NONE = 0, ///< no VEX form
	X86_AVX_N, ///< VEX form with a non destructive source, 128 or 256 bits
	X86_AVX_N1, ///< VEX form with a non destructive source, 128 bits only
	X86_AVX_M, ///< VEX form with the same operands, 128 or 256 bits
	X86_AVX_M1, ///< VEX form with the same operands, 128 bits only
	X86_AVX_D, ///< VEX form with the destination in VEX.vvvv (shift by immediate)
	X86_AVX_C, ///< VEX form with a non destructive source and the count in xmm/m128
} X86AvxKind;

/**
 * \brief The parsed encoding of an instruction form.
 */
typedef struct {
	ut8 op[4]; ///< opcode bytes
	int nop; ///< number of opcode bytes
	ut8 mprefix; ///< mandatory prefix (66, f2 or f3) or 0
	bool wait; ///< 9b prefix
	X86Osz osz; ///< operand size
	bool rexw; ///< REX.W
	int asz; ///< fixed address size in bytes or 0
	bool no64; ///< invalid in 64 bit mode
	bool only64; ///< valid only in 64 bit mode
	int modrm; ///< ModRM: -1, the opcode extension or X86_MODRM_REG
	bool plus_r; ///< register number added to the last opcode byte
	bool plus_cc; ///< condition code added to the last opcode byte
	X86ImmKind imm[3]; ///< immediates
	int nimm; ///< number of immediates
	int vex; ///< 0 legacy, 1 VEX, 2 XOP
	int vl; ///< VEX.L: 0, 1 or -1 (from the operands)
	int vw; ///< VEX.W: 0, 1 or -1 (from the operand size)
	ut8 vpp; ///< VEX.pp
	ut8 vmap; ///< VEX.mmmmm
	int vvvv; ///< operand in VEX.vvvv or -1
	int is4; ///< operand in imm8[7:4] or -1
	int reg; ///< operand in ModRM.reg or -1 (automatic)
	int rm; ///< operand in ModRM.rm or -1 (automatic)
	X86AvxKind avx; ///< VEX form of an SSE instruction
} X86Enc;

/**
 * \brief An instruction form: operand types and encoding.
 */
typedef struct {
	const char *name; ///< mnemonic
	const char *ops; ///< operand types
	const char *enc; ///< encoding
} X86Form;

/**
 * \brief The instruction being assembled.
 */
typedef struct {
	int bits; ///< 16, 32 or 64
	ut64 pc; ///< address of the instruction
	int cc; ///< condition code of jcc, setcc and cmovcc
	X86Op ops[X86_MAX_OPS]; ///< operands
	int nops; ///< number of operands
	ut8 rep; ///< f2 or f3 prefix from the text
	bool lock; ///< lock prefix
	ut8 seg; ///< 3e (notrack) prefix
	bool p66; ///< data16 prefix
	bool p67; ///< addr32 prefix
} X86Insn;

/**
 * \brief The instruction being encoded.
 */
typedef struct {
	ut8 seg; ///< segment override
	bool a67; ///< address size prefix
	bool p66; ///< operand size prefix
	ut8 rep; ///< f2 or f3 prefix
	bool rex_w, rex_r, rex_x, rex_b; ///< REX bits
	bool rex; ///< REX is needed (spl, bpl, sil, dil and r8b-r15b)
	bool no_rex; ///< REX is not allowed (ah, ch, dh, bh)
	ut8 vvvv; ///< VEX.vvvv (register number)
	ut8 vl; ///< VEX.L
	ut8 op[4]; ///< opcode bytes
	int nop; ///< number of opcode bytes
	bool has_modrm; ///< ModRM is present
	ut8 modrm; ///< ModRM
	bool has_sib; ///< SIB is present
	ut8 sib; ///< SIB
	int disp_size; ///< size of the displacement
	st64 disp; ///< displacement
	bool disp_rel; ///< the displacement is relative to the next instruction
	ut8 imm[16]; ///< immediate bytes
	int nimm; ///< number of immediate bytes
	int rel_at; ///< position of the branch target in imm or -1
	int rel_size; ///< size of the branch target
	ut64 target; ///< branch target
} X86Code;

/**
 * \brief The condition codes, in the order of their encodings.
 */
static const char *x86_cc_names[][3] = {
	{ "o", NULL, NULL },
	{ "no", NULL, NULL },
	{ "b", "c", "nae" },
	{ "nb", "ae", "nc" },
	{ "z", "e", NULL },
	{ "nz", "ne", NULL },
	{ "be", "na", NULL },
	{ "nbe", "a", NULL },
	{ "s", NULL, NULL },
	{ "ns", NULL, NULL },
	{ "p", "pe", NULL },
	{ "np", "po", NULL },
	{ "l", "nge", NULL },
	{ "nl", "ge", NULL },
	{ "le", "ng", NULL },
	{ "nle", "g", NULL },
};

// add, or, adc, sbb, and, sub, xor, cmp
#define X86_ALU(name, n, b0, b1, b2, b3, b4, b5) \
	{ name, "al,i8", b4 " ib" }, \
		{ name, "rm8,r8", b0 " /r" }, \
		{ name, "rmv,rv", "o " b1 " /r" }, \
		{ name, "r8,rm8", b2 " /r" }, \
		{ name, "rv,rmv", "o " b3 " /r" }, \
		{ name, "rmv,s8", "o 83 /" n " ib" }, \
		{ name, "acc,iz", "o " b5 " iz" }, \
		{ name, "rm8,i8", "80 /" n " ib" }, \
		{ name, "rmv,iz", "o 81 /" n " iz" }

// rol, ror, rcl, rcr, shl, shr, sar
#define X86_SHIFT(name, n) \
	{ name, "rm8,one", "d0 /" n }, \
		{ name, "rm8,cl", "d2 /" n }, \
		{ name, "rm8,i8", "c0 /" n " ib" }, \
		{ name, "rmv,one", "o d1 /" n }, \
		{ name, "rmv,cl", "o d3 /" n }, \
		{ name, "rmv,i8", "o c1 /" n " ib" }

// not, neg, mul, imul, div, idiv
#define X86_UNARY(name, n) \
	{ name, "rm8", "f6 /" n }, \
	{ \
		name, "rmv", "o f7 /" n \
	}

// bt, bts, btr, btc
#define X86_BT(name, op, n) \
	{ name, "rmv,rv", "o 0f " op " /r" }, \
		{ name, "rmv,i8", "o 0f ba /" n " ib" }

// x87 arithmetic: fadd, fmul, fsub, fsubr, fdiv, fdivr (and the p and integer forms)
#define X86_FARITH(name, iname, n, st0st, stst0, pst, pst1) \
	{ name, "m32", "d8 /" n }, \
		{ name, "m64", "dc /" n }, \
		{ name, "st0,st", "d8 " st0st "+r" }, \
		{ name, "st,st0", "dc " stst0 "+r" }, \
		{ name, "st", "d8 " st0st "+r" }, \
		{ name "p", "", "de " pst1 }, \
		{ name "p", "st,st0", "de " pst "+r" }, \
		{ name "p", "st", "de " pst "+r" }, \
		{ iname, "m32", "da /" n }, \
	{ \
		iname, "m16", "de /" n \
	}

// packed and scalar sse operations (ps, pd, ss, sd)
#define X86_SSE4(name, op) \
	{ name "ps", "x,xm128", "0f " op " /r @n" }, \
		{ name "pd", "x,xm128", "66 0f " op " /r @n" }, \
		{ name "ss", "x,xm32", "f3 0f " op " /r @n1" }, \
		{ name "sd", "x,xm64", "f2 0f " op " /r @n1" }

// packed sse operations (ps, pd)
#define X86_SSE2(name, op) \
	{ name "ps", "x,xm128", "0f " op " /r @n" }, \
		{ name "pd", "x,xm128", "66 0f " op " /r @n" }

// integer operations on mmx and xmm registers
#define X86_MMX(name, op) \
	{ name, "mm,mmm64", "0f " op " /r" }, \
		{ name, "x,xm128", "66 0f " op " /r @n" }

// mmx and xmm shifts by mm/xmm/m and by immediate
#define X86_MMX_SHIFT(name, op, opi, n) \
	{ name, "mm,mmm64", "0f " op " /r" }, \
		{ name, "x,xm128", "66 0f " op " /r @c" }, \
		{ name, "mm,i8", "0f " opi " /" n " ib" }, \
		{ name, "x,i8", "66 0f " opi " /" n " ib @d" }

// ssse3 operations on mmx and xmm registers
#define X86_SSSE3(name, op, avx) \
	{ name, "mm,mmm64", "0f 38 " op " /r" }, \
	{ \
		name, "x,xm128", "66 0f 38 " op " /r " avx \
	}

// sse4.1 operations on xmm registers
#define X86_SSE41(name, op, avx) \
	{ name, "x,xm128", "66 0f 38 " op " /r " avx }

// sse4.1 pmovsx and pmovzx
#define X86_PMOVX(name, op, ms) \
	{ name, "x," ms, "66 0f 38 " op " /r @m1" }

// fma3: vfmadd132ps, vfmadd213ps, vfmadd231ps, ...
#define X86_FMA3P(name, o1, o2, o3) \
	{ "vf" name "132ps", "xy,xy,xym", "vex lv p66 m0f38 w0 v1 " o1 " /r" }, \
		{ "vf" name "213ps", "xy,xy,xym", "vex lv p66 m0f38 w0 v1 " o2 " /r" }, \
		{ "vf" name "231ps", "xy,xy,xym", "vex lv p66 m0f38 w0 v1 " o3 " /r" }, \
		{ "vf" name "132pd", "xy,xy,xym", "vex lv p66 m0f38 w1 v1 " o1 " /r" }, \
		{ "vf" name "213pd", "xy,xy,xym", "vex lv p66 m0f38 w1 v1 " o2 " /r" }, \
		{ "vf" name "231pd", "xy,xy,xym", "vex lv p66 m0f38 w1 v1 " o3 " /r" }
#define X86_FMA3S(name, o1, o2, o3) \
	{ "vf" name "132ss", "x,x,xm32", "vex l0 p66 m0f38 w0 v1 " o1 " /r" }, \
		{ "vf" name "213ss", "x,x,xm32", "vex l0 p66 m0f38 w0 v1 " o2 " /r" }, \
		{ "vf" name "231ss", "x,x,xm32", "vex l0 p66 m0f38 w0 v1 " o3 " /r" }, \
		{ "vf" name "132sd", "x,x,xm64", "vex l0 p66 m0f38 w1 v1 " o1 " /r" }, \
		{ "vf" name "213sd", "x,x,xm64", "vex l0 p66 m0f38 w1 v1 " o2 " /r" }, \
		{ "vf" name "231sd", "x,x,xm64", "vex l0 p66 m0f38 w1 v1 " o3 " /r" }

// fma4 (amd): the last two sources can be swapped with VEX.W
#define X86_FMA4P(name, op) \
	{ name, "xy,xy,xym,xy", "vex lv p66 m0f3a w0 v1 s3 " op " /r" }, \
		{ name, "xy,xy,xy,xym", "vex lv p66 m0f3a w1 v1 s2 " op " /r" }
#define X86_FMA4S(name, op, ms) \
	{ name, "x,x," ms ",x", "vex l0 p66 m0f3a w0 v1 s3 " op " /r" }, \
		{ name, "x,x,x," ms, "vex l0 p66 m0f3a w1 v1 s2 " op " /r" }

// xop (amd) operations
#define X86_XOP2(name, op) { name, "x,xm128", "xop l0 m09 w0 " op " /r" }
#define X86_XOP4(name, op) { name, "x,x,xm128,x", "xop l0 m08 w0 v1 s3 " op " /r" }
#define X86_XOPSH(name, op) \
	{ name, "x,xm128,x", "xop l0 m09 w0 v2 " op " /r" }, \
		{ name, "x,x,xm128", "xop l0 m09 w1 v1 " op " /r" }
#define X86_XOPCOM(name, op) { name, "x,x,xm128,i8", "xop l0 m08 w0 v1 " op " /r ib" }

/**
 * \brief The instruction forms.
 *
 * The forms of an instruction are tried in order, so the shortest encoding
 * (the one GNU as chooses) comes first.
 */
static const X86Form x86_forms[] = {
	// general purpose instructions
	X86_ALU("add", "0", "00", "01", "02", "03", "04", "05"),
	X86_ALU("or", "1", "08", "09", "0a", "0b", "0c", "0d"),
	X86_ALU("adc", "2", "10", "11", "12", "13", "14", "15"),
	X86_ALU("sbb", "3", "18", "19", "1a", "1b", "1c", "1d"),
	X86_ALU("and", "4", "20", "21", "22", "23", "24", "25"),
	X86_ALU("sub", "5", "28", "29", "2a", "2b", "2c", "2d"),
	X86_ALU("xor", "6", "30", "31", "32", "33", "34", "35"),
	X86_ALU("cmp", "7", "38", "39", "3a", "3b", "3c", "3d"),
	X86_SHIFT("rol", "0"),
	X86_SHIFT("ror", "1"),
	X86_SHIFT("rcl", "2"),
	X86_SHIFT("rcr", "3"),
	X86_SHIFT("shl", "4"),
	X86_SHIFT("sal", "4"),
	X86_SHIFT("shr", "5"),
	X86_SHIFT("sar", "7"),
	{ "test", "al,i8", "a8 ib" },
	{ "test", "rm8,r8", "84 /r" },
	{ "test", "rmv,rv", "o 85 /r" },
	{ "test", "r8,m8", "84 /r" },
	{ "test", "rv,mv", "o 85 /r" },
	{ "test", "acc,iz", "o a9 iz" },
	{ "test", "rm8,i8", "f6 /0 ib" },
	{ "test", "rmv,iz", "o f7 /0 iz" },
	X86_UNARY("not", "2"),
	X86_UNARY("neg", "3"),
	X86_UNARY("mul", "4"),
	X86_UNARY("imul", "5"),
	X86_UNARY("div", "6"),
	X86_UNARY("idiv", "7"),
	{ "imul", "rv,rmv", "o 0f af /r" },
	{ "imul", "rv,rmv,s8", "o 6b /r ib" },
	{ "imul", "rv,rmv,iz", "o 69 /r iz" },
	{ "imul", "rv,s8", "o 6b /r ib R0 M0" },
	{ "imul", "rv,iz", "o 69 /r iz R0 M0" },
	{ "inc", "rv", "o 40+r no64" },
	{ "inc", "rm8", "fe /0" },
	{ "inc", "rmv", "o ff /0" },
	{ "dec", "rv", "o 48+r no64" },
	{ "dec", "rm8", "fe /1" },
	{ "dec", "rmv", "o ff /1" },
	{ "mov", "al,moffs", "a0 moff" },
	{ "mov", "acc,moffs", "o a1 moff" },
	{ "mov", "moffs,al", "a2 moff" },
	{ "mov", "moffs,acc", "o a3 moff" },
	{ "mov", "rm8,r8", "88 /r" },
	{ "mov", "rmv,rv", "o 89 /r" },
	{ "mov", "r8,rm8", "8a /r" },
	{ "mov", "rv,rmv", "o 8b /r" },
	{ "mov", "rvm16,sreg", "o 8c /r" },
	{ "mov", "sreg,rxm16", "8e /r" },
	{ "mov", "r8,i8", "b0+r ib" },
	{ "mov", "r64,iz", "w c7 /0 iz" },
	{ "mov", "rv,iv", "o b8+r iv" },
	{ "mov", "rm8,i8", "c6 /0 ib" },
	{ "mov", "rmv,iz", "o c7 /0 iz" },
	{ "mov", "rn,cr", "0f 20 /r" },
	{ "mov", "cr,rn", "0f 22 /r" },
	{ "mov", "rn,dr", "0f 21 /r" },
	{ "mov", "dr,rn", "0f 23 /r" },
	{ "movabs", "al,moffs", "a0 moff only64" },
	{ "movabs", "acc,moffs", "o a1 moff only64" },
	{ "movabs", "moffs,al", "a2 moff only64" },
	{ "movabs", "moffs,acc", "o a3 moff only64" },
	{ "movabs", "rv,iv", "o b8+r iv only64" },
	{ "lea", "rv,m", "o 8d /r" },
	{ "xchg", "acc,rv", "o 90+r" },
	{ "xchg", "rv,acc", "o 90+r" },
	{ "xchg", "rm8,r8", "86 /r" },
	{ "xchg", "r8,m8", "86 /r" },
	{ "xchg", "rmv,rv", "o 87 /r" },
	{ "xchg", "rv,mv", "o 87 /r" },
	{ "movzx", "rv,rm8", "o 0f b6 /r" },
	{ "movzx", "ry,rm16", "o 0f b7 /r" },
	{ "movsx", "rv,rm8", "o 0f be /r" },
	{ "movsx", "ry,rm16", "o 0f bf /r" },
	{ "movsxd", "r64,rm32", "w 63 /r only64" },
	{ "movsxd", "r32,rm32", "63 /r only64" },
	{ "bswap", "ry", "o 0f c8+r" },
	X86_BT("bt", "a3", "4"),
	X86_BT("bts", "ab", "5"),
	X86_BT("btr", "b3", "6"),
	X86_BT("btc", "bb", "7"),
	{ "bsf", "rv,rmv", "o 0f bc /r" },
	{ "bsr", "rv,rmv", "o 0f bd /r" },
	{ "tzcnt", "rv,rmv", "o f3 0f bc /r" },
	{ "lzcnt", "rv,rmv", "o f3 0f bd /r" },
	{ "popcnt", "rv,rmv", "o f3 0f b8 /r" },
	{ "shld", "rmv,rv,i8", "o 0f a4 /r ib" },
	{ "shld", "rmv,rv,cl", "o 0f a5 /r" },
	{ "shrd", "rmv,rv,i8", "o 0f ac /r ib" },
	{ "shrd", "rmv,rv,cl", "o 0f ad /r" },
	{ "cmpxchg", "rm8,r8", "0f b0 /r" },
	{ "cmpxchg", "rmv,rv", "o 0f b1 /r" },
	{ "cmpxchg8b", "m64", "0f c7 /1" },
	{ "cmpxchg16b", "m128", "w 0f c7 /1 only64" },
	{ "xadd", "rm8,r8", "0f c0 /r" },
	{ "xadd", "rmv,rv", "o 0f c1 /r" },
	{ "movbe", "rv,mv", "o 0f 38 f0 /r" },
	{ "movbe", "mv,rv", "o 0f 38 f1 /r" },
	{ "movnti", "my,ry", "o 0f c3 /r" },
	{ "crc32", "r32,rm8", "f2 0f 38 f0 /r" },
	{ "crc32", "r64,rm8", "w f2 0f 38 f0 /r" },
	{ "crc32", "r32,rm16", "os16 f2 0f 38 f1 /r" },
	{ "crc32", "r32,rm32", "f2 0f 38 f1 /r" },
	{ "crc32", "r64,rm64", "w f2 0f 38 f1 /r" },
	{ "rdrand", "rv", "o 0f c7 /6" },
	{ "rdseed", "rv", "o 0f c7 /7" },
	{ "cmovCC", "rv,rmv", "o 0f 40+cc /r" },
	{ "setCC", "rm8", "0f 90+cc /0" },
	{ "jCC", "rel", "70+cc rel8" },
	{ "jCC", "rel", "0f 80+cc relz" },
	{ "jmp", "rel", "eb rel8" },
	{ "jmp", "rel", "e9 relz" },
	{ "jmp", "rmv", "d64 ff /4" },
	{ "jmp", "far", "ea farp no64" },
	{ "jmp", "mfar", "o ff /5" },
	{ "ljmp", "far", "ea farp no64" },
	{ "ljmp", "mfar", "o ff /5" },
	{ "call", "rel", "e8 relz" },
	{ "call", "rmv", "d64 ff /2" },
	{ "call", "far", "9a farp no64" },
	{ "call", "mfar", "o ff /3" },
	{ "lcall", "far", "9a farp no64" },
	{ "lcall", "mfar", "o ff /3" },
	{ "ret", "", "c3" },
	{ "ret", "i16", "c2 iw" },
	{ "retw", "", "os16 c3" },
	{ "retw", "i16", "os16 c2 iw" },
	{ "retf", "", "cb" },
	{ "retf", "i16", "ca iw" },
	{ "lret", "", "cb" },
	{ "lret", "i16", "ca iw" },
	{ "loop", "rel", "e2 rel8" },
	{ "loope", "rel", "e1 rel8" },
	{ "loopz", "rel", "e1 rel8" },
	{ "loopne", "rel", "e0 rel8" },
	{ "loopnz", "rel", "e0 rel8" },
	{ "jcxz", "rel", "as16 e3 rel8" },
	{ "jecxz", "rel", "as32 e3 rel8" },
	{ "jrcxz", "rel", "as64 e3 rel8" },
	{ "push", "rv", "d64 50+r" },
	{ "push", "rmv", "d64 ff /6" },
	{ "push", "s8", "d64 6a ib" },
	{ "push", "iz", "d64 68 iz" },
	{ "push", "es", "06 no64" },
	{ "push", "cs", "0e no64" },
	{ "push", "ss", "16 no64" },
	{ "push", "ds", "1e no64" },
	{ "push", "fs", "0f a0" },
	{ "push", "gs", "0f a8" },
	{ "pop", "rv", "d64 58+r" },
	{ "pop", "rmv", "d64 8f /0" },
	{ "pop", "es", "07 no64" },
	{ "pop", "ss", "17 no64" },
	{ "pop", "ds", "1f no64" },
	{ "pop", "fs", "0f a1" },
	{ "pop", "gs", "0f a9" },
	{ "pusha", "", "os16 60 no64" },
	{ "pushad", "", "os32 60 no64" },
	{ "popa", "", "os16 61 no64" },
	{ "popad", "", "os32 61 no64" },
	{ "pushf", "", "os16 9c" },
	{ "pushfd", "", "os32 9c no64" },
	{ "pushfq", "", "9c only64" },
	{ "popf", "", "os16 9d" },
	{ "popfd", "", "os32 9d no64" },
	{ "popfq", "", "9d only64" },
	{ "enter", "i16,i8", "c8 iw ib" },
	{ "leave", "", "c9" },
	{ "int", "i8", "cd ib" },
	{ "int3", "", "cc" },
	{ "int1", "", "f1" },
	{ "icebp", "", "f1" },
	{ "into", "", "ce no64" },
	{ "iret", "", "os16 cf" },
	{ "iretd", "", "os32 cf" },
	{ "iretq", "", "os64 cf" },
	{ "nop", "", "90" },
	{ "nop", "rmv", "o 0f 1f /0" },
	{ "nop", "rmv,rv", "o 0f 1f /r" },
	{ "pause", "", "f3 90" },
	{ "ud2", "", "0f 0b" },
	{ "ud1", "rv,rmv", "o 0f b9 /r" },
	{ "ud0", "rv,rmv", "o 0f ff /r" },
	{ "hlt", "", "f4" },
	{ "cmc", "", "f5" },
	{ "clc", "", "f8" },
	{ "stc", "", "f9" },
	{ "cli", "", "fa" },
	{ "sti", "", "fb" },
	{ "cld", "", "fc" },
	{ "std", "", "fd" },
	{ "lahf", "", "9f" },
	{ "sahf", "", "9e" },
	{ "cbw", "", "os16 98" },
	{ "cwde", "", "os32 98" },
	{ "cdqe", "", "os64 98" },
	{ "cwd", "", "os16 99" },
	{ "cdq", "", "os32 99" },
	{ "cqo", "", "os64 99" },
	{ "aaa", "", "37 no64" },
	{ "aas", "", "3f no64" },
	{ "daa", "", "27 no64" },
	{ "das", "", "2f no64" },
	{ "aam", "", "d4 0a no64" },
	{ "aam", "i8", "d4 ib no64" },
	{ "aad", "", "d5 0a no64" },
	{ "aad", "i8", "d5 ib no64" },
	{ "salc", "", "d6 no64" },
	{ "xlat", "", "d7" },
	{ "xlatb", "", "d7" },
	{ "movsb", "", "a4" },
	{ "movsw", "", "os16 a5" },
	{ "movsd", "", "os32 a5" },
	{ "movsq", "", "os64 a5" },
	{ "cmpsb", "", "a6" },
	{ "cmpsw", "", "os16 a7" },
	{ "cmpsd", "", "os32 a7" },
	{ "cmpsq", "", "os64 a7" },
	{ "stosb", "", "aa" },
	{ "stosw", "", "os16 ab" },
	{ "stosd", "", "os32 ab" },
	{ "stosq", "", "os64 ab" },
	{ "lodsb", "", "ac" },
	{ "lodsw", "", "os16 ad" },
	{ "lodsd", "", "os32 ad" },
	{ "lodsq", "", "os64 ad" },
	{ "scasb", "", "ae" },
	{ "scasw", "", "os16 af" },
	{ "scasd", "", "os32 af" },
	{ "scasq", "", "os64 af" },
	{ "insb", "", "6c" },
	{ "insw", "", "os16 6d" },
	{ "insd", "", "os32 6d" },
	{ "outsb", "", "6e" },
	{ "outsw", "", "os16 6f" },
	{ "outsd", "", "os32 6f" },
	{ "in", "al,i8", "e4 ib" },
	{ "in", "ax,i8", "os16 e5 ib" },
	{ "in", "eax,i8", "os32 e5 ib" },
	{ "in", "al,dx", "ec" },
	{ "in", "ax,dx", "os16 ed" },
	{ "in", "eax,dx", "os32 ed" },
	{ "out", "i8,al", "e6 ib" },
	{ "out", "i8,ax", "os16 e7 ib" },
	{ "out", "i8,eax", "os32 e7 ib" },
	{ "out", "dx,al", "ee" },
	{ "out", "dx,ax", "os16 ef" },
	{ "out", "dx,eax", "os32 ef" },
	{ "bound", "rv,m", "o 62 /r no64" },
	{ "arpl", "rm16,r16", "63 /r no64" },
	{ "lds", "rv,m", "o c5 /r no64" },
	{ "les", "rv,m", "o c4 /r no64" },
	{ "lss", "rv,m", "o 0f b2 /r" },
	{ "lfs", "rv,m", "o 0f b4 /r" },
	{ "lgs", "rv,m", "o 0f b5 /r" },
	// system instructions
	{ "sldt", "rvm16", "o 0f 00 /0" },
	{ "str", "rvm16", "o 0f 00 /1" },
	{ "lldt", "rm16", "0f 00 /2" },
	{ "ltr", "rm16", "0f 00 /3" },
	{ "verr", "rm16", "0f 00 /4" },
	{ "verw", "rm16", "0f 00 /5" },
	{ "sgdt", "m", "0f 01 /0" },
	{ "sidt", "m", "0f 01 /1" },
	{ "lgdt", "m", "0f 01 /2" },
	{ "lidt", "m", "0f 01 /3" },
	{ "smsw", "rvm16", "o 0f 01 /4" },
	{ "lmsw", "rm16", "0f 01 /6" },
	{ "invlpg", "m", "0f 01 /7" },
	{ "lar", "rv,rxm16", "o 0f 02 /r" },
	{ "lsl", "rv,rxm16", "o 0f 03 /r" },
	{ "clts", "", "0f 06" },
	{ "invd", "", "0f 08" },
	{ "wbinvd", "", "0f 09" },
	{ "syscall", "", "0f 05" },
	{ "sysret", "", "0f 07" },
	{ "sysretq", "", "w 0f 07 only64" },
	{ "sysenter", "", "0f 34" },
	{ "sysexit", "", "0f 35" },
	{ "sysexitq", "", "w 0f 35 only64" },
	{ "wrmsr", "", "0f 30" },
	{ "rdtsc", "", "0f 31" },
	{ "rdmsr", "", "0f 32" },
	{ "rdpmc", "", "0f 33" },
	{ "getsec", "", "0f 37" },
	{ "cpuid", "", "0f a2" },
	{ "rsm", "", "0f aa" },
	{ "vmcall", "", "0f 01 c1" },
	{ "vmlaunch", "", "0f 01 c2" },
	{ "vmresume", "", "0f 01 c3" },
	{ "vmxoff", "", "0f 01 c4" },
	{ "monitor", "", "0f 01 c8" },
	{ "mwait", "", "0f 01 c9" },
	{ "clac", "", "0f 01 ca" },
	{ "stac", "", "0f 01 cb" },
	{ "xgetbv", "", "0f 01 d0" },
	{ "xsetbv", "", "0f 01 d1" },
	{ "xend", "", "0f 01 d5" },
	{ "xtest", "", "0f 01 d6" },
	{ "vmrun", "", "0f 01 d8" },
	{ "vmmcall", "", "0f 01 d9" },
	{ "vmload", "", "0f 01 da" },
	{ "vmsave", "", "0f 01 db" },
	{ "stgi", "", "0f 01 dc" },
	{ "clgi", "", "0f 01 dd" },
	{ "skinit", "", "0f 01 de" },
	{ "invlpga", "", "0f 01 df" },
	{ "swapgs", "", "0f 01 f8 only64" },
	{ "rdtscp", "", "0f 01 f9" },
	{ "vmptrld", "m64", "0f c7 /6" },
	{ "vmptrst", "m64", "0f c7 /7" },
	{ "vmclear", "m64", "66 0f c7 /6" },
	{ "vmxon", "m64", "f3 0f c7 /6" },
	{ "endbr32", "", "f3 0f 1e fb" },
	{ "endbr64", "", "f3 0f 1e fa" },
	{ "lfence", "", "0f ae e8" },
	{ "mfence", "", "0f ae f0" },
	{ "sfence", "", "0f ae f8" },
	{ "fxsave", "m", "0f ae /0" },
	{ "fxrstor", "m", "0f ae /1" },
	{ "fxsave64", "m", "w 0f ae /0 only64" },
	{ "fxrstor64", "m", "w 0f ae /1 only64" },
	{ "ldmxcsr", "m32", "0f ae /2 @m1" },
	{ "stmxcsr", "m32", "0f ae /3 @m1" },
	{ "xsave", "m", "0f ae /4" },
	{ "xrstor", "m", "0f ae /5" },
	{ "xsaveopt", "m", "0f ae /6" },
	{ "xsave64", "m", "w 0f ae /4 only64" },
	{ "xrstor64", "m", "w 0f ae /5 only64" },
	{ "xsaveopt64", "m", "w 0f ae /6 only64" },
	{ "xrstors", "m", "0f c7 /3" },
	{ "xsavec", "m", "0f c7 /4" },
	{ "xsaves", "m", "0f c7 /5" },
	{ "clflush", "m", "0f ae /7" },
	{ "clflushopt", "m", "66 0f ae /7" },
	{ "clwb", "m", "66 0f ae /6" },
	{ "prefetchnta", "m", "0f 18 /0" },
	{ "prefetcht0", "m", "0f 18 /1" },
	{ "prefetcht1", "m", "0f 18 /2" },
	{ "prefetcht2", "m", "0f 18 /3" },
	{ "prefetch", "m", "0f 0d /0" },
	{ "prefetchw", "m", "0f 0d /1" },
	{ "emms", "", "0f 77" },
	{ "femms", "", "0f 0e" },
	// x87
	X86_FARITH("fadd", "fiadd", "0", "c0", "c0", "c0", "c1"),
	X86_FARITH("fmul", "fimul", "1", "c8", "c8", "c8", "c9"),
	X86_FARITH("fsub", "fisub", "4", "e0", "e8", "e8", "e9"),
	X86_FARITH("fsubr", "fisubr", "5", "e8", "e0", "e0", "e1"),
	X86_FARITH("fdiv", "fidiv", "6", "f0", "f8", "f8", "f9"),
	X86_FARITH("fdivr", "fidivr", "7", "f8", "f0", "f0", "f1"),
	{ "fcom", "m32", "d8 /2" },
	{ "fcom", "m64", "dc /2" },
	{ "fcom", "st", "d8 d0+r" },
	{ "fcom", "st0,st", "d8 d0+r" },
	{ "fcom", "", "d8 d1" },
	{ "fcomp", "m32", "d8 /3" },
	{ "fcomp", "m64", "dc /3" },
	{ "fcomp", "st", "d8 d8+r" },
	{ "fcomp", "st0,st", "d8 d8+r" },
	{ "fcomp", "", "d8 d9" },
	{ "fcompp", "", "de d9" },
	{ "ficom", "m32", "da /2" },
	{ "ficom", "m16", "de /2" },
	{ "ficomp", "m32", "da /3" },
	{ "ficomp", "m16", "de /3" },
	{ "fucom", "st", "dd e0+r" },
	{ "fucom", "st0,st", "dd e0+r" },
	{ "fucom", "", "dd e1" },
	{ "fucomp", "st", "dd e8+r" },
	{ "fucomp", "st0,st", "dd e8+r" },
	{ "fucomp", "", "dd e9" },
	{ "fucompp", "", "da e9" },
	{ "fcomi", "st0,st", "db f0+r" },
	{ "fcomi", "st", "db f0+r" },
	{ "fcomip", "st0,st", "df f0+r" },
	{ "fcomip", "st", "df f0+r" },
	{ "fucomi", "st0,st", "db e8+r" },
	{ "fucomi", "st", "db e8+r" },
	{ "fucomip", "st0,st", "df e8+r" },
	{ "fucomip", "st", "df e8+r" },
	{ "fcmovb", "st0,st", "da c0+r" },
	{ "fcmove", "st0,st", "da c8+r" },
	{ "fcmovbe", "st0,st", "da d0+r" },
	{ "fcmovu", "st0,st", "da d8+r" },
	{ "fcmovnb", "st0,st", "db c0+r" },
	{ "fcmovne", "st0,st", "db c8+r" },
	{ "fcmovnbe", "st0,st", "db d0+r" },
	{ "fcmovnu", "st0,st", "db d8+r" },
	{ "fld", "m32", "d9 /0" },
	{ "fld", "m64", "dd /0" },
	{ "fld", "m80", "db /5" },
	{ "fld", "st", "d9 c0+r" },
	{ "fst", "m32", "d9 /2" },
	{ "fst", "m64", "dd /2" },
	{ "fst", "st", "dd d0+r" },
	{ "fstp", "m32", "d9 /3" },
	{ "fstp", "m64", "dd /3" },
	{ "fstp", "m80", "db /7" },
	{ "fstp", "st", "dd d8+r" },
	{ "fild", "m16", "df /0" },
	{ "fild", "m32", "db /0" },
	{ "fild", "m64", "df /5" },
	{ "fist", "m16", "df /2" },
	{ "fist", "m32", "db /2" },
	{ "fistp", "m16", "df /3" },
	{ "fistp", "m32", "db /3" },
	{ "fistp", "m64", "df /7" },
	{ "fisttp", "m16", "df /1" },
	{ "fisttp", "m32", "db /1" },
	{ "fisttp", "m64", "dd /1" },
	{ "fbld", "m80", "df /4" },
	{ "fbstp", "m80", "df /6" },
	{ "fxch", "st", "d9 c8+r" },
	{ "fxch", "st0,st", "d9 c8+r" },
	{ "fxch", "", "d9 c9" },
	{ "ffree", "st", "dd c0+r" },
	{ "ffreep", "st", "df c0+r" },
	{ "fldcw", "m16", "d9 /5" },
	{ "fnstcw", "m16", "d9 /7" },
	{ "fstcw", "m16", "9b d9 /7" },
	{ "fnstsw", "ax", "df e0" },
	{ "fnstsw", "m16", "dd /7" },
	{ "fstsw", "ax", "9b df e0" },
	{ "fstsw", "m16", "9b dd /7" },
	{ "fldenv", "m", "d9 /4" },
	{ "fnstenv", "m", "d9 /6" },
	{ "fstenv", "m", "9b d9 /6" },
	{ "frstor", "m", "dd /4" },
	{ "fnsave", "m", "dd /6" },
	{ "fsave", "m", "9b dd /6" },
	{ "fninit", "", "db e3" },
	{ "finit", "", "9b db e3" },
	{ "fnclex", "", "db e2" },
	{ "fclex", "", "9b db e2" },
	{ "fwait", "", "9b" },
	{ "wait", "", "9b" },
	{ "fnop", "", "d9 d0" },
	{ "fchs", "", "d9 e0" },
	{ "fabs", "", "d9 e1" },
	{ "ftst", "", "d9 e4" },
	{ "fxam", "", "d9 e5" },
	{ "fld1", "", "d9 e8" },
	{ "fldl2t", "", "d9 e9" },
	{ "fldl2e", "", "d9 ea" },
	{ "fldpi", "", "d9 eb" },
	{ "fldlg2", "", "d9 ec" },
	{ "fldln2", "", "d9 ed" },
	{ "fldz", "", "d9 ee" },
	{ "f2xm1", "", "d9 f0" },
	{ "fyl2x", "", "d9 f1" },
	{ "fptan", "", "d9 f2" },
	{ "fpatan", "", "d9 f3" },
	{ "fxtract", "", "d9 f4" },
	{ "fprem1", "", "d9 f5" },
	{ "fdecstp", "", "d9 f6" },
	{ "fincstp", "", "d9 f7" },
	{ "fprem", "", "d9 f8" },
	{ "fyl2xp1", "", "d9 f9" },
	{ "fsqrt", "", "d9 fa" },
	{ "fsincos", "", "d9 fb" },
	{ "frndint", "", "d9 fc" },
	{ "fscale", "", "d9 fd" },
	{ "fsin", "", "d9 fe" },
	{ "fcos", "", "d9 ff" },
	// sse
	X86_SSE4("add", "58"),
	X86_SSE4("mul", "59"),
	X86_SSE4("sub", "5c"),
	X86_SSE4("min", "5d"),
	X86_SSE4("div", "5e"),
	X86_SSE4("max", "5f"),
	X86_SSE2("and", "54"),
	X86_SSE2("andn", "55"),
	X86_SSE2("or", "56"),
	X86_SSE2("xor", "57"),
	X86_SSE2("unpckl", "14"),
	X86_SSE2("unpckh", "15"),
	{ "sqrtps", "x,xm128", "0f 51 /r @m" },
	{ "sqrtpd", "x,xm128", "66 0f 51 /r @m" },
	{ "sqrtss", "x,xm32", "f3 0f 51 /r @n1" },
	{ "sqrtsd", "x,xm64", "f2 0f 51 /r @n1" },
	{ "rsqrtps", "x,xm128", "0f 52 /r @m" },
	{ "rsqrtss", "x,xm32", "f3 0f 52 /r @n1" },
	{ "rcpps", "x,xm128", "0f 53 /r @m" },
	{ "rcpss", "x,xm32", "f3 0f 53 /r @n1" },
	{ "cmpps", "x,xm128,i8", "0f c2 /r ib @n" },
	{ "cmppd", "x,xm128,i8", "66 0f c2 /r ib @n" },
	{ "cmpss", "x,xm32,i8", "f3 0f c2 /r ib @n1" },
	{ "cmpsd", "x,xm64,i8", "f2 0f c2 /r ib @n1" },
	{ "shufps", "x,xm128,i8", "0f c6 /r ib @n" },
	{ "shufpd", "x,xm128,i8", "66 0f c6 /r ib @n" },
	{ "comiss", "x,xm32", "0f 2f /r @m1" },
	{ "comisd", "x,xm64", "66 0f 2f /r @m1" },
	{ "ucomiss", "x,xm32", "0f 2e /r @m1" },
	{ "ucomisd", "x,xm64", "66 0f 2e /r @m1" },
	{ "movaps", "x,xm128", "0f 28 /r @m" },
	{ "movaps", "m128,x", "0f 29 /r @m" },
	{ "movapd", "x,xm128", "66 0f 28 /r @m" },
	{ "movapd", "m128,x", "66 0f 29 /r @m" },
	{ "movups", "x,xm128", "0f 10 /r @m" },
	{ "movups", "m128,x", "0f 11 /r @m" },
	{ "movupd", "x,xm128", "66 0f 10 /r @m" },
	{ "movupd", "m128,x", "66 0f 11 /r @m" },
	{ "movss", "x,xm32", "f3 0f 10 /r" },
	{ "movss", "m32,x", "f3 0f 11 /r" },
	{ "movsd", "x,xm64", "f2 0f 10 /r" },
	{ "movsd", "m64,x", "f2 0f 11 /r" },
	{ "vmovss", "x,x,x", "vex l0 pf3 m0f w0 v1 10 /r" },
	{ "vmovss", "x,m32", "vex l0 pf3 m0f w0 10 /r" },
	{ "vmovss", "m32,x", "vex l0 pf3 m0f w0 11 /r" },
	{ "vmovsd", "x,x,x", "vex l0 pf2 m0f w0 v1 10 /r" },
	{ "vmovsd", "x,m64", "vex l0 pf2 m0f w0 10 /r" },
	{ "vmovsd", "m64,x", "vex l0 pf2 m0f w0 11 /r" },
	{ "movlps", "x,m64", "0f 12 /r @n1" },
	{ "movlps", "m64,x", "0f 13 /r @m1" },
	{ "movhlps", "x,x", "0f 12 /r @n1" },
	{ "movhps", "x,m64", "0f 16 /r @n1" },
	{ "movhps", "m64,x", "0f 17 /r @m1" },
	{ "movlhps", "x,x", "0f 16 /r @n1" },
	{ "movlpd", "x,m64", "66 0f 12 /r @n1" },
	{ "movlpd", "m64,x", "66 0f 13 /r @m1" },
	{ "movhpd", "x,m64", "66 0f 16 /r @n1" },
	{ "movhpd", "m64,x", "66 0f 17 /r @m1" },
	{ "movmskps", "ry,x", "0f 50 /r @m" },
	{ "movmskpd", "ry,x", "66 0f 50 /r @m" },
	{ "movntps", "m128,x", "0f 2b /r @m" },
	{ "movntpd", "m128,x", "66 0f 2b /r @m" },
	{ "movntss", "m32,x", "f3 0f 2b /r" },
	{ "movntsd", "m64,x", "f2 0f 2b /r" },
	{ "movntq", "m64,mm", "0f e7 /r" },
	{ "movntdq", "m128,x", "66 0f e7 /r @m" },
	{ "movntdqa", "x,m128", "66 0f 38 2a /r @m1" },
	{ "maskmovq", "mm,mm", "0f f7 /r" },
	{ "maskmovdqu", "x,x", "66 0f f7 /r @m1" },
	{ "cvtpi2ps", "x,mmm64", "0f 2a /r" },
	{ "cvtpi2pd", "x,mmm64", "66 0f 2a /r" },
	{ "cvtps2pi", "mm,xm64", "0f 2d /r" },
	{ "cvttps2pi", "mm,xm64", "0f 2c /r" },
	{ "cvtpd2pi", "mm,xm128", "66 0f 2d /r" },
	{ "cvttpd2pi", "mm,xm128", "66 0f 2c /r" },
	{ "cvtsi2ss", "x,rmy", "o f3 0f 2a /r @n1" },
	{ "cvtsi2sd", "x,rmy", "o f2 0f 2a /r @n1" },
	{ "cvtss2si", "ry,xm32", "o f3 0f 2d /r @m1" },
	{ "cvttss2si", "ry,xm32", "o f3 0f 2c /r @m1" },
	{ "cvtsd2si", "ry,xm64", "o f2 0f 2d /r @m1" },
	{ "cvttsd2si", "ry,xm64", "o f2 0f 2c /r @m1" },
	{ "cvtps2pd", "x,xm64", "0f 5a /r @m1" },
	{ "cvtpd2ps", "x,xm128", "66 0f 5a /r @m1" },
	{ "cvtss2sd", "x,xm32", "f3 0f 5a /r @n1" },
	{ "cvtsd2ss", "x,xm64", "f2 0f 5a /r @n1" },
	{ "cvtdq2ps", "x,xm128", "0f 5b /r @m" },
	{ "cvtps2dq", "x,xm128", "66 0f 5b /r @m" },
	{ "cvttps2dq", "x,xm128", "f3 0f 5b /r @m" },
	{ "cvtdq2pd", "x,xm64", "f3 0f e6 /r @m1" },
	{ "cvtpd2dq", "x,xm128", "f2 0f e6 /r @m1" },
	{ "cvttpd2dq", "x,xm128", "66 0f e6 /r @m1" },
	{ "addsubps", "x,xm128", "f2 0f d0 /r @n" },
	{ "addsubpd", "x,xm128", "66 0f d0 /r @n" },
	{ "haddps", "x,xm128", "f2 0f 7c /r @n" },
	{ "haddpd", "x,xm128", "66 0f 7c /r @n" },
	{ "hsubps", "x,xm128", "f2 0f 7d /r @n" },
	{ "hsubpd", "x,xm128", "66 0f 7d /r @n" },
	{ "lddqu", "x,m128", "f2 0f f0 /r @m" },
	{ "movddup", "x,xm64", "f2 0f 12 /r @m1" },
	{ "movshdup", "x,xm128", "f3 0f 16 /r @m" },
	{ "movsldup", "x,xm128", "f3 0f 12 /r @m" },
	// mmx and sse integer instructions
	{ "punpcklbw", "mm,mmm32", "0f 60 /r" },
	{ "punpcklbw", "x,xm128", "66 0f 60 /r @n" },
	{ "punpcklwd", "mm,mmm32", "0f 61 /r" },
	{ "punpcklwd", "x,xm128", "66 0f 61 /r @n" },
	{ "punpckldq", "mm,mmm32", "0f 62 /r" },
	{ "punpckldq", "x,xm128", "66 0f 62 /r @n" },
	X86_MMX("packsswb", "63"),
	X86_MMX("pcmpgtb", "64"),
	X86_MMX("pcmpgtw", "65"),
	X86_MMX("pcmpgtd", "66"),
	X86_MMX("packuswb", "67"),
	X86_MMX("punpckhbw", "68"),
	X86_MMX("punpckhwd", "69"),
	X86_MMX("punpckhdq", "6a"),
	X86_MMX("packssdw", "6b"),
	{ "punpcklqdq", "x,xm128", "66 0f 6c /r @n" },
	{ "punpckhqdq", "x,xm128", "66 0f 6d /r @n" },
	X86_MMX("pcmpeqb", "74"),
	X86_MMX("pcmpeqw", "75"),
	X86_MMX("pcmpeqd", "76"),
	X86_MMX("paddq", "d4"),
	X86_MMX("pmullw", "d5"),
	X86_MMX("psubusb", "d8"),
	X86_MMX("psubusw", "d9"),
	X86_MMX("pminub", "da"),
	X86_MMX("pand", "db"),
	X86_MMX("paddusb", "dc"),
	X86_MMX("paddusw", "dd"),
	X86_MMX("pmaxub", "de"),
	X86_MMX("pandn", "df"),
	X86_MMX("pavgb", "e0"),
	X86_MMX("pavgw", "e3"),
	X86_MMX("pmulhuw", "e4"),
	X86_MMX("pmulhw", "e5"),
	X86_MMX("psubsb", "e8"),
	X86_MMX("psubsw", "e9"),
	X86_MMX("pminsw", "ea"),
	X86_MMX("por", "eb"),
	X86_MMX("paddsb", "ec"),
	X86_MMX("paddsw", "ed"),
	X86_MMX("pmaxsw", "ee"),
	X86_MMX("pxor", "ef"),
	X86_MMX("pmuludq", "f4"),
	X86_MMX("pmaddwd", "f5"),
	X86_MMX("psadbw", "f6"),
	X86_MMX("psubb", "f8"),
	X86_MMX("psubw", "f9"),
	X86_MMX("psubd", "fa"),
	X86_MMX("psubq", "fb"),
	X86_MMX("paddb", "fc"),
	X86_MMX("paddw", "fd"),
	X86_MMX("paddd", "fe"),
	X86_MMX_SHIFT("psrlw", "d1", "71", "2"),
	X86_MMX_SHIFT("psraw", "e1", "71", "4"),
	X86_MMX_SHIFT("psllw", "f1", "71", "6"),
	X86_MMX_SHIFT("psrld", "d2", "72", "2"),
	X86_MMX_SHIFT("psrad", "e2", "72", "4"),
	X86_MMX_SHIFT("pslld", "f2", "72", "6"),
	X86_MMX_SHIFT("psrlq", "d3", "73", "2"),
	X86_MMX_SHIFT("psllq", "f3", "73", "6"),
	{ "psrldq", "x,i8", "66 0f 73 /3 ib @d" },
	{ "pslldq", "x,i8", "66 0f 73 /7 ib @d" },
	{ "pmovmskb", "ry,mm", "0f d7 /r" },
	{ "pmovmskb", "ry,x", "66 0f d7 /r @m" },
	{ "pshufw", "mm,mmm64,i8", "0f 70 /r ib" },
	{ "pshufd", "x,xm128,i8", "66 0f 70 /r ib @m" },
	{ "pshufhw", "x,xm128,i8", "f3 0f 70 /r ib @m" },
	{ "pshuflw", "x,xm128,i8", "f2 0f 70 /r ib @m" },
	{ "pinsrw", "mm,r32m16,i8", "0f c4 /r ib" },
	{ "pinsrw", "x,r32m16,i8", "66 0f c4 /r ib @n1" },
	{ "pextrw", "ry,mm,i8", "0f c5 /r ib" },
	{ "pextrw", "ry,x,i8", "66 0f c5 /r ib @m1" },
	{ "pextrw", "m16,x,i8", "66 0f 3a 15 /r ib @m1" },
	{ "movd", "mm,rm32", "0f 6e /r" },
	{ "movd", "rm32,mm", "0f 7e /r" },
	{ "movd", "x,rm32", "66 0f 6e /r @m1" },
	{ "movd", "rm32,x", "66 0f 7e /r @m1" },
	{ "movq", "mm,mmm64", "0f 6f /r" },
	{ "movq", "mmm64,mm", "0f 7f /r" },
	{ "movq", "x,xm64", "f3 0f 7e /r @m1" },
	{ "movq", "m64,x", "66 0f d6 /r @m1" },
	{ "movq", "mm,rm64", "w 0f 6e /r" },
	{ "movq", "rm64,mm", "w 0f 7e /r" },
	{ "movq", "x,rm64", "w 66 0f 6e /r @m1" },
	{ "movq", "rm64,x", "w 66 0f 7e /r @m1" },
	{ "movdqa", "x,xm128", "66 0f 6f /r @m" },
	{ "movdqa", "m128,x", "66 0f 7f /r @m" },
	{ "movdqu", "x,xm128", "f3 0f 6f /r @m" },
	{ "movdqu", "m128,x", "f3 0f 7f /r @m" },
	{ "movq2dq", "x,mm", "f3 0f d6 /r" },
	{ "movdq2q", "mm,x", "f2 0f d6 /r" },
	// ssse3
	X86_SSSE3("pshufb", "00", "@n"),
	X86_SSSE3("phaddw", "01", "@n"),
	X86_SSSE3("phaddd", "02", "@n"),
	X86_SSSE3("phaddsw", "03", "@n"),
	X86_SSSE3("pmaddubsw", "04", "@n"),
	X86_SSSE3("phsubw", "05", "@n"),
	X86_SSSE3("phsubd", "06", "@n"),
	X86_SSSE3("phsubsw", "07", "@n"),
	X86_SSSE3("psignb", "08", "@n"),
	X86_SSSE3("psignw", "09", "@n"),
	X86_SSSE3("psignd", "0a", "@n"),
	X86_SSSE3("pmulhrsw", "0b", "@n"),
	X86_SSSE3("pabsb", "1c", "@m"),
	X86_SSSE3("pabsw", "1d", "@m"),
	X86_SSSE3("pabsd", "1e", "@m"),
	{ "palignr", "mm,mmm64,i8", "0f 3a 0f /r ib" },
	{ "palignr", "x,xm128,i8", "66 0f 3a 0f /r ib @n" },
	// sse4
	{ "pblendvb", "x,xm128", "66 0f 38 10 /r" },
	{ "pblendvb", "x,xm128,xmm0", "66 0f 38 10 /r" },
	{ "blendvps", "x,xm128", "66 0f 38 14 /r" },
	{ "blendvps", "x,xm128,xmm0", "66 0f 38 14 /r" },
	{ "blendvpd", "x,xm128", "66 0f 38 15 /r" },
	{ "blendvpd", "x,xm128,xmm0", "66 0f 38 15 /r" },
	X86_SSE41("ptest", "17", "@m"),
	X86_PMOVX("pmovsxbw", "20", "xm64"),
	X86_PMOVX("pmovsxbd", "21", "xm32"),
	X86_PMOVX("pmovsxbq", "22", "xm16"),
	X86_PMOVX("pmovsxwd", "23", "xm64"),
	X86_PMOVX("pmovsxwq", "24", "xm32"),
	X86_PMOVX("pmovsxdq", "25", "xm64"),
	X86_SSE41("pmuldq", "28", "@n"),
	X86_SSE41("pcmpeqq", "29", "@n"),
	X86_SSE41("packusdw", "2b", "@n"),
	X86_PMOVX("pmovzxbw", "30", "xm64"),
	X86_PMOVX("pmovzxbd", "31", "xm32"),
	X86_PMOVX("pmovzxbq", "32", "xm16"),
	X86_PMOVX("pmovzxwd", "33", "xm64"),
	X86_PMOVX("pmovzxwq", "34", "xm32"),
	X86_PMOVX("pmovzxdq", "35", "xm64"),
	X86_SSE41("pcmpgtq", "37", "@n"),
	X86_SSE41("pminsb", "38", "@n"),
	X86_SSE41("pminsd", "39", "@n"),
	X86_SSE41("pminuw", "3a", "@n"),
	X86_SSE41("pminud", "3b", "@n"),
	X86_SSE41("pmaxsb", "3c", "@n"),
	X86_SSE41("pmaxsd", "3d", "@n"),
	X86_SSE41("pmaxuw", "3e", "@n"),
	X86_SSE41("pmaxud", "3f", "@n"),
	X86_SSE41("pmulld", "40", "@n"),
	X86_SSE41("phminposuw", "41", "@m1"),
	X86_SSE41("aesimc", "db", "@m1"),
	X86_SSE41("aesenc", "dc", "@n1"),
	X86_SSE41("aesenclast", "dd", "@n1"),
	X86_SSE41("aesdec", "de", "@n1"),
	X86_SSE41("aesdeclast", "df", "@n1"),
	{ "roundps", "x,xm128,i8", "66 0f 3a 08 /r ib @m" },
	{ "roundpd", "x,xm128,i8", "66 0f 3a 09 /r ib @m" },
	{ "roundss", "x,xm32,i8", "66 0f 3a 0a /r ib @n1" },
	{ "roundsd", "x,xm64,i8", "66 0f 3a 0b /r ib @n1" },
	{ "blendps", "x,xm128,i8", "66 0f 3a 0c /r ib @n" },
	{ "blendpd", "x,xm128,i8", "66 0f 3a 0d /r ib @n" },
	{ "pblendw", "x,xm128,i8", "66 0f 3a 0e /r ib @n" },
	{ "pextrb", "rym8,x,i8", "66 0f 3a 14 /r ib @m1" },
	{ "pextrd", "rm32,x,i8", "66 0f 3a 16 /r ib @m1" },
	{ "pextrq", "rm64,x,i8", "w 66 0f 3a 16 /r ib @m1" },
	{ "extractps", "rm32,x,i8", "66 0f 3a 17 /r ib @m1" },
	{ "extractps", "r64,x,i8", "66 0f 3a 17 /r ib @m1" },
	{ "pinsrb", "x,r32m8,i8", "66 0f 3a 20 /r ib @n1" },
	{ "insertps", "x,xm32,i8", "66 0f 3a 21 /r ib @n1" },
	{ "pinsrd", "x,rm32,i8", "66 0f 3a 22 /r ib @n1" },
	{ "pinsrq", "x,rm64,i8", "w 66 0f 3a 22 /r ib @n1" },
	{ "dpps", "x,xm128,i8", "66 0f 3a 40 /r ib @n" },
	{ "dppd", "x,xm128,i8", "66 0f 3a 41 /r ib @n1" },
	{ "mpsadbw", "x,xm128,i8", "66 0f 3a 42 /r ib @n" },
	{ "pclmulqdq", "x,xm128,i8", "66 0f 3a 44 /r ib @n1" },
	{ "pcmpestrm", "x,xm128,i8", "66 0f 3a 60 /r ib @m1" },
	{ "pcmpestri", "x,xm128,i8", "66 0f 3a 61 /r ib @m1" },
	{ "pcmpistrm", "x,xm128,i8", "66 0f 3a 62 /r ib @m1" },
	{ "pcmpistri", "x,xm128,i8", "66 0f 3a 63 /r ib @m1" },
	{ "aeskeygenassist", "x,xm128,i8", "66 0f 3a df /r ib @m1" },
	{ "extrq", "x,i8,i8", "66 0f 78 /0 ib ib" },
	{ "extrq", "x,x", "66 0f 79 /r" },
	{ "insertq", "x,x,i8,i8", "f2 0f 78 /r ib ib" },
	{ "insertq", "x,x", "f2 0f 79 /r" },
	// avx
	{ "vzeroupper", "", "vex l0 m0f w0 77" },
	{ "vzeroall", "", "vex l1 m0f w0 77" },
	{ "vbroadcastss", "xy,m32", "vex lv p66 m0f38 w0 18 /r" },
	{ "vbroadcastss", "xy,x", "vex lv p66 m0f38 w0 18 /r" },
	{ "vbroadcastsd", "y,xm64", "vex l1 p66 m0f38 w0 19 /r" },
	{ "vbroadcastf128", "y,m128", "vex l1 p66 m0f38 w0 1a /r" },
	{ "vinsertf128", "y,y,xm128,i8", "vex l1 p66 m0f3a w0 v1 18 /r ib" },
	{ "vextractf128", "xm128,y,i8", "vex l1 p66 m0f3a w0 19 /r ib" },
	{ "vperm2f128", "y,y,ym256,i8", "vex l1 p66 m0f3a w0 v1 06 /r ib" },
	{ "vpermilps", "xy,xy,xym", "vex lv p66 m0f38 w0 v1 0c /r" },
	{ "vpermilps", "xy,xym,i8", "vex lv p66 m0f3a w0 04 /r ib" },
	{ "vpermilpd", "xy,xy,xym", "vex lv p66 m0f38 w0 v1 0d /r" },
	{ "vpermilpd", "xy,xym,i8", "vex lv p66 m0f3a w0 05 /r ib" },
	{ "vtestps", "xy,xym", "vex lv p66 m0f38 w0 0e /r" },
	{ "vtestpd", "xy,xym", "vex lv p66 m0f38 w0 0f /r" },
	{ "vmaskmovps", "xy,xy,mxy", "vex lv p66 m0f38 w0 v1 2c /r" },
	{ "vmaskmovps", "mxy,xy,xy", "vex lv p66 m0f38 w0 v1 2e /r" },
	{ "vmaskmovpd", "xy,xy,mxy", "vex lv p66 m0f38 w0 v1 2d /r" },
	{ "vmaskmovpd", "mxy,xy,xy", "vex lv p66 m0f38 w0 v1 2f /r" },
	{ "vblendvps", "xy,xy,xym,xy", "vex lv p66 m0f3a w0 v1 s3 4a /r" },
	{ "vblendvpd", "xy,xy,xym,xy", "vex lv p66 m0f3a w0 v1 s3 4b /r" },
	{ "vpblendvb", "x,x,xm128,x", "vex l0 p66 m0f3a w0 v1 s3 4c /r" },
	{ "vcvtph2ps", "x,xm64", "vex l0 p66 m0f38 w0 13 /r" },
	{ "vcvtph2ps", "y,xm128", "vex l1 p66 m0f38 w0 13 /r" },
	{ "vcvtps2ph", "xm64,x,i8", "vex l0 p66 m0f3a w0 1d /r ib" },
	{ "vcvtps2ph", "xm128,y,i8", "vex l1 p66 m0f3a w0 1d /r ib" },
	X86_FMA3P("madd", "98", "a8", "b8"),
	X86_FMA3S("madd", "99", "a9", "b9"),
	X86_FMA3P("msub", "9a", "aa", "ba"),
	X86_FMA3S("msub", "9b", "ab", "bb"),
	X86_FMA3P("nmadd", "9c", "ac", "bc"),
	X86_FMA3S("nmadd", "9d", "ad", "bd"),
	X86_FMA3P("nmsub", "9e", "ae", "be"),
	X86_FMA3S("nmsub", "9f", "af", "bf"),
	X86_FMA3P("maddsub", "96", "a6", "b6"),
	X86_FMA3P("msubadd", "97", "a7", "b7"),
	X86_FMA4P("vfmaddsubps", "5c"),
	X86_FMA4P("vfmaddsubpd", "5d"),
	X86_FMA4P("vfmsubaddps", "5e"),
	X86_FMA4P("vfmsubaddpd", "5f"),
	X86_FMA4P("vfmaddps", "68"),
	X86_FMA4P("vfmaddpd", "69"),
	X86_FMA4S("vfmaddss", "6a", "xm32"),
	X86_FMA4S("vfmaddsd", "6b", "xm64"),
	X86_FMA4P("vfmsubps", "6c"),
	X86_FMA4P("vfmsubpd", "6d"),
	X86_FMA4S("vfmsubss", "6e", "xm32"),
	X86_FMA4S("vfmsubsd", "6f", "xm64"),
	X86_FMA4P("vfnmaddps", "78"),
	X86_FMA4P("vfnmaddpd", "79"),
	X86_FMA4S("vfnmaddss", "7a", "xm32"),
	X86_FMA4S("vfnmaddsd", "7b", "xm64"),
	X86_FMA4P("vfnmsubps", "7c"),
	X86_FMA4P("vfnmsubpd", "7d"),
	X86_FMA4S("vfnmsubss", "7e", "xm32"),
	X86_FMA4S("vfnmsubsd", "7f", "xm64"),
	// xop
	{ "vfrczps", "xy,xym", "xop lv m09 w0 80 /r" },
	{ "vfrczpd", "xy,xym", "xop lv m09 w0 81 /r" },
	{ "vfrczss", "x,xm32", "xop l0 m09 w0 82 /r" },
	{ "vfrczsd", "x,xm64", "xop l0 m09 w0 83 /r" },
	X86_XOP2("vphaddbw", "c1"),
	X86_XOP2("vphaddbd", "c2"),
	X86_XOP2("vphaddbq", "c3"),
	X86_XOP2("vphaddwd", "c6"),
	X86_XOP2("vphaddwq", "c7"),
	X86_XOP2("vphadddq", "cb"),
	X86_XOP2("vphaddubw", "d1"),
	X86_XOP2("vphaddubd", "d2"),
	X86_XOP2("vphaddubq", "d3"),
	X86_XOP2("vphadduwd", "d6"),
	X86_XOP2("vphadduwq", "d7"),
	X86_XOP2("vphaddudq", "db"),
	X86_XOP2("vphsubbw", "e1"),
	X86_XOP2("vphsubwd", "e2"),
	X86_XOP2("vphsubdq", "e3"),
	{ "vpcmov", "xy,xy,xym,xy", "xop lv m08 w0 v1 s3 a2 /r" },
	{ "vpcmov", "xy,xy,xy,xym", "xop lv m08 w1 v1 s2 a2 /r" },
	{ "vpperm", "x,x,xm128,x", "xop l0 m08 w0 v1 s3 a3 /r" },
	{ "vpperm", "x,x,x,xm128", "xop l0 m08 w1 v1 s2 a3 /r" },
	X86_XOP4("vpmacssww", "85"),
	X86_XOP4("vpmacsswd", "86"),
	X86_XOP4("vpmacssdql", "87"),
	X86_XOP4("vpmacssdd", "8e"),
	X86_XOP4("vpmacssdqh", "8f"),
	X86_XOP4("vpmacsww", "95"),
	X86_XOP4("vpmacswd", "96"),
	X86_XOP4("vpmacsdql", "97"),
	X86_XOP4("vpmacsdd", "9e"),
	X86_XOP4("vpmacsdqh", "9f"),
	X86_XOP4("vpmadcsswd", "a6"),
	X86_XOP4("vpmadcswd", "b6"),
	X86_XOPSH("vprotb", "90"),
	X86_XOPSH("vprotw", "91"),
	X86_XOPSH("vprotd", "92"),
	X86_XOPSH("vprotq", "93"),
	X86_XOPSH("vpshlb", "94"),
	X86_XOPSH("vpshlw", "95"),
	X86_XOPSH("vpshld", "96"),
	X86_XOPSH("vpshlq", "97"),
	X86_XOPSH("vpshab", "98"),
	X86_XOPSH("vpshaw", "99"),
	X86_XOPSH("vpshad", "9a"),
	X86_XOPSH("vpshaq", "9b"),
	{ "vprotb", "x,xm128,i8", "xop l0 m08 w0 c0 /r ib" },
	{ "vprotw", "x,xm128,i8", "xop l0 m08 w0 c1 /r ib" },
	{ "vprotd", "x,xm128,i8", "xop l0 m08 w0 c2 /r ib" },
	{ "vprotq", "x,xm128,i8", "xop l0 m08 w0 c3 /r ib" },
	X86_XOPCOM("vpcomb", "cc"),
	X86_XOPCOM("vpcomw", "cd"),
	X86_XOPCOM("vpcomd", "ce"),
	X86_XOPCOM("vpcomq", "cf"),
	X86_XOPCOM("vpcomub", "ec"),
	X86_XOPCOM("vpcomuw", "ed"),
	X86_XOPCOM("vpcomud", "ee"),
	X86_XOPCOM("vpcomuq", "ef"),
};

/**
 * \brief Returns true when \p value fits in \p size bytes, signed or unsigned.
 */
static bool x86_fits(ut64 value, int size) {
	if (size >= 8) {
		return true;
	}
	st64 v = (st64)value;
	st64 bits = size * 8;
	return v >= -(1LL << (bits - 1)) && v < (1LL << bits);
}

/**
 * \brief Returns true when \p value fits in \p size bytes as a signed number.
 */
static bool x86_fits_signed(st64 value, int size) {
	if (size >= 8) {
		return true;
	}
	st64 bits = size * 8;
	return value >= -(1LL << (bits - 1)) && value < (1LL << (bits - 1));
}

/**
 * \brief Returns the mask of the \p size low bytes.
 */
static ut64 x86_mask(int size) {
	return size >= 8 ? UT64_MAX : (1ULL << (size * 8)) - 1;
}

/**
 * \brief Returns \p s without the leading white spaces.
 */
static char *x86_skip(RZ_NONNULL char *s) {
	while (IS_WHITECHAR(*s)) {
		s++;
	}
	return s;
}

/**
 * \brief Removes the trailing white spaces of \p s and returns it without the leading ones.
 */
static char *x86_trim(RZ_NONNULL char *s) {
	s = x86_skip(s);
	size_t len = strlen(s);
	while (len && IS_WHITECHAR(s[len - 1])) {
		s[--len] = '\0';
	}
	return s;
}

/**
 * \brief Evaluates the numeric expression \p s (i.e. `0x10`, `-1` or `(4 + 4) * 2`).
 *
 * The symbols are replaced with their values by the caller, so a name is an error.
 */
static bool x86_eval(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT ut64 *value) {
	s = rz_str_trim_head_ro(s);
	if (*s == '$') {
		s++;
	}
	if (!*s) {
		return false;
	}
	for (const char *p = s; *p; p++) {
		if (*p == '"') {
			// a string is a number made of its characters
			for (p++; *p && *p != '"'; p++) {
				p += p[0] == '\\' && p[1] ? 1 : 0;
			}
			if (!*p) {
				return false;
			}
		} else if ((isalpha((ut8)*p) || *p == '_') && (p == s || !isalnum((ut8)p[-1]))) {
			// a word starting with a letter is a name, not a number
			return false;
		}
	}
	RzNumValue val;
	rz_num_value_init(&val);
	char *err = NULL;
	bool ok = rz_num_math_value(NULL, s, &val, &err) &&
		(val.kind == RZ_NUM_KIND_UT64 || (val.kind == RZ_NUM_KIND_BITVECTOR && val.val.bv && rz_bv_len(val.val.bv) <= 64));
	if (ok) {
		*value = rz_num_value_to_ut64(&val);
	}
	rz_num_value_fini(&val);
	free(err);
	return ok;
}

/**
 * \brief Parses the register name \p s.
 */
static bool x86_reg(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT X86Reg *reg) {
	static const char *gp8[] = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
	static const char *gp8rex[] = { "spl", "bpl", "sil", "dil" };
	static const char *gp16[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
	static const char *gp32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
	static const char *gp64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi" };
	static const char *seg[] = { "es", "cs", "ss", "ds", "fs", "gs" };
	memset(reg, 0, sizeof(*reg));
	for (ut8 i = 0; i < 8; i++) {
		if (!strcmp(s, gp8[i])) {
			*reg = (X86Reg){ X86_RC_GP, i, 1, false, i >= 4 };
			return true;
		}
		if (!strcmp(s, gp16[i])) {
			*reg = (X86Reg){ X86_RC_GP, i, 2, false, false };
			return true;
		}
		if (!strcmp(s, gp32[i])) {
			*reg = (X86Reg){ X86_RC_GP, i, 4, false, false };
			return true;
		}
		if (!strcmp(s, gp64[i])) {
			*reg = (X86Reg){ X86_RC_GP, i, 8, false, false };
			return true;
		}
		if (i < 4 && !strcmp(s, gp8rex[i])) {
			*reg = (X86Reg){ X86_RC_GP, (ut8)(i + 4), 1, true, false };
			return true;
		}
		if (i < 6 && !strcmp(s, seg[i])) {
			*reg = (X86Reg){ X86_RC_SEG, i, 2, false, false };
			return true;
		}
	}
	if (!strcmp(s, "rip") || !strcmp(s, "eip")) {
		*reg = (X86Reg){ X86_RC_IP, 0, s[0] == 'r' ? 8 : 4, false, false };
		return true;
	}
	static const struct {
		const char *prefix;
		X86RegClass cls;
		ut8 max;
	} numbered[] = {
		{ "xmm", X86_RC_XMM, 15 },
		{ "ymm", X86_RC_YMM, 15 },
		{ "mm", X86_RC_MM, 7 },
		{ "cr", X86_RC_CR, 15 },
		{ "dr", X86_RC_DR, 15 },
		{ "st", X86_RC_ST, 7 },
		{ "r", X86_RC_GP, 15 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(numbered); i++) {
		size_t len = strlen(numbered[i].prefix);
		if (strncmp(s, numbered[i].prefix, len)) {
			continue;
		}
		const char *p = s + len;
		bool paren = numbered[i].cls == X86_RC_ST && *p == '(';
		if (numbered[i].cls == X86_RC_ST && !*p) {
			// st is st(0)
			*reg = (X86Reg){ X86_RC_ST, 0, 10, false, false };
			return true;
		}
		p += paren ? 1 : 0;
		if (!isdigit((ut8)*p)) {
			return false;
		}
		char *end = NULL;
		unsigned long n = strtoul(p, &end, 10);
		if (paren) {
			if (*end != ')') {
				return false;
			}
			end++;
		}
		if (n > numbered[i].max) {
			return false;
		}
		*reg = (X86Reg){ numbered[i].cls, (ut8)n, 0, false, false };
		switch (numbered[i].cls) {
		case X86_RC_XMM: reg->size = 16; break;
		case X86_RC_YMM: reg->size = 32; break;
		case X86_RC_MM: reg->size = 8; break;
		case X86_RC_ST: reg->size = 10; break;
		case X86_RC_GP:
			// r8-r15 with the b/l (byte), w (word) and d (dword) suffix
			if (n < 8) {
				return false;
			}
			if (!*end) {
				reg->size = 8;
			} else if (!strcmp(end, "d")) {
				reg->size = 4;
			} else if (!strcmp(end, "w")) {
				reg->size = 2;
			} else if (!strcmp(end, "b") || !strcmp(end, "l")) {
				reg->size = 1;
				reg->rex = true;
			} else {
				return false;
			}
			return true;
		default:
			reg->size = 4;
			break;
		}
		return !*end;
	}
	return false;
}

/**
 * \brief Size keywords of the operands.
 */
static const struct {
	const char *name;
	ut8 size;
} x86_size_names[] = {
	{ "byte", 1 },
	{ "word", 2 },
	{ "dword", 4 },
	{ "fword", 6 },
	{ "qword", 8 },
	{ "tbyte", 10 },
	{ "tword", 10 },
	{ "xword", 10 },
	{ "oword", 16 },
	{ "dqword", 16 },
	{ "xmmword", 16 },
	{ "ymmword", 32 },
	{ "zmmword", 64 },
};

/**
 * \brief Returns the length of the word at the beginning of \p s.
 */
static size_t x86_word_length(RZ_NONNULL const char *s) {
	size_t n = 0;
	while (isalnum((ut8)s[n]) || s[n] == '_' || s[n] == '.') {
		n++;
	}
	return n;
}

/**
 * \brief Returns true when \p s starts with the word \p word.
 */
static bool x86_word_is(RZ_NONNULL const char *s, size_t len, RZ_NONNULL const char *word) {
	return strlen(word) == len && !strncmp(s, word, len);
}

/**
 * \brief Returns the segment register of the `seg:` prefix at the beginning of \p s or -1.
 */
static int x86_seg_prefix(RZ_NONNULL const char *s) {
	X86Reg reg;
	char name[3] = { s[0], s[0] ? s[1] : 0, 0 };
	if (s[0] && s[1] && s[2] == ':' && x86_reg(name, &reg) && reg.cls == X86_RC_SEG) {
		return reg.num;
	}
	return -1;
}

/**
 * \brief Adds the register \p reg with the scale \p scale to the memory operand \p op.
 */
static bool x86_mem_add_reg(RZ_NONNULL X86Op *op, RZ_NONNULL const X86Reg *reg, int scale, bool scaled) {
	if (reg->cls == X86_RC_IP) {
		if (op->rip || op->base >= 0 || op->index >= 0 || scaled) {
			return false;
		}
		op->rip = true;
		op->asize = reg->size;
		return true;
	}
	if (reg->cls != X86_RC_GP || reg->size == 1 || reg->rex || op->rip) {
		return false;
	}
	if (op->asize && op->asize != reg->size) {
		return false;
	}
	op->asize = reg->size;
	if (!scaled && op->base < 0) {
		op->base = reg->num;
		return true;
	}
	if (op->index >= 0) {
		return false;
	}
	op->index = reg->num;
	op->scale = scale;
	return true;
}

/**
 * \brief Parses the inside of a memory operand: `base + index * scale + disp`.
 */
static bool x86_parse_mem(RZ_NONNULL char *s, RZ_NONNULL X86Op *op) {
	s = x86_skip(s);
	int seg = x86_seg_prefix(s);
	if (seg >= 0) {
		if (op->seg >= 0) {
			return false;
		}
		op->seg = seg;
		s = x86_skip(s + 3);
	}
	if (!strncmp(s, "rel ", 4)) {
		op->rel = true;
		op->rip = true;
		s = x86_skip(s + 4);
	}
	// split in terms at the + and - outside of the parentheses
	while (*s) {
		bool neg = false;
		while (*s == '+' || *s == '-' || IS_WHITECHAR(*s)) {
			neg ^= *s == '-';
			s++;
		}
		if (!*s) {
			return false;
		}
		char *term = s;
		int depth = 0;
		while (*s && (depth || (*s != '+' && *s != '-'))) {
			depth += *s == '(' ? 1 : *s == ')' ? -1
							   : 0;
			s++;
		}
		char saved = *s;
		*s = '\0';
		char *t = x86_trim(term);
		char *star = strchr(t, '*');
		X86Reg reg;
		bool ok = true;
		if (star) {
			// reg * scale or scale * reg
			*star = '\0';
			char *a = x86_trim(t);
			char *b = x86_trim(star + 1);
			ut64 scale = 0;
			if (x86_reg(a, &reg)) {
				ok = !neg && x86_eval(b, &scale);
			} else if (x86_reg(b, &reg)) {
				ok = !neg && x86_eval(a, &scale);
			} else {
				// a number
				*star = '*';
				ok = x86_eval(t, &scale);
				op->disp += neg ? -(st64)scale : (st64)scale;
				reg.cls = X86_RC_ST;
				scale = 0;
			}
			if (ok && scale) {
				ok = (scale == 1 || scale == 2 || scale == 4 || scale == 8) &&
					x86_mem_add_reg(op, &reg, (int)scale, true);
			}
		} else if (x86_reg(t, &reg)) {
			ok = !neg && x86_mem_add_reg(op, &reg, 1, false);
		} else {
			ut64 value = 0;
			ok = x86_eval(t, &value);
			op->disp += neg ? -(st64)value : (st64)value;
		}
		*s = saved;
		if (!ok) {
			return false;
		}
	}
	if (op->rel && (op->base >= 0 || op->index >= 0)) {
		return false;
	}
	return op->index < 0 || op->scale == 1 || op->scale == 2 || op->scale == 4 || op->scale == 8;
}

/**
 * \brief Parses the operand \p s.
 */
static bool x86_parse_operand(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT X86Op *op) {
	memset(op, 0, sizeof(*op));
	op->base = op->index = op->seg = -1;
	s = x86_trim(s);
	// keywords: size, ptr, short, near, far
	for (;;) {
		size_t len = x86_word_length(s);
		if (!len) {
			break;
		}
		bool found = false;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(x86_size_names); i++) {
			if (x86_word_is(s, len, x86_size_names[i].name)) {
				op->size = x86_size_names[i].size;
				found = true;
				break;
			}
		}
		if (x86_word_is(s, len, "ptr")) {
			found = true;
		} else if (x86_word_is(s, len, "short")) {
			op->shrt = found = true;
		} else if (x86_word_is(s, len, "near")) {
			op->near = found = true;
		} else if (x86_word_is(s, len, "far")) {
			op->far = found = true;
		}
		if (!found) {
			break;
		}
		s = x86_skip(s + len);
	}
	if (!*s) {
		return false;
	}
	int seg = x86_seg_prefix(s);
	if (seg >= 0) {
		op->seg = seg;
		s = x86_skip(s + 3);
	}
	if (*s == '[') {
		size_t len = strlen(s);
		if (s[len - 1] != ']') {
			return false;
		}
		s[len - 1] = '\0';
		op->kind = X86_OP_MEM;
		return x86_parse_mem(s + 1, op);
	}
	if (seg >= 0) {
		// fs:0x30
		op->kind = X86_OP_MEM;
		return x86_parse_mem(s, op);
	}
	if (x86_reg(s, &op->reg)) {
		if (op->size && op->size != op->reg.size) {
			return false;
		}
		op->kind = X86_OP_REG;
		op->size = op->reg.size;
		return true;
	}
	char *colon = strchr(s, ':');
	if (colon) {
		// far pointer: sel:off
		ut64 sel = 0;
		*colon = '\0';
		if (!x86_eval(s, &sel) || sel > UT16_MAX || !x86_eval(colon + 1, &op->imm)) {
			return false;
		}
		op->sel = (ut16)sel;
		op->kind = X86_OP_FAR;
		return true;
	}
	op->kind = X86_OP_IMM;
	return x86_eval(s, &op->imm);
}

/**
 * \brief Parses the operand types \p s of an instruction form.
 *
 * \return The number of operands or -1.
 */
static int x86_parse_types(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT X86Type *types) {
	int n = 0;
	while (*s) {
		const char *end = strchr(s, ',');
		size_t len = end ? (size_t)(end - s) : strlen(s);
		if (n >= X86_MAX_OPS) {
			return -1;
		}
		types[n] = X86_T_NONE;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(x86_type_names); i++) {
			if (strlen(x86_type_names[i].name) == len && !strncmp(s, x86_type_names[i].name, len)) {
				types[n] = x86_type_names[i].type;
				break;
			}
		}
		if (types[n] == X86_T_NONE) {
			return -1;
		}
		n++;
		s += len + (end ? 1 : 0);
	}
	return n;
}

/**
 * \brief Parses the encoding \p s of an instruction form.
 */
static bool x86_parse_enc(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT X86Enc *e) {
	memset(e, 0, sizeof(*e));
	e->modrm = e->vvvv = e->is4 = e->reg = e->rm = -1;
	e->vl = e->vw = 0;
	static const struct {
		const char *name;
		X86AvxKind kind;
	} avx[] = {
		{ "@n", X86_AVX_N },
		{ "@n1", X86_AVX_N1 },
		{ "@m", X86_AVX_M },
		{ "@m1", X86_AVX_M1 },
		{ "@d", X86_AVX_D },
		{ "@c", X86_AVX_C },
	};
	static const struct {
		const char *name;
		X86ImmKind kind;
	} imms[] = {
		{ "ib", X86_IMM_IB },
		{ "iw", X86_IMM_IW },
		{ "id", X86_IMM_ID },
		{ "iz", X86_IMM_IZ },
		{ "iv", X86_IMM_IV },
		{ "rel8", X86_IMM_CB },
		{ "relz", X86_IMM_CZ },
		{ "farp", X86_IMM_CP },
		{ "moff", X86_IMM_MO },
	};
	while (*s) {
		while (*s == ' ') {
			s++;
		}
		size_t len = 0;
		while (s[len] && s[len] != ' ') {
			len++;
		}
		if (!len) {
			break;
		}
		char tok[16];
		if (len >= sizeof(tok)) {
			return false;
		}
		memcpy(tok, s, len);
		tok[len] = '\0';
		s += len;
		bool found = false;
		for (size_t i = 0; i < RZ_ARRAY_SIZE(imms); i++) {
			if (!strcmp(tok, imms[i].name)) {
				if (e->nimm >= (int)RZ_ARRAY_SIZE(e->imm)) {
					return false;
				}
				e->imm[e->nimm++] = imms[i].kind;
				found = true;
			}
		}
		for (size_t i = 0; i < RZ_ARRAY_SIZE(avx); i++) {
			if (!strcmp(tok, avx[i].name)) {
				e->avx = avx[i].kind;
				found = true;
			}
		}
		if (found) {
			continue;
		}
		if (!strcmp(tok, "o")) {
			e->osz = X86_OSZ_V;
		} else if (!strcmp(tok, "d64")) {
			e->osz = X86_OSZ_D64;
		} else if (!strcmp(tok, "os16")) {
			e->osz = X86_OSZ_16;
		} else if (!strcmp(tok, "os32")) {
			e->osz = X86_OSZ_32;
		} else if (!strcmp(tok, "os64")) {
			e->osz = X86_OSZ_64;
		} else if (!strcmp(tok, "w")) {
			e->rexw = true;
		} else if (!strcmp(tok, "as16")) {
			e->asz = 2;
		} else if (!strcmp(tok, "as32")) {
			e->asz = 4;
		} else if (!strcmp(tok, "as64")) {
			e->asz = 8;
		} else if (!strcmp(tok, "no64")) {
			e->no64 = true;
		} else if (!strcmp(tok, "only64")) {
			e->only64 = true;
		} else if (!strcmp(tok, "/r")) {
			e->modrm = X86_MODRM_REG;
		} else if (tok[0] == '/' && tok[1] >= '0' && tok[1] <= '7' && !tok[2]) {
			e->modrm = tok[1] - '0';
		} else if (!strcmp(tok, "vex") || !strcmp(tok, "xop")) {
			e->vex = tok[0] == 'v' ? 1 : 2;
		} else if (!strcmp(tok, "l0") || !strcmp(tok, "l1")) {
			e->vl = tok[1] - '0';
		} else if (!strcmp(tok, "lv")) {
			e->vl = -1;
		} else if (!strcmp(tok, "w0") || !strcmp(tok, "w1")) {
			e->vw = tok[1] - '0';
		} else if (!strcmp(tok, "p66")) {
			e->vpp = 1;
		} else if (!strcmp(tok, "pf3")) {
			e->vpp = 2;
		} else if (!strcmp(tok, "pf2")) {
			e->vpp = 3;
		} else if (!strcmp(tok, "m0f")) {
			e->vmap = 1;
		} else if (!strcmp(tok, "m0f38")) {
			e->vmap = 2;
		} else if (!strcmp(tok, "m0f3a")) {
			e->vmap = 3;
		} else if (!strcmp(tok, "m08") || !strcmp(tok, "m09") || !strcmp(tok, "m0a")) {
			e->vmap = (ut8)strtoul(tok + 1, NULL, 16);
		} else if (tok[0] == 'v' && tok[1] >= '0' && tok[1] <= '3' && !tok[2]) {
			e->vvvv = tok[1] - '0';
		} else if (tok[0] == 's' && tok[1] >= '0' && tok[1] <= '3' && !tok[2]) {
			e->is4 = tok[1] - '0';
		} else if (tok[0] == 'R' && tok[1] >= '0' && tok[1] <= '3' && !tok[2]) {
			e->reg = tok[1] - '0';
		} else if (tok[0] == 'M' && tok[1] >= '0' && tok[1] <= '3' && !tok[2]) {
			e->rm = tok[1] - '0';
		} else if (isxdigit((ut8)tok[0]) && isxdigit((ut8)tok[1])) {
			char hex[3] = { tok[0], tok[1], 0 };
			ut8 byte = (ut8)strtoul(hex, NULL, 16);
			bool more = *s == ' ' && isxdigit((ut8)s[1]) && isxdigit((ut8)s[2]) && (s[3] == ' ' || s[3] == '+' || !s[3]);
			if (!e->vex && !e->nop && !e->mprefix && !e->wait && more && byte == 0x9b) {
				e->wait = true;
			} else if (!e->vex && !e->nop && !e->mprefix && more && (byte == 0x66 || byte == 0xf2 || byte == 0xf3)) {
				e->mprefix = byte;
			} else {
				if (e->nop >= (int)sizeof(e->op)) {
					return false;
				}
				e->op[e->nop++] = byte;
			}
			if (!strcmp(tok + 2, "+r")) {
				e->plus_r = true;
			} else if (!strcmp(tok + 2, "+cc")) {
				e->plus_cc = true;
			} else if (tok[2]) {
				return false;
			}
		} else {
			return false;
		}
	}
	return e->nop > 0;
}

/**
 * \brief Builds the VEX form of an SSE instruction form.
 *
 * \param ops      Operand types of the SSE form
 * \param e        Encoding of the SSE form, changed into the VEX encoding
 * \param out      Operand types of the VEX form
 * \param out_size Size of \p out
 * \return true on success, false when the form has no VEX form or \p out is too small.
 */
static bool x86_avx_form(RZ_NONNULL const char *ops, RZ_NONNULL X86Enc *e, RZ_NONNULL RZ_OUT char *out, size_t out_size) {
	X86AvxKind kind = e->avx;
	if (kind == X86_AVX_NONE || e->vex) {
		return false;
	}
	e->vex = 1;
	e->vpp = e->mprefix == 0x66 ? 1 : e->mprefix == 0xf3 ? 2
		: e->mprefix == 0xf2                         ? 3
							     : 0;
	e->mprefix = 0;
	if (e->nop == 3 && e->op[1] == 0x38) {
		e->vmap = 2;
	} else if (e->nop == 3 && e->op[1] == 0x3a) {
		e->vmap = 3;
	} else if (e->nop == 2) {
		e->vmap = 1;
	} else {
		return false;
	}
	e->op[0] = e->op[e->nop - 1];
	e->nop = 1;
	e->vw = e->rexw ? 1 : e->osz == X86_OSZ_V ? -1
						  : 0;
	e->rexw = false;
	bool wide = kind == X86_AVX_N || kind == X86_AVX_M || kind == X86_AVX_D || kind == X86_AVX_C;
	e->vl = wide ? -1 : 0;
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	int n = 0;
	for (const char *p = ops; *p; n++) {
		const char *end = strchr(p, ',');
		size_t len = end ? (size_t)(end - p) : strlen(p);
		char tok[16];
		if (len >= sizeof(tok)) {
			rz_strbuf_fini(&sb);
			return false;
		}
		memcpy(tok, p, len);
		tok[len] = '\0';
		p += len + (end ? 1 : 0);
		const char *t = tok;
		if (wide && !strcmp(t, "x")) {
			t = "xy";
		} else if (wide && kind != X86_AVX_C && !strcmp(t, "xm128")) {
			t = "xym";
		} else if (wide && !strcmp(t, "m128")) {
			t = "mxy";
		}
		rz_strbuf_appendf(&sb, "%s%s", n ? "," : "", t);
		if (!n && (kind == X86_AVX_N || kind == X86_AVX_N1 || kind == X86_AVX_D || kind == X86_AVX_C)) {
			// the non destructive source (or the destination) in VEX.vvvv
			rz_strbuf_appendf(&sb, ",%s", t);
			e->vvvv = kind == X86_AVX_D ? 0 : 1;
		}
	}
	bool ok = rz_strbuf_length(&sb) < (int)out_size;
	if (ok) {
		rz_str_ncpy(out, rz_strbuf_get(&sb), out_size);
	}
	rz_strbuf_fini(&sb);
	return ok;
}

static bool x86_type_is_rm(X86Type t) {
	switch (t) {
	case X86_T_RM8:
	case X86_T_RM16:
	case X86_T_RM32:
	case X86_T_RM64:
	case X86_T_RMV:
	case X86_T_RMY:
	case X86_T_RVM16:
	case X86_T_RXM16:
	case X86_T_RYM8:
	case X86_T_RYM16:
	case X86_T_R32M8:
	case X86_T_R32M16:
	case X86_T_M:
	case X86_T_M8:
	case X86_T_M16:
	case X86_T_M32:
	case X86_T_M64:
	case X86_T_M80:
	case X86_T_M128:
	case X86_T_M256:
	case X86_T_MV:
	case X86_T_MY:
	case X86_T_MXY:
	case X86_T_MFAR:
	case X86_T_MMM32:
	case X86_T_MMM64:
	case X86_T_XM8:
	case X86_T_XM16:
	case X86_T_XM32:
	case X86_T_XM64:
	case X86_T_XM128:
	case X86_T_YM256:
	case X86_T_XYM:
		return true;
	default:
		return false;
	}
}

static bool x86_type_is_implicit(X86Type t) {
	switch (t) {
	case X86_T_AL:
	case X86_T_AX:
	case X86_T_EAX:
	case X86_T_RAX:
	case X86_T_ACC:
	case X86_T_CL:
	case X86_T_DX:
	case X86_T_ONE:
	case X86_T_ST0:
	case X86_T_XMM0:
	case X86_T_ES:
	case X86_T_CS:
	case X86_T_SS:
	case X86_T_DS:
	case X86_T_FS:
	case X86_T_GS:
		return true;
	default:
		return false;
	}
}

static bool x86_type_is_imm(X86Type t) {
	switch (t) {
	case X86_T_I8:
	case X86_T_S8:
	case X86_T_I16:
	case X86_T_IZ:
	case X86_T_IV:
	case X86_T_REL:
	case X86_T_FAR:
	case X86_T_MOFFS:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Returns true when the type has the operand size (v).
 */
static bool x86_type_is_v(X86Type t) {
	switch (t) {
	case X86_T_RV:
	case X86_T_RY:
	case X86_T_RMV:
	case X86_T_RMY:
	case X86_T_ACC:
	case X86_T_MV:
	case X86_T_MY:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Returns the memory size of the type, 0 for any size and -1 for the operand size.
 */
static int x86_type_mem_size(X86Type t, int L) {
	switch (t) {
	case X86_T_RM8:
	case X86_T_M8:
	case X86_T_RYM8:
	case X86_T_R32M8:
	case X86_T_XM8:
		return 1;
	case X86_T_RM16:
	case X86_T_M16:
	case X86_T_RVM16:
	case X86_T_RXM16:
	case X86_T_RYM16:
	case X86_T_R32M16:
	case X86_T_XM16:
		return 2;
	case X86_T_RM32:
	case X86_T_M32:
	case X86_T_MMM32:
	case X86_T_XM32:
		return 4;
	case X86_T_RM64:
	case X86_T_M64:
	case X86_T_MMM64:
	case X86_T_XM64:
		return 8;
	case X86_T_M80:
		return 10;
	case X86_T_M128:
	case X86_T_XM128:
		return 16;
	case X86_T_M256:
	case X86_T_YM256:
		return 32;
	case X86_T_XYM:
	case X86_T_MXY:
		return L ? 32 : 16;
	case X86_T_RMV:
	case X86_T_RMY:
	case X86_T_MV:
	case X86_T_MY:
		return -1;
	default:
		return 0;
	}
}

/**
 * \brief Returns true when the operand \p op is a general purpose register of \p size bytes.
 */
static bool x86_is_gp(RZ_NONNULL const X86Op *op, int size) {
	return op->kind == X86_OP_REG && op->reg.cls == X86_RC_GP && (!size || op->reg.size == size);
}

/**
 * \brief Matching state of an instruction form.
 */
typedef struct {
	int v; ///< operand size in bytes
	int L; ///< VEX.L
	int pass; ///< 1: strict, 2: default operand size, 3: any memory size
} X86Match;

/**
 * \brief Checks the operand \p op against the type \p t.
 */
static bool x86_match_op(RZ_NONNULL const X86Insn *in, X86Type t, RZ_NONNULL const X86Op *op, RZ_NONNULL const X86Match *m, bool other_reg) {
	const int v = m->v;
	if (op->kind == X86_OP_REG) {
		const X86Reg *r = &op->reg;
		if (op->far || op->shrt || op->near) {
			return false;
		}
		switch (t) {
		case X86_T_R8:
		case X86_T_RM8:
			return x86_is_gp(op, 1);
		case X86_T_R16:
		case X86_T_RM16:
			return x86_is_gp(op, 2);
		case X86_T_R32:
		case X86_T_RM32:
		case X86_T_R32M8:
		case X86_T_R32M16:
			return x86_is_gp(op, 4);
		case X86_T_R64:
		case X86_T_RM64:
			return x86_is_gp(op, 8);
		case X86_T_RV:
		case X86_T_RMV:
		case X86_T_RVM16:
			return x86_is_gp(op, v) && v >= 2;
		case X86_T_RY:
		case X86_T_RMY:
			return x86_is_gp(op, v) && v >= 4;
		case X86_T_RN:
			return x86_is_gp(op, in->bits == 64 ? 8 : 4);
		case X86_T_RXM16:
			return x86_is_gp(op, 0) && r->size >= 2;
		case X86_T_RYM8:
		case X86_T_RYM16:
			return x86_is_gp(op, 0) && r->size >= 4;
		case X86_T_AL:
			return x86_is_gp(op, 1) && r->num == 0;
		case X86_T_CL:
			return x86_is_gp(op, 1) && r->num == 1;
		case X86_T_AX:
			return x86_is_gp(op, 2) && r->num == 0;
		case X86_T_DX:
			return x86_is_gp(op, 2) && r->num == 2;
		case X86_T_EAX:
			return x86_is_gp(op, 4) && r->num == 0;
		case X86_T_RAX:
			return x86_is_gp(op, 8) && r->num == 0;
		case X86_T_ACC:
			return x86_is_gp(op, v) && v >= 2 && r->num == 0;
		case X86_T_SREG:
			return r->cls == X86_RC_SEG;
		case X86_T_ES:
		case X86_T_CS:
		case X86_T_SS:
		case X86_T_DS:
		case X86_T_FS:
		case X86_T_GS:
			return r->cls == X86_RC_SEG && r->num == t - X86_T_ES;
		case X86_T_CR:
			return r->cls == X86_RC_CR;
		case X86_T_DR:
			return r->cls == X86_RC_DR;
		case X86_T_ST0:
			return r->cls == X86_RC_ST && r->num == 0;
		case X86_T_ST:
			return r->cls == X86_RC_ST;
		case X86_T_MM:
		case X86_T_MMM32:
		case X86_T_MMM64:
			return r->cls == X86_RC_MM;
		case X86_T_X:
		case X86_T_XM8:
		case X86_T_XM16:
		case X86_T_XM32:
		case X86_T_XM64:
		case X86_T_XM128:
			return r->cls == X86_RC_XMM;
		case X86_T_XMM0:
			return r->cls == X86_RC_XMM && r->num == 0;
		case X86_T_Y:
		case X86_T_YM256:
			return r->cls == X86_RC_YMM;
		case X86_T_XY:
		case X86_T_XYM:
			return r->cls == (m->L ? X86_RC_YMM : X86_RC_XMM);
		default:
			return false;
		}
	}
	if (op->kind == X86_OP_MEM) {
		if (op->shrt || op->near) {
			return false;
		}
		if (t == X86_T_MOFFS) {
			if (op->base >= 0 || op->index >= 0 || op->rip || (in->bits == 64 && x86_fits_signed(op->disp, 4))) {
				return false;
			}
			// the size of the accumulator
			for (int i = 0; i < in->nops; i++) {
				if (x86_is_gp(&in->ops[i], 0)) {
					return !op->size || op->size == in->ops[i].reg.size;
				}
			}
			return false;
		}
		if (t == X86_T_MFAR) {
			return op->far || op->size == 6 || op->size == 10;
		}
		if (op->far || !x86_type_is_rm(t)) {
			return false;
		}
		int size = x86_type_mem_size(t, m->L);
		if (size < 0) {
			if (v < ((t == X86_T_RMY || t == X86_T_MY) ? 4 : 2)) {
				return false;
			}
			size = v;
		}
		if (op->size) {
			return !size || op->size == size;
		}
		// no size given: any size, the operand size or the size of a register
		return !size || x86_type_is_v(t) || t == X86_T_XYM || t == X86_T_MXY || other_reg || m->pass >= 3;
	}
	if (op->kind == X86_OP_FAR) {
		return t == X86_T_FAR;
	}
	if (op->kind != X86_OP_IMM || op->far) {
		return false;
	}
	const ut64 imm = op->imm;
	if (op->size && ((t == X86_T_I8 && op->size != 1) || (t == X86_T_I16 && op->size != 2) || t == X86_T_REL)) {
		return false;
	}
	switch (t) {
	case X86_T_ONE:
		return imm == 1 && !op->size;
	case X86_T_I8:
		return x86_fits(imm, 1);
	case X86_T_I16:
		return x86_fits(imm, 2);
	case X86_T_S8: {
		if (!x86_fits(imm, v)) {
			return false;
		}
		ut64 value = imm & x86_mask(v);
		return ((ut64)(st64)(st8)(value & 0xff) & x86_mask(v)) == value;
	}
	case X86_T_IZ:
		return v == 8 ? x86_fits_signed((st64)imm, 4) : x86_fits(imm, v);
	case X86_T_IV:
		return x86_fits(imm, v);
	case X86_T_REL:
		return true;
	default:
		return false;
	}
}

/**
 * \brief Finds the operand size (v) and the vector length (L) of the form.
 */
static bool x86_match_sizes(RZ_NONNULL const X86Insn *in, RZ_NONNULL const X86Type *types, RZ_NONNULL const X86Enc *e, RZ_NONNULL X86Match *m) {
	int v = 0;
	bool needs_v = false;
	bool unsized_mem = false;
	int mem_asize = 0;
	int L = e->vl >= 0 ? e->vl : -1;
	for (int i = 0; i < in->nops; i++) {
		const X86Op *op = &in->ops[i];
		X86Type t = types[i];
		int size = 0;
		if (x86_type_is_v(t) || t == X86_T_IZ || t == X86_T_IV || t == X86_T_S8) {
			needs_v = true;
		}
		if ((x86_type_is_v(t) || t == X86_T_RVM16) && x86_is_gp(op, 0)) {
			size = op->reg.size;
		} else if (x86_type_is_v(t) && op->kind == X86_OP_MEM) {
			size = op->size;
			if (!size) {
				unsized_mem = true;
				mem_asize = op->rip ? 8 : op->asize;
			}
		} else if (t == X86_T_MFAR && op->kind == X86_OP_MEM) {
			needs_v = true;
			size = op->size == 4 ? 2 : op->size == 6 ? 4
				: op->size == 10                 ? 8
								 : 0;
		} else if ((t == X86_T_IZ || t == X86_T_IV || t == X86_T_S8) && op->kind == X86_OP_IMM) {
			size = op->size;
		}
		if (size) {
			if (v && v != size) {
				return false;
			}
			v = size;
		}
		if ((t == X86_T_XY || t == X86_T_XYM) && op->kind == X86_OP_REG) {
			int l = op->reg.cls == X86_RC_YMM ? 1 : 0;
			if (L >= 0 && L != l) {
				return false;
			}
			L = l;
		} else if ((t == X86_T_XYM || t == X86_T_MXY) && op->kind == X86_OP_MEM && op->size) {
			int l = op->size == 32 ? 1 : 0;
			if (L >= 0 && L != l) {
				return false;
			}
			L = l;
		}
	}
	if (needs_v && !v && e->rexw) {
		v = 8;
	}
	if (needs_v && !v) {
		if (unsized_mem) {
			// the size cannot be found: use the address size, like the old assembler
			if (m->pass < 2) {
				return false;
			}
			v = mem_asize ? mem_asize : in->bits == 16 ? 2
				: in->bits == 64                   ? 8
								   : 4;
		} else {
			v = in->bits == 16 ? 2 : (in->bits == 64 && e->osz == X86_OSZ_D64) ? 8
											   : 4;
		}
	}
	m->v = v;
	m->L = L < 0 ? 0 : L;
	return true;
}

/**
 * \brief Encodes the ModRM, SIB and displacement of the memory or register operand \p op.
 */
static bool x86_encode_rm(RZ_NONNULL const X86Insn *in, RZ_NONNULL X86Code *c, RZ_NONNULL const X86Op *op, ut8 reg) {
	c->has_modrm = true;
	if (op->kind == X86_OP_REG) {
		c->modrm = 0xc0 | (ut8)((reg & 7) << 3) | (op->reg.num & 7);
		c->rex_b = op->reg.num >= 8;
		return true;
	}
	if (op->kind != X86_OP_MEM) {
		return false;
	}
	int asize = op->asize    ? op->asize
		: in->bits == 16 ? 2
		: in->bits == 64 ? 8
				 : 4;
	if (op->rip && in->bits != 64) {
		return false;
	}
	if ((asize == 2 && in->bits == 64) || (asize == 8 && in->bits != 64)) {
		return false;
	}
	c->a67 = asize != (in->bits == 16 ? 2 : in->bits == 64 ? 8
							       : 4);
	if (op->seg >= 0) {
		static const ut8 segs[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };
		c->seg = segs[op->seg];
	}
	st64 disp = op->disp;
	if (asize == 2) {
		// 16 bit addressing: bx+si, bx+di, bp+si, bp+di, si, di, bp (or disp16), bx
		int base = op->base, index = op->index;
		if (index >= 0 && op->scale != 1) {
			return false;
		}
		if (base == 6 || base == 7) {
			// [si+bx] is [bx+si]
			int tmp = base;
			base = index;
			index = tmp;
		}
		int rm;
		if (base < 0 && index < 0) {
			rm = -1;
		} else if (index < 0) {
			rm = base == 6 ? 4 : base == 7 ? 5
				: base == 5            ? 6
				: base == 3            ? 7
						       : -2;
		} else if (base < 0) {
			rm = index == 6 ? 4 : index == 7 ? 5
							 : -2;
		} else if (base == 3 || base == 5) {
			rm = (base == 5 ? 2 : 0) + (index == 6 ? 0 : index == 7 ? 1
										: -10);
		} else {
			rm = -2;
		}
		if (rm < -1) {
			return false;
		}
		if (!x86_fits((ut64)disp, 2)) {
			return false;
		}
		st64 d16 = (st16)(disp & 0xffff);
		if (rm == -1) {
			c->modrm = (ut8)((reg & 7) << 3) | 6;
			c->disp_size = 2;
		} else if (!d16 && rm != 6) {
			c->modrm = (ut8)((reg & 7) << 3) | (ut8)rm;
		} else if (x86_fits_signed(d16, 1)) {
			c->modrm = 0x40 | (ut8)((reg & 7) << 3) | (ut8)rm;
			c->disp_size = 1;
		} else {
			c->modrm = 0x80 | (ut8)((reg & 7) << 3) | (ut8)rm;
			c->disp_size = 2;
		}
		c->disp = d16;
		return true;
	}
	if (op->rip) {
		c->modrm = (ut8)((reg & 7) << 3) | 5;
		c->disp_size = 4;
		c->disp = disp;
		c->disp_rel = op->rel;
		return op->rel || x86_fits_signed(disp, 4);
	}
	// with 32 bit addresses the displacement wraps around
	if (asize == 4 || in->bits != 64) {
		if (!x86_fits((ut64)disp, 4)) {
			return false;
		}
		disp = (st32)(disp & 0xffffffff);
	} else if (!x86_fits_signed(disp, 4)) {
		return false;
	}
	int base = op->base, index = op->index, scale = op->scale;
	if (index == 4 && base >= 0) {
		// esp/rsp cannot be an index: [eax+esp] is [esp+eax]
		if (scale != 1 || base == 4) {
			return false;
		}
		index = base;
		base = 4;
	} else if (index == 4) {
		return false;
	}
	ut8 ss = scale == 8 ? 3 : scale == 4 ? 2
		: scale == 2                 ? 1
					     : 0;
	c->disp = disp;
	if (base < 0) {
		c->has_sib = index >= 0 || in->bits == 64;
		c->modrm = (ut8)((reg & 7) << 3) | (c->has_sib ? 4 : 5);
		c->sib = (ut8)(ss << 6) | (ut8)(((index >= 0 ? index : 4) & 7) << 3) | 5;
		c->disp_size = 4;
		c->rex_x = index >= 8;
		return true;
	}
	ut8 mod;
	if (!disp && (base & 7) != 5) {
		mod = 0;
	} else if (x86_fits_signed(disp, 1)) {
		mod = 1;
		c->disp_size = 1;
	} else {
		mod = 2;
		c->disp_size = 4;
	}
	c->has_sib = index >= 0 || (base & 7) == 4;
	c->modrm = (ut8)(mod << 6) | (ut8)((reg & 7) << 3) | (c->has_sib ? 4 : (base & 7));
	c->sib = (ut8)(ss << 6) | (ut8)(((index >= 0 ? index : 4) & 7) << 3) | (base & 7);
	c->rex_x = index >= 8;
	c->rex_b = base >= 8;
	return true;
}

/**
 * \brief Returns the register number of the operand \p op for ModRM.reg, VEX.vvvv or +r.
 */
static int x86_op_regnum(RZ_NONNULL const X86Op *op) {
	return op->kind == X86_OP_REG ? op->reg.num : -1;
}

/**
 * \brief Encodes the instruction \p in with the form \p e.
 */
static bool x86_encode(RZ_NONNULL const X86Insn *in, RZ_NONNULL const X86Type *types, RZ_NONNULL const X86Enc *e, RZ_NONNULL const X86Match *m, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size) {
	const int bits = in->bits;
	if ((e->no64 && bits == 64) || (e->only64 && bits != 64)) {
		return false;
	}
	X86Code c = { 0 };
	c.rel_at = -1;
	// operand roles
	int reg_op = e->reg, rm_op = e->rm, plus_op = -1;
	int left[X86_MAX_OPS], nleft = 0;
	int imm_ops[X86_MAX_OPS], nimm_ops = 0;
	for (int i = 0; i < in->nops; i++) {
		if (x86_type_is_imm(types[i])) {
			imm_ops[nimm_ops++] = i;
		} else if (!x86_type_is_implicit(types[i]) && i != e->vvvv && i != e->is4 && i != reg_op && i != rm_op) {
			left[nleft++] = i;
		}
	}
	if (e->plus_r) {
		if (nleft != 1) {
			return false;
		}
		plus_op = left[0];
	} else if (e->modrm >= 0 && e->modrm != X86_MODRM_REG) {
		if (rm_op < 0) {
			if (nleft != 1) {
				return false;
			}
			rm_op = left[0];
		}
	} else if (e->modrm == X86_MODRM_REG && (reg_op < 0 || rm_op < 0)) {
		if (nleft != 2) {
			return false;
		}
		int a = left[0], b = left[1];
		bool reg_only_b = types[b] == X86_T_SREG || types[b] == X86_T_CR || types[b] == X86_T_DR;
		if (x86_type_is_rm(types[a]) && !x86_type_is_rm(types[b])) {
			rm_op = a;
			reg_op = b;
		} else if (x86_type_is_rm(types[b])) {
			reg_op = a;
			rm_op = b;
		} else if (reg_only_b) {
			reg_op = b;
			rm_op = a;
		} else {
			reg_op = a;
			rm_op = b;
		}
	} else if (nleft) {
		return false;
	}
	// opcode
	memcpy(c.op, e->op, sizeof(c.op));
	c.nop = e->nop;
	if (e->plus_r) {
		const X86Op *op = &in->ops[plus_op];
		if (op->kind != X86_OP_REG) {
			return false;
		}
		c.op[c.nop - 1] += op->reg.num & 7;
		c.rex_b = op->reg.num >= 8;
	}
	if (e->plus_cc) {
		c.op[c.nop - 1] += (ut8)in->cc;
	}
	// ModRM
	if (e->modrm >= 0) {
		int regf = e->modrm;
		if (e->modrm == X86_MODRM_REG) {
			regf = x86_op_regnum(&in->ops[reg_op]);
			if (regf < 0) {
				return false;
			}
			c.rex_r = regf >= 8;
		}
		if (!x86_encode_rm(in, &c, &in->ops[rm_op], (ut8)regf)) {
			return false;
		}
	}
	// the registers which need or forbid a REX prefix
	for (int i = 0; i < in->nops; i++) {
		const X86Op *op = &in->ops[i];
		if (x86_is_gp(op, 0)) {
			c.rex |= op->reg.rex;
			c.no_rex |= op->reg.high;
		}
		if (op->kind == X86_OP_MEM && op->seg >= 0 && !c.has_modrm) {
			static const ut8 segs[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };
			c.seg = segs[op->seg];
		}
	}
	// operand size
	switch (e->osz) {
	case X86_OSZ_V:
	case X86_OSZ_D64:
		if (m->v == 2) {
			c.p66 = bits != 16;
		} else if (m->v == 4) {
			if (bits == 64 && e->osz == X86_OSZ_D64) {
				return false;
			}
			c.p66 = bits == 16;
		} else if (m->v == 8) {
			if (bits != 64) {
				return false;
			}
			c.rex_w = e->osz == X86_OSZ_V;
		}
		break;
	case X86_OSZ_16:
		c.p66 = bits != 16;
		break;
	case X86_OSZ_32:
		c.p66 = bits == 16;
		break;
	case X86_OSZ_64:
		if (bits != 64) {
			return false;
		}
		c.rex_w = true;
		break;
	default:
		break;
	}
	c.rex_w |= e->rexw;
	// address size
	if (e->asz) {
		if ((e->asz == 8 && bits != 64) || (e->asz == 2 && bits == 64)) {
			return false;
		}
		c.a67 = e->asz != (bits == 16 ? 2 : bits == 64 ? 8
							       : 4);
	}
	// VEX
	int vw = 0;
	if (e->vex) {
		if (c.p66 || c.rex || e->mprefix || in->rep || in->lock) {
			return false;
		}
		vw = e->vw >= 0 ? e->vw : c.rex_w;
		c.vl = (ut8)(e->vl >= 0 ? e->vl : m->L);
		if (e->vvvv >= 0) {
			int r = x86_op_regnum(&in->ops[e->vvvv]);
			if (r < 0) {
				return false;
			}
			c.vvvv = (ut8)r;
		}
	}
	// immediates
	int next_imm = 0;
	for (int i = 0; i < e->nimm; i++) {
		if (next_imm >= nimm_ops) {
			return false;
		}
		const X86Op *op = &in->ops[imm_ops[next_imm++]];
		int n = 0;
		ut64 value = op->imm;
		switch (e->imm[i]) {
		case X86_IMM_IB:
			n = 1;
			break;
		case X86_IMM_IW:
			n = 2;
			break;
		case X86_IMM_ID:
			n = 4;
			break;
		case X86_IMM_IZ:
			n = m->v == 2 ? 2 : 4;
			break;
		case X86_IMM_IV:
			n = m->v;
			break;
		case X86_IMM_CB:
		case X86_IMM_CZ:
			if ((e->imm[i] == X86_IMM_CB && op->near) || (e->imm[i] == X86_IMM_CZ && op->shrt)) {
				return false;
			}
			n = e->imm[i] == X86_IMM_CB ? 1 : bits == 16 ? 2
								     : 4;
			c.rel_at = c.nimm;
			c.rel_size = n;
			c.target = value;
			value = 0;
			break;
		case X86_IMM_CP:
			if (op->kind != X86_OP_FAR) {
				return false;
			}
			n = bits == 16 ? 2 : 4;
			if (!x86_fits(value, n)) {
				return false;
			}
			rz_write_ble(c.imm + c.nimm, value, false, n * 8);
			c.nimm += n;
			value = op->sel;
			n = 2;
			break;
		case X86_IMM_MO:
			if (op->kind != X86_OP_MEM) {
				return false;
			}
			n = bits / 8;
			value = (ut64)op->disp;
			if (!x86_fits(value, n)) {
				return false;
			}
			if (op->seg >= 0) {
				static const ut8 segs[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };
				c.seg = segs[op->seg];
			}
			break;
		}
		if (n == 1) {
			c.imm[c.nimm] = (ut8)value;
		} else if (n == 2) {
			rz_write_le16(c.imm + c.nimm, (ut16)value);
		} else if (n == 4) {
			rz_write_le32(c.imm + c.nimm, (ut32)value);
		} else if (n == 8) {
			rz_write_le64(c.imm + c.nimm, value);
		}
		c.nimm += n;
	}
	if (e->is4 >= 0) {
		int r = x86_op_regnum(&in->ops[e->is4]);
		if (r < 0) {
			return false;
		}
		c.imm[c.nimm++] = (ut8)(r << 4);
	}
	if (next_imm != nimm_ops) {
		return false;
	}
	// REX
	bool rex = c.rex || c.rex_w || c.rex_r || c.rex_x || c.rex_b;
	if (e->vex) {
		if (bits != 64 && (c.rex_r || c.rex_x || c.rex_b || c.vvvv >= 8)) {
			return false;
		}
		rex = false;
	}
	if (rex && (bits != 64 || c.no_rex)) {
		return false;
	}
	if (in->seg) {
		if (c.seg) {
			return false;
		}
		c.seg = in->seg;
	}
	ut8 rep = e->mprefix == 0xf2 || e->mprefix == 0xf3 ? e->mprefix : 0;
	if (in->rep) {
		if (rep) {
			return false;
		}
		rep = in->rep;
	}
	// output
	ut8 buf[32];
	size_t n = 0;
	if (e->wait) {
		buf[n++] = 0x9b;
	}
	if (c.seg) {
		buf[n++] = c.seg;
	}
	if (c.a67 || in->p67) {
		buf[n++] = 0x67;
	}
	if (c.p66 || e->mprefix == 0x66 || in->p66) {
		buf[n++] = 0x66;
	}
	if (rep) {
		buf[n++] = rep;
	}
	if (in->lock) {
		buf[n++] = 0xf0;
	}
	if (e->vex) {
		ut8 pp = e->vpp;
		ut8 vvvv = (ut8)(~c.vvvv & 0xf);
		if (e->vex == 1 && e->vmap == 1 && !vw && !c.rex_x && !c.rex_b) {
			buf[n++] = 0xc5;
			buf[n++] = (ut8)((c.rex_r ? 0 : 0x80) | (vvvv << 3) | (c.vl << 2) | pp);
		} else {
			buf[n++] = e->vex == 1 ? 0xc4 : 0x8f;
			buf[n++] = (ut8)((c.rex_r ? 0 : 0x80) | (c.rex_x ? 0 : 0x40) | (c.rex_b ? 0 : 0x20) | e->vmap);
			buf[n++] = (ut8)((vw ? 0x80 : 0) | (vvvv << 3) | (c.vl << 2) | pp);
		}
	} else if (rex) {
		buf[n++] = (ut8)(0x40 | (c.rex_w ? 8 : 0) | (c.rex_r ? 4 : 0) | (c.rex_x ? 2 : 0) | (c.rex_b ? 1 : 0));
	}
	memcpy(buf + n, c.op, c.nop);
	n += c.nop;
	if (c.has_modrm) {
		buf[n++] = c.modrm;
	}
	if (c.has_sib) {
		buf[n++] = c.sib;
	}
	size_t disp_at = n;
	n += c.disp_size;
	size_t imm_at = n;
	memcpy(buf + n, c.imm, c.nimm);
	n += c.nimm;
	if (n > X86_MAX_INSN_SIZE) {
		return false;
	}
	const ut64 next = in->pc + n;
	st64 disp = c.disp;
	if (c.disp_rel) {
		disp = (st64)(c.disp - next);
		if (!x86_fits_signed(disp, 4)) {
			return false;
		}
	}
	if (c.disp_size == 1) {
		buf[disp_at] = (ut8)disp;
	} else if (c.disp_size == 2) {
		rz_write_le16(buf + disp_at, (ut16)disp);
	} else if (c.disp_size == 4) {
		rz_write_le32(buf + disp_at, (ut32)disp);
	}
	if (c.rel_at >= 0) {
		// the target wraps around within the code segment in 16 and 32 bit mode
		st64 rel = (st64)(c.target - next);
		if (bits == 16) {
			rel = (st16)(rel & 0xffff);
		} else if (bits == 32) {
			rel = (st32)(rel & 0xffffffff);
		}
		if (!x86_fits_signed(rel, c.rel_size)) {
			return false;
		}
		if (c.rel_size == 1) {
			buf[imm_at + c.rel_at] = (ut8)rel;
		} else if (c.rel_size == 2) {
			rz_write_le16(buf + imm_at + c.rel_at, (ut16)rel);
		} else {
			rz_write_le32(buf + imm_at + c.rel_at, (ut32)rel);
		}
	}
	memcpy(out, buf, n);
	*size = n;
	return true;
}

/**
 * \brief Tries to assemble \p in with the form \p ops / \p e.
 */
static bool x86_try_form(RZ_NONNULL const X86Insn *in, RZ_NONNULL const char *ops, RZ_NONNULL const X86Enc *e, int pass, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size) {
	X86Type types[X86_MAX_OPS];
	if (x86_parse_types(ops, types) != in->nops) {
		return false;
	}
	X86Match m = { .pass = pass };
	if (!x86_match_sizes(in, types, e, &m)) {
		return false;
	}
	for (int i = 0; i < in->nops; i++) {
		bool other_reg = false;
		for (int j = 0; j < in->nops; j++) {
			other_reg |= j != i && in->ops[j].kind == X86_OP_REG;
		}
		if (!x86_match_op(in, types[i], &in->ops[i], &m, other_reg)) {
			return false;
		}
	}
	if (e->plus_r && e->op[0] == 0x90 && e->nop == 1 && in->bits == 64 && m.v == 4) {
		// xchg eax, eax is not a nop in 64 bit mode
		for (int i = 0; i < in->nops; i++) {
			if (types[i] == X86_T_RV && in->ops[i].reg.num == 0) {
				return false;
			}
		}
	}
	return x86_encode(in, types, e, &m, out, size);
}

/**
 * \brief Returns the condition code of \p s (i.e. `nz`) or -1.
 */
static int x86_cc(RZ_NONNULL const char *s) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(x86_cc_names); i++) {
		for (size_t j = 0; j < 3 && x86_cc_names[i][j]; j++) {
			if (!strcmp(s, x86_cc_names[i][j])) {
				return (int)i;
			}
		}
	}
	return -1;
}

/**
 * \brief Assembles \p in with the forms named \p name.
 *
 * \param in   The parsed instruction
 * \param name The name of the forms to try
 * \param avx  When true, the VEX forms of the SSE instructions named \p name are used.
 * \param out  The output buffer, at least X86_MAX_INSN_SIZE bytes
 * \param size Set to the number of bytes written
 * \return true when a form matched and was encoded.
 */
static bool x86_assemble_forms(RZ_NONNULL const X86Insn *in, RZ_NONNULL const char *name, bool avx, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size) {
	for (int pass = 1; pass <= 3; pass++) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(x86_forms); i++) {
			const X86Form *f = &x86_forms[i];
			if (strcmp(f->name, name)) {
				continue;
			}
			X86Enc e;
			if (!x86_parse_enc(f->enc, &e)) {
				continue;
			}
			const char *ops = f->ops;
			char avx_ops[64];
			if (avx) {
				if (!x86_avx_form(f->ops, &e, avx_ops, sizeof(avx_ops))) {
					continue;
				}
				ops = avx_ops;
			}
			if (x86_try_form(in, ops, &e, pass, out, size)) {
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief Splits the operands \p s at the commas outside of brackets and parentheses.
 *
 * \return The number of operands or -1.
 */
static int x86_split(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT char **ops) {
	int n = 0;
	int depth = 0;
	s = x86_trim(s);
	if (!*s) {
		return 0;
	}
	ops[n++] = s;
	for (; *s; s++) {
		if (*s == '[' || *s == '(') {
			depth++;
		} else if (*s == ']' || *s == ')') {
			depth--;
		} else if (*s == ',' && !depth) {
			if (n >= X86_MAX_OPS) {
				return -1;
			}
			*s = '\0';
			ops[n++] = s + 1;
		}
	}
	return n;
}

/**
 * \brief Assembles one x86 instruction.
 *
 * The syntax is the Intel syntax printed by the disassembler: i.e.
 * `mov eax, dword [ebx + ecx*4 + 0x10]`, `lock add dword fs:[eax], 1` or
 * `fadd st0, st1`. `ptr` and the NASM `rel` keyword are accepted too.
 *
 * \param str  The instruction
 * \param pc   Address of the instruction
 * \param bits 16, 32 or 64
 * \param out  Buffer of at least X86_MAX_INSN_SIZE bytes for the encoding
 * \param size Set to the size of the encoding
 * \return false when the instruction is invalid.
 */
RZ_IPI bool x86_assemble(RZ_NONNULL const char *str, ut64 pc, int bits, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size) {
	rz_return_val_if_fail(str && out && size, false);
	if (bits != 16 && bits != 32 && bits != 64) {
		return false;
	}
	char buf[256];
	size_t len = 0;
	char quote = 0;
	for (const char *p = rz_str_trim_head_ro(str); *p && len < sizeof(buf) - 1; p++) {
		// the strings are kept as they are
		if (quote) {
			if (*p == '\\' && p[1] && len < sizeof(buf) - 2) {
				buf[len++] = *p++;
			} else if (*p == quote) {
				quote = 0;
			}
			buf[len++] = *p;
			continue;
		}
		if (*p == '"') {
			quote = *p;
		}
		buf[len++] = (char)tolower((ut8)*p);
	}
	if (len >= sizeof(buf) - 1) {
		return false;
	}
	buf[len] = '\0';
	rz_str_trim_tail(buf);
	X86Insn in = { .bits = bits, .pc = pc, .cc = -1 };
	char *s = buf;
	char *mnemonic = NULL;
	// prefixes
	for (;;) {
		size_t n = x86_word_length(s);
		if (!n) {
			return false;
		}
		char *word = s;
		s = x86_skip(s + n);
		char saved = word[n];
		word[n] = '\0';
		ut8 rep = 0;
		if (!strcmp(word, "lock")) {
			in.lock = true;
		} else if (!strcmp(word, "rep") || !strcmp(word, "repe") || !strcmp(word, "repz") || !strcmp(word, "xrelease")) {
			rep = 0xf3;
		} else if (!strcmp(word, "repne") || !strcmp(word, "repnz") || !strcmp(word, "bnd") || !strcmp(word, "xacquire")) {
			rep = 0xf2;
		} else if (!strcmp(word, "notrack")) {
			in.seg = 0x3e;
		} else if (!strcmp(word, "data16")) {
			in.p66 = true;
		} else if (!strcmp(word, "addr32")) {
			in.p67 = true;
		} else {
			word[n] = saved;
			mnemonic = word;
			s = word + n;
			break;
		}
		if (rep) {
			if (in.rep) {
				return false;
			}
			in.rep = rep;
		}
		if (!*s) {
			// only prefixes, i.e. `lock`
			size_t i = 0;
			if (in.seg) {
				out[i++] = in.seg;
			}
			if (in.p67) {
				out[i++] = 0x67;
			}
			if (in.p66) {
				out[i++] = 0x66;
			}
			if (in.rep) {
				out[i++] = in.rep;
			}
			if (in.lock) {
				out[i++] = 0xf0;
			}
			*size = i;
			return i > 0;
		}
	}
	char name[32];
	size_t n = x86_word_length(mnemonic);
	if (!n || n >= sizeof(name)) {
		return false;
	}
	memcpy(name, mnemonic, n);
	name[n] = '\0';
	s = mnemonic + n;
	if (*s && !IS_WHITECHAR(*s)) {
		return false;
	}
	// ret far is retf, retn is ret
	char *rest = x86_skip(s);
	if ((!strcmp(name, "ret") || !strcmp(name, "retn")) && !strncmp(rest, "far", 3) && (!rest[3] || IS_WHITECHAR(rest[3]))) {
		strcpy(name, "retf");
		rest = x86_skip(rest + 3);
	} else if (!strcmp(name, "retn")) {
		strcpy(name, "ret");
	}
	char *opstr[X86_MAX_OPS];
	int nops = x86_split(rest, opstr);
	if (nops < 0) {
		return false;
	}
	for (int i = 0; i < nops; i++) {
		if (!x86_parse_operand(opstr[i], &in.ops[i])) {
			return false;
		}
	}
	in.nops = nops;
	if ((!strcmp(name, "lcall") || !strcmp(name, "ljmp")) && nops == 2 && in.ops[0].kind == X86_OP_IMM && in.ops[1].kind == X86_OP_IMM) {
		// lcall sel, off
		if (in.ops[0].imm > UT16_MAX) {
			return false;
		}
		in.ops[0].kind = X86_OP_FAR;
		in.ops[0].sel = (ut16)in.ops[0].imm;
		in.ops[0].imm = in.ops[1].imm;
		in.nops = 1;
	}
	if ((!strcmp(name, "lcall") || !strcmp(name, "ljmp")) && in.nops == 1 && in.ops[0].kind == X86_OP_MEM) {
		in.ops[0].far = true;
	}
	if (x86_assemble_forms(&in, name, false, out, size)) {
		return true;
	}
	// jcc, setcc and cmovcc
	static const char *cc_families[] = { "j", "set", "cmov" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cc_families); i++) {
		size_t flen = strlen(cc_families[i]);
		if (strncmp(name, cc_families[i], flen)) {
			continue;
		}
		in.cc = x86_cc(name + flen);
		if (in.cc < 0) {
			continue;
		}
		char family[16];
		rz_strf(family, "%sCC", cc_families[i]);
		if (x86_assemble_forms(&in, family, false, out, size)) {
			return true;
		}
	}
	// the VEX form of an SSE instruction
	return name[0] == 'v' && x86_assemble_forms(&in, name + 1, true, out, size);
}
