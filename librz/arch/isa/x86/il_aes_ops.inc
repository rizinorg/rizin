// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file il_aes_ops.inc
 *
 * Contains the RzIL implementations for x86 AES-NI (`AESENC`, `AESENCLAST`,
 * `AESDEC`, `AESDECLAST`, `AESIMC`, `AESKEYGENASSIST`) and carry-less
 * multiplication (`PCLMULQDQ`) 128-bit XMM instructions.
 *
 * References:
 *  - NIST FIPS 197, Advanced Encryption Standard (AES)
 *  - Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2
 */

#include "common.h"
#include <rz_il/rz_il_opbuilder_begin.h>

#define X86_AES_SBOX_BYTES      256
#define X86_AES_SBOX_BITS       (X86_AES_SBOX_BYTES * BITS_PER_BYTE)
#define X86_AES_STATE_BYTES     16
#define X86_AES_STATE_BITS      128
#define X86_AES_HALF_BYTES      8
#define X86_AES_COLS            4
#define X86_AES_COL_SHIFT_BITS  (X86_AES_STATE_BITS - 32)
#define X86_AES_COL_BYTE3_SHIFT 24
#define X86_AES_WORD3_SHIFT     96
#define X86_AES_BYTE_BIT_SHIFT  3
#define X86_AES_GF_POLY         0x1b
#define X86_PCLMUL_DST_HI_MASK  0x01
#define X86_PCLMUL_SRC_HI_MASK  0x10

static const ut8 x86_aes_sbox[X86_AES_SBOX_BYTES] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const ut8 x86_aes_inv_sbox[X86_AES_SBOX_BYTES] = {
	0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
	0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
	0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
	0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
	0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
	0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
	0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
	0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
	0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
	0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
	0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
	0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
	0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
	0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
	0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
	0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

/**
 * \brief Multiply an 8-bit element by `x` in `GF(2^8) / (x^8 + x^4 + x^3 + x + 1)`.
 */
static RzILOpBitVector *x86_il_aes_xtime(RZ_OWN RZ_NONNULL RzILOpBitVector *val) {
	return LET("_xt", val,
		LOGXOR(SHIFTL0(VARLP("_xt"), U8(1)), ITE(MSB(VARLP("_xt")), U8(X86_AES_GF_POLY), U8(0x00))));
}

/**
 * \brief Pack one 64-bit half of AES `ShiftRows` / `InvShiftRows` from 64-bit `_sr_lo`/`_sr_hi`.
 */
static RzILOpBitVector *x86_il_aes_shift_rows_half(const ut8 *perm, ut32 base) {
	RzILOpBitVector *acc = NULL;
	for (ut32 i = 0; i < X86_AES_HALF_BYTES; i++) {
		ut8 src_idx = perm[base + i];
		const char *half = (src_idx < X86_AES_HALF_BYTES) ? "_sr_lo" : "_sr_hi";
		RzILOpBitVector *lane = x86_il_extract_lane64(half, src_idx % X86_AES_HALF_BYTES, 8);
		acc = acc ? APPEND(lane, acc) : lane;
	}
	return acc;
}

/**
 * \brief Apply AES `ShiftRows` (\p inv == false) or `InvShiftRows` (\p inv == true)
 * to a 128-bit column-major state vector.
 */
static RzILOpBitVector *x86_il_aes_shift_rows(RZ_OWN RZ_NONNULL RzILOpBitVector *state, bool inv) {
	static const ut8 shift_rows[X86_AES_STATE_BYTES] = {
		0, 5, 10, 15,
		4, 9, 14, 3,
		8, 13, 2, 7,
		12, 1, 6, 11
	};
	static const ut8 inv_shift_rows[X86_AES_STATE_BYTES] = {
		0, 13, 10, 7,
		4, 1, 14, 11,
		8, 5, 2, 15,
		12, 9, 6, 3
	};
	const ut8 *perm = inv ? inv_shift_rows : shift_rows;
	RzILOpBitVector *lo64 = x86_il_aes_shift_rows_half(perm, 0);
	RzILOpBitVector *hi64 = x86_il_aes_shift_rows_half(perm, X86_AES_HALF_BYTES);
	return x86_il_let_xmm_halves("_sr", "_sr_lo", "_sr_hi", state, APPEND(hi64, lo64));
}

/**
 * \brief Apply byte-wise S-box or InvS-box substitution to \p nbytes bytes in \p state,
 * writing the substituted result into local variable `_sb`.
 */
static RzILOpEffect *x86_il_aes_sub_bytes(RZ_OWN RZ_NONNULL RzILOpBitVector *state,
	const ut8 table[X86_AES_SBOX_BYTES], ut32 nbytes) {
	RzBitVector *bv = rz_bv_new_from_bytes_le(table, 0, X86_AES_SBOX_BITS);
	if (!bv) {
		rz_il_op_pure_free(state);
		return NULL;
	}
	RzILOpBitVector *sbox_bv = rz_il_op_new_bitv(bv);
	if (!sbox_bv) {
		rz_bv_free(bv);
		rz_il_op_pure_free(state);
		return NULL;
	}
	ut32 nbits = nbytes * BITS_PER_BYTE;
	ut32 tail_bits = nbits - BITS_PER_BYTE;
	RzILOpBitVector *cur_byte = CAST(8, IL_FALSE, VARL("_st"));
	RzILOpBitVector *sbox_shift = SHIFTL0(UNSIGNED(16, cur_byte), U8(X86_AES_BYTE_BIT_SHIFT));
	RzILOpBitVector *sub_byte = CAST(8, IL_FALSE, SHIFTR0(sbox_bv, sbox_shift));
	RzILOpEffect *loop = REPEAT(
		ULT(VARL("_i"), U8(nbytes)),
		SEQ3(
			SETL("_sb", APPEND(sub_byte, CAST(tail_bits, IL_FALSE, SHIFTR0(VARL("_sb"), U8(8))))),
			SETL("_st", SHIFTR0(VARL("_st"), U8(8))),
			SETL("_i", ADD(VARL("_i"), U8(1)))));
	return SEQ4(
		SETL("_st", state),
		SETL("_sb", UN(nbits, 0)),
		SETL("_i", U8(0)),
		loop);
}

/**
 * \brief Apply AES `MixColumns` (\p inv == false) or `InvMixColumns` (\p inv == true)
 * to 128-bit \p state, writing the 128-bit result into local variable `_mc_out`.
 *
 * Uses the FIPS 197 preprocessing identity `InvMixColumns(s) = MixColumns(Pre(s))`
 * where `Pre` adds `0x04 * (s0 ^ s2)` to rows 0,2 and `0x04 * (s1 ^ s3)` to rows 1,3.
 */
static RzILOpEffect *x86_il_aes_mix_columns(RZ_OWN RZ_NONNULL RzILOpBitVector *state, bool inv) {
	RzILOpEffect *extract_col = SEQ5(
		SETL("_col", CAST(32, IL_FALSE, VARL("_mc_in"))),
		SETL("_s0", CAST(8, IL_FALSE, VARL("_col"))),
		SETL("_s1", CAST(8, IL_FALSE, SHIFTR0(VARL("_col"), U8(8)))),
		SETL("_s2", CAST(8, IL_FALSE, SHIFTR0(VARL("_col"), U8(16)))),
		SETL("_s3", CAST(8, IL_FALSE, SHIFTR0(VARL("_col"), U8(X86_AES_COL_BYTE3_SHIFT)))));

	RzILOpBitVector *r0 = LOGXOR(LOGXOR(VARL("_s0"), VARL("_t")), x86_il_aes_xtime(LOGXOR(VARL("_s0"), VARL("_s1"))));
	RzILOpBitVector *r1 = LOGXOR(LOGXOR(VARL("_s1"), VARL("_t")), x86_il_aes_xtime(LOGXOR(VARL("_s1"), VARL("_s2"))));
	RzILOpBitVector *r2 = LOGXOR(LOGXOR(VARL("_s2"), VARL("_t")), x86_il_aes_xtime(LOGXOR(VARL("_s2"), VARL("_s3"))));
	RzILOpBitVector *r3 = LOGXOR(LOGXOR(VARL("_s3"), VARL("_t")), x86_il_aes_xtime(LOGXOR(VARL("_s3"), VARL("_s0"))));
	RzILOpBitVector *col_out = APPEND(APPEND(r3, r2), APPEND(r1, r0));

	RzILOpEffect *mix_step = SEQ4(
		SETL("_t", LOGXOR(LOGXOR(VARL("_s0"), VARL("_s1")), LOGXOR(VARL("_s2"), VARL("_s3")))),
		SETL("_mc_out", APPEND(col_out, CAST(X86_AES_COL_SHIFT_BITS, IL_FALSE, SHIFTR0(VARL("_mc_out"), U8(32))))),
		SETL("_mc_in", SHIFTR0(VARL("_mc_in"), U8(32))),
		SETL("_c", ADD(VARL("_c"), U8(1))));

	RzILOpEffect *body;
	if (inv) {
		RzILOpEffect *inv_pre = SEQ8(
			SETL("_u", x86_il_aes_xtime(LOGXOR(VARL("_s0"), VARL("_s2")))),
			SETL("_u", x86_il_aes_xtime(VARL("_u"))),
			SETL("_v", x86_il_aes_xtime(LOGXOR(VARL("_s1"), VARL("_s3")))),
			SETL("_v", x86_il_aes_xtime(VARL("_v"))),
			SETL("_s0", LOGXOR(VARL("_s0"), VARL("_u"))),
			SETL("_s1", LOGXOR(VARL("_s1"), VARL("_v"))),
			SETL("_s2", LOGXOR(VARL("_s2"), VARL("_u"))),
			SETL("_s3", LOGXOR(VARL("_s3"), VARL("_v"))));
		body = SEQ3(extract_col, inv_pre, mix_step);
	} else {
		body = SEQ2(extract_col, mix_step);
	}

	return SEQ4(
		SETL("_mc_in", state),
		SETL("_mc_out", UN(X86_AES_STATE_BITS, 0)),
		SETL("_c", U8(0)),
		REPEAT(ULT(VARL("_c"), U8(X86_AES_COLS)), body));
}

/**
 * \brief Lift an AES encryption or decryption round (`AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST`).
 */
static RzILOpEffect *x86_il_aes_round(const X86ILIns *ins, ut64 pc, RzAnalysis *analysis, bool inv, bool last) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *state = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpEffect *sub = x86_il_aes_sub_bytes(
		x86_il_aes_shift_rows(state, inv),
		inv ? x86_aes_inv_sbox : x86_aes_sbox,
		X86_AES_STATE_BYTES);
	if (!sub) {
		return NULL;
	}
	RzILOpBitVector *rkey = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	if (last) {
		return SEQ3(
			SETL("_rk", rkey),
			sub,
			x86_il_set_xmm128_op(ins->operands[0], LOGXOR(VARL("_sb"), VARL("_rk")), analysis->bits, pc));
	}
	return SEQ4(
		SETL("_rk", rkey),
		sub,
		x86_il_aes_mix_columns(VARL("_sb"), inv),
		x86_il_set_xmm128_op(ins->operands[0], LOGXOR(VARL("_mc_out"), VARL("_rk")), analysis->bits, pc));
}

/**
 * AESENC
 * Perform one round of an AES encryption flow (`MixColumns(SubBytes(ShiftRows(dst))) XOR src`).
 */
IL_LIFTER(aesenc) {
	return x86_il_aes_round(ins, pc, analysis, false, false);
}

/**
 * AESENCLAST
 * Perform the last round of an AES encryption flow (`SubBytes(ShiftRows(dst)) XOR src`).
 */
IL_LIFTER(aesenclast) {
	return x86_il_aes_round(ins, pc, analysis, false, true);
}

/**
 * AESDEC
 * Perform one round of an AES decryption flow (`InvMixColumns(InvSubBytes(InvShiftRows(dst))) XOR src`).
 */
IL_LIFTER(aesdec) {
	return x86_il_aes_round(ins, pc, analysis, true, false);
}

/**
 * AESDECLAST
 * Perform the last round of an AES decryption flow (`InvSubBytes(InvShiftRows(dst)) XOR src`).
 */
IL_LIFTER(aesdeclast) {
	return x86_il_aes_round(ins, pc, analysis, true, true);
}

/**
 * AESIMC
 * Perform the AES `InvMixColumns` transformation on the 128-bit source operand.
 */
IL_LIFTER(aesimc) {
	if (!x86_il_check_xmm_binop(ins, analysis)) {
		return NULL;
	}
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	return SEQ2(
		x86_il_aes_mix_columns(src, true),
		x86_il_set_xmm128_op(ins->operands[0], VARL("_mc_out"), analysis->bits, pc));
}

/**
 * AESKEYGENASSIST
 * Assist in AES round key generation (`SubWord` and `RotWord(SubWord) XOR RCON` on dwords 1 and 3).
 */
IL_LIFTER(aeskeygenassist) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut32 rcon = (ut8)ins->operands[2].imm.value.u;
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *x1 = CAST(32, IL_FALSE, SHIFTR0(VARLP("_src"), U8(32)));
	RzILOpBitVector *x3 = CAST(32, IL_FALSE, SHIFTR0(VARLP("_src"), U8(X86_AES_WORD3_SHIFT)));
	RzILOpEffect *sub = x86_il_aes_sub_bytes(LET("_src", src, APPEND(x3, x1)),
		x86_aes_sbox, X86_AES_HALF_BYTES);
	if (!sub) {
		return NULL;
	}
	RzILOpBitVector *sw1 = VARL("_sw1");
	RzILOpBitVector *sw3 = VARL("_sw3");
	RzILOpBitVector *rw1 = LOGXOR(LOGOR(SHIFTR0(DUP(sw1), U8(8)), SHIFTL0(DUP(sw1), U8(X86_AES_COL_BYTE3_SHIFT))), U32(rcon));
	RzILOpBitVector *rw3 = LOGXOR(LOGOR(SHIFTR0(DUP(sw3), U8(8)), SHIFTL0(DUP(sw3), U8(X86_AES_COL_BYTE3_SHIFT))), U32(rcon));
	RzILOpBitVector *res = APPEND(APPEND(rw3, sw3), APPEND(rw1, sw1));
	return SEQ4(
		sub,
		SETL("_sw1", CAST(32, IL_FALSE, VARL("_sb"))),
		SETL("_sw3", CAST(32, IL_FALSE, SHIFTR0(VARL("_sb"), U8(32)))),
		x86_il_set_xmm128_op(ins->operands[0], res, analysis->bits, pc));
}

/**
 * PCLMULQDQ
 * Carry-less multiplication of two 64-bit quadwords selected from 128-bit XMM operands by imm8.
 */
IL_LIFTER(pclmulqdq) {
	if (!x86_il_check_xmm_binop(ins, analysis) || ins->operands[2].type != X86_OP_IMM) {
		return NULL;
	}
	ut8 imm = (ut8)ins->operands[2].imm.value.u;
	RzILOpBitVector *dst = x86_il_get_xmm128_op(ins->operands[0], analysis->bits, pc);
	RzILOpBitVector *src = x86_il_get_xmm128_op(ins->operands[1], analysis->bits, pc);
	RzILOpBitVector *a64 = (imm & X86_PCLMUL_DST_HI_MASK) ? CAST(64, IL_FALSE, SHIFTR0(dst, U8(64))) : CAST(64, IL_FALSE, dst);
	RzILOpBitVector *b64 = (imm & X86_PCLMUL_SRC_HI_MASK) ? CAST(64, IL_FALSE, SHIFTR0(src, U8(64))) : CAST(64, IL_FALSE, src);
	RzILOpEffect *loop = REPEAT(
		NON_ZERO(VARL("_b")),
		SEQ3(
			BRANCH(LSB(VARL("_b")), SETL("_res", LOGXOR(VARL("_res"), VARL("_a"))), NOP()),
			SETL("_a", SHIFTL0(VARL("_a"), U8(1))),
			SETL("_b", SHIFTR0(VARL("_b"), U8(1)))));
	return SEQ5(
		SETL("_a", UNSIGNED(X86_AES_STATE_BITS, a64)),
		SETL("_b", b64),
		SETL("_res", UN(X86_AES_STATE_BITS, 0)),
		loop,
		x86_il_set_xmm128_op(ins->operands[0], VARL("_res"), analysis->bits, pc));
}

#undef X86_PCLMUL_SRC_HI_MASK
#undef X86_PCLMUL_DST_HI_MASK
#undef X86_AES_GF_POLY
#undef X86_AES_BYTE_BIT_SHIFT
#undef X86_AES_WORD3_SHIFT
#undef X86_AES_COL_BYTE3_SHIFT
#undef X86_AES_COL_SHIFT_BITS
#undef X86_AES_COLS
#undef X86_AES_HALF_BYTES
#undef X86_AES_STATE_BITS
#undef X86_AES_STATE_BYTES
#undef X86_AES_SBOX_BITS
#undef X86_AES_SBOX_BYTES

#include <rz_il/rz_il_opbuilder_end.h>
