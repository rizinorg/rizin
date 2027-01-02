// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il.h>
#include <rz_il/rz_il_opbuilder_begin.h>
#include "pic_il.inc"

#define U24(x) UN(24, x)
static RzILOpPure *varg_mm(PicHighendILContext *ctx, const char *v, ut8 bank);
static RzILOpEffect *setg_mm(PicHighendILContext *ctx, const char *v, RzILOpPure *x, ut8 bank);

static void pic_highend_append_eff(PicHighendILContext *ctx, const ILOpEff *eff) {
	ILOpEff *i;
	rz_vector_foreach (&ctx->effs, i) {
		if (i->tag == eff->tag && RZ_STR_EQ(i->fsr, eff->fsr)) {
			break;
		}
	}
	rz_vector_push(&ctx->effs, (void *)eff);
}

static RzILOpPure *pic_highend_reg_addr(PicHighendILContext *ctx, const char *v, ut8 bank) {
	if (RZ_STR_ISEMPTY(v)) {
		return NULL;
	}

	ILOpEff eff = { 0 };
	if (rz_str_startswith(v, "indf")) {
		long n = strtol(v + 4, NULL, 0);
		rz_strf(eff.fsr, "fsr%ld", n);
	}
	if (rz_str_startswith(v, "postdec")) {
		long n = strtol(v + 7, NULL, 0);
		rz_strf(eff.fsr, "fsr%ld", n);
		eff.tag = ILOpEff_PostDec;
		pic_highend_append_eff(ctx, &eff);
	}
	if (rz_str_startswith(v, "postinc")) {
		long n = strtol(v + 7, NULL, 0);
		rz_strf(eff.fsr, "fsr%ld", n);
		eff.tag = ILOpEff_PostInc;
		pic_highend_append_eff(ctx, &eff);
	}
	if (rz_str_startswith(v, "predec")) {
		long n = strtol(v + 6, NULL, 0);
		rz_strf(eff.fsr, "fsr%ld", n);
		eff.tag = ILOpEff_PreInc;
		pic_highend_append_eff(ctx, &eff);
	}
	if (rz_str_startswith(v, "plusw")) {
		long n = strtol(v + 5, NULL, 0);
		rz_strf(eff.fsr, "fsr%ld", n);
		return UNSIGNED(24, ADD(varg_mm(ctx, eff.fsr, bank), UNSIGNED(16, varg_mm(ctx, "wreg", bank))));
	}
	if (eff.fsr[0]) {
		return UNSIGNED(24, varg_mm(ctx, eff.fsr, bank));
	}

	bool f = false;
	ut64 adr = ht_su_find((HtSU *)ctx->mm, v, &f);
	if (f) {
		return U24(adr + bank * 0x100);
	}
	return NULL;
}

static RzILOpPure *varg_hl(PicHighendILContext *ctx, const char *v, ut8 bank) {
	char h[8];
	char l[8];
	rz_strf(h, "%sh", v);
	rz_strf(l, "%sl", v);
	return APPEND(varg_mm(ctx, h, bank), varg_mm(ctx, l, bank));
}
static RzILOpEffect *setg_hl(PicHighendILContext *ctx, const char *v, RzILOpPure *x, ut8 bank) {
	char h[8];
	char l[8];
	rz_strf(h, "%sh", v);
	rz_strf(l, "%sl", v);
	return SEQ3(
		SETL("__x", x),
		setg_mm(ctx, h, UNSIGNED(8, SHIFTR0(VARL("__x"), U8(8))), bank),
		setg_mm(ctx, l, UNSIGNED(8, VARL("__x")), bank));
}
static RzILOpPure *varg_uhl(PicHighendILContext *ctx, const char *v, ut8 bank) {
	char u[8];
	rz_strf(u, "%su", v);
	return APPEND(varg_mm(ctx, u, bank), varg_hl(ctx, v, bank));
}
static RzILOpEffect *setg_uhl(PicHighendILContext *ctx, const char *v, RzILOpPure *x, ut8 bank) {
	char u[8];
	rz_strf(u, "%su", v);
	return SEQ3(
		SETL("__x", x),
		setg_mm(ctx, u, UNSIGNED(8, SHIFTR0(VARL("__x"), U8(16))), bank),
		setg_hl(ctx, v, VARL("__x"), bank));
}

#define PIC_HIGHEND_STATUS_BIT_GET(X) \
	{ \
		ut8 b = pic_highend_##X(v); \
		if (b != 0xff) { \
			return bit_get(varg_mm(ctx, #X, bank), b); \
		} \
	}
#define PIC_HIGHEND_STATUS_BIT_SET(X) \
	{ \
		ut8 b = pic_highend_##X(v); \
		if (b != 0xff) { \
			return setg_mm(ctx, #X, bit_set1(varg_mm(ctx, #X, bank), b, x), bank); \
		} \
	}

/**
 * \see https://ww1.microchip.com/downloads/en/DeviceDoc/39500a.pdf
 * 7.7.6 Indirect Addressing, INDF, and FSR Registers
 * Each FSR register has an INDF register plus four addresses associated with it. The same INDFn,
 * and FSRnH:FSRnL registers are used, but depending on the INDFn address selected, the
 * FSRnH:FSRnL registers may be modified.
 * When a data access is done to the one of the five INDFn locations, the address selected will configure the FSRn register to:
 *   • Do nothing to FSRn after an indirect access (no change) - INDFn
 *   • Auto-decrement FSRn after an indirect access (post-decrement) - POSTDECn
 *   • Auto-increment FSRn after an indirect access (post-increment) - POSTINCn
 *   • Auto-increment FSRn before an indirect access (pre-increment) - PREINCn
 *   • Use the value in the WREG register as an offset to FSRn. Do not modify the value of the
 *     WREG or the FSRn register after an indirect access (no change) - PLUSWn
 */

#define IS_FSR(x) (RZ_STR_EQ(x, "fsr0") || RZ_STR_EQ(x, "fsr1") || RZ_STR_EQ(x, "fsr2"))
static RzILOpPure *varg_mm(PicHighendILContext *ctx, const char *v, ut8 bank) {
	if (RZ_STR_ISEMPTY(v)) {
		rz_warn_if_reached();
		return NULL;
	}
	RzILOpPure *adr = pic_highend_reg_addr(ctx, v, bank);
	if (adr) {
		return LOAD(adr);
	}

	PIC_HIGHEND_STATUS_BIT_GET(status);
	PIC_HIGHEND_STATUS_BIT_GET(rcon);
	PIC_HIGHEND_STATUS_BIT_GET(intcon);

	if (RZ_STR_EQ(v, "tblptr") || RZ_STR_EQ(v, "tos")) {
		return varg_uhl(ctx, v, bank);
	}
	if (IS_FSR(v)) {
		return varg_hl(ctx, v, bank);
	}
	return VARG(v);
}
static RzILOpEffect *setg_mm(PicHighendILContext *ctx, const char *v, RzILOpPure *x, ut8 bank) {
	if (RZ_STR_ISEMPTY(v)) {
		rz_warn_if_reached();
		return NULL;
	}
	RzILOpPure *adr = pic_highend_reg_addr(ctx, v, bank);
	if (adr) {
		return STORE(adr, x);
	}

	PIC_HIGHEND_STATUS_BIT_SET(status);
	PIC_HIGHEND_STATUS_BIT_SET(rcon);
	PIC_HIGHEND_STATUS_BIT_SET(intcon);

	if (RZ_STR_EQ(v, "tblptr") || RZ_STR_EQ(v, "tos")) {
		return setg_uhl(ctx, v, x, bank);
	}
	if (IS_FSR(v)) {
		return setg_hl(ctx, v, x, bank);
	}
	return SETG(v, x);
}

#undef VARG
#undef SETG
#define VARG(x)    varg_mm(ctx, x, 0)
#define SETG(v, x) setg_mm(ctx, v, x, 0)

#define K  (ctx->op->k)
#define D  (ctx->op->d)
#define F  (ctx->op->f)
#define B  (ctx->op->b)
#define N  (ctx->op->n)
#define PC (ctx->op->addr)

#define RW   "wreg"
#define VRW  (VARG(RW))
#define RF   pic_highend_regname(F)
#define VRF  (VARG(pic_highend_regname(F)))
#define RWF  (D ? pic_highend_regname(F) : RW)
#define VRWF (VARG(RWF))

#define VPC  (UN(24, PC))
#define RC   "c"
#define VRC  VARG(RC)
#define RN   "n"
#define VRN  VARG(RN)
#define ROV  "ov"
#define VROV VARG(ROV)
#define RZ   "z"
#define VRZ  VARG(RZ)
#define RS   "s"
#define VRS  VARG(RS)

/**
 * The `d` bit selects the destination for the operation.
 * If `d` is 1; the result is stored back in the File Register `f`.
 * If `d` is 0; the result is stored in the WREG Register.
 *
 * The `a` bit selects which bank is accessed for the operation.
 * If `a` is 1; the bank specified by the BSR Register is used.
 * If `a` is 0; the access bank is used.
 */
static RzILOpEffect *set_dest(PicHighendILContext *ctx, RzILOpPure *x) {
	const char *fsr = ctx->op->d ? pic_highend_regname(F) : RW;
	if (ctx->op->a) {
		RzILOpPure *adr = pic_highend_reg_addr(ctx, fsr, 0);
		if (adr != NULL) {
			return STORE(
				ADD(MUL(UNSIGNED(24, LOGAND(VARG("bsr"), U8(0x0f))), UN(24, 0x100)), adr),
				x);
		}
		return NULL;
	}
	return SETG(fsr, x);
}

/**
 * bit 4: N: Negative bit
 * This bit is used for signed arithmetic (2’s complement). It indicates whether the result was negative, (ALU MSb = 1).
 * 1 = Result was negative
 * 0 = Result was positive
 *
 * bit 3: OV: Overflow bit
 * This bit is used for signed arithmetic (2’s complement). It indicates an overflow of the 7-bit magnitude, which causes the sign bit (bit7) to change state.
 * 1 = Overflow occurred for signed arithmetic (in this arithmetic operation)
 * 0 = No overflow occurred
 *
 * bit 2: Z: Zero bit
 * 1 = The result of an arithmetic or logic operation is zero
 * 0 = The result of an arithmetic or logic operation is not zero
 *
 * bit 1: DC: Digit carry/borrow bit
 * For ADDWF, ADDLW, SUBLW, and SUBWF instructions
 * 1 = A carry-out from the 4th low order bit of the result occurred
 * 0 = No carry-out from the 4th low order bit of the result
 * Note: For borrow, the polarity is reversed. A subtraction is executed by adding the 2’s complement of the second operand. For rotate (RRF, RLF) instructions, this bit is loaded
 * with either the bit4 or bit3 of the source register.
 *
 * bit 0: C: Carry/borrow bit
 * For ADDWF, ADDLW, SUBLW, and SUBWF instructions
 * 1 = A carry-out from the most significant bit of the result occurred
 * 0 = No carry-out from the most significant bit of the result occurred
 * Note: For borrow, the polarity is reversed. A subtraction is executed by adding the 2’s complement of the second operand. For rotate (RRF, RLF) instructions, this bit is loaded
 * with either the high or low order bit of the source register.
 */

static RzILOpEffect *status_add(PicHighendILContext *ctx, RzILOpPure *a, RzILOpPure *b, RzILOpPure *res) {
	return SEQ5(
		SETG("c", CHECK_CARRY(a, b, res)),
		SETG("dc", CHECK_DIGIT_CARRY(DUP(a), DUP(b), DUP(res))),
		SETG("z", IS_ZERO(DUP(res))),
		SETG("ov", CHECK_OVERFLOW(DUP(a), DUP(b), DUP(res))),
		SETG("n", MSB(DUP(res))));
}

static RzILOpEffect *status_sub(PicHighendILContext *ctx, RzILOpPure *a, RzILOpPure *b, RzILOpPure *res) {
	return SEQ5(
		SETG("c", CHECK_NO_BORROW(a, b, res)),
		SETG("dc", CHECK_NO_DIGIT_BORROW(DUP(a), DUP(b), DUP(res))),
		SETG("z", IS_ZERO(DUP(res))),
		SETG("ov", CHECK_OVERFLOW(DUP(a), DUP(b), DUP(res))),
		SETG("n", MSB(DUP(res))));
}

static RzILOpEffect *status_res(PicHighendILContext *ctx, RzILOpPure *res) {
	return SEQ2(
		SETG("z", IS_ZERO(res)),
		SETG("n", MSB(DUP(res))));
}

static RzILOpEffect *set_dest_status(PicHighendILContext *ctx, RzILOpPure *x) {
	return SEQ3(
		SETL("__res", x),
		status_res(ctx, VARL("__res")),
		set_dest(ctx, VARL("__res")));
}

static RzILOpPure *complement_1(RzILOpPure *x) {
	return NEG(x);
}

static RzILOpPure *complement_2(RzILOpPure *x) {
	return ADD(U8(1), NEG(x));
}

static RzILOpPure *decimal_adjust(PicHighendILContext *ctx, RzILOpPure *x) {
	return LET(
		"_x03", UNSIGNED(4, x),
		LET(
			"_x47", UNSIGNED(4, SHIFTR0(DUP(x), U8(4))),
			APPEND(
				ITE(OR(UGT(VARLP("_x47"), UN(4, 9)), VARG("c")),
					ADD(VARLP("_x47"), UN(4, 6)),
					VARLP("_x47")),
				ITE(OR(UGT(VARLP("_x03"), UN(4, 9)), VARG("dc")),
					ADD(VARLP("_x03"), UN(4, 6)),
					VARLP("_x03")))));
}

#define SET_DST_RES (dst ? SETG(dst, VARL("__res")) : set_dest(ctx, VARL("__res")))

static RzILOpEffect *op_add(PicHighendILContext *ctx, const char *dst,
	RzILOpPure *a, RzILOpPure *b, RzILOpPure *curry) {
	return SEQ3(
		SETL("__res", ADD(a, curry ? ADD(b, curry) : b)),
		status_add(ctx, DUP(a), DUP(b), VARL("__res")),
		SET_DST_RES);
}

static RzILOpEffect *op_sub(PicHighendILContext *ctx, const char *dst,
	RzILOpPure *a, RzILOpPure *b, RzILOpPure *curry) {
	return SEQ3(
		SETL("__res", SUB(a, curry ? ADD(b, curry) : b)),
		status_sub(ctx, DUP(a), DUP(b), VARL("__res")),
		SET_DST_RES);
}

static RzILOpEffect *op_branch(PicHighendILContext *ctx, RzILOpPure *condition) {
	st8 n = (st8)((ut8)ctx->op->n);
	RzILOpEffect *jmp = JMP(UN(24, PC + 2 + 2 * n));
	return condition ? BRANCH(condition, jmp, NOP())
			 : jmp;
}

static RzILOpEffect *load_shadows_opt(PicHighendILContext *ctx) {
	return ctx->op->s ? SEQ3(
				    SETG("wregs", VRW),
				    SETG("statuss", VARG("status")),
				    SETG("bsrs", VARG("bsr")))
			  : NOP();
}

static RzILOpEffect *op_and(PicHighendILContext *ctx, const char *dst,
	RzILOpPure *a, RzILOpPure *b) {
	return SEQ3(
		SETL("__res", LOGAND(a, b)),
		status_res(ctx, VARL("__res")),
		SET_DST_RES);
}

/**
 * \brief Skip the next instruction, whose length the analysis found, if the condition holds.
 */
static RzILOpEffect *op_skip_if(PicHighendILContext *ctx, RzILOpPure *condition) {
	return BRANCH(condition, JMP(U24(ctx->skip_target)), NOP());
}

static RzILOpEffect *set_prod16(PicHighendILContext *ctx, RzILOpPure *res) {
	return SEQ3(
		SETL("__res", res),
		SETG("prodh", UNSIGNED(8, SHIFTR0(VARL("__res"), U8(8)))),
		SETG("prodl", UNSIGNED(8, VARL("__res"))));
}

/**
 * The return stack is not in the data memory, so it has its own memory, whose
 * address is stkptr.
 */
#define RETURN_STACK_MEM 1

static RzILOpEffect *op_pop(PicHighendILContext *ctx) {
	return SEQ2(
		SETG("stkptr", SUB(VARG("stkptr"), U8(4))),
		SETG("tos", LOADWI(RETURN_STACK_MEM, 24, VARG("stkptr"))));
}

static RzILOpEffect *op_pop_jmp(PicHighendILContext *ctx) {
	return SEQ3(
		SETL("_pc", VARG("tos")),
		op_pop(ctx),
		JMP(VARL("_pc")));
}

static RzILOpEffect *op_push(PicHighendILContext *ctx, RzILOpPure *x) {
	return SEQ3(
		SETG("stkptr", ADD(VARG("stkptr"), U8(4))),
		STOREWI(RETURN_STACK_MEM, VARG("stkptr"), x),
		SETG("tos", DUP(x)));
}

/**
 * \brief CALL pushes the address of the next instruction, like RCALL.
 */
static RzILOpEffect *op_call(PicHighendILContext *ctx) {
	return SEQ3(
		op_push(ctx, UN(24, PC + 4)),
		load_shadows_opt(ctx),
		JMP(UN(24, K)));
}

static RzILOpEffect *op_lfsr(PicHighendILContext *ctx) {
	ut8 lo = (ut8)ctx->op->k;
	ut8 hi = (ut8)ctx->op->k >> 8;
	char regl[8];
	char regh[8];
	rz_strf(regl, "fsr%dl", ctx->op->f);
	rz_strf(regh, "fsr%dh", ctx->op->f);
	return SEQ2(
		SETG(regl, U8(lo)),
		SETG(regh, U8(hi)));
}

static RzILOpEffect *pic_highend_il_op(PicHighendILContext *ctx) {
	switch (ctx->op->code) {
	case PIC_HIGHEND_OPCODE_ADDLW: return op_add(ctx, RW, VRW, U8(K), NULL);
	case PIC_HIGHEND_OPCODE_ADDWF: return op_add(ctx, NULL, VRW, VRF, NULL);
	case PIC_HIGHEND_OPCODE_ADDWFC: return op_add(ctx, NULL, VRW, VRF, BOOL_TO_BV(VRC, 8));
	case PIC_HIGHEND_OPCODE_ANDLW: return op_and(ctx, RW, VRW, U8(K));
	case PIC_HIGHEND_OPCODE_ANDWF: return op_and(ctx, NULL, VRW, VRF);
	case PIC_HIGHEND_OPCODE_BC: return op_branch(ctx, VRC);
	case PIC_HIGHEND_OPCODE_BN: return op_branch(ctx, VRN);
	case PIC_HIGHEND_OPCODE_BOV: return op_branch(ctx, VROV);
	case PIC_HIGHEND_OPCODE_BZ: return op_branch(ctx, VRZ);
	case PIC_HIGHEND_OPCODE_BNC: return op_branch(ctx, INV(VRC));
	case PIC_HIGHEND_OPCODE_BNN: return op_branch(ctx, INV(VRN));
	case PIC_HIGHEND_OPCODE_BNOV: return op_branch(ctx, INV(VROV));
	case PIC_HIGHEND_OPCODE_BNZ: return op_branch(ctx, INV(VRZ));
	case PIC_HIGHEND_OPCODE_BRA: return op_branch(ctx, NULL);

	case PIC_HIGHEND_OPCODE_BCF: return regbit_set(RF, B, 0);
	case PIC_HIGHEND_OPCODE_BSF: return regbit_set(RF, B, 1);
	case PIC_HIGHEND_OPCODE_BTG: return regbit_set1(RF, B, INV(bit_get(VRF, B)));
	case PIC_HIGHEND_OPCODE_BTFSC: return op_skip_if(ctx, BITN(VRF, B));
	case PIC_HIGHEND_OPCODE_BTFSS: return op_skip_if(ctx, bit_get(VRF, B));

	case PIC_HIGHEND_OPCODE_CALL: return op_call(ctx);
	case PIC_HIGHEND_OPCODE_CLRF: return SEQ2(SETG(RF, U8(0)), SETG("z", IL_TRUE));
	case PIC_HIGHEND_OPCODE_CLRWDT:
		return NOP();
		//		return SEQ4(
		//			SETG("wdt", U8(0)),
		//			SETG("wdtps", IL_FALSE),
		//			SETG("to", IL_TRUE),
		//			SETG("pd", IL_TRUE));
	case PIC_HIGHEND_OPCODE_SLEEP:
		return NOP();
		//		return SEQ4(
		//			SETG("wdt", U8(0)),
		//			SETG("wdtps", IL_FALSE),
		//			SETG("to", IL_TRUE),
		//			SETG("pd", IL_FALSE));
	case PIC_HIGHEND_OPCODE_COMF: return set_dest_status(ctx, complement_1(VRF));
	case PIC_HIGHEND_OPCODE_CPFSEQ: return op_skip_if(ctx, EQ(VRW, VRF));
	case PIC_HIGHEND_OPCODE_CPFSGT: return op_skip_if(ctx, UGT(VRF, VRW));
	case PIC_HIGHEND_OPCODE_CPFSLT: return op_skip_if(ctx, ULT(VRF, VRW));
	case PIC_HIGHEND_OPCODE_DAW:
		return SEQ3(
			SETL("__res", decimal_adjust(ctx, VRW)),
			SETG("c", IL_FALSE), // TODO: status C
			SETG(RW, VARL("__res")));
	case PIC_HIGHEND_OPCODE_DECF:
		return SEQ3(
			SETL("__res", SUB(VRF, U8(1))),
			status_sub(ctx, VRF, U8(1), VARL("__res")),
			set_dest(ctx, VARL("__res")));
	case PIC_HIGHEND_OPCODE_DECFSZ:
		return SEQ3(
			SETL("__res", SUB(VRF, U8(1))),
			set_dest(ctx, VARL("__res")),
			op_skip_if(ctx, IS_ZERO(VARL("__res"))));
	case PIC_HIGHEND_OPCODE_DCFSNZ:
		return SEQ3(
			SETL("__res", SUB(VRF, U8(1))),
			set_dest(ctx, VARL("__res")),
			op_skip_if(ctx, NON_ZERO(VARL("__res"))));
	case PIC_HIGHEND_OPCODE_GOTO: return JMP(UN(24, (ut32)K));
	case PIC_HIGHEND_OPCODE_INCF:
		return SEQ3(
			SETL("__res", ADD(VRF, U8(1))),
			status_add(ctx, VRF, U8(1), VARL("__res")),
			set_dest(ctx, VARL("__res")));
	case PIC_HIGHEND_OPCODE_INCFSZ:
		return SEQ3(
			SETL("__res", ADD(VRF, U8(1))),
			set_dest(ctx, VARL("__res")),
			op_skip_if(ctx, IS_ZERO(VARL("__res"))));
	case PIC_HIGHEND_OPCODE_INFSNZ:
		return SEQ3(
			SETL("__res", ADD(VRF, U8(1))),
			set_dest(ctx, VARL("__res")),
			op_skip_if(ctx, NON_ZERO(VARL("__res"))));
	case PIC_HIGHEND_OPCODE_IORWF:
		return set_dest_status(ctx, LOGOR(VRW, VRF));
	case PIC_HIGHEND_OPCODE_IORLW:
		return SEQ2(
			SETG(RW, LOGOR(VRW, U8(K))),
			status_res(ctx, VRW));
	case PIC_HIGHEND_OPCODE_LFSR: return op_lfsr(ctx);
	case PIC_HIGHEND_OPCODE_MOVF:
		return set_dest_status(ctx, VRF);
	case PIC_HIGHEND_OPCODE_MOVFF: {
		const char *rs = pic_highend_regname_extra(ctx->op->s);
		const char *rd = pic_highend_regname_extra(ctx->op->d);
		if (rs && rd) {
			return setg_mm(ctx, rd,
				varg_mm(ctx, rs, 0),
				0);
		} else if (rs) {
			return STORE(U24(ctx->op->d),
				varg_mm(ctx, rs, 0));
		} else if (rd) {
			return setg_mm(ctx, rd,
				LOAD(U24(ctx->op->s)),
				0);
		} else {
			return STORE(U24(ctx->op->d),
				LOAD(U24(ctx->op->s)));
		}
	}
	case PIC_HIGHEND_OPCODE_MOVLB:
		return SETG("bsr", LOGOR(U8(K), LOGAND(VARG("bsr"), U8(0xf0))));
	case PIC_HIGHEND_OPCODE_MOVLW:
		return SETG(RW, U8(K));
	case PIC_HIGHEND_OPCODE_MOVWF:
		return SETG(RF, VRW);
	case PIC_HIGHEND_OPCODE_MULLW:
		return set_prod16(ctx, MUL(UNSIGNED(16, VRW), U16(K)));
	case PIC_HIGHEND_OPCODE_MULWF:
		return set_prod16(ctx, MUL(UNSIGNED(16, VRW), UNSIGNED(16, VRF)));
	case PIC_HIGHEND_OPCODE_NOP: return NOP();
	case PIC_HIGHEND_OPCODE_NEGF: return SETG(RF, complement_2(VRF));
	case PIC_HIGHEND_OPCODE_POP: return op_pop(ctx);
	case PIC_HIGHEND_OPCODE_PUSH: return op_push(ctx, UN(24, PC + 2));
	case PIC_HIGHEND_OPCODE_RCALL:
		return SEQ2(
			op_push(ctx, UN(24, PC + 2)),
			JMP(UN(24, PC + 2 + 2 * N)));
	case PIC_HIGHEND_OPCODE_RESET: return NOP();
	case PIC_HIGHEND_OPCODE_RETFIE:
		return SEQ3(
			BRANCH(
				INV(VARG("ipen")),
				SETG("gie", IL_TRUE),
				BRANCH(
					VARG("gieh"),
					SETG("giel", IL_TRUE),
					SETG("gieh", IL_TRUE))),
			load_shadows_opt(ctx),
			op_pop_jmp(ctx));
	case PIC_HIGHEND_OPCODE_RETLW:
		return SEQ2(
			SETG(RW, U8(K)),
			op_pop_jmp(ctx));
	case PIC_HIGHEND_OPCODE_RETURN:
		return SEQ2(
			load_shadows_opt(ctx),
			op_pop_jmp(ctx));
	case PIC_HIGHEND_OPCODE_RLNCF:
		return set_dest_status(ctx, LET("_x", VRF, LOGOR(SHIFTL0(VARLP("_x"), U8(7)), BOOL_TO_BV(MSB(VARLP("_x")), 8))));
	case PIC_HIGHEND_OPCODE_RRNCF:
		return set_dest_status(ctx, LET("_x", VRF, LOGOR(SHIFTR0(VARLP("_x"), U8(7)), BOOL_TO_BV(LSB(VARLP("_x")), 8))));
	case PIC_HIGHEND_OPCODE_RLCF:
		return SEQ3(
			SETL("_x", VRF),
			SETG("c", MSB(VARL("_x"))),
			set_dest_status(ctx, LOGOR(SHIFTL0(VARL("_x"), U8(7)), BOOL_TO_BV(VRC, 8))));
	case PIC_HIGHEND_OPCODE_RRCF:
		return SEQ3(
			SETL("_x", VRF),
			SETG("c", LSB(VARL("_x"))),
			set_dest_status(ctx, LOGOR(SHIFTR0(VARL("_x"), U8(7)), BOOL_TO_BV(VRC, 8))));
	case PIC_HIGHEND_OPCODE_SETF:
		return SETG(RF, U8(0xff));
	case PIC_HIGHEND_OPCODE_SUBFWB: return op_sub(ctx, NULL, VRW, VRF, BOOL_TO_BV(VRC, 8));
	case PIC_HIGHEND_OPCODE_SUBLW: return op_sub(ctx, RW, U8(K), VRW, NULL);
	case PIC_HIGHEND_OPCODE_SUBWF: return op_sub(ctx, NULL, VRF, VRW, NULL);
	case PIC_HIGHEND_OPCODE_SUBWFB: return op_sub(ctx, NULL, VRF, VRW, BOOL_TO_BV(VRC, 8));
	case PIC_HIGHEND_OPCODE_SWAPF:
		return set_dest(ctx, APPEND(UNSIGNED(4, VRF), UNSIGNED(4, SHIFTR0(VRF, U8(4)))));

	case PIC_HIGHEND_OPCODE_TBLRDs:
		return SETG("tablat", LOAD(VARG("tblptr")));
	case PIC_HIGHEND_OPCODE_TBLRDis:
		return SEQ2(
			SETG("tblptr", ADD(VARG("tblptr"), UN(24, 1))),
			SETG("tablat", LOAD(VARG("tblptr"))));
	case PIC_HIGHEND_OPCODE_TBLRDsd:
		return SEQ2(
			SETG("tablat", LOAD(VARG("tblptr"))),
			SETG("tblptr", SUB(VARG("tblptr"), UN(24, 1))));
	case PIC_HIGHEND_OPCODE_TBLRDsi:
		return SEQ2(
			SETG("tablat", LOAD(VARG("tblptr"))),
			SETG("tblptr", ADD(VARG("tblptr"), UN(24, 1))));
	case PIC_HIGHEND_OPCODE_TBLWTMs:
		return STORE(VARG("tblptr"), VARG("tablat"));
	case PIC_HIGHEND_OPCODE_TBLWTis:
		return SEQ2(
			SETG("tblptr", ADD(VARG("tblptr"), UN(24, 1))),
			STORE(VARG("tblptr"), VARG("tablat")));
	case PIC_HIGHEND_OPCODE_TBLWTMsd:
		return SEQ2(
			STORE(VARG("tblptr"), VARG("tablat")),
			SETG("tblptr", SUB(VARG("tblptr"), UN(24, 1))));
	case PIC_HIGHEND_OPCODE_TBLWTMsi:
		return SEQ2(
			STORE(VARG("tblptr"), VARG("tablat")),
			SETG("tblptr", ADD(VARG("tblptr"), UN(24, 1))));
	case PIC_HIGHEND_OPCODE_TSTFSZ:
		return op_skip_if(ctx, IS_ZERO(VRF));
	case PIC_HIGHEND_OPCODE_XORWF:
		return set_dest_status(ctx, LOGXOR(VRW, VRF));
	case PIC_HIGHEND_OPCODE_XORLW:
		return SEQ2(
			SETG(RW, LOGXOR(VRW, VRF)),
			status_res(ctx, VRW));
	case PIC_HIGHEND_OPCODE_INVALID: break;
	}
	return NULL;
}

static RzILOpEffect *pic_highend_il_op_finally(PicHighendILContext *ctx) {
	RzILOpEffect *op = pic_highend_il_op(ctx);
	ILOpEff *eff;
	rz_vector_foreach (&ctx->effs, eff) {
		switch (eff->tag) {
		case ILOpEff_None: break;
		case ILOpEff_PostDec:
			op = SEQ2(
				op,
				SETG(eff->fsr, SUB(VARG(eff->fsr), U16(1))));
			break;
		case ILOpEff_PostInc:
			op = SEQ2(
				op,
				SETG(eff->fsr, ADD(VARG(eff->fsr), U16(1))));
			break;
		case ILOpEff_PreInc:
			op = SEQ2(
				SETG(eff->fsr, ADD(VARG(eff->fsr), U16(1))),
				op);
			break;
		}
	}
	return op;
}

#undef K
#undef D
#undef F
#undef B
#undef N
#undef PC

#undef RW
#undef VRW
#undef RF
#undef VRF
#undef RWF
#undef VRWF
#undef VPC
#undef RC
#undef VRC
#undef RN
#undef VRN
#undef ROV
#undef VROV
#undef RZ
#undef VRZ
#undef RS
#undef VRS

static const char *pic_highend_reg_bindings[] = {
	"pc",
	"wregs",
	"statuss",
	"bsrs",
	"_sram",
	NULL
};

/**
 * \brief Adds the memory of the return stack to the VM.
 */
static void pic_highend_il_init(RZ_NONNULL RzAnalysisILVM *vm, RZ_NULLABLE RzReg *reg) {
	RzBuffer *buf = rz_buf_new_sparse(0);
	if (!buf) {
		return;
	}
	RzILMem *mem = rz_il_mem_new_owned(buf, 8);
	if (!mem) {
		rz_buf_free(buf);
		return;
	}
	rz_il_vm_add_mem(vm->vm, RETURN_STACK_MEM, mem);
}

RzAnalysisILConfig *pic_highend_il_config(
	RZ_NONNULL RzAnalysis *analysis) {
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(24, false, 24);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = pic_highend_reg_bindings;
	cfg->init_state = rz_analysis_il_init_state_new();
	if (!cfg->init_state) {
		rz_analysis_il_config_free(cfg);
		return NULL;
	}
	cfg->init_state->cb = pic_highend_il_init;
	return cfg;
}

#include <rz_il/rz_il_opbuilder_end.h>
