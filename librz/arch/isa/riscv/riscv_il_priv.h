// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_PRIV_H
#define RISCV_IL_PRIV_H

#include "riscv_il_base.h"
#include "il_v/core/riscv_il_v_base.h"

#include <rz_il/rz_il_opbuilder_begin.h>

// -----------------------------------------------------------------------
// CSR (Control and Status Register) instructions — Zicsr extension
//
// The model covers floating-point CSRs plus the base vector CSRs used by
// lifted RVV data instructions. vxsat and vxrm are fields of the canonical
// XLEN-wide "vcsr" IL global; vl, vtype, and vlenb remain read-only here.
//
// NOTE: The spec distinguishes "shall not read" (rd=x0) and "shall not
// write" (rs1=x0 / uimm=0) semantics to avoid triggering side effects on
// CSRs that have architectural read/write side effects.  Since every CSR
// we model today is pure data (fflags, frm, fcsr), reading or writing them
// redundantly is harmless.  We therefore always perform both the read and
// the write unconditionally.  Revisit this when side-effectual CSRs
// (e.g., mstatus, sstatus, cycle) are added.
// -----------------------------------------------------------------------

// Only the FP and base vector CSRs are modelled; lifters bail out (no IL) for any other CSR.
static RZ_INLINE bool riscv_csr_is_modelled(uint16_t csr) {
	switch (csr) {
	case RISCV_SYSREG_FFLAGS:
	case RISCV_SYSREG_FRM:
	case RISCV_SYSREG_FCSR:
	case RISCV_SYSREG_VSTART:
	case RISCV_SYSREG_VXSAT:
	case RISCV_SYSREG_VXRM:
	case RISCV_SYSREG_VCSR:
	case RISCV_SYSREG_VL:
	case RISCV_SYSREG_VTYPE:
	case RISCV_SYSREG_VLENB:
		return true;
	default:
		return false;
	}
}

// Read a CSR value as an XLEN-bit bitvector from the "fcsr" IL global.
static RzILOpBitVector *riscv_csr_read(uint16_t csr, int xlen) {
	switch (csr) {
	case RISCV_SYSREG_FFLAGS:
		// bits [4:0] of "fcsr", zero-extended to XLEN
		return CAST(xlen, IL_FALSE, LOGAND(VARG("fcsr"), UN(32, 0x1F)));
	case RISCV_SYSREG_FRM:
		// bits [7:5] of "fcsr" shifted right by 5, zero-extended to XLEN
		return CAST(xlen, IL_FALSE, SHIFTR0(LOGAND(VARG("fcsr"), UN(32, 0xE0)), UN(32, 5)));
	case RISCV_SYSREG_FCSR:
		// full "fcsr" (only bits [7:0] are meaningful), zero-extended to XLEN
		return CAST(xlen, IL_FALSE, VARG("fcsr"));
	case RISCV_SYSREG_VSTART:
		return CAST(xlen, IL_FALSE, VARG("vstart"));
	case RISCV_SYSREG_VXSAT:
		return LOGAND(VARG("vcsr"), UN(xlen, 1));
	case RISCV_SYSREG_VXRM:
		return LOGAND(SHIFTR0(VARG("vcsr"), UN(xlen, 1)), UN(xlen, 3));
	case RISCV_SYSREG_VCSR:
		return LOGAND(VARG("vcsr"), UN(xlen, 7));
	case RISCV_SYSREG_VL:
		return CAST(xlen, IL_FALSE, VARG("vl"));
	case RISCV_SYSREG_VTYPE:
		return CAST(xlen, IL_FALSE, VARG("vtype"));
	case RISCV_SYSREG_VLENB:
		return UN(xlen, 64);
	default:
		rz_warn_if_reached();
		return UN(xlen, 0);
	}
}

// Write an XLEN-bit value into the appropriate field of the "fcsr" IL global.
// val is consumed (ownership transferred to the returned effect or freed on unknown CSR).
static RzILOpEffect *riscv_csr_write(uint16_t csr, RzILOpBitVector *val, int xlen) {
	switch (csr) {
	case RISCV_SYSREG_FFLAGS:
		// update bits [4:0] of "fcsr", preserve the rest
		return SETG("fcsr", LOGOR(LOGAND(VARG("fcsr"), UN(32, ~0x1FU)), LOGAND(CAST(32, IL_FALSE, val), UN(32, 0x1F))));
	case RISCV_SYSREG_FRM:
		// update bits [7:5] of "fcsr", preserve the rest
		return SETG("fcsr", LOGOR(LOGAND(VARG("fcsr"), UN(32, ~0xE0U)), LOGAND(SHIFTL0(CAST(32, IL_FALSE, val), UN(32, 5)), UN(32, 0xE0))));
	case RISCV_SYSREG_FCSR:
		// update "fcsr" directly, masking to the 8 meaningful bits
		return SETG("fcsr", LOGAND(CAST(32, IL_FALSE, val), UN(32, 0xFF)));
	case RISCV_SYSREG_VSTART:
		// only the bits that can hold an element index are writable
		return SETG("vstart", LOGAND(CAST(xlen, IL_FALSE, val), UN(xlen, RVV_VLEN - 1)));
	case RISCV_SYSREG_VXSAT:
		return SETG("vcsr", LOGOR(LOGAND(VARG("vcsr"), UN(xlen, ~1ULL)), LOGAND(val, UN(xlen, 1))));
	case RISCV_SYSREG_VXRM:
		return SETG("vcsr", LOGOR(LOGAND(VARG("vcsr"), UN(xlen, ~6ULL)), LOGAND(SHIFTL0(val, UN(xlen, 1)), UN(xlen, 6))));
	case RISCV_SYSREG_VCSR:
		return SETG("vcsr", LOGAND(val, UN(xlen, 7)));
	case RISCV_SYSREG_VL:
	case RISCV_SYSREG_VTYPE:
	case RISCV_SYSREG_VLENB:
		rz_il_op_pure_free(val);
		return NOP();
	default:
		rz_warn_if_reached();
		rz_il_op_pure_free(val);
		return NOP();
	}
}

// -----------------------------------------------------------------------
// Decoders
// -----------------------------------------------------------------------

// rd=IntReg[0], csr=CSR[1], rs=IntReg[2]  (csrrw, csrrs, csrrc)
#define DECODE_CSR_RD_CSR_RS(analysis, insn) \
	REQUIRE_OP(0, RISCV_OP_REG); \
	REQUIRE_OP(1, RISCV_OP_CSR); \
	REQUIRE_OP(2, RISCV_OP_REG); \
	uint32_t rd = insn->detail->riscv.operands[0].reg; \
	uint16_t csr = insn->detail->riscv.operands[1].csr; \
	if (!riscv_csr_is_modelled(csr)) { \
		return NULL; \
	} \
	RzILOpBitVector *rs = riscv_il_get_reg(rz_analysis_get_bits(analysis), insn->detail->riscv.operands[2].reg);

// rd=IntReg[0], csr=CSR[1], uimm=5-bit unsigned IMM[2]  (csrrwi, csrrsi, csrrci)
#define DECODE_CSR_RD_CSR_IMM(analysis, insn) \
	REQUIRE_OP(0, RISCV_OP_REG); \
	REQUIRE_OP(1, RISCV_OP_CSR); \
	REQUIRE_OP(2, RISCV_OP_IMM); \
	uint32_t rd = insn->detail->riscv.operands[0].reg; \
	uint16_t csr = insn->detail->riscv.operands[1].csr; \
	if (!riscv_csr_is_modelled(csr)) { \
		return NULL; \
	} \
	RzILOpBitVector *uimm = UN(rz_analysis_get_bits(analysis), (ut64)(insn->detail->riscv.operands[2].imm) & 0x1F);

// -----------------------------------------------------------------------
// csrrw  rd, csr, rs1
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← rs1
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrw(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_RS(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, rs, rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

// -----------------------------------------------------------------------
// csrrs  rd, csr, rs1
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← old CSR | rs1   (set bits where rs1 has 1s)
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrs(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_RS(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, LOGOR(VARL("_old"), rs), rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

// -----------------------------------------------------------------------
// csrrc  rd, csr, rs1
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← old CSR & ~rs1  (clear bits where rs1 has 1s)
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrc(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_RS(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, LOGAND(VARL("_old"), LOGNOT(rs)), rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

// -----------------------------------------------------------------------
// csrrwi  rd, csr, uimm
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← zero-extend(uimm[4:0])
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrwi(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_IMM(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, uimm, rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

// -----------------------------------------------------------------------
// csrrsi  rd, csr, uimm
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← old CSR | zero-extend(uimm[4:0])
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrsi(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_IMM(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, LOGOR(VARL("_old"), uimm), rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

// -----------------------------------------------------------------------
// csrrci  rd, csr, uimm
//   rd  ← old CSR value (zero-extended to XLEN)
//   CSR ← old CSR & ~zero-extend(uimm[4:0])
// -----------------------------------------------------------------------
static RzILOpEffect *rz_riscv_lift_csrrci(RZ_BORROW RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL RzAnalysisOp *op, RZ_NONNULL cs_insn *insn, ut64 current_addr, size_t size) {
	DECODE_CSR_RD_CSR_IMM(analysis, insn);
	return SEQ3(
		SETL("_old", riscv_csr_read(csr, rz_analysis_get_bits(analysis))),
		riscv_csr_write(csr, LOGAND(VARL("_old"), LOGNOT(uimm)), rz_analysis_get_bits(analysis)),
		riscv_il_set_reg(rd, VARL("_old")));
}

#undef DECODE_CSR_RD_CSR_RS
#undef DECODE_CSR_RD_CSR_IMM

#include <rz_il/rz_il_opbuilder_end.h>

#endif // RISCV_IL_PRIV_H
