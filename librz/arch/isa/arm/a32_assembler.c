// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file a32_assembler.c
 * \brief Encoder of A32 (ARM state) instructions.
 *
 * The syntax is the one printed by the disassembler (UAL): the operation,
 * then the optional `s` suffix and the condition (i.e. `addseq`), `#` before
 * the immediates is optional and the registers can be named with the aliases
 * sb, sl, fp, ip, sp, lr and pc.
 */

#include <rz_util.h>
#include "arm_assembler.h"

#define A32_MAX_ARGS 8
#define A32_COND_AL  14

#define A32_BIT_S  (1u << 20)
#define A32_BIT_W  (1u << 21)
#define A32_BIT_U  (1u << 23)
#define A32_BIT_P  (1u << 24)
#define A32_BIT_I  (1u << 25)
#define A32_BIT_IH (1u << 22) ///< immediate offset of the halfword and doubleword transfers

#define F_S      (1u << 0) ///< accepts the `s` suffix
#define F_UNCOND (1u << 1) ///< has no condition: the code holds 0xf in the condition field
#define F_AL     (1u << 2) ///< accepts only the 'always' condition

typedef enum {
	A32_DP, ///< and, eor, sub, rsb, add, adc, sbc, rsc, orr, bic: Rd, Rn, operand2
	A32_DP_TEST, ///< tst, teq, cmp, cmn: Rn, operand2
	A32_DP_MOV, ///< mov, mvn: Rd, operand2
	A32_SHIFT, ///< lsl, lsr, asr, ror: Rd, Rm, Rs or \#imm
	A32_RRX, ///< rrx: Rd, Rm
	A32_NEG, ///< neg: Rd, Rm (rsb Rd, Rm, #0)
	A32_ADR, ///< adr: Rd, address
	A32_MOVW, ///< movw, movt: Rd, \#imm16
	A32_MUL3, ///< Rd (19:16), Rn (3:0), Rm (11:8)
	A32_MUL4, ///< Rd (19:16), Rn (3:0), Rm (11:8), Ra (15:12)
	A32_MULL, ///< RdLo (15:12), RdHi (19:16), Rn (3:0), Rm (11:8)
	A32_RRR, ///< Rd (15:12), Rn (19:16), Rm (3:0)
	A32_QADD, ///< Rd (15:12), Rm (3:0), Rn (19:16)
	A32_RR, ///< Rd (15:12), Rm (3:0)
	A32_EXT, ///< Rd, Rm, optional ror #8, #16 or #24
	A32_EXTA, ///< Rd, Rn, Rm, optional ror #8, #16 or #24
	A32_PKH, ///< pkhbt, pkhtb: Rd, Rn, Rm, optional shift
	A32_SAT, ///< ssat, usat: Rd, \#sat, Rn, optional shift
	A32_SAT16, ///< ssat16, usat16: Rd, \#sat, Rn
	A32_BFX, ///< sbfx, ubfx: Rd, Rn, \#lsb, \#width
	A32_BFC, ///< bfc: Rd, \#lsb, \#width
	A32_BFI, ///< bfi: Rd, Rn, \#lsb, \#width
	A32_B, ///< b, bl: address
	A32_BLX, ///< blx: address or Rm
	A32_BX, ///< bx, bxj: Rm
	A32_MEM, ///< ldr, str, ldrb, strb: Rt, address
	A32_MEMT, ///< ldrt, strt, ldrbt, strbt: Rt, post-indexed address
	A32_MEMH, ///< ldrh, strh, ldrsb, ldrsh: Rt, address
	A32_MEMHT, ///< ldrht, strht, ldrsbt, ldrsht: Rt, post-indexed address
	A32_MEMD, ///< ldrd, strd: Rt, Rt2, address
	A32_LDREX, ///< ldrex, ldrexb, ldrexh: Rt, [Rn]
	A32_LDREXD, ///< ldrexd: Rt, Rt2, [Rn]
	A32_STREX, ///< strex, strexb, strexh: Rd, Rt, [Rn]
	A32_STREXD, ///< strexd: Rd, Rt, Rt2, [Rn]
	A32_SWP, ///< swp, swpb: Rt, Rt2, [Rn]
	A32_LDM, ///< ldm and stm: Rn{!}, {registers}{^}
	A32_PUSH, ///< push: {registers}
	A32_POP, ///< pop: {registers}
	A32_RFE, ///< rfe: Rn{!}
	A32_SRS, ///< srs: sp{!}, \#mode
	A32_SVC, ///< svc: \#imm24
	A32_IMM16, ///< bkpt, udf, hvc, hlt: \#imm16
	A32_SMC, ///< smc: \#imm4
	A32_NOARG, ///< nop, yield, wfe, wfi, sev, sevl, clrex
	A32_DBG, ///< dbg: \#option
	A32_CPS, ///< cps: \#mode
	A32_CPSI, ///< cpsie, cpsid: iflags, optional \#mode
	A32_SETEND, ///< setend: be or le
	A32_BARRIER, ///< dmb, dsb, isb: optional option
	A32_PLD, ///< pld, pldw, pli: address
	A32_MRS, ///< mrs: Rd, apsr, cpsr or spsr
	A32_MSR, ///< msr: register_fields, Rn or \#imm
	A32_MRC, ///< mrc, mcr: coproc, \#opc1, Rt, CRn, CRm, optional \#opc2
	A32_MCRR, ///< mcrr, mrrc: coproc, \#opc1, Rt, Rt2, CRm
	A32_CDP, ///< cdp: coproc, \#opc1, CRd, CRn, CRm, optional \#opc2
} A32Kind;

typedef struct {
	const char *name;
	A32Kind kind;
	ut32 code; ///< the encoding without condition and operands
	ut32 flags;
} A32Op;

static const A32Op a32_ops[] = {
	// data processing
	{ "and", A32_DP, 0x00000000, F_S },
	{ "eor", A32_DP, 0x00200000, F_S },
	{ "sub", A32_DP, 0x00400000, F_S },
	{ "rsb", A32_DP, 0x00600000, F_S },
	{ "add", A32_DP, 0x00800000, F_S },
	{ "adc", A32_DP, 0x00a00000, F_S },
	{ "sbc", A32_DP, 0x00c00000, F_S },
	{ "rsc", A32_DP, 0x00e00000, F_S },
	{ "tst", A32_DP_TEST, 0x01100000, 0 },
	{ "teq", A32_DP_TEST, 0x01300000, 0 },
	{ "cmp", A32_DP_TEST, 0x01500000, 0 },
	{ "cmn", A32_DP_TEST, 0x01700000, 0 },
	{ "orr", A32_DP, 0x01800000, F_S },
	{ "mov", A32_DP_MOV, 0x01a00000, F_S },
	{ "bic", A32_DP, 0x01c00000, F_S },
	{ "mvn", A32_DP_MOV, 0x01e00000, F_S },
	{ "lsl", A32_SHIFT, 0x01a00000, F_S },
	{ "lsr", A32_SHIFT, 0x01a00020, F_S },
	{ "asr", A32_SHIFT, 0x01a00040, F_S },
	{ "ror", A32_SHIFT, 0x01a00060, F_S },
	{ "rrx", A32_RRX, 0x01a00060, F_S },
	{ "neg", A32_NEG, 0x02600000, F_S },
	{ "adr", A32_ADR, 0x020f0000, 0 },
	{ "movw", A32_MOVW, 0x03000000, 0 },
	{ "movt", A32_MOVW, 0x03400000, 0 },
	// multiply and divide
	{ "mul", A32_MUL3, 0x00000090, F_S },
	{ "mla", A32_MUL4, 0x00200090, F_S },
	{ "mls", A32_MUL4, 0x00600090, 0 },
	{ "umaal", A32_MULL, 0x00400090, 0 },
	{ "umull", A32_MULL, 0x00800090, F_S },
	{ "umlal", A32_MULL, 0x00a00090, F_S },
	{ "smull", A32_MULL, 0x00c00090, F_S },
	{ "smlal", A32_MULL, 0x00e00090, F_S },
	{ "smlabb", A32_MUL4, 0x01000080, 0 },
	{ "smlatb", A32_MUL4, 0x010000a0, 0 },
	{ "smlabt", A32_MUL4, 0x010000c0, 0 },
	{ "smlatt", A32_MUL4, 0x010000e0, 0 },
	{ "smlawb", A32_MUL4, 0x01200080, 0 },
	{ "smlawt", A32_MUL4, 0x012000c0, 0 },
	{ "smulwb", A32_MUL3, 0x012000a0, 0 },
	{ "smulwt", A32_MUL3, 0x012000e0, 0 },
	{ "smlalbb", A32_MULL, 0x01400080, 0 },
	{ "smlaltb", A32_MULL, 0x014000a0, 0 },
	{ "smlalbt", A32_MULL, 0x014000c0, 0 },
	{ "smlaltt", A32_MULL, 0x014000e0, 0 },
	{ "smulbb", A32_MUL3, 0x01600080, 0 },
	{ "smultb", A32_MUL3, 0x016000a0, 0 },
	{ "smulbt", A32_MUL3, 0x016000c0, 0 },
	{ "smultt", A32_MUL3, 0x016000e0, 0 },
	{ "smlad", A32_MUL4, 0x07000010, 0 },
	{ "smladx", A32_MUL4, 0x07000030, 0 },
	{ "smuad", A32_MUL3, 0x0700f010, 0 },
	{ "smuadx", A32_MUL3, 0x0700f030, 0 },
	{ "smlsd", A32_MUL4, 0x07000050, 0 },
	{ "smlsdx", A32_MUL4, 0x07000070, 0 },
	{ "smusd", A32_MUL3, 0x0700f050, 0 },
	{ "smusdx", A32_MUL3, 0x0700f070, 0 },
	{ "smlald", A32_MULL, 0x07400010, 0 },
	{ "smlaldx", A32_MULL, 0x07400030, 0 },
	{ "smlsld", A32_MULL, 0x07400050, 0 },
	{ "smlsldx", A32_MULL, 0x07400070, 0 },
	{ "smmla", A32_MUL4, 0x07500010, 0 },
	{ "smmlar", A32_MUL4, 0x07500030, 0 },
	{ "smmul", A32_MUL3, 0x0750f010, 0 },
	{ "smmulr", A32_MUL3, 0x0750f030, 0 },
	{ "smmls", A32_MUL4, 0x075000d0, 0 },
	{ "smmlsr", A32_MUL4, 0x075000f0, 0 },
	{ "sdiv", A32_MUL3, 0x0710f010, 0 },
	{ "udiv", A32_MUL3, 0x0730f010, 0 },
	{ "usad8", A32_MUL3, 0x0780f010, 0 },
	{ "usada8", A32_MUL4, 0x07800010, 0 },
	// saturating and parallel arithmetic
	{ "qadd", A32_QADD, 0x01000050, 0 },
	{ "qsub", A32_QADD, 0x01200050, 0 },
	{ "qdadd", A32_QADD, 0x01400050, 0 },
	{ "qdsub", A32_QADD, 0x01600050, 0 },
	{ "sadd16", A32_RRR, 0x06100f10, 0 },
	{ "sasx", A32_RRR, 0x06100f30, 0 },
	{ "ssax", A32_RRR, 0x06100f50, 0 },
	{ "ssub16", A32_RRR, 0x06100f70, 0 },
	{ "sadd8", A32_RRR, 0x06100f90, 0 },
	{ "ssub8", A32_RRR, 0x06100ff0, 0 },
	{ "qadd16", A32_RRR, 0x06200f10, 0 },
	{ "qasx", A32_RRR, 0x06200f30, 0 },
	{ "qsax", A32_RRR, 0x06200f50, 0 },
	{ "qsub16", A32_RRR, 0x06200f70, 0 },
	{ "qadd8", A32_RRR, 0x06200f90, 0 },
	{ "qsub8", A32_RRR, 0x06200ff0, 0 },
	{ "shadd16", A32_RRR, 0x06300f10, 0 },
	{ "shasx", A32_RRR, 0x06300f30, 0 },
	{ "shsax", A32_RRR, 0x06300f50, 0 },
	{ "shsub16", A32_RRR, 0x06300f70, 0 },
	{ "shadd8", A32_RRR, 0x06300f90, 0 },
	{ "shsub8", A32_RRR, 0x06300ff0, 0 },
	{ "uadd16", A32_RRR, 0x06500f10, 0 },
	{ "uasx", A32_RRR, 0x06500f30, 0 },
	{ "usax", A32_RRR, 0x06500f50, 0 },
	{ "usub16", A32_RRR, 0x06500f70, 0 },
	{ "uadd8", A32_RRR, 0x06500f90, 0 },
	{ "usub8", A32_RRR, 0x06500ff0, 0 },
	{ "uqadd16", A32_RRR, 0x06600f10, 0 },
	{ "uqasx", A32_RRR, 0x06600f30, 0 },
	{ "uqsax", A32_RRR, 0x06600f50, 0 },
	{ "uqsub16", A32_RRR, 0x06600f70, 0 },
	{ "uqadd8", A32_RRR, 0x06600f90, 0 },
	{ "uqsub8", A32_RRR, 0x06600ff0, 0 },
	{ "uhadd16", A32_RRR, 0x06700f10, 0 },
	{ "uhasx", A32_RRR, 0x06700f30, 0 },
	{ "uhsax", A32_RRR, 0x06700f50, 0 },
	{ "uhsub16", A32_RRR, 0x06700f70, 0 },
	{ "uhadd8", A32_RRR, 0x06700f90, 0 },
	{ "uhsub8", A32_RRR, 0x06700ff0, 0 },
	{ "sel", A32_RRR, 0x06800fb0, 0 },
	// bit and byte manipulation
	{ "clz", A32_RR, 0x016f0f10, 0 },
	{ "rev", A32_RR, 0x06bf0f30, 0 },
	{ "rev16", A32_RR, 0x06bf0fb0, 0 },
	{ "rbit", A32_RR, 0x06ff0f30, 0 },
	{ "revsh", A32_RR, 0x06ff0fb0, 0 },
	{ "sxtb16", A32_EXT, 0x068f0070, 0 },
	{ "sxtb", A32_EXT, 0x06af0070, 0 },
	{ "sxth", A32_EXT, 0x06bf0070, 0 },
	{ "uxtb16", A32_EXT, 0x06cf0070, 0 },
	{ "uxtb", A32_EXT, 0x06ef0070, 0 },
	{ "uxth", A32_EXT, 0x06ff0070, 0 },
	{ "sxtab16", A32_EXTA, 0x06800070, 0 },
	{ "sxtab", A32_EXTA, 0x06a00070, 0 },
	{ "sxtah", A32_EXTA, 0x06b00070, 0 },
	{ "uxtab16", A32_EXTA, 0x06c00070, 0 },
	{ "uxtab", A32_EXTA, 0x06e00070, 0 },
	{ "uxtah", A32_EXTA, 0x06f00070, 0 },
	{ "pkhbt", A32_PKH, 0x06800010, 0 },
	{ "pkhtb", A32_PKH, 0x06800050, 0 },
	{ "ssat", A32_SAT, 0x06a00010, 0 },
	{ "usat", A32_SAT, 0x06e00010, 0 },
	{ "ssat16", A32_SAT16, 0x06a00f30, 0 },
	{ "usat16", A32_SAT16, 0x06e00f30, 0 },
	{ "sbfx", A32_BFX, 0x07a00050, 0 },
	{ "ubfx", A32_BFX, 0x07e00050, 0 },
	{ "bfc", A32_BFC, 0x07c0001f, 0 },
	{ "bfi", A32_BFI, 0x07c00010, 0 },
	// branches
	{ "b", A32_B, 0x0a000000, 0 },
	{ "bl", A32_B, 0x0b000000, 0 },
	{ "blx", A32_BLX, 0x012fff30, 0 },
	{ "bx", A32_BX, 0x012fff10, 0 },
	{ "bxj", A32_BX, 0x012fff20, 0 },
	// loads and stores
	{ "ldr", A32_MEM, 0x04100000, 0 },
	{ "str", A32_MEM, 0x04000000, 0 },
	{ "ldrb", A32_MEM, 0x04500000, 0 },
	{ "strb", A32_MEM, 0x04400000, 0 },
	{ "ldrt", A32_MEMT, 0x04300000, 0 },
	{ "strt", A32_MEMT, 0x04200000, 0 },
	{ "ldrbt", A32_MEMT, 0x04700000, 0 },
	{ "strbt", A32_MEMT, 0x04600000, 0 },
	{ "ldrh", A32_MEMH, 0x001000b0, 0 },
	{ "strh", A32_MEMH, 0x000000b0, 0 },
	{ "ldrsb", A32_MEMH, 0x001000d0, 0 },
	{ "ldrsh", A32_MEMH, 0x001000f0, 0 },
	{ "ldrht", A32_MEMHT, 0x003000b0, 0 },
	{ "strht", A32_MEMHT, 0x002000b0, 0 },
	{ "ldrsbt", A32_MEMHT, 0x003000d0, 0 },
	{ "ldrsht", A32_MEMHT, 0x003000f0, 0 },
	{ "ldrd", A32_MEMD, 0x000000d0, 0 },
	{ "strd", A32_MEMD, 0x000000f0, 0 },
	{ "ldrex", A32_LDREX, 0x01900f9f, 0 },
	{ "ldrexb", A32_LDREX, 0x01d00f9f, 0 },
	{ "ldrexh", A32_LDREX, 0x01f00f9f, 0 },
	{ "ldrexd", A32_LDREXD, 0x01b00f9f, 0 },
	{ "strex", A32_STREX, 0x01800f90, 0 },
	{ "strexb", A32_STREX, 0x01c00f90, 0 },
	{ "strexh", A32_STREX, 0x01e00f90, 0 },
	{ "strexd", A32_STREXD, 0x01a00f90, 0 },
	{ "swp", A32_SWP, 0x01000090, 0 },
	{ "swpb", A32_SWP, 0x01400090, 0 },
	{ "ldm", A32_LDM, 0x08900000, 0 },
	{ "ldmia", A32_LDM, 0x08900000, 0 },
	{ "ldmfd", A32_LDM, 0x08900000, 0 },
	{ "ldmib", A32_LDM, 0x09900000, 0 },
	{ "ldmed", A32_LDM, 0x09900000, 0 },
	{ "ldmda", A32_LDM, 0x08100000, 0 },
	{ "ldmfa", A32_LDM, 0x08100000, 0 },
	{ "ldmdb", A32_LDM, 0x09100000, 0 },
	{ "ldmea", A32_LDM, 0x09100000, 0 },
	{ "stm", A32_LDM, 0x08800000, 0 },
	{ "stmia", A32_LDM, 0x08800000, 0 },
	{ "stmea", A32_LDM, 0x08800000, 0 },
	{ "stmib", A32_LDM, 0x09800000, 0 },
	{ "stmfa", A32_LDM, 0x09800000, 0 },
	{ "stmda", A32_LDM, 0x08000000, 0 },
	{ "stmed", A32_LDM, 0x08000000, 0 },
	{ "stmdb", A32_LDM, 0x09000000, 0 },
	{ "stmfd", A32_LDM, 0x09000000, 0 },
	{ "push", A32_PUSH, 0x092d0000, 0 },
	{ "pop", A32_POP, 0x08bd0000, 0 },
	{ "rfe", A32_RFE, 0xf8900a00, F_UNCOND },
	{ "rfeia", A32_RFE, 0xf8900a00, F_UNCOND },
	{ "rfeib", A32_RFE, 0xf9900a00, F_UNCOND },
	{ "rfeda", A32_RFE, 0xf8100a00, F_UNCOND },
	{ "rfedb", A32_RFE, 0xf9100a00, F_UNCOND },
	{ "srs", A32_SRS, 0xf8cd0500, F_UNCOND },
	{ "srsia", A32_SRS, 0xf8cd0500, F_UNCOND },
	{ "srsib", A32_SRS, 0xf9cd0500, F_UNCOND },
	{ "srsda", A32_SRS, 0xf84d0500, F_UNCOND },
	{ "srsdb", A32_SRS, 0xf94d0500, F_UNCOND },
	{ "pld", A32_PLD, 0xf550f000, F_UNCOND },
	{ "pldw", A32_PLD, 0xf510f000, F_UNCOND },
	{ "pli", A32_PLD, 0xf450f000, F_UNCOND },
	// exceptions, hints and system
	{ "svc", A32_SVC, 0x0f000000, 0 },
	{ "swi", A32_SVC, 0x0f000000, 0 },
	{ "bkpt", A32_IMM16, 0xe1200070, F_AL },
	{ "udf", A32_IMM16, 0xe7f000f0, F_AL },
	{ "hvc", A32_IMM16, 0xe1400070, F_AL },
	{ "hlt", A32_IMM16, 0xe1000070, F_AL },
	{ "smc", A32_SMC, 0x01600070, 0 },
	{ "nop", A32_NOARG, 0x0320f000, 0 },
	{ "yield", A32_NOARG, 0x0320f001, 0 },
	{ "wfe", A32_NOARG, 0x0320f002, 0 },
	{ "wfi", A32_NOARG, 0x0320f003, 0 },
	{ "sev", A32_NOARG, 0x0320f004, 0 },
	{ "sevl", A32_NOARG, 0x0320f005, 0 },
	{ "dbg", A32_DBG, 0x0320f0f0, 0 },
	{ "clrex", A32_NOARG, 0xf57ff01f, F_UNCOND },
	{ "dsb", A32_BARRIER, 0xf57ff040, F_UNCOND },
	{ "dmb", A32_BARRIER, 0xf57ff050, F_UNCOND },
	{ "isb", A32_BARRIER, 0xf57ff060, F_UNCOND },
	{ "cps", A32_CPS, 0xf1020000, F_UNCOND },
	{ "cpsie", A32_CPSI, 0xf1080000, F_UNCOND },
	{ "cpsid", A32_CPSI, 0xf10c0000, F_UNCOND },
	{ "setend", A32_SETEND, 0xf1010000, F_UNCOND },
	{ "mrs", A32_MRS, 0x010f0000, 0 },
	{ "msr", A32_MSR, 0x0120f000, 0 },
	// coprocessors
	{ "mcr", A32_MRC, 0x0e000010, 0 },
	{ "mrc", A32_MRC, 0x0e100010, 0 },
	{ "mcr2", A32_MRC, 0xfe000010, F_UNCOND },
	{ "mrc2", A32_MRC, 0xfe100010, F_UNCOND },
	{ "mcrr", A32_MCRR, 0x0c400000, 0 },
	{ "mrrc", A32_MCRR, 0x0c500000, 0 },
	{ "mcrr2", A32_MCRR, 0xfc400000, F_UNCOND },
	{ "mrrc2", A32_MCRR, 0xfc500000, F_UNCOND },
	{ "cdp", A32_CDP, 0x0e000000, 0 },
	{ "cdp2", A32_CDP, 0xfe000000, F_UNCOND },
};

typedef struct A32VOp A32VOp;

typedef struct {
	char type; ///< 'i', 's', 'u', 'f', 'p', 'x' when untyped (i.e. `.8`) or 0 when missing
	ut32 size; ///< the size of the elements in bits
} A32Dt;

typedef struct {
	const A32Op *op;
	const A32VOp *vop; ///< the VFP or NEON operation
	A32Dt dt[2]; ///< the datatypes of VFP and NEON instructions (i.e. `.f32`)
	int ndt; ///< the number of datatypes
	ut32 code; ///< the encoding being built
	int cond; ///< the condition, A32_COND_AL when the mnemonic has none
	ut64 pc; ///< the address of the instruction
	char *argv[A32_MAX_ARGS]; ///< the operands
	int argc; ///< the number of operands
} A32Insn;

typedef struct {
	int rn; ///< the base register
	bool pre; ///< pre-indexed (P bit)
	bool wback; ///< writes the address back (W bit; always for post-indexed)
	bool up; ///< adds the offset (U bit)
	bool reg; ///< the offset is a register
	bool offset; ///< an offset was given
	int rm; ///< the offset register
	ut32 shift; ///< bits 11:5 of the shifted register offset
	ut32 imm; ///< the immediate offset, without sign
} A32Mem;

/**
 * \brief Returns the number of the condition named \p s (i.e. 0 for `eq`), or -1.
 */
static int a32_cond(RZ_NONNULL const char *s) {
	static const char *conds[] = {
		"eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
		"hi", "ls", "ge", "lt", "gt", "le", "al"
	};
	for (int i = 0; i < RZ_ARRAY_SIZE(conds); i++) {
		if (!strcmp(s, conds[i])) {
			return i;
		}
	}
	if (!strcmp(s, "hs")) {
		return 2;
	} else if (!strcmp(s, "lo")) {
		return 3;
	}
	return -1;
}

/**
 * \brief Returns the number of the general purpose register named \p s, or -1.
 */
static int a32_reg(RZ_NULLABLE const char *s) {
	static const char *aliases[] = { "sb", "sl", "fp", "ip", "sp", "lr", "pc" };
	if (!s) {
		return -1;
	}
	if (s[0] == 'r' && isdigit((ut8)s[1])) {
		char *end = NULL;
		long r = strtol(s + 1, &end, 10);
		return !*end && r < 16 ? (int)r : -1;
	}
	for (int i = 0; i < RZ_ARRAY_SIZE(aliases); i++) {
		if (!strcmp(s, aliases[i])) {
			return 9 + i;
		}
	}
	return -1;
}

/**
 * \brief Parses the 32 bit integer \p s, with an optional sign.
 *
 * \param s   The number, i.e. `-0x10` or `42`
 * \param out Where to store the value
 * \return false when \p s is not a number or does not fit in 32 bits.
 */
static bool a32_num(RZ_NULLABLE const char *s, RZ_NONNULL RZ_OUT st64 *out) {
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
	ut64 value = strtoull(s, &end, 0);
	if (*end || value > UT32_MAX) {
		return false;
	}
	*out = neg ? -(st64)value : (st64)value;
	return true;
}

/**
 * \brief Parses the number \p s and checks that it is between \p min and \p max.
 */
static bool a32_num_range(RZ_NULLABLE const char *s, st64 min, st64 max, RZ_NONNULL RZ_OUT ut32 *out) {
	st64 value;
	if (!a32_num(s, &value) || value < min || value > max) {
		return false;
	}
	*out = (ut32)value;
	return true;
}

/**
 * \brief Encodes \p value as a modified immediate (8 bits rotated right by an even amount).
 *
 * \param value The value
 * \param enc   Where to store bits 11:0 of the encoding
 * \return false when the value cannot be encoded.
 */
static bool a32_modimm(ut32 value, RZ_NONNULL RZ_OUT ut32 *enc) {
	for (ut32 rot = 0; rot < 16; rot++) {
		ut32 imm8 = rot ? (value << (2 * rot)) | (value >> (32 - 2 * rot)) : value;
		if (imm8 <= 0xff) {
			*enc = rot << 8 | imm8;
			return true;
		}
	}
	return false;
}

/**
 * \brief Splits \p s at the commas outside of brackets and braces.
 *
 * \param s    The operands, changed in place
 * \param argv Where to store the operands, trimmed
 * \return The number of operands, or -1 when there are too many or one is empty.
 */
static int a32_split(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT char **argv) {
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
			if (argc == A32_MAX_ARGS) {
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
 * \brief Encodes the shift \p s (i.e. `lsl 2`, `asr r3` or `rrx`) of a register operand.
 *
 * \param s         The shift
 * \param allow_reg Accept shifts by a register
 * \param enc       Where to store bits 11:4 of the encoding
 * \return false when \p s is not a valid shift.
 */
static bool a32_shift(RZ_NONNULL const char *s, bool allow_reg, RZ_NONNULL RZ_OUT ut32 *enc) {
	static const char *types[] = { "lsl", "lsr", "asr", "ror" };
	if (!strcmp(s, "rrx")) {
		*enc = 3 << 5;
		return true;
	}
	for (ut32 type = 0; type < RZ_ARRAY_SIZE(types); type++) {
		if (strncmp(s, types[type], 3) || !IS_WHITECHAR(s[3])) {
			continue;
		}
		const char *amount = rz_str_trim_head_ro(s + 3);
		int rs = a32_reg(amount);
		if (rs >= 0) {
			*enc = (ut32)rs << 8 | type << 5 | 1 << 4;
			return allow_reg;
		}
		ut32 n;
		st64 min = type == 0 ? 0 : 1, max = type == 0 || type == 3 ? 31 : 32;
		if (!a32_num_range(amount, min, max, &n)) {
			return false;
		}
		*enc = (n & 0x1f) << 7 | type << 5;
		return true;
	}
	return false;
}

/**
 * \brief Encodes an immediate data-processing operand, as an immediate of the
 * complementary operation when needed (i.e. `add r0, r0, -1` is `sub r0, r0, 1`), like GNU as.
 *
 * \param code  The encoding, the operation is replaced when needed
 * \param value The immediate value
 * \return false when the value cannot be encoded.
 */
static bool a32_dp_immediate(RZ_NONNULL RZ_INOUT ut32 *code, ut32 value) {
	ut32 enc;
	if (a32_modimm(value, &enc)) {
		*code |= A32_BIT_I | enc;
		return true;
	}
	ut32 opcode = (*code >> 21) & 0xf, other, alt;
	switch (opcode) {
	case 0x0: // and, bic
	case 0xe:
		alt = opcode ^ 0xe;
		other = ~value;
		break;
	case 0x2: // sub, add
	case 0x4:
		alt = opcode ^ 0x6;
		other = -value;
		break;
	case 0x5: // adc, sbc
	case 0x6:
		alt = opcode ^ 0x3;
		other = ~value;
		break;
	case 0xa: // cmp, cmn
	case 0xb:
		alt = opcode ^ 0x1;
		other = -value;
		break;
	case 0xd: // mov, mvn
	case 0xf:
		alt = opcode ^ 0x2;
		other = ~value;
		break;
	default:
		return false;
	}
	if (!a32_modimm(other, &enc)) {
		return false;
	}
	*code = (*code & ~(0xfu << 21)) | alt << 21 | A32_BIT_I | enc;
	return true;
}

/**
 * \brief Encodes the flexible second operand of a data-processing instruction:
 * `Rm`, `Rm, shift`, `\#imm` or `\#imm8, \#rotation`.
 *
 * \param in    The instruction, the operand is added to in->code
 * \param first The index of the first argument of the operand
 * \return false when the operand is not valid.
 */
static bool a32_operand2(RZ_NONNULL A32Insn *in, int first) {
	int count = in->argc - first;
	if (count < 1 || count > 2) {
		return false;
	}
	int rm = a32_reg(in->argv[first]);
	if (rm >= 0) {
		ut32 shift = 0;
		if (count == 2 && !a32_shift(in->argv[first + 1], true, &shift)) {
			return false;
		}
		in->code |= shift | (ut32)rm;
		return true;
	}
	st64 value;
	if (!a32_num(in->argv[first], &value)) {
		return false;
	}
	if (count == 1) {
		return a32_dp_immediate(&in->code, (ut32)value);
	}
	// explicit rotation, as printed when the encoding is not the canonical one
	ut32 rot;
	if (value < 0 || value > 0xff || !a32_num_range(in->argv[first + 1], 0, 30, &rot) || rot & 1) {
		return false;
	}
	in->code |= A32_BIT_I | rot << 7 | (ut32)value;
	return true;
}

/**
 * \brief Parses the offset of an address: `±imm`, or `±Rm` with an optional shift.
 *
 * \param argv  The arguments of the offset
 * \param argc  The number of arguments
 * \param shift Accept shifted registers
 * \param m     The address
 * \return false when the offset is not valid.
 */
static bool a32_mem_offset(RZ_NONNULL char **argv, int argc, bool shift, RZ_NONNULL A32Mem *m) {
	const char *s = argv[0];
	const char *reg = *s == '-' || *s == '+' ? s + 1 : s;
	m->offset = true;
	m->rm = a32_reg(reg);
	if (m->rm >= 0) {
		m->reg = true;
		m->up = *s != '-';
		if (argc == 2) {
			return shift && a32_shift(argv[1], false, &m->shift);
		}
		return argc == 1;
	}
	st64 value;
	if (argc != 1 || !a32_num(s, &value)) {
		return false;
	}
	m->up = *s != '-';
	m->imm = (ut32)(value < 0 ? -value : value);
	return true;
}

/**
 * \brief Parses the address of a load or store: `[Rn]`, `[Rn, offset]`,
 * `[Rn, offset]!`, `[Rn], offset` or a target address, relative to pc.
 *
 * \param in    The instruction
 * \param first The index of the first argument of the address
 * \param shift Accept shifted register offsets
 * \param m     Where to store the address
 * \return false when the address is not valid.
 */
static bool a32_mem(RZ_NONNULL A32Insn *in, int first, bool shift, RZ_NONNULL RZ_OUT A32Mem *m) {
	memset(m, 0, sizeof(*m));
	m->up = true;
	m->pre = true;
	if (first >= in->argc) {
		return false;
	}
	char *s = in->argv[first];
	int post = in->argc - first - 1;
	if (*s != '[') {
		st64 target;
		if (post || !a32_num(s, &target)) {
			return false;
		}
		st64 disp = (st32)((ut32)target - (ut32)(in->pc + 8));
		m->rn = 15;
		m->offset = true;
		m->up = disp >= 0;
		m->imm = (ut32)(disp < 0 ? -disp : disp);
		return true;
	}
	size_t len = strlen(s);
	if (s[len - 1] == '!') {
		m->wback = true;
		s[--len] = '\0';
		rz_str_trim_tail(s);
		len = strlen(s);
	}
	if (len < 3 || s[len - 1] != ']') {
		return false;
	}
	s[len - 1] = '\0';
	char *argv[A32_MAX_ARGS];
	int argc = a32_split(s + 1, argv);
	if (argc < 1 || argc > 3 || (m->rn = a32_reg(argv[0])) < 0) {
		return false;
	}
	if (argc > 1) {
		return !post && a32_mem_offset(argv + 1, argc - 1, shift, m);
	}
	if (post) {
		if (m->wback) {
			return false;
		}
		m->pre = false;
		return a32_mem_offset(in->argv + first + 1, post, shift, m);
	}
	return true;
}

/**
 * \brief Parses the register list \p s (i.e. `{r0, r4-r7}`).
 *
 * \param s    The list, changed in place
 * \param user Where to store whether the list ends with `^`; NULL when not accepted
 * \return The mask of the registers, or 0 when the list is not valid.
 */
static ut32 a32_reglist(RZ_NONNULL char *s, RZ_NULLABLE RZ_OUT bool *user) {
	size_t len = strlen(s);
	if (len && s[len - 1] == '^') {
		if (!user) {
			return 0;
		}
		*user = true;
		s[--len] = '\0';
		rz_str_trim_tail(s);
		len = strlen(s);
	}
	if (len < 3 || s[0] != '{' || s[len - 1] != '}') {
		return 0;
	}
	s[len - 1] = '\0';
	char *argv[A32_MAX_ARGS * 2];
	int argc = 0;
	for (char *p = s + 1; p;) {
		char *comma = strchr(p, ',');
		if (comma) {
			*comma = '\0';
		}
		if (argc == RZ_ARRAY_SIZE(argv)) {
			return 0;
		}
		argv[argc] = (char *)rz_str_trim_head_ro(p);
		rz_str_trim_tail(argv[argc++]);
		p = comma ? comma + 1 : NULL;
	}
	ut32 mask = 0;
	for (int i = 0; i < argc; i++) {
		char *dash = strchr(argv[i], '-');
		if (dash) {
			*dash = '\0';
			rz_str_trim_tail(argv[i]);
		}
		int lo = a32_reg(argv[i]);
		int hi = dash ? a32_reg(rz_str_trim_head_ro(dash + 1)) : lo;
		if (lo < 0 || hi < lo) {
			return 0;
		}
		for (int r = lo; r <= hi; r++) {
			mask |= 1u << r;
		}
	}
	return mask;
}

/**
 * \brief Parses a register followed by an optional `!` (i.e. `r0!`).
 *
 * \param s     The operand, changed in place
 * \param wback Where to store whether the operand ends with `!`
 * \return The register, or -1.
 */
static int a32_reg_wback(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT bool *wback) {
	size_t len = strlen(s);
	*wback = len && s[len - 1] == '!';
	if (*wback) {
		s[len - 1] = '\0';
		rz_str_trim_tail(s);
	}
	return a32_reg(s);
}

/**
 * \brief Parses the coprocessor \p s (`p0` to `p15`), or the coprocessor register (`c0` to `c15`).
 *
 * \return The number, or -1.
 */
static int a32_coproc(RZ_NULLABLE const char *s, char prefix) {
	ut32 n;
	if (!s || *s != prefix || !a32_num_range(s + 1, 0, 15, &n) || !isdigit((ut8)s[1])) {
		return -1;
	}
	return (int)n;
}

/**
 * \brief Reads the registers of \p in at the positions listed in \p args and
 * stores them at the bit positions listed in \p shifts.
 *
 * \param in     The instruction
 * \param count  The number of registers
 * \param shifts The bit position of each register in the encoding
 * \return false when a register is not valid.
 */
static bool a32_regs(RZ_NONNULL A32Insn *in, int count, RZ_NONNULL const int *shifts) {
	if (in->argc != count) {
		return false;
	}
	for (int i = 0; i < count; i++) {
		int r = a32_reg(in->argv[i]);
		if (r < 0) {
			return false;
		}
		in->code |= (ut32)r << shifts[i];
	}
	return true;
}

/**
 * \brief Encodes the branch to \p target_s of \p in (b, bl or blx).
 *
 * \param in       The instruction
 * \param target_s The target address
 * \param exchange The target is Thumb code (blx): the offset can be a multiple of 2
 * \return false when the target is not valid or is out of range.
 */
static bool a32_branch(RZ_NONNULL A32Insn *in, RZ_NONNULL const char *target_s, bool exchange) {
	st64 target;
	if (!a32_num(target_s, &target)) {
		return false;
	}
	if (exchange) {
		target &= ~1ll;
	}
	// the address space is 32 bits wide: the offset wraps around it
	st64 offset = (st32)((ut32)target - (ut32)(in->pc + 8));
	if (offset & (exchange ? 1 : 3)) {
		RZ_LOG_ERROR("assembler: arm: the branch target 0x%" PFMT64x " is not aligned\n", (ut64)target);
		return false;
	}
	if (offset < -(1ll << 25) || offset >= (1ll << 25)) {
		RZ_LOG_ERROR("assembler: arm: the branch target 0x%" PFMT64x " is out of range\n", (ut64)target);
		return false;
	}
	in->code |= ((ut32)(offset >> 2) & 0xffffff) | (exchange ? ((ut32)offset & 2) << 23 : 0);
	return true;
}

/**
 * \brief Encodes the operands of a load or store with a 12 bit offset or a shifted register.
 *
 * \param in          The instruction
 * \param translation ldrt and the other unprivileged loads and stores: only post-indexed
 * \return false when the operands are not valid.
 */
static bool a32_encode_mem(RZ_NONNULL A32Insn *in, bool translation) {
	A32Mem m;
	int rt = a32_reg(in->argv[0]);
	if (in->argc < 2 || rt < 0 || !a32_mem(in, 1, true, &m)) {
		return false;
	}
	if (translation) {
		if (m.pre && (m.offset || m.wback)) {
			return false;
		}
		m.pre = false;
	}
	in->code |= (ut32)rt << 12 | (ut32)m.rn << 16 | (m.up ? A32_BIT_U : 0) |
		(m.pre ? A32_BIT_P : 0) | (m.wback ? A32_BIT_W : 0);
	if (m.reg) {
		in->code |= A32_BIT_I | m.shift | (ut32)m.rm;
	} else if (m.imm > 0xfff) {
		return false;
	} else {
		in->code |= m.imm;
	}
	return true;
}

/**
 * \brief Encodes the operands of a halfword or doubleword load or store
 * (8 bit offset or register, without shift).
 *
 * \param in          The instruction
 * \param first       The index of the address
 * \param translation ldrht and the other unprivileged loads and stores: only post-indexed
 * \return false when the operands are not valid.
 */
static bool a32_encode_memh(RZ_NONNULL A32Insn *in, int first, bool translation) {
	A32Mem m;
	if (!a32_mem(in, first, false, &m)) {
		return false;
	}
	if (translation) {
		if (m.pre && (m.offset || m.wback)) {
			return false;
		}
		m.pre = false;
	}
	in->code |= (ut32)m.rn << 16 | (m.up ? A32_BIT_U : 0) | (m.pre ? A32_BIT_P : 0) | (m.wback ? A32_BIT_W : 0);
	if (m.reg) {
		in->code |= (ut32)m.rm;
	} else if (m.imm > 0xff) {
		return false;
	} else {
		in->code |= A32_BIT_IH | (m.imm & 0xf0) << 4 | (m.imm & 0xf);
	}
	return true;
}

/**
 * \brief Encodes the bits of the special register \p s of msr (i.e. `cpsr_fc` or `apsr_nzcvq`).
 *
 * \param s   The register and its fields
 * \param enc Where to store the R bit and the mask
 * \return false when \p s is not valid.
 */
static bool a32_msr_fields(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT ut32 *enc) {
	if (!strcmp(s, "apsr_nzcvq")) {
		*enc = 0x8 << 16;
		return true;
	} else if (!strcmp(s, "apsr_g")) {
		*enc = 0x4 << 16;
		return true;
	} else if (!strcmp(s, "apsr_nzcvqg")) {
		*enc = 0xc << 16;
		return true;
	}
	bool spsr = rz_str_startswith(s, "spsr");
	if (!spsr && !rz_str_startswith(s, "cpsr")) {
		return false;
	}
	ut32 mask = 0;
	s += 4;
	if (!*s) {
		mask = 0x9; // cpsr is cpsr_fc
	} else if (*s++ == '_') {
		for (; *s; s++) {
			const char *fields = "cxsf";
			const char *field = strchr(fields, *s);
			if (!field || mask & (1u << (field - fields))) {
				return false;
			}
			mask |= 1u << (field - fields);
		}
	}
	if (!mask) {
		return false;
	}
	*enc = (spsr ? 1u << 22 : 0) | mask << 16;
	return true;
}

/**
 * \brief Encodes the operands of \p in, after the condition and the `s` suffix.
 *
 * \return false when the operands are not valid for the operation.
 */
static bool a32_encode(RZ_NONNULL A32Insn *in) {
	ut32 n, m;
	int rd, rn, rm;
	bool wback;
	A32Mem mem;
	char **argv = in->argv;
	const int argc = in->argc;

	switch (in->op->kind) {
	case A32_DP:
		rd = a32_reg(argv[0]);
		rn = argc == 2 ? rd : a32_reg(argv[1]);
		if (rd < 0 || rn < 0) {
			return false;
		}
		in->code |= (ut32)rn << 16 | (ut32)rd << 12;
		return a32_operand2(in, argc == 2 ? 1 : 2);
	case A32_DP_TEST:
		rn = a32_reg(argv[0]);
		if (rn < 0) {
			return false;
		}
		in->code |= (ut32)rn << 16;
		return a32_operand2(in, 1);
	case A32_DP_MOV:
		rd = a32_reg(argv[0]);
		if (rd < 0) {
			return false;
		}
		in->code |= (ut32)rd << 12;
		if (a32_operand2(in, 1)) {
			return true;
		}
		// mov of a 16 bit value is movw, like GNU as
		if (argc == 2 && in->op->code == 0x01a00000 && !(in->code & A32_BIT_S) && a32_num_range(argv[1], 0, 0xffff, &n)) {
			in->code = (in->code & 0xf0000000) | 0x03000000 | (n & 0xf000) << 4 | (ut32)rd << 12 | (n & 0xfff);
			return true;
		}
		return false;
	case A32_SHIFT:
		if (argc < 2 || argc > 3) {
			return false;
		}
		rd = a32_reg(argv[0]);
		rm = argc == 2 ? rd : a32_reg(argv[1]);
		if (rd < 0 || rm < 0) {
			return false;
		}
		in->code |= (ut32)rd << 12 | (ut32)rm;
		rn = a32_reg(argv[argc - 1]);
		if (rn >= 0) {
			in->code |= (ut32)rn << 8 | 1 << 4;
			return true;
		} else {
			ut32 type = (in->code >> 5) & 3;
			st64 min = type == 0 ? 0 : 1, max = type == 0 || type == 3 ? 31 : 32;
			if (!a32_num_range(argv[argc - 1], min, max, &n)) {
				return false;
			}
			in->code |= (n & 0x1f) << 7;
			return true;
		}
	case A32_RRX:
	case A32_RR:
		return a32_regs(in, 2, (const int[]){ 12, 0 });
	case A32_NEG:
		return a32_regs(in, 2, (const int[]){ 12, 16 });
	case A32_ADR: {
		st64 target;
		rd = a32_reg(argv[0]);
		if (argc != 2 || rd < 0 || !a32_num(argv[1], &target)) {
			return false;
		}
		st64 offset = (st32)((ut32)target - (ut32)(in->pc + 8));
		// add Rd, pc, #offset or sub Rd, pc, #-offset
		ut32 enc;
		if (!a32_modimm((ut32)(offset < 0 ? -offset : offset), &enc)) {
			return false;
		}
		in->code |= (offset < 0 ? 0x00400000 : 0x00800000) | (ut32)rd << 12 | A32_BIT_I | enc;
		return true;
	}
	case A32_MOVW:
		rd = a32_reg(argv[0]);
		if (argc != 2 || rd < 0 || !a32_num_range(argv[1], 0, 0xffff, &n)) {
			return false;
		}
		in->code |= (n & 0xf000) << 4 | (ut32)rd << 12 | (n & 0xfff);
		return true;
	case A32_MUL3:
		if (argc == 2) {
			// mul Rd, Rm is mul Rd, Rd, Rm
			argv[2] = argv[1];
			argv[1] = argv[0];
			in->argc = 3;
		}
		return a32_regs(in, 3, (const int[]){ 16, 0, 8 });
	case A32_MUL4:
		return a32_regs(in, 4, (const int[]){ 16, 0, 8, 12 });
	case A32_MULL:
		return a32_regs(in, 4, (const int[]){ 12, 16, 0, 8 });
	case A32_RRR:
		if (argc == 2) {
			argv[2] = argv[1];
			argv[1] = argv[0];
			in->argc = 3;
		}
		return a32_regs(in, 3, (const int[]){ 12, 16, 0 });
	case A32_QADD:
		return a32_regs(in, 3, (const int[]){ 12, 0, 16 });
	case A32_EXT:
	case A32_EXTA: {
		int count = in->op->kind == A32_EXT ? 2 : 3;
		if (argc == count + 1) {
			if (!rz_str_startswith(argv[count], "ror") || !IS_WHITECHAR(argv[count][3]) ||
				!a32_num_range(rz_str_trim_head_ro(argv[count] + 3), 0, 24, &n) || n & 7) {
				return false;
			}
			in->code |= (n / 8) << 10;
			in->argc = count;
		}
		return a32_regs(in, count, count == 2 ? (const int[]){ 12, 0 } : (const int[]){ 12, 16, 0 });
	}
	case A32_PKH: {
		bool tb = in->code & 0x40;
		n = 0;
		if (argc == 4) {
			if (!a32_shift(argv[3], false, &n) || ((n >> 5) & 3) != (tb ? 2 : 0)) {
				return false;
			}
			in->argc = 3;
		} else if (tb) {
			// pkhtb Rd, Rn, Rm is pkhbt Rd, Rm, Rn
			char *tmp = argv[1];
			argv[1] = argv[2];
			argv[2] = tmp;
			in->code &= ~0x40u;
		}
		in->code |= n & 0xf80;
		return a32_regs(in, 3, (const int[]){ 12, 16, 0 });
	}
	case A32_SAT: {
		bool sign = !(in->code & (1 << 22));
		rd = a32_reg(argv[0]);
		rn = a32_reg(argv[2]);
		if (argc < 3 || argc > 4 || rd < 0 || rn < 0 || !a32_num_range(argv[1], sign ? 1 : 0, sign ? 32 : 31, &n)) {
			return false;
		}
		in->code |= (sign ? n - 1 : n) << 16 | (ut32)rd << 12 | (ut32)rn;
		if (argc == 4) {
			if (!a32_shift(argv[3], false, &m) || (((m >> 5) & 3) != 0 && ((m >> 5) & 3) != 2)) {
				return false;
			}
			in->code |= (m & 0xf80) | ((m >> 5) & 2) << 5;
		}
		return true;
	}
	case A32_SAT16: {
		bool sign = !(in->code & (1 << 22));
		rd = a32_reg(argv[0]);
		rn = a32_reg(argv[2]);
		if (argc != 3 || rd < 0 || rn < 0 || !a32_num_range(argv[1], sign ? 1 : 0, sign ? 16 : 15, &n)) {
			return false;
		}
		in->code |= (sign ? n - 1 : n) << 16 | (ut32)rd << 12 | (ut32)rn;
		return true;
	}
	case A32_BFX:
	case A32_BFC:
	case A32_BFI: {
		int first = in->op->kind == A32_BFC ? 1 : 2;
		rd = a32_reg(argv[0]);
		rn = first == 2 ? a32_reg(argv[1]) : 0;
		if (argc != first + 2 || rd < 0 || rn < 0 || !a32_num_range(argv[first], 0, 31, &n) ||
			!a32_num_range(argv[first + 1], 1, 32 - n, &m)) {
			return false;
		}
		ut32 msb = in->op->kind == A32_BFX ? m - 1 : n + m - 1;
		in->code |= msb << 16 | (ut32)rd << 12 | n << 7 | (ut32)rn;
		return true;
	}
	case A32_B:
		return argc == 1 && a32_branch(in, argv[0], false);
	case A32_BLX:
		rm = a32_reg(argv[0]);
		if (argc != 1) {
			return false;
		} else if (rm >= 0) {
			in->code |= (ut32)rm;
			return true;
		} else if (in->cond != A32_COND_AL) {
			return false;
		}
		in->code = 0xfa000000;
		return a32_branch(in, argv[0], true);
	case A32_BX:
		if (argc != 1) {
			return false;
		}
		return a32_regs(in, 1, (const int[]){ 0 });
	case A32_MEM:
	case A32_MEMT:
		return a32_encode_mem(in, in->op->kind == A32_MEMT);
	case A32_MEMH:
	case A32_MEMHT:
		rd = a32_reg(argv[0]);
		if (rd < 0) {
			return false;
		}
		in->code |= (ut32)rd << 12;
		return a32_encode_memh(in, 1, in->op->kind == A32_MEMHT);
	case A32_MEMD:
		rd = a32_reg(argv[0]);
		if (argc < 2 || rd < 0 || rd & 1 || rd == 14) {
			return false;
		}
		if (argv[1][0] != '[' && a32_reg(argv[1]) >= 0) {
			if (a32_reg(argv[1]) != rd + 1) {
				return false;
			}
			in->code |= (ut32)rd << 12;
			return a32_encode_memh(in, 2, false);
		}
		in->code |= (ut32)rd << 12;
		return a32_encode_memh(in, 1, false);
	case A32_LDREX:
	case A32_LDREXD:
	case A32_STREX:
	case A32_STREXD:
	case A32_SWP: {
		int count = in->op->kind == A32_LDREX ? 1 : (in->op->kind == A32_STREXD ? 3 : 2);
		if (argc != count + 1 || !a32_mem(in, count, false, &mem) || !mem.pre || mem.wback || mem.reg || mem.imm) {
			return false;
		}
		in->code |= (ut32)mem.rn << 16;
		if (in->op->kind == A32_LDREXD || in->op->kind == A32_STREXD) {
			// the pair of registers is Rt, Rt + 1 and only Rt is encoded
			int pair = count - 2;
			rd = a32_reg(argv[pair]);
			if (rd < 0 || rd & 1 || rd == 14 || a32_reg(argv[pair + 1]) != rd + 1) {
				return false;
			}
			count--;
		}
		in->argc = count;
		return count == 1 ? a32_regs(in, 1, (const int[]){ 12 }) : a32_regs(in, 2, (const int[]){ 12, 0 });
	}
	case A32_LDM: {
		bool user = false;
		rn = argc == 2 ? a32_reg_wback(argv[0], &wback) : -1;
		if (rn < 0 || !(n = a32_reglist(argv[1], &user))) {
			return false;
		}
		in->code |= (ut32)rn << 16 | (wback ? A32_BIT_W : 0) | (user ? 1u << 22 : 0) | n;
		return true;
	}
	case A32_PUSH:
	case A32_POP:
		if (argc != 1 || !(n = a32_reglist(argv[0], NULL))) {
			return false;
		}
		if (!(n & (n - 1))) {
			// a single register is a str or ldr, like GNU as
			ut32 rt = 0;
			while (!(n & (1u << rt))) {
				rt++;
			}
			in->code = (in->code & 0xf0000000) | (in->op->kind == A32_PUSH ? 0x052d0004 : 0x049d0004) | rt << 12;
			return true;
		}
		in->code |= n;
		return true;
	case A32_RFE:
		rn = argc == 1 ? a32_reg_wback(argv[0], &wback) : -1;
		if (rn < 0) {
			return false;
		}
		in->code |= (ut32)rn << 16 | (wback ? A32_BIT_W : 0);
		return true;
	case A32_SRS:
		if (argc != 2 || a32_reg_wback(argv[0], &wback) != 13 || !a32_num_range(argv[1], 0, 31, &n)) {
			return false;
		}
		in->code |= (wback ? A32_BIT_W : 0) | n;
		return true;
	case A32_SVC:
		if (argc != 1 || !a32_num_range(argv[0], 0, 0xffffff, &n)) {
			return false;
		}
		in->code |= n;
		return true;
	case A32_IMM16:
		n = 0;
		if (argc > 1 || (argc == 1 && !a32_num_range(argv[0], 0, 0xffff, &n))) {
			return false;
		}
		in->code |= (n & 0xfff0) << 4 | (n & 0xf);
		return true;
	case A32_SMC:
		if (argc != 1 || !a32_num_range(argv[0], 0, 15, &n)) {
			return false;
		}
		in->code |= n;
		return true;
	case A32_NOARG:
		return !argc;
	case A32_DBG:
		if (argc != 1 || !a32_num_range(argv[0], 0, 15, &n)) {
			return false;
		}
		in->code |= n;
		return true;
	case A32_CPS:
		if (argc != 1 || !a32_num_range(argv[0], 0, 31, &n)) {
			return false;
		}
		in->code |= n;
		return true;
	case A32_CPSI:
		if (argc < 1 || argc > 2) {
			return false;
		}
		for (const char *f = argv[0]; *f; f++) {
			const char *flags = "fia";
			const char *flag = strchr(flags, *f);
			if (!flag || in->code & (1u << (6 + (flag - flags)))) {
				return false;
			}
			in->code |= 1u << (6 + (flag - flags));
		}
		if (argc == 2) {
			if (!a32_num_range(argv[1], 0, 31, &n)) {
				return false;
			}
			in->code |= 1u << 17 | n;
		}
		return true;
	case A32_SETEND:
		if (argc != 1 || (strcmp(argv[0], "be") && strcmp(argv[0], "le"))) {
			return false;
		}
		in->code |= argv[0][0] == 'b' ? 1u << 9 : 0;
		return true;
	case A32_BARRIER: {
		static const char *options[] = {
			NULL, "oshld", "oshst", "osh", NULL, "nshld", "nshst", "nsh",
			NULL, "ishld", "ishst", "ish", NULL, "ld", "st", "sy"
		};
		if (!argc) {
			in->code |= 0xf;
			return true;
		} else if (argc != 1) {
			return false;
		}
		for (ut32 i = 0; i < RZ_ARRAY_SIZE(options); i++) {
			if (options[i] && !strcmp(argv[0], options[i])) {
				in->code |= i;
				return true;
			}
		}
		if (!a32_num_range(argv[0], 0, 15, &n)) {
			return false;
		}
		in->code |= n;
		return true;
	}
	case A32_PLD:
		if (argc < 1 || argv[0][0] != '[' || !a32_mem(in, 0, true, &mem) || !mem.pre || mem.wback) {
			return false;
		}
		in->code |= (ut32)mem.rn << 16 | (mem.up ? A32_BIT_U : 0);
		if (mem.reg) {
			in->code |= A32_BIT_I | mem.shift | (ut32)mem.rm;
		} else if (mem.imm > 0xfff) {
			return false;
		} else {
			in->code |= mem.imm;
		}
		return true;
	case A32_MRS:
		rd = a32_reg(argv[0]);
		if (argc != 2 || rd < 0) {
			return false;
		}
		if (!strcmp(argv[1], "spsr")) {
			in->code |= 1u << 22;
		} else if (strcmp(argv[1], "apsr") && strcmp(argv[1], "cpsr")) {
			return false;
		}
		in->code |= (ut32)rd << 12;
		return true;
	case A32_MSR:
		if (argc != 2 || !a32_msr_fields(argv[0], &n)) {
			return false;
		}
		in->code |= n;
		rn = a32_reg(argv[1]);
		if (rn >= 0) {
			in->code |= (ut32)rn;
			return true;
		} else {
			st64 value;
			if (!a32_num(argv[1], &value) || !a32_modimm((ut32)value, &m)) {
				return false;
			}
			in->code |= 0x02000000 | m;
			return true;
		}
	case A32_MRC:
	case A32_CDP: {
		bool cdp = in->op->kind == A32_CDP;
		int cp = a32_coproc(argv[0], 'p');
		int r = cdp ? a32_coproc(argv[2], 'c') : a32_reg(argv[2]);
		int crn = a32_coproc(argv[3], 'c');
		int crm = a32_coproc(argv[4], 'c');
		ut32 opc2 = 0;
		if (argc < 5 || argc > 6 || cp < 0 || r < 0 || crn < 0 || crm < 0 ||
			!a32_num_range(argv[1], 0, cdp ? 15 : 7, &n) ||
			(argc == 6 && !a32_num_range(argv[5], 0, 7, &opc2))) {
			return false;
		}
		in->code |= n << (cdp ? 20 : 21) | (ut32)crn << 16 | (ut32)r << 12 | (ut32)cp << 8 | opc2 << 5 | (ut32)crm;
		return true;
	}
	case A32_MCRR: {
		int cp = a32_coproc(argv[0], 'p');
		int rt = a32_reg(argv[2]);
		int rt2 = a32_reg(argv[3]);
		int crm = a32_coproc(argv[4], 'c');
		if (argc != 5 || cp < 0 || rt < 0 || rt2 < 0 || crm < 0 || !a32_num_range(argv[1], 0, 15, &n)) {
			return false;
		}
		in->code |= (ut32)rt2 << 16 | (ut32)rt << 12 | (ut32)cp << 8 | n << 4 | (ut32)crm;
		return true;
	}
	}
	return false;
}

/*
 * VFP and Advanced SIMD (NEON)
 */

#define VF_COND (1u << 0) ///< VFP: accepts a condition
#define VF_SU   (1u << 1) ///< the datatype is .s or .u: U bit (24) and size
#define VF_I    (1u << 2) ///< the datatype is .i, .s, .u or untyped: size
#define VF_I64  (1u << 3) ///< 64 bit elements are allowed
#define VF_SWAP (1u << 4) ///< the second and third operand are swapped (i.e. vcle is vcge)
#define VF_F32  (1u << 5) ///< the datatype is .f32
#define VF_ANY  (1u << 6) ///< any datatype or none, not encoded
#define VF_S    (1u << 7) ///< the datatype is .s (or .f32 with VF_F32)

typedef enum {
	A32V_VFP3, ///< VFP arithmetic: Sd, Sn, Sm (.f32) or Dd, Dn, Dm (.f64)
	A32V_VFP2, ///< VFP: Sd, Sm (.f32) or Dd, Dm (.f64)
	A32V_VCMP, ///< vcmp, vcmpe: Sd, Sm or Sd, #0
	A32V_N3, ///< NEON three registers of the same length
	A32V_N2, ///< NEON two registers, size in bits 19:18
	A32V_NZERO, ///< NEON compare with zero: Dd, Dm, #0
	A32V_NIMM, ///< vorr, vbic with an immediate: Dd, \#imm
	A32V_MOV, ///< vmov
	A32V_MVN, ///< vmvn
	A32V_MRS, ///< vmrs: Rt, special register
	A32V_MSR, ///< vmsr: special register, Rt
	A32V_DUP, ///< vdup: Dd, Rt or Dd, Dm[x]
	A32V_LDR, ///< vldr, vstr: Sd or Dd, address
	A32V_LDM, ///< vldm, vstm: Rn{!}, registers
	A32V_PUSH, ///< vpush, vpop: registers
	A32V_LDST, ///< vld1 to vld4, vst1 to vst4
} A32VKind;

struct A32VOp {
	const char *name;
	A32VKind kind;
	ut32 code;
	ut32 flags;
};

static const A32VOp a32v_ops[] = {
	{ "vadd", A32V_VFP3, 0x0e300a00, VF_COND },
	{ "vsub", A32V_VFP3, 0x0e300a40, VF_COND },
	{ "vmul", A32V_VFP3, 0x0e200a00, VF_COND },
	{ "vnmul", A32V_VFP3, 0x0e200a40, VF_COND },
	{ "vdiv", A32V_VFP3, 0x0e800a00, VF_COND },
	{ "vmla", A32V_VFP3, 0x0e000a00, VF_COND },
	{ "vmls", A32V_VFP3, 0x0e000a40, VF_COND },
	{ "vnmla", A32V_VFP3, 0x0e100a40, VF_COND },
	{ "vnmls", A32V_VFP3, 0x0e100a00, VF_COND },
	{ "vfma", A32V_VFP3, 0x0ea00a00, VF_COND },
	{ "vfms", A32V_VFP3, 0x0ea00a40, VF_COND },
	{ "vfnma", A32V_VFP3, 0x0e900a40, VF_COND },
	{ "vfnms", A32V_VFP3, 0x0e900a00, VF_COND },
	{ "vabs", A32V_VFP2, 0x0eb00ac0, VF_COND },
	{ "vneg", A32V_VFP2, 0x0eb10a40, VF_COND },
	{ "vsqrt", A32V_VFP2, 0x0eb10ac0, VF_COND },
	{ "vcmp", A32V_VCMP, 0x0eb40a40, VF_COND },
	{ "vcmpe", A32V_VCMP, 0x0eb40ac0, VF_COND },
	// three registers, integer
	{ "vhadd", A32V_N3, 0xf2000000, VF_SU },
	{ "vqadd", A32V_N3, 0xf2000010, VF_SU | VF_I64 },
	{ "vrhadd", A32V_N3, 0xf2000100, VF_SU },
	{ "vhsub", A32V_N3, 0xf2000200, VF_SU },
	{ "vqsub", A32V_N3, 0xf2000210, VF_SU | VF_I64 },
	{ "vcgt", A32V_N3, 0xf2000300, VF_SU },
	{ "vcge", A32V_N3, 0xf2000310, VF_SU },
	{ "vclt", A32V_N3, 0xf2000300, VF_SU | VF_SWAP },
	{ "vcle", A32V_N3, 0xf2000310, VF_SU | VF_SWAP },
	{ "vmax", A32V_N3, 0xf2000600, VF_SU },
	{ "vmin", A32V_N3, 0xf2000610, VF_SU },
	{ "vabd", A32V_N3, 0xf2000700, VF_SU },
	{ "vaba", A32V_N3, 0xf2000710, VF_SU },
	{ "vpmax", A32V_N3, 0xf2000a00, VF_SU },
	{ "vpmin", A32V_N3, 0xf2000a10, VF_SU },
	{ "vadd", A32V_N3, 0xf2000800, VF_I | VF_I64 },
	{ "vsub", A32V_N3, 0xf3000800, VF_I | VF_I64 },
	{ "vtst", A32V_N3, 0xf2000810, VF_I },
	{ "vceq", A32V_N3, 0xf3000810, VF_I },
	{ "vmla", A32V_N3, 0xf2000900, VF_I },
	{ "vmls", A32V_N3, 0xf3000900, VF_I },
	{ "vmul", A32V_N3, 0xf2000910, VF_I },
	{ "vpadd", A32V_N3, 0xf2000b10, VF_I },
	// three registers, single precision
	{ "vadd", A32V_N3, 0xf2000d00, VF_F32 },
	{ "vsub", A32V_N3, 0xf2200d00, VF_F32 },
	{ "vpadd", A32V_N3, 0xf3000d00, VF_F32 },
	{ "vabd", A32V_N3, 0xf3200d00, VF_F32 },
	{ "vmla", A32V_N3, 0xf2000d10, VF_F32 },
	{ "vmls", A32V_N3, 0xf2200d10, VF_F32 },
	{ "vmul", A32V_N3, 0xf3000d10, VF_F32 },
	{ "vceq", A32V_N3, 0xf2000e00, VF_F32 },
	{ "vcge", A32V_N3, 0xf3000e00, VF_F32 },
	{ "vcgt", A32V_N3, 0xf3200e00, VF_F32 },
	{ "vcle", A32V_N3, 0xf3000e00, VF_F32 | VF_SWAP },
	{ "vclt", A32V_N3, 0xf3200e00, VF_F32 | VF_SWAP },
	{ "vacge", A32V_N3, 0xf3000e10, VF_F32 },
	{ "vacgt", A32V_N3, 0xf3200e10, VF_F32 },
	{ "vacle", A32V_N3, 0xf3000e10, VF_F32 | VF_SWAP },
	{ "vaclt", A32V_N3, 0xf3200e10, VF_F32 | VF_SWAP },
	{ "vmax", A32V_N3, 0xf2000f00, VF_F32 },
	{ "vmin", A32V_N3, 0xf2200f00, VF_F32 },
	{ "vrecps", A32V_N3, 0xf2000f10, VF_F32 },
	{ "vrsqrts", A32V_N3, 0xf2200f10, VF_F32 },
	// three registers, bitwise
	{ "vand", A32V_N3, 0xf2000110, VF_ANY },
	{ "vbic", A32V_N3, 0xf2100110, VF_ANY },
	{ "vorr", A32V_N3, 0xf2200110, VF_ANY },
	{ "vorn", A32V_N3, 0xf2300110, VF_ANY },
	{ "veor", A32V_N3, 0xf3000110, VF_ANY },
	{ "vbsl", A32V_N3, 0xf3100110, VF_ANY },
	{ "vbit", A32V_N3, 0xf3200110, VF_ANY },
	{ "vbif", A32V_N3, 0xf3300110, VF_ANY },
	{ "vorr", A32V_NIMM, 0xf2800010, VF_I },
	{ "vbic", A32V_NIMM, 0xf2800030, VF_I },
	// two registers
	{ "vswp", A32V_N2, 0xf3b20000, VF_ANY },
	{ "vrev64", A32V_N2, 0xf3b00000, VF_I },
	{ "vrev32", A32V_N2, 0xf3b00080, VF_I },
	{ "vrev16", A32V_N2, 0xf3b00100, VF_I },
	{ "vcls", A32V_N2, 0xf3b00400, VF_S },
	{ "vclz", A32V_N2, 0xf3b00480, VF_I },
	{ "vcnt", A32V_N2, 0xf3b00500, VF_I },
	{ "vqabs", A32V_N2, 0xf3b00700, VF_S },
	{ "vqneg", A32V_N2, 0xf3b00780, VF_S },
	{ "vabs", A32V_N2, 0xf3b10300, VF_S | VF_F32 },
	{ "vneg", A32V_N2, 0xf3b10380, VF_S | VF_F32 },
	{ "vtrn", A32V_N2, 0xf3b20080, VF_I },
	{ "vuzp", A32V_N2, 0xf3b20100, VF_I },
	{ "vzip", A32V_N2, 0xf3b20180, VF_I },
	{ "vcgt", A32V_NZERO, 0xf3b10000, VF_S | VF_F32 },
	{ "vcge", A32V_NZERO, 0xf3b10080, VF_S | VF_F32 },
	{ "vceq", A32V_NZERO, 0xf3b10100, VF_I | VF_F32 },
	{ "vcle", A32V_NZERO, 0xf3b10180, VF_S | VF_F32 },
	{ "vclt", A32V_NZERO, 0xf3b10200, VF_S | VF_F32 },
	// moves
	{ "vmov", A32V_MOV, 0, VF_COND },
	{ "vmvn", A32V_MVN, 0xf3b00580, 0 },
	{ "vmrs", A32V_MRS, 0x0ef00a10, VF_COND },
	{ "vmsr", A32V_MSR, 0x0ee00a10, VF_COND },
	{ "vdup", A32V_DUP, 0x0e800b10, VF_COND },
	// loads and stores
	{ "vldr", A32V_LDR, 0x0d100a00, VF_COND },
	{ "vstr", A32V_LDR, 0x0d000a00, VF_COND },
	{ "vldm", A32V_LDM, 0x0c900a00, VF_COND },
	{ "vldmia", A32V_LDM, 0x0c900a00, VF_COND },
	{ "vldmdb", A32V_LDM, 0x0d100a00, VF_COND },
	{ "vstm", A32V_LDM, 0x0c800a00, VF_COND },
	{ "vstmia", A32V_LDM, 0x0c800a00, VF_COND },
	{ "vstmdb", A32V_LDM, 0x0d000a00, VF_COND },
	{ "vpush", A32V_PUSH, 0x0d2d0a00, VF_COND },
	{ "vpop", A32V_PUSH, 0x0cbd0a00, VF_COND },
	{ "vld1", A32V_LDST, 0x00200001, 0 },
	{ "vld2", A32V_LDST, 0x00200002, 0 },
	{ "vld3", A32V_LDST, 0x00200003, 0 },
	{ "vld4", A32V_LDST, 0x00200004, 0 },
	{ "vst1", A32V_LDST, 0x00000001, 0 },
	{ "vst2", A32V_LDST, 0x00000002, 0 },
	{ "vst3", A32V_LDST, 0x00000003, 0 },
	{ "vst4", A32V_LDST, 0x00000004, 0 },
};

typedef struct {
	char type; ///< 's', 'd' or 'q'
	int num; ///< the number of the register
	int lane; ///< the lane (i.e. d0[1]), -1 for all lanes (d0[]), -2 when missing
} A32VReg;

/**
 * \brief Parses the VFP or NEON register \p s (i.e. `s3`, `d17`, `q2` or `d0[1]`).
 *
 * \param s The register
 * \param r Where to store the register
 * \return false when \p s is not a register.
 */
static bool a32v_reg(RZ_NULLABLE const char *s, RZ_NONNULL RZ_OUT A32VReg *r) {
	if (!s || (*s != 's' && *s != 'd' && *s != 'q') || !isdigit((ut8)s[1])) {
		return false;
	}
	char *end = NULL;
	long n = strtol(s + 1, &end, 10);
	int max = *s == 'q' ? 16 : 32;
	if (n >= max) {
		return false;
	}
	r->type = *s;
	r->num = (int)n;
	r->lane = -2;
	if (*end == '[' && *s == 'd') {
		if (end[1] == ']') {
			r->lane = -1;
			end += 2;
		} else {
			long lane = strtol(end + 1, &end, 10);
			if (*end != ']' || lane < 0 || lane > 7) {
				return false;
			}
			r->lane = (int)lane;
			end++;
		}
	}
	return !*end;
}

/**
 * \brief Encodes the register \p r in the field Vd (bits 22, 15:12), Vn (7, 19:16) or Vm (5, 3:0).
 *
 * \param r     The register; a Q register is encoded as the D register of its low half
 * \param field 'd', 'n' or 'm'
 * \return The bits of the field.
 */
static ut32 a32v_field(RZ_NONNULL const A32VReg *r, char field) {
	ut32 n = r->type == 'q' ? (ut32)r->num * 2 : (ut32)r->num;
	ut32 low, high;
	if (r->type == 's') {
		low = n >> 1;
		high = n & 1;
	} else {
		low = n & 15;
		high = n >> 4;
	}
	switch (field) {
	case 'd':
		return low << 12 | high << 22;
	case 'n':
		return low << 16 | high << 7;
	default:
		return low | high << 5;
	}
}

/**
 * \brief Parses the registers of \p in from the first one, all of the type \p type.
 *
 * \param in    The instruction
 * \param count The number of registers
 * \param type  The type of the registers ('s', 'd' or 'q'), 0 to take the one of the first
 * \param regs  Where to store the registers
 * \return false when a register is missing, not valid or of another type.
 */
static bool a32v_regs(RZ_NONNULL A32Insn *in, int count, char type, RZ_NONNULL RZ_OUT A32VReg *regs) {
	if (in->argc != count) {
		return false;
	}
	for (int i = 0; i < count; i++) {
		if (!a32v_reg(in->argv[i], &regs[i]) || regs[i].lane != -2) {
			return false;
		}
		if (!type) {
			type = regs[i].type;
		}
		if (regs[i].type != type) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Returns log2 of the size in bytes of \p size bits (0 for 8 bits), or -1.
 */
static int a32v_size(ut32 size) {
	switch (size) {
	case 8: return 0;
	case 16: return 1;
	case 32: return 2;
	case 64: return 3;
	default: return -1;
	}
}

/**
 * \brief Checks the datatype of \p in against the flags of the operation and
 * returns the encoded size (0 for 8 bits) and the U bit, or -1 when it is not valid.
 */
static int a32v_int_dt(RZ_NONNULL const A32Insn *in, ut32 flags, RZ_NONNULL RZ_OUT bool *u) {
	const A32Dt *dt = &in->dt[0];
	*u = dt->type == 'u';
	if (in->ndt != 1) {
		return -1;
	}
	if (flags & VF_SU) {
		if (dt->type != 's' && dt->type != 'u') {
			return -1;
		}
	} else if (flags & VF_S) {
		if (dt->type != 's') {
			return -1;
		}
	} else if (dt->type != 'i' && dt->type != 's' && dt->type != 'u' && dt->type != 'x') {
		return -1;
	}
	int size = a32v_size(dt->size);
	if (size < 0 || (size == 3 && !(flags & VF_I64))) {
		return -1;
	}
	return size;
}

/**
 * \brief Returns whether the datatype of \p in is the floating point of \p size bits.
 */
static bool a32v_is_float(RZ_NONNULL const A32Insn *in, ut32 size) {
	return in->ndt == 1 && in->dt[0].type == 'f' && in->dt[0].size == size;
}

/**
 * \brief Encodes \p value as the 8 bit floating point immediate of VFP (vmov.f32 s0, #0.5).
 *
 * \return The 8 bits, or -1 when the value cannot be encoded.
 */
static int a32v_float_imm(double value) {
	for (int imm8 = 0; imm8 < 256; imm8++) {
		int exp = ((((imm8 >> 6) & 1) ^ 1) << 2 | ((imm8 >> 4) & 3)) - 3;
		double v = (1.0 + (imm8 & 15) / 16.0) * (exp < 0 ? 1.0 / (1 << -exp) : (double)(1 << exp));
		if (imm8 & 0x80) {
			v = -v;
		}
		if (v == value) {
			return imm8;
		}
	}
	return -1;
}

/**
 * \brief Encodes the NEON modified immediate \p value of vmov, vmvn, vorr or vbic.
 *
 * \param value The value
 * \param size  The size of the elements in bits
 * \param mov   vmov or vmvn (more forms) instead of vorr or vbic
 * \param enc   Where to store the cmode and the immediate bits
 * \return false when the value cannot be encoded.
 */
static bool a32v_modimm(ut64 value, ut32 size, bool mov, RZ_NONNULL RZ_OUT ut32 *enc) {
	ut32 cmode = 0, imm8 = 0;
	bool found = false;
	if (size == 8 && mov && value <= 0xff) {
		cmode = 0xe;
		imm8 = (ut32)value;
		found = true;
	} else if (size == 16 && value <= 0xffff) {
		for (ut32 shift = 0; shift < 2 && !found; shift++) {
			if (!(value & ~(0xffull << (8 * shift)))) {
				cmode = (mov ? 0x8 : 0x9) | shift << 1;
				imm8 = (ut32)(value >> (8 * shift));
				found = true;
			}
		}
	} else if (size == 32 && value <= UT32_MAX) {
		for (ut32 shift = 0; shift < 4 && !found; shift++) {
			if (!(value & ~(0xffull << (8 * shift)))) {
				cmode = (mov ? 0x0 : 0x1) | shift << 1;
				imm8 = (ut32)(value >> (8 * shift));
				found = true;
			}
		}
		if (!found && mov && (value & 0xff) == 0xff && !(value & ~0xffffull)) {
			cmode = 0xc;
			imm8 = (ut32)(value >> 8);
			found = true;
		} else if (!found && mov && (value & 0xffff) == 0xffff && !(value & ~0xffffffull)) {
			cmode = 0xd;
			imm8 = (ut32)(value >> 16);
			found = true;
		}
	} else if (size == 64 && mov) {
		found = true;
		cmode = 0xe;
		for (ut32 i = 0; i < 8; i++) {
			ut8 byte = (value >> (8 * i)) & 0xff;
			if (byte == 0xff) {
				imm8 |= 1u << i;
			} else if (byte) {
				found = false;
			}
		}
		*enc = 1u << 5; // op
	}
	if (!found) {
		return false;
	}
	if (size != 64) {
		*enc = 0;
	}
	*enc |= cmode << 8 | (imm8 >> 7) << 24 | ((imm8 >> 4) & 7) << 16 | (imm8 & 15);
	return true;
}

/**
 * \brief Parses a list of S or D registers (i.e. `{d0, d1}` or `{s0-s3}`)
 * that must be consecutive, for vldm, vstm, vpush and vpop.
 *
 * \param s     The list, changed in place
 * \param first Where to store the first register
 * \param count Where to store the number of registers
 * \return false when the list is not valid.
 */
static bool a32v_reglist(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT A32VReg *first, RZ_NONNULL RZ_OUT int *count) {
	size_t len = strlen(s);
	if (len < 3 || s[0] != '{' || s[len - 1] != '}') {
		return false;
	}
	s[len - 1] = '\0';
	*count = 0;
	for (char *p = s + 1; p;) {
		char *comma = strchr(p, ',');
		if (comma) {
			*comma = '\0';
		}
		char *dash = strchr(p, '-');
		if (dash) {
			*dash = '\0';
		}
		char *lo_s = (char *)rz_str_trim_head_ro(p);
		rz_str_trim_tail(lo_s);
		A32VReg lo, hi;
		if (!a32v_reg(lo_s, &lo) || lo.lane != -2 || lo.type == 'q') {
			return false;
		}
		hi = lo;
		if (dash) {
			char *hi_s = (char *)rz_str_trim_head_ro(dash + 1);
			rz_str_trim_tail(hi_s);
			if (!a32v_reg(hi_s, &hi) || hi.type != lo.type || hi.lane != -2 || hi.num < lo.num) {
				return false;
			}
		}
		if (!*count) {
			*first = lo;
		} else if (lo.type != first->type || lo.num != first->num + *count) {
			return false;
		}
		*count += hi.num - lo.num + 1;
		p = comma ? comma + 1 : NULL;
	}
	return *count <= (first->type == 'd' ? 16 : 32);
}

/**
 * \brief Parses the register list of vld1 to vld4 and vst1 to vst4
 * (i.e. `{d0, d2}`, `{d0[], d1[]}`, `{d0[1]}` or `{q0}`).
 *
 * \param s       The list, changed in place
 * \param first   Where to store the first D register
 * \param count   Where to store the number of registers
 * \param spacing Where to store the distance between the registers (1 or 2)
 * \param lane    Where to store the lane, -1 for all lanes and -2 for whole registers
 * \return false when the list is not valid.
 */
static bool a32v_ldst_list(RZ_NONNULL char *s, RZ_NONNULL RZ_OUT int *first, RZ_NONNULL RZ_OUT int *count,
	RZ_NONNULL RZ_OUT int *spacing, RZ_NONNULL RZ_OUT int *lane) {
	size_t len = strlen(s);
	if (len < 3 || s[0] != '{' || s[len - 1] != '}') {
		return false;
	}
	s[len - 1] = '\0';
	int regs[8];
	*count = 0;
	for (char *p = s + 1; p;) {
		char *comma = strchr(p, ',');
		if (comma) {
			*comma = '\0';
		}
		char *dash = strchr(p, '-');
		if (dash) {
			*dash = '\0';
		}
		char *lo_s = (char *)rz_str_trim_head_ro(p);
		rz_str_trim_tail(lo_s);
		A32VReg lo, hi;
		if (!a32v_reg(lo_s, &lo) || lo.type == 's') {
			return false;
		}
		hi = lo;
		if (dash) {
			char *hi_s = (char *)rz_str_trim_head_ro(dash + 1);
			rz_str_trim_tail(hi_s);
			if (!a32v_reg(hi_s, &hi) || hi.type != lo.type || hi.lane != lo.lane || hi.num < lo.num) {
				return false;
			}
		}
		if (!*count) {
			*lane = lo.lane;
		} else if (lo.lane != *lane) {
			return false;
		}
		int scale = lo.type == 'q' ? 2 : 1;
		for (int r = lo.num * scale; r < (hi.num + 1) * scale; r++) {
			if (*count == RZ_ARRAY_SIZE(regs)) {
				return false;
			}
			regs[(*count)++] = r;
		}
		p = comma ? comma + 1 : NULL;
	}
	*first = regs[0];
	*spacing = *count > 1 ? regs[1] - regs[0] : 1;
	if (*spacing != 1 && *spacing != 2) {
		return false;
	}
	for (int i = 1; i < *count; i++) {
		if (regs[i] != regs[0] + i * *spacing) {
			return false;
		}
	}
	return regs[*count - 1] < 32;
}

/**
 * \brief Encodes the vld1 to vld4 and vst1 to vst4 of \p in.
 *
 * \return false when the operands are not valid.
 */
static bool a32v_ldst(RZ_NONNULL A32Insn *in) {
	static const struct {
		int n, count, spacing, type;
	} multiple[] = {
		{ 1, 1, 1, 0x7 }, { 1, 2, 1, 0xa }, { 1, 3, 1, 0x6 }, { 1, 4, 1, 0x2 },
		{ 2, 2, 1, 0x8 }, { 2, 2, 2, 0x9 }, { 2, 4, 1, 0x3 },
		{ 3, 3, 1, 0x4 }, { 3, 3, 2, 0x5 },
		{ 4, 4, 1, 0x0 }, { 4, 4, 2, 0x1 }
	};
	const int n = (int)(in->vop->code & 0xf);
	const bool load = in->vop->code & (1u << 21);
	int first, count, spacing, lane, size = in->ndt == 1 ? a32v_size(in->dt[0].size) : -1;
	if (size < 0 || in->argc < 2 || in->argc > 3 || !a32v_ldst_list(in->argv[0], &first, &count, &spacing, &lane)) {
		return false;
	}
	// address: [Rn], [Rn]! or [Rn], Rm, with an optional alignment [Rn:64]
	char *addr = in->argv[1];
	size_t len = strlen(addr);
	ut32 rm = 15, align = 0;
	if (addr[len - 1] == '!') {
		if (in->argc == 3) {
			return false;
		}
		rm = 13;
		addr[--len] = '\0';
	}
	if (len < 3 || addr[0] != '[' || addr[len - 1] != ']') {
		return false;
	}
	addr[len - 1] = '\0';
	char *colon = strchr(addr, ':');
	if (colon) {
		*colon = '\0';
		if (!a32_num_range(rz_str_trim_head_ro(colon + 1), 64, 256, &align) || (align != 64 && align != 128 && align != 256) || lane != -2) {
			return false;
		}
		align = align == 64 ? 1 : (align == 128 ? 2 : 3);
	}
	char *rn_s = (char *)rz_str_trim_head_ro(addr + 1);
	rz_str_trim_tail(rn_s);
	int rn = a32_reg(rn_s);
	if (rn < 0) {
		return false;
	}
	if (in->argc == 3) {
		int r = a32_reg(in->argv[2]);
		if (r < 0 || r == 13 || r == 15) {
			return false;
		}
		rm = (ut32)r;
	}
	A32VReg vd = { 'd', first, -2 };
	in->code = 0xf4000000 | (load ? 1u << 21 : 0) | (ut32)rn << 16 | a32v_field(&vd, 'd') | rm;
	if (lane == -2) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(multiple); i++) {
			if (multiple[i].n == n && multiple[i].count == count && multiple[i].spacing == spacing) {
				if (size == 3 && n != 1) {
					return false;
				}
				in->code |= (ut32)multiple[i].type << 8 | (ut32)size << 6 | align << 4;
				return true;
			}
		}
		return false;
	}
	in->code |= 1u << 23;
	if (size == 3 || (n == 1 && spacing != 1)) {
		return false;
	}
	if (lane == -1) {
		// to all lanes, loads only
		bool t = n == 1 ? count == 2 : spacing == 2;
		if (!load || (n == 1 ? count > 2 : count != n)) {
			return false;
		}
		in->code |= 0xcu << 8 | (ut32)(n - 1) << 8 | (ut32)size << 6 | (t ? 1u << 5 : 0);
		return true;
	}
	if (count != n || lane >= (8 >> size) || (size == 0 && spacing != 1)) {
		return false;
	}
	// index_align (bits 7:4): the lane from bit 5 + size, then the spacing
	ut32 index_align = (ut32)lane << (5 + size);
	if (spacing == 2) {
		index_align |= 1u << (4 + size);
	}
	in->code |= (ut32)size << 10 | (ut32)(n - 1) << 8 | index_align;
	return true;
}

/**
 * \brief Encodes vmov, for all its forms: between core and VFP registers, VFP
 * and NEON immediates and copies of registers.
 *
 * \return false when the operands are not valid.
 */
static bool a32v_mov(RZ_NONNULL A32Insn *in) {
	char **argv = in->argv;
	const ut32 cond = (ut32)in->cond << 28;
	const bool al = in->cond == A32_COND_AL;
	A32VReg v[4];
	int r[4];
	for (int i = 0; i < in->argc; i++) {
		r[i] = a32_reg(argv[i]);
		if (r[i] < 0 && !a32v_reg(argv[i], &v[i])) {
			v[i].type = 0;
		}
	}
	if (in->argc == 2 && r[0] >= 0 && r[1] < 0 && v[1].type == 's' && v[1].lane == -2 && in->ndt == 0) {
		in->code = cond | 0x0e100a10 | (ut32)r[0] << 12 | a32v_field(&v[1], 'n');
		return true;
	} else if (in->argc == 2 && r[1] >= 0 && r[0] < 0 && v[0].type == 's' && v[0].lane == -2 && in->ndt == 0) {
		in->code = cond | 0x0e000a10 | (ut32)r[1] << 12 | a32v_field(&v[0], 'n');
		return true;
	} else if (in->argc == 3 && r[0] >= 0 && r[1] >= 0 && r[2] < 0 && v[2].type == 'd' && v[2].lane == -2) {
		in->code = cond | 0x0c500b10 | (ut32)r[1] << 16 | (ut32)r[0] << 12 | a32v_field(&v[2], 'm');
		return true;
	} else if (in->argc == 3 && r[0] < 0 && v[0].type == 'd' && v[0].lane == -2 && r[1] >= 0 && r[2] >= 0) {
		in->code = cond | 0x0c400b10 | (ut32)r[2] << 16 | (ut32)r[1] << 12 | a32v_field(&v[0], 'm');
		return true;
	} else if (in->argc == 4 && r[0] >= 0 && r[1] >= 0 && r[2] < 0 && r[3] < 0 && v[2].type == 's' && v[3].type == 's' && v[3].num == v[2].num + 1) {
		in->code = cond | 0x0c500a10 | (ut32)r[1] << 16 | (ut32)r[0] << 12 | a32v_field(&v[2], 'm');
		return true;
	} else if (in->argc == 4 && r[0] < 0 && r[1] < 0 && v[0].type == 's' && v[1].type == 's' && v[1].num == v[0].num + 1 && r[2] >= 0 && r[3] >= 0) {
		in->code = cond | 0x0c400a10 | (ut32)r[3] << 16 | (ut32)r[2] << 12 | a32v_field(&v[0], 'm');
		return true;
	} else if (in->argc != 2) {
		return false;
	}
	// to or from a lane: vmov.32 d0[1], r0 or vmov.s8 r0, d0[7]
	if (in->ndt == 1 && (v[0].type == 'd' && v[0].lane >= 0 && r[1] >= 0) != (r[0] >= 0 && v[1].type == 'd' && v[1].lane >= 0)) {
		bool to_core = r[0] >= 0;
		const A32VReg *d = to_core ? &v[1] : &v[0];
		ut32 size = in->dt[0].size, lane = (ut32)d->lane, opc;
		char type = in->dt[0].type;
		if (size == 8 && lane < 8) {
			opc = 0x8 | lane;
		} else if (size == 16 && lane < 4) {
			opc = 0x1 | lane << 1;
		} else if (size == 32 && lane < 2 && type != 'u' && type != 's') {
			opc = lane << 2;
		} else {
			return false;
		}
		if (to_core ? (size == 32 ? type == 'i' : (type != 's' && type != 'u')) : (type == 's' || type == 'u')) {
			return false;
		}
		in->code = cond | 0x0e000b10 | (to_core ? 1u << 20 : 0) | (type == 'u' ? 1u << 23 : 0) |
			(opc >> 2) << 21 | (opc & 3) << 5 | (ut32)(to_core ? r[0] : r[1]) << 12 | a32v_field(d, 'n');
		return true;
	}
	if (!v[0].type || v[0].lane != -2) {
		return false;
	}
	double fvalue;
	st64 ivalue;
	char *end = NULL;
	if (r[1] < 0 && !v[1].type) {
		// immediate
		if (a32v_is_float(in, v[0].type == 's' ? 32 : 64) && v[0].type != 'q') {
			fvalue = strtod(argv[1], &end);
			int imm8 = end && !*end ? a32v_float_imm(fvalue) : -1;
			if (imm8 < 0) {
				return false;
			}
			in->code = cond | 0x0eb00a00 | (v[0].type == 'd' ? 1u << 8 : 0) | a32v_field(&v[0], 'd') |
				((ut32)imm8 >> 4) << 16 | ((ut32)imm8 & 15);
			return true;
		}
		ut32 enc = 0;
		if (!al || v[0].type == 's' || in->ndt != 1 || !strchr("isux", in->dt[0].type) ||
			!a32_num(argv[1], &ivalue) || !a32v_modimm((ut64)ivalue & (in->dt[0].size == 64 ? UT64_MAX : (1ull << in->dt[0].size) - 1), in->dt[0].size, true, &enc)) {
			return false;
		}
		in->code = 0xf2800010 | enc | (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd');
		return true;
	}
	if (v[1].type != v[0].type || v[1].lane != -2) {
		return false;
	}
	if (v[0].type == 's' || (v[0].type == 'd' && a32v_is_float(in, 64))) {
		if (in->ndt && !a32v_is_float(in, v[0].type == 's' ? 32 : 64)) {
			return false;
		}
		in->code = cond | 0x0eb00a40 | (v[0].type == 'd' ? 1u << 8 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[1], 'm');
		return true;
	}
	// vmov Dd, Dm and vmov Qd, Qm are vorr Dd, Dm, Dm
	if (!al) {
		return false;
	}
	in->code = 0xf2200110 | (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[1], 'n') | a32v_field(&v[1], 'm');
	return true;
}

/**
 * \brief Returns the number of the VFP system register \p s (i.e. 1 for fpscr), or -1.
 */
static int a32v_sysreg(RZ_NULLABLE const char *s) {
	static const char *regs[] = { "fpsid", "fpscr", NULL, NULL, NULL, "mvfr2", "mvfr1", "mvfr0", "fpexc" };
	for (int i = 0; s && i < RZ_ARRAY_SIZE(regs); i++) {
		if (regs[i] && !strcmp(s, regs[i])) {
			return i;
		}
	}
	return -1;
}

/**
 * \brief Encodes the operands of the VFP or NEON instruction \p in.
 *
 * \return false when the operands are not valid for the operation.
 */
static bool a32v_encode(RZ_NONNULL A32Insn *in) {
	const A32VOp *op = in->vop;
	const ut32 flags = op->flags;
	const bool al = in->cond == A32_COND_AL;
	char **argv = in->argv;
	A32VReg v[3];
	A32Mem mem;
	bool u, wback;
	int size, count, rt;
	ut32 n;

	in->code = op->code;
	if (flags & VF_COND) {
		in->code |= (ut32)in->cond << 28;
	}
	switch (op->kind) {
	case A32V_VFP3:
	case A32V_VFP2: {
		int regs = op->kind == A32V_VFP3 ? 3 : 2;
		bool f64 = a32v_is_float(in, 64);
		if (!f64 && !a32v_is_float(in, 32)) {
			return false;
		}
		if (regs == 3 && in->argc == 2) {
			// vadd.f32 s0, s1 is vadd.f32 s0, s0, s1
			argv[2] = argv[1];
			argv[1] = argv[0];
			in->argc = 3;
		}
		if (!a32v_regs(in, regs, f64 ? 'd' : 's', v)) {
			return false;
		}
		in->code |= (f64 ? 1u << 8 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[regs - 1], 'm');
		if (regs == 3) {
			in->code |= a32v_field(&v[1], 'n');
		}
		return true;
	}
	case A32V_VCMP: {
		bool f64 = a32v_is_float(in, 64);
		if ((!f64 && !a32v_is_float(in, 32)) || in->argc != 2) {
			return false;
		}
		in->code |= f64 ? 1u << 8 : 0;
		if (a32_num_range(argv[1], 0, 0, &n) || (strtod(argv[1], NULL) == 0.0 && isdigit((ut8)argv[1][0]) && !strchr(argv[1], 'x'))) {
			in->code |= 1u << 16;
			in->argc = 1;
			if (!a32v_regs(in, 1, f64 ? 'd' : 's', v)) {
				return false;
			}
			in->code |= a32v_field(&v[0], 'd');
			return true;
		}
		if (!a32v_regs(in, 2, f64 ? 'd' : 's', v)) {
			return false;
		}
		in->code |= a32v_field(&v[0], 'd') | a32v_field(&v[1], 'm');
		return true;
	}
	case A32V_N3:
		if (!al) {
			return false;
		}
		if (flags & VF_F32) {
			if (!a32v_is_float(in, 32)) {
				return false;
			}
		} else if (flags & (VF_SU | VF_I)) {
			if ((size = a32v_int_dt(in, flags, &u)) < 0) {
				return false;
			}
			in->code |= (ut32)size << 20 | (u && flags & VF_SU ? 1u << 24 : 0);
		} else if (in->ndt > 1) {
			return false;
		}
		if (in->argc == 2) {
			argv[2] = argv[1];
			argv[1] = argv[0];
			in->argc = 3;
		}
		if (!a32v_regs(in, 3, 0, v) || v[0].type == 's') {
			return false;
		}
		if (flags & VF_SWAP) {
			A32VReg tmp = v[1];
			v[1] = v[2];
			v[2] = tmp;
		}
		in->code |= (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[1], 'n') | a32v_field(&v[2], 'm');
		return true;
	case A32V_N2:
	case A32V_NZERO:
	case A32V_MVN:
		if (!al) {
			return false;
		}
		if (op->kind == A32V_NZERO) {
			if (in->argc != 3 || !a32_num_range(argv[2], 0, 0, &n)) {
				return false;
			}
			in->argc = 2;
		}
		if (flags & VF_F32 && a32v_is_float(in, 32)) {
			in->code |= 1u << 10 | 2u << 18;
		} else if (flags & (VF_I | VF_S)) {
			if ((size = a32v_int_dt(in, flags & ~VF_F32, &u)) < 0) {
				return false;
			}
			in->code |= (ut32)size << 18;
		} else if (in->ndt > 1) {
			return false;
		}
		if (op->kind == A32V_MVN && in->argc == 2 && a32_reg(argv[1]) < 0 && !a32v_reg(argv[1], &v[1])) {
			// vmvn.i32 d0, #imm
			ut32 enc;
			st64 value;
			if (in->ndt != 1 || !a32v_reg(argv[0], &v[0]) || v[0].type == 's' || v[0].lane != -2 || !a32_num(argv[1], &value) ||
				in->dt[0].size == 8 || in->dt[0].size == 64 || !a32v_modimm((ut64)value & ((1ull << in->dt[0].size) - 1), in->dt[0].size, true, &enc)) {
				return false;
			}
			in->code = 0xf2800030 | enc | (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd');
			return true;
		}
		if (!a32v_regs(in, 2, 0, v) || v[0].type == 's') {
			return false;
		}
		in->code |= (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[1], 'm');
		return true;
	case A32V_NIMM: {
		ut32 enc;
		st64 value;
		if (!al || in->argc != 2 || in->ndt != 1 || (in->dt[0].size != 16 && in->dt[0].size != 32) || !strchr("isux", in->dt[0].type) ||
			!a32v_reg(argv[0], &v[0]) || v[0].type == 's' || v[0].lane != -2 || !a32_num(argv[1], &value) ||
			!a32v_modimm((ut64)value & ((1ull << in->dt[0].size) - 1), in->dt[0].size, false, &enc)) {
			return false;
		}
		in->code |= enc | (v[0].type == 'q' ? 1u << 6 : 0) | a32v_field(&v[0], 'd');
		return true;
	}
	case A32V_MOV:
		return a32v_mov(in);
	case A32V_MRS:
	case A32V_MSR: {
		bool mrs = op->kind == A32V_MRS;
		const char *core = argv[mrs ? 0 : 1];
		int sys = a32v_sysreg(argv[mrs ? 1 : 0]);
		rt = mrs && core && !strcmp(core, "apsr_nzcv") ? 15 : a32_reg(core);
		if (in->argc != 2 || in->ndt || sys < 0 || rt < 0 || (rt == 15 && (!mrs || sys != 1))) {
			return false;
		}
		in->code |= (ut32)sys << 16 | (ut32)rt << 12;
		return true;
	}
	case A32V_DUP: {
		if (in->argc != 2 || in->ndt != 1 || !strchr("isux", in->dt[0].type) || (size = a32v_size(in->dt[0].size)) < 0 || size > 2 ||
			!a32v_reg(argv[0], &v[0]) || v[0].type == 's' || v[0].lane != -2) {
			return false;
		}
		bool q = v[0].type == 'q';
		rt = a32_reg(argv[1]);
		if (rt >= 0) {
			ut32 be = size == 0 ? 2 : (size == 1 ? 1 : 0);
			// Vd is encoded in the position of Vn (bits 7, 19:16)
			in->code |= (q ? 1u << 21 : 0) | (be >> 1) << 22 | (be & 1) << 5 | (ut32)rt << 12 | a32v_field(&v[0], 'n');
			return true;
		}
		if (!al || !a32v_reg(argv[1], &v[1]) || v[1].type != 'd' || v[1].lane < 0 || v[1].lane >= (8 >> size)) {
			return false;
		}
		ut32 imm4 = ((ut32)v[1].lane << (size + 1) | 1u << size) & 0xf;
		v[1].lane = -2;
		in->code = 0xf3b00c00 | imm4 << 16 | (q ? 1u << 6 : 0) | a32v_field(&v[0], 'd') | a32v_field(&v[1], 'm');
		return true;
	}
	case A32V_LDR:
		if (in->argc != 2 || !a32v_reg(argv[0], &v[0]) || v[0].type == 'q' || v[0].lane != -2 ||
			(in->ndt && (in->ndt != 1 || in->dt[0].size != (v[0].type == 'd' ? 64 : 32))) ||
			!a32_mem(in, 1, false, &mem) || !mem.pre || mem.wback || mem.reg || mem.imm & 3 || mem.imm > 1020) {
			return false;
		}
		in->code |= (v[0].type == 'd' ? 1u << 8 : 0) | a32v_field(&v[0], 'd') | (ut32)mem.rn << 16 |
			(mem.up ? A32_BIT_U : 0) | mem.imm >> 2;
		return true;
	case A32V_LDM:
	case A32V_PUSH: {
		int first = op->kind == A32V_LDM ? 1 : 0;
		if (in->argc != first + 1 || in->ndt > 1 || !a32v_reglist(argv[first], &v[0], &count)) {
			return false;
		}
		if (op->kind == A32V_LDM) {
			int rn = a32_reg_wback(argv[0], &wback);
			if (rn < 0 || (in->code & A32_BIT_P && !wback)) {
				return false;
			}
			in->code |= (ut32)rn << 16 | (wback ? A32_BIT_W : 0);
		}
		in->code |= (v[0].type == 'd' ? 1u << 8 : 0) | a32v_field(&v[0], 'd') | (ut32)(v[0].type == 'd' ? count * 2 : count);
		return true;
	}
	case A32V_LDST:
		return al && a32v_ldst(in);
	}
	return false;
}

/**
 * \brief Encodes the VFP or NEON instruction \p mnem with the operands \p operands.
 *
 * Every operation with the name of the mnemonic is tried, until one accepts
 * the datatype and the operands (i.e. vadd.i32 is NEON, vadd.f64 is VFP).
 *
 * \param mnem     The mnemonic, i.e. `vaddeq.f32`
 * \param operands The operands
 * \param pc       The address of the instruction
 * \param code     Where to store the encoding
 * \return false when the instruction is not valid.
 */
static bool a32v_assemble(RZ_NONNULL char *mnem, RZ_NONNULL const char *operands, ut64 pc, RZ_NONNULL RZ_OUT ut32 *code) {
	A32Insn in = { .pc = pc };
	char *dot = strchr(mnem, '.');
	if (dot) {
		*dot++ = '\0';
	}
	while (dot && in.ndt < 2) {
		char *next = strchr(dot, '.');
		if (next) {
			*next++ = '\0';
		}
		A32Dt *dt = &in.dt[in.ndt++];
		dt->type = isdigit((ut8)*dot) ? 'x' : *dot;
		char *end = NULL;
		dt->size = (ut32)strtoul(dt->type == 'x' ? dot : dot + 1, &end, 10);
		if (!strchr("isufpx", dt->type) || *end || !dt->size) {
			return false;
		}
		dot = next;
	}
	if (dot) {
		return false;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(a32v_ops); i++) {
		const A32VOp *op = &a32v_ops[i];
		size_t len = strlen(op->name);
		if (strncmp(mnem, op->name, len)) {
			continue;
		}
		in.cond = A32_COND_AL;
		if (mnem[len]) {
			in.cond = a32_cond(mnem + len);
			if (in.cond < 0 || !(op->flags & VF_COND)) {
				continue;
			}
		}
		// the operands are parsed in place: every operation gets a new copy
		char buf[256];
		rz_str_ncpy(buf, operands, sizeof(buf));
		memset(in.argv, 0, sizeof(in.argv));
		in.argc = a32_split(buf, in.argv);
		in.vop = op;
		if (in.argc >= 0 && a32v_encode(&in)) {
			*code = in.code;
			return true;
		}
	}
	return false;
}

/**
 * \brief Finds the operation of the mnemonic \p mnem and parses its suffixes.
 *
 * The longest operation whose name starts \p mnem and is followed by valid
 * suffixes wins (i.e. `bls` is `b` + `ls`, not `bl` + `s`).
 *
 * \param mnem The mnemonic
 * \param cond Where to store the condition
 * \param s    Where to store whether the mnemonic has the `s` suffix
 * \return The operation, or NULL.
 */
static const A32Op *a32_find(RZ_NONNULL const char *mnem, RZ_NONNULL RZ_OUT int *cond, RZ_NONNULL RZ_OUT bool *s) {
	const A32Op *best = NULL;
	size_t best_len = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(a32_ops); i++) {
		const A32Op *op = &a32_ops[i];
		size_t len = strlen(op->name);
		if (len <= best_len || strncmp(mnem, op->name, len)) {
			continue;
		}
		const char *rest = mnem + len;
		bool has_s = false;
		int c = A32_COND_AL;
		if (op->flags & F_S && *rest == 's') {
			has_s = true;
			rest++;
		}
		if (*rest) {
			c = a32_cond(rest);
			if (c < 0 || op->flags & F_UNCOND || (op->flags & F_AL && c != A32_COND_AL)) {
				continue;
			}
		}
		best = op;
		best_len = len;
		*cond = c;
		*s = has_s;
	}
	return best;
}

/**
 * \brief Encodes the A32 instruction \p str.
 *
 * \param str  The instruction, in lowercase, i.e. `addseq r0, r1, r2, lsl 2`
 * \param pc   The address of the instruction
 * \param code Where to store the encoding
 * \return false when \p str is not a valid instruction.
 */
RZ_IPI bool a32_assemble(RZ_NONNULL const char *str, ut64 pc, RZ_NONNULL RZ_OUT ut32 *code) {
	rz_return_val_if_fail(str && code, false);
	char buf[256];
	rz_str_ncpy(buf, rz_str_trim_head_ro(str), sizeof(buf));
	rz_str_trim_tail(buf);
	char *operands = buf;
	while (*operands && !IS_WHITECHAR(*operands)) {
		operands++;
	}
	if (*operands) {
		*operands++ = '\0';
	}
	if (buf[0] == 'v') {
		return a32v_assemble(buf, operands, pc, code);
	}
	A32Insn in = { .pc = pc };
	bool s = false;
	in.op = a32_find(buf, &in.cond, &s);
	if (!in.op) {
		return false;
	}
	in.argc = a32_split(operands, in.argv);
	if (in.argc < 0) {
		return false;
	}
	in.code = in.op->code | (s ? A32_BIT_S : 0);
	if (!(in.op->flags & F_UNCOND)) {
		in.code = (in.code & 0x0fffffff) | (ut32)in.cond << 28;
	}
	if (!a32_encode(&in)) {
		return false;
	}
	*code = in.code;
	return true;
}
