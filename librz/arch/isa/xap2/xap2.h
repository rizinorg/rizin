// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file xap2.h
 * Decoder of the Cambridge Consultants XAP2 (CSR BlueCore) instruction set.
 *
 * Every XAP2 instruction is one 16-bit little endian word:
 *
 *     15      8 7    4 3   2 1    0
 *     | operand | opcode | reg | mode |
 *
 * The 8-bit operand is sign extended. Up to two prefix words (low byte 0x00)
 * extend it to 16 and 24 bits: 0x0000 is both `nop` and a prefix of value 0.
 * The `unsigned` word (0x0009) selects the unsigned variant of mult, div and
 * the right shift. The decoder joins these words with the instruction they
 * modify, so one decoded instruction spans 2 to 8 bytes.
 *
 * Code memory is addressed in 16-bit words: the decoder returns code targets
 * as byte addresses (word address * 2). Data memory is a separate 16-bit word
 * addressed space: data addresses and offsets are returned as encoded.
 */

#ifndef XAP2_H
#define XAP2_H

#include <rz_types.h>
#include <rz_util/rz_strbuf.h>
#include <rz_asm.h>

#define XAP2_WORD_SIZE     2 ///< size in bytes of one instruction word
#define XAP2_MAX_PREFIXES  2 ///< prefix words that can extend one operand
#define XAP2_INSN_MAX_SIZE ((1 + XAP2_MAX_PREFIXES + 1) * XAP2_WORD_SIZE) ///< unsigned + prefixes + opcode

typedef enum {
	XAP2_OP_INVALID = 0,
	XAP2_OP_NOP,
	XAP2_OP_PREFIX, ///< prefix word that does not belong to an instruction
	XAP2_OP_UNSIGNED, ///< `unsigned` word that does not belong to an instruction
	XAP2_OP_BRK,
	XAP2_OP_SLEEP,
	XAP2_OP_SIF,
	XAP2_OP_RTI,
	XAP2_OP_RTS,
	XAP2_OP_BRXL,
	XAP2_OP_BC,
	XAP2_OP_BC2,
	XAP2_OP_PRINT,
	XAP2_OP_TRAP, ///< BlueLab VM firmware call `trap #n`, the word 0xnn09 (CSR source: `DC ((256*n)+9)`)
	XAP2_OP_ENTER,
	XAP2_OP_ENTERL,
	XAP2_OP_LEAVE,
	XAP2_OP_LEAVEL,
	XAP2_OP_LD,
	XAP2_OP_ST,
	XAP2_OP_ADD,
	XAP2_OP_ADDC,
	XAP2_OP_SUB,
	XAP2_OP_SUBC,
	XAP2_OP_NADD,
	XAP2_OP_CMP,
	XAP2_OP_OR,
	XAP2_OP_AND,
	XAP2_OP_XOR,
	XAP2_OP_SMULT,
	XAP2_OP_UMULT,
	XAP2_OP_SDIV,
	XAP2_OP_UDIV,
	XAP2_OP_TST,
	XAP2_OP_ASL,
	XAP2_OP_ASR,
	XAP2_OP_LSR,
	XAP2_OP_ROL,
	XAP2_OP_ROR,
	XAP2_OP_BRA,
	XAP2_OP_BLT,
	XAP2_OP_BPL,
	XAP2_OP_BMI,
	XAP2_OP_BNE,
	XAP2_OP_BEQ,
	XAP2_OP_BCC,
	XAP2_OP_BCS,
	XAP2_OP_BGT,
	XAP2_OP_BGE,
	XAP2_OP_BLE,
	XAP2_OP_BCZ,
	XAP2_OP_BSR,
	XAP2_OP_COUNT, ///< number of opcodes
} Xap2Opcode;

typedef enum {
	XAP2_REG_NONE = 0,
	XAP2_REG_AH,
	XAP2_REG_AL,
	XAP2_REG_X,
	XAP2_REG_Y,
	XAP2_REG_XH,
	XAP2_REG_FLAGS,
	XAP2_REG_UX,
	XAP2_REG_UY,
} Xap2Register;

typedef enum {
	XAP2_OPERAND_NONE = 0,
	XAP2_OPERAND_IMMEDIATE, ///< `#value`
	XAP2_OPERAND_DIRECT, ///< `@address`: data memory at address (branches jump through it)
	XAP2_OPERAND_INDEXED, ///< `@(offset, X|Y)`: data memory at index + offset (branches jump through it)
	XAP2_OPERAND_RELATIVE, ///< branch target relative to the instruction word
	XAP2_OPERAND_X_RELATIVE, ///< `offset, X`: branch to the code word X + offset
} Xap2OperandMode;

typedef struct {
	Xap2Opcode opcode;
	Xap2Register reg; ///< register operand, XAP2_REG_NONE when there is none
	Xap2OperandMode mode; ///< addressing mode of the memory/immediate operand
	Xap2Register index; ///< index register of XAP2_OPERAND_INDEXED
	st32 value; ///< immediate, data address, offset or prefix value, sign extended
	ut64 target; ///< byte address of a XAP2_OPERAND_RELATIVE branch target
	ut8 n_prefixes; ///< prefix words joined with the instruction
	bool is_unsigned; ///< the `unsigned` word is joined with the instruction
	ut8 size; ///< size in bytes, prefixes included
} Xap2Insn;

RZ_IPI bool xap2_decode(RZ_NONNULL RZ_OUT Xap2Insn *insn, RZ_NONNULL RZ_BORROW const ut8 *buf, size_t len, ut64 addr);
RZ_IPI const char *xap2_register_name(Xap2Register reg);
RZ_IPI const char *xap2_mnemonic(Xap2Opcode opcode);
RZ_IPI bool xap2_insn_to_string(RZ_NONNULL const Xap2Insn *insn, RZ_NONNULL RZ_OUT RzStrBuf *sb);

RZ_IPI RzAsmAssembleStatus xap2_encode(RZ_NONNULL const Xap2Insn *insn, ut64 addr, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error);
RZ_IPI RzAsmAssembleStatus xap2_assemble(RZ_NONNULL const char *text, ut64 addr, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size, RZ_NULLABLE RZ_OUT char **error);

#endif /* XAP2_H */
