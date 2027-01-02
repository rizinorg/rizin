// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_endian.h>
#include "dcpu16.h"

static ut8 first_operand(ut16 word) {
	return (word >> 4) & 0x3f;
}

static ut8 source_operand(ut16 word) {
	return word >> 10;
}

/**
 * \brief Return the length in bytes, even when only the first word of a skipped
 * instruction is available. Non-basic instructions have just one operand.
 */
RZ_IPI int dcpu16_instruction_size(ut16 word) {
	bool extra_a = (word & 0xf) && dcpu16_needs_word(first_operand(word));
	return DCPU16_WORD_BYTES * (1 + extra_a + dcpu16_needs_word(source_operand(word)));
}

static Dcpu16Operand decode_operand(ut8 code, const ut8 *extra) {
	static const char *const regs[] = { "a", "b", "c", "x", "y", "z", "i", "j" };
	Dcpu16Operand arg = { 0 };
	if (dcpu16_needs_word(code)) {
		arg.value = rz_read_le16(extra);
	}
	if (code < DCPU16_POP) {
		arg.type = (Dcpu16OperandType)(code & ~7);
		arg.reg = regs[code & 7];
	} else if (code >= DCPU16_SHORT) {
		arg.type = DCPU16_LITERAL;
		arg.value = code - DCPU16_SHORT;
	} else {
		arg.type = (Dcpu16OperandType)code;
		if (code <= DCPU16_SP) {
			arg.reg = "sp";
		} else if (code == DCPU16_PC) {
			arg.reg = "pc";
		} else if (code == DCPU16_O) {
			arg.reg = "o";
		}
	}
	return arg;
}

/**
 * \brief Decode a little-endian instruction. Return its byte count, -1 for a
 * reserved opcode, or the negated number of bytes needed for a short buffer.
 */
RZ_IPI int dcpu16_decode(RZ_OUT RZ_NONNULL Dcpu16Instruction *insn, RZ_NONNULL const ut8 *buf, int len) {
	if (len < DCPU16_WORD_BYTES) {
		return -DCPU16_WORD_BYTES;
	}
	ut16 word = rz_read_le16(buf);
	Dcpu16Opcode opcode = (Dcpu16Opcode)(word & 0xf);
	if (!opcode) {
		if ((word & 0x3ff) != DCPU16_JSR) {
			return -1;
		}
		opcode = DCPU16_JSR;
	}
	int size = dcpu16_instruction_size(word);
	if (len < size) {
		return -size;
	}
	insn->opcode = opcode;
	insn->a = (Dcpu16Operand){ 0 };
	const ut8 *extra = buf + DCPU16_WORD_BYTES;
	if (opcode != DCPU16_JSR) {
		ut8 code = first_operand(word);
		insn->a = decode_operand(code, extra);
		if (dcpu16_needs_word(code)) {
			extra += DCPU16_WORD_BYTES;
		}
	}
	insn->b = decode_operand(source_operand(word), extra);
	return size;
}

static void format_operand(RzStrBuf *out, const Dcpu16Operand *arg) {
	switch (arg->type) {
	case DCPU16_INDIRECT:
		rz_strbuf_appendf(out, "[%s]", arg->reg);
		break;
	case DCPU16_INDEXED:
		rz_strbuf_appendf(out, "[%s + %#x]", arg->reg, arg->value);
		break;
	case DCPU16_MEMORY:
		rz_strbuf_appendf(out, "[%#x]", arg->value);
		break;
	case DCPU16_LITERAL:
		rz_strbuf_appendf(out, "%#x", arg->value);
		break;
	case DCPU16_POP:
		rz_strbuf_append(out, "pop");
		break;
	case DCPU16_PEEK:
		rz_strbuf_append(out, "peek");
		break;
	case DCPU16_PUSH:
		rz_strbuf_append(out, "push");
		break;
	default:
		rz_strbuf_append(out, arg->reg);
		break;
	}
}

/** \brief Return the mnemonic for a decoded v1.1 opcode. */
RZ_IPI const char *dcpu16_mnemonic(Dcpu16Opcode opcode) {
	static const char *const names[] = {
		"invalid", "set", "add", "sub", "mul", "div", "mod", "shl", "shr",
		"and", "bor", "xor", "ife", "ifn", "ifg", "ifb", "jsr"
	};
	return names[opcode];
}

/** \brief Use the same operand spelling for disassembly and analysis. */
RZ_IPI void dcpu16_format(RZ_NONNULL RzStrBuf *out, RZ_NONNULL const Dcpu16Instruction *insn) {
	rz_strbuf_set(out, dcpu16_mnemonic(insn->opcode));
	rz_strbuf_append(out, " ");
	if (insn->opcode != DCPU16_JSR) {
		format_operand(out, &insn->a);
		rz_strbuf_append(out, ", ");
	}
	format_operand(out, &insn->b);
}
