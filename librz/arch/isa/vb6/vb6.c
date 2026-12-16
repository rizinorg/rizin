// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"

/// Entries of a counted list shown before eliding the rest.
#define VB6_LIST_DISPLAY_MAX 16

// A digit is a literal width, 'a' a frame offset and 's', 'c' and 'x' index
// the constant pool (value, address or callee). Branches, error handlers and
// Resume use procedure offsets ('l', 'e', 'r'). A '*' introduces a counted
// payload ending in a list of frame slots, labels, names, DISPIDs or raw bytes.
#define OP(name, type, fmt) { name, RZ_ANALYSIS_OP_TYPE_##type, fmt }
static const Vb6Opcode opcodes[VB6_TABLE_COUNT][VB6_TABLE_SIZE] = {
#include "opcodes.inc"
};
#undef OP

static int field_width(char field) {
	switch (field) {
	case '1':
	case 'B':
		return sizeof(ut8);
	case '4':
	case 'D':
		return sizeof(ut32);
	case '8':
		return sizeof(ut64);
	default:
		return sizeof(ut16);
	}
}

static ut64 read_field(RZ_NONNULL const ut8 *buf, int width) {
	switch (width) {
	case sizeof(ut8):
		return rz_read_le8(buf);
	case sizeof(ut16):
		return rz_read_le16(buf);
	case sizeof(ut32):
		return rz_read_le32(buf);
	default:
		return rz_read_le64(buf);
	}
}

/**
 * \brief Decode one complete instruction without consuming a partial prefix or operand.
 *
 * A counted record gives the bytes after its count, including any fixed
 * operands before its list. The entire record is validated before it is exposed.
 * \return Size on success, -1 for invalid data or the negated input size needed.
 */
static int decode_opcode(RZ_NONNULL RZ_OUT Vb6Instruction *insn, RZ_NONNULL const ut8 *buf, int len) {
	if (len < 1) {
		return -1;
	}
	// A lead byte selects the table of the next byte.
	bool lead = buf[0] >= VB6_LEAD_FIRST;
	int pos = lead ? 2 : 1;
	if (len < pos) {
		return -pos;
	}
	unsigned table = lead ? buf[0] - VB6_LEAD_FIRST + 1 : 0;
	ut8 index = buf[pos - 1];
	insn->opcode = &opcodes[table][index];
	if (!insn->opcode->name) {
		return -1;
	}
	insn->id = lead ? ((ut16)buf[0] << 8) | index : index;
	const char *fmt = insn->opcode->format;
	bool counted = *fmt == '*';
	if (counted) {
		fmt++;
		if (len - pos < (int)sizeof(ut16)) {
			return -(pos + (int)sizeof(ut16));
		}
		int bytes = rz_read_le16(buf + pos);
		pos += sizeof(ut16);
		if (bytes > len - pos) {
			return -(pos + bytes);
		}
		len = pos + bytes;
	}
	for (size_t i = 0; fmt[i]; i++) {
		int width = field_width(fmt[i]);
		if (counted && !fmt[i + 1]) {
			if ((len - pos) % width) {
				return -1;
			}
			insn->list = buf + pos;
			insn->list_offset = pos;
			insn->count = (len - pos) / width;
			pos = len;
			break;
		}
		if (width > len - pos) {
			return counted ? -1 : -(pos + width);
		}
		insn->args[i] = read_field(buf + pos, width);
		pos += width;
	}
	return insn->size = pos;
}

/**
 * \brief Decode one instruction of a raw P-code stream.
 * \return Size on success, -1 for invalid data or the negated input size needed.
 */
RZ_IPI int vb6_decode(RZ_NONNULL RZ_OUT Vb6Instruction *insn, RZ_NONNULL const ut8 *buf, int len) {
	rz_return_val_if_fail(insn && buf, -1);
	memset(insn, 0, sizeof(*insn));
	// Labels are offsets from byte zero, and any 16-bit label is inside the stream.
	insn->extent = UT16_MAX + 1;
	return decode_opcode(insn, buf, len);
}

/** \brief Branches must stay inside the current procedure, before its descriptor. */
RZ_IPI ut64 vb6_branch_target(RZ_NONNULL const Vb6Instruction *insn, char kind, ut16 offset) {
	// Both instructions reserve the two highest values. Only OnErrorGoto
	// treats zero as an error mode. Resume can target the first instruction.
	bool handler = kind == 'e' || kind == 'r';
	if ((kind == 'e' && !offset) || (handler && (offset == VB6_LABEL_RESUME || offset == VB6_LABEL_RESUME_NEXT))) {
		return UT64_MAX;
	}
	return offset < insn->extent ? insn->base + offset : UT64_MAX;
}

static void format_operand(RZ_NONNULL const Vb6Instruction *insn, RZ_NONNULL RzStrBuf *out, char kind, ut64 value) {
	switch (kind) {
	case 'a':
	case 'F': {
		int offset = (st16)value;
		rz_strbuf_appendf(out, "[ebp %c 0x%x]", offset < 0 ? '-' : '+', abs(offset));
		return;
	}
	case 'N':
	case 's':
	case 'c':
	case 'x':
		rz_strbuf_appendf(out, "pool[0x%" PFMT64x "]", value);
		return;
	case 'e':
	case 'r':
	case 'l':
	case 'L': {
		ut64 target = vb6_branch_target(insn, kind, value);
		if (target != UT64_MAX) {
			value = target;
		}
		break;
	}
	}
	rz_strbuf_appendf(out, "0x%" PFMT64x, value);
}

/** \brief Keep display cost bounded even for a large inline descriptor or jump table. */
RZ_IPI void vb6_format(RZ_NONNULL const Vb6Instruction *insn, RZ_NONNULL RZ_OUT RzStrBuf *out) {
	rz_strbuf_set(out, insn->opcode->name);
	const char *fmt = insn->opcode->format;
	if (*fmt == '*') {
		fmt++;
	}
	for (size_t i = 0; fmt[i]; i++) {
		rz_strbuf_append(out, i ? ", " : " ");
		if (!insn->list || fmt[i + 1]) {
			format_operand(insn, out, fmt[i], insn->args[i]);
			continue;
		}
		int width = field_width(fmt[i]);
		rz_strbuf_append(out, "{");
		for (size_t j = 0; j < insn->count; j++) {
			if (j == VB6_LIST_DISPLAY_MAX) {
				rz_strbuf_appendf(out, ", ... (%u total)", (unsigned)insn->count);
				break;
			}
			if (j) {
				rz_strbuf_append(out, ", ");
			}
			ut64 value = read_field(insn->list + j * width, width);
			format_operand(insn, out, fmt[i], value);
		}
		rz_strbuf_append(out, "}");
	}
}
