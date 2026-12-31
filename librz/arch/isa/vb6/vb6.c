// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include "../../../bin/format/pe/vb6.h"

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

/** \brief Only follow a pool call into code when the thunk names a known descriptor. */
static ut64 local_callee(RZ_NONNULL RzBinObject *obj, RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk) {
	// The sections of the image give the offset in the file, unlike the maps, which add the load address.
	ut8 stub[VB6_THUNK_SIZE];
	if (!vb6_read(pe, b, thunk, stub, sizeof(stub))) {
		return UT64_MAX;
	}
	ut32 desc = vb6_thunk_descriptor(stub);
	const Vb6Procedure *callee = desc ? vb6_find_procedure(pe->vb6, desc - 1) : NULL;
	if (!callee || callee->vaddr + callee->size != desc) {
		return UT64_MAX;
	}
	return rz_bin_object_addr_with_base(obj, callee->vaddr);
}

static void resolve_pool(RZ_NONNULL Vb6Instruction *insn, RZ_NONNULL RzBinObject *obj, RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL const Vb6Procedure *proc) {
	const char *fmt = insn->opcode->format;
	if (*fmt == '*') {
		fmt++;
	}
	for (size_t i = 0; fmt[i]; i++) {
		if (fmt[i] != 'x' && fmt[i] != 'c' && fmt[i] != 's') {
			continue;
		}
		ut64 index = insn->args[i];
		ut32 value;
		if (index >= proc->constants || !rz_buf_read_le32_at(b, proc->pool + sizeof(value) * index, &value) || !value) {
			return;
		}
		ut64 va = rz_bin_object_addr_with_base(obj, value);
		if (!rz_bin_object_get_map_at(obj, va, true)) {
			return;
		}
		insn->ptr = va;
		if (fmt[i] == 'x') {
			// Check pre-indexed external API / IAT thunks first (O(log E), zero I/O);
			// their opcodes (A1/68/FF 25) are disjoint from local ProcCallEngine thunks (BA).
			if (vb6_find_external(pe->vb6, value)) {
				insn->callee = va;
			} else {
				insn->callee = local_callee(obj, pe, b, value);
			}
		}
		return;
	}
}

/**
 * \brief Use the containing procedure for both relative labels and constant-pool indices.
 *
 * A raw stream has an implicit origin of zero. In a VB6 image a read may
 * include a trailing descriptor, which is never part of the instruction.
 * \return Size on success, -1 for invalid data or the negated input size needed.
 */
RZ_IPI int vb6_decode(RZ_NONNULL RZ_OUT Vb6Instruction *insn, RZ_NULLABLE RzBin *bin, ut64 addr, RZ_NONNULL const ut8 *buf, int len) {
	rz_return_val_if_fail(insn && buf, -1);
	memset(insn, 0, sizeof(*insn));
	insn->ptr = UT64_MAX;
	insn->callee = UT64_MAX;
	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	RzBinObject *obj = bf ? bf->o : NULL;
	if (!obj || !obj->plugin || !RZ_STR_EQ(obj->plugin->name, "vb6")) {
		// Any 16-bit label is inside a raw stream.
		insn->extent = UT16_MAX + 1;
		return decode_opcode(insn, buf, len);
	}
	const PeObj *pe = obj->bin_obj;
	if (!pe || !pe->vb6 || !bf->buf) {
		return -1;
	}
	ut64 va = addr - obj->baddr_shift;
	const Vb6Procedure *proc = vb6_find_procedure(pe->vb6, va);
	if (!proc) {
		return -1;
	}
	insn->base = rz_bin_object_addr_with_base(obj, proc->vaddr);
	insn->extent = proc->size;
	if (insn->base > UT64_MAX - proc->size) {
		return -1;
	}
	int left = proc->size - (va - proc->vaddr);
	int size = decode_opcode(insn, buf, RZ_MIN(len, left));
	if (size < 0) {
		return size < -left ? -1 : size;
	}
	resolve_pool(insn, obj, pe, bf->buf, proc);
	return size;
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
		if (kind == 'x' && insn->callee != UT64_MAX) {
			value = insn->callee;
			break;
		}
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
