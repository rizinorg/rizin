// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include "../../../bin/format/pe/vb6.h"

// A digit is a literal width, 'a' a frame offset and 's', 'c' and 'x' index
// the constant pool (value, address or callee). Branches, error handlers and
// Resume use procedure offsets ('l', 'e', 'r'). A '*' introduces a counted
// payload ending in a list of frame slots, labels, names, DISPIDs or raw bytes.
#define OP(name, type, fmt) { name, RZ_ANALYSIS_OP_TYPE_##type, fmt }
static const Vb6Opcode opcodes[6][256] = {
#include "opcodes.inc"
};
#undef OP

static int field_width(char field) {
	switch (field) {
	case '1':
	case 'B':
		return 1;
	case '4':
	case 'D':
		return 4;
	case '8':
		return 8;
	default:
		return 2;
	}
}

static ut64 read_field(const ut8 *buf, int width) {
	switch (width) {
	case 1:
		return buf[0];
	case 2:
		return rz_read_le16(buf);
	case 4:
		return rz_read_le32(buf);
	default:
		return rz_read_le64(buf);
	}
}

/**
 * \brief Decode one complete instruction without consuming a partial prefix or operand.
 *
 * A variable-length record counts bytes after the length word, including any
 * fixed operands before its list. Validate the entire record before exposing it.
 * \return Size on success, -1 for invalid data or the negated input size needed.
 */
static int decode_opcode(Vb6Instruction *insn, const ut8 *buf, int len) {
	if (len < 1) {
		return -1;
	}
	if (buf[0] >= 0xfb && len < 2) {
		return -2;
	}
	unsigned table = buf[0] >= 0xfb ? buf[0] - 0xfa : 0;
	int pos = table ? 2 : 1;
	ut8 index = buf[pos - 1];
	insn->opcode = &opcodes[table][index];
	if (!insn->opcode->name) {
		return -1;
	}
	insn->id = table ? ((ut16)buf[0] << 8) | index : index;
	const char *fmt = insn->opcode->format;
	bool variable = *fmt == '*';
	if (variable) {
		fmt++;
		if (len - pos < 2) {
			return -(pos + 2);
		}
		int bytes = rz_read_le16(buf + pos);
		pos += 2;
		if (bytes > len - pos) {
			return -(pos + bytes);
		}
		len = pos + bytes;
	}
	for (size_t i = 0; fmt[i]; i++) {
		int width = field_width(fmt[i]);
		if (variable && !fmt[i + 1]) {
			if ((len - pos) % width) {
				return -1;
			}
			insn->list = buf + pos;
			insn->count = (len - pos) / width;
			pos = len;
			break;
		}
		if (width > len - pos) {
			return variable ? -1 : -(pos + width);
		}
		insn->args[i] = read_field(buf + pos, width);
		pos += width;
	}
	return insn->size = pos;
}

/** \brief Only follow a pool call into code when the thunk names a known descriptor. */
static ut64 local_callee(RzBinObject *obj, RzBinPEObj *pe, ut64 va) {
	RzBinMap *map = rz_bin_object_get_map_at(obj, va, true);
	ut8 stub[12];
	if (!map) {
		return UT64_MAX;
	}
	ut64 delta = va - rz_bin_object_addr_with_base(obj, map->vaddr);
	if (delta > map->psize || sizeof(stub) > map->psize - delta ||
		rz_buf_read_at(pe->b, map->paddr + delta, stub, sizeof(stub)) != sizeof(stub)) {
		return UT64_MAX;
	}
	ut32 desc = vb6_thunk_descriptor(stub);
	const Vb6Procedure *callee = desc ? vb6_find_procedure(pe->vb6, desc - 1) : NULL;
	if (!callee || callee->vaddr + callee->size != desc) {
		return UT64_MAX;
	}
	return rz_bin_object_addr_with_base(obj, callee->vaddr);
}

static void resolve_pool(Vb6Instruction *insn, RzBinObject *obj, const Vb6Procedure *proc) {
	RzBinPEObj *pe = obj->bin_obj;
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
		if (index >= proc->constants || !rz_buf_read_le32_at(pe->b, proc->pool + 4 * index, &value)) {
			return;
		}
		ut64 va = rz_bin_object_addr_with_base(obj, value);
		if (!value || !rz_bin_object_get_map_at(obj, va, true)) {
			return;
		}
		insn->ptr = va;
		if (fmt[i] == 'x') {
			insn->callee = local_callee(obj, pe, va);
		}
		return;
	}
}

/**
 * \brief Use the containing procedure for both relative labels and constant-pool indices.
 *
 * A raw stream has an implicit origin of zero. In a VB6 image a read may
 * include a trailing descriptor, which is never part of the instruction.
 */
RZ_IPI int vb6_decode(Vb6Instruction *insn, RZ_NULLABLE RzBin *bin, ut64 addr, const ut8 *buf, int len) {
	insn->ptr = UT64_MAX;
	insn->callee = UT64_MAX;
	RzBinObject *obj = bin ? rz_bin_cur_object(bin) : NULL;
	if (!obj || !obj->plugin || !RZ_STR_EQ(obj->plugin->name, "vb6")) {
		insn->extent = UT16_MAX + 1;
		return decode_opcode(insn, buf, len);
	}
	RzBinPEObj *pe = obj->bin_obj;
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
	resolve_pool(insn, obj, proc);
	return size;
}

/** \brief Branches must stay inside the current procedure, before its descriptor. */
RZ_IPI ut64 vb6_branch_target(const Vb6Instruction *insn, char kind, ut16 offset) {
	// Both instructions reserve the two highest values. Only OnErrorGoto
	// treats zero as an error mode. Resume can target the first instruction.
	if ((kind == 'e' && !offset) || ((kind == 'e' || kind == 'r') && offset >= UT16_MAX - 1)) {
		return UT64_MAX;
	}
	return offset < insn->extent ? insn->base + offset : UT64_MAX;
}

static void format_operand(const Vb6Instruction *insn, RzStrBuf *out, char kind, ut64 value) {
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
RZ_IPI void vb6_format(const Vb6Instruction *insn, RzStrBuf *out) {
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
			if (j == 16) {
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
