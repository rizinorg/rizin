// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <errno.h>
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
			insn->callee = local_callee(obj, pe, b, value);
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

static void skip_ws(const char **p) {
	while (**p && IS_WHITECHAR(**p)) {
		(*p)++;
	}
}

static bool parse_u64_lit(const char **p, ut64 *out) {
	skip_ws(p);
	const char *s = *p;
	if (!*s || *s == '-' || *s == '+') {
		return false;
	}
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 0);
	if (errno || end == s) {
		return false;
	}
	*p = end;
	*out = (ut64)v;
	return true;
}

static bool parse_s64_lit(const char **p, st64 *out) {
	skip_ws(p);
	const char *s = *p;
	if (!*s) {
		return false;
	}
	char *end = NULL;
	errno = 0;
	long long v = strtoll(s, &end, 0);
	if (errno || end == s) {
		return false;
	}
	*p = end;
	*out = (st64)v;
	return true;
}

static bool emit_field(RZ_NONNULL RzStrBuf *buf, char kind, ut64 value) {
	ut8 raw[sizeof(ut64)];
	int width = field_width(kind);
	switch (width) {
	case sizeof(ut8):
		rz_write_le8(raw, (ut8)value);
		break;
	case sizeof(ut16):
		rz_write_le16(raw, (ut16)value);
		break;
	case sizeof(ut32):
		rz_write_le32(raw, (ut32)value);
		break;
	default:
		rz_write_le64(raw, value);
		break;
	}
	return rz_strbuf_append_n(buf, (const char *)raw, width);
}

static RzAsmAssembleStatus parse_frame_operand(const char **p, ut64 *out, RZ_NULLABLE RZ_OUT char **error) {
	skip_ws(p);
	if (**p == '[') {
		(*p)++;
		skip_ws(p);
		if (rz_str_ncasecmp(*p, "ebp", 3) || (IS_ALPHANUM((*p)[3]) || (*p)[3] == '_')) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ebp frame reference");
		}
		*p += 3;
		skip_ws(p);
		st64 disp = 0;
		if (**p == '+' || **p == '-') {
			int sign = **p == '-' ? -1 : 1;
			(*p)++;
			ut64 mag = 0;
			if (!parse_u64_lit(p, &mag)) {
				return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid frame offset");
			}
			if (sign < 0) {
				if (mag > (ut64)ST16_MAX + 1) {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: frame offset out of range");
				}
				disp = -(st64)mag;
			} else {
				if (mag > (ut64)ST16_MAX) {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: frame offset out of range");
				}
				disp = (st64)mag;
			}
			skip_ws(p);
		}
		if (**p != ']') {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ']' in frame operand");
		}
		(*p)++;
		*out = (ut16)(st16)disp;
		return RZ_ASM_ASSEMBLE_OK;
	}
	st64 val = 0;
	if (!parse_s64_lit(p, &val)) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid frame operand");
	}
	if (val < ST16_MIN || val > UT16_MAX) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: frame operand out of range");
	}
	*out = (ut16)val;
	return RZ_ASM_ASSEMBLE_OK;
}

static bool resolve_callee_pool_index(RZ_NONNULL RzBinObject *obj, RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL const Vb6Procedure *proc, ut64 target, ut64 *idx_out) {
	for (ut32 i = 0; i < proc->constants; i++) {
		ut32 value = 0;
		if (!rz_buf_read_le32_at(b, proc->pool + sizeof(value) * i, &value) || !value) {
			continue;
		}
		ut64 callee = local_callee(obj, pe, b, value);
		if (callee == target) {
			*idx_out = i;
			return true;
		}
	}
	return false;
}

static RzAsmAssembleStatus parse_operand(char kind, const char **p, RZ_NULLABLE RzBinObject *obj, RZ_NULLABLE const PeObj *pe, RZ_NULLABLE RzBuffer *b, RZ_NULLABLE const Vb6Procedure *proc, ut64 base, ut32 extent, ut64 *out, RZ_NULLABLE RZ_OUT char **error) {
	skip_ws(p);
	switch (kind) {
	case 'a':
	case 'F':
		return parse_frame_operand(p, out, error);
	case 'N':
	case 's':
	case 'c':
	case 'x': {
		if (!rz_str_ncasecmp(*p, "pool", 4)) {
			const char *q = *p + 4;
			skip_ws(&q);
			if (*q == '[') {
				q++;
				ut64 idx = 0;
				if (!parse_u64_lit(&q, &idx)) {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid pool index");
				}
				skip_ws(&q);
				if (*q != ']') {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ']' after pool index");
				}
				if (idx > UT16_MAX) {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: pool index out of range");
				}
				*p = q + 1;
				*out = idx;
				return RZ_ASM_ASSEMBLE_OK;
			}
		}
		ut64 val = 0;
		if (!parse_u64_lit(p, &val)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid pool operand");
		}
		if (kind == 'x' && val > UT16_MAX && obj && pe && b && proc &&
			resolve_callee_pool_index(obj, pe, b, proc, val, out)) {
			return RZ_ASM_ASSEMBLE_OK;
		}
		if (val > UT16_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: pool index out of range");
		}
		*out = val;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case 'e':
	case 'r':
	case 'l':
	case 'L': {
		ut64 val = 0;
		if (!parse_u64_lit(p, &val)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid branch target");
		}
		if (proc && val >= base && val - base < extent) {
			val -= base;
		}
		if (val > UT16_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: branch target out of range");
		}
		*out = val;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case '1':
	case 'B': {
		st64 val = 0;
		if (!parse_s64_lit(p, &val)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid byte immediate");
		}
		if (val < ST8_MIN || val > UT8_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: byte immediate out of range");
		}
		*out = (ut8)val;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case '2': {
		st64 val = 0;
		if (!parse_s64_lit(p, &val)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid 16-bit immediate");
		}
		if (val < ST16_MIN || val > UT16_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: 16-bit immediate out of range");
		}
		*out = (ut16)val;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case '4':
	case 'D': {
		st64 val = 0;
		if (!parse_s64_lit(p, &val)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid 32-bit immediate");
		}
		if (val < ST32_MIN || val > (st64)UT32_MAX) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: 32-bit immediate out of range");
		}
		*out = (ut32)val;
		return RZ_ASM_ASSEMBLE_OK;
	}
	case '8': {
		if (**p == '-') {
			st64 sval = 0;
			if (!parse_s64_lit(p, &sval)) {
				return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid 64-bit immediate");
			}
			*out = (ut64)sval;
			return RZ_ASM_ASSEMBLE_OK;
		}
		if (!parse_u64_lit(p, out)) {
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: invalid 64-bit immediate");
		}
		return RZ_ASM_ASSEMBLE_OK;
	}
	default:
		return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
	}
}

static inline ut8 ascii_lower(ut8 c) {
	return (c >= 'A' && c <= 'Z') ? (ut8)(c + ('a' - 'A')) : c;
}

static bool find_opcode_by_name(RZ_NONNULL const char *name, size_t len, RZ_OUT unsigned *table_out, RZ_OUT unsigned *index_out) {
	if (!len) {
		return false;
	}
	ut8 first = ascii_lower((ut8)name[0]);
	for (unsigned t = 0; t < VB6_TABLE_COUNT; t++) {
		unsigned limit = t ? VB6_TABLE_SIZE : VB6_LEAD_FIRST;
		for (unsigned idx = 0; idx < limit; idx++) {
			const char *opname = opcodes[t][idx].name;
			if (!opname || ascii_lower((ut8)opname[0]) != first) {
				continue;
			}
			size_t i = 1;
			while (i < len && opname[i] && ascii_lower((ut8)opname[i]) == ascii_lower((ut8)name[i])) {
				i++;
			}
			if (i == len && !opname[i]) {
				*table_out = t;
				*index_out = idx;
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief Assemble one VB6 P-code instruction into \p out using the opcode table.
 */
RZ_IPI RzAsmAssembleStatus vb6_assemble(RZ_NULLABLE RzBin *bin, ut64 addr, RZ_NONNULL const char *text, RZ_NONNULL RZ_OUT RzStrBuf *out, RZ_NULLABLE RZ_OUT char **error) {
	rz_return_val_if_fail(text && out, RZ_ASM_ASSEMBLE_INTERNAL_ERROR);
	const char *p = text;
	skip_ws(&p);
	const char *mnem = p;
	while (*p && !IS_WHITECHAR(*p)) {
		p++;
	}
	size_t mnem_len = (size_t)(p - mnem);
	if (!mnem_len) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "vb6: empty instruction");
	}
	unsigned table = 0;
	unsigned index = 0;
	if (!find_opcode_by_name(mnem, mnem_len, &table, &index)) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "vb6: unknown mnemonic '%.*s'", (int)mnem_len, mnem);
	}

	RzBinFile *bf = bin ? rz_bin_cur(bin) : NULL;
	RzBinObject *obj = bf && bf->o && bf->o->plugin && RZ_STR_EQ(bf->o->plugin->name, "vb6") ? bf->o : NULL;
	const PeObj *pe = obj ? obj->bin_obj : NULL;
	const Vb6Procedure *proc = NULL;
	ut64 base = 0;
	ut32 extent = UT16_MAX + 1;
	if (obj && pe && pe->vb6 && bf->buf) {
		ut64 va = addr - obj->baddr_shift;
		proc = vb6_find_procedure(pe->vb6, va);
		if (proc) {
			base = rz_bin_object_addr_with_base(obj, proc->vaddr);
			extent = proc->size;
		}
	}

	ut8 lead_bytes[2];
	size_t op_len = 0;
	if (table) {
		lead_bytes[op_len++] = (ut8)(VB6_LEAD_FIRST + table - 1);
	}
	lead_bytes[op_len++] = (ut8)index;
	if (!rz_strbuf_setbin(out, lead_bytes, op_len)) {
		return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
	}

	const char *fmt = opcodes[table][index].format;
	bool counted = *fmt == '*';
	if (counted) {
		fmt++;
		RzStrBuf payload;
		rz_strbuf_init(&payload);
		for (size_t i = 0; fmt[i]; i++) {
			if (i) {
				skip_ws(&p);
				if (*p != ',') {
					rz_strbuf_fini(&payload);
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ',' between operands");
				}
				p++;
			}
			if (!fmt[i + 1]) {
				skip_ws(&p);
				if (*p != '{') {
					rz_strbuf_fini(&payload);
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected '{' for counted list");
				}
				p++;
				skip_ws(&p);
				bool first = true;
				while (*p && *p != '}') {
					if (!first) {
						if (*p != ',') {
							rz_strbuf_fini(&payload);
							return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ',' in list");
						}
						p++;
					}
					first = false;
					ut64 elem = 0;
					RzAsmAssembleStatus st = parse_operand(fmt[i], &p, obj, pe, bf ? bf->buf : NULL, proc, base, extent, &elem, error);
					if (st != RZ_ASM_ASSEMBLE_OK) {
						rz_strbuf_fini(&payload);
						return st;
					}
					if (!emit_field(&payload, fmt[i], elem)) {
						rz_strbuf_fini(&payload);
						return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
					}
					skip_ws(&p);
				}
				if (*p != '}') {
					rz_strbuf_fini(&payload);
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: unterminated '{' list");
				}
				p++;
				break;
			}
			ut64 val = 0;
			RzAsmAssembleStatus st = parse_operand(fmt[i], &p, obj, pe, bf ? bf->buf : NULL, proc, base, extent, &val, error);
			if (st != RZ_ASM_ASSEMBLE_OK) {
				rz_strbuf_fini(&payload);
				return st;
			}
			if (!emit_field(&payload, fmt[i], val)) {
				rz_strbuf_fini(&payload);
				return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
			}
		}
		size_t bin_len = 0;
		const ut8 *pbytes = rz_strbuf_getbin(&payload, &bin_len);
		if (bin_len > UT16_MAX) {
			rz_strbuf_fini(&payload);
			return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_OUT_OF_RANGE, "vb6: counted payload exceeds 65535 bytes");
		}
		if (!emit_field(out, '2', (ut64)bin_len) ||
			(bin_len > 0 && (!pbytes || !rz_strbuf_append_n(out, (const char *)pbytes, bin_len)))) {
			rz_strbuf_fini(&payload);
			return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
		}
		rz_strbuf_fini(&payload);
	} else {
		for (size_t i = 0; fmt[i]; i++) {
			if (i) {
				skip_ws(&p);
				if (*p != ',') {
					return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: expected ',' between operands");
				}
				p++;
			}
			ut64 val = 0;
			RzAsmAssembleStatus st = parse_operand(fmt[i], &p, obj, pe, bf ? bf->buf : NULL, proc, base, extent, &val, error);
			if (st != RZ_ASM_ASSEMBLE_OK) {
				return st;
			}
			if (!emit_field(out, fmt[i], val)) {
				return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
			}
		}
	}

	skip_ws(&p);
	if (*p) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_OPERANDS, "vb6: unexpected trailing tokens '%s'", p);
	}
	return RZ_ASM_ASSEMBLE_OK;
}
