// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include <rz_util/ht_up.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_utf8.h>

#define VB6_GUITABLE_MIN_SIZE     0x50u
#define VB6_GUITABLE_MAX_SIZE     0x200u
#define VB6_GUITABLE_OBJTYPE_OFF  0x28u
#define VB6_GUITABLE_FORMSIZE_OFF 0x40u
#define VB6_GUITABLE_FORMPTR_OFF  0x48u
#define VB6_FORMDATA_MAGIC        0xccffu
#define VB6_FORMDATA_VERSION      0x0031u
#define VB6_FORMDATA_HEADER_SIZE  0x61u
#define VB6_STD_DATA_FORMAT_MAGIC 0x6b263850u
#define VB6_CTRL_MENU             19u
#define VB6_CTRL_EXTENDER         0xffu
#define VB6_MENU_SUBMENU_OPCODE   7u
#define VB6_MAX_FORMS             256u
#define VB6_MAX_FORM_SIZE         (2u * 1024u * 1024u)
#define VB6_MAX_TOTAL_FORM_BYTES  (8u * 1024u * 1024u)
#define VB6_MAX_FORM_CONTROLS     1024u
#define VB6_MAX_RECORD_PROPS      256u
#define VB6_MAX_LIST_ITEMS        1024u
#define VB6_MAX_FORM_DEPTH        64u
#define VB6_MARKER_NEW_CHILD      0x01u
#define VB6_MARKER_END_CHILDREN   0x02u
#define VB6_MARKER_SIBLING        0x03u
#define VB6_MARKER_FORM_END       0x04u
#define VB6_MARKER_MENU_START     0x05u
#define VB6_PROP_TERMINATOR       0xffu

typedef enum {
	VB6_PROP_FLAG = 0,
	VB6_PROP_BYTE,
	VB6_PROP_INT16,
	VB6_PROP_LONG,
	VB6_PROP_COLOR,
	VB6_PROP_SINGLE,
	VB6_PROP_STR,
	VB6_PROP_TAG_STR,
	VB6_PROP_BOUNDS,
	VB6_PROP_CLIENT_RECT,
	VB6_PROP_SCALE,
	VB6_PROP_FONT,
	VB6_PROP_PICTURE,
	VB6_PROP_DATA_FORMAT,
	VB6_PROP_OBJECT_BLOB,
	VB6_PROP_LIST,
} Vb6PropKind;

typedef struct {
	ut8 ctype;
	ut8 index;
	ut8 kind;
	const char *name;
} Vb6PropDesc;

#define VB6_PROP(ct, idx, k, nm) { ct, idx, VB6_PROP_##k, nm }
static const Vb6PropDesc vb6_prop_table[] = {
#include "vb6_props.inc"
};
#undef VB6_PROP

static const Vb6PropDesc *find_prop_desc(ut8 ctype, ut8 index) {
	ut16 key = ((ut16)ctype << 8) | index;
	size_t lo = 0;
	size_t hi = RZ_ARRAY_SIZE(vb6_prop_table);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		ut16 cur = ((ut16)vb6_prop_table[mid].ctype << 8) | vb6_prop_table[mid].index;
		if (cur == key) {
			return &vb6_prop_table[mid];
		}
		if (cur < key) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

static const char *control_type_name(ut8 ctype) {
	static const char *const names[] = {
		[0] = "PictureBox",
		[1] = "Label",
		[2] = "TextBox",
		[3] = "Frame",
		[4] = "CommandButton",
		[5] = "CheckBox",
		[6] = "OptionButton",
		[7] = "ComboBox",
		[8] = "ListBox",
		[9] = "HScrollBar",
		[10] = "VScrollBar",
		[11] = "Timer",
		[13] = "Form",
		[16] = "DriveListBox",
		[17] = "DirListBox",
		[18] = "FileListBox",
		[19] = "Menu",
		[20] = "MDIForm",
		[22] = "Shape",
		[23] = "Line",
		[24] = "Image",
		[37] = "Data",
		[38] = "OLE",
		[40] = "UserControl",
		[41] = "PropertyPage",
		[42] = "UserDocument",
	};
	if (ctype == VB6_CTRL_EXTENDER) {
		return "ActiveX";
	}
	return ctype < RZ_ARRAY_SIZE(names) && names[ctype] ? names[ctype] : "Unknown";
}

static bool is_printable_ascii(RZ_NONNULL const ut8 *data, size_t len) {
	if (!len) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		ut8 c = data[i];
		if ((c < 0x20 || c >= 0x7f) && c != '\t' && c != '\r' && c != '\n') {
			return false;
		}
	}
	return true;
}

static bool is_printable_utf16(RZ_NONNULL const ut8 *data, size_t bytes) {
	if (!bytes || (bytes & 1)) {
		return false;
	}
	for (size_t i = 0; i < bytes;) {
		if (!data[i + 1] && data[i] < 0x80) {
			ut8 lo = data[i];
			if ((lo >= 0x20 && lo < 0x7f) || lo == '\t' || lo == '\r' || lo == '\n') {
				i += 2;
				continue;
			}
			return false;
		}
		RzCodePoint ch;
		size_t n = rz_utf16le_decode(data + i, bytes - i, &ch, true);
		if (!n || (!rz_unicode_code_point_is_printable(ch) && ch != '\t' && ch != '\r' && ch != '\n')) {
			return false;
		}
		i += n;
	}
	return true;
}

static void free_form_prop(void *elem, void *user) {
	Vb6FormProp *p = elem;
	free(p->name);
	free(p->value);
}

static void free_form_control(void *elem, void *user) {
	Vb6FormControl *c = elem;
	free(c->name);
	free(c->prog_id);
	rz_vector_fini(&c->props);
}

RZ_IPI void vb6_form_fini(void *elem, void *user) {
	Vb6Form *f = elem;
	free(f->name);
	rz_vector_fini(&f->props);
	rz_vector_fini(&f->controls);
}

static bool add_prop(RZ_NONNULL RzVector /*<Vb6FormProp>*/ *props, RZ_NONNULL const char *name, RZ_OWN RZ_NULLABLE char *val, ut32 va, ut64 paddr, ut32 size, bool is_string, bool is_utf16) {
	if (!val) {
		return false;
	}
	if (RZ_STR_EQ(name, "_")) {
		free(val);
		return true;
	}
	Vb6FormProp prop = {
		.name = rz_str_dup(name),
		.value = val,
		.vaddr = va,
		.paddr = paddr,
		.size = size,
		.is_string = is_string,
		.is_utf16 = is_utf16,
	};
	if (!prop.name || !rz_vector_push(props, &prop)) {
		free_form_prop(&prop, NULL);
		return false;
	}
	return true;
}

typedef struct {
	const ut8 *blob;
	ut32 form_va;
	ut64 form_paddr;
	ut32 limit;
} Vb6BlobCtx;

/**
 * \brief Decode a VB6 FormData property stream from \p start up to `0xFF` or \p ctx->limit.
 * \return Offset where decoding stopped (points to `0xFF` when \p *at_term is true).
 */
static ut32 decode_props(RZ_NONNULL const Vb6BlobCtx *ctx, ut8 ctype, ut32 start, RZ_NONNULL RzVector /*<Vb6FormProp>*/ *props, RZ_NULLABLE RZ_OUT bool *at_term, RZ_NULLABLE RZ_OUT bool *has_submenu) {
	const ut8 *b = ctx->blob;
	ut32 pos = start;
	ut32 lim = ctx->limit;
	ut32 count = 0;
	if (at_term) {
		*at_term = false;
	}
	if (has_submenu) {
		*has_submenu = false;
	}
	while (pos < lim && count < VB6_MAX_RECORD_PROPS) {
		ut8 opcode = b[pos];
		if (opcode == VB6_PROP_TERMINATOR) {
			if (at_term) {
				*at_term = true;
			}
			return pos;
		}
		const Vb6PropDesc *desc = find_prop_desc(ctype, opcode);
		if (!desc) {
			if (pos + 1 < lim && (b[pos + 1] == VB6_PROP_TERMINATOR || find_prop_desc(ctype, b[pos + 1]))) {
				pos++;
				count++;
				continue;
			}
			return pos;
		}
		pos++;
		count++;
		if (ctype == VB6_CTRL_MENU && opcode == VB6_MENU_SUBMENU_OPCODE && has_submenu) {
			*has_submenu = true;
		}
		ut32 rem = lim - pos;
		switch (desc->kind) {
		case VB6_PROP_FLAG:
			break;
		case VB6_PROP_BYTE:
			if (rem < 1) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("%u", b[pos]), 0, UT64_MAX, 1, false, false);
			pos += 1;
			break;
		case VB6_PROP_INT16:
			if (rem < 2) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("%d", (int)(st16)rz_read_le16(b + pos)), 0, UT64_MAX, 2, false, false);
			pos += 2;
			break;
		case VB6_PROP_LONG:
			if (rem < 4) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("%" PFMT32d, (st32)rz_read_le32(b + pos)), 0, UT64_MAX, 4, false, false);
			pos += 4;
			break;
		case VB6_PROP_COLOR:
			if (rem < 4) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("#%08x", rz_read_le32(b + pos)), 0, UT64_MAX, 4, false, false);
			pos += 4;
			break;
		case VB6_PROP_SINGLE:
			if (rem < 4) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("0x%08x", rz_read_le32(b + pos)), 0, UT64_MAX, 4, false, false);
			pos += 4;
			break;
		case VB6_PROP_STR: {
			if (rem < 2) {
				return pos;
			}
			ut16 slen = rz_read_le16(b + pos);
			if (rem - 2 <= slen || b[pos + 2 + slen] != 0) {
				return pos;
			}
			ut32 str_off = pos + 2;
			if (slen > 0 && is_printable_ascii(b + str_off, slen)) {
				add_prop(props, desc->name, rz_str_ndup((const char *)(b + str_off), slen),
					ctx->form_va + str_off, ctx->form_paddr + str_off, slen + 1, true, false);
			}
			pos += 2u + slen + 1u;
			break;
		}
		case VB6_PROP_TAG_STR: {
			if (rem < 2) {
				return pos;
			}
			ut16 chars = rz_read_le16(b + pos);
			ut32 nbytes = (ut32)chars * 2u;
			if (rem - 2 < nbytes) {
				return pos;
			}
			ut32 str_off = pos + 2;
			if (nbytes > 0 && is_printable_utf16(b + str_off, nbytes)) {
				ut8 *utf8 = rz_str_utf16_to_utf8(b + str_off, nbytes, false);
				if (RZ_STR_ISNOTEMPTY(utf8)) {
					add_prop(props, desc->name, (char *)utf8,
						ctx->form_va + str_off, ctx->form_paddr + str_off, nbytes, true, true);
				} else {
					free(utf8);
				}
			}
			pos += 2u + nbytes;
			break;
		}
		case VB6_PROP_BOUNDS: {
			if (rem < 8) {
				return pos;
			}
			st32 l, t, w, h;
			ut32 need;
			if (rz_read_le16(b + pos) == 0x8000u) {
				if (rem < 18) {
					return pos;
				}
				l = (st32)rz_read_le32(b + pos + 2);
				t = (st32)rz_read_le32(b + pos + 6);
				w = (st32)rz_read_le32(b + pos + 10);
				h = (st32)rz_read_le32(b + pos + 14);
				need = 18;
			} else {
				l = (st16)rz_read_le16(b + pos);
				t = (st16)rz_read_le16(b + pos + 2);
				w = (st16)rz_read_le16(b + pos + 4);
				h = (st16)rz_read_le16(b + pos + 6);
				need = 8;
			}
			add_prop(props, desc->name, rz_str_newf("%d,%d,%d,%d", l, t, w, h), 0, UT64_MAX, need, false, false);
			pos += need;
			break;
		}
		case VB6_PROP_CLIENT_RECT:
			if (rem < 16) {
				return pos;
			}
			add_prop(props, desc->name,
				rz_str_newf("%d,%d,%d,%d",
					(st32)rz_read_le32(b + pos), (st32)rz_read_le32(b + pos + 4),
					(st32)rz_read_le32(b + pos + 8), (st32)rz_read_le32(b + pos + 12)),
				0, UT64_MAX, 16, false, false);
			pos += 16;
			break;
		case VB6_PROP_SCALE: {
			if (rem < 4) {
				return pos;
			}
			ut8 mode = b[pos];
			ut32 need = mode == 0 ? 20u : 4u;
			if (rem < need) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("%u", mode), 0, UT64_MAX, need, false, false);
			pos += need;
			break;
		}
		case VB6_PROP_FONT: {
			if (rem < 11) {
				return pos;
			}
			ut16 weight = rz_read_le16(b + pos + 4);
			ut32 pt = rz_read_le32(b + pos + 6) / 10000u;
			ut8 nlen = b[pos + 10];
			ut32 need = 11u;
			if (nlen > 0 && rem - 11 >= nlen && is_printable_ascii(b + pos + 11, nlen)) {
				char *fname = rz_str_ndup((const char *)(b + pos + 11), nlen);
				if (fname) {
					add_prop(props, desc->name,
						rz_str_newf("%s %upt%s", fname, pt, weight >= 700 ? " Bold" : ""),
						0, UT64_MAX, 11u + nlen, false, false);
					free(fname);
				}
				need += nlen;
			} else if (rem - 11 >= nlen) {
				need += nlen;
			}
			pos += need;
			break;
		}
		case VB6_PROP_PICTURE: {
			if (rem < 4) {
				return pos;
			}
			ut32 psz = rz_read_le32(b + pos);
			if (psz == UT32_MAX) {
				pos += 4;
				break;
			}
			if (rem - 4 < psz) {
				return pos;
			}
			bool is_bmp = psz >= 10 && b[pos + 12] == 'B' && b[pos + 13] == 'M';
			add_prop(props, desc->name, rz_str_newf(is_bmp ? "BMP (%uB)" : "%uB", psz), 0, UT64_MAX, 4u + psz, false, false);
			pos += 4u + psz;
			break;
		}
		case VB6_PROP_DATA_FORMAT: {
			if (rem < 0x28 || rz_read_le32(b + pos) != VB6_STD_DATA_FORMAT_MAGIC) {
				return pos;
			}
			ut32 ver = rz_read_le32(b + pos + 4);
			ut32 flen = rz_read_le32(b + pos + 0x14);
			ut32 has_c = rz_read_le32(b + pos + 0x18);
			ut32 tlen = rz_read_le32(b + pos + 0x1c);
			ut32 flen2 = rz_read_le32(b + pos + 0x20);
			ut32 nlen = rz_read_le32(b + pos + 0x24);
			ut64 need = 0x28u + (ut64)flen * 2u;
			if (has_c) {
				need += 0x30u + ((ut64)tlen + flen2 + nlen) * 2u;
			}
			if (ver >= 0x60001u && need + 4 <= rem) {
				need += 4;
			}
			if (ver >= 0x60002u && need + 4 <= rem) {
				need += 4;
			}
			if (need > rem) {
				return pos;
			}
			pos += (ut32)need;
			break;
		}
		case VB6_PROP_OBJECT_BLOB: {
			if (rem < 8) {
				return pos;
			}
			ut32 blen = rz_read_le32(b + pos + 4);
			if (rem - 8 < blen) {
				return pos;
			}
			add_prop(props, desc->name, rz_str_newf("%uB", blen), 0, UT64_MAX, 8u + blen, false, false);
			pos += 8u + blen;
			break;
		}
		case VB6_PROP_LIST: {
			if (rem < 4) {
				return pos;
			}
			ut16 items = rz_read_le16(b + pos);
			ut32 cur = pos + 4;
			ut16 parsed = 0;
			ut16 cap = RZ_MIN(items, VB6_MAX_LIST_ITEMS);
			for (ut16 k = 0; k < cap; k++) {
				if (lim - cur < 2) {
					return pos;
				}
				ut16 ilen = rz_read_le16(b + cur);
				cur += 2;
				if (lim - cur < ilen) {
					return pos;
				}
				if (ilen > 0 && is_printable_ascii(b + cur, ilen)) {
					char *iname = rz_str_newf("%s[%u]", desc->name, k);
					if (iname) {
						add_prop(props, iname, rz_str_ndup((const char *)(b + cur), ilen),
							ctx->form_va + cur, ctx->form_paddr + cur, ilen, true, false);
						free(iname);
					}
				}
				cur += ilen;
				parsed++;
			}
			if (parsed != items) {
				return pos;
			}
			pos = cur;
			break;
		}
		}
	}
	return pos;
}

static bool scan_marker_start(RZ_NONNULL const ut8 *blob, ut32 form_size, ut32 start, RZ_NONNULL RZ_OUT ut32 *marker_out) {
	for (ut32 pos = start; pos + 1 < form_size; pos++) {
		if (blob[pos] != VB6_PROP_TERMINATOR) {
			continue;
		}
		ut8 next = blob[pos + 1];
		if (next == VB6_MARKER_FORM_END) {
			*marker_out = pos + 1;
			return true;
		}
		if ((next == VB6_MARKER_NEW_CHILD || next == VB6_MARKER_MENU_START) && pos + 6 < form_size) {
			ut32 sz = rz_read_le32(blob + pos + 2) & 0x7fffffffu;
			if (sz >= 8 && sz <= form_size - (pos + 2)) {
				*marker_out = pos + 1;
				return true;
			}
		}
	}
	return false;
}

static bool parse_control_record(RZ_NONNULL const ut8 *blob, ut32 form_va, ut64 form_paddr, ut32 pos, ut32 form_size, ut16 depth, RZ_NONNULL RZ_OUT Vb6FormControl *ctrl, RZ_NONNULL RZ_OUT ut32 *end_out, RZ_NONNULL RZ_OUT bool *has_submenu) {
	if (form_size - pos < 8) {
		return false;
	}
	ut32 raw_size = rz_read_le32(blob + pos);
	bool has_arr = (raw_size & 0x80000000u) != 0;
	ut32 total_size = raw_size & 0x7fffffffu;
	if (total_size < 8 || total_size > form_size - pos) {
		return false;
	}
	ut32 rec_end = pos + total_size;
	ut32 cur = pos + 4;
	ut8 cid = blob[cur++];
	st32 arr_idx = -1;
	if (has_arr) {
		if (rec_end - cur < 2) {
			return false;
		}
		arr_idx = (st32)rz_read_le16(blob + cur);
		cur += 2;
	}
	if (rec_end - cur < 3) {
		return false;
	}
	ut16 name_len = rz_read_le16(blob + cur);
	cur += 2;
	if (rec_end - cur < (ut32)name_len + 2u || blob[cur + name_len] != 0) {
		return false;
	}
	char *name = name_len > 0 && is_printable_ascii(blob + cur, name_len)
		? rz_str_ndup((const char *)(blob + cur), name_len)
		: rz_str_newf("Control_%u", cid);
	if (!name) {
		return false;
	}
	cur += name_len + 1u;
	ut8 ctype = blob[cur++];

	char *prog_id = NULL;
	ut32 prog_id_va = 0;
	ut64 prog_id_paddr = UT64_MAX;
	ut32 prog_id_size = 0;
	if (ctype == VB6_CTRL_EXTENDER && rec_end - cur >= 3) {
		ut16 plen = rz_read_le16(blob + cur);
		if (rec_end - cur > (ut32)plen + 2u && blob[cur + 2 + plen] == 0) {
			if (plen > 0 && is_printable_ascii(blob + cur + 2, plen)) {
				prog_id = rz_str_ndup((const char *)(blob + cur + 2), plen);
				prog_id_va = form_va + cur + 2;
				prog_id_paddr = form_paddr + cur + 2;
				prog_id_size = plen + 1;
			}
			cur += 2u + plen + 1u;
		}
	}

	memset(ctrl, 0, sizeof(*ctrl));
	ctrl->name = name;
	ctrl->type_name = control_type_name(ctype);
	ctrl->prog_id = prog_id;
	ctrl->prog_id_va = prog_id_va;
	ctrl->prog_id_paddr = prog_id_paddr;
	ctrl->prog_id_size = prog_id_size;
	ctrl->ctype = ctype;
	ctrl->cid = cid;
	ctrl->depth = depth;
	ctrl->array_index = arr_idx;
	rz_vector_init(&ctrl->props, sizeof(Vb6FormProp), free_form_prop, NULL);

	Vb6BlobCtx ctx = {
		.blob = blob,
		.form_va = form_va,
		.form_paddr = form_paddr,
		.limit = rec_end,
	};
	decode_props(&ctx, ctype, cur, &ctrl->props, NULL, has_submenu);
	*end_out = rec_end;
	return true;
}

static bool parse_form_blob(RZ_NONNULL const ut8 *blob, ut32 form_va, ut64 form_paddr, ut32 form_size, ut32 obj_type, RZ_NONNULL RZ_OUT Vb6Form *form) {
	if (form_size < VB6_FORMDATA_HEADER_SIZE + 5 ||
		rz_read_le16(blob) != VB6_FORMDATA_MAGIC ||
		rz_read_le16(blob + 2) != VB6_FORMDATA_VERSION) {
		return false;
	}
	ut32 cur = VB6_FORMDATA_HEADER_SIZE;
	if (blob[cur] != 0) {
		return false;
	}
	cur++;
	ut16 name_len = rz_read_le16(blob + cur);
	cur += 2;
	if (form_size - cur < (ut32)name_len + 2u || blob[cur + name_len] != 0) {
		return false;
	}
	char *name = name_len > 0 && is_printable_ascii(blob + cur, name_len)
		? rz_str_ndup((const char *)(blob + cur), name_len)
		: rz_str_dup("Form");
	if (!name) {
		return false;
	}
	cur += name_len + 1u;
	ut8 ctype = blob[cur++];

	memset(form, 0, sizeof(*form));
	form->name = name;
	form->type_name = control_type_name(ctype);
	form->ctype = ctype;
	form->data_va = form_va;
	form->data_size = form_size;
	form->object_type = obj_type;
	rz_vector_init(&form->props, sizeof(Vb6FormProp), free_form_prop, NULL);
	rz_vector_init(&form->controls, sizeof(Vb6FormControl), free_form_control, NULL);

	Vb6BlobCtx ctx = {
		.blob = blob,
		.form_va = form_va,
		.form_paddr = form_paddr,
		.limit = form_size,
	};
	bool at_term = false;
	ut32 end_props = decode_props(&ctx, ctype, cur, &form->props, &at_term, NULL);
	ut32 pos = 0;
	if (at_term) {
		pos = end_props + 1;
	} else if (!scan_marker_start(blob, form_size, cur, &pos)) {
		return true;
	}

	ut16 depth = 0;
	bool in_menus = false;
	ut16 menu_depth = 0;
	while (pos < form_size && rz_vector_len(&form->controls) < VB6_MAX_FORM_CONTROLS) {
		ut8 marker = blob[pos++];
		if (marker == VB6_MARKER_FORM_END) {
			break;
		}
		ut16 rec_depth = 0;
		if (!in_menus) {
			if (marker == VB6_MARKER_END_CHILDREN) {
				if (depth > 0) {
					depth--;
				}
				continue;
			}
			if (marker == VB6_MARKER_NEW_CHILD) {
				if (depth >= VB6_MAX_FORM_DEPTH) {
					break;
				}
				rec_depth = depth;
				depth++;
			} else if (marker == VB6_MARKER_SIBLING) {
				rec_depth = depth > 0 ? depth - 1 : 0;
			} else if (marker == VB6_MARKER_MENU_START) {
				in_menus = true;
				menu_depth = 0;
				rec_depth = 0;
			} else {
				break;
			}
		} else {
			if (marker == VB6_MARKER_SIBLING) {
				if (menu_depth > 0) {
					menu_depth--;
				} else {
					in_menus = false;
				}
				continue;
			}
			if (marker == VB6_MARKER_END_CHILDREN) {
				rec_depth = menu_depth;
			} else {
				break;
			}
		}

		Vb6FormControl ctrl;
		ut32 next_pos = 0;
		bool has_submenu = false;
		if (!parse_control_record(blob, form_va, form_paddr, pos, form_size, rec_depth, &ctrl, &next_pos, &has_submenu)) {
			break;
		}
		pos = next_pos;
		if (in_menus && has_submenu && menu_depth < VB6_MAX_FORM_DEPTH) {
			menu_depth++;
		}
		if (!rz_vector_push(&form->controls, &ctrl)) {
			free_form_control(&ctrl, NULL);
			break;
		}
	}
	return true;
}

/** \brief Parse VBHeader.gui_table entries and their FormData blobs into \p vb->forms. */
RZ_IPI void vb6_read_gui_table(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb) {
	rz_return_if_fail(pe && b && vb);
	if (!vb->gui_table || !vb->gui_form_count) {
		return;
	}
	ut32 count = RZ_MIN(vb->gui_form_count, VB6_MAX_FORMS);
	ut32 cur_va = vb->gui_table;
	ut64 budget = VB6_MAX_TOTAL_FORM_BYTES;
	for (ut32 i = 0; i < count && budget >= VB6_FORMDATA_HEADER_SIZE; i++) {
		ut64 entry_off = vb6_paddr(pe, cur_va, VB6_GUITABLE_MIN_SIZE);
		if (entry_off == UT64_MAX) {
			break;
		}
		ut32 struct_size = 0, obj_type = 0, form_size = 0, form_va = 0;
		ut64 off = entry_off;
		if (!rz_buf_read_le32_offset(b, &off, &struct_size) ||
			struct_size < VB6_GUITABLE_MIN_SIZE || struct_size > VB6_GUITABLE_MAX_SIZE ||
			vb6_paddr(pe, cur_va, struct_size) != entry_off) {
			break;
		}
		off = entry_off + VB6_GUITABLE_OBJTYPE_OFF;
		if (!rz_buf_read_le32_offset(b, &off, &obj_type)) {
			break;
		}
		off = entry_off + VB6_GUITABLE_FORMSIZE_OFF;
		if (!rz_buf_read_le32_offset(b, &off, &form_size)) {
			break;
		}
		off = entry_off + VB6_GUITABLE_FORMPTR_OFF;
		if (!rz_buf_read_le32_offset(b, &off, &form_va)) {
			break;
		}
		if (UT32_ADD_OVFCHK(cur_va, struct_size)) {
			break;
		}
		cur_va += struct_size;

		if (!form_va || form_size < VB6_FORMDATA_HEADER_SIZE || form_size > VB6_MAX_FORM_SIZE || form_size > budget) {
			continue;
		}
		ut64 form_paddr = vb6_paddr(pe, form_va, form_size);
		if (form_paddr == UT64_MAX) {
			continue;
		}
		ut8 *blob = malloc(form_size);
		if (!blob) {
			break;
		}
		ut64 roff = form_paddr;
		bool ok = rz_buf_read_offset(b, &roff, blob, form_size);
		if (ok) {
			budget -= form_size;
			Vb6Form form;
			if (parse_form_blob(blob, form_va, form_paddr, form_size, obj_type, &form)) {
				if (!rz_vector_push(&vb->forms, &form)) {
					vb6_form_fini(&form, NULL);
				}
			}
		}
		free(blob);
	}
}

static void populate_props_map(RZ_NONNULL const RzVector /*<Vb6FormProp>*/ *props, RZ_NONNULL RzStructuredData *parent) {
	if (rz_vector_empty(props)) {
		return;
	}
	RzStructuredData *pmap = rz_structured_data_map_add_map(parent, "Properties");
	if (!pmap) {
		return;
	}
	const Vb6FormProp *p;
	rz_vector_foreach (props, p) {
		if (p->name && p->value) {
			rz_structured_data_map_add_string(pmap, p->name, p->value);
		}
	}
}

/** \brief Append parsed GUITable forms, controls, and designer properties to \p map. */
RZ_IPI void vb6_gui_structure_populate(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzStructuredData *map) {
	rz_return_if_fail(vb && map);
	if (rz_vector_empty(&vb->forms)) {
		return;
	}
	RzStructuredData *forms = rz_structured_data_map_add_array(map, "Forms");
	if (!forms) {
		return;
	}
	const Vb6Form *f;
	rz_vector_foreach (&vb->forms, f) {
		RzStructuredData *fmap = rz_structured_data_array_add_map(forms);
		if (!fmap) {
			break;
		}
		rz_structured_data_map_add_string(fmap, "Name", f->name);
		rz_structured_data_map_add_string(fmap, "Type", f->type_name);
		rz_structured_data_map_add_unsigned(fmap, "FormData", f->data_va, true);
		rz_structured_data_map_add_unsigned(fmap, "Size", f->data_size, false);
		populate_props_map(&f->props, fmap);
		if (!rz_vector_empty(&f->controls)) {
			RzStructuredData *ctrls = rz_structured_data_map_add_array(fmap, "Controls");
			if (!ctrls) {
				continue;
			}
			const Vb6FormControl *c;
			rz_vector_foreach (&f->controls, c) {
				RzStructuredData *cmap = rz_structured_data_array_add_map(ctrls);
				if (!cmap) {
					break;
				}
				rz_structured_data_map_add_string(cmap, "Name", c->name);
				rz_structured_data_map_add_string(cmap, "Type", c->type_name);
				if (c->array_index >= 0) {
					rz_structured_data_map_add_unsigned(cmap, "ArrayIndex", (ut64)c->array_index, false);
				}
				if (c->prog_id) {
					rz_structured_data_map_add_string(cmap, "ProgID", c->prog_id);
				}
				populate_props_map(&c->props, cmap);
			}
		}
	}
}

static bool append_one_string(RZ_NONNULL RzPVector /*<RzBinString *>*/ *out, RZ_NONNULL HtUP *by_paddr, RZ_NONNULL const char *text, ut32 va, ut64 paddr, ut32 size, bool is_utf16) {
	if (!va || paddr == UT64_MAX || RZ_STR_ISEMPTY(text)) {
		return true;
	}
	RzBinString *existing = ht_up_find(by_paddr, paddr, NULL);
	if (existing) {
		if (!existing->string || RZ_STR_NE(existing->string, text)) {
			char *dup = rz_str_dup(text);
			if (!dup) {
				return false;
			}
			free(existing->string);
			existing->string = dup;
			existing->size = size;
			existing->length = rz_utf8_strlen((const ut8 *)text);
			existing->type = is_utf16 ? RZ_STRING_ENC_UTF16LE : RZ_STRING_ENC_UTF8;
		}
		return true;
	}
	RzBinString *bs = RZ_NEW0(RzBinString);
	if (!bs) {
		return false;
	}
	bs->string = rz_str_dup(text);
	bs->vaddr = va;
	bs->paddr = paddr;
	bs->size = size;
	bs->length = rz_utf8_strlen((const ut8 *)text);
	bs->type = is_utf16 ? RZ_STRING_ENC_UTF16LE : RZ_STRING_ENC_UTF8;
	if (!bs->string || !rz_pvector_push(out, bs)) {
		rz_bin_string_free(bs);
		return false;
	}
	ht_up_insert(by_paddr, paddr, bs);
	return true;
}

/** \brief Append deduplicated printable FormData designer string properties to \p out. */
RZ_IPI void vb6_append_form_strings(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinString *>*/ *out) {
	rz_return_if_fail(vb && out);
	if (rz_vector_empty(&vb->forms)) {
		return;
	}
	size_t existing_count = rz_pvector_len(out);
	HtUP *by_paddr = existing_count ? ht_up_new_size((ut32)RZ_MIN(existing_count, (size_t)UT32_MAX), NULL, NULL) : ht_up_new(NULL, NULL);
	if (!by_paddr) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		RzBinString *existing = *it;
		ht_up_insert(by_paddr, existing->paddr, existing);
	}
	const Vb6Form *f;
	rz_vector_foreach (&vb->forms, f) {
		const Vb6FormProp *p;
		rz_vector_foreach (&f->props, p) {
			if (p->is_string && !append_one_string(out, by_paddr, p->value, p->vaddr, p->paddr, p->size, p->is_utf16)) {
				goto done;
			}
		}
		const Vb6FormControl *c;
		rz_vector_foreach (&f->controls, c) {
			if (c->prog_id && !append_one_string(out, by_paddr, c->prog_id, c->prog_id_va, c->prog_id_paddr, c->prog_id_size, false)) {
				goto done;
			}
			rz_vector_foreach (&c->props, p) {
				if (p->is_string && !append_one_string(out, by_paddr, p->value, p->vaddr, p->paddr, p->size, p->is_utf16)) {
					goto done;
				}
			}
		}
	}
done:
	ht_up_free(by_paddr);
}
