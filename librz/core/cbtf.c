// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_type.h>
#include <rz_util.h>
#include "core_private.h"

#define BTF_MAGIC             0xEB9FU
#define BTF_MAGIC_SWAPPED     0x9FEBU
#define BTF_MAX_SECTION_SIZE  (32U * 1024U * 1024U)
#define BTF_MAX_TYPES         65536U
#define BTF_MAX_RESOLVE_DEPTH 16U

enum {
	BTF_KIND_UNKN = 0,
	BTF_KIND_INT = 1,
	BTF_KIND_PTR = 2,
	BTF_KIND_ARRAY = 3,
	BTF_KIND_STRUCT = 4,
	BTF_KIND_UNION = 5,
	BTF_KIND_ENUM = 6,
	BTF_KIND_FWD = 7,
	BTF_KIND_TYPEDEF = 8,
	BTF_KIND_VOLATILE = 9,
	BTF_KIND_CONST = 10,
	BTF_KIND_RESTRICT = 11,
	BTF_KIND_FUNC = 12,
	BTF_KIND_FUNC_PROTO = 13,
	BTF_KIND_VAR = 14,
	BTF_KIND_DATASEC = 15,
	BTF_KIND_FLOAT = 16,
	BTF_KIND_DECL_TAG = 17,
	BTF_KIND_TYPE_TAG = 18,
	BTF_KIND_ENUM64 = 19,
};

typedef struct {
	ut32 id;
	ut32 name_off;
	ut8 kind;
	ut16 vlen;
	bool kflag;
	ut32 size_or_type;
	size_t payload_off; ///< byte offset in type_buf immediately after 12-byte btf_type header
} BtfRawType;

typedef struct {
	const ut8 *type_buf;
	size_t type_len;
	const ut8 *str_buf;
	size_t str_len;
	bool be;
	RzVector /*<BtfRawType>*/ types; ///< 0-indexed: index i corresponds to BTF type_id (i + 1)
} BtfParsed;

static const char *btf_core_relo_kind_name(ut32 kind) {
	static const char *const names[] = {
		"field_byte_offset",
		"field_byte_size",
		"field_exists",
		"field_signed",
		"field_lshift_u64",
		"field_rshift_u64",
		"type_id_local",
		"type_id_target",
		"type_exists",
		"type_size",
		"enumval_exists",
		"enumval_value",
		"type_matches",
	};
	return kind < RZ_ARRAY_SIZE(names) ? names[kind] : "unknown";
}

static void btf_func_info_free(RzCoreBtfFuncInfo *f) {
	if (!f) {
		return;
	}
	free(f->section);
	free(f->func_name);
	free(f);
}

static void btf_line_info_free(RzCoreBtfLineInfo *l) {
	if (!l) {
		return;
	}
	free(l->section);
	free(l->file_name);
	free(l->source_line);
	free(l);
}

static void btf_core_relo_free(RzCoreBtfCoreRelo *r) {
	if (!r) {
		return;
	}
	free(r->section);
	free(r->type_name);
	free(r->access_str);
	free(r);
}

/**
 * \brief Frees an RzCoreBtfInfo structure.
 * \param info RzCoreBtfInfo instance (may be NULL)
 */
RZ_API void rz_core_btf_info_free(RZ_NULLABLE RzCoreBtfInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->func_infos);
	rz_pvector_free(info->line_infos);
	rz_pvector_free(info->core_relos);
	free(info);
}

static const char *btf_str(const BtfParsed *btf, ut32 off) {
	if (!btf || !btf->str_buf || off >= btf->str_len) {
		return "";
	}
	// btf_parse_types() guarantees str_buf is NUL-terminated at str_len - 1
	return (const char *)(btf->str_buf + off);
}

static const BtfRawType *btf_get_type(const BtfParsed *btf, ut32 id) {
	if (!btf || id == 0 || id > rz_vector_len(&btf->types)) {
		return NULL;
	}
	return rz_vector_index_ptr((RzVector *)&btf->types, id - 1);
}

static bool btf_kind_payload_size(ut8 kind, ut16 vlen, size_t *sz_out) {
	switch (kind) {
	case BTF_KIND_INT:
	case BTF_KIND_VAR:
	case BTF_KIND_DECL_TAG:
		*sz_out = 4;
		return true;
	case BTF_KIND_PTR:
	case BTF_KIND_FWD:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_VOLATILE:
	case BTF_KIND_CONST:
	case BTF_KIND_RESTRICT:
	case BTF_KIND_FUNC:
	case BTF_KIND_FLOAT:
	case BTF_KIND_TYPE_TAG:
		*sz_out = 0;
		return true;
	case BTF_KIND_ARRAY:
		*sz_out = 12;
		return true;
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
	case BTF_KIND_DATASEC:
	case BTF_KIND_ENUM64:
		*sz_out = (size_t)vlen * 12;
		return true;
	case BTF_KIND_ENUM:
	case BTF_KIND_FUNC_PROTO:
		*sz_out = (size_t)vlen * 8;
		return true;
	default:
		return false;
	}
}

static RZ_OWN RzType *btf_build_rz_type(const BtfParsed *btf, ut32 type_id, ut32 depth);

static RZ_OWN RzType *btf_make_ident_type(const char *name, RzTypeIdentifierKind ikind, bool is_const) {
	RzType *t = RZ_NEW0(RzType);
	if (!t) {
		return NULL;
	}
	t->kind = RZ_TYPE_KIND_IDENTIFIER;
	t->identifier.kind = ikind;
	t->identifier.name = rz_str_dup(RZ_STR_ISNOTEMPTY(name) ? name : "void");
	t->identifier.is_const = is_const;
	if (!t->identifier.name) {
		free(t);
		return NULL;
	}
	return t;
}

static RZ_OWN RzType *btf_build_rz_type(const BtfParsed *btf, ut32 type_id, ut32 depth) {
	if (type_id == 0 || depth > BTF_MAX_RESOLVE_DEPTH) {
		return btf_make_ident_type("void", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, false);
	}
	const BtfRawType *rt = btf_get_type(btf, type_id);
	if (!rt) {
		return btf_make_ident_type("void", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, false);
	}
	const char *name = btf_str(btf, rt->name_off);
	switch (rt->kind) {
	case BTF_KIND_INT:
	case BTF_KIND_FLOAT:
	case BTF_KIND_TYPEDEF:
		return btf_make_ident_type(RZ_STR_ISNOTEMPTY(name) ? name : "int", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, false);
	case BTF_KIND_STRUCT: {
		char anon[32];
		const char *sname = RZ_STR_ISNOTEMPTY(name) ? name : rz_strf(anon, "btf_struct_%u", rt->id);
		return btf_make_ident_type(sname, RZ_TYPE_IDENTIFIER_KIND_STRUCT, false);
	}
	case BTF_KIND_UNION: {
		char anon[32];
		const char *uname = RZ_STR_ISNOTEMPTY(name) ? name : rz_strf(anon, "btf_union_%u", rt->id);
		return btf_make_ident_type(uname, RZ_TYPE_IDENTIFIER_KIND_UNION, false);
	}
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64: {
		char anon[32];
		const char *ename = RZ_STR_ISNOTEMPTY(name) ? name : rz_strf(anon, "btf_enum_%u", rt->id);
		return btf_make_ident_type(ename, RZ_TYPE_IDENTIFIER_KIND_ENUM, false);
	}
	case BTF_KIND_FWD:
		return btf_make_ident_type(RZ_STR_ISNOTEMPTY(name) ? name : "void",
			rt->kflag ? RZ_TYPE_IDENTIFIER_KIND_UNION : RZ_TYPE_IDENTIFIER_KIND_STRUCT, false);
	case BTF_KIND_PTR: {
		RzType *inner = btf_build_rz_type(btf, rt->size_or_type, depth + 1);
		if (!inner) {
			return NULL;
		}
		RzType *ptr = RZ_NEW0(RzType);
		if (!ptr) {
			rz_type_free(inner);
			return NULL;
		}
		ptr->kind = RZ_TYPE_KIND_POINTER;
		ptr->pointer.type = inner;
		return ptr;
	}
	case BTF_KIND_ARRAY: {
		if (rt->payload_off + 12 > btf->type_len) {
			return btf_make_ident_type("void", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, false);
		}
		ut32 elem_tid = rz_read_ble32(btf->type_buf + rt->payload_off, btf->be);
		ut32 nelems = rz_read_ble32(btf->type_buf + rt->payload_off + 8, btf->be);
		RzType *elem = btf_build_rz_type(btf, elem_tid, depth + 1);
		if (!elem) {
			return NULL;
		}
		RzType *arr = RZ_NEW0(RzType);
		if (!arr) {
			rz_type_free(elem);
			return NULL;
		}
		arr->kind = RZ_TYPE_KIND_ARRAY;
		arr->array.type = elem;
		arr->array.count = nelems;
		return arr;
	}
	case BTF_KIND_CONST: {
		RzType *inner = btf_build_rz_type(btf, rt->size_or_type, depth + 1);
		if (inner && inner->kind == RZ_TYPE_KIND_IDENTIFIER) {
			inner->identifier.is_const = true;
		} else if (inner && inner->kind == RZ_TYPE_KIND_POINTER) {
			inner->pointer.is_const = true;
		}
		return inner;
	}
	case BTF_KIND_VOLATILE:
	case BTF_KIND_RESTRICT:
	case BTF_KIND_TYPE_TAG:
		return btf_build_rz_type(btf, rt->size_or_type, depth + 1);
	default:
		return btf_make_ident_type("void", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED, false);
	}
}

static bool btf_parse_types(const ut8 *buf, size_t len, BtfParsed *out) {
	memset(out, 0, sizeof(*out));
	if (len < 24) {
		return false;
	}
	ut16 magic_le = rz_read_le16(buf);
	bool be = false;
	if (magic_le == BTF_MAGIC) {
		be = false;
	} else if (magic_le == BTF_MAGIC_SWAPPED) {
		be = true;
	} else {
		return false;
	}
	ut8 ver = buf[2];
	ut32 hdr_len = rz_read_ble32(buf + 4, be);
	ut32 type_off = rz_read_ble32(buf + 8, be);
	ut32 type_len = rz_read_ble32(buf + 12, be);
	ut32 str_off = rz_read_ble32(buf + 16, be);
	ut32 str_len = rz_read_ble32(buf + 20, be);
	if (ver != 1 || hdr_len < 24 || hdr_len > len) {
		return false;
	}
	if ((ut64)hdr_len + type_off + type_len > len || (ut64)hdr_len + str_off + str_len > len) {
		return false;
	}

	out->type_buf = buf + hdr_len + type_off;
	out->type_len = type_len;
	out->str_buf = buf + hdr_len + str_off;
	// Trim any unterminated trailing bytes once so btf_str() stays O(1)
	while (str_len > 0 && out->str_buf[str_len - 1] != '\0') {
		str_len--;
	}
	out->str_len = str_len;
	out->be = be;
	rz_vector_init(&out->types, sizeof(BtfRawType), NULL, NULL);

	size_t pos = 0;
	ut32 id = 1;
	while (pos + 12 <= type_len && id <= BTF_MAX_TYPES) {
		ut32 name_off = rz_read_ble32(out->type_buf + pos, be);
		ut32 info = rz_read_ble32(out->type_buf + pos + 4, be);
		ut32 size_or_type = rz_read_ble32(out->type_buf + pos + 8, be);
		ut8 kind = (ut8)((info >> 24) & 0x1fU);
		ut16 vlen = (ut16)(info & 0xffffU);
		bool kflag = ((info >> 31) & 1U) != 0;
		size_t payload_sz = 0;
		if (!btf_kind_payload_size(kind, vlen, &payload_sz) || payload_sz > type_len - (pos + 12)) {
			break;
		}
		BtfRawType rt = {
			.id = id,
			.name_off = name_off,
			.kind = kind,
			.vlen = vlen,
			.kflag = kflag,
			.size_or_type = size_or_type,
			.payload_off = pos + 12,
		};
		if (!rz_vector_push(&out->types, &rt)) {
			break;
		}
		id++;
		pos += 12 + payload_sz;
	}
	return !rz_vector_empty(&out->types);
}

static void btf_load_into_typedb(RzTypeDB *typedb, const BtfParsed *btf, RzCoreBtfInfo *info, bool do_load) {
	info->total_types = (ut32)rz_vector_len(&btf->types);
	BtfRawType *rt;
	rz_vector_foreach ((RzVector *)&btf->types, rt) {
		const char *name = btf_str(btf, rt->name_off);
		if (rt->kind == BTF_KIND_STRUCT || rt->kind == BTF_KIND_UNION) {
			char anon[32];
			if (RZ_STR_ISEMPTY(name)) {
				name = rz_strf(anon, rt->kind == BTF_KIND_STRUCT ? "btf_struct_%u" : "btf_union_%u", rt->id);
			}
			if (!do_load || !typedb) {
				if (rt->kind == BTF_KIND_STRUCT) {
					info->structs_loaded++;
				} else {
					info->unions_loaded++;
				}
				continue;
			}
			RzBaseType *bt = rz_type_base_type_new(
				rt->kind == BTF_KIND_STRUCT ? RZ_BASE_TYPE_KIND_STRUCT : RZ_BASE_TYPE_KIND_UNION);
			if (!bt) {
				continue;
			}
			bt->name = rz_str_dup(name);
			if (!bt->name) {
				rz_type_base_type_free(bt);
				continue;
			}
			bt->size = (ut64)rt->size_or_type * 8;
			for (ut16 i = 0; i < rt->vlen; i++) {
				size_t moff = rt->payload_off + (size_t)i * 12;
				ut32 mname_off = rz_read_ble32(btf->type_buf + moff, btf->be);
				ut32 mtype_id = rz_read_ble32(btf->type_buf + moff + 4, btf->be);
				ut32 raw_off = rz_read_ble32(btf->type_buf + moff + 8, btf->be);
				ut32 bit_off = rt->kflag ? (raw_off & 0x00ffffffU) : raw_off;
				ut32 bit_sz = rt->kflag ? (raw_off >> 24) : 0;
				const char *mname = btf_str(btf, mname_off);
				char anon_m[32];
				if (RZ_STR_ISEMPTY(mname)) {
					mname = rz_strf(anon_m, "field_%u", i);
				}
				RzType *mtype = btf_build_rz_type(btf, mtype_id, 0);
				if (!mtype) {
					continue;
				}
				char *mname_dup = rz_str_dup(mname);
				if (!mname_dup) {
					rz_type_free(mtype);
					continue;
				}
				if (rt->kind == BTF_KIND_STRUCT) {
					RzTypeStructMember mem = {
						.name = mname_dup,
						.type = mtype,
						.offset = bit_off / 8,
						.size = bit_sz,
					};
					if (!rz_vector_push(&bt->struct_data.members, &mem)) {
						free(mem.name);
						rz_type_free(mem.type);
					}
				} else {
					RzTypeUnionMember mem = {
						.name = mname_dup,
						.type = mtype,
						.offset = bit_off / 8,
						.size = bit_sz,
					};
					if (!rz_vector_push(&bt->union_data.members, &mem)) {
						free(mem.name);
						rz_type_free(mem.type);
					}
				}
			}
			if (rz_type_db_update_base_type(typedb, bt)) {
				if (rt->kind == BTF_KIND_STRUCT) {
					info->structs_loaded++;
				} else {
					info->unions_loaded++;
				}
			}
		} else if (rt->kind == BTF_KIND_ENUM || rt->kind == BTF_KIND_ENUM64) {
			char anon[32];
			if (RZ_STR_ISEMPTY(name)) {
				name = rz_strf(anon, "btf_enum_%u", rt->id);
			}
			if (!do_load || !typedb) {
				info->enums_loaded++;
				continue;
			}
			RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ENUM);
			if (!bt) {
				continue;
			}
			bt->name = rz_str_dup(name);
			if (!bt->name) {
				rz_type_base_type_free(bt);
				continue;
			}
			bt->size = (ut64)rt->size_or_type * 8;
			for (ut16 i = 0; i < rt->vlen; i++) {
				size_t stride = rt->kind == BTF_KIND_ENUM64 ? 12 : 8;
				size_t eoff = rt->payload_off + (size_t)i * stride;
				ut32 ename_off = rz_read_ble32(btf->type_buf + eoff, btf->be);
				st64 eval = 0;
				if (rt->kind == BTF_KIND_ENUM64) {
					ut32 lo = rz_read_ble32(btf->type_buf + eoff + 4, btf->be);
					ut32 hi = rz_read_ble32(btf->type_buf + eoff + 8, btf->be);
					eval = (st64)(((ut64)hi << 32) | lo);
				} else {
					ut32 raw = rz_read_ble32(btf->type_buf + eoff + 4, btf->be);
					eval = rt->kflag ? (st64)(st32)raw : (st64)raw;
				}
				const char *ename = btf_str(btf, ename_off);
				if (RZ_STR_ISEMPTY(ename)) {
					continue;
				}
				char *ename_dup = rz_str_dup(ename);
				if (!ename_dup) {
					continue;
				}
				RzTypeEnumCase ec = {
					.name = ename_dup,
					.val = eval,
				};
				if (!rz_vector_push(&bt->enum_data.cases, &ec)) {
					free(ec.name);
				}
			}
			if (rz_type_db_update_base_type(typedb, bt)) {
				info->enums_loaded++;
			}
		} else if (rt->kind == BTF_KIND_TYPEDEF && RZ_STR_ISNOTEMPTY(name)) {
			if (!do_load || !typedb) {
				info->typedefs_loaded++;
				continue;
			}
			RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
			if (!bt) {
				continue;
			}
			bt->name = rz_str_dup(name);
			bt->type = btf_build_rz_type(btf, rt->size_or_type, 0);
			if (!bt->name || !bt->type) {
				rz_type_base_type_free(bt);
				continue;
			}
			if (rz_type_db_update_base_type(typedb, bt)) {
				info->typedefs_loaded++;
			}
		} else if (rt->kind == BTF_KIND_FUNC && RZ_STR_ISNOTEMPTY(name)) {
			const BtfRawType *proto = btf_get_type(btf, rt->size_or_type);
			if (!proto || proto->kind != BTF_KIND_FUNC_PROTO) {
				continue;
			}
			if (!do_load || !typedb) {
				info->funcs_loaded++;
				continue;
			}
			RzCallable *cb = rz_type_callable_new(name);
			if (!cb || !cb->name || !cb->args) {
				rz_type_callable_free(cb);
				continue;
			}
			cb->ret = btf_build_rz_type(btf, proto->size_or_type, 0);
			if (!cb->ret) {
				rz_type_callable_free(cb);
				continue;
			}
			for (ut16 i = 0; i < proto->vlen; i++) {
				size_t poff = proto->payload_off + (size_t)i * 8;
				ut32 pname_off = rz_read_ble32(btf->type_buf + poff, btf->be);
				ut32 ptype_id = rz_read_ble32(btf->type_buf + poff + 4, btf->be);
				const char *pname = btf_str(btf, pname_off);
				if (ptype_id == 0 && RZ_STR_ISEMPTY(pname)) {
					cb->has_unspecified_parameters = true;
					continue;
				}
				char anon_p[24];
				if (RZ_STR_ISEMPTY(pname)) {
					pname = rz_strf(anon_p, "arg%u", i);
				}
				RzType *ptype = btf_build_rz_type(btf, ptype_id, 0);
				if (!ptype) {
					continue;
				}
				RzCallableArg *arg = rz_type_callable_arg_new(typedb, pname, ptype);
				if (!arg) {
					continue;
				}
				if (!arg->name || !rz_type_callable_arg_add(cb, arg)) {
					rz_type_callable_arg_free(arg);
					continue;
				}
			}
			if (rz_type_func_update(typedb, cb)) {
				info->funcs_loaded++;
			}
		}
	}
}

static ut64 find_section_vaddr(RzCore *core, const char *sec_name) {
	if (!core || !core->bin || RZ_STR_ISEMPTY(sec_name)) {
		return UT64_MAX;
	}
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *secs = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (!secs) {
		return UT64_MAX;
	}
	void **it;
	rz_pvector_foreach (secs, it) {
		const RzBinSection *s = *it;
		if (s && !s->is_segment && s->name && RZ_STR_EQ(s->name, sec_name)) {
			return s->vaddr;
		}
	}
	return UT64_MAX;
}

static ut64 btf_resolve_insn_addr(ut64 sec_va, ut32 insn_off) {
	if (sec_va == UT64_MAX || UT64_ADD_OVFCHK(sec_va, insn_off)) {
		return UT64_MAX;
	}
	return sec_va + insn_off;
}

static void btf_parse_ext(RzCore *core, const ut8 *buf, size_t len, const BtfParsed *btf, RzCoreBtfInfo *info) {
	if (len < 24) {
		return;
	}
	ut16 magic_le = rz_read_le16(buf);
	bool be = false;
	if (magic_le == BTF_MAGIC) {
		be = false;
	} else if (magic_le == BTF_MAGIC_SWAPPED) {
		be = true;
	} else {
		return;
	}
	ut8 ver = buf[2];
	ut32 hdr_len = rz_read_ble32(buf + 4, be);
	ut32 fi_off = rz_read_ble32(buf + 8, be);
	ut32 fi_len = rz_read_ble32(buf + 12, be);
	ut32 li_off = rz_read_ble32(buf + 16, be);
	ut32 li_len = rz_read_ble32(buf + 20, be);
	ut32 cr_off = 0, cr_len = 0;
	if (ver != 1 || hdr_len < 24 || hdr_len > len) {
		return;
	}
	if (hdr_len >= 32) {
		cr_off = rz_read_ble32(buf + 24, be);
		cr_len = rz_read_ble32(buf + 28, be);
	}

	// 1. func_info
	if (fi_len >= 4 && (ut64)hdr_len + fi_off + fi_len <= len) {
		const ut8 *sub = buf + hdr_len + fi_off;
		ut32 rec_sz = rz_read_ble32(sub, be);
		size_t pos = 4;
		while (rec_sz >= 8 && pos + 8 <= fi_len) {
			ut32 sec_off = rz_read_ble32(sub + pos, be);
			ut32 num = rz_read_ble32(sub + pos + 4, be);
			pos += 8;
			const char *sec_name = btf_str(btf, sec_off);
			ut64 sec_va = find_section_vaddr(core, sec_name);
			if ((ut64)num * rec_sz > fi_len - pos) {
				break;
			}
			size_t next_pos = pos + (size_t)num * rec_sz;
			for (ut32 i = 0; i < num; i++) {
				ut32 insn_off = rz_read_ble32(sub + pos, be);
				ut32 tid = rz_read_ble32(sub + pos + 4, be);
				pos += rec_sz;
				const BtfRawType *ft = btf_get_type(btf, tid);
				RzCoreBtfFuncInfo *fi = RZ_NEW0(RzCoreBtfFuncInfo);
				if (!fi) {
					break;
				}
				fi->section = rz_str_dup(sec_name);
				fi->insn_off = insn_off;
				fi->addr = btf_resolve_insn_addr(sec_va, insn_off);
				fi->type_id = tid;
				fi->func_name = rz_str_dup(ft ? btf_str(btf, ft->name_off) : "");
				if (!rz_pvector_push(info->func_infos, fi)) {
					btf_func_info_free(fi);
				}
			}
			pos = next_pos;
		}
	}

	// 2. line_info
	if (li_len >= 4 && (ut64)hdr_len + li_off + li_len <= len) {
		const ut8 *sub = buf + hdr_len + li_off;
		ut32 rec_sz = rz_read_ble32(sub, be);
		size_t pos = 4;
		while (rec_sz >= 16 && pos + 8 <= li_len) {
			ut32 sec_off = rz_read_ble32(sub + pos, be);
			ut32 num = rz_read_ble32(sub + pos + 4, be);
			pos += 8;
			const char *sec_name = btf_str(btf, sec_off);
			ut64 sec_va = find_section_vaddr(core, sec_name);
			if ((ut64)num * rec_sz > li_len - pos) {
				break;
			}
			size_t next_pos = pos + (size_t)num * rec_sz;
			for (ut32 i = 0; i < num; i++) {
				ut32 insn_off = rz_read_ble32(sub + pos, be);
				ut32 file_off = rz_read_ble32(sub + pos + 4, be);
				ut32 line_off = rz_read_ble32(sub + pos + 8, be);
				ut32 line_col = rz_read_ble32(sub + pos + 12, be);
				pos += rec_sz;
				RzCoreBtfLineInfo *li = RZ_NEW0(RzCoreBtfLineInfo);
				if (!li) {
					break;
				}
				li->section = rz_str_dup(sec_name);
				li->insn_off = insn_off;
				li->addr = btf_resolve_insn_addr(sec_va, insn_off);
				li->line = line_col >> 10;
				li->col = line_col & 0x3ffU;
				li->file_name = rz_str_dup(btf_str(btf, file_off));
				li->source_line = rz_str_dup(btf_str(btf, line_off));
				if (!rz_pvector_push(info->line_infos, li)) {
					btf_line_info_free(li);
				}
			}
			pos = next_pos;
		}
	}

	// 3. core_relo (CO-RE relocations)
	if (cr_len >= 4 && (ut64)hdr_len + cr_off + cr_len <= len) {
		const ut8 *sub = buf + hdr_len + cr_off;
		ut32 rec_sz = rz_read_ble32(sub, be);
		size_t pos = 4;
		while (rec_sz >= 16 && pos + 8 <= cr_len) {
			ut32 sec_off = rz_read_ble32(sub + pos, be);
			ut32 num = rz_read_ble32(sub + pos + 4, be);
			pos += 8;
			const char *sec_name = btf_str(btf, sec_off);
			ut64 sec_va = find_section_vaddr(core, sec_name);
			if ((ut64)num * rec_sz > cr_len - pos) {
				break;
			}
			size_t next_pos = pos + (size_t)num * rec_sz;
			for (ut32 i = 0; i < num; i++) {
				ut32 insn_off = rz_read_ble32(sub + pos, be);
				ut32 tid = rz_read_ble32(sub + pos + 4, be);
				ut32 acc_off = rz_read_ble32(sub + pos + 8, be);
				ut32 kind = rz_read_ble32(sub + pos + 12, be);
				pos += rec_sz;
				const BtfRawType *rt = btf_get_type(btf, tid);
				RzCoreBtfCoreRelo *cr = RZ_NEW0(RzCoreBtfCoreRelo);
				if (!cr) {
					break;
				}
				cr->section = rz_str_dup(sec_name);
				cr->insn_off = insn_off;
				cr->addr = btf_resolve_insn_addr(sec_va, insn_off);
				cr->type_id = tid;
				cr->kind = kind;
				cr->kind_name = btf_core_relo_kind_name(kind);
				cr->type_name = rz_str_dup(rt ? btf_str(btf, rt->name_off) : "");
				cr->access_str = rz_str_dup(btf_str(btf, acc_off));
				if (!rz_pvector_push(info->core_relos, cr)) {
					btf_core_relo_free(cr);
				}
			}
			pos = next_pos;
		}
	}
}

static ut8 *read_btf_section_bytes(RzCore *core, const RzBinSection *sec, size_t *len_out) {
	*len_out = 0;
	if (!core || !sec || !sec->size || sec->size > BTF_MAX_SECTION_SIZE) {
		return NULL;
	}
	ut8 *buf = malloc((size_t)sec->size);
	if (!buf) {
		return NULL;
	}
	// .BTF and .BTF.ext in relocatable .bpf.o files have vaddr == 0; read from RzBinFile buffer at paddr
	RzBinFile *bf = core->bin ? rz_bin_cur(core->bin) : NULL;
	if (bf && bf->buf && !UT64_ADD_OVFCHK(sec->paddr, sec->size) && sec->paddr + sec->size <= rz_buf_size(bf->buf)) {
		st64 nr = rz_buf_read_at(bf->buf, sec->paddr, buf, sec->size);
		if (nr == (st64)sec->size) {
			*len_out = (size_t)sec->size;
			return buf;
		}
	}
	if (core->io && sec->vaddr && rz_io_nread_at(core->io, sec->vaddr, buf, (int)sec->size) == (int)sec->size) {
		*len_out = (size_t)sec->size;
		return buf;
	}
	free(buf);
	return NULL;
}

/**
 * \brief Parses eBPF `.BTF` and `.BTF.ext` sections, optionally loading structs/unions/enums/typedefs/funcs into `RzTypeDB`.
 * \param core RzCore instance
 * \param load_types When true, inserts recovered BTF types into `core->analysis->typedb`
 * \return Owned RzCoreBtfInfo on success, or NULL if no `.BTF` section exists
 */
RZ_API RZ_OWN RzCoreBtfInfo *rz_core_btf_parse_and_load(RZ_NONNULL RzCore *core, bool load_types) {
	rz_return_val_if_fail(core && core->bin, NULL);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	const RzPVector *secs = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (!secs) {
		return NULL;
	}

	const RzBinSection *btf_sec = NULL;
	const RzBinSection *ext_sec = NULL;
	void **it;
	rz_pvector_foreach (secs, it) {
		const RzBinSection *s = *it;
		if (!s || s->is_segment || !s->name) {
			continue;
		}
		if (RZ_STR_EQ(s->name, ".BTF")) {
			btf_sec = s;
		} else if (RZ_STR_EQ(s->name, ".BTF.ext")) {
			ext_sec = s;
		}
	}
	if (!btf_sec) {
		return NULL;
	}

	size_t btf_len = 0;
	ut8 *btf_buf = read_btf_section_bytes(core, btf_sec, &btf_len);
	if (!btf_buf) {
		return NULL;
	}

	BtfParsed parsed;
	if (!btf_parse_types(btf_buf, btf_len, &parsed)) {
		free(btf_buf);
		return NULL;
	}

	RzCoreBtfInfo *info = RZ_NEW0(RzCoreBtfInfo);
	if (!info) {
		rz_vector_fini(&parsed.types);
		free(btf_buf);
		return NULL;
	}
	info->func_infos = rz_pvector_new((RzPVectorFree)btf_func_info_free);
	info->line_infos = rz_pvector_new((RzPVectorFree)btf_line_info_free);
	info->core_relos = rz_pvector_new((RzPVectorFree)btf_core_relo_free);
	if (!info->func_infos || !info->line_infos || !info->core_relos) {
		rz_core_btf_info_free(info);
		rz_vector_fini(&parsed.types);
		free(btf_buf);
		return NULL;
	}

	RzTypeDB *typedb = core->analysis ? rz_analysis_get_type_db(core->analysis) : NULL;
	btf_load_into_typedb(typedb, &parsed, info, load_types);

	if (ext_sec) {
		size_t ext_len = 0;
		ut8 *ext_buf = read_btf_section_bytes(core, ext_sec, &ext_len);
		if (ext_buf) {
			btf_parse_ext(core, ext_buf, ext_len, &parsed, info);
			free(ext_buf);
		}
	}

	rz_vector_fini(&parsed.types);
	free(btf_buf);
	return info;
}

/**
 * \brief Recovers eBPF `.BTF` types into `RzTypeDB` and annotates `.BTF.ext` func/line/CO-RE info (`aalb`/`aalbj`).
 * \param core RzCore instance
 * \param state Optional command output state (standard or JSON)
 * \return true if `.BTF` was found and loaded
 */
RZ_API bool rz_core_analysis_recover_btf(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core, false);
	RzCoreBtfInfo *info = rz_core_btf_parse_and_load(core, true);
	if (!info) {
		RZ_LOG_ERROR("No .BTF section found.\n");
		return false;
	}

	void **it;
	rz_pvector_foreach (info->func_infos, it) {
		const RzCoreBtfFuncInfo *fi = *it;
		if (fi && fi->addr != UT64_MAX && RZ_STR_ISNOTEMPTY(fi->func_name)) {
			char *cmt = rz_str_newf("BTF func %s (type_id=%u)", fi->func_name, fi->type_id);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, fi->addr);
				free(cmt);
			}
		}
	}
	rz_pvector_foreach (info->core_relos, it) {
		const RzCoreBtfCoreRelo *cr = *it;
		if (cr && cr->addr != UT64_MAX) {
			char *cmt = rz_str_newf("CO-RE %s %s [%s]", cr->kind_name,
				RZ_STR_ISNOTEMPTY(cr->type_name) ? cr->type_name : "<anon>",
				RZ_STR_ISNOTEMPTY(cr->access_str) ? cr->access_str : "");
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, cr->addr);
				free(cmt);
			}
		}
	}

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_kn(pj, "total_types", info->total_types);
		pj_kn(pj, "structs", info->structs_loaded);
		pj_kn(pj, "unions", info->unions_loaded);
		pj_kn(pj, "enums", info->enums_loaded);
		pj_kn(pj, "typedefs", info->typedefs_loaded);
		pj_kn(pj, "funcs", info->funcs_loaded);

		pj_ka(pj, "func_info");
		rz_pvector_foreach (info->func_infos, it) {
			const RzCoreBtfFuncInfo *fi = *it;
			pj_o(pj);
			pj_ks(pj, "section", fi->section);
			pj_kn(pj, "addr", fi->addr);
			pj_kn(pj, "insn_off", fi->insn_off);
			pj_kn(pj, "type_id", fi->type_id);
			pj_ks(pj, "name", fi->func_name);
			pj_end(pj);
		}
		pj_end(pj);

		pj_ka(pj, "line_info");
		rz_pvector_foreach (info->line_infos, it) {
			const RzCoreBtfLineInfo *li = *it;
			pj_o(pj);
			pj_ks(pj, "section", li->section);
			pj_kn(pj, "addr", li->addr);
			pj_kn(pj, "insn_off", li->insn_off);
			pj_kn(pj, "line", li->line);
			pj_kn(pj, "col", li->col);
			pj_ks(pj, "file", li->file_name);
			pj_ks(pj, "source", li->source_line);
			pj_end(pj);
		}
		pj_end(pj);

		pj_ka(pj, "core_relos");
		rz_pvector_foreach (info->core_relos, it) {
			const RzCoreBtfCoreRelo *cr = *it;
			pj_o(pj);
			pj_ks(pj, "section", cr->section);
			pj_kn(pj, "addr", cr->addr);
			pj_kn(pj, "insn_off", cr->insn_off);
			pj_kn(pj, "type_id", cr->type_id);
			pj_ks(pj, "kind", cr->kind_name);
			pj_ks(pj, "type", cr->type_name);
			pj_ks(pj, "access", cr->access_str);
			pj_end(pj);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "BTF types: %u (structs: %u, unions: %u, enums: %u, typedefs: %u, funcs: %u)\n",
			info->total_types, info->structs_loaded, info->unions_loaded,
			info->enums_loaded, info->typedefs_loaded, info->funcs_loaded);
		rz_cons_printf(core->cons, "BTF.ext: func_info: %" PFMTSZu ", line_info: %" PFMTSZu ", core_relos: %" PFMTSZu "\n",
			rz_pvector_len(info->func_infos), rz_pvector_len(info->line_infos), rz_pvector_len(info->core_relos));
		rz_pvector_foreach (info->func_infos, it) {
			const RzCoreBtfFuncInfo *fi = *it;
			rz_cons_printf(core->cons, "  func  0x%" PFMT64x " [%s+0x%x] %s (type_id=%u)\n",
				fi->addr, fi->section, fi->insn_off, fi->func_name, fi->type_id);
		}
		rz_pvector_foreach (info->core_relos, it) {
			const RzCoreBtfCoreRelo *cr = *it;
			rz_cons_printf(core->cons, "  core  0x%" PFMT64x " [%s+0x%x] %s %s [%s]\n",
				cr->addr, cr->section, cr->insn_off, cr->kind_name, cr->type_name, cr->access_str);
		}
	}

	rz_core_btf_info_free(info);
	return true;
}
