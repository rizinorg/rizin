// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <ctype.h>
#include <limits.h>
#include <rz_util/rz_serialize.h>
#include <rz_list.h>
#include <rz_vector.h>
#include <rz_type.h>
#include <sdb.h>

typedef struct {
	RzBaseType *type;
	char *format;
} TypeFormatPair;

inline static RzTypeTypeclass get_base_type_typeclass(RZ_NONNULL const RzBaseType *type) {
	rz_return_val_if_fail(type, RZ_TYPE_TYPECLASS_INVALID);
	return type->attrs & RZ_TYPE_ATTRIBUTE_TYPECLASS_MASK;
}

inline static void set_base_type_typeclass(RZ_NONNULL RzBaseType *type, RzTypeTypeclass typeclass) {
	rz_return_if_fail(type && typeclass < RZ_TYPE_TYPECLASS_INVALID);
	type->attrs = typeclass;
}

static char *get_type_data(Sdb *sdb, const char *type, const char *sname) {
	rz_return_val_if_fail(sdb && RZ_STR_ISNOTEMPTY(type) && RZ_STR_ISNOTEMPTY(sname), NULL);
	char *key = rz_str_newf("%s.%s", type, sname);
	if (!key) {
		return NULL;
	}
	char *members = sdb_get(sdb, key);
	free(key);
	return members;
}

static bool is_qualified_ident_char(unsigned char c) {
	return isalnum(c) || c == '_' || c == '.' || c == '/' || c == '-';
}

static bool is_generic_arg_char(unsigned char c) {
	return is_qualified_ident_char(c) || c == '*' || c == '[' || c == ']';
}

static bool is_array_dim_bracket(const char *p) {
	if (*p != '[') {
		return false;
	}
	const char *q = rz_str_trim_head_ro(p + 1);
	if (!isdigit((unsigned char)*q)) {
		return false;
	}
	while (isdigit((unsigned char)*q)) {
		q++;
	}
	q = rz_str_trim_head_ro(q);
	return *q == ']';
}

/**
 * \brief Fallback parser for SDB-serialized non-C qualified type names (e.g. Go `struct pkg.Type *`).
 *
 * The C parser rejects dots, slashes, hyphens, and generic `[...]` suffixes inside
 * identifiers, so structs/unions/typedefs whose members reference qualified Go names
 * (such as `struct config.Config *`, `struct atomic.Pointer[sync.readOnly] *`,
 * `struct my-pkg/sub.Type *`, or `struct pkg.Generic[a.B][4]`) fail
 * `rz_type_parse_string_single()`.
 */
static RZ_OWN RzType *parse_qualified_type_fallback(RZ_NONNULL const char *str) {
	if (!strchr(str, '.')) {
		return NULL;
	}
	const char *p = rz_str_trim_head_ro(str);
	bool base_const = false;
	if (!strncmp(p, "const", 5) && isspace((unsigned char)p[5])) {
		base_const = true;
		p = rz_str_trim_head_ro(p + 5);
	}
	RzTypeIdentifierKind id_kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED;
	if (!strncmp(p, "struct", 6) && isspace((unsigned char)p[6])) {
		id_kind = RZ_TYPE_IDENTIFIER_KIND_STRUCT;
		p = rz_str_trim_head_ro(p + 6);
	} else if (!strncmp(p, "union", 5) && isspace((unsigned char)p[5])) {
		id_kind = RZ_TYPE_IDENTIFIER_KIND_UNION;
		p = rz_str_trim_head_ro(p + 5);
	} else if (!strncmp(p, "enum", 4) && isspace((unsigned char)p[4])) {
		id_kind = RZ_TYPE_IDENTIFIER_KIND_ENUM;
		p = rz_str_trim_head_ro(p + 4);
	}
	const char *id_start = p;
	bool has_dot = false;
	bool has_alpha = false;
	while (*p && is_qualified_ident_char((unsigned char)*p)) {
		if (*p == '.' || *p == '/') {
			if (p == id_start || p[-1] == '.' || p[-1] == '/' || p[-1] == '-') {
				return NULL;
			}
			if (*p == '.') {
				has_dot = true;
			}
		} else if (*p == '-') {
			if (p == id_start || p[-1] == '.' || p[-1] == '/') {
				return NULL;
			}
		} else if (isalpha((unsigned char)*p) || *p == '_') {
			has_alpha = true;
		}
		p++;
	}
	size_t base_len = (size_t)(p - id_start);
	if (!base_len || !has_dot || !has_alpha ||
		id_start[base_len - 1] == '.' || id_start[base_len - 1] == '/' || id_start[base_len - 1] == '-') {
		return NULL;
	}

	// Optional balanced non-numeric generic parameter suffix (e.g. `[sync.readOnly]`).
	if (*p == '[' && !is_array_dim_bracket(p)) {
		const char *gstart = p;
		p++;
		int depth = 1;
		bool generic_has_alpha = false;
		while (*p && depth > 0) {
			unsigned char c = (unsigned char)*p;
			if (!is_generic_arg_char(c)) {
				return NULL;
			}
			if (c == '[') {
				depth++;
				if (depth > 8) {
					return NULL;
				}
			} else if (c == ']') {
				depth--;
			} else if (isalpha(c) || c == '_') {
				generic_has_alpha = true;
			}
			p++;
		}
		if (depth != 0 || (size_t)(p - gstart) <= 2 || !generic_has_alpha) {
			return NULL;
		}
	}

	size_t id_len = (size_t)(p - id_start);
	if (!id_len || id_len > 512) {
		return NULL;
	}

	RzType *cur = RZ_NEW0(RzType);
	if (!cur) {
		return NULL;
	}
	cur->kind = RZ_TYPE_KIND_IDENTIFIER;
	cur->identifier.kind = id_kind;
	cur->identifier.is_const = base_const;
	cur->identifier.name = rz_str_ndup(id_start, id_len);
	if (!cur->identifier.name) {
		free(cur);
		return NULL;
	}

	p = rz_str_trim_head_ro(p);
	while (*p == '*') {
		p = rz_str_trim_head_ro(p + 1);
		bool ptr_const = false;
		if (!strncmp(p, "const", 5) && (!p[5] || isspace((unsigned char)p[5]) || p[5] == '*' || p[5] == '[')) {
			ptr_const = true;
			p = rz_str_trim_head_ro(p + 5);
		}
		RzType *ptr = RZ_NEW0(RzType);
		if (!ptr) {
			rz_type_free(cur);
			return NULL;
		}
		ptr->kind = RZ_TYPE_KIND_POINTER;
		ptr->pointer.type = cur;
		ptr->pointer.is_const = ptr_const;
		cur = ptr;
	}

	ut64 dims[8];
	size_t ndims = 0;
	while (*p == '[') {
		if (ndims >= RZ_ARRAY_SIZE(dims)) {
			rz_type_free(cur);
			return NULL;
		}
		p = rz_str_trim_head_ro(p + 1);
		if (!isdigit((unsigned char)*p)) {
			rz_type_free(cur);
			return NULL;
		}
		char *end = NULL;
		unsigned long long count = strtoull(p, &end, 10);
		if (!end || end == p || count == 0 || count == ULLONG_MAX) {
			rz_type_free(cur);
			return NULL;
		}
		p = rz_str_trim_head_ro(end);
		if (*p != ']') {
			rz_type_free(cur);
			return NULL;
		}
		dims[ndims++] = (ut64)count;
		p = rz_str_trim_head_ro(p + 1);
	}

	if (*p != '\0') {
		rz_type_free(cur);
		return NULL;
	}

	for (size_t i = ndims; i > 0; i--) {
		RzType *arr = RZ_NEW0(RzType);
		if (!arr) {
			rz_type_free(cur);
			return NULL;
		}
		arr->kind = RZ_TYPE_KIND_ARRAY;
		arr->array.type = cur;
		arr->array.count = dims[i - 1];
		cur = arr;
	}
	return cur;
}

static RZ_OWN RzType *parse_serialized_type_string(RZ_NONNULL RzTypeParser *parser, RZ_NULLABLE const char *str) {
	if (RZ_STR_ISEMPTY(str)) {
		return NULL;
	}
	// Tree-sitter-c stops early or silently truncates dot-qualified identifiers
	// (e.g. "struct config.Config *" -> "config."), so parse them before C fallback.
	if (strchr(str, '.') && !strstr(str, "...")) {
		return parse_qualified_type_fallback(str);
	}
	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(parser, str, &error_msg);
	if (ttype && !error_msg) {
		return ttype;
	}
	free(error_msg);
	rz_type_free(ttype);
	return NULL;
}

static TypeFormatPair *get_enum_type(RzTypeDB *typedb, Sdb *sdb, const char *sname) {
	rz_return_val_if_fail(typedb && sdb && RZ_STR_ISNOTEMPTY(sname), NULL);

	RzBaseType *base_type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ENUM);
	if (!base_type) {
		return NULL;
	}

	char *members = get_type_data(sdb, "enum", sname);
	if (!members) {
		goto error;
	}

	base_type->name = rz_str_dup(sname);
	RzVector *cases = &base_type->enum_data.cases;
	if (!rz_vector_reserve(cases, (size_t)sdb_alen(members))) {
		goto error;
	}

	char *cur;
	sdb_aforeach(cur, members) {
		char *val_key = rz_str_newf("enum.%s.%s", sname, cur);
		if (!val_key) {
			goto error;
		}
		const char *value = sdb_const_get(sdb, val_key);
		free(val_key);

		if (!value) { // if nothing is found, ret NULL
			goto error;
		}

		RzTypeEnumCase cas = { .name = rz_str_dup(cur), .val = strtol(value, NULL, 16) };

		void *element = rz_vector_push(cases, &cas); // returns null if no space available
		if (!element) {
			goto error;
		}

		sdb_aforeach_next(cur);
	}
	free(members);

	// C23 fixed underlying type, stored by save_enum() under "enum.<name>.@type".
	// The referenced type may not have been deserialized yet -- base types are read
	// from the sdb in an unspecified (hash) order -- but rz_type_parse_string_single()
	// turns an unknown name into a forward-looking identifier instead of failing, and
	// identifiers are resolved lazily by name when used (e.g. for the enum width), so
	// the load order of the underlying type relative to this enum does not matter.
	RzStrBuf utkey;
	char *underlying = sdb_get(sdb, rz_strbuf_initf(&utkey, "enum.%s.@type", sname));
	rz_strbuf_fini(&utkey);
	if (underlying) {
		RzType *ut = parse_serialized_type_string(typedb->parser, underlying);
		free(underlying);
		if (ut) {
			base_type->type = ut;
		}
	}

	RzStrBuf key;
	char *format = sdb_get(sdb, rz_strbuf_initf(&key, "type.%s", sname));
	rz_strbuf_fini(&key);

	TypeFormatPair *tpair = RZ_NEW0(TypeFormatPair);
	tpair->type = base_type;
	tpair->format = format;

	return tpair;

error:
	free(members);
	rz_type_base_type_free(base_type);
	return NULL;
}

static TypeFormatPair *get_struct_type(RzTypeDB *typedb, Sdb *sdb, const char *sname) {
	rz_return_val_if_fail(typedb && sdb && RZ_STR_ISNOTEMPTY(sname), NULL);

	RzBaseType *base_type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!base_type) {
		return NULL;
	}
	base_type->name = rz_str_dup(sname);

	char *sdb_members = get_type_data(sdb, "struct", sname);
	if (sdb_members) {
		RzVector *members = &base_type->struct_data.members;
		if (!rz_vector_reserve(members, (size_t)sdb_alen(sdb_members))) {
			goto error;
		}

		char *cur;
		sdb_aforeach(cur, sdb_members) {
			char *type_key = rz_str_newf("struct.%s.%s", sname, cur);
			if (!type_key) {
				goto error;
			}
			char *values = sdb_get(sdb, type_key);
			free(type_key);

			if (!values) {
				goto error;
			}
			char *offset = NULL;
			char *type = sdb_anext(values, &offset);
			if (!offset) { // offset is missing, malformed state
				free(values);
				goto error;
			}
			// Parse type as a C string (with dot-qualified identifier fallback)
			RzType *ttype = parse_serialized_type_string(typedb->parser, type);
			if (!ttype) {
				free(values);
				goto error;
			}

			// offset still points at the "offset,bitsize" tail; split it so the
			// 3rd field is the bitfield width in bits (0, or absent in
			// pre-bitfield projects, if the member is not a bitfield).
			char *member_bitsize = NULL;
			char *member_offset = sdb_anext(offset, &member_bitsize);
			RzTypeStructMember memb = {
				.name = rz_str_dup(cur),
				.type = ttype,
				.offset = strtol(member_offset, NULL, 10),
				.size = member_bitsize ? (size_t)strtoull(member_bitsize, NULL, 10) : 0,
			};

			free(values);

			void *element = rz_vector_push(members, &memb); // returns null if no space available
			if (!element) {
				goto error;
			}

			sdb_aforeach_next(cur);
		}
		free(sdb_members);
	}

	RzStrBuf key;
	const char *format = sdb_get(sdb, rz_strbuf_initf(&key, "type.%s", sname));
	rz_strbuf_fini(&key);

	TypeFormatPair *tpair = RZ_NEW0(TypeFormatPair);
	tpair->type = base_type;
	tpair->format = rz_str_dup(format);

	return tpair;

error:
	rz_type_base_type_free(base_type);
	free(sdb_members);
	return NULL;
}

static TypeFormatPair *get_union_type(RzTypeDB *typedb, Sdb *sdb, const char *sname) {
	rz_return_val_if_fail(typedb && sdb && RZ_STR_ISNOTEMPTY(sname), NULL);

	RzBaseType *base_type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_UNION);
	if (!base_type) {
		return NULL;
	}

	base_type->name = rz_str_dup(sname);

	char *sdb_members = get_type_data(sdb, "union", sname);
	if (sdb_members) {
		RzVector *members = &base_type->union_data.members;
		if (!rz_vector_reserve(members, (size_t)sdb_alen(sdb_members))) {
			goto error;
		}

		char *cur;
		sdb_aforeach(cur, sdb_members) {
			char *type_key = rz_str_newf("union.%s.%s", sname, cur);
			if (!type_key) {
				goto error;
			}
			char *values = sdb_get(sdb, type_key);
			free(type_key);

			if (!values) {
				goto error;
			}
			char *member_rest = NULL; // "offset,bitsize" tail after the type
			char *value = sdb_anext(values, &member_rest);
			RzType *ttype = parse_serialized_type_string(typedb->parser, value);
			if (!ttype) {
				free(values);
				goto error;
			}

			// split the "offset,bitsize" tail; the 3rd comma-field (after the
			// unused union member offset) is the bitfield width in bits, 0 if
			// the member is not a bitfield.
			char *member_bitsize = NULL;
			if (member_rest) {
				sdb_anext(member_rest, &member_bitsize);
			}
			RzTypeUnionMember memb = {
				.name = rz_str_dup(cur),
				.type = ttype,
				.size = member_bitsize ? (size_t)strtoull(member_bitsize, NULL, 10) : 0,
			};
			free(values);

			void *element = rz_vector_push(members, &memb); // returns null if no space available
			if (!element) {
				goto error;
			}

			sdb_aforeach_next(cur);
		}
		free(sdb_members);
	}

	RzStrBuf key;
	const char *format = sdb_get(sdb, rz_strbuf_initf(&key, "type.%s", sname));
	rz_strbuf_fini(&key);

	TypeFormatPair *tpair = RZ_NEW0(TypeFormatPair);
	tpair->type = base_type;
	tpair->format = rz_str_dup(format);

	return tpair;

error:
	rz_type_base_type_free(base_type);
	free(sdb_members);
	return NULL;
}

static TypeFormatPair *get_typedef_type(RzTypeDB *typedb, Sdb *sdb, const char *sname) {
	rz_return_val_if_fail(typedb && sdb && RZ_STR_ISNOTEMPTY(sname), NULL);

	RzBaseType *base_type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	if (!base_type) {
		return NULL;
	}

	base_type->name = rz_str_dup(sname);
	char *type = get_type_data(sdb, "typedef", sname);
	RzType *ttype = parse_serialized_type_string(typedb->parser, type);
	if (!ttype) {
		goto error;
	}
	free(type);

	base_type->type = ttype;
	if (!base_type->type) {
		goto error;
	}

	RzStrBuf key;
	char *format = sdb_get(sdb, rz_strbuf_initf(&key, "type.%s", sname));
	rz_strbuf_fini(&key);

	TypeFormatPair *tpair = RZ_NEW0(TypeFormatPair);
	tpair->type = base_type;
	tpair->format = format;

	return tpair;

error:
	free(type);
	rz_type_base_type_free(base_type);
	return NULL;
}

static TypeFormatPair *get_atomic_type(RzTypeDB *typedb, Sdb *sdb, const char *sname) {
	rz_return_val_if_fail(typedb && sdb && RZ_STR_ISNOTEMPTY(sname), NULL);

	RzBaseType *base_type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	if (!base_type) {
		return NULL;
	}

	RzType *ttype = RZ_NEW0(RzType);
	if (!ttype) {
		goto error;
	}
	ttype->kind = RZ_TYPE_KIND_IDENTIFIER;
	ttype->identifier.name = rz_str_dup(sname);
	ttype->identifier.is_const = false; // We don't preload const types by default
	ttype->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED;
	base_type->type = ttype;

	base_type->name = rz_str_dup(sname);
	RzStrBuf key;
	base_type->size = sdb_num_get(sdb, rz_strbuf_initf(&key, "type.%s.size", sname));
	RzTypeTypeclass typeclass = RZ_TYPE_TYPECLASS_NONE;
	const char *tclass = sdb_const_get(sdb, rz_strbuf_setf(&key, "type.%s.typeclass", sname));
	if (tclass) {
		typeclass = rz_type_typeclass_from_string(tclass);
	}
	set_base_type_typeclass(base_type, typeclass);
	const char *format = sdb_const_get(sdb, rz_strbuf_setf(&key, "type.%s", sname));
	rz_strbuf_fini(&key);

	TypeFormatPair *tpair = RZ_NEW0(TypeFormatPair);
	tpair->type = base_type;
	tpair->format = rz_str_dup(format);

	return tpair;

error:
	rz_type_base_type_free(base_type);
	return NULL;
}

bool sdb_load_base_types(RzTypeDB *typedb, Sdb *sdb) {
	rz_return_val_if_fail(typedb && sdb, false);
	void **iter;
	RzPVector *items = sdb_get_items(sdb, false);
	rz_pvector_foreach (items, iter) {
		SdbKv *kv = *iter;
		TypeFormatPair *tpair = NULL;
		if (!strcmp(sdbkv_value(kv), "struct")) {
			tpair = get_struct_type(typedb, sdb, sdbkv_key(kv));
		} else if (!strcmp(sdbkv_value(kv), "enum")) {
			tpair = get_enum_type(typedb, sdb, sdbkv_key(kv));
		} else if (!strcmp(sdbkv_value(kv), "union")) {
			tpair = get_union_type(typedb, sdb, sdbkv_key(kv));
		} else if (!strcmp(sdbkv_value(kv), "typedef")) {
			tpair = get_typedef_type(typedb, sdb, sdbkv_key(kv));
		} else if (!strcmp(sdbkv_value(kv), "type")) {
			tpair = get_atomic_type(typedb, sdb, sdbkv_key(kv));
		}
		if (tpair && tpair->type) {
			ht_sp_update(typedb->types, tpair->type->name, tpair->type);
			// If the SDB provided the preferred type format then we store it
			char *format = tpair->format ? tpair->format : NULL;
			// Format is not always defined, e.g. for types like "void" or anonymous types
			if (format) {
				ht_ss_update(typedb->formats, tpair->type->name, format);
				RZ_LOG_DEBUG("inserting the \"%s\" type & format: \"%s\"\n", tpair->type->name, format);
			} else {
				ht_ss_delete(typedb->formats, tpair->type->name);
			}
		} else if (tpair) {
			free(tpair->format);
		}
		free(tpair);
	}
	rz_pvector_free(items);
	return true;
}

static void save_struct(const RzTypeDB *typedb, Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name && type->kind == RZ_BASE_TYPE_KIND_STRUCT);
	const char *kind = "struct";
	/*
		C:
		struct name {type param1; type param2; type paramN;};
		Sdb:
		name=struct
		struct.name=param1,param2,paramN
		struct.name.param1=type,0,0
		struct.name.param2=type,4,0
		struct.name.paramN=type,8,0
	*/
	char *sname = type->name;
	// name=struct
	sdb_set(sdb, sname, kind);

	RzStrBuf arglist;
	RzStrBuf param_key;
	RzStrBuf param_val;
	rz_strbuf_init(&arglist);
	rz_strbuf_init(&param_key);
	rz_strbuf_init(&param_val);

	int i = 0;
	RzTypeStructMember *member;
	rz_vector_foreach (&type->struct_data.members, member) {
		// struct.name.param=type,offset,bitsize
		char *member_sname = rz_str_sanitize_sdb_key(member->name);
		char *member_type = rz_type_as_string(typedb, member->type);
		sdb_set(sdb,
			rz_strbuf_setf(&param_key, "%s.%s.%s", kind, sname, member_sname),
			rz_strbuf_setf(&param_val, "%s,%zu,%u", member_type, member->offset, (unsigned)member->size));
		free(member_type);
		free(member_sname);

		rz_strbuf_appendf(&arglist, (i++ == 0) ? "%s" : ",%s", member->name);
	}
	// struct.name=param1,param2,paramN
	char *key = rz_str_newf("%s.%s", kind, sname);
	sdb_set(sdb, key, rz_strbuf_get(&arglist));
	free(key);

	rz_strbuf_fini(&arglist);
	rz_strbuf_fini(&param_key);
	rz_strbuf_fini(&param_val);
}

static void save_union(const RzTypeDB *typedb, Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name && type->kind == RZ_BASE_TYPE_KIND_UNION);
	const char *kind = "union";
	/*
	C:
	union name {type param1; type param2; type paramN;};
	Sdb:
	name=union
	union.name=param1,param2,paramN
	union.name.param1=type,0,0
	union.name.param2=type,0,0
	union.name.paramN=type,0,0
	*/
	char *sname = type->name;
	// name=union
	sdb_set(sdb, sname, kind);

	RzStrBuf arglist;
	RzStrBuf param_key;
	RzStrBuf param_val;
	rz_strbuf_init(&arglist);
	rz_strbuf_init(&param_key);
	rz_strbuf_init(&param_val);

	int i = 0;
	RzTypeUnionMember *member;
	rz_vector_foreach (&type->union_data.members, member) {
		// union.name.arg1=type,offset,bitsize
		char *member_sname = rz_str_sanitize_sdb_key(member->name);
		char *member_type = rz_type_as_string(typedb, member->type);
		sdb_set(sdb,
			rz_strbuf_setf(&param_key, "%s.%s.%s", kind, sname, member_sname),
			rz_strbuf_setf(&param_val, "%s,%zu,%u", member_type, member->offset, (unsigned)member->size));
		free(member_type);
		free(member_sname);

		rz_strbuf_appendf(&arglist, (i++ == 0) ? "%s" : ",%s", member->name);
	}
	// union.name=arg1,arg2,argN
	char *key = rz_str_newf("%s.%s", kind, sname);
	sdb_set(sdb, key, rz_strbuf_get(&arglist));
	free(key);

	rz_strbuf_fini(&arglist);
	rz_strbuf_fini(&param_key);
	rz_strbuf_fini(&param_val);
}

static void save_enum(const RzTypeDB *typedb, Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name && type->kind == RZ_BASE_TYPE_KIND_ENUM);
	/*
		C:
			enum name {case1 = 1, case2 = 2, caseN = 3};
		Sdb:
		name=enum
		enum.name=arg1,arg2,argN
		enum.MyEnum.0x1=arg1
		enum.MyEnum.0x3=arg2
		enum.MyEnum.0x63=argN
		enum.MyEnum.arg1=0x1
		enum.MyEnum.arg2=0x63
		enum.MyEnum.argN=0x3
	*/
	char *sname = type->name;
	sdb_set(sdb, sname, "enum");

	RzStrBuf arglist;
	RzStrBuf param_key;
	RzStrBuf param_val;
	rz_strbuf_init(&arglist);
	rz_strbuf_init(&param_key);
	rz_strbuf_init(&param_val);

	int i = 0;
	RzTypeEnumCase *cas;
	rz_vector_foreach (&type->enum_data.cases, cas) {
		// enum.name.arg1=type,offset,???
		char *case_sname = rz_str_sanitize_sdb_key(cas->name);
		sdb_set(sdb,
			rz_strbuf_setf(&param_key, "enum.%s.%s", sname, case_sname),
			rz_strbuf_setf(&param_val, "0x%" PFMT64x, cas->val));

		sdb_set(sdb,
			rz_strbuf_setf(&param_key, "enum.%s.0x%" PFMT64x, sname, cas->val),
			case_sname);
		free(case_sname);

		rz_strbuf_appendf(&arglist, (i++ == 0) ? "%s" : ",%s", cas->name);
	}
	// enum.name=arg1,arg2,argN
	char *key = rz_str_newf("enum.%s", sname);
	sdb_set(sdb, key, rz_strbuf_get(&arglist));
	free(key);

	// C23 fixed underlying type, e.g. "enum E : long long { ... }".
	// Stored under a key that cannot clash with a case name.
	if (type->type) {
		char *underlying = rz_type_as_string(typedb, type->type);
		if (underlying) {
			sdb_set(sdb, rz_strbuf_setf(&param_key, "enum.%s.@type", sname), underlying);
			free(underlying);
		}
	}

	rz_strbuf_fini(&arglist);
	rz_strbuf_fini(&param_key);
	rz_strbuf_fini(&param_val);
}

static void save_atomic_type(const RzTypeDB *typedb, Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name && type->kind == RZ_BASE_TYPE_KIND_ATOMIC);
	/*
		C: (cannot define a custom atomic type)
		Sdb:
		char=type
		type.char=c
		type.char.size=8
		type.char.typeclass=Signed Integral
	*/
	char *sname = type->name;
	sdb_set(sdb, sname, "type");

	RzStrBuf key;
	RzStrBuf val;
	rz_strbuf_init(&key);
	rz_strbuf_init(&val);

	sdb_set(sdb,
		rz_strbuf_setf(&key, "type.%s.size", sname),
		rz_strbuf_setf(&val, "%" PFMT64u, type->size));
	sdb_set(sdb,
		rz_strbuf_setf(&key, "type.%s.typeclass", sname),
		rz_type_typeclass_as_string(get_base_type_typeclass(type)));

	const char *typefmt = rz_type_db_format_get(typedb, sname);
	sdb_set(sdb,
		rz_strbuf_setf(&key, "type.%s", sname),
		typefmt);

	rz_strbuf_fini(&key);
	rz_strbuf_fini(&val);
}

static void save_typedef(const RzTypeDB *typedb, Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name && type->kind == RZ_BASE_TYPE_KIND_TYPEDEF);
	/*
		C:
		typedef char byte;
		Sdb:
		byte=typedef
		typedef.byte=char
	*/
	char *sname = type->name;
	sdb_set(sdb, sname, "typedef");

	RzStrBuf key;
	RzStrBuf val;
	rz_strbuf_init(&key);
	rz_strbuf_init(&val);

	char *ttype = rz_type_as_string(typedb, type->type);
	sdb_set(sdb,
		rz_strbuf_setf(&key, "typedef.%s", sname),
		rz_strbuf_setf(&val, "%s", ttype));

	free(ttype);

	rz_strbuf_fini(&key);
	rz_strbuf_fini(&val);
}

void sdb_save_base_type(const RzTypeDB *typedb, RZ_NONNULL Sdb *sdb, const RzBaseType *type) {
	rz_return_if_fail(typedb && sdb && type && type->name);

	switch (type->kind) {
	case RZ_BASE_TYPE_KIND_STRUCT:
		RZ_LOG_DEBUG("Serializing struct \"%s\"\n", type->name);
		save_struct(typedb, sdb, type);
		break;
	case RZ_BASE_TYPE_KIND_ENUM:
		RZ_LOG_DEBUG("Serializing enum \"%s\"\n", type->name);
		save_enum(typedb, sdb, type);
		break;
	case RZ_BASE_TYPE_KIND_UNION:
		RZ_LOG_DEBUG("Serializing union \"%s\"\n", type->name);
		save_union(typedb, sdb, type);
		break;
	case RZ_BASE_TYPE_KIND_TYPEDEF:
		RZ_LOG_DEBUG("Serializing type alias \"%s\"\n", type->name);
		save_typedef(typedb, sdb, type);
		break;
	case RZ_BASE_TYPE_KIND_ATOMIC:
		RZ_LOG_DEBUG("Serializing atomic type \"%s\"\n", type->name);
		save_atomic_type(typedb, sdb, type);
		break;
	default:
		break;
	}
}

RZ_IPI bool types_load_sdb(RZ_NONNULL Sdb *db, RZ_NONNULL RzTypeDB *typedb) {
	rz_type_db_load_pending(typedb);
	return sdb_load_base_types(typedb, db);
}

struct typedb_sdb {
	const RzTypeDB *typedb;
	Sdb *sdb;
};

static bool export_base_type_cb(void *user, RZ_UNUSED const char *k, const void *v) {
	struct typedb_sdb *s = user;
	RzBaseType *btype = (RzBaseType *)v;
	sdb_save_base_type(s->typedb, s->sdb, btype);
	return true;
}

static bool types_export_sdb(RZ_NONNULL Sdb *db, RZ_NONNULL const RzTypeDB *typedb) {
	rz_type_db_load_pending(typedb);
	struct typedb_sdb tdb = { typedb, db };
	ht_sp_foreach(typedb->types, export_base_type_cb, &tdb);
	return true;
}

static bool sdb_load_by_path(RZ_NONNULL RzTypeDB *typedb, RZ_NONNULL const char *path) {
	rz_return_val_if_fail(typedb && path, false);
	if (RZ_STR_ISEMPTY(path)) {
		return false;
	}
	Sdb *db = sdb_new(0, path, 0);
	bool result = types_load_sdb(db, typedb);
	sdb_close(db);
	sdb_free(db);
	return result;
}

static bool sdb_load_from_string(RZ_NONNULL RzTypeDB *typedb, RZ_NONNULL const char *string) {
	rz_return_val_if_fail(typedb && string, false);
	if (RZ_STR_ISEMPTY(string)) {
		return false;
	}
	Sdb *db = sdb_new0();
	sdb_query_lines(db, string);
	bool result = types_load_sdb(db, typedb);
	sdb_close(db);
	sdb_free(db);
	return result;
}

/**
 * \brief Loads the types from compiled SDB specified by path
 *
 * \param typedb RzTypeDB instance
 * \param path A path to the compiled SDB containing serialized types
 */
RZ_API bool rz_type_db_load_sdb(RzTypeDB *typedb, RZ_NONNULL const char *path) {
	rz_return_val_if_fail(typedb && path, false);
	if (!rz_file_exists(path)) {
		return false;
	}
	return sdb_load_by_path(typedb, path);
}

/**
 * \brief Loads the types from SDB KV string
 *
 * \param typedb RzTypeDB instance
 * \param str A string in Key-Value format as for non-compiled SDB
 */
RZ_API bool rz_type_db_load_sdb_str(RzTypeDB *typedb, RZ_NONNULL const char *str) {
	rz_return_val_if_fail(typedb && str, false);
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	return sdb_load_from_string(typedb, str);
}

/**
 * \brief Saves the types into SDB
 *
 * \param db A SDB database object
 * \param typedb RzTypeDB instance
 */
RZ_API void rz_serialize_types_save(RZ_NONNULL Sdb *db, RZ_NONNULL const RzTypeDB *typedb) {
	rz_return_if_fail(db && typedb);
	types_export_sdb(db, typedb);
}

/**
 * \brief Loads the types from SDB
 *
 * \param db A SDB database object
 * \param typedb RzTypeDB instance
 * \param res A structure where the result is stored
 */
RZ_API bool rz_serialize_types_load(RZ_NONNULL Sdb *db, RZ_NONNULL RzTypeDB *typedb, RZ_NULLABLE RzSerializeResultInfo *res) {
	rz_return_val_if_fail(db && typedb, false);
	return types_load_sdb(db, typedb);
}
