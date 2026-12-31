// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_list.h>
#include <rz_vector.h>
#include <rz_util/rz_serialize.h>
#include <rz_type.h>
#include <rz_util/rz_path.h>
#include "test_config.h"
#include "minunit.h"
#include "test_sdb.h"

Sdb *types_ref_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "junker", "struct");
	sdb_set(db, "struct.junker", "gillian,seed");
	sdb_set(db, "struct.junker.gillian", "char *,0,0");
	sdb_set(db, "struct.junker.seed", "uint64_t,8,0");
	sdb_set(db, "snatcher", "union");
	sdb_set(db, "union.snatcher", "random,hajile");
	sdb_set(db, "union.snatcher.random", "int,0,0");
	sdb_set(db, "union.snatcher.hajile", "uint32_t,0,0");
	sdb_set(db, "human", "typedef");
	sdb_set(db, "typedef.human", "union snatcher");
	sdb_set(db, "mika", "enum");
	sdb_set(db, "enum.mika", "ELIJAH,MODNAR");
	sdb_set(db, "enum.mika.MODNAR", "0x539");
	sdb_set(db, "enum.mika.ELIJAH", "0x2a");
	sdb_set(db, "enum.mika.0x2a", "ELIJAH");
	sdb_set(db, "enum.mika.0x539", "MODNAR");
	sdb_set(db, "my_sint_t", "type");
	sdb_set(db, "type.my_sint_t", "d");
	sdb_set(db, "type.my_sint_t.size", "32");
	sdb_set(db, "type.my_sint_t.typeclass", "Signed Integral");
	sdb_set(db, "my_float_t", "type");
	sdb_set(db, "type.my_float_t.size", "16");
	sdb_set(db, "type.my_float_t.typeclass", "Floating");
	return db;
}

bool sdb_has_record(Sdb *db, const char *key, const char *value) {
	const char *result = sdb_get(db, key);
	if (!result) {
		return false;
	}
	return !strcmp(result, value);
}

bool test_types_save() {
	char *error_msg;
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	// Load predefined types
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// struct.junker
	RzBaseType *type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	type->name = strdup("junker");

	// struct.junker.gillian
	RzTypeStructMember member;
	member.name = strdup("gillian");
	member.offset = 0;
	RzType *mtype = rz_type_parse_string_single(typedb->parser, "char *", &error_msg);
	mu_assert_notnull(mtype, "member type parsing");
	member.type = mtype;
	ut64 gillian_bitsize = rz_type_db_get_bitsize(typedb, mtype);
	mu_assert_eq(gillian_bitsize, 64, "member type size");
	member.size = 0;
	rz_vector_push(&type->struct_data.members, &member);

	// struct.junker.seed
	member.name = strdup("seed");
	member.offset = gillian_bitsize / 8;
	mtype = rz_type_parse_string_single(typedb->parser, "uint64_t", &error_msg);
	mu_assert_notnull(mtype, "member type parsing");
	member.type = mtype;
	mu_assert_eq(rz_type_db_get_bitsize(typedb, mtype), 64, "member type size");
	member.size = 0;
	rz_vector_push(&type->struct_data.members, &member);

	rz_type_db_save_base_type(typedb, type);

	// union.snatcher
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_UNION);
	type->name = strdup("snatcher");

	// union.snatcher.random
	RzTypeUnionMember mumber;
	mumber.name = strdup("random");
	mumber.offset = 0;
	mtype = rz_type_parse_string_single(typedb->parser, "int", &error_msg);
	mu_assert_notnull(mtype, "\"random\" member type parsing");
	mumber.type = mtype;
	mumber.size = 0;
	rz_vector_push(&type->union_data.members, &mumber);

	// union.snatcher.hajile
	mumber.name = strdup("hajile");
	mumber.offset = 0;
	mtype = rz_type_parse_string_single(typedb->parser, "uint32_t", &error_msg);
	mu_assert_notnull(mtype, "\"hajile\" member type parsing");
	mumber.type = mtype;
	mumber.size = 0;
	rz_vector_push(&type->union_data.members, &mumber);

	rz_type_db_save_base_type(typedb, type);

	// enum
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ENUM);
	type->name = strdup("mika");

	RzTypeEnumCase cas;
	cas.name = strdup("ELIJAH");
	cas.val = 42;
	rz_vector_push(&type->enum_data.cases, &cas);

	cas.name = strdup("MODNAR");
	cas.val = 1337;
	rz_vector_push(&type->enum_data.cases, &cas);

	rz_type_db_save_base_type(typedb, type);

	// typedef
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	type->name = strdup("human");
	mtype = rz_type_parse_string_single(typedb->parser, "union snatcher", &error_msg);
	mu_assert_notnull(mtype, "typedef type parsing");
	type->type = mtype;
	rz_type_db_save_base_type(typedb, type);

	// atomic
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	type->name = strdup("my_sint_t");
	type->attrs = RZ_TYPE_TYPECLASS_INTEGRAL_SIGNED;
	type->size = 32;
	rz_type_db_save_base_type(typedb, type);
	rz_type_db_format_set(typedb, "my_sint_t", "d");

	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	type->name = strdup("my_float_t");
	type->attrs = RZ_TYPE_TYPECLASS_FLOATING;
	type->size = 16;
	rz_type_db_save_base_type(typedb, type);

	Sdb *db = sdb_new0();
	rz_serialize_types_save(db, typedb);

	mu_assert_true(sdb_has_record(db, "snatcher", "union"), "snatcher union");
	mu_assert_true(sdb_has_record(db, "junker", "struct"), "junker struct");
	mu_assert_true(sdb_has_record(db, "struct.junker.gillian", "char *,0,0"), "junker.gillian");
	mu_assert_true(sdb_has_record(db, "typedef.human", "union snatcher"), "typedef human");
	mu_assert_true(sdb_has_record(db, "union.snatcher.random", "int,0,0"), "snatcher.random");
	mu_assert_true(sdb_has_record(db, "human", "typedef"), "human typedef");
	mu_assert_true(sdb_has_record(db, "struct.junker.seed", "uint64_t,8,0"), "junker.seed");
	mu_assert_true(sdb_has_record(db, "union.snatcher", "random,hajile"), "random,hajile");
	mu_assert_true(sdb_has_record(db, "struct.junker", "gillian,seed"), "gillian,seed");
	mu_assert_true(sdb_has_record(db, "union.snatcher.hajile", "uint32_t,0,0"), "snatcher.hajile");
	mu_assert_true(sdb_has_record(db, "mika", "enum"), "mika enum");
	mu_assert_true(sdb_has_record(db, "enum.mika", "ELIJAH,MODNAR"), "enum.mika");
	mu_assert_true(sdb_has_record(db, "enum.mika.MODNAR", "0x539"), "mika.MODNAR");
	mu_assert_true(sdb_has_record(db, "enum.mika.ELIJAH", "0x2a"), "mika.ELIJAH");
	mu_assert_true(sdb_has_record(db, "enum.mika.0x2a", "ELIJAH"), "mika.0x2a");
	mu_assert_true(sdb_has_record(db, "enum.mika.0x539", "MODNAR"), "mika.0x539");
	mu_assert_true(sdb_has_record(db, "my_sint_t", "type"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t", "d"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t.size", "32"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t.typeclass", "Signed Integral"), "atomic type");
	mu_assert_true(sdb_has_record(db, "my_float_t", "type"), "atomic type");
	mu_assert_null(sdb_get(db, "type.my_float_t"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_float_t.size", "16"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_float_t.typeclass", "Floating"), "atomic type");

	sdb_free(db);
	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_load() {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	// Load predefined types
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	Sdb *db = types_ref_db();
	bool succ = rz_serialize_types_load(db, typedb, NULL);
	sdb_free(db);
	mu_assert("load success", succ);

	// struct
	RzBaseType *type = rz_type_db_get_base_type(typedb, "junker");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_STRUCT, "type kind");
	mu_assert_eq(type->struct_data.members.len, 2, "members count");

	RzTypeStructMember *member = rz_vector_index_ptr(&type->struct_data.members, 0);
	mu_assert_streq(member->name, "gillian", "member name");
	mu_assert_eq(member->offset, 0, "member offset");
	mu_assert_eq(member->type->kind, RZ_TYPE_KIND_POINTER, "member type pointer");
	mu_assert_eq(member->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type pointer kind");
	mu_assert_streq(member->type->pointer.type->identifier.name, "char", "member type");

	member = rz_vector_index_ptr(&type->struct_data.members, 1);
	mu_assert_streq(member->name, "seed", "member name");
	mu_assert_eq(member->offset, 8, "member offset");
	mu_assert_eq(member->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(member->type->identifier.name, "uint64_t", "member type");

	// union
	type = rz_type_db_get_base_type(typedb, "snatcher");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_UNION, "type kind");
	mu_assert_eq(type->union_data.members.len, 2, "members count");

	RzTypeUnionMember *mumber = rz_vector_index_ptr(&type->union_data.members, 0);
	mu_assert_streq(mumber->name, "random", "member name");
	mu_assert_eq(mumber->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(mumber->type->identifier.name, "int", "member type");

	mumber = rz_vector_index_ptr(&type->union_data.members, 1);
	mu_assert_streq(mumber->name, "hajile", "member name");
	mu_assert_eq(mumber->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(mumber->type->identifier.name, "uint32_t", "member type");

	// enum
	type = rz_type_db_get_base_type(typedb, "mika");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ENUM, "type kind");
	mu_assert_eq(type->enum_data.cases.len, 2, "cases count");

	RzTypeEnumCase *cas = rz_vector_index_ptr(&type->enum_data.cases, 0);
	mu_assert_streq(cas->name, "ELIJAH", "case name");
	mu_assert_eq(cas->val, 42, "case value");

	cas = rz_vector_index_ptr(&type->enum_data.cases, 1);
	mu_assert_streq(cas->name, "MODNAR", "case name");
	mu_assert_eq(cas->val, 1337, "case value");

	// typedef
	type = rz_type_db_get_base_type(typedb, "human");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_TYPEDEF, "type kind");
	mu_assert_eq(type->type->kind, RZ_TYPE_KIND_IDENTIFIER, "type identifier kind");
	RzBaseType *btype = rz_type_db_get_base_type(typedb, type->type->identifier.name);
	mu_assert_notnull(btype, "get union type");
	mu_assert_eq(btype->kind, RZ_BASE_TYPE_KIND_UNION, "union type kind");

	// atomic
	type = rz_type_db_get_base_type(typedb, "my_sint_t");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ATOMIC, "type kind");
	mu_assert_eq(type->size, 32, "type size");
	mu_assert_eq(rz_base_type_typeclass(typedb, type), RZ_TYPE_TYPECLASS_INTEGRAL_SIGNED, "type typeclass");

	type = rz_type_db_get_base_type(typedb, "my_float_t");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ATOMIC, "type kind");
	mu_assert_eq(type->size, 16, "type size");
	mu_assert_eq(rz_base_type_typeclass(typedb, type), RZ_TYPE_TYPECLASS_FLOATING, "type typeclass");

	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_load_enum_underlying_forward() {
	// Regression test for the PR #6433 review concern: an enum may fix its
	// underlying type ("enum E : T"), serialized as "enum.<name>.@type". Base
	// types are read from the sdb in an arbitrary (hash) order, so T may not have
	// been loaded yet when the enum is deserialized. The underlying type must be
	// kept as a lazily-resolved identifier (not dropped) and must resolve once the
	// referenced type is available.
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	Sdb *db = sdb_new0();
	// An enum whose underlying type is a user typedef defined in the same sdb.
	// Whichever of the two records is deserialized first, the underlying type must
	// end up resolved to the typedef's width.
	sdb_set(db, "narciso", "enum");
	sdb_set(db, "enum.narciso", "GILLIAN,JAMIE");
	sdb_set(db, "enum.narciso.GILLIAN", "0x1");
	sdb_set(db, "enum.narciso.JAMIE", "0x2");
	sdb_set(db, "enum.narciso.0x1", "GILLIAN");
	sdb_set(db, "enum.narciso.0x2", "JAMIE");
	sdb_set(db, "enum.narciso.@type", "metal_gear_t");
	sdb_set(db, "metal_gear_t", "typedef");
	sdb_set(db, "typedef.metal_gear_t", "int64_t");
	// An enum whose underlying type is absent from the sdb entirely: the strongest
	// form of "not loaded yet". The underlying must still be kept as an identifier.
	sdb_set(db, "raiden", "enum");
	sdb_set(db, "enum.raiden", "SNAKE");
	sdb_set(db, "enum.raiden.SNAKE", "0x0");
	sdb_set(db, "enum.raiden.0x0", "SNAKE");
	sdb_set(db, "enum.raiden.@type", "ghost_t");

	mu_assert_true(rz_serialize_types_load(db, typedb, NULL), "types load");

	// enum referencing a typedef present in the same sdb: underlying kept and
	// resolved, independent of the deserialization order of the two records.
	RzBaseType *narciso = rz_type_db_get_base_type(typedb, "narciso");
	mu_assert_notnull(narciso, "narciso loaded");
	mu_assert_eq(narciso->kind, RZ_BASE_TYPE_KIND_ENUM, "narciso is an enum");
	mu_assert_notnull(narciso->type, "narciso keeps its underlying type");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, narciso->type), 64, "underlying resolves to 64-bit");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, narciso), 64, "enum sized from its underlying type");

	// enum referencing a type that is not in the sdb at all: the underlying type is
	// still kept as an (as-yet-unresolved) identifier, not dropped.
	RzBaseType *raiden = rz_type_db_get_base_type(typedb, "raiden");
	mu_assert_notnull(raiden, "raiden loaded");
	mu_assert_eq(raiden->kind, RZ_BASE_TYPE_KIND_ENUM, "raiden is an enum");
	mu_assert_notnull(raiden->type, "raiden keeps its underlying type even when unresolved");
	mu_assert_eq(raiden->type->kind, RZ_TYPE_KIND_IDENTIFIER, "underlying kept as identifier");
	mu_assert_streq(raiden->type->identifier.name, "ghost_t", "underlying identifier name kept");

	sdb_free(db);
	rz_type_db_free(typedb);
	mu_end;
}

static void add_dummy_qualified_struct(Sdb *db, const char *name) {
	sdb_set(db, name, "struct");
	char key[256];
	rz_strf(key, "struct.%s", name);
	sdb_set(db, key, "v");
	rz_strf(key, "struct.%s.v", name);
	sdb_set(db, key, "int,0,0");
}

static bool assert_qualified_wsclient_and_alias(RzTypeDB *typedb) {
	RzBaseType *ws = rz_type_db_get_struct(typedb, "comms.WSClient");
	mu_assert_notnull(ws, "comms.WSClient struct loaded");
	mu_assert_eq(rz_vector_len(&ws->struct_data.members), 8, "8 members loaded");

	RzTypeStructMember *m0 = rz_vector_index_ptr(&ws->struct_data.members, 0);
	mu_assert_eq(m0->type->kind, RZ_TYPE_KIND_POINTER, "cfg is pointer");
	mu_assert_eq(m0->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "cfg pointee is identifier");
	mu_assert_eq(m0->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "cfg pointee is struct");
	mu_assert_streq(m0->type->pointer.type->identifier.name, "config.Config", "cfg pointee name");

	RzTypeStructMember *m1 = rz_vector_index_ptr(&ws->struct_data.members, 1);
	mu_assert_eq(m1->type->kind, RZ_TYPE_KIND_IDENTIFIER, "stats is identifier");
	mu_assert_eq(m1->type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "stats is struct");
	mu_assert_streq(m1->type->identifier.name, "vpn.TunnelStats", "stats name");

	RzTypeStructMember *m2 = rz_vector_index_ptr(&ws->struct_data.members, 2);
	mu_assert_eq(m2->type->kind, RZ_TYPE_KIND_ARRAY, "items is array");
	mu_assert_eq(m2->type->array.count, 4, "items count");
	mu_assert_eq(m2->type->array.type->kind, RZ_TYPE_KIND_IDENTIFIER, "items elem is identifier");
	mu_assert_eq(m2->type->array.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "items elem is struct");
	mu_assert_streq(m2->type->array.type->identifier.name, "pkg.Item", "items elem name");

	RzTypeStructMember *m3 = rz_vector_index_ptr(&ws->struct_data.members, 3);
	mu_assert_eq(m3->type->kind, RZ_TYPE_KIND_POINTER, "ro is pointer");
	mu_assert_true(m3->type->pointer.is_const, "ro pointer is const");
	mu_assert_eq(m3->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "ro pointee is identifier");
	mu_assert_eq(m3->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "ro pointee is struct");
	mu_assert_true(m3->type->pointer.type->identifier.is_const, "ro pointee is const");
	mu_assert_streq(m3->type->pointer.type->identifier.name, "a.b.c", "ro pointee name");

	RzTypeStructMember *m4 = rz_vector_index_ptr(&ws->struct_data.members, 4);
	mu_assert_eq(m4->type->kind, RZ_TYPE_KIND_POINTER, "aptr is pointer");
	mu_assert_eq(m4->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "aptr pointee is identifier");
	mu_assert_eq(m4->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "aptr pointee is struct");
	mu_assert_streq(m4->type->pointer.type->identifier.name, "atomic.Pointer[sync.readOnly]", "aptr pointee name");

	RzTypeStructMember *m5 = rz_vector_index_ptr(&ws->struct_data.members, 5);
	mu_assert_eq(m5->type->kind, RZ_TYPE_KIND_IDENTIFIER, "once is identifier");
	mu_assert_eq(m5->type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "once is struct");
	mu_assert_streq(m5->type->identifier.name, "sync.OnceValue[go.shape.bool]", "once name");

	RzTypeStructMember *m6 = rz_vector_index_ptr(&ws->struct_data.members, 6);
	mu_assert_eq(m6->type->kind, RZ_TYPE_KIND_ARRAY, "garr is array");
	mu_assert_eq(m6->type->array.count, 4, "garr count");
	mu_assert_eq(m6->type->array.type->kind, RZ_TYPE_KIND_IDENTIFIER, "garr elem is identifier");
	mu_assert_eq(m6->type->array.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "garr elem is struct");
	mu_assert_streq(m6->type->array.type->identifier.name, "pkg.Generic[a.B]", "garr elem name");

	RzTypeStructMember *m7 = rz_vector_index_ptr(&ws->struct_data.members, 7);
	mu_assert_eq(m7->type->kind, RZ_TYPE_KIND_POINTER, "path is pointer");
	mu_assert_eq(m7->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "path pointee is identifier");
	mu_assert_eq(m7->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "path pointee is struct");
	mu_assert_streq(m7->type->pointer.type->identifier.name, "my-pkg/sub.Type", "path pointee name");

	RzBaseType *td = rz_type_db_get_typedef(typedb, "alias.Ptr");
	mu_assert_notnull(td, "alias.Ptr typedef loaded");
	mu_assert_eq(td->type->kind, RZ_TYPE_KIND_POINTER, "typedef target is pointer");
	mu_assert_eq(td->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "typedef pointee is identifier");
	mu_assert_eq(td->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "typedef pointee is struct");
	mu_assert_streq(td->type->pointer.type->identifier.name, "config.Config", "typedef pointee name");

	return true;
}

bool test_types_save_load_qualified_identifiers() {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");

	Sdb *db = sdb_new0();
	// Define referenced structs in db so save_struct() emits real qualified types instead of unknown_t.
	add_dummy_qualified_struct(db, "config.Config");
	add_dummy_qualified_struct(db, "vpn.TunnelStats");
	add_dummy_qualified_struct(db, "pkg.Item");
	add_dummy_qualified_struct(db, "a.b.c");
	add_dummy_qualified_struct(db, "atomic.Pointer[sync.readOnly]");
	add_dummy_qualified_struct(db, "sync.OnceValue[go.shape.bool]");
	add_dummy_qualified_struct(db, "pkg.Generic[a.B]");
	add_dummy_qualified_struct(db, "my-pkg/sub.Type");

	sdb_set(db, "comms.WSClient", "struct");
	sdb_set(db, "struct.comms.WSClient", "cfg,stats,items,ro,aptr,once,garr,path");
	sdb_set(db, "struct.comms.WSClient.cfg", "struct config.Config *,0,0");
	sdb_set(db, "struct.comms.WSClient.stats", "struct vpn.TunnelStats,8,0");
	sdb_set(db, "struct.comms.WSClient.items", "struct pkg.Item[4],80,0");
	sdb_set(db, "struct.comms.WSClient.ro", "const struct a.b.c * const,112,0");
	sdb_set(db, "struct.comms.WSClient.aptr", "struct atomic.Pointer[sync.readOnly] *,120,0");
	sdb_set(db, "struct.comms.WSClient.once", "struct sync.OnceValue[go.shape.bool],128,0");
	sdb_set(db, "struct.comms.WSClient.garr", "struct pkg.Generic[a.B][4],136,0");
	sdb_set(db, "struct.comms.WSClient.path", "struct my-pkg/sub.Type *,168,0");
	sdb_set(db, "alias.Ptr", "typedef");
	sdb_set(db, "typedef.alias.Ptr", "struct config.Config *");

	mu_assert_true(rz_serialize_types_load(db, typedb, NULL), "load dot-qualified struct and typedef");
	mu_assert_true(assert_qualified_wsclient_and_alias(typedb), "initial qualified types verified");

	// Round-trip save and reload: verify saved SDB emits real qualified strings and reload preserves every member.
	Sdb *saved = sdb_new0();
	rz_serialize_types_save(saved, typedb);
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.cfg"), "struct config.Config *,0,0", "saved cfg");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.stats"), "struct vpn.TunnelStats,8,0", "saved stats");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.items"), "struct pkg.Item [4],80,0", "saved items");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.ro"), "const struct a.b.c * const ,112,0", "saved ro");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.aptr"), "struct atomic.Pointer[sync.readOnly] *,120,0", "saved aptr");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.once"), "struct sync.OnceValue[go.shape.bool],128,0", "saved once");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.garr"), "struct pkg.Generic[a.B] [4],136,0", "saved garr");
	mu_assert_streq(sdb_const_get(saved, "struct.comms.WSClient.path"), "struct my-pkg/sub.Type *,168,0", "saved path");
	mu_assert_streq(sdb_const_get(saved, "typedef.alias.Ptr"), "struct config.Config *", "saved alias.Ptr");

	RzTypeDB *reloaded = rz_type_db_new();
	rz_type_db_init(reloaded, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");
	mu_assert_true(rz_serialize_types_load(saved, reloaded, NULL), "round-trip reload");
	mu_assert_true(assert_qualified_wsclient_and_alias(reloaded), "reloaded qualified types verified");
	rz_type_db_free(reloaded);
	sdb_free(saved);

	// Negative test: malformed qualified strings must still fail cleanly.
	const char *bad_types[] = {
		"struct ..bad",
		"struct pkg.",
		"struct pkg.Bad garbage",
		"struct pkg.Bad[0]",
		"struct 123.456",
		"struct pkg.Bad[",
		"struct pkg.Bad[a.B",
		"struct pkg.Bad[]",
		"struct pkg.Bad[a.B]]",
		"struct pkg.Bad[a;b]",
		"struct pkg.Bad[a b]",
		"struct pkg.Bad[***]",
		"struct /pkg.Bad",
		"struct -pkg.Bad",
		"struct pkg//sub.Bad",
		"struct pkg.Bad-",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_types); i++) {
		Sdb *bad = sdb_new0();
		sdb_set(bad, "bad.S", "struct");
		sdb_set(bad, "struct.bad.S", "f");
		char val[128];
		rz_strf(val, "%s,0,0", bad_types[i]);
		sdb_set(bad, "struct.bad.S.f", val);
		RzTypeDB *tdb = rz_type_db_new();
		rz_type_db_init(tdb, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");
		mu_assert_true(rz_serialize_types_load(bad, tdb, NULL), "load completes safely on malformed type");
		mu_assert_null(rz_type_db_get_struct(tdb, "bad.S"), "malformed qualified type rejected");
		rz_type_db_free(tdb);
		sdb_free(bad);
	}

	sdb_free(db);
	rz_type_db_free(typedb);
	mu_end;
}

int all_tests() {
	mu_run_test(test_types_save);
	mu_run_test(test_types_load);
	mu_run_test(test_types_load_enum_underlying_forward);
	mu_run_test(test_types_save_load_qualified_identifiers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
