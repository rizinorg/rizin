// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_flag.h>
#include "minunit.h"
#include "test_sdb.h"

Sdb *ref_0_db() {
	Sdb *db = sdb_new0();

	sdb_set(db, "realnames", "1");

	Sdb *spaces_db = sdb_ns(db, "spaces", true);
	sdb_set(spaces_db, "name", "fs");
	sdb_set(spaces_db, "spacestack", "[\"reveries\"]");
	Sdb *spaces_spaces_db = sdb_ns(spaces_db, "spaces", true);
	sdb_set(spaces_spaces_db, "ghost", "s");
	sdb_set(spaces_spaces_db, "reveries", "s");

	Sdb *tags_db = sdb_ns(db, "tags", true);
	sdb_set(tags_db, "tag." PERTURBATOR, PERTURBATOR);
	sdb_set(tags_db, "tag.lotus", "eater");

	Sdb *zones_db = sdb_ns(db, "zones", true);
	sdb_set(zones_db, "blackwater park", "{\"from\":12345,\"to\":12648243}");
	sdb_set(zones_db, PERTURBATOR, "{\"from\":3735928559,\"to\":18446744073709551614}");

	Sdb *flags_db = sdb_ns(db, "flags", true);
	sdb_set(flags_db, "foobars", "{\"realname\":\"Foobars\",\"demangled\":true,\"offset\":4919,\"size\":16,\"space\":\"reveries\",\"color\":\"white\",\"comment\":\"windowpane\",\"alias\":\"f00b4r5\"}");
	sdb_set(flags_db, "f00b4r5", "{\"realname\":\"f00b4r5\",\"demangled\":false,\"offset\":4919,\"size\":1}");
	sdb_set(flags_db, "deliverance", "{\"realname\":\"deliverance\",\"demangled\":false,\"offset\":1403,\"size\":19}");

	return db;
}

RzFlag *ref_0_flag() {
	RzFlag *flag = rz_flag_new();

	flag->realnames = true;

	rz_flag_set(flag, "deliverance", 0x42 + 1337, 0x13);
	rz_flag_set(flag, "f00b4r5", 0x1337, 1);

	rz_flag_space_set(flag, "ghost");
	rz_flag_space_set(flag, "reveries");

	RzFlagItem *foobars = rz_flag_set(flag, "foobars", 0x1337, 0x10);
	foobars->demangled = true;
	rz_flag_item_set_realname(flag, foobars, "Foobars");
	rz_flag_item_set_color(foobars, "white");
	rz_flag_item_set_comment(foobars, "windowpane");
	rz_flag_item_set_alias(foobars, "f00b4r5");

	rz_flag_tags_set(flag, "lotus", "eater");
	rz_flag_tags_set(flag, PERTURBATOR, PERTURBATOR);

	rz_flag_zone_add(flag, PERTURBATOR, 0xdeadbeef);
	rz_flag_zone_add(flag, PERTURBATOR, UT64_MAX - 1);
	rz_flag_zone_add(flag, "blackwater park", 0xc0ff33);
	rz_flag_zone_add(flag, "blackwater park", 12345);

	return flag;
}

Sdb *ref_1_db() {
	Sdb *db = sdb_new0();

	sdb_set(db, "realnames", "0");

	Sdb *spaces_db = sdb_ns(db, "spaces", true);
	sdb_set(spaces_db, "name", "fs");
	sdb_set(spaces_db, "spacestack", "[\"*\"]");
	sdb_ns(spaces_db, "spaces", true);
	sdb_ns(db, "tags", true);
	sdb_ns(db, "zones", true);
	sdb_ns(db, "flags", true);

	return db;
}

RzFlag *ref_1_flag() {
	RzFlag *flag = rz_flag_new();
	flag->realnames = false;
	return flag;
}

static bool test_save(RzFlag *flag, Sdb *ref) {
	Sdb *db = sdb_new0();
	rz_serialize_flag_save(db, flag);
	assert_sdb_eq(db, ref, "save");
	sdb_free(db);
	sdb_free(ref);
	rz_flag_free(flag);
	return true;
}

static bool space_eq(RzSpace *actual, RzSpace *expected) {
	mu_assert("space null", (!actual) == (!expected));
	if (expected != NULL) {
		mu_assert_streq(actual->name, expected->name, "space name");
	}
	return true;
}

static bool spaces_eq(RzSpaces *actual, RzSpaces *expected) {
	assert_streq_null(actual->name, expected->name, "spaces name");

	RBIter actual_iter = rz_rbtree_first(actual->spaces);
	RBIter expected_iter = rz_rbtree_first(expected->spaces);
	while (rz_rbtree_iter_has(&actual_iter) && rz_rbtree_iter_has(&expected_iter)) {
		RzSpace *actual_space = rz_rbtree_iter_get(&actual_iter, RzSpace, rb);
		RzSpace *expected_space = rz_rbtree_iter_get(&expected_iter, RzSpace, rb);
		if (!space_eq(actual_space, expected_space)) {
			return false;
		}
		rz_rbtree_iter_next(&actual_iter);
		rz_rbtree_iter_next(&expected_iter);
	}
	mu_assert("spaces count", !rz_rbtree_iter_has(&actual_iter) && !rz_rbtree_iter_has(&expected_iter));

	if (!space_eq(actual->current, expected->current)) {
		return false;
	}

	RzListIter *actual_stack_iter = rz_list_iterator(actual->spacestack);
	RzListIter *expected_stack_iter = rz_list_iterator(expected->spacestack);
	while (actual_stack_iter && expected_stack_iter) {
		RzSpace *actual_space = rz_list_val(actual_stack_iter);
		RzSpace *expected_space = rz_list_val(expected_stack_iter);
		if (!space_eq(actual_space, expected_space)) {
			return false;
		}
		actual_stack_iter = rz_list_next(actual_stack_iter);
		expected_stack_iter = rz_list_next(expected_stack_iter);
	}
	mu_assert("spacestack count", !actual_stack_iter && !expected_stack_iter);

	return true;
}

typedef struct {
	bool equal;
	RzFlag *other;
} FlagCmpCtx;

static bool flag_cmp(RzFlagItem *actual, RzFlagItem *expected) {
	mu_assert_notnull(expected, "flag");
	assert_streq_null(actual->realname, expected->realname, "flag realname");
	mu_assert_eq(actual->demangled, expected->demangled, "flag demangled");
	mu_assert_eq_fmt(actual->offset, expected->offset, "flag offset", "0x%" PFMT64x);
	mu_assert_eq_fmt(actual->size, expected->size, "flag size", "0x%" PFMT64x);
	mu_assert_eq(!actual->space, !expected->space, "flag space null");
	if (expected->space) {
		mu_assert_streq(actual->space->name, expected->space->name, "flag space");
	}
	assert_streq_null(actual->color, expected->color, "flag color");
	assert_streq_null(actual->comment, expected->comment, "flag comment");
	assert_streq_null(actual->alias, expected->alias, "flag alias");
	return true;
}

static bool flag_cmp_cb(RzFlagItem *fi, void *user) {
	FlagCmpCtx *ctx = user;
	RzFlagItem *fo = rz_flag_get(ctx->other, fi->name);
	if (!flag_cmp(fi, fo)) {
		ctx->equal = false;
		return false;
	}
	return true;
}

static bool test_load(Sdb *db, RzFlag *ref) {
	RzFlag *flag = rz_flag_new();

	bool loaded = rz_serialize_flag_load(db, flag, NULL);
	sdb_free(db);
	mu_assert("load success", loaded);

	if (!spaces_eq(&flag->spaces, &ref->spaces)) {
		return false;
	}

	size_t zones_length_actual = flag->zones ? rz_list_length(flag->zones) : 0;
	size_t zones_length_expect = ref->zones ? rz_list_length(ref->zones) : 0;
	mu_assert_eq(zones_length_actual, zones_length_expect, "zones count");
	RzListIter *actual_iter;
	RzFlagZoneItem *actual_zone;
	rz_list_foreach (flag->zones, actual_iter, actual_zone) {
		RzListIter *expected_iter;
		RzFlagZoneItem *expected_zone;
		rz_list_foreach (ref->zones, expected_iter, expected_zone) {
			if (strcmp(actual_zone->name, expected_zone->name) != 0) {
				continue;
			}
			mu_assert_streq(actual_zone->name, expected_zone->name, "zone name");
			mu_assert_eq_fmt(actual_zone->from, expected_zone->from, "zone from", "0x%" PFMT64x);
			mu_assert_eq_fmt(actual_zone->to, expected_zone->to, "zone from", "0x%" PFMT64x);
			goto kontinju;
		}
		mu_assert("zone", false);
	kontinju:
		continue;
	}

	mu_assert_eq(flag->realnames, ref->realnames, "realnames");
	assert_sdb_eq(flag->tags, ref->tags, "tags");

	mu_assert_eq(rz_flag_count(flag, NULL), rz_flag_count(ref, NULL), "flags count");
	FlagCmpCtx cmp_ctx = { true, ref };
	rz_flag_foreach(flag, flag_cmp_cb, &cmp_ctx);

	rz_flag_free(flag);
	rz_flag_free(ref);
	return true;
}

#define TEST_CALL(name, call) \
	bool name() { \
		if (!(call)) { \
			return false; \
		} \
		mu_end; \
	}

TEST_CALL(test_flag_0_save, test_save(ref_0_flag(), ref_0_db()));
TEST_CALL(test_flag_1_save, test_save(ref_1_flag(), ref_1_db()));
TEST_CALL(test_flag_0_load, test_load(ref_0_db(), ref_0_flag()));
TEST_CALL(test_flag_1_load, test_load(ref_1_db(), ref_1_flag()));

bool test_flag_realname_collision_load(void) {
	// Ensure loading flags where one flag's realname matches another flag's primary name
	// preserves both flags regardless of SDB iteration order (both same-offset and distinct offsets).
	RzFlag *orig = rz_flag_new();
	orig->realnames = true;
	rz_flag_space_set(orig, "globals");
	RzFlagItem *glob_same = rz_flag_set(orig, "Target.cpu.a", 0x1000, 0);
	mu_assert_notnull(glob_same, "glob_same");
	RzFlagItem *glob_diff = rz_flag_set(orig, "Target.cpu.b", 0x2000, 4);
	mu_assert_notnull(glob_diff, "glob_diff");

	rz_flag_space_set(orig, "symbols");
	RzFlagItem *sym_same = rz_flag_set(orig, "obj.Target.cpu.a", 0x1000, 80);
	mu_assert_notnull(sym_same, "sym_same");
	rz_flag_item_set_realname(orig, sym_same, "Target.cpu.a");

	RzFlagItem *sym_diff = rz_flag_set(orig, "obj.Target.cpu.b", 0x3000, 64);
	mu_assert_notnull(sym_diff, "sym_diff");
	rz_flag_item_set_realname(orig, sym_diff, "Target.cpu.b");

	// Also add a non-colliding realname to verify aliases still resolve after two-pass load.
	RzFlagItem *sym_alias = rz_flag_set(orig, "sym.unique", 0x4000, 16);
	mu_assert_notnull(sym_alias, "sym_alias");
	rz_flag_item_set_realname(orig, sym_alias, "Unique::Real");

	Sdb *db = sdb_new0();
	rz_serialize_flag_save(db, orig);

	RzFlag *loaded = rz_flag_new();
	bool ok = rz_serialize_flag_load(db, loaded, NULL);
	sdb_free(db);
	mu_assert_true(ok, "flag load with realname collisions succeeded");
	mu_assert_eq(rz_flag_count(loaded, NULL), 5, "all 5 flags preserved across round-trip");

	RzFlagItem *l_glob_a = rz_flag_get(loaded, "Target.cpu.a");
	RzFlagItem *l_sym_a = rz_flag_get(loaded, "obj.Target.cpu.a");
	mu_assert_notnull(l_glob_a, "primary Target.cpu.a present");
	mu_assert_notnull(l_sym_a, "obj.Target.cpu.a present");
	mu_assert_ptrneq(l_glob_a, l_sym_a, "same-offset flags remain distinct");
	mu_assert_streq(l_glob_a->name, "Target.cpu.a", "primary name preserved");
	mu_assert_eq(l_glob_a->size, 0, "primary size preserved");
	mu_assert_streq(l_glob_a->space->name, "globals", "primary space preserved");
	mu_assert_streq(l_sym_a->name, "obj.Target.cpu.a", "sym name preserved");
	mu_assert_streq(l_sym_a->realname, "Target.cpu.a", "sym realname preserved");
	mu_assert_eq(l_sym_a->size, 80, "sym size preserved");
	mu_assert_streq(l_sym_a->space->name, "symbols", "sym space preserved");

	RzFlagItem *l_glob_b = rz_flag_get(loaded, "Target.cpu.b");
	RzFlagItem *l_sym_b = rz_flag_get(loaded, "obj.Target.cpu.b");
	mu_assert_notnull(l_glob_b, "primary Target.cpu.b present");
	mu_assert_notnull(l_sym_b, "obj.Target.cpu.b present");
	mu_assert_eq(l_glob_b->offset, 0x2000, "primary Target.cpu.b offset preserved");
	mu_assert_eq(l_sym_b->offset, 0x3000, "obj.Target.cpu.b offset preserved");
	mu_assert_streq(l_sym_b->realname, "Target.cpu.b", "obj.Target.cpu.b realname preserved");

	RzFlagItem *l_alias = rz_flag_get(loaded, "Unique::Real");
	mu_assert_notnull(l_alias, "non-colliding realname alias resolves");
	mu_assert_streq(l_alias->name, "sym.unique", "alias resolves to sym.unique");

	rz_flag_free(loaded);
	rz_flag_free(orig);
	mu_end;
}

int all_tests() {
	mu_run_test(test_flag_0_save);
	mu_run_test(test_flag_1_save);
	mu_run_test(test_flag_0_load);
	mu_run_test(test_flag_1_load);
	mu_run_test(test_flag_realname_collision_load);
	return tests_passed != tests_run;
}

mu_main(all_tests)
