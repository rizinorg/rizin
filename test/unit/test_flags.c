// SPDX-FileCopyrightText: 2019 xarkes
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_flag.h>
#include "minunit.h"

bool test_rz_flag_get_set(void) {
	RzFlag *flags;
	RzFlagItem *fi;

	flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new () failed");

	rz_flag_set(flags, "foo", 1024, 50);
	fi = rz_flag_get_i(flags, 1024);
	mu_assert_notnull(fi, "cannot find 'foo' flag at 1024");

	rz_flag_set(flags, "foo", 300LL, 0);
	fi = rz_flag_get_i(flags, 0);
	mu_assert_null(fi, "found a flag at 0 while there is none");
	fi = rz_flag_get_i(flags, 300LL);
	mu_assert_notnull(fi, "cannot find 'foo' flag at 300LL");

	fi = rz_flag_get(flags, "foo");
	mu_assert_notnull(fi, "cannot find 'foo' flag");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_by_spaces(void) {
	RzFlag *flags;
	RzFlagItem *fi;

	flags = rz_flag_new();
	rz_flag_space_set(flags, "sp1");
	rz_flag_set(flags, "foo1", 1024, 50);
	rz_flag_set(flags, "foo2", 1024, 0);
	rz_flag_space_set(flags, "sp2");
	rz_flag_set(flags, "foo3", 1024, 50);
	rz_flag_set(flags, "foo4", 1024, 0);
	rz_flag_space_set(flags, "sp3");
	rz_flag_set(flags, "foo5", 1024, 50);
	rz_flag_set(flags, "foo6", 1024, 0);
	rz_flag_space_set(flags, "sp4");
	rz_flag_set(flags, "foo7", 1024, 50);

	fi = rz_flag_get_by_spaces(flags, 1024, "sp2", "sp4", NULL);
	mu_assert_notnull(fi, "should be retrieved");
	mu_assert_streq(fi->name, "foo3", "first defined in sp2 should be get");

	fi = rz_flag_get_by_spaces(flags, 1024, NULL);
	mu_assert_notnull(fi, "something should be retrieved");
	mu_assert_streq(fi->name, "foo1", "a random one should be get (the first)");

	fi = rz_flag_get_by_spaces(flags, 1024, "sp5", "sp8", "sp1", "sp3", "sp10", NULL);
	mu_assert_notnull(fi, "something should be retrieved");
	mu_assert_streq(fi->name, "foo1", "first defined in sp1 should be get");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_at() {
	RzFlag *flag = rz_flag_new();

	rz_flag_space_set(flag, "sp1");
	RzFlagItem *foo = rz_flag_set(flag, "foo", 1024, 0);

	RzFlagItem *fi;
	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_ptreq(fi, foo, "flag at exact");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "no flag at -1");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "no flag at +1");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_ptreq(fi, foo, "flag at exact");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "no flag at -1");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_ptreq(fi, foo, "flag at +1");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_ptreq(fi, foo, "flag at +more");

	rz_flag_space_set(flag, "sp2");

	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "space mask");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_null(fi, "space mask");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_null(fi, "space mask");

	RzFlagItem *oof = rz_flag_set(flag, "oof", 1234, 0);

	fi = rz_flag_get_at(flag, 1234, false);
	mu_assert_ptreq(fi, oof, "other space");

	rz_flag_space_set(flag, "sp1");

	fi = rz_flag_get_at(flag, 1024, false);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1023, false);
	mu_assert_null(fi, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1025, false);
	mu_assert_null(fi, "non-interference of spaces");

	fi = rz_flag_get_at(flag, 1024, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1023, true);
	mu_assert_null(fi, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1025, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 1234, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");
	fi = rz_flag_get_at(flag, 2048, true);
	mu_assert_ptreq(fi, foo, "non-interference of spaces");

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_set_next() {
	RzFlag *flag = rz_flag_new();

	RzFlagItem *fi = rz_flag_set_next(flag, "catastasis", 0x100, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis", "flag_name");
	RzFlagItem *fi2 = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 0);
	mu_assert_notnull(fi2, "set flag");
	mu_assert_streq(fi2->name, "catastasis.fa1afe1", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", (ut64)-1, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.ffffffffffffffff", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 0);
	mu_assert_ptreq(fi, fi2, "set matching");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 10);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.0", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis", 0xfa1afe1, 8);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.1", "flag_name");
	fi = rz_flag_set_next(flag, "catastasis.fa1afe1", 0x200, 0);
	mu_assert_notnull(fi, "set flag");
	mu_assert_streq(fi->name, "catastasis.fa1afe1.200", "flag_name");

	RzList *all = rz_flag_all_list(flag, false);
	mu_assert_eq(rz_list_length(all), 6, "all flags count");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 0))->name, "catastasis", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 1))->name, "catastasis.fa1afe1.200", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 2))->name, "catastasis.fa1afe1", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 3))->name, "catastasis.0", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 4))->name, "catastasis.1", "flag name");
	mu_assert_streq(((RzFlagItem *)rz_list_get_n(all, 5))->name, "catastasis.ffffffffffffffff", "flag name");
	rz_list_free(all);

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_set_next_unfiltered(void) {
	RzFlag *flag = rz_flag_new();
	mu_assert_notnull(flag, "rz_flag_new() failed");

	RzFlagItem *fi1 = rz_flag_set_next(flag, "my-mod.str.hello", 0x100, 6);
	mu_assert_notnull(fi1, "first unfiltered flag");
	mu_assert_streq(fi1->name, "my_mod.str.hello", "first unfiltered flag name");
	mu_assert_eq(fi1->offset, 0x100, "first unfiltered flag offset");

	RzFlagItem *fi2 = rz_flag_set_next(flag, "my-mod.str.hello", 0x200, 6);
	mu_assert_notnull(fi2, "second unfiltered flag");
	mu_assert_streq(fi2->name, "my_mod.str.hello.200", "second unfiltered flag name");
	mu_assert_eq(fi2->offset, 0x200, "second unfiltered flag offset");
	mu_assert_eq(fi1->offset, 0x100, "first unfiltered flag preserved");

	RzFlagItem *fi_same = rz_flag_set_next(flag, "my-mod.str.hello", 0x200, 6);
	mu_assert_ptreq(fi_same, fi2, "idempotent unfiltered flag lookup");

	RzFlagItem *fi3 = rz_flag_set_next(flag, "foo-", 0x300, 4);
	mu_assert_notnull(fi3, "trailing filtered char flag 1");
	mu_assert_streq(fi3->name, "foo", "trailing filtered char trimmed");

	RzFlagItem *fi4 = rz_flag_set_next(flag, "foo-", 0x400, 4);
	mu_assert_notnull(fi4, "trailing filtered char flag 2");
	mu_assert_streq(fi4->name, "foo.400", "clean suffix without trailing underscore");

	mu_assert_null(rz_flag_set_next(flag, "   ", 0x500, 4), "whitespace-only rejected");
	mu_assert_null(rz_flag_set_next(flag, "", 0x500, 4), "empty rejected");

	rz_flag_free(flag);
	mu_end;
}

bool test_rz_flag_get_preferred_item() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x1337;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "sym.real_name", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "custom.name", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "sym.real_name", "must prefer symbol space item");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_preferred_item_fallback_non_aav() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x4242;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "aav.0x00004242", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "obj.__stack_chk_guard", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "obj.__stack_chk_guard", "must fallback to non-aav item");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_preferred_item_keep_aav_when_only_aav() {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	ut64 off = 0x5151;
	rz_flag_space_set(flags, "symbols");
	rz_flag_set(flags, "aav.0x00005151", off, 0);
	rz_flag_space_set(flags, "custom");
	rz_flag_set(flags, "aav.0x0000beef", off, 0);

	RzFlagItem *fi = rz_flag_get_preferred_item(flags, off);
	mu_assert_notnull(fi, "preferred flag should exist");
	mu_assert_streq(fi->name, "aav.0x00005151", "must keep preferred aav when no non-aav fallback exists");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_unset_all_off(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	mu_assert_false(rz_flag_unset_all_off(flags, 0x2000), "no flags at 0x2000");

	RzFlagItem *f1 = rz_flag_set(flags, "sym.alpha", 0x2000, 4);
	rz_flag_item_set_realname(flags, f1, "alpha::real");
	rz_flag_set(flags, "reloc.alpha", 0x2000, 8);
	rz_flag_set(flags, "sym.beta", 0x2010, 4);

	mu_assert_true(rz_flag_unset_all_off(flags, 0x2000), "unset multiple flags at 0x2000");
	mu_assert_null(rz_flag_get(flags, "sym.alpha"), "sym.alpha removed");
	mu_assert_null(rz_flag_get(flags, "alpha::real"), "realname removed");
	mu_assert_null(rz_flag_get(flags, "reloc.alpha"), "reloc.alpha removed");
	mu_assert_null(rz_flag_get_list(flags, 0x2000), "offset list removed");
	mu_assert_notnull(rz_flag_get(flags, "sym.beta"), "neighbor flag preserved");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_realname_collision_unset(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	RzFlagItem *a = rz_flag_set(flags, "foo", 0x1000, 4);
	RzFlagItem *b = rz_flag_set(flags, "bar", 0x2000, 4);
	RzFlagItem *c = rz_flag_set(flags, "baz", 0x3000, 4);
	RzFlagItem *d = rz_flag_set(flags, "qux", 0x4000, 4);
	mu_assert_notnull(a, "set foo");
	mu_assert_notnull(b, "set bar");
	mu_assert_notnull(c, "set baz");
	mu_assert_notnull(d, "set qux");

	rz_flag_item_set_realname(flags, b, "foo");
	rz_flag_item_set_realname(flags, c, "foo");
	rz_flag_item_set_realname(flags, d, "qux::real1");

	mu_assert_true(rz_flag_unset_all_off(flags, 0x2000), "unset bar at 0x2000");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after unset_all_off");
	const RzList *l1000 = rz_flag_get_list(flags, 0x1000);
	mu_assert_notnull(l1000, "list at 0x1000 preserved");
	mu_assert_streq(((RzFlagItem *)rz_list_first_val(l1000))->name, "foo", "foo item intact");

	mu_assert_true(rz_flag_unset(flags, c), "unset baz");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after rz_flag_unset");

	rz_flag_item_set_realname(flags, d, "qux::real2");
	mu_assert_null(rz_flag_get(flags, "qux::real1"), "old realname removed on replace");
	mu_assert_ptreq(rz_flag_get(flags, "qux::real2"), d, "new realname registered");

	rz_flag_item_set_realname(flags, d, "foo");
	rz_flag_item_set_realname(flags, d, "qux::real3");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved when replacing colliding realname");
	mu_assert_ptreq(rz_flag_get(flags, "qux::real3"), d, "updated realname registered");

	mu_assert_true(rz_flag_rename(flags, d, "qux_renamed"), "rename flag with realname");
	mu_assert_null(rz_flag_get(flags, "qux::real3"), "old realname removed on rename");
	mu_assert_ptreq(rz_flag_get(flags, "qux_renamed"), d, "renamed flag registered");
	mu_assert_true(rz_flag_unset(flags, d), "unset renamed flag");
	mu_assert_null(rz_flag_get(flags, "qux_renamed"), "renamed flag unset");
	mu_assert_null(rz_flag_get(flags, "qux::real3"), "old realname stays gone after unset");

	RzFlagItem *s1 = rz_flag_set(flags, "same_x", 0x5000, 4);
	RzFlagItem *s2 = rz_flag_set(flags, "same_y", 0x5000, 4);
	mu_assert_notnull(s1, "set same_x");
	mu_assert_notnull(s2, "set same_y");
	rz_flag_item_set_realname(flags, s1, "same_y");
	mu_assert_true(rz_flag_unset_all_off(flags, 0x5000), "unset colliding flags at same offset");
	mu_assert_null(rz_flag_get(flags, "same_x"), "same_x unset");
	mu_assert_null(rz_flag_get(flags, "same_y"), "same_y unset");

	RzFlagItem *r1 = rz_flag_set(flags, "reuse_real", 0x6000, 4);
	RzFlagItem *r2 = rz_flag_set(flags, "reuse_orig", 0x6100, 4);
	mu_assert_notnull(r1, "set reuse_real");
	mu_assert_notnull(r2, "set reuse_orig");
	rz_flag_item_set_realname(flags, r2, "reuse_real");
	mu_assert_true(rz_flag_unset(flags, r1), "unset reuse_real");
	mu_assert_true(rz_flag_rename(flags, r2, "reuse_real"), "rename to freed colliding realname");
	mu_assert_ptreq(rz_flag_get(flags, "reuse_real"), r2, "renamed flag preserved");
	mu_assert_streq(r2->name, "reuse_real", "renamed flag name updated");
	mu_assert_streq(r2->realname, "reuse_real", "renamed flag realname updated");
	mu_assert_true(rz_flag_unset(flags, r2), "unset renamed flag");
	mu_assert_null(rz_flag_get(flags, "reuse_real"), "renamed flag removed");

	RzFlagItem *e_null = rz_flag_set(flags, "edge_null_real", 0x7000, 4);
	mu_assert_notnull(e_null, "set edge_null_real");
	rz_flag_item_set_realname(flags, e_null, NULL);
	mu_assert_null(e_null->realname, "cleared realname is NULL");
	mu_assert_true(rz_flag_unset(flags, e_null), "unset flag with NULL realname");

	RzFlagItem *e_same = rz_flag_set(flags, "edge_same_str", 0x7100, 4);
	mu_assert_notnull(e_same, "set edge_same_str");
	rz_flag_item_set_realname(flags, e_same, "edge_same_str");
	mu_assert_true(rz_flag_unset(flags, e_same), "unset flag with equal dup realname");

	RzFlagItem *e_nf = rz_flag_set(flags, "edge_null_flag", 0x7200, 4);
	mu_assert_notnull(e_nf, "set edge_null_flag");
	rz_flag_item_set_realname(flags, e_nf, "foo");
	rz_flag_item_set_realname(NULL, e_nf, "");
	mu_assert_null(e_nf->realname, "cleared realname with NULL RzFlag");
	mu_assert_ptreq(rz_flag_get(flags, "foo"), a, "foo preserved after NULL RzFlag realname clear");
	mu_assert_true(rz_flag_unset(flags, e_nf), "unset edge_null_flag");

	rz_flag_free(flags);
	mu_end;
}

bool test_rz_flag_get_at_by_spaces(void) {
	RzFlag *flags = rz_flag_new();
	mu_assert_notnull(flags, "rz_flag_new() failed");

	// Missing offset with empty flag tree exercises !flags_at early return
	mu_assert_null(rz_flag_get_at_by_spaces(flags, false, 0x1000, "sp1", NULL), "empty tree returns NULL");

	rz_flag_space_set(flags, "sp1");
	RzFlagItem *f1 = rz_flag_set(flags, "flag_sp1", 0x1000, 4);
	mu_assert_notnull(f1, "set flag_sp1");
	rz_flag_space_set(flags, "sp2");
	RzFlagItem *f2 = rz_flag_set(flags, "flag_sp2", 0x2000, 4);
	mu_assert_notnull(f2, "set flag_sp2");

	// Exact offset match exercises flags_at->off == off early return
	RzFlagItem *fi = rz_flag_get_at_by_spaces(flags, false, 0x1000, "sp1", NULL);
	mu_assert_ptreq(fi, f1, "exact match in sp1");

	// Non-matching space with closest=false returns NULL
	mu_assert_null(rz_flag_get_at_by_spaces(flags, false, 0x2000, "sp1", NULL), "space mismatch exact returns NULL");

	// Closest match across spaces finds nearest earlier flag in sp1
	fi = rz_flag_get_at_by_spaces(flags, true, 0x2000, "sp1", NULL);
	mu_assert_ptreq(fi, f1, "closest match falls back to earlier flag in sp1");

	// Closest match before any flag returns NULL
	mu_assert_null(rz_flag_get_at_by_spaces(flags, true, 0x500, "sp1", NULL), "no earlier flag returns NULL");

	// Exact offset miss with closest=false returns NULL
	mu_assert_null(rz_flag_get_at_by_spaces(flags, false, 0x1040, "sp1", NULL), "non-exact offset with closest=false returns NULL");

	// Both exact and closest lookups prefer non-function-prefix flags over sym.*
	rz_flag_space_set(flags, "symbols");
	RzFlagItem *sym_first = rz_flag_set(flags, "sym.guardcf.0x3000", 0x3000, 1);
	RzFlagItem *pdb_second = rz_flag_set(flags, "pdb.mod.Target", 0x3000, 1);
	mu_assert_notnull(sym_first, "set sym_first");
	mu_assert_notnull(pdb_second, "set pdb_second");

	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, true, 0x3000, "symbols", NULL), pdb_second, "exact lookup prefers non-function-prefix flag");
	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, true, 0x3040, "symbols", NULL), pdb_second, "closest lookup prefers non-function-prefix flag over sym.*");

	RzFlagItem *pdb_first = rz_flag_set(flags, "pdb.mod.First", 0x4000, 1);
	RzFlagItem *sym_second = rz_flag_set(flags, "sym.guardcf.0x4000", 0x4000, 1);
	mu_assert_notnull(pdb_first, "set pdb_first");
	mu_assert_notnull(sym_second, "set sym_second");

	mu_assert_ptreq(rz_flag_get_at_by_spaces(flags, true, 0x4020, "symbols", NULL), pdb_first, "closest lookup keeps earlier non-function-prefix flag");

	rz_flag_free(flags);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rz_flag_get_set);
	mu_run_test(test_rz_flag_by_spaces);
	mu_run_test(test_rz_flag_get_at);
	mu_run_test(test_rz_flag_get_at_by_spaces);
	mu_run_test(test_rz_flag_set_next);
	mu_run_test(test_rz_flag_set_next_unfiltered);
	mu_run_test(test_rz_flag_get_preferred_item);
	mu_run_test(test_rz_flag_get_preferred_item_fallback_non_aav);
	mu_run_test(test_rz_flag_get_preferred_item_keep_aav_when_only_aav);
	mu_run_test(test_rz_flag_unset_all_off);
	mu_run_test(test_rz_flag_realname_collision_unset);
	return tests_passed != tests_run;
}

mu_main(all_tests)
