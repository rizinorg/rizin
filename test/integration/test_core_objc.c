// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_objc_blocks_mach0_blocks_ext(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/mach0-blocks-ext", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open mach0-blocks-ext");
	rz_core_bin_load(core, "bins/mach0/mach0-blocks-ext", UT64_MAX);

	RzPVector *blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse_objc_blocks");
	mu_assert_eq(rz_pvector_len(blocks), 1, "1 global block found");
	const RzCoreObjcBlock *b = rz_pvector_at(blocks, 0);
	mu_assert_eq(b->addr, 0x100001090ULL, "block addr");
	mu_assert_eq(b->invoke_addr, 0x100000d40ULL, "invoke addr");
	mu_assert_eq(b->descriptor_addr, 0x100001070ULL, "descriptor addr");
	mu_assert_true(b->is_global, "is_global");
	mu_assert_notnull(b->signature, "signature recovered");
	rz_pvector_free(blocks);

	char *out = rz_core_cmd_str(core, "aalob");
	mu_assert_notnull(out, "aalob output");
	mu_assert_notnull(strstr(out, "0x100001090 global invoke=0x100000d40"), "aalob line");
	free(out);

	char *json = rz_core_cmd_str(core, "aalobj");
	mu_assert_notnull(json, "aalobj output");
	mu_assert_notnull(strstr(json, "\"invoke\":4294970688"), "aalobj invoke");
	free(json);

	RzFlagItem *fi = rz_flag_get(core->flags, "objc.block.invoke.100000d40");
	mu_assert_notnull(fi, "invoke flag created");
	mu_assert_eq(fi->offset, 0x100000d40ULL, "invoke flag offset");

	rz_core_free(core);
	mu_end;
}

static bool test_objc_blocks_battery_life_arm64(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/BatteryLife.arm_64.1", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open BatteryLife.arm_64.1");
	rz_core_bin_load(core, "bins/mach0/BatteryLife.arm_64.1", UT64_MAX);

	RzPVector *blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse_objc_blocks on BatteryLife");
	mu_assert("multiple blocks found", rz_pvector_len(blocks) >= 5);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	void **it;
	rz_pvector_foreach (blocks, it) {
		const RzCoreObjcBlock *b = *it;
		mu_assert_neq(b->addr, 0x10012c138ULL, "GOT _NSConcreteStackBlock excluded");
		RzBinSection *inv_sec = rz_bin_get_section_at(obj, b->invoke_addr, true);
		mu_assert_notnull(inv_sec, "invoke in mapped section");
		mu_assert_true((inv_sec->perm & RZ_PERM_X) != 0, "invoke in executable section");
		mu_assert("descriptor read succeeded (non-zero size)", b->block_size > 0);
	}
	rz_pvector_free(blocks);

	rz_core_free(core);
	mu_end;
}

static bool test_objc_blocks_validation_and_small_desc(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/mach0-blocks-ext", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open mach0-blocks-ext");
	rz_core_bin_load(core, "bins/mach0/mach0-blocks-ext", UT64_MAX);
	rz_config_set_b(core->config, "io.cache", true);

	ut8 buf[8];
	// Unmapped invoke must be rejected
	rz_write_le64(buf, 0xdeadbeef0000ULL);
	mu_assert_true(rz_io_write_at(core->io, 0x100001090ULL + 16, buf, 8), "patch invoke unmapped");
	RzPVector *blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse with unmapped invoke");
	mu_assert_eq(rz_pvector_len(blocks), 0, "unmapped invoke rejected");
	rz_pvector_free(blocks);

	// Restore invoke; unmapped descriptor must be rejected
	rz_write_le64(buf, 0x100000d40ULL);
	mu_assert_true(rz_io_write_at(core->io, 0x100001090ULL + 16, buf, 8), "restore invoke");
	rz_write_le64(buf, 0xdeadbeef0000ULL);
	mu_assert_true(rz_io_write_at(core->io, 0x100001090ULL + 24, buf, 8), "patch desc unmapped");
	blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse with unmapped desc");
	mu_assert_eq(rz_pvector_len(blocks), 0, "unmapped desc rejected");
	rz_pvector_free(blocks);

	// Restore desc; convert to BLOCK_SMALL_DESCRIPTOR | HAS_COPY_DISPOSE | IS_GLOBAL | HAS_SIGNATURE
	rz_write_le64(buf, 0x100001070ULL);
	mu_assert_true(rz_io_write_at(core->io, 0x100001090ULL + 24, buf, 8), "restore desc");
	ut32 small_flags = (1U << 22) | (1U << 25) | (1U << 28) | (1U << 30);
	rz_write_le32(buf, small_flags);
	mu_assert_true(rz_io_write_at(core->io, 0x100001090ULL + 8, buf, 4), "patch small flags");

	ut8 sdesc[20] = { 0 };
	rz_write_le32(sdesc, 0x30U | 0x80000000U); // size + has_in_descriptor_flags bit
	rz_write_le32(sdesc + 4, (ut32)(st32)((st64)0x100000f94ULL - (st64)(0x100001070ULL + 4))); // "i8@?0"
	rz_write_le32(sdesc + 8, 0); // layout
	rz_write_le32(sdesc + 12, (ut32)(st32)((st64)0x100000d40ULL - (st64)(0x100001070ULL + 12))); // exec copy
	rz_write_le32(sdesc + 16, (ut32)(st32)((st64)0x100001070ULL - (st64)(0x100001070ULL + 16))); // non-exec dispose
	mu_assert_true(rz_io_write_at(core->io, 0x100001070ULL, sdesc, sizeof(sdesc)), "write small desc");

	blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse small desc");
	mu_assert_eq(rz_pvector_len(blocks), 1, "1 small-desc block found");
	const RzCoreObjcBlock *b = rz_pvector_at(blocks, 0);
	mu_assert_eq(b->block_size, 0x30ULL, "small desc size masked");
	mu_assert_notnull(b->signature, "small desc signature");
	mu_assert_streq(b->signature, "i8@?0", "small desc signature text");
	mu_assert_eq(b->copy_helper, 0x100000d40ULL, "small desc exec copy helper");
	mu_assert_eq(b->dispose_helper, 0ULL, "small desc non-exec dispose helper filtered");
	rz_pvector_free(blocks);

	rz_core_free(core);
	mu_end;
}

static bool test_objc_stubs_and_refs(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/hello-macos-arm64-objc-stubs-stripped", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open arm64 objc stubs");
	rz_core_bin_load(core, "bins/mach0/hello-macos-arm64-objc-stubs-stripped", UT64_MAX);

	rz_core_cmd0(core, "aa");
	rz_core_analysis_objc_stubs(core);
	RzFlagItem *stub_fi = rz_flag_get(core->flags, "stub.objc_msgSend_methodWithoutArgs");
	mu_assert_notnull(stub_fi, "stub.objc_msgSend_methodWithoutArgs flag created");

	// Add a DATA xref and a duplicate flag at the same stub offset to verify filtering & dedup
	const ut64 fake_data_from = 0x100003000ULL;
	rz_analysis_xrefs_set(core->analysis, fake_data_from, stub_fi->offset, RZ_ANALYSIS_XREF_TYPE_DATA);
	RzFlagItem *dup_fi = rz_flag_set(core->flags, "dup.objc_msgSend_methodWithoutArgs", stub_fi->offset, 1);
	if (dup_fi) {
		rz_flag_item_set_realname(core->flags, dup_fi, "objc_msgSend$methodWithoutArgs");
	}

	RzList *xrefs_before = rz_analysis_xrefs_list(core->analysis);
	size_t before_cnt = xrefs_before ? rz_list_length(xrefs_before) : 0;
	rz_list_free(xrefs_before);

	rz_core_analysis_objc_refs(core, true);

	RzList *xrefs_after = rz_analysis_xrefs_list(core->analysis);
	size_t after_cnt = xrefs_after ? rz_list_length(xrefs_after) : 0;
	rz_list_free(xrefs_after);
	mu_assert("aalor linked objc_msgSend$ stub callers to implementations", after_cnt > before_cnt);

	RzList *from_data = rz_analysis_xrefs_get_from(core->analysis, fake_data_from);
	mu_assert_notnull(from_data, "data xref still exists");
	mu_assert_eq(rz_list_length(from_data), 1, "DATA xref to stub did not emit CALL xref");
	rz_list_free(from_data);

	rz_core_free(core);
	mu_end;
}

static bool test_objc_small_method_list_ios14(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/objc-employee-ios14-arm64", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open objc-employee-ios14-arm64");
	rz_core_bin_load(core, "bins/mach0/objc-employee-ios14-arm64", UT64_MAX);

	rz_core_cmd0(core, "aa; aae");
	RzList *xrefs_before = rz_analysis_xrefs_list(core->analysis);
	size_t before_cnt = xrefs_before ? rz_list_length(xrefs_before) : 0;
	rz_list_free(xrefs_before);

	rz_core_analysis_objc_refs(core, true);

	RzList *xrefs_after = rz_analysis_xrefs_list(core->analysis);
	size_t after_cnt = xrefs_after ? rz_list_length(xrefs_after) : 0;
	rz_list_free(xrefs_after);
	mu_assert("aalor recovered small method list refs", after_cnt > before_cnt);

	rz_core_free(core);
	mu_end;
}

static bool test_objc_blocks_rebased_va_flagspace_and_comments(void) {
	// Rebased Mach-O (-B 0x200000000), flagspace preservation, comment append, and interrupt
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/mach0/mach0-blocks-ext", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open mach0-blocks-ext");
	rz_core_bin_load(core, "bins/mach0/mach0-blocks-ext", 0x200000000ULL);

	RzPVector *blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse rebased blocks");
	mu_assert_eq(rz_pvector_len(blocks), 1, "1 rebased block found");
	const RzCoreObjcBlock *b = rz_pvector_at(blocks, 0);
	mu_assert_eq(b->addr, 0x200001090ULL, "rebased block addr");
	mu_assert_eq(b->invoke_addr, 0x200000d40ULL, "rebased invoke addr");
	mu_assert_eq(b->descriptor_addr, 0x200001070ULL, "rebased descriptor addr");
	mu_assert_streq(b->signature, "i8@?0", "rebased signature");
	rz_pvector_free(blocks);

	// Preserve existing comment on invoke_addr and restore active flagspace cleanly
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, 0x200000d40ULL, "existing note");
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_FUNCTIONS);
	mu_assert_true(rz_core_analysis_objc_blocks(core, NULL), "aalob on rebased binary");
	const RzSpace *cur_fs = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur_fs, "flagspace restored");
	mu_assert_streq(cur_fs->name, RZ_FLAGS_FS_FUNCTIONS, "previous flagspace preserved");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x200000d40ULL);
	mu_assert_notnull(cmt, "comment present");
	mu_assert_notnull(strstr(cmt, "existing note"), "existing comment not clobbered");
	mu_assert_notnull(strstr(cmt, "ObjC block invoke (i8@?0)"), "block comment appended");

	// io.va=false physical mode
	rz_config_set_b(core->config, "io.va", false);
	blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "parse blocks with io.va=false");
	mu_assert_eq(rz_pvector_len(blocks), 1, "1 block found with io.va=false");
	b = rz_pvector_at(blocks, 0);
	mu_assert_eq(b->addr, 0x1090ULL, "physical block addr");
	mu_assert_eq(b->invoke_addr, 0xd40ULL, "physical invoke addr");
	mu_assert_streq(b->signature, "i8@?0", "physical signature");
	rz_pvector_free(blocks);
	rz_config_set_b(core->config, "io.va", true);

	// Interrupt check
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_interrupt_set_breaked(core->intr, true);
	blocks = rz_core_analysis_parse_objc_blocks(core);
	mu_assert_notnull(blocks, "interrupted parse_objc_blocks");
	mu_assert_eq(rz_pvector_len(blocks), 0, "interrupted parse returns 0 blocks");
	rz_pvector_free(blocks);
	rz_interrupt_break_pop(core->intr);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_objc_blocks_mach0_blocks_ext);
	mu_run_test(test_objc_blocks_battery_life_arm64);
	mu_run_test(test_objc_blocks_validation_and_small_desc);
	mu_run_test(test_objc_stubs_and_refs);
	mu_run_test(test_objc_small_method_list_ios14);
	mu_run_test(test_objc_blocks_rebased_va_flagspace_and_comments);
	return tests_passed != tests_run;
}

mu_main(all_tests)
