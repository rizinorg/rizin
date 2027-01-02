// SPDX-FileCopyrightText: 2025 KarlisS <karlis3p70l1ij@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"
#include "rz_analysis.h"
#include "rz_config.h"
#include "rz_types_base.h"

/**
 * Test the function analysis on >64K function.
 */
static bool test_analysis_fcn_large() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "init core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://240000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open 0 file");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	rz_core_analysis_fcn(core, 0, -1, RZ_ANALYSIS_XREF_TYPE_NULL, 5);

	RzAnalysisFunction *f = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(f, "Function not found");

	// no point in rest of test if some sanity check limited function size smaller than this
	mu_assert_eq(rz_analysis_function_linear_size(f), 240000, "function cut short");

	mu_assert_eq(rz_core_prevop_addr_force(core, 0x22202, 1), 0x22200, "Prev not working");

	ut64 end = 0;
	RzAnalysisBlock *block = rz_analysis_fcn_bbget_at(core->analysis, f, 0);
	while (block) {
		end = RZ_MAX(end, block->addr + block->size);
		if (block->jump != UT64_MAX) {
			mu_assert_eq(block->jump, block->addr + block->size, "blocks aren't chained");
			block = rz_analysis_fcn_bbget_at(core->analysis, f, block->jump);
		} else {
			block = NULL;
		}
	}
	mu_assert_eq(end, 240000, "Blocks don't cover whole function");

	rz_core_free(core);
	mu_end;
}

static bool always_valid(RzIO *io, ut64 addr, int r) {
	return true;
}

static bool test_analysis_xrefs_comment() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "file open failed");

	RzAnalysis *analysis = core->analysis;
	mu_assert_notnull(analysis, "analysis is null");
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	iob->is_valid_offset = always_valid;

	mu_assert_true(rz_analysis_set_bits(analysis, 64), "set bits failed");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86 failed");

	RzAnalysisFunction *f_src = rz_analysis_create_function(analysis, "src_fcn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_src, "create src function");
	ut64 target = 0x200;

	rz_analysis_xrefs_set(analysis, 0x100, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	char *res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; CODE XREF from src_fcn @ ", "xref prefix failed");
	free(res);

	rz_analysis_xrefs_set(analysis, 0x102, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; CODE XREFS from src_fcn @ , +0x2", "xref join failed");
	free(res);

	rz_analysis_xrefs_set(analysis, 0x104, target, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_config_set_i(core->config, "asm.xrefs.max", 2);
	res = rz_core_get_xref_comment(core, target);
	mu_assert_streq(res, "; XREFS(3)", "asm.xrefs.max failed");
	free(res);

	rz_config_set_i(core->config, "asm.xrefs.max", 10);
	rz_config_set_i(core->config, "asm.xrefs.fold", 2);

	res = rz_core_get_xref_comment(core, target);
	const char *exp = "; XREFS: CODE 0x00000100  CODE 0x00000102  CODE 0x00000104  ";
	mu_assert_streq(res, exp, "asm.xrefs.fold failed");
	free(res);

	rz_core_free(core);
	mu_end;
}

static size_t thumb1_uqi_reads = 0;

static bool mock_thumb1_uqi_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	thumb1_uqi_reads++;
	if (thumb1_uqi_reads > 300) {
		return false;
	}
	memset(buf, 0xff, len);
	return true;
}

static bool test_analysis_arm_thumb1_case_uqi_no_wrap(void) {
	thumb1_uqi_reads = 0;
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_get_options(analysis)->jmptbl_maxcount = 512;
	rz_analysis_get_callbacks(analysis)->read_at = mock_thumb1_uqi_read_at;

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "thumb1_uqi", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	RzAnalysisBlock *block = rz_analysis_create_block(analysis, 0x1000, 0x10);
	mu_assert_notnull(block, "block");
	rz_analysis_function_add_block(fcn, block);

	RzVector /*<RzAnalysisTaskItem>*/ tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	RzAnalysisJmpTableParams params = {
		.jmp_address = 0x1004,
		.jmptbl_loc = 0x1010,
		.entry_size = 1,
		.table_count = 0,
		.default_case = UT64_MAX,
		.tasks = &tasks,
		.sp = 0,
	};

	bool ok = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params);
	mu_assert_true(ok, "thumb1 case_uqi table walkthrough succeeds");
	mu_assert_eq(thumb1_uqi_reads, 256, "thumb1 case_uqi table capped at 256 entries without ut8 wraparound");
	mu_assert_eq(params.table_count, 256, "table_count clamped to 256");
	mu_assert_eq(rz_vector_len(&tasks), 1, "deduplicated target task queued");

	rz_vector_fini(&tasks);
	rz_analysis_block_unref(block);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_analysis_fcn_arm64_stack_stores(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");
	mu_assert_true(rz_core_file_open_load(core, "bins/elf/emulateme.arm64", 0, RZ_PERM_R, false),
		"open bins/elf/emulateme.arm64");

	RzFlagItem *main_flag = rz_flag_get(core->flags, "sym.main");
	mu_assert_notnull(main_flag, "sym.main flag");
	mu_assert_true(rz_core_analysis_function_add(core, NULL, main_flag->offset, false),
		"analyze sym.main");

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, main_flag->offset);
	mu_assert_notnull(fcn, "sym.main function");

	// sym.main:
	//   0x918: stp fp, lr, [sp, -0x30]!
	//   0x920: str w0, [sp, 0x1c] -> stack - 0x14 (4-byte write)
	//   0x924: str x1, [sp, 0x10] -> stack - 0x20 (8-byte write)
	//   0x928: ldr w0, [sp, 0x1c] -> stack - 0x14 (read)
	//   0x95c: str x0, [sp, 0x28] -> stack - 0x8  (8-byte write)
	RzAnalysisVar *v14 = rz_analysis_function_get_stack_var_at(fcn, -0x14);
	mu_assert_notnull(v14, "var at stack - 0x14");
	RzAnalysisVarAccess *acc = rz_analysis_var_get_access_at(v14, main_flag->offset + 0x8);
	mu_assert_notnull(acc, "write access from str w0, [sp, 0x1c]");
	mu_assert_eq(acc->type, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, "str w0 access is write");
	acc = rz_analysis_var_get_access_at(v14, main_flag->offset + 0x10);
	mu_assert_notnull(acc, "read access from ldr w0, [sp, 0x1c]");
	mu_assert_eq(acc->type, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, "ldr w0 access is read");

	RzAnalysisVar *v20 = rz_analysis_function_get_stack_var_at(fcn, -0x20);
	mu_assert_notnull(v20, "var at stack - 0x20");
	acc = rz_analysis_var_get_access_at(v20, main_flag->offset + 0xc);
	mu_assert_notnull(acc, "write access from str x1, [sp, 0x10]");
	mu_assert_eq(acc->type, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, "str x1 access is write");

	RzAnalysisVar *v8 = rz_analysis_function_get_stack_var_at(fcn, -0x8);
	mu_assert_notnull(v8, "var at stack - 0x8");
	acc = rz_analysis_var_get_access_at(v8, main_flag->offset + 0x44);
	mu_assert_notnull(acc, "write access from str x0, [sp, 0x28]");
	mu_assert_eq(acc->type, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, "str x0 access is write");

	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_analysis_fcn_large);
	mu_run_test(test_analysis_xrefs_comment);
	mu_run_test(test_analysis_arm_thumb1_case_uqi_no_wrap);
	mu_run_test(test_analysis_fcn_arm64_stack_stores);
	return tests_passed != tests_run;
}

mu_main(all_tests)
