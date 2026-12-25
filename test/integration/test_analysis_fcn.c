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

#define THUMB1_UQI_FCN_ADDR          0x1000
#define THUMB1_UQI_BLOCK_SIZE        0x10
#define THUMB1_UQI_JMP_ADDR          0x1004
#define THUMB1_UQI_TABLE_ADDR        0x1010
#define THUMB1_UQI_HALFWORD_SIZE     2
#define THUMB1_UQI_TABLE_COUNT       300
#define THUMB1_UQI_LAST_INDEX        (THUMB1_UQI_TABLE_COUNT - 1)
#define THUMB1_UQI_CASE_HALFWORD_OFF 150
#define THUMB1_UQI_LAST_HALFWORD_OFF 151
#define THUMB1_UQI_DEFAULT_MAXCOUNT  512
#define THUMB1_UQI_MOCK_READ_LIMIT   600

static size_t thumb1_uqi_reads = 0;

static bool mock_thumb1_uqi_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	thumb1_uqi_reads++;
	if (thumb1_uqi_reads > THUMB1_UQI_MOCK_READ_LIMIT) {
		return false;
	}
	if (addr >= THUMB1_UQI_TABLE_ADDR) {
		ut64 idx = addr - THUMB1_UQI_TABLE_ADDR;
		for (int i = 0; i < len; i++) {
			buf[i] = (idx + (ut64)i == THUMB1_UQI_LAST_INDEX)
				? THUMB1_UQI_LAST_HALFWORD_OFF
				: THUMB1_UQI_CASE_HALFWORD_OFF;
		}
		return true;
	}
	memset(buf, THUMB1_UQI_CASE_HALFWORD_OFF, len);
	return true;
}

static bool test_analysis_arm_thumb1_case_uqi_no_wrap(void) {
	thumb1_uqi_reads = 0;
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_get_options(analysis)->jmptbl_maxcount = THUMB1_UQI_DEFAULT_MAXCOUNT;
	rz_analysis_get_callbacks(analysis)->read_at = mock_thumb1_uqi_read_at;

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "thumb1_uqi", THUMB1_UQI_FCN_ADDR, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	RzAnalysisBlock *block = rz_analysis_create_block(analysis, THUMB1_UQI_FCN_ADDR, THUMB1_UQI_BLOCK_SIZE);
	mu_assert_notnull(block, "block");
	rz_analysis_function_add_block(fcn, block);

	// Explicit table_count > 255: entries 0..(count-2) share one target, final entry jumps past it.
	// Must walk all entries without ut8 wraparound and record the final case target.
	RzVector /*<RzAnalysisTaskItem>*/ tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	RzAnalysisJmpTableParams params = {
		.jmp_address = THUMB1_UQI_JMP_ADDR,
		.jmptbl_loc = THUMB1_UQI_TABLE_ADDR,
		.entry_size = sizeof(ut8),
		.table_count = THUMB1_UQI_TABLE_COUNT,
		.default_case = UT64_MAX,
		.tasks = &tasks,
		.sp = 0,
	};

	bool ok = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params);
	mu_assert_true(ok, "thumb1 case_uqi table walkthrough succeeds for 300 cases");
	mu_assert_eq(thumb1_uqi_reads, THUMB1_UQI_TABLE_COUNT, "thumb1 case_uqi walks all entries without ut8 wraparound");
	mu_assert_eq(params.table_count, THUMB1_UQI_TABLE_COUNT, "explicit table_count preserved");
	mu_assert_eq(rz_vector_len(&tasks), 2, "both deduplicated targets queued");
	const ut64 case_target = THUMB1_UQI_TABLE_ADDR + THUMB1_UQI_CASE_HALFWORD_OFF * THUMB1_UQI_HALFWORD_SIZE;
	const ut64 last_target = THUMB1_UQI_TABLE_ADDR + THUMB1_UQI_LAST_HALFWORD_OFF * THUMB1_UQI_HALFWORD_SIZE;
	bool saw_case_target = false;
	bool saw_last_target = false;
	RzAnalysisTaskItem *item;
	rz_vector_foreach (&tasks, item) {
		if (item->start_address == case_target) {
			saw_case_target = true;
		} else if (item->start_address == last_target) {
			saw_last_target = true;
		}
	}
	mu_assert_true(saw_case_target, "default case target recorded");
	mu_assert_true(saw_last_target, "final case target recorded");

	// Default jmptbl_maxcount (table_count == 0) must also terminate cleanly without wrapping.
	thumb1_uqi_reads = 0;
	rz_vector_clear(&tasks);
	params.table_count = 0;
	ok = rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params);
	mu_assert_true(ok, "thumb1 case_uqi default jmptbl_maxcount terminates cleanly");
	mu_assert_eq(thumb1_uqi_reads, THUMB1_UQI_DEFAULT_MAXCOUNT, "thumb1 case_uqi walks default maxcount without wrapping");

	rz_vector_fini(&tasks);
	rz_analysis_block_unref(block);
	rz_analysis_free(analysis);
	mu_end;
}

#undef THUMB1_UQI_FCN_ADDR
#undef THUMB1_UQI_BLOCK_SIZE
#undef THUMB1_UQI_JMP_ADDR
#undef THUMB1_UQI_TABLE_ADDR
#undef THUMB1_UQI_HALFWORD_SIZE
#undef THUMB1_UQI_TABLE_COUNT
#undef THUMB1_UQI_LAST_INDEX
#undef THUMB1_UQI_CASE_HALFWORD_OFF
#undef THUMB1_UQI_LAST_HALFWORD_OFF
#undef THUMB1_UQI_DEFAULT_MAXCOUNT
#undef THUMB1_UQI_MOCK_READ_LIMIT

bool all_tests() {
	mu_run_test(test_analysis_fcn_large);
	mu_run_test(test_analysis_xrefs_comment);
	mu_run_test(test_analysis_arm_thumb1_case_uqi_no_wrap);
	return tests_passed != tests_run;
}

mu_main(all_tests)
