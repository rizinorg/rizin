// SPDX-FileCopyrightText: 2025 KarlisS <karlis3p70l1ij@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"
#include "rz_analysis.h"
#include "rz_config.h"
#include "rz_types_base.h"
#include "test_config.h"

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

static bool test_analysis_golang_morestack_and_vars(void) {
	// 1. Go 1.18 stripped x86-64 ELF (ABIInternal): verify morestack tails and spill slots
	//    do not produce bogus stack args, self (r14) does not drop arg9 (r11), indirect calls
	//    do not leak post-call regs as args, and real stack args (concatstring5) are preserved.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		mu_assert_true(rz_core_file_open_load(core, "bins/golang/example-server-1.18-stripped", 0, RZ_PERM_R, false), "open go1.18 stripped");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go1.18 functions");

		// runtime.newobject: only arg1 @ rax, zero stack args.
		RzAnalysisFunction *newobj = rz_analysis_get_function_byname(core->analysis, "sym.go.runtime.newobject");
		mu_assert_notnull(newobj, "runtime.newobject");
		rz_core_recover_vars(core, newobj, false);
		mu_assert_eq(rz_analysis_arg_count(newobj), 1, "newobject has 1 arg");
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(newobj, "rax"), "newobject arg1 @ rax");
		mu_assert_null(rz_analysis_function_get_stack_var_at(newobj, 0x08), "newobject has no morestack arg_8h");

		// os.(*File).Close: test rax, rax gets arg1 access, zero stack args.
		RzAnalysisFunction *fclose = rz_analysis_get_function_byname(core->analysis, "sym.go.os.__File_.Close");
		mu_assert_notnull(fclose, "os.(*File).Close");
		rz_core_recover_vars(core, fclose, false);
		mu_assert_eq(rz_analysis_arg_count(fclose), 1, "File.Close has 1 arg");
		RzAnalysisVar *close_arg1 = rz_analysis_function_get_reg_var_at(fclose, "rax");
		mu_assert_notnull(close_arg1, "File.Close arg1 @ rax");
		mu_assert_notnull(rz_analysis_var_get_access_at(close_arg1, 0x4b0a34), "test rax, rax records arg1 read");
		mu_assert_null(rz_analysis_function_get_stack_var_at(fclose, 0x08), "File.Close has no arg_8h");

		// os.(*SyscallError).Error: indirect call rcx must not create bogus arg2 @ rbx.
		RzAnalysisFunction *syserr = rz_analysis_get_function_byname(core->analysis, "sym.go.os.__SyscallError_.Error");
		mu_assert_notnull(syserr, "os.(*SyscallError).Error");
		rz_core_recover_vars(core, syserr, false);
		mu_assert_eq(rz_analysis_arg_count(syserr), 1, "SyscallError.Error has 1 arg");
		mu_assert_null(rz_analysis_function_get_reg_var_at(syserr, "rbx"), "post-ucall rbx not arg2");

		// os.Getenv: body spill slots at +0x8/+0x10 are locals, not args, and aft emits no arg_8h comment.
		RzAnalysisFunction *getenv_fn = rz_analysis_get_function_byname(core->analysis, "sym.go.os.Getenv");
		mu_assert_notnull(getenv_fn, "os.Getenv");
		rz_core_recover_vars(core, getenv_fn, false);
		mu_assert_eq(rz_analysis_arg_count(getenv_fn), 2, "os.Getenv has 2 args");
		RzAnalysisVar *s8 = rz_analysis_function_get_stack_var_at(getenv_fn, 0x08);
		RzAnalysisVar *s10 = rz_analysis_function_get_stack_var_at(getenv_fn, 0x10);
		mu_assert_notnull(s8, "os.Getenv var_s8h");
		mu_assert_notnull(s10, "os.Getenv var_s10h");
		mu_assert_false(rz_analysis_var_is_arg(s8), "os.Getenv +0x8 is local spill var");
		mu_assert_false(rz_analysis_var_is_arg(s10), "os.Getenv +0x10 is local spill var");
		rz_core_cmd0(core, "aei; aeim");
		rz_core_analysis_type_match(core, getenv_fn, NULL);
		const char *vt = rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x4af985);
		mu_assert("no bogus arg_8h vartype at syscall.Getenv call site", !vt || !strstr(vt, "arg_8h"));

		// runtime.concatstring4: arg9 @ r11 is recovered alongside self @ r14, with zero stack args.
		RzAnalysisFunction *cat4 = rz_analysis_get_function_byname(core->analysis, "sym.go.runtime.concatstring4");
		mu_assert_notnull(cat4, "runtime.concatstring4");
		rz_core_recover_vars(core, cat4, false);
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(cat4, "r11"), "concatstring4 arg9 @ r11 recovered");
		mu_assert_null(rz_analysis_function_get_stack_var_at(cat4, 0x08), "concatstring4 has no arg_8h");

		// runtime.concatstring5: genuine stack args (+0x8, +0x10) preserved; spill slots (+0x20..+0x50) local.
		RzAnalysisFunction *cat5 = rz_analysis_get_function_byname(core->analysis, "sym.go.runtime.concatstring5");
		mu_assert_notnull(cat5, "runtime.concatstring5");
		rz_core_recover_vars(core, cat5, false);
		RzAnalysisVar *cat5_a8 = rz_analysis_function_get_stack_var_at(cat5, 0x08);
		RzAnalysisVar *cat5_a10 = rz_analysis_function_get_stack_var_at(cat5, 0x10);
		RzAnalysisVar *cat5_s20 = rz_analysis_function_get_stack_var_at(cat5, 0x20);
		mu_assert_notnull(cat5_a8, "concatstring5 real stack arg +0x8");
		mu_assert_notnull(cat5_a10, "concatstring5 real stack arg +0x10");
		mu_assert_true(rz_analysis_var_is_arg(cat5_a8), "concatstring5 +0x8 is arg");
		mu_assert_true(rz_analysis_var_is_arg(cat5_a10), "concatstring5 +0x10 is arg");
		mu_assert_notnull(cat5_s20, "concatstring5 spill +0x20");
		mu_assert_false(rz_analysis_var_is_arg(cat5_s20), "concatstring5 +0x20 is local spill var");
		mu_assert_null(rz_analysis_function_get_stack_var_at(cat5, 0x18), "concatstring5 morestack-only +0x18 absent");
		rz_core_free(core);
	}

	// 2. Go 1.16 stripped x86-64 ELF (ABI0): genuine stack args must remain args.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		mu_assert_true(rz_core_file_open_load(core, "bins/golang/example-server-1.16-stripped", 0, RZ_PERM_R, false), "open go1.16 stripped");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go1.16 functions");
		RzAnalysisFunction *nf = rz_analysis_get_function_byname(core->analysis, "sym.go.os.newFile");
		mu_assert_notnull(nf, "go1.16 os.newFile");
		mu_assert_streq(nf->cc, "golang_abi0", "go1.16 uses golang_abi0");
		rz_core_recover_vars(core, nf, false);
		RzAnalysisVar *a8 = rz_analysis_function_get_stack_var_at(nf, 0x08);
		mu_assert_notnull(a8, "go1.16 stack arg +0x8");
		mu_assert_true(rz_analysis_var_is_arg(a8), "go1.16 +0x8 remains arg");
		rz_core_free(core);
	}

	// 3. Go 1.21 unstripped Windows PE64: switching existing PE ms-cc functions to golang in aalg
	//    must clear stale ms vars/comments so aft does not propagate var_8h into call sites.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		mu_assert_true(rz_core_file_open_load(core, "bins/golang/go-re-sample-windows-amd64-go121.exe", 0, RZ_PERM_R, false), "open go1.21 win64");
		rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);
		rz_core_analysis_all(core);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go1.21 win64 functions");
		RzAnalysisFunction *fwrite = rz_analysis_get_function_byname(core->analysis, "sym.os.__File_.Write");
		mu_assert_notnull(fwrite, "win64 os.(*File).Write");
		mu_assert_streq(fwrite->cc, "golang", "win64 os.(*File).Write switched to golang cc");
		mu_assert_notnull(rz_analysis_function_get_reg_var_at(fwrite, "rax"), "win64 arg1 @ rax");
		mu_assert_null(rz_analysis_function_get_stack_var_at(fwrite, 0x20), "win64 morestack-only +0x20 absent");
		RzAnalysisVar *s10 = rz_analysis_function_get_stack_var_at(fwrite, 0x10);
		mu_assert_notnull(s10, "win64 body spill +0x10");
		mu_assert_false(rz_analysis_var_is_arg(s10), "win64 +0x10 is local var");
		rz_core_cmd0(core, "aei; aeim");
		rz_core_analysis_type_match(core, fwrite, NULL);
		const char *vt = rz_meta_get_string(core->analysis, RZ_META_TYPE_VARTYPE, 0x481c29);
		mu_assert("no stale var_8h vartype at FD.Write call site", !vt || !strstr(vt, "var_8h"));
		rz_core_free(core);
	}

	mu_end;
}

bool all_tests() {
	mu_run_test(test_analysis_fcn_large);
	mu_run_test(test_analysis_xrefs_comment);
	mu_run_test(test_analysis_arm_thumb1_case_uqi_no_wrap);
	mu_run_test(test_analysis_golang_morestack_and_vars);
	return tests_passed != tests_run;
}

mu_main(all_tests)
