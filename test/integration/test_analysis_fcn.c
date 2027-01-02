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

typedef struct {
	const char *prefix;
	ut32 count;
} FlagPrefixCount;

static bool count_flag_prefix_cb(RzFlagItem *fi, void *user) {
	FlagPrefixCount *ctx = (FlagPrefixCount *)user;
	if (fi->name && rz_str_startswith(fi->name, ctx->prefix)) {
		ctx->count++;
	}
	return true;
}

static ut32 count_flags_with_prefix(RzFlag *flags, const char *prefix) {
	FlagPrefixCount ctx = { .prefix = prefix, .count = 0 };
	rz_flag_foreach(flags, count_flag_prefix_cb, &ctx);
	return ctx.count;
}

static void count_go_class_stats(RzAnalysis *analysis, ut32 *out_classes, ut32 *out_vtables,
	ut32 *out_methods, ut32 *out_bases, ut32 *out_xrefs) {
	*out_classes = 0;
	*out_vtables = 0;
	*out_methods = 0;
	*out_bases = 0;
	*out_xrefs = 0;
	RzPVector *classes = rz_analysis_class_get_all(analysis, false);
	if (!classes) {
		return;
	}
	*out_classes = (ut32)rz_pvector_len(classes);
	void **it;
	rz_pvector_foreach (classes, it) {
		const SdbKv *kv = *it;
		const char *cname = sdbkv_key(kv);
		RzVector *bases = rz_analysis_class_base_get_all(analysis, cname);
		if (bases) {
			*out_bases += (ut32)rz_vector_len(bases);
			rz_vector_free(bases);
		}
		RzVector *vts = rz_analysis_class_vtable_get_all(analysis, cname);
		if (vts) {
			*out_vtables += (ut32)rz_vector_len(vts);
			RzAnalysisVTable *vt;
			rz_vector_foreach (vts, vt) {
				RzList *xrefs = rz_analysis_xrefs_get_from(analysis, vt->addr);
				if (xrefs) {
					*out_xrefs += (ut32)rz_list_length(xrefs);
					rz_list_free(xrefs);
				}
			}
			rz_vector_free(vts);
		}
		RzVector *meths = rz_analysis_class_method_get_all(analysis, cname);
		if (meths) {
			*out_methods += (ut32)rz_vector_len(meths);
			rz_vector_free(meths);
		}
	}
	rz_pvector_free(classes);
}

static bool test_golang_rtti_real_binaries(void) {
	// 1) Go 1.21 Windows PE64: typelinks/itablinks, classes/vtables/methods/xrefs, and DWARF preservation.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core pe64");
		RzCoreFile *cf = rz_core_file_open(core, "bins/golang/go-re-sample-windows-amd64-go121.exe", RZ_PERM_R, 0);
		mu_assert_notnull(cf, "open go121 pe64");
		mu_assert_true(rz_core_bin_load(core, "bins/golang/go-re-sample-windows-amd64-go121.exe", UT64_MAX), "load go121 pe64");
		rz_config_set_b(core->config, "analysis.golang.fcns", false);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go121");

		ut32 n_types = count_flags_with_prefix(core->flags, "go.type.");
		ut32 n_itabs = count_flags_with_prefix(core->flags, "go.itab.");
		mu_assert_true(n_types >= 100, "go121 pe64 recovered >= 100 go.type.* flags");
		mu_assert_true(n_itabs >= 10, "go121 pe64 recovered >= 10 go.itab.* flags");

		ut32 n_cls = 0, n_vts = 0, n_meths = 0, n_bases = 0, n_xrefs = 0;
		count_go_class_stats(core->analysis, &n_cls, &n_vts, &n_meths, &n_bases, &n_xrefs);
		mu_assert_true(n_cls >= 20, "go121 pe64 recovered >= 20 Go classes");
		mu_assert_true(n_vts >= 10, "go121 pe64 recovered >= 10 itab vtables");
		mu_assert_true(n_meths >= 50, "go121 pe64 recovered >= 50 Go methods");
		mu_assert_true(n_bases >= 10, "go121 pe64 recovered >= 10 interface bases");
		mu_assert_true(n_xrefs >= 10, "go121 pe64 emitted >= 10 itab vtable xrefs");

		RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
		mu_assert_notnull(rz_flag_get(core->flags, "go.type.flag.FlagSet"),
			"go121 pe64 flagged go.type.flag.FlagSet");
		// go-re-sample-windows-amd64-go121.exe carries DWARF; RTTI must not overwrite DWARF base types.
		RzBaseType *fs = rz_type_db_get_base_type(typedb, "flag.FlagSet");
		mu_assert_notnull(fs, "go121 flag.FlagSet present in typedb");
		rz_core_free(core);
	}

	// 2) Go 1.18 stripped ELF64: writable-section scan, shifted offsetAnon >> 1, classes/vtables/typed structs.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core elf118");
		RzCoreFile *cf = rz_core_file_open(core, "bins/golang/example-server-1.18-stripped", RZ_PERM_R, 0);
		mu_assert_notnull(cf, "open go118 stripped");
		mu_assert_true(rz_core_bin_load(core, "bins/golang/example-server-1.18-stripped", UT64_MAX), "load go118 stripped");
		rz_config_set_b(core->config, "analysis.golang.fcns", false);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go118");

		ut32 n_types = count_flags_with_prefix(core->flags, "go.type.");
		ut32 n_itabs = count_flags_with_prefix(core->flags, "go.itab.");
		mu_assert_true(n_types >= 200, "go118 stripped recovered >= 200 go.type.* flags");
		mu_assert_true(n_itabs >= 50, "go118 stripped recovered >= 50 go.itab.* flags");

		ut32 n_cls = 0, n_vts = 0, n_meths = 0, n_bases = 0, n_xrefs = 0;
		count_go_class_stats(core->analysis, &n_cls, &n_vts, &n_meths, &n_bases, &n_xrefs);
		mu_assert_true(n_cls >= 100, "go118 stripped recovered >= 100 Go classes");
		mu_assert_true(n_vts >= 50, "go118 stripped recovered >= 50 itab vtables");
		mu_assert_true(n_meths >= 300, "go118 stripped recovered >= 300 Go methods");
		mu_assert_true(n_bases >= 50, "go118 stripped recovered >= 50 interface bases");
		mu_assert_true(n_xrefs >= 50, "go118 stripped emitted >= 50 itab vtable xrefs");

		// Verify os.File implements io.Writer with vtable, Write method, and xref.
		mu_assert_true(rz_analysis_class_exists(core->analysis, "os.File"), "os.File class recovered");
		mu_assert_true(rz_analysis_class_exists(core->analysis, "io.Writer"), "io.Writer interface recovered");
		RzAnalysisMethod write_m = { 0 };
		mu_assert_eq(rz_analysis_class_method_get(core->analysis, "os.File", "Write", &write_m),
			RZ_ANALYSIS_CLASS_ERR_SUCCESS, "os.File.Write method recovered");
		mu_assert_true(write_m.addr != 0, "os.File.Write has non-zero addr");
		mu_assert_true(write_m.vtable_offset >= 0, "os.File.Write is virtual");
		rz_analysis_class_method_fini(&write_m);

		RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
		RzBaseType *fs = rz_type_db_get_struct(typedb, "flag.FlagSet");
		mu_assert_notnull(fs, "go118 flag.FlagSet struct recovered");
		mu_assert_true(rz_vector_len(&fs->struct_data.members) >= 8, "flag.FlagSet fields recovered");
		ut64 byte_size = fs->size / 8;
		RzTypeStructMember *m0 = rz_vector_index_ptr(&fs->struct_data.members, 0);
		RzTypeStructMember *m1 = rz_vector_index_ptr(&fs->struct_data.members, 1);
		mu_assert_streq(m0->name, "Usage", "flag.FlagSet field 0");
		mu_assert_eq(m0->offset, 0, "flag.FlagSet Usage offset");
		mu_assert_streq(m1->name, "name", "flag.FlagSet field 1");
		mu_assert_eq(m1->offset, 8, "flag.FlagSet name unshifted offset");
		RzTypeStructMember *m;
		rz_vector_foreach (&fs->struct_data.members, m) {
			mu_assert_true(m->offset < byte_size, "go118 unshifted field offset within struct size");
		}
		// Verify os.File has typed pointer-to-struct member (*os.file) rendered cleanly by tsc, ts, and acil.
		rz_config_set_i(core->config, "scr.color", 0);
		char *tsc_osfile = rz_core_cmd_str(core, "tsc os.File");
		mu_assert_notnull(tsc_osfile, "tsc os.File output");
		mu_assert_notnull(strstr(tsc_osfile, "struct os.file *"), "os.File embeds typed struct os.file *");
		mu_assert_null(strstr(tsc_osfile, "unknown_t"), "tsc os.File has no unknown_t");
		free(tsc_osfile);
		char *ts_osfile = rz_core_cmd_str(core, "ts os.File");
		mu_assert_notnull(ts_osfile, "ts os.File output");
		mu_assert_notnull(strstr(ts_osfile, "os.file"), "ts os.File pf references os.file");
		free(ts_osfile);
		char *acil_osfile = rz_core_cmd_str(core, "acil os.File");
		mu_assert_notnull(acil_osfile, "acil os.File output");
		mu_assert_notnull(strstr(acil_osfile, "io_Writer"), "acil os.File shows io_Writer base");
		mu_assert_notnull(strstr(acil_osfile, "VIRTUAL"), "acil os.File shows virtual method");
		mu_assert_notnull(strstr(acil_osfile, "Write"), "acil os.File lists Write");
		free(acil_osfile);
		rz_core_free(core);
	}

	// 3) Go 1.18 32-bit Big-Endian MIPS ELF.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core mips");
		RzCoreFile *cf = rz_core_file_open(core, "bins/golang/go-re-sample-linux-mips", RZ_PERM_R, 0);
		mu_assert_notnull(cf, "open mips go");
		mu_assert_true(rz_core_bin_load(core, "bins/golang/go-re-sample-linux-mips", UT64_MAX), "load mips go");
		rz_config_set_b(core->config, "analysis.golang.fcns", false);
		mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover mips go");

		ut32 n_types = count_flags_with_prefix(core->flags, "go.type.");
		ut32 n_itabs = count_flags_with_prefix(core->flags, "go.itab.");
		mu_assert_true(n_types >= 50, "mips 32-bit BE recovered >= 50 go.type.* flags");
		mu_assert_true(n_itabs >= 5, "mips 32-bit BE recovered >= 5 go.itab.* flags");

		ut32 n_cls = 0, n_vts = 0, n_meths = 0, n_bases = 0, n_xrefs = 0;
		count_go_class_stats(core->analysis, &n_cls, &n_vts, &n_meths, &n_bases, &n_xrefs);
		mu_assert_true(n_cls >= 10, "mips 32-bit BE recovered >= 10 Go classes");
		mu_assert_true(n_vts >= 5, "mips 32-bit BE recovered >= 5 itab vtables");
		mu_assert_true(n_meths >= 20, "mips 32-bit BE recovered >= 20 Go methods");
		mu_assert_true(n_xrefs >= 5, "mips 32-bit BE emitted >= 5 itab vtable xrefs");
		rz_core_free(core);
	}

	// 4) Negative non-Go C PE64 fixture: must produce zero Go RTTI flags or classes.
	{
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core c pe64");
		RzCoreFile *cf = rz_core_file_open(core, "bins/abi_bins/pe/compilers/echo_64_pelleC.exe", RZ_PERM_R, 0);
		mu_assert_notnull(cf, "open c pe64");
		mu_assert_true(rz_core_bin_load(core, "bins/abi_bins/pe/compilers/echo_64_pelleC.exe", UT64_MAX), "load c pe64");
		mu_assert_false(rz_core_analysis_recover_golang_functions(core), "non-Go PE returns false");
		mu_assert_eq(count_flags_with_prefix(core->flags, "go.type."), 0, "0 go.type.* flags on C PE");
		mu_assert_eq(count_flags_with_prefix(core->flags, "go.itab."), 0, "0 go.itab.* flags on C PE");
		RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
		mu_assert_eq(rz_pvector_len(classes), 0, "0 Go classes on C PE");
		rz_pvector_free(classes);
		rz_core_free(core);
	}

	mu_end;
}

bool all_tests() {
	mu_run_test(test_analysis_fcn_large);
	mu_run_test(test_analysis_xrefs_comment);
	mu_run_test(test_analysis_arm_thumb1_case_uqi_no_wrap);
	mu_run_test(test_golang_rtti_real_binaries);
	return tests_passed != tests_run;
}

mu_main(all_tests)
