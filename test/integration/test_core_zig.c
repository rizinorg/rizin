// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_zig_language_enum(void) {
	mu_assert_eq(rz_bin_language_to_id("zig"), RZ_BIN_LANGUAGE_ZIG, "zig lang to id");
	mu_assert_streq(rz_bin_language_to_string(RZ_BIN_LANGUAGE_ZIG), "zig", "zig id to string");
	mu_end;
}

static bool test_zig_cpp_not_overridden_by_rodata(void) {
	// Generic error strings alone (common in C/C++/Rust/LLVM) must NOT trigger Zig detection
	const ut8 generic_ro[] = "reached unreachable code\0index out of bounds\0integer overflow\0incorrect alignment\0";
	const ut8 zig_ro[] = "cast causes pointer to be null\0attempt to unwrap error\0switch on corrupt value\0";
	RzBinInfo info = { 0 };
	info.rclass = "elf";
	RzBinSection sec = { 0 };
	sec.name = ".rodata";
	sec.paddr = 0x1000;
	sec.size = sizeof(generic_ro);
	sec.perm = RZ_PERM_R;
	RzBinObject obj = { 0 };
	obj.info = &info;
	obj.opts.loadaddr = 0x1000;
	obj.imports = rz_pvector_new(NULL);
	obj.libs = rz_pvector_new(NULL);
	obj.symbols = rz_pvector_new(NULL);
	obj.sections = rz_pvector_new(NULL);
	rz_pvector_push(obj.sections, &sec);
	RzBinFile bf = { 0 };
	bf.o = &obj;
	bf.buf = rz_buf_new_with_bytes(generic_ro, sizeof(generic_ro));
	mu_assert_notnull(bf.buf, "rz_buf_new_with_bytes generic");

	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "generic error strings do not false-positive as zig");
	rz_buf_free(bf.buf);

	// Now use Zig-specific markers; C++ still wins when libstdc++ is linked
	bf.buf = rz_buf_new_with_bytes(zig_ro, sizeof(zig_ro));
	mu_assert_notnull(bf.buf, "rz_buf_new_with_bytes zig");
	sec.size = sizeof(zig_ro);
	info.lang = NULL;
	rz_pvector_push(obj.libs, "libstdc++.so.6");
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_CXX, "c++ beats stripped zig rodata");

	// Without C++, non-readable and segment entries are skipped
	rz_pvector_clear(obj.libs);
	info.lang = NULL;
	sec.perm = 0;
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "non-readable section skipped");
	info.lang = NULL;
	sec.perm = RZ_PERM_R;
	sec.is_segment = true;
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "segment entry skipped");

	// dyldcache skips stripped zig rodata scan
	info.lang = NULL;
	sec.is_segment = false;
	info.bclass = "dyldcache";
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "dyldcache skipped");

	// Valid readable ELF .rodata with loadaddr subtraction detects Zig
	info.lang = NULL;
	info.bclass = NULL;
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_ZIG, "stripped zig rodata detected with loadaddr");

	rz_buf_free(bf.buf);
	rz_pvector_free(obj.imports);
	rz_pvector_free(obj.libs);
	rz_pvector_free(obj.symbols);
	rz_pvector_free(obj.sections);
	mu_end;
}

static bool test_zig_non_target_binaries(void) {
	const char *const fixtures[] = {
		"bins/abi_bins/pe/compilers/echo_64_pelleC.exe",
		"bins/elf/analysis/pie",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fixtures); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "rz_core_new");
		RzCoreFile *cf = rz_core_file_open(core, fixtures[i], RZ_PERM_R, 0);
		mu_assert_notnull(cf, "open non-target fixture");
		mu_assert_true(rz_core_bin_load(core, fixtures[i], UT64_MAX), "load non-target fixture");
		const char *lang = rz_config_get(core->config, "bin.lang");
		mu_assert("non-target binary not classified as zig", !lang || strcmp(lang, "zig") != 0);
		rz_core_free(core);
	}
	mu_end;
}

static void emit_lea_mov_slice(ut8 *dst, ut64 pc, ut64 target, ut32 len) {
	st32 disp = (st32)((st64)target - (st64)(pc + 7));
	dst[0] = 0x48;
	dst[1] = 0x8d;
	dst[2] = 0x3d;
	rz_write_le32(dst + 3, (ut32)disp);
	dst[7] = 0xbe;
	rz_write_le32(dst + 8, len);
}

static bool test_zig_slice_and_metadata_recovery(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open elf fixture");
	mu_assert_true(rz_core_bin_load(core, "bins/nim/chatserver-dbg", UT64_MAX), "load elf fixture");
	rz_config_set_b(core->config, "io.cache", true);
	rz_config_set_b(core->config, "io.ff", false);

	// Inject synthetic Zig symbols, rodata slice string, error names, and lea+mov slice sequence
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	ut64 ro_va = 0, text_va = 0;
	void **sit;
	rz_pvector_foreach (secs, sit) {
		const RzBinSection *s = *sit;
		if (!s || s->is_segment || !s->name) {
			continue;
		}
		if (!strcmp(s->name, ".rodata")) {
			ro_va = s->vaddr;
		} else if (!strcmp(s->name, ".text")) {
			text_va = s->vaddr;
		}
	}
	mu_assert("found .rodata and .text", ro_va != 0 && text_va != 0);

	// Write non-null-terminated Zig slice + error names into .rodata
	const char *ro_payload = "ZigSliceHelloOutOfMemoryFileNotFound";
	rz_io_write_at(core->io, ro_va, (const ut8 *)ro_payload, (int)strlen(ro_payload));

	// Write valid UTF-8 ("caf\xc3\xa9") and invalid sequences (surrogate, >U+10FFFF, C1 control)
	const ut8 utf8_valid[] = { 'c', 'a', 'f', 0xc3, 0xa9 };
	const ut8 utf8_surrogate[] = { 0xed, 0xa0, 0x80 };
	const ut8 utf8_oor[] = { 0xf4, 0x90, 0x80, 0x80 };
	const ut8 utf8_c1[] = { 0xc2, 0x80 };
	ut64 va_valid = ro_va + 0x40;
	ut64 va_surr = ro_va + 0x50;
	ut64 va_oor = ro_va + 0x60;
	ut64 va_c1 = ro_va + 0x70;
	rz_io_write_at(core->io, va_valid, utf8_valid, sizeof(utf8_valid));
	rz_io_write_at(core->io, va_surr, utf8_surrogate, sizeof(utf8_surrogate));
	rz_io_write_at(core->io, va_oor, utf8_oor, sizeof(utf8_oor));
	rz_io_write_at(core->io, va_c1, utf8_c1, sizeof(utf8_c1));

	// Write x86-64: lea rdi, [rip + disp_to_ro_va]; mov esi, 13; ret
	ut64 pc = text_va;
	ut8 code[16] = { 0 };
	emit_lea_mov_slice(code, pc, ro_va, 13);
	code[12] = 0xc3;
	rz_io_write_at(core->io, pc, code, sizeof(code));

	// Function with a basic block strictly below its entry point (bb->addr < fcn->addr)
	ut64 split_low = pc + 0x60;
	ut64 split_entry = pc + 0xa0;
	ut8 split_code[49] = { 0 };
	emit_lea_mov_slice(split_code, split_low, va_valid, sizeof(utf8_valid));
	emit_lea_mov_slice(split_code + 12, split_low + 12, va_surr, sizeof(utf8_surrogate));
	emit_lea_mov_slice(split_code + 24, split_low + 24, va_oor, sizeof(utf8_oor));
	emit_lea_mov_slice(split_code + 36, split_low + 36, va_c1, sizeof(utf8_c1));
	split_code[48] = 0xc3;
	rz_io_write_at(core->io, split_low, split_code, sizeof(split_code));
	ut8 ret_insn = 0xc3;
	rz_io_write_at(core->io, split_entry, &ret_insn, 1);

	RzBinSymbol *sym_main = RZ_NEW0(RzBinSymbol);
	sym_main->name = rz_str_dup("main.main");
	sym_main->vaddr = pc;
	rz_pvector_push(obj->symbols, sym_main);

	RzBinSymbol *sym_start = RZ_NEW0(RzBinSymbol);
	sym_start->name = rz_str_dup("start.posixCallMainAndExit");
	sym_start->vaddr = pc + 0x20;
	rz_pvector_push(obj->symbols, sym_start);

	RzBinSymbol *sym_panic = RZ_NEW0(RzBinSymbol);
	sym_panic->name = rz_str_dup("debug.FullPanic((function 'panicFn')).outOfBounds");
	sym_panic->vaddr = pc + 0x40;
	rz_pvector_push(obj->symbols, sym_panic);

	rz_core_analysis_fcn(core, pc, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_analysis_create_function(core->analysis, "zig_panic_oob", pc + 0x40, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *sfcn = rz_analysis_create_function(core->analysis, "zig_split", split_entry, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(sfcn, "split function created");
	RzAnalysisBlock *bb_low = rz_analysis_create_block(core->analysis, split_low, sizeof(split_code));
	RzAnalysisBlock *bb_entry = rz_analysis_create_block(core->analysis, split_entry, 1);
	mu_assert_notnull(bb_low, "low block created");
	mu_assert_notnull(bb_entry, "entry block created");
	rz_analysis_function_add_block(sfcn, bb_low);
	rz_analysis_function_add_block(sfcn, bb_entry);
	rz_analysis_block_unref(bb_low);
	rz_analysis_block_unref(bb_entry);

	RzCoreZigInfo *info = rz_core_zig_parse(core);
	mu_assert_notnull(info, "rz_core_zig_parse");
	mu_assert_eq(info->zig_main, pc, "zig_main recovered");
	mu_assert_eq(info->zig_start, pc + 0x20, "zig_start recovered");
	mu_assert_eq(rz_pvector_len(info->panics), 1, "1 panic handler found");
	mu_assert("recovered error names", rz_pvector_len(info->error_names) >= 2);
	bool saw_slice = false;
	bool saw_utf8 = false;
	bool saw_invalid = false;
	void **it;
	rz_pvector_foreach (info->strings, it) {
		const RzCoreZigString *zs = *it;
		if (zs->value && !strcmp(zs->value, "ZigSliceHello")) {
			saw_slice = true;
		} else if (zs->str_vaddr == va_valid && zs->len == sizeof(utf8_valid)) {
			saw_utf8 = true;
		} else if (zs->str_vaddr == va_surr || zs->str_vaddr == va_oor || zs->str_vaddr == va_c1) {
			saw_invalid = true;
		}
	}
	mu_assert_true(saw_slice, "recovered non-NUL-terminated ZigSliceHello slice");
	mu_assert_true(saw_utf8, "recovered valid UTF-8 slice from block below entry");
	mu_assert_false(saw_invalid, "rejected surrogate, out-of-range, and C1 control UTF-8 slices");
	rz_core_zig_info_free(info);

	// Guard against NULL core->analysis when panic symbols are present
	RzAnalysis *saved_analysis = core->analysis;
	core->analysis = NULL;
	mu_assert_true(rz_core_analysis_recover_zig(core, NULL), "recover succeeds when core->analysis is NULL");
	core->analysis = saved_analysis;

	char *out = rz_core_cmd_str(core, "aalz");
	mu_assert_notnull(out, "aalz output");
	mu_assert_notnull(strstr(out, "ZigSliceHello"), "aalz slice output");
	mu_assert_notnull(strstr(out, "OutOfMemory"), "aalz error output");
	free(out);

	char *json = rz_core_cmd_str(core, "aalzj");
	mu_assert_notnull(json, "aalzj output");
	mu_assert_notnull(strstr(json, "\"zig_main\":"), "aalzj zig_main");
	mu_assert_notnull(strstr(json, "\"panics\":["), "aalzj panics");
	mu_assert_notnull(strstr(json, "\"error_names\":["), "aalzj error_names");
	free(json);

	RzAnalysisFunction *pfcn = rz_analysis_get_function_at(core->analysis, pc + 0x40);
	mu_assert_notnull(pfcn, "panic function exists");
	mu_assert_true(pfcn->is_noreturn, "panic function marked noreturn");

	rz_core_free(core);
	mu_end;
}

static bool test_zig_empty_buffer(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_null(rz_core_zig_parse(core), "no bin object returns NULL");
	mu_assert_false(rz_core_analysis_recover_zig(core, NULL), "recover returns false");
	rz_core_free(core);
	mu_end;
}

static bool test_zig_rebase_physical_and_flagspace(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open elf fixture");
	const ut64 custom_baddr = 0x10000000ULL;
	mu_assert_true(rz_core_bin_load(core, "bins/nim/chatserver-dbg", custom_baddr), "load rebased elf");
	rz_config_set_b(core->config, "io.cache", true);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "baddr_shift is non-zero");

	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	const RzBinSection *ro_sec = NULL, *text_sec = NULL;
	void **sit;
	rz_pvector_foreach (secs, sit) {
		const RzBinSection *s = *sit;
		if (!s || s->is_segment || !s->name) {
			continue;
		}
		if (!strcmp(s->name, ".rodata")) {
			ro_sec = s;
		} else if (!strcmp(s->name, ".text")) {
			text_sec = s;
		}
	}
	mu_assert("found .rodata and .text", ro_sec && text_sec);

	ut64 ro_rebased = rz_bin_object_addr_with_base(obj, ro_sec->vaddr);
	ut64 text_rebased = rz_bin_object_addr_with_base(obj, text_sec->vaddr);

	const char *ro_payload = "RebasedSliceOutOfMemory";
	rz_io_write_at(core->io, ro_rebased, (const ut8 *)ro_payload, (int)strlen(ro_payload));

	ut8 code[16] = { 0 };
	emit_lea_mov_slice(code, text_rebased, ro_rebased, 12);
	code[12] = 0xc3;
	rz_io_write_at(core->io, text_rebased, code, sizeof(code));

	RzBinSymbol *sym_main = RZ_NEW0(RzBinSymbol);
	sym_main->name = rz_str_dup("main.main");
	sym_main->vaddr = text_sec->vaddr;
	sym_main->paddr = text_sec->paddr;
	rz_pvector_push(obj->symbols, sym_main);

	RzBinSymbol *sym_panic = RZ_NEW0(RzBinSymbol);
	sym_panic->name = rz_str_dup("debug.FullPanic((function 'panicFn')).oob");
	sym_panic->vaddr = text_sec->vaddr + 0x20;
	sym_panic->paddr = text_sec->paddr + 0x20;
	rz_pvector_push(obj->symbols, sym_panic);

	size_t depth_before = rz_stack_size(core->intr->break_stack);
	RzCoreZigInfo *info = rz_core_zig_parse(core);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced");
	mu_assert_notnull(info, "rebased zig parse");
	mu_assert_eq(info->zig_main, text_rebased, "rebased zig_main");
	mu_assert_eq(rz_pvector_len(info->panics), 1, "1 rebased panic");
	mu_assert_eq(((const RzCoreZigPanic *)rz_pvector_at(info->panics, 0))->vaddr, text_rebased + 0x20, "rebased panic addr");
	mu_assert("rebased error_names recovered", rz_pvector_len(info->error_names) >= 1);
	bool saw_slice = false;
	void **it;
	rz_pvector_foreach (info->strings, it) {
		const RzCoreZigString *zs = *it;
		if (zs->value && !strcmp(zs->value, "RebasedSlice") && zs->str_vaddr == ro_rebased) {
			saw_slice = true;
			break;
		}
	}
	mu_assert_true(saw_slice, "rebased Zig slice recovered");
	rz_core_zig_info_free(info);

	// Flagspace preservation + panic comment
	rz_flag_space_set(core->flags, "custom_zig_fs");
	mu_assert_true(rz_core_analysis_recover_zig(core, NULL), "recover_zig rebased");
	mu_assert_streq(rz_flag_space_cur_name(core->flags), "custom_zig_fs", "flagspace preserved");
	const char *pcmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, text_rebased + 0x20);
	mu_assert_notnull(pcmt, "panic comment added");
	mu_assert_notnull(strstr(pcmt, "Zig panic"), "panic comment content");

	// Physical mode (io.va = false)
	rz_config_set_b(core->config, "io.va", false);
	rz_io_write_at(core->io, ro_sec->paddr, (const ut8 *)ro_payload, (int)strlen(ro_payload));
	info = rz_core_zig_parse(core);
	mu_assert_notnull(info, "physical zig parse");
	mu_assert_eq(info->zig_main, text_sec->paddr, "physical zig_main uses paddr");
	mu_assert("physical error_names recovered", rz_pvector_len(info->error_names) >= 1);
	rz_core_zig_info_free(info);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_zig_language_enum);
	mu_run_test(test_zig_cpp_not_overridden_by_rodata);
	mu_run_test(test_zig_non_target_binaries);
	mu_run_test(test_zig_slice_and_metadata_recovery);
	mu_run_test(test_zig_empty_buffer);
	mu_run_test(test_zig_rebase_physical_and_flagspace);
	return tests_passed != tests_run;
}

mu_main(all_tests)
