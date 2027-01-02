// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static ut32 log_warnings = 0;

static void log_count_cb(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	(void)output;
	(void)funcname;
	(void)filename;
	(void)lineno;
	(void)tag;
	(void)fmtstr;
	if (level >= RZ_LOGLVL_WARN) {
		log_warnings++;
	}
}

static bool mock_check_buffer(RzBuffer *b) {
	return true;
}

static bool mock_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static RzBinInfo *mock_info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = rz_str_dup(bf->file);
	ret->has_va = true;
	return ret;
}

static RzPVector /*<RzBinSection *>*/ *mock_sections(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	RzBinSection *sec = rz_bin_section_new(".text");
	if (!sec) {
		rz_pvector_free(ret);
		return NULL;
	}
	sec->paddr = 0;
	sec->size = 4;
	sec->vaddr = 0x1000;
	sec->vsize = 0x100;
	sec->perm = RZ_PERM_RX;
	rz_pvector_push(ret, sec);
	return ret;
}

static RzBinPlugin mock_sect_plugin = {
	.name = "mock_sect",
	.desc = "Mock plugin with sections for prompt tests",
	.license = "LGPL3",
	.load_buffer = mock_load_buffer,
	.check_buffer = mock_check_buffer,
	.sections = mock_sections,
	.info = mock_info,
};

static bool test_prompt_sect_no_file(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "scr.prompt.sect", true);

	log_warnings = 0;
	rz_log_add_callback(log_count_cb);
	char *prompt = rz_core_build_prompt(core);
	rz_log_del_callback(log_count_cb);

	mu_assert_eq(log_warnings, 0, "no warning or assertion should be emitted when no bin object is loaded");
	mu_assert_notnull(prompt, "prompt should be built");
	mu_assert_streq(prompt, "[0x00000000]> ", "prompt without bin object should omit section");

	free(prompt);
	rz_core_free(core);
	mu_end;
}

static bool test_prompt_sect_with_bin(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	rz_bin_plugin_add(core->bin, &mock_sect_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://90909090", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open mock core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");

	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "scr.prompt.sect", true);

	log_warnings = 0;
	rz_log_add_callback(log_count_cb);

	rz_core_seek(core, 0x1000, false);
	char *prompt = rz_core_build_prompt(core);
	mu_assert_eq(log_warnings, 0, "no warning should be emitted when inside a section");
	mu_assert_notnull(prompt, "prompt inside section should be built");
	mu_assert_streq(prompt, "[.text:0x00001000]> ", "prompt inside .text should show section name");
	free(prompt);

	rz_core_seek(core, 0x2000, false);
	prompt = rz_core_build_prompt(core);
	mu_assert_eq(log_warnings, 0, "no warning should be emitted when outside any section");
	mu_assert_notnull(prompt, "prompt outside section should be built");
	mu_assert_streq(prompt, "[0x00002000]> ", "prompt outside sections should omit section name");
	free(prompt);

	rz_log_del_callback(log_count_cb);
	rz_core_free(core);
	mu_end;
}

static bool test_num_dollar_o_no_file(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be allocated");

	rz_core_seek(core, 0x1234, false);

	log_warnings = 0;
	rz_log_add_callback(log_count_cb);
	ut64 val = rz_num_math(core->num, "$o");
	rz_log_del_callback(log_count_cb);

	mu_assert_eq(log_warnings, 0, "no warning or assertion should be emitted for $o without bin object");
	mu_assert_eq(val, 0x1234, "$o without bin object should fall back to current offset");

	rz_core_free(core);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_prompt_sect_no_file);
	mu_run_test(test_prompt_sect_with_bin);
	mu_run_test(test_num_dollar_o_no_file);
	return tests_passed != tests_run;
}

mu_main(all_tests)
