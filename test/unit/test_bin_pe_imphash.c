// SPDX-FileCopyrightText: 2027 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include "minunit.h"

#define rz_bin_pe_compute_imphash test_rz_bin_pe_compute_imphash
#include "../../librz/bin/format/pe/pe_imphash.c"
#undef rz_bin_pe_compute_imphash

static struct pe_import_t make_import(const char *lib, const char *name, ut64 ordinal, bool is_ordinal, bool is_delay) {
	struct pe_import_t imp = { 0 };
	if (lib) {
		rz_str_ncpy((char *)imp.libname, lib, sizeof(imp.libname));
	}
	if (name) {
		rz_str_ncpy((char *)imp.name, name, sizeof(imp.name));
	}
	imp.ordinal = ordinal;
	imp.is_ordinal = is_ordinal;
	imp.is_delay = is_delay;
	return imp;
}

static bool test_pe_imphash_extensions_and_case(void) {
	RzHash *hash = rz_hash_new();
	mu_assert_notnull(hash, "rz_hash_new");

	struct pe_import_t imports[] = {
		make_import("KERNEL32.DLL", "CreateFileA", 0, false, false),
		make_import("MSCOMCTL.OCX", "InitCommonControls", 0, false, false),
		make_import("NTOSKRNL.SYS", "ExAllocatePool", 0, false, false),
		make_import("CUSTOM.EXE", "ExportedFunc", 0, false, false),
		{ .last = 1 },
	};

	char *imphash = test_rz_bin_pe_compute_imphash(hash, imports);
	mu_assert_streq_free(imphash, "d89c8fa0f51b98df71ba3061ffe89ddc", "extensions and lowercase");
	rz_hash_free(hash);
	mu_end;
}

static bool test_pe_imphash_ordinals(void) {
	RzHash *hash = rz_hash_new();
	mu_assert_notnull(hash, "rz_hash_new");

	struct pe_import_t imports[] = {
		make_import("OLEAUT32.DLL", "Ordinal_2", 2, true, false),
		make_import("WS2_32.DLL", "Ordinal_115", 115, true, false),
		make_import("WSOCK32.DLL", "Ordinal_1141", 1141, true, false),
		make_import("WS2_32.DLL", "Ordinal_999", 999, true, false),
		make_import("OLEAUT32.DLL", "Ordinal_70000", 70000, true, false),
		make_import("COMCTL32.DLL", "Ordinal_17", 17, true, false),
		{ .last = 1 },
	};

	char *imphash = test_rz_bin_pe_compute_imphash(hash, imports);
	mu_assert_streq_free(imphash, "e3c14f47226080ed4d00e57ceab5a020", "ordinal resolution and fallbacks");
	rz_hash_free(hash);
	mu_end;
}

static bool test_pe_imphash_empty_and_delay(void) {
	RzHash *hash = rz_hash_new();
	mu_assert_notnull(hash, "rz_hash_new");

	mu_assert_null(test_rz_bin_pe_compute_imphash(hash, NULL), "NULL imports");

	struct pe_import_t only_last[] = { { .last = 1 } };
	mu_assert_null(test_rz_bin_pe_compute_imphash(hash, only_last), "empty imports");

	struct pe_import_t delay_only[] = {
		make_import("USER32.DLL", "MessageBoxA", 0, false, true),
		make_import("", "EmptyLib", 0, false, false),
		make_import("KERNEL32.DLL", "", 0, false, false),
		{ .last = 1 },
	};
	mu_assert_null(test_rz_bin_pe_compute_imphash(hash, delay_only), "delay and empty entries ignored");

	struct pe_import_t mixed[] = {
		make_import("USER32.DLL", "MessageBoxA", 0, false, true),
		make_import("KERNEL32.DLL", "ExitProcess", 0, false, false),
		{ .last = 1 },
	};
	char *imphash = test_rz_bin_pe_compute_imphash(hash, mixed);
	mu_assert_streq_free(imphash, "f9ade0aa18f660a34a4fa23392e21838", "delay skipped with valid import");

	rz_hash_free(hash);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_pe_imphash_extensions_and_case);
	mu_run_test(test_pe_imphash_ordinals);
	mu_run_test(test_pe_imphash_empty_and_delay);
	return tests_passed != tests_run;
}

mu_main(all_tests)
