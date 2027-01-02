// SPDX-FileCopyrightText: 2021 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cmp.h>
#include "minunit.h"

char *data =
	"abcdefghijklmnopqrstuvwxyz"
	"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	"abcdefghijklmnopqrstuvwx"
	"ABCDEFGHIJKLMNOPQRSTUVWX";

char *la = "abcdefghijklmnopqrstuvwxyz";
char *ua = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

bool test_cmp_mem_mem(void) {
	RzCore *core = rz_core_new();
	rz_io_open(core->io, "malloc://100", RZ_PERM_RW, 0);
	rz_io_write(core->io, (ut8 *)data, 100);

	RzCompareData *cmp = rz_core_cmp_mem_mem(core, 0, 52, 24);
	mu_assert_notnull(cmp, "RzCompareData object null");
	mu_assert_eq(cmp->len, 24, "Incorrect length");
	mu_assert_eq(cmp->addr1, 0, "Incorrect addr1");
	mu_assert_eq(cmp->addr2, 52, "Incorrect addr2");
	mu_assert_memeq(cmp->data1, (ut8 *)la, 24, "Memory at offset 0 does not match");
	mu_assert_memeq(cmp->data2, (ut8 *)la, 24, "Memory at offset 52 does not match");
	mu_assert_eq(cmp->same, true, "Memory not same");
	rz_core_cmp_free(cmp);

	cmp = rz_core_cmp_mem_mem(core, 0, 26, 26);
	mu_assert_notnull(cmp, "RzCompareData object null");
	mu_assert_eq(cmp->len, 26, "Incorrect length");
	mu_assert_eq(cmp->addr1, 0, "Incorrect addr1");
	mu_assert_eq(cmp->addr2, 26, "Incorrect addr2");
	mu_assert_memeq(cmp->data1, (ut8 *)la, 26, "Memory at offset 0 does not match");
	mu_assert_memeq(cmp->data2, (ut8 *)ua, 26, "Memory at offset 26 does not match");
	mu_assert_eq(cmp->same, false, "Memory same");
	rz_core_cmp_free(cmp);

	cmp = rz_core_cmp_mem_mem(core, 26, 76, 26);
	mu_assert_null(cmp, "RzCompareData not null");
	rz_core_cmp_free(cmp);

	rz_core_free(core);

	mu_end;
}

bool test_cmp_mem_data(void) {
	RzCore *core = rz_core_new();
	rz_io_open(core->io, "malloc://100", RZ_PERM_RW, 0);
	rz_io_write(core->io, (ut8 *)data, 100);

	RzCompareData *cmp = rz_core_cmp_mem_data(core, 52, (ut8 *)la, 24);
	mu_assert_notnull(cmp, "RzCompareData object null");
	mu_assert_eq(cmp->len, 24, "Incorrect length");
	mu_assert_eq(cmp->addr1, 52, "Incorrect addr1");
	mu_assert_eq(cmp->addr2, UT64_MAX, "Incorrect addr2");
	mu_assert_memeq(cmp->data1, (ut8 *)la, 24, "Memory at offset 52 does not match");
	mu_assert_memeq(cmp->data2, (ut8 *)la, 24, "Data does not match");
	mu_assert_eq(cmp->same, true, "Memory not same");
	rz_core_cmp_free(cmp);

	cmp = rz_core_cmp_mem_data(core, 26, (ut8 *)la, 26);
	mu_assert_notnull(cmp, "RzCompareData object null");
	mu_assert_eq(cmp->len, 26, "Incorrect length");
	mu_assert_eq(cmp->addr1, 26, "Incorrect addr1");
	mu_assert_eq(cmp->addr2, UT64_MAX, "Incorrect addr2");
	mu_assert_memeq(cmp->data1, (ut8 *)ua, 26, "Memory at offset 26 does not match");
	mu_assert_memeq(cmp->data2, (ut8 *)la, 26, "Data does not match");
	mu_assert_eq(cmp->same, false, "Memory same");
	rz_core_cmp_free(cmp);

	cmp = rz_core_cmp_mem_data(core, 76, (ut8 *)ua, 26);
	mu_assert_null(cmp, "RzCompareData not null");
	rz_core_cmp_free(cmp);

	rz_core_free(core);

	mu_end;
}

bool test_cmp_disasm(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	// Switching only the assembler leaves the host's instruction alignment in effect.
	mu_assert_notnull(rz_config_set(core->config, "asm.arch", "x86"), "select x86");
	mu_assert_notnull(rz_config_set_i(core->config, "asm.bits", 64), "select 64-bit mode");
	rz_asm_set_pc(core->rasm, 0x42);
	const ut8 code[] = {
		0x90, 0x90,
		0x31, 0xc0, 0x90, 0x90, // xor eax, eax; nop; nop
		0x90, 0xeb, 0x07, 0x90, // nop; jmp 0x10; nop
	};
	mu_assert_notnull(rz_io_open(core->io, "malloc://10", RZ_PERM_RW, 0), "open");
	mu_assert_true(rz_io_write(core->io, code, sizeof(code)), "write");

	RzList /*<RzCompareData *>*/ *pairs = rz_core_cmp_disasm(core, 2, 6, 4);
	mu_assert_notnull(pairs, "compare away from the current seek");
	mu_assert_eq(rz_list_length(pairs), 3, "instruction count");
	RzCompareData *pair = rz_list_get_n(pairs, 1);
	mu_assert_notnull(pair, "second instruction pair");
	mu_assert_eq(pair->addr1, 4, "left instruction address");
	mu_assert_eq(pair->addr2, 7, "right instruction address");
	mu_assert_streq((const char *)pair->data1, "nop", "left instruction");
	mu_assert_streq((const char *)pair->data2, "jmp 0x10", "relative branch target");
	mu_assert_false(pair->same, "different instructions");
	mu_assert_eq(rz_core_cmp_print(core, pair, NULL), -1, "instruction pair in byte printer");
	rz_list_free(pairs);
	mu_assert_eq(rz_asm_get_pc(core->rasm), 0x42, "assembler PC restored");

	pairs = rz_core_cmp_disasm(core, 0, 0, 0);
	mu_assert_notnull(pairs, "empty comparison");
	mu_assert_eq(rz_list_length(pairs), 0, "no instructions");
	rz_list_free(pairs);
	mu_assert_null(rz_core_cmp_disasm(core, 0, 7, 4), "short right block");
	mu_assert_null(rz_core_cmp_disasm(core, 7, 0, 4), "short left block");
	mu_assert_null(rz_core_cmp_disasm(core, UT64_MAX, 0, 4), "wrapped address range");
	mu_assert_null(rz_core_cmp_disasm(core, 0, 0, UT32_MAX), "oversized block");
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_cmp_mem_mem);
	mu_run_test(test_cmp_mem_data);
	mu_run_test(test_cmp_disasm);

	return tests_run != tests_passed;
}

mu_main(all_tests);
