// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include "minunit.h"

static bool test_egg_printf_large(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	char big[2500];
	memset(big, 'A', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';

	rz_egg_printf(egg, "%s", big);
	char *asm_out = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_out, "rz_egg_get_assembly");
	mu_assert_eq(strlen(asm_out), sizeof(big) - 1, "full length preserved without truncation");
	mu_assert_streq(asm_out, big, "exact content preserved");

	free(asm_out);
	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_lang_mathop_and_cleanup(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");

	// Exercise rz_egg_lang_include_path twice (non-empty EGG_INCDIR leak check)
	rz_egg_lang_include_path(egg, "/tmp");
	rz_egg_lang_include_path(egg, "/var/tmp");

	// Expressions with leading spaces, *, &, alias, inline, data, if/else, while,
	// custom @syscall body, @env, and @include
	const char *src =
		"MYENV@env(\"1\");\n"
		"@syscall() { : int 0x80\n }\n"
		"write@syscall(4);\n"
		"MYDIR@alias(\"/tmp\");\n"
		"nonexistent.r@include(MYDIR);\n"
		"mybuf@data(1) { \"abc\" }\n"
		"myinl@inline() { : nop\n }\n"
		"main@global(128, 128) {\n"
		"  .var0 = 2 - 1 & 3 - 2 - 1;\n"
		"  .var0 = - 1 + 1 & 2 + 3 & 4 - 5 & 6 ^ 7 + 8;\n"
		"  .var8 = *.var0 + 1 ^ &.var0 + 1 - 4;\n"
		"  .var16 = .var8 + .var0;\n"
		"  myinl();\n"
		"  if (.var0 < .var8) {\n"
		"    write(1, \"hi\", 2);\n"
		"  } else {\n"
		"    write(1, \"lo\", 2);\n"
		"  }\n"
		"  while (.var0 < .var8) {\n"
		"    .var0 = 4 + .var0;\n"
		"  }\n"
		"}\n";
	rz_egg_load(egg, src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile mathop/alias/data/inline/if-else/while");
	char *asm_code = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_code, "assembly generated");
	mu_assert_true(strstr(asm_code, "main:") != NULL, "main label emitted");
	free(asm_code);

	// Unclosed @data block exercises dstval != syscallbody free in rz_egg_lang_free
	rz_egg_reset(egg);
	rz_egg_load(egg, "unclosed@data(1) { \"abc\"", 0);
	mu_assert_false(rz_egg_compile(egg), "unclosed @data fails cleanly without leak");

	// Unsupported while(); syntax exercises free(str) early return
	rz_egg_reset(egg);
	rz_egg_load(egg, "main@global(16) { while(1); }", 0);
	mu_assert_true(rz_egg_compile(egg), "unsupported while syntax handled without leak");

	// Extra closing brace must not underflow context or OOB-read nested[-1]
	rz_egg_reset(egg);
	const char *extra_brace =
		"main@global(16) {\n"
		"  .var0 = 1;\n"
		"}\n"
		"}\n";
	rz_egg_load(egg, extra_brace, 0);
	mu_assert_true(rz_egg_compile(egg), "extra brace handled without crash/OOB");
	mu_assert_eq(egg->context, 0, "context did not underflow");

	// Lone quote in mkvar must not underflow len to -1
	char mkbuf[64];
	char *mk = rz_egg_lang_mkvar(egg, mkbuf, "\"", 0);
	mu_assert_notnull(mk, "lone quote handled without len underflow");
	free(mk);

	// Trailing comparison operators in condition strings must not be evaluated by rz_num_math
	char *mk_eq = rz_egg_lang_mkvar(egg, mkbuf, ".var0 == .var8", 0);
	char *mk_gt = rz_egg_lang_mkvar(egg, mkbuf, ".var16 > .var0", 0);
	mu_assert_streq(mk_eq, "[ebp+4]", ".var0 in == condition resolves to .var0 (not .var1)");
	mu_assert_streq(mk_gt, "[ebp+20]", ".var16 in > condition resolves to .var16 (not .var1)");
	free(mk_eq);
	free(mk_gt);

	// Verify LHS assignment is preserved when call arguments include an inline string literal
	rz_egg_reset(egg);
	const char *call_str_lhs =
		"callee@global(16, 16) { .ret = 7; }\n"
		"main@global(64, 64) { .var0 = callee(\"hi\"); }\n";
	rz_egg_load(egg, call_str_lhs, 0);
	mu_assert_true(rz_egg_compile(egg), "compile call with inline string arg and LHS var");
	asm_code = rz_egg_get_assembly(egg);
	mu_assert_notnull(asm_code, "assembly for call_str_lhs");
	mu_assert_true(strstr(asm_code, "mov [ebp+68], eax") != NULL,
		"return value stored into .var0 after inline string arg");
	free(asm_code);

	rz_egg_free(egg);
	mu_end;
}

static bool test_egg_emit_trace_and_arm(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Trace emitter: while loop (get_while_end must not read uninit str), .arg0, .var0, if, syscall, break
	mu_assert_true(rz_egg_setup(egg, "trace", 64, 0, "linux"), "setup trace");
	const char *trace_src =
		"write@syscall(4);\n"
		"noframe@global() {\n"
		"  .ret = .arg0;\n"
		"}\n"
		"main@global(64) {\n"
		"  .var0 = .arg0;\n"
		"  while (.var0 < 4) {\n"
		"    .var0 = .var0 + 1;\n"
		"  }\n"
		"  if (.var0 == 4) {\n"
		"    write(1, .var0, 1);\n"
		"    break;\n"
		"  }\n"
		"}\n";
	rz_egg_load(egg, trace_src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile trace emitter");
	char *trace_asm = rz_egg_get_assembly(egg);
	mu_assert_notnull(trace_asm, "trace assembly");
	mu_assert_true(strstr(trace_asm, "get_while_end (") != NULL, "trace get_while_end emitted");
	mu_assert_true(strstr(trace_asm, "fp,$") != NULL, "trace frame arg emitted");
	mu_assert_true(strstr(trace_asm, "trap\n") != NULL, "trace trap emitted");
	free(trace_asm);

	// ARM32 emitter: .arg0, load ('l' and 'b'), do-while (while_end), >16 call args guard
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup arm-32");
	const char *arm_src =
		"noframe@global() {\n"
		"  .ret = .arg0;\n"
		"}\n"
		"helper@global(32) {\n"
		"  .var0 = .arg0;\n"
		"  .var4 = *.var0;\n"
		"  .var8 = *.var0:1;\n"
		"  do {\n"
		"    .var0 = .var0 - 1;\n"
		"  } while (.var0);\n"
		"}\n"
		"main@global(64) {\n"
		"  helper(1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18);\n"
		"  helper(1);\n"
		"}\n";
	rz_egg_load(egg, arm_src, 0);
	mu_assert_true(rz_egg_compile(egg), "compile arm32 emitter");
	char *arm_asm = rz_egg_get_assembly(egg);
	mu_assert_notnull(arm_asm, "arm32 assembly");
	mu_assert_true(strstr(arm_asm, "ldr r7, [r7]") != NULL, "arm32 word load uses ldr");
	mu_assert_true(strstr(arm_asm, "ldrb r7, [r7]") != NULL, "arm32 byte load uses ldrb");
	mu_assert_true(strstr(arm_asm, "cmp r7, 0\n  bne ") != NULL, "arm32 while_end compares against 0");
	mu_assert_true(strstr(arm_asm, "fp, ") != NULL, "arm32 frame arg emitted");
	free(arm_asm);

	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup x86-64");
	rz_egg_load(egg, "main@global(16) {\n  .var0 = .rarg0;\n}\n", 0);
	mu_assert_true(rz_egg_compile(egg), "compile x86-64 .rarg0");

	rz_egg_free(egg);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_egg_printf_large);
	mu_run_test(test_egg_lang_mathop_and_cleanup);
	mu_run_test(test_egg_emit_trace_and_arm);
	return tests_passed != tests_run;
}

mu_main(all_tests)
