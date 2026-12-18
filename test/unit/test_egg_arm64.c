// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_core.h>
#include <rz_egg.h>
#include "minunit.h"

static bool verify_all_arm64_instructions_valid(const ut8 *bytes, ut64 len) {
	if (!bytes || len == 0 || (len % 4) != 0) {
		return false;
	}
	RzAsm *a = rz_asm_new();
	if (!a) {
		return false;
	}
	rz_asm_use(a, "arm");
	rz_asm_set_bits(a, 64);
	rz_asm_set_big_endian(a, false);

	bool ok = true;
	for (ut64 off = 0; off < len; off += 4) {
		RzAsmOp op = { 0 };
		rz_asm_set_pc(a, off);
		int ret = rz_asm_disassemble(a, &op, bytes + off, (int)(len - off));
		const char *mnem = rz_asm_op_get_asm(&op);
		if (ret != 4 || !mnem || !*mnem || RZ_STR_EQ(mnem, "invalid")) {
			ok = false;
			rz_asm_op_fini(&op);
			break;
		}
		rz_asm_op_fini(&op);
	}
	rz_asm_free(a);
	return ok;
}

static bool test_egg_arm64_emit_and_callbacks(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Linux & Darwin syscall/mathop/trap/rarg codegen + disassembly validation
	static const struct {
		const char *os;
		const char *src;
		const char *expect_svc;
		const char *expect_reg;
	} os_cases[] = {
		{
			"linux",
			"MYCONST@alias(\"7\");\n"
			"write@syscall(64);\n"
			"main@global(128, 64) {\n"
			"  .var0 = \"hello arm64 world!\\n\";\n"
			"  .var32 = 1;\n"
			"  .var32 = .var32 + 3 - 1 ^ 1 | 2 & 7;\n"
			"  if (.var32) { write(1, .var0, 19); break; }\n"
			"  if (.var32!) { .var32 = .rarg0; }\n"
			"}\n",
			"svc 0x0",
			"mov x8,",
		},
		{
			"darwin",
			"exit@syscall(1);\n"
			"main@global(64) {\n"
			"  .var0 = 1;\n"
			"  if (.var0 <= 2) { exit(0); }\n"
			"}\n",
			"svc 0x80",
			"mov x16,",
		},
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(os_cases); i++) {
		rz_egg_reset(egg);
		mu_assert_true(rz_egg_setup(egg, "arm", 64, 0, os_cases[i].os), "setup arm64 os");
		mu_assert_streq(egg->remit->arch, "arm64", "uses arm64 emitter");
		rz_egg_load(egg, os_cases[i].src, 0);
		mu_assert_true(rz_egg_compile(egg), "compile arm64 program");
		char *asm_code = rz_egg_get_assembly(egg);
		mu_assert_notnull(asm_code, "assembly text");
		mu_assert_true(strstr(asm_code, os_cases[i].expect_svc) != NULL, "expected svc");
		mu_assert_true(strstr(asm_code, os_cases[i].expect_reg) != NULL, "expected syscall reg");
		free(asm_code);
		mu_assert_true(rz_egg_assemble(egg), "assemble arm64 program");
		ut64 sz = 0;
		const ut8 *bytes = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &sz);
		mu_assert_true(verify_all_arm64_instructions_valid(bytes, sz), "assembled ops valid");
	}

	// Direct emitter callback coverage: watchos svc, frame(0/5000), load/ptr/arg/jmp/while_end
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 64, 0, "watchos"), "setup watchos arm64");
	char *sc_watch = egg->remit->syscall(egg, 1);
	mu_assert_notnull(sc_watch, "watchos syscall template");
	mu_assert_true(strstr(sc_watch, "svc 0x8000") != NULL, "watchos svc 0x8000");
	free(sc_watch);

	egg->remit->begin(egg);
	egg->remit->frame(egg, 0);
	egg->remit->frame(egg, 64);
	const char *load_ops[] = { "[sp, 8]", "[x29, 5000]", "[x29, -16]", "[x29]", "x0", "sp", "fp", "lr", "xzr", "$42", "" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(load_ops); i++) {
		egg->remit->load(egg, load_ops[i], i == 0 ? 'b' : 'l');
	}
	const char *ptr_ops[] = { "[sp, 16]", "[sp, 5000]", "[x29, -16]", "[x29, 5000]", "[x0, 0]", "16", NULL };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ptr_ops); i++) {
		egg->remit->load_ptr(egg, ptr_ops[i]);
	}
	egg->remit->push_arg(egg, 0, 1, "$5");
	egg->remit->push_arg(egg, '*', 2, "[sp, 8]");
	egg->remit->push_arg(egg, '&', 3, "[sp, 16]");
	egg->remit->push_arg(egg, '?', 4, "x0");
	egg->remit->call(egg, "[sp, 8]", 1);
	egg->remit->restore_stack(egg, 0);
	egg->remit->jmp(egg, NULL, 0);
	egg->remit->jmp(egg, "[sp, 8]", 1);
	egg->remit->get_result(egg, "x0");
	egg->remit->get_result(egg, "x1");
	egg->remit->get_result(egg, "[sp, 8]");
	egg->remit->get_result(egg, "[x29, 301]");

	char varbuf[32];
	egg->remit->get_var(egg, 0, varbuf, -16);
	mu_assert_streq(varbuf, "[x29, 48]", "get_var maps negative .fix offset into upper frame");
	egg->remit->get_var(egg, 1, varbuf, 2);
	mu_assert_streq(varbuf, "x2", "get_var register");
	egg->remit->get_var(egg, 1, varbuf, -1);
	mu_assert_streq(varbuf, "x0", "get_var clamps negative reg index");
	egg->remit->get_var(egg, 2, varbuf, 0);
	mu_assert_streq(varbuf, "[x29, 80]", "get_var clamped arg_off above 64B default frame");
	egg->remit->get_ar(egg, varbuf, 3);
	mu_assert_streq(varbuf, "x3", "get_ar register");
	egg->remit->get_ar(egg, varbuf, -1);
	mu_assert_streq(varbuf, "x0", "get_ar clamps negative reg index");
	mu_assert_streq(egg->remit->regs(egg, -1), "x0", "emit_regs clamps negative index");

	char whilebuf[256];
	egg->remit->get_while_end(egg, whilebuf, NULL, "done");
	mu_assert_streq(whilebuf, "", "get_while_end handles NULL ctxpush");
	egg->remit->get_while_end(egg, whilebuf, "x0", "done");
	mu_assert_true(strstr(whilebuf, "mov x9, x0") != NULL, "get_while_end reg");
	egg->remit->get_while_end(egg, whilebuf, "$0x12345", "done");
	mu_assert_true(strstr(whilebuf, "movk x9, 0x1, lsl 16") != NULL, "get_while_end >16-bit imm");
	egg->remit->get_while_end(egg, whilebuf, "[x29, -300]", "done");
	mu_assert_true(strstr(whilebuf, "sub x11, x29, 300") != NULL, "get_while_end negative off");
	egg->remit->get_while_end(egg, whilebuf, "[x29, 5000]", "done");
	mu_assert_true(strstr(whilebuf, "add x11, x29, x11") != NULL, "get_while_end >4095 off");
	egg->remit->get_while_end(egg, whilebuf, "[sp, 5000]", "done");
	mu_assert_true(strstr(whilebuf, "mov x12, sp") != NULL && strstr(whilebuf, "add x11, x12, x11") != NULL, "get_while_end [sp, 5000] uses x12");
	egg->remit->while_end(egg, "done");
	egg->remit->mathop(egg, '+', 'l', ' ', "1", "[sp, 8]");
	egg->remit->mathop(egg, '+', 'l', ' ', "1", "[x29, 301]");
	egg->remit->mathop(egg, '=', 'l', ' ', NULL, NULL);
	egg->remit->mathop(egg, '*', 'l', ' ', "2", "x0");
	egg->remit->frame_end(egg, 0, 0);
	// Calling frame_end when no frame is active must not emit frame teardown
	egg->remit->frame_end(egg, 0, 0);
	egg->remit->frame(egg, 5000);
	egg->remit->frame_end(egg, 5000, 0);
	rz_egg_label(egg, "done");

	ut64 sz = 0;
	mu_assert_true(rz_egg_assemble(egg), "assemble direct emitter callbacks");
	const ut8 *bytes = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &sz);
	mu_assert_true(verify_all_arm64_instructions_valid(bytes, sz), "direct callback ops valid");

	rz_egg_free(egg);
	mu_end;
}

static bool run_arm64_egg_in_il_vm(const char *src, ut64 *out_x0) {
	const ut64 code_addr = 0x1000;
	const ut64 ret_sentinel = 0xdead0;

	RzEgg *egg = rz_egg_new();
	if (!egg || !rz_egg_setup(egg, "arm", 64, 0, "linux")) {
		rz_egg_free(egg);
		return false;
	}
	rz_egg_load(egg, src, 0);
	if (!rz_egg_compile(egg) || !rz_egg_assemble(egg)) {
		rz_egg_free(egg);
		return false;
	}
	ut64 sz = 0;
	const ut8 *bytes = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &sz);
	if (!bytes || sz == 0) {
		rz_egg_free(egg);
		return false;
	}

	RzCore *core = rz_core_new();
	if (!core) {
		rz_egg_free(egg);
		return false;
	}
	bool ok = false;
	if (!rz_io_open_at(core->io, "malloc://0x20000", RZ_PERM_RWX, 0644, 0, NULL)) {
		goto beach;
	}
	rz_config_set_string(core->config, "asm.arch", "arm");
	rz_config_set_integer(core->config, "asm.bits", 64);
	rz_config_set_string(core->config, "asm.os", "linux");
	if (!rz_io_write_at(core->io, code_addr, bytes, (int)sz)) {
		goto beach;
	}
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	rz_reg_setv(reg, "pc", code_addr);
	rz_reg_setv(reg, "sp", 0x18000);
	rz_reg_setv(reg, "x30", ret_sentinel);

	RzAnalysisILVM *vm = rz_analysis_il_vm_new(core->analysis, reg);
	if (!vm) {
		goto beach;
	}
	for (int step = 0; step < 500; step++) {
		if (rz_reg_getv(reg, "pc") == ret_sentinel) {
			if (rz_reg_getv(reg, "sp") != 0x18000) {
				break;
			}
			*out_x0 = rz_reg_getv(reg, "x0");
			ok = true;
			break;
		}
		if (rz_analysis_il_vm_step(core->analysis, vm, reg, core->cons) != RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS) {
			break;
		}
	}
	rz_analysis_il_vm_free(vm);

beach:
	rz_core_free(core);
	rz_egg_free(egg);
	return ok;
}

static bool test_egg_arm64_il_execution(void) {
	static const struct {
		const char *desc;
		const char *src;
		ut64 expected_x0;
	} cases[] = {
		{
			"caller-to-callee .arg0 + .arg8 across 384B frame",
			"main@global(64) {\n"
			"  .var0 = add2(17, 34);\n"
			"  .ret = .var0;\n"
			"}\n"
			"add2@global(128, 128) {\n"
			"  .var0 = .arg0 + .arg8;\n"
			"  .ret = .var0;\n"
			"}\n",
			51,
		},
		{
			"<, <=, >, >=, ==, != branch boundaries",
			"main@global(64) {\n"
			"  .var0 = 5;\n"
			"  .var8 = 5;\n"
			"  .var16 = 6;\n"
			"  .var24 = 0;\n"
			"  if (.var0 < .var8) { .var24 = .var24 + 100; }\n"
			"  if (.var0 <= .var8) { .var24 = .var24 + 1; }\n"
			"  if (.var0 > .var8) { .var24 = .var24 + 100; }\n"
			"  if (.var0 >= .var8) { .var24 = .var24 + 2; }\n"
			"  if (.var0 == .var8) { .var24 = .var24 + 4; }\n"
			"  if (.var0 != .var8) { .var24 = .var24 + 100; }\n"
			"  if (.var0 != .var16) { .var24 = .var24 + 8; }\n"
			"  if (.var0 < .var16) { .var24 = .var24 + 16; }\n"
			"  if (.var16 > .var0) { .var24 = .var24 + 32; }\n"
			"  .ret = .var24;\n"
			"}\n",
			63,
		},
		{
			"while loop with unaligned >255B local (.var293)",
			"main@global(512) {\n"
			"  .var293 = 0;\n"
			"  .var304 = 0;\n"
			"  while (.var293 < 5) {\n"
			"    .var304 = .var304 + .var293;\n"
			"    .var293 = .var293 + 1;\n"
			"  }\n"
			"  .ret = .var304;\n"
			"}\n",
			10,
		},
		{
			"negative signed comparisons (-5 < -1, -1 > -5)",
			"main@global(64) {\n"
			"  .var0 = 0 - 5;\n"
			"  .var8 = 0 - 1;\n"
			"  .var16 = 0;\n"
			"  if (.var0 < .var8) { .var16 = .var16 + 12; }\n"
			"  if (.var8 > .var0) { .var16 = .var16 + 20; }\n"
			"  if (.var0 > .var8) { .var16 = .var16 + 99; }\n"
			"  .ret = .var16;\n"
			"}\n",
			32,
		},
		{
			"inline string literal in multi-arg call (.fixN placement)",
			"main@global(128, 128) {\n"
			"  .var0 = check(12, \"Az\", 32);\n"
			"  .ret = .var0;\n"
			"}\n"
			"check@global(64, 64) {\n"
			"  .var0 = *.arg8;\n"
			"  .var8 = .var0 & 255;\n"
			"  .ret = .arg0 + .arg16 + .var8;\n"
			"}\n",
			12 + 32 + 'A',
		},
		{
			"zero-arg call inside if branch does not inherit condition lastarg",
			"main@global(64) {\n"
			"  .var0 = 1;\n"
			"  .var8 = 0;\n"
			"  if (.var0 == 1) {\n"
			"    .var8 = const42();\n"
			"  }\n"
			"  .ret = .var8;\n"
			"}\n"
			"const42@global(64) {\n"
			"  .ret = 42;\n"
			"}\n",
			42,
		},
		{
			"frameless @global() block emits no bogus frame teardown",
			"main@global() {\n"
			"  .ret = 77;\n"
			"}\n",
			77,
		},
		{
			"repeated zero-arg calls preserve pre-call locals and sp in 128B frame",
			"main@global(128) {\n"
			"  .var0 = 10;\n"
			"  .var8 = const42();\n"
			"  .var16 = const42();\n"
			"  .ret = .var0 + .var8 + .var16;\n"
			"}\n"
			"const42@global(64) {\n"
			"  .ret = 42;\n"
			"}\n",
			94,
		},
		{
			"untaken conditional zero-arg call preserves 128B frame teardown",
			"main@global(128) {\n"
			"  .var0 = 0;\n"
			"  if (.var0) { .var8 = const42(); }\n"
			"  if (.var0!) { .var0 = 15; }\n"
			"  .ret = .var0;\n"
			"}\n"
			"const42@global(64) {\n"
			"  .ret = 42;\n"
			"}\n",
			15,
		},
		{
			"@alias constant resolves via assembler .equ instead of folding to 0",
			"MYCONST@alias(7);\n"
			"main@global(64) {\n"
			"  .ret = MYCONST;\n"
			"}\n",
			7,
		},
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut64 x0 = 0;
		mu_assert_true(run_arm64_egg_in_il_vm(cases[i].src, &x0), cases[i].desc);
		mu_assert_eq(x0, cases[i].expected_x0, cases[i].desc);
	}
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_egg_arm64_emit_and_callbacks);
	mu_run_test(test_egg_arm64_il_execution);
	return tests_passed != tests_run;
}

mu_main(all_tests)
