// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static bool test_swift_decode_small_string(void) {
	char out[16];
	size_t len = 0;

	// "Swift5!" (7 bytes): word0 = "Swift5!\0", word1 = 0xE700000000000000
	ut64 w0 = rz_read_le64((const ut8 *)"Swift5!\0");
	ut64 w1 = 0xE700000000000000ULL;
	mu_assert_true(rz_core_swift_decode_small_string(w0, w1, out, &len), "decode 7-byte small string");
	mu_assert_eq(len, 7, "length 7");
	mu_assert_streq(out, "Swift5!", "decoded text matches");

	// 15-byte max small string: "HelloSwiftSmall"
	ut64 w0_15 = rz_read_le64((const ut8 *)"HelloSwi");
	ut8 hi15[8] = { 'f', 't', 'S', 'm', 'a', 'l', 'l', 0xEF };
	ut64 w1_15 = rz_read_le64(hi15);
	mu_assert_true(rz_core_swift_decode_small_string(w0_15, w1_15, out, &len), "decode 15-byte small string");
	mu_assert_eq(len, 15, "length 15");
	mu_assert_streq(out, "HelloSwiftSmall", "15-byte text matches");

	// Reject wrong discriminator nibble (0xD7 != 0xE)
	mu_assert_false(rz_core_swift_decode_small_string(w0, 0xD700000000000000ULL, out, &len), "reject non-0xE tag");
	// Reject zero length (0xE0)
	mu_assert_false(rz_core_swift_decode_small_string(0, 0xE000000000000000ULL, out, &len), "reject zero length");
	// Reject non-zero trailing padding bytes
	mu_assert_false(rz_core_swift_decode_small_string(w0, 0xE700000000000001ULL, out, &len), "reject non-zero padding");
	// Reject embedded NUL
	mu_assert_false(rz_core_swift_decode_small_string(0x0000414200434445ULL, 0xE600000000000000ULL, out, &len), "reject embedded NUL");
	mu_end;
}

static RzCore *swift_test_core(const char *arch, ut64 bits, ut64 size) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	char uri[32];
	rz_strf(uri, "malloc://0x%" PFMT64x, size);
	rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	rz_core_bin_load(core, NULL, 0);
	return core;
}

static bool test_swift_inline_small_string_x86_64(void) {
	// x86-64 movabs rax, "Swift5!\0"; xorps xmm0, xmm0; movabs rdx, 0xE700000000000000; ret
	// xorps xmm0, xmm0 must not alias or clobber tracked rax slot 0
	ut8 code[32];
	size_t p = 0;
	code[p++] = 0x48;
	code[p++] = 0xb8;
	memcpy(code + p, "Swift5!\0", 8);
	p += 8;
	code[p++] = 0x0f;
	code[p++] = 0x57;
	code[p++] = 0xc0;
	code[p++] = 0x48;
	code[p++] = 0xba;
	rz_write_le64(code + p, 0xE700000000000000ULL);
	p += 8;
	code[p++] = 0xc3;

	RzCore *core = swift_test_core("x86", 64, 0x100);
	mu_assert_notnull(core, "rz_core_new");
	rz_io_write_at(core->io, 0, code, p);
	rz_core_cmd0(core, "af @ 0");

	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse small string from x86-64 code");
	mu_assert_eq(rz_pvector_len(strs), 1, "1 small string recovered");
	const RzCoreSwiftString *s = rz_pvector_at(strs, 0);
	mu_assert_true(s->is_small, "marked is_small");
	mu_assert_streq(s->value, "Swift5!", "decoded small string matches");
	rz_pvector_free(strs);
	rz_core_free(core);
	mu_end;
}

static bool test_swift_inline_small_string_nearest_x86_64(void) {
	// Earlier rax ("OldVal!\0") vs nearer rdi ("NewVal!\0"); high word in rsi must pair with rdi.
	ut8 code[32];
	size_t p = 0;
	code[p++] = 0x48;
	code[p++] = 0xb8;
	memcpy(code + p, "OldVal!\0", 8);
	p += 8;
	code[p++] = 0x48;
	code[p++] = 0xbf;
	memcpy(code + p, "NewVal!\0", 8);
	p += 8;
	code[p++] = 0x48;
	code[p++] = 0xbe;
	rz_write_le64(code + p, 0xE700000000000000ULL);
	p += 8;
	code[p++] = 0xc3;

	RzCore *core = swift_test_core("x86", 64, 0x100);
	mu_assert_notnull(core, "rz_core_new");
	rz_io_write_at(core->io, 0, code, p);
	rz_core_cmd0(core, "af @ 0");

	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse nearest small string");
	mu_assert_eq(rz_pvector_len(strs), 1, "1 small string recovered");
	mu_assert_streq(((const RzCoreSwiftString *)rz_pvector_at(strs, 0))->value, "NewVal!", "picked nearest low word");
	rz_pvector_free(strs);
	rz_core_free(core);
	mu_end;
}

static bool test_swift_inline_small_string_reverse_x86_64(void) {
	// High word loaded first (r8), then low word (r9) ("RevStr!\0").
	ut8 code[32];
	size_t p = 0;
	code[p++] = 0x49;
	code[p++] = 0xb8;
	rz_write_le64(code + p, 0xE700000000000000ULL);
	p += 8;
	code[p++] = 0x49;
	code[p++] = 0xb9;
	memcpy(code + p, "RevStr!\0", 8);
	p += 8;
	code[p++] = 0xc3;

	RzCore *core = swift_test_core("x86", 64, 0x100);
	mu_assert_notnull(core, "rz_core_new");
	rz_io_write_at(core->io, 0, code, p);
	rz_core_cmd0(core, "af @ 0");

	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse reverse-order small string");
	mu_assert_eq(rz_pvector_len(strs), 1, "1 small string recovered");
	mu_assert_streq(((const RzCoreSwiftString *)rz_pvector_at(strs, 0))->value, "RevStr!", "matched high-word-first pair");
	rz_pvector_free(strs);
	rz_core_free(core);
	mu_end;
}

static bool test_swift_arm64_movz_movk_and_adrp_add(void) {
	// ARM64:
	//   movz x1, #0xbeef            (stale low bits; must be cleared by movz below)
	//   movz x0, #0x6669, lsl #16   (fresh shifted movz)
	//   movk x0, #0x7753            (movk shift 0 must preserve upper bits)
	//   movk x0, #0x3574, lsl #32
	//   movk x0, #0x0021, lsl #48   -> "Swift5!\0"
	//   movz xzr, #0x1234           (must not clobber x0)
	//   movz x1, #0xe700, lsl #48   -> 0xE700000000000000 (clears 0xbeef)
	//   adrp x8, 0x1000
	//   add  x0, x8, #0x20          (xd != xn)
	//   movz x1, #11
	//   bl   0x100
	//   ret
	const ut32 insns[] = {
		0xd2800000U | (0xbeefU << 5) | 1U,
		0xd2a00000U | (0x6669U << 5) | 0U,
		0xf2800000U | (0x7753U << 5) | 0U,
		0xf2c00000U | (0x3574U << 5) | 0U,
		0xf2e00000U | (0x0021U << 5) | 0U,
		0xd2800000U | (0x1234U << 5) | 31U,
		0xd2e00000U | (0xe700U << 5) | 1U,
		0xb0000008U,
		0x91008100U,
		0xd2800161U,
		0x94000036U, // pc=0x28 -> target=0x100 ((0x100 - 0x28) / 4 = 0x36)
		0xd65f03c0U,
	};
	ut8 code[sizeof(insns)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(insns); i++) {
		rz_write_le32(code + i * 4, insns[i]);
	}

	RzCore *core = swift_test_core("arm", 64, 0x2000);
	mu_assert_notnull(core, "rz_core_new");
	rz_io_write_at(core->io, 0, code, sizeof(code));
	ut8 ret_insn[4];
	rz_write_le32(ret_insn, 0xd65f03c0U);
	rz_io_write_at(core->io, 0x100, ret_insn, sizeof(ret_insn));
	rz_io_write_at(core->io, 0x1020, (const ut8 *)"Hello World", 11);
	rz_flag_set(core->flags, "sym.sSS21_builtinStringLiteral", 0x100, 4);
	rz_core_cmd0(core, "af @ 0");

	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "parse arm64 swift strings");
	mu_assert_eq(rz_pvector_len(strs), 2, "recovered both small and literal strings");
	const RzCoreSwiftString *s0 = rz_pvector_at(strs, 0);
	const RzCoreSwiftString *s1 = rz_pvector_at(strs, 1);
	mu_assert_true(s0->is_small, "first is small");
	mu_assert_streq(s0->value, "Swift5!", "arm64 movz/movk small string");
	mu_assert_false(s1->is_small, "second is literal");
	mu_assert_eq(s1->str_addr, 0x1020, "arm64 adrp+add resolved address");
	mu_assert_streq(s1->value, "Hello World", "arm64 adrp+add literal string");
	rz_pvector_free(strs);
	rz_core_free(core);
	mu_end;
}

static bool test_swift_scanner_arch_bits_gate(void) {
	RzCore *core = swift_test_core("x86", 32, 0x100);
	mu_assert_notnull(core, "rz_core_new");
	ut8 nop = 0x90;
	rz_io_write_at(core->io, 0, &nop, 1);
	rz_core_cmd0(core, "af @ 0");
	RzPVector *strs = rz_core_analysis_parse_swift_strings(core);
	mu_assert_notnull(strs, "x86-32 returns empty vector");
	mu_assert_eq(rz_pvector_len(strs), 0, "x86-32 emits 0 strings");
	rz_pvector_free(strs);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_swift_decode_small_string);
	mu_run_test(test_swift_inline_small_string_x86_64);
	mu_run_test(test_swift_inline_small_string_nearest_x86_64);
	mu_run_test(test_swift_inline_small_string_reverse_x86_64);
	mu_run_test(test_swift_arm64_movz_movk_and_adrp_add);
	mu_run_test(test_swift_scanner_arch_bits_gate);
	return tests_passed != tests_run;
}

mu_main(all_tests)
