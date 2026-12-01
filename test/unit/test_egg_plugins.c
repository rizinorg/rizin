// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_core.h>
#include <rz_egg.h>
#include "minunit.h"

static bool test_egg_shellcode_variants_and_leaks(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Linux x86-32 exec shellcode
	mu_assert_true(rz_egg_setup(egg, "x86", 32, 0, "linux"), "setup linux x86-32");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-32 exec");
	mu_assert_true(rz_egg_assemble(egg), "assemble linux x86-32 exec");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 24, "linux x86-32 exec size");

	// Linux x86-64 exec with suid (ignored on linux, must not leak) and custom cmd
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup linux x86-64");
	rz_egg_option_set(egg, "suid", "true");
	rz_egg_option_set(egg, "cmd", "/bin/id");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-64 exec custom cmd");
	mu_assert_true(rz_egg_assemble(egg), "assemble linux x86-64 exec custom cmd");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), 27, "linux x86-64 exec size");
	ut8 neg_cmd[8] = { 0 };
	mu_assert_eq(rz_buf_read_at(rz_egg_get_bin(egg), 4, neg_cmd, sizeof(neg_cmd)), 8, "read negated cmd");
	const ut8 expected_neg_cmd[8] = { 0xd1, 0x9d, 0x96, 0x91, 0xd0, 0x96, 0x9b, 0xff };
	mu_assert_memeq(neg_cmd, expected_neg_cmd, sizeof(expected_neg_cmd), "negated /bin/id immediate has no trailing NUL");

	// Linux x86-64 exec with overly long cmd falls back cleanly
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "suid", "false");
	rz_egg_option_set(egg, "cmd", "/usr/bin/too_long_cmd");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux x86-64 exec long cmd fallback");

	// Linux ARM 32 & Thumb 16
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "cmd", "");
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup linux arm-32");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux arm-32 exec");
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 16, 0, "linux"), "setup linux arm-16");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux arm-16 exec");

	// Darwin x86-64 with suid=true and custom cmd
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "darwin"), "setup darwin x86-64");
	rz_egg_option_set(egg, "suid", "true");
	rz_egg_option_set(egg, "cmd", "/bin/id");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "darwin x86-64 suid exec");

	// Unsupported OS and unsupported arch/bits must fail cleanly (return false)
	rz_egg_reset(egg);
	rz_egg_option_set(egg, "suid", "false");
	rz_egg_option_set(egg, "cmd", "");
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "freebsd"), "setup freebsd x86-64");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "freebsd exec unsupported");

	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "mips", 32, 0, "linux"), "setup linux mips-32");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "linux mips-32 exec unsupported");

	rz_egg_free(egg);
	mu_end;
}

static bool verify_x86_xor_decode_in_esil(int bits, const ut8 *raw_payload, size_t payload_len, const char *key_str) {
	const ut64 code_addr = 0x1000;
	const ut8 guard_byte = 0xaa;
	RzEgg *egg = rz_egg_new();
	if (!egg || !rz_egg_setup(egg, "x86", bits, 0, "linux")) {
		rz_egg_free(egg);
		return false;
	}
	bool ok = false;
	RzCore *core = NULL;
	if (!rz_egg_raw(egg, raw_payload, (int)payload_len) || !rz_egg_assemble(egg)) {
		goto beach;
	}
	rz_egg_option_set(egg, "key", key_str);
	if (!rz_egg_encode(egg, "xor")) {
		goto beach;
	}
	ut64 enc_sz = 0;
	const ut8 *enc = rz_buf_data(rz_egg_get_bin(egg), &enc_sz);
	size_t hdr_len = payload_len <= 0x7f ? 24 : 25;
	if (!enc || enc_sz != hdr_len + payload_len) {
		goto beach;
	}
	for (ut64 i = 0; i < enc_sz; i++) {
		if (enc[i] == 0x00) {
			goto beach;
		}
	}

	core = rz_core_new();
	if (!core || !rz_io_open_at(core->io, "malloc://0x8000", RZ_PERM_RWX, 0644, 0, NULL)) {
		goto beach;
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", bits);
	if (!rz_io_write_at(core->io, code_addr, enc, (int)enc_sz) ||
		!rz_io_write_at(core->io, code_addr + enc_sz, &guard_byte, 1)) {
		goto beach;
	}
	rz_core_cmd0(core, "aei; aeim; s 0x1000; aeip");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	const char *pc_name = bits == 64 ? "rip" : "eip";
	ut64 target_pc = code_addr + hdr_len;
	size_t max_steps = 32 + payload_len * 8;
	bool reached = false;
	for (size_t step = 0; step < max_steps; step++) {
		if (rz_reg_getv(reg, pc_name) == target_pc) {
			reached = true;
			break;
		}
		rz_core_esil_step(core, UT64_MAX, NULL, NULL, false);
	}
	if (!reached) {
		goto beach;
	}
	ut8 *decoded = malloc(payload_len + 1);
	if (!decoded) {
		goto beach;
	}
	int nread = rz_io_nread_at(core->io, target_pc, decoded, (int)(payload_len + 1));
	ok = nread == (int)(payload_len + 1) && memcmp(decoded, raw_payload, payload_len) == 0 &&
		decoded[payload_len] == guard_byte;
	free(decoded);

beach:
	rz_core_free(core);
	rz_egg_free(egg);
	return ok;
}

static bool test_egg_xor_encoder_validation(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	const ut8 payload[] = { 0x90, 0xc3 };

	// Wrapped key > 0xff (0x122 -> 0x22) succeeds on x86
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup x86-64");
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw");
	mu_assert_true(rz_egg_assemble(egg), "assemble");
	rz_egg_option_set(egg, "key", "0x122");
	mu_assert_true(rz_egg_encode(egg, "xor"), "wrapped key 0x122 succeeds");
	ut64 sz = 0;
	const ut8 *enc = rz_buf_data(rz_egg_get_bin(egg), &sz);
	mu_assert_eq(sz, 26, "encoded length");
	mu_assert_eq(enc[sz - 2], 0x90 ^ 0x22, "first payload byte xored");
	mu_assert_eq(enc[sz - 1], 0xc3 ^ 0x22, "second payload byte xored");

	// Execute polyglot x86-32 and x86-64 XOR decoder stubs in ESIL for <= 127B and > 127B payloads
	const ut8 short_sc[] = { 0x31, 0xc0, 0x90, 0xc3 };
	mu_assert_true(verify_x86_xor_decode_in_esil(32, short_sc, sizeof(short_sc), "0x55"),
		"x86-32 xor stub decodes 4B payload without clobbering trailing byte");
	mu_assert_true(verify_x86_xor_decode_in_esil(64, short_sc, sizeof(short_sc), "0x55"),
		"x86-64 xor stub decodes 4B payload without clobbering trailing byte");

	ut8 long_sc[132];
	for (size_t i = 0; i < sizeof(long_sc) - 1; i++) {
		long_sc[i] = (ut8)(0x41 + (i % 26));
	}
	long_sc[sizeof(long_sc) - 1] = 0xc3;
	mu_assert_true(verify_x86_xor_decode_in_esil(32, long_sc, sizeof(long_sc), "0x33"),
		"x86-32 xor stub decodes >127B payload without imm8 sign-extension");
	mu_assert_true(verify_x86_xor_decode_in_esil(64, long_sc, sizeof(long_sc), "0x33"),
		"x86-64 xor stub decodes >127B payload without imm8 sign-extension");

	// Wrapped key == 0 (0x100 -> 0) fails cleanly
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw");
	mu_assert_true(rz_egg_assemble(egg), "assemble");
	rz_egg_option_set(egg, "key", "0x100");
	mu_assert_false(rz_egg_encode(egg, "xor"), "key 0x100 wraps to 0 and fails");

	// Non-x86 arch must fail instead of wiping egg->bin to empty
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "linux"), "setup arm-32");
	mu_assert_true(rz_egg_raw(egg, payload, sizeof(payload)), "raw arm");
	mu_assert_true(rz_egg_assemble(egg), "assemble arm");
	rz_egg_option_set(egg, "key", "0x22");
	mu_assert_false(rz_egg_encode(egg, "xor"), "xor on arm fails");
	mu_assert_eq(rz_buf_size(rz_egg_get_bin(egg)), sizeof(payload), "egg->bin preserved on failure");

	rz_egg_free(egg);
	mu_end;
}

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
		if (ret != 4 || !mnem || !*mnem || !strcmp(mnem, "invalid")) {
			ok = false;
			rz_asm_op_fini(&op);
			break;
		}
		rz_asm_op_fini(&op);
	}
	rz_asm_free(a);
	return ok;
}

static bool test_egg_arm64_exec_shellcodes(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");

	// Linux ARM64 exec shellcode
	mu_assert_true(rz_egg_setup(egg, "arm", 64, 0, "linux"), "setup linux arm64");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "linux arm64 exec");
	mu_assert_true(rz_egg_assemble(egg), "assemble linux arm64 exec");
	ut64 sz = 0;
	const ut8 *bytes = rz_buf_data(rz_egg_get_bin(egg), &sz);
	mu_assert_eq(sz, 44, "linux arm64 exec size is 44 bytes");
	mu_assert_true(verify_all_arm64_instructions_valid(bytes, sz), "all linux arm64 exec ops valid");
	// Final two instructions: mov x8, 221 (a8 1b 80 d2); svc 0 (01 00 00 d4)
	static const ut8 linux_tail[8] = { 0xa8, 0x1b, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4 };
	mu_assert_memeq(bytes + sz - 8, linux_tail, 8, "linux arm64 exec tail");

	// Darwin ARM64 exec shellcode
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 64, 0, "darwin"), "setup darwin arm64");
	mu_assert_true(rz_egg_shellcode(egg, "exec"), "darwin arm64 exec");
	mu_assert_true(rz_egg_assemble(egg), "assemble darwin arm64 exec");
	bytes = rz_buf_data(rz_egg_get_bin(egg), &sz);
	mu_assert_eq(sz, 44, "darwin arm64 exec size is 44 bytes");
	mu_assert_true(verify_all_arm64_instructions_valid(bytes, sz), "all darwin arm64 exec ops valid");
	// Final two instructions: mov x16, 59 (70 07 80 d2); svc 0x80 (01 10 00 d4)
	static const ut8 darwin_tail[8] = { 0x70, 0x07, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4 };
	mu_assert_memeq(bytes + sz - 8, darwin_tail, 8, "darwin arm64 exec tail");

	// Darwin ARM 32-bit exec is unsupported
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_setup(egg, "arm", 32, 0, "darwin"), "setup darwin arm32");
	mu_assert_false(rz_egg_shellcode(egg, "exec"), "darwin arm32 exec unsupported");

	rz_egg_free(egg);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_egg_shellcode_variants_and_leaks);
	mu_run_test(test_egg_arm64_exec_shellcodes);
	mu_run_test(test_egg_xor_encoder_validation);
	return tests_passed != tests_run;
}

mu_main(all_tests)
