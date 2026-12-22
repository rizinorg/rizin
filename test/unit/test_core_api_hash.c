// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_util/rz_file.h>
#include <rz_util/rz_str.h>
#include "minunit.h"
#include "test_config.h"

#define HASH_ROR13_LOADLIBRARYA        0xec0e4e8eU
#define HASH_ROR13_GETPROCADDRESS      0x7c0dfcaaU
#define HASH_ROR13_VIRTUALALLOC        0x91afca54U
#define HASH_ROR13_WINEXEC             0x0e8afe98U
#define HASH_ROR13_WSASTARTUP          0x3bfcedcbU
#define HASH_MSF_LOADLIBRARYA          0x0726774cU
#define HASH_MSF_GETPROCADDRESS        0x7802f749U
#define HASH_MSF_VIRTUALALLOC          0xe553a458U
#define HASH_MSF_WINEXEC               0x876f8b31U
#define HASH_FNV1A_LOADLIBRARYA        0x53b2070fU
#define HASH_CRC32_LOADLIBRARYA        0x3fc1bd8dU
#define HASH_DJB2_LO32_LOADLIBRARYA    0x4f30c25dU
#define HASH_ROR13_LOADLIBRARYA_LOW    0xec4e52aeU
#define HASH_ROR13_K32_PREFIXED        0x0bd6470aU
#define HASH_ROR13_MYCUSTOMAPI         0x6256d797U
#define HASH_XOR_KEY_TEST              0x1337beefU
#define HASH_UNMATCHED_TEST            0xdeadbeefU
#define HASH_SEED_TEST                 0x12345678U
#define HASH_MURMUR3_LOADLIBRARYA_ZERO 0x808f342fU
#define HASH_MURMUR3_LOADLIBRARYA_SEED 0x6f87a69aU
#define HASH_FNV1A_MESSAGEBOXA         0x23a979e4U
#define HASH_FNV1A_WINHTTPOPEN         0xaebc83a5U
#define HASH_FNV1A_NTALLOCATEVM        0xca67b978U
#define HASH_FNV1A_INTERNETOPENA       0xe23b96e7U
#define HASH_FNV1A_REGOPENKEYEXA       0x0df6a51cU
#define HASH_FNV1A_PATHCCHCOMBINE      0x139fc815U
#define HASH_FNV1A_OPENPRINTERA        0x9b9b3d96U
#define HASH_FNV1A_COCREATEINSTANCE    0xa1f07e4cU
#define HASH_ROR13_SMALL_OPERATOR      0x0000002aU

#define SCAN_ADDR_PUSH_LOADLIBRARYA  0x00ULL
#define SCAN_ADDR_MOV_GETPROCADDRESS 0x05ULL
#define SCAN_ADDR_CMP_VIRTUALALLOC   0x0aULL
#define SCAN_ADDR_PUSH_WINEXEC       0x0fULL
#define SCAN_ADDR_SEEDED_MOV         0x02ULL
#define SCAN_EXPECTED_MATCH_COUNT    4
#define SCAN_FIRST_INSN_SIZE         5
#define SCAN_ALLOC_URI               "malloc://64"
#define SCAN_ARCH_BITS_32            32
#define SCAN_ARCH_BITS_64            64
#define SCAN_FCN_ANALYSIS_DEPTH      1

static bool has_match(const RzPVector /*<RzCoreApiHashMatch *>*/ *matches,
	ut64 addr, const char *algo, const char *dll, const char *name) {
	void **it;
	rz_pvector_foreach (matches, it) {
		const RzCoreApiHashMatch *m = *it;
		if (m->addr == addr && RZ_STR_EQ(m->algo, algo) &&
			RZ_STR_EQ(m->dll, dll) && RZ_STR_EQ(m->name, name)) {
			return true;
		}
	}
	return false;
}

static bool test_api_hash_lookup_known_win32(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	RzCoreApiHashOptions opts = {
		.algo = "ror13",
		.dll_filter = "kernel32",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};

	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "ror13 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected kernel32.dll!LoadLibraryA for ror13");
	rz_pvector_free(matches);

	/* Metasploit ror13_msf */
	opts.algo = "ror13_msf";
	matches = rz_core_api_hash_lookup(core, HASH_MSF_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "ror13_msf LoadLibraryA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13_msf", "kernel32.dll", "LoadLibraryA"),
		"expected kernel32.dll!LoadLibraryA for ror13_msf");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_MSF_VIRTUALALLOC, &opts);
	mu_assert_notnull(matches, "ror13_msf VirtualAlloc lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13_msf", "kernel32.dll", "VirtualAlloc"),
		"expected kernel32.dll!VirtualAlloc for ror13_msf");
	rz_pvector_free(matches);

	/* fnv1a, crc32, djb2 */
	opts.algo = "fnv1a";
	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "fnv1a lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "kernel32.dll", "LoadLibraryA"),
		"expected kernel32.dll!LoadLibraryA for fnv1a");
	rz_pvector_free(matches);

	opts.algo = "crc32";
	matches = rz_core_api_hash_lookup(core, HASH_CRC32_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "crc32 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "crc32", "kernel32.dll", "LoadLibraryA"),
		"expected kernel32.dll!LoadLibraryA for crc32");
	rz_pvector_free(matches);

	opts.algo = "djb2";
	matches = rz_core_api_hash_lookup(core, HASH_DJB2_LO32_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "djb2 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "djb2", "kernel32.dll", "LoadLibraryA"),
		"expected kernel32.dll!LoadLibraryA for djb2");
	rz_pvector_free(matches);

	/* "all" algorithms with kernel32.dll filter (with .dll extension) */
	opts.algo = "all";
	opts.dll_filter = "KERNEL32.DLL";
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_GETPROCADDRESS, &opts);
	mu_assert_notnull(matches, "all algo lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "GetProcAddress"),
		"expected GetProcAddress under all algorithms");
	rz_pvector_free(matches);

	/* XOR key support */
	opts.algo = "ror13";
	opts.dll_filter = "kernel32";
	opts.xor_key = HASH_XOR_KEY_TEST;
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA ^ HASH_XOR_KEY_TEST, &opts);
	mu_assert_notnull(matches, "xor_key lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected LoadLibraryA with xor_key");
	rz_pvector_free(matches);
	opts.xor_key = 0;

	/* Lowercase & dll!export variants */
	opts.lowercase = true;
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA_LOW, &opts);
	mu_assert_notnull(matches, "lowercase lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected LoadLibraryA via lowercase variant");
	rz_pvector_free(matches);
	opts.lowercase = false;

	opts.include_dll_prefix = true;
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_K32_PREFIXED, &opts);
	mu_assert_notnull(matches, "dll!export lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected LoadLibraryA via dll!export variant");
	rz_pvector_free(matches);
	opts.include_dll_prefix = false;

	/* Little-endian 32-bit plugins (xxhash32, adler32) and dynamic fallback (fletcher32, crc32bzip2) */
	const char *extra_algos[] = { "xxhash32", "adler32", "fletcher32", "crc32bzip2" };
	const bool is_le[] = { true, true, true, false };
	const char *probe = "LoadLibraryA";
	for (size_t i = 0; i < RZ_ARRAY_SIZE(extra_algos); i++) {
		RzHashSize dsz = 0;
		ut8 *dgst = rz_hash_cfg_calculate_small_block(core->hash, extra_algos[i],
			(const ut8 *)probe, strlen(probe), &dsz);
		mu_assert_notnull(dgst, "small_block failed for extra algo");
		mu_assert_eq(dsz, sizeof(ut32), "expected 32-bit digest");
		ut32 expected = is_le[i] ? rz_read_le32(dgst) : rz_read_be32(dgst);
		free(dgst);

		opts.algo = extra_algos[i];
		matches = rz_core_api_hash_lookup(core, expected, &opts);
		mu_assert_notnull(matches, "extra algo lookup failed");
		mu_assert_true(has_match(matches, UT64_MAX, extra_algos[i], "kernel32.dll", "LoadLibraryA"),
			"expected LoadLibraryA for extra algo");
		rz_pvector_free(matches);
	}

	/* Dynamic 64-bit fallback (crc64 low 32 bits) */
	{
		RzHashSize dsz64 = 0;
		ut8 *dgst64 = rz_hash_cfg_calculate_small_block(core->hash, "crc64",
			(const ut8 *)probe, strlen(probe), &dsz64);
		mu_assert_notnull(dgst64, "small_block failed for crc64");
		mu_assert_eq(dsz64, sizeof(ut64), "expected 64-bit digest");
		ut32 expected64 = (ut32)rz_read_be64(dgst64);
		free(dgst64);

		opts.algo = "crc64";
		matches = rz_core_api_hash_lookup(core, expected64, &opts);
		mu_assert_notnull(matches, "crc64 fallback lookup failed");
		mu_assert_true(has_match(matches, UT64_MAX, "crc64", "kernel32.dll", "LoadLibraryA"),
			"expected LoadLibraryA for crc64 fallback");
		rz_pvector_free(matches);
	}

	/* Unmatched hash returns empty vector */
	opts.algo = "ror13";
	matches = rz_core_api_hash_lookup(core, HASH_UNMATCHED_TEST, &opts);
	mu_assert_notnull(matches, "unmatched lookup should return empty vector");
	mu_assert_eq(rz_pvector_len(matches), 0, "expected 0 matches for unmatched hash");
	rz_pvector_free(matches);

	/* Error cases: unknown algo, unsupported digest size (sha256), missing DLL dir */
	opts.algo = "nonexistent_hash_algo";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA, &opts),
		"unknown algo must return NULL");

	opts.algo = "sha256";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA, &opts),
		"sha256 must return NULL");

	RzCoreApiHashOptions missing_opts = {
		.algo = "ror13",
		.dll_dir = "/nonexistent/rizin/dll/sdb/dir",
	};
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA, &missing_opts);
	mu_assert_notnull(matches, "missing dll_dir must degrade gracefully");
	mu_assert_eq(rz_pvector_len(matches), 0, "missing dll_dir should yield 0 matches");
	rz_pvector_free(matches);

	rz_core_free(core);
	mu_end;
}

static bool test_api_hash_wordlist_and_db_index(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	char *wl_path = NULL;
	int fd = rz_file_mkstemp("rz_api_hash_wl", &wl_path);
	mu_assert_neq(fd, -1, "rz_file_mkstemp failed");
	close(fd);
	const char *wl_data = "# comment\n\nMyCustomApi\n!LeadingBangApi\ncustomdll.dll!MyCustomApi\ncustomdll.dll!MyCustomApi\n";
	mu_assert_true(rz_file_dump(wl_path, (const ut8 *)wl_data, (int)strlen(wl_data), false), "rz_file_dump failed");

	RzCoreApiHashOptions opts = {
		.algo = "ror13",
		.dll_filter = NULL,
		.dll_dir = TEST_BUILD_DLL_DIR,
		.wordlist_path = wl_path,
	};

	/* Build O(1) indexed DB */
	RzCoreApiHashDb *db = rz_core_api_hash_db_new(core, &opts);
	mu_assert_notnull(db, "rz_core_api_hash_db_new failed");

	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_core_api_hash_db_lookup(db, HASH_ROR13_LOADLIBRARYA);
	mu_assert_notnull(matches, "db lookup LoadLibraryA failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected LoadLibraryA from indexed DB");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_db_lookup(db, HASH_ROR13_MYCUSTOMAPI);
	mu_assert_notnull(matches, "db lookup MyCustomApi failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "custom", "MyCustomApi"),
		"expected custom!MyCustomApi from wordlist");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "customdll.dll", "MyCustomApi"),
		"expected customdll.dll!MyCustomApi from wordlist");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_db_lookup(db, HASH_UNMATCHED_TEST);
	mu_assert_notnull(matches, "db lookup unmatched failed");
	mu_assert_eq(rz_pvector_len(matches), 0, "expected 0 matches for unmatched hash in DB");
	rz_pvector_free(matches);

	rz_core_api_hash_db_free(db);
	rz_core_api_hash_db_free(NULL);
	rz_core_api_hash_match_free(NULL);
	rz_file_rm(wl_path);
	free(wl_path);

	/* Missing wordlist logs error and still degrades gracefully */
	RzCoreApiHashOptions missing_wl_opts = {
		.algo = "ror13",
		.dll_dir = "/nonexistent/rizin/dll/sdb/dir",
		.wordlist_path = "/nonexistent/rizin/wordlist.txt",
	};
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_MYCUSTOMAPI, &missing_wl_opts);
	mu_assert_notnull(matches, "missing wordlist lookup should degrade gracefully");
	mu_assert_eq(rz_pvector_len(matches), 0, "expected 0 matches for missing wordlist");
	rz_pvector_free(matches);

	/* NULL options defaults safely */
	matches = rz_core_api_hash_lookup(core, HASH_UNMATCHED_TEST, NULL);
	mu_assert_notnull(matches, "NULL options lookup must succeed");
	rz_pvector_free(matches);

	/* Invalid algo on db_new */
	RzCoreApiHashOptions bad_opts = {
		.algo = "unknown_algo",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};
	mu_assert_null(rz_core_api_hash_db_new(core, &bad_opts), "bad algo db_new must return NULL");

	rz_core_free(core);
	mu_end;
}

static bool test_api_hash_scan_and_annotate(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	RzCoreFile *fh = rz_core_file_open(core, SCAN_ALLOC_URI, RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "rz_core_file_open failed");
	rz_core_bin_load(core, SCAN_ALLOC_URI, 0);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", SCAN_ARCH_BITS_32);

	/*
	 * 0x00: 68 8e 4e 0e ec  push 0xec0e4e8e  (ror13 LoadLibraryA)
	 * 0x05: b8 aa fc 0d 7c  mov eax, 0x7c0dfcaa (ror13 GetProcAddress)
	 * 0x0a: 3d 54 ca af 91  cmp eax, 0x91afca54 (ror13 VirtualAlloc)
	 * 0x0f: 68 98 fe 8a 0e  push 0x0e8afe98  (ror13 WinExec)
	 * 0x14: c3              ret
	 */
	const ut8 code[] = {
		0x68,
		0x8e,
		0x4e,
		0x0e,
		0xec,
		0xb8,
		0xaa,
		0xfc,
		0x0d,
		0x7c,
		0x3d,
		0x54,
		0xca,
		0xaf,
		0x91,
		0x68,
		0x98,
		0xfe,
		0x8a,
		0x0e,
		0xc3,
	};
	mu_assert_true(rz_io_write_at(core->io, 0, code, sizeof(code)), "rz_io_write_at failed");

	RzCoreApiHashOptions opts = {
		.algo = "ror13",
		.dll_filter = "kernel32",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};

	/* Range scan */
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_core_api_hash_scan_range(core, 0, sizeof(code), &opts);
	mu_assert_notnull(matches, "scan_range failed");
	mu_assert_eq(rz_pvector_len(matches), SCAN_EXPECTED_MATCH_COUNT, "expected 4 API hash matches in range");
	mu_assert_true(has_match(matches, SCAN_ADDR_PUSH_LOADLIBRARYA, "ror13", "kernel32.dll", "LoadLibraryA"),
		"missing LoadLibraryA at 0x00");
	mu_assert_true(has_match(matches, SCAN_ADDR_MOV_GETPROCADDRESS, "ror13", "kernel32.dll", "GetProcAddress"),
		"missing GetProcAddress at 0x05");
	mu_assert_true(has_match(matches, SCAN_ADDR_CMP_VIRTUALALLOC, "ror13", "kernel32.dll", "VirtualAlloc"),
		"missing VirtualAlloc at 0x0a");
	mu_assert_true(has_match(matches, SCAN_ADDR_PUSH_WINEXEC, "ror13", "kernel32.dll", "WinExec"),
		"missing WinExec at 0x0f");
	rz_pvector_free(matches);

	/* Function scan */
	rz_core_analysis_fcn(core, 0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, SCAN_FCN_ANALYSIS_DEPTH);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0);
	mu_assert_notnull(fcn, "function analysis at 0x00 failed");

	matches = rz_core_api_hash_scan_function(core, fcn, &opts);
	mu_assert_notnull(matches, "scan_function failed");
	mu_assert_eq(rz_pvector_len(matches), SCAN_EXPECTED_MATCH_COUNT, "expected 4 API hash matches in function");

	/* Annotate call-sites with existing comment merge + idempotency */
	rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, SCAN_ADDR_PUSH_LOADLIBRARYA, "user note");
	size_t n_annotated = rz_core_api_hash_annotate(core, matches);
	mu_assert_eq(n_annotated, SCAN_EXPECTED_MATCH_COUNT, "expected 4 annotated addresses");

	const char *c0 = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, SCAN_ADDR_PUSH_LOADLIBRARYA);
	mu_assert_notnull(c0, "comment at 0x00 missing");
	mu_assert_streq(c0, "user note; kernel32.dll!LoadLibraryA (ror13)", "unexpected merged comment at 0x00");

	const char *c1 = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, SCAN_ADDR_MOV_GETPROCADDRESS);
	mu_assert_notnull(c1, "comment at 0x05 missing");
	mu_assert_streq(c1, "kernel32.dll!GetProcAddress (ror13)", "unexpected comment at 0x05");

	/* Re-annotating must be idempotent */
	size_t n_again = rz_core_api_hash_annotate(core, matches);
	mu_assert_eq(n_again, 0, "re-annotation must not duplicate comments");

	/* Exercise all print helpers (STANDARD, TABLE, JSON, QUIET, commands, algos) */
	const RzOutputMode modes[] = {
		RZ_OUTPUT_MODE_STANDARD,
		RZ_OUTPUT_MODE_TABLE,
		RZ_OUTPUT_MODE_JSON,
		RZ_OUTPUT_MODE_QUIET,
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		RzCmdStateOutput state;
		rz_cmd_state_output_init(&state, modes[i], core);
		mu_assert_eq(rz_core_api_hash_matches_print(core, matches, true, &state),
			RZ_CMD_STATUS_OK, "matches_print(addr=true) failed");
		rz_cmd_state_output_print(&state, core->cons);
		rz_cmd_state_output_fini(&state);

		rz_cmd_state_output_init(&state, modes[i], core);
		mu_assert_eq(rz_core_api_hash_matches_print(core, matches, false, &state),
			RZ_CMD_STATUS_OK, "matches_print(addr=false) failed");
		rz_cmd_state_output_print(&state, core->cons);
		rz_cmd_state_output_fini(&state);

		rz_cmd_state_output_init(&state, modes[i], core);
		mu_assert_eq(rz_core_api_hash_algos_print(core, &state),
			RZ_CMD_STATUS_OK, "algos_print failed");
		rz_cmd_state_output_print(&state, core->cons);
		rz_cmd_state_output_fini(&state);
	}
	rz_core_api_hash_commands_print(core, matches);
	rz_pvector_free(matches);

	/* 64-bit sign-extended push imm32 + non-32-bit movabs + push 0 + multi-DLL WSAStartup grouping */
	rz_config_set_integer(core->config, "asm.bits", SCAN_ARCH_BITS_64);
	const ut8 code64[] = {
		0x68,
		0x8e,
		0x4e,
		0x0e,
		0xec, /* push 0xffffffffec0e4e8e (LoadLibraryA) */
		0x68,
		0xcb,
		0xed,
		0xfc,
		0x3b, /* push 0x3bfcedcb (WSAStartup: ws2_32 + wsock32) */
		0x6a,
		0x00, /* push 0 (ignored) */
		0xb8,
		0xff,
		0xff,
		0xff,
		0xff, /* mov eax, 0xffffffff (ignored) */
		0x48,
		0xb8,
		0x88,
		0x77,
		0x66,
		0x55,
		0x44,
		0x33,
		0x22,
		0x11, /* movabs rax, imm64 (ignored) */
		0xff,
		0xff, /* invalid opcode (exercises fallback step) */
		0x90, /* nop */
	};
	mu_assert_true(rz_io_write_at(core->io, 0, code64, sizeof(code64)), "write code64 failed");
	RzCoreApiHashOptions all_dll_opts = {
		.algo = "ror13",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};
	matches = rz_core_api_hash_scan_range(core, 0, sizeof(code64), &all_dll_opts);
	mu_assert_notnull(matches, "64-bit scan_range failed");
	mu_assert_true(has_match(matches, SCAN_ADDR_PUSH_LOADLIBRARYA, "ror13", "kernel32.dll", "LoadLibraryA"),
		"expected LoadLibraryA for 64-bit sign-extended push imm32");
	mu_assert_true(has_match(matches, SCAN_FIRST_INSN_SIZE, "ror13", "ws2_32.dll", "WSAStartup"),
		"expected ws2_32.dll!WSAStartup");
	mu_assert_true(has_match(matches, SCAN_FIRST_INSN_SIZE, "ror13", "wsock32.dll", "WSAStartup"),
		"expected wsock32.dll!WSAStartup");
	/* Multi-DLL grouping at the same address in annotate & commands_print */
	rz_meta_del(core->analysis, RZ_META_TYPE_COMMENT, SCAN_FIRST_INSN_SIZE, 1);
	mu_assert_true(rz_core_api_hash_annotate(core, matches) >= 1, "expected multi-DLL annotation");
	const char *wsa_cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, SCAN_FIRST_INSN_SIZE);
	mu_assert_notnull(wsa_cmt, "WSAStartup comment missing");
	mu_assert_notnull(strstr(wsa_cmt, "ws2_32.dll!WSAStartup (ror13), wsock32.dll!WSAStartup (ror13)"),
		"expected grouped multi-DLL comment");
	rz_core_api_hash_commands_print(core, matches);
	rz_pvector_free(matches);

	/* Standalone lookup matches (addr == UT64_MAX) skipped safely by annotate & commands_print */
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "lookup failed");
	mu_assert_eq(rz_core_api_hash_annotate(core, matches), 0, "UT64_MAX lookup match must not annotate");
	rz_core_api_hash_commands_print(core, matches);
	rz_pvector_free(matches);

	/* Empty range and zero-immediate range */
	matches = rz_core_api_hash_scan_range(core, 0, 0, &opts);
	mu_assert_notnull(matches, "empty range scan failed");
	mu_assert_eq(rz_pvector_len(matches), 0, "empty range must return 0 matches");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_scan_range(core, sizeof(code64) - 1, 1, &opts);
	mu_assert_notnull(matches, "nop-only range scan failed");
	mu_assert_eq(rz_pvector_len(matches), 0, "nop-only range must return 0 matches");
	rz_pvector_free(matches);

	rz_core_free(core);
	mu_end;
}

static bool test_api_hash_seeded_murmur3_xxhash_and_types_sdb(void) {
	const ut8 *api_name = (const ut8 *)"LoadLibraryA";
	size_t api_len = strlen("LoadLibraryA");
	mu_assert_eq(rz_hash_murmur3_x86_32(api_name, api_len, 0), HASH_MURMUR3_LOADLIBRARYA_ZERO,
		"rz_hash_murmur3_x86_32 seed 0 mismatch");
	mu_assert_eq(rz_hash_murmur3_x86_32(api_name, api_len, HASH_SEED_TEST), HASH_MURMUR3_LOADLIBRARYA_SEED,
		"rz_hash_murmur3_x86_32 custom seed mismatch");
	ut32 xxh_zero = rz_hash_xxhash_seeded(api_name, api_len, 0);
	ut32 xxh_seeded = rz_hash_xxhash_seeded(api_name, api_len, HASH_SEED_TEST);
	mu_assert_eq(xxh_zero, rz_hash_xxhash(api_name, api_len), "xxhash seed 0 must match rz_hash_xxhash");
	mu_assert_neq(xxh_seeded, xxh_zero, "xxhash custom seed must differ from seed 0");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	/* Seeded murmur3 via "<algo>:<seed>" syntax and short "murmur3" alias */
	RzCoreApiHashOptions opts = {
		.algo = "murmur3:0x12345678",
		.dll_filter = "kernel32",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_core_api_hash_lookup(core, HASH_MURMUR3_LOADLIBRARYA_SEED, &opts);
	mu_assert_notnull(matches, "seeded murmur3 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "murmur3-x86-32:0x12345678", "kernel32.dll", "LoadLibraryA"),
		"expected seeded murmur3 LoadLibraryA");
	rz_pvector_free(matches);

	/* Seeded murmur3 via options.seed struct field */
	opts.algo = "murmur3-x86-32";
	opts.seed = HASH_SEED_TEST;
	matches = rz_core_api_hash_lookup(core, HASH_MURMUR3_LOADLIBRARYA_SEED, &opts);
	mu_assert_notnull(matches, "options.seed murmur3 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "murmur3-x86-32:0x12345678", "kernel32.dll", "LoadLibraryA"),
		"expected options.seed murmur3 LoadLibraryA");
	rz_pvector_free(matches);

	/* Seeded xxhash32 via "<algo>:<seed>" syntax */
	opts.algo = "xxhash32:0x12345678";
	opts.seed = 0;
	matches = rz_core_api_hash_lookup(core, xxh_seeded, &opts);
	mu_assert_notnull(matches, "seeded xxhash32 lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "xxhash32:0x12345678", "kernel32.dll", "LoadLibraryA"),
		"expected seeded xxhash32 LoadLibraryA");
	rz_pvector_free(matches);

	/* Error cases: invalid seed and unsupported seed on non-seeded algorithms */
	opts.algo = "murmur3:not_a_seed";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_MURMUR3_LOADLIBRARYA_SEED, &opts),
		"invalid seed must fail");
	opts.algo = "murmur3:";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_MURMUR3_LOADLIBRARYA_SEED, &opts),
		"empty seed must fail");
	opts.algo = "fnv1a:0x12345678";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_FNV1A_LOADLIBRARYA, &opts),
		"seed on unseeded algo must fail");
	opts.algo = "all:0x12345678";
	mu_assert_null(rz_core_api_hash_lookup(core, HASH_FNV1A_LOADLIBRARYA, &opts),
		"seed on all must fail");

	/* Windows types SDB loading (functions-windows.sdb fallback for DLLs absent from dll SDBs) */
	RzCoreApiHashOptions types_opts = {
		.algo = "fnv1a",
		.dll_dir = TEST_BUILD_DLL_DIR,
		.types_dir = TEST_BUILD_TYPES_DIR,
	};
	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_MESSAGEBOXA, &types_opts);
	mu_assert_notnull(matches, "types_dir MessageBoxA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "windows", "MessageBoxA"),
		"expected windows!MessageBoxA from functions-windows.sdb");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_WINHTTPOPEN, &types_opts);
	mu_assert_notnull(matches, "types_dir WinHttpOpen lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "windows", "WinHttpOpen"),
		"expected windows!WinHttpOpen from functions-windows.sdb");
	rz_pvector_free(matches);

	/* Small-immediate FP suppression during code scan (push 0x2a skipped in scan, allowed in lookup) */
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", SCAN_ARCH_BITS_32);
	RzCoreFile *cf = rz_core_file_open(core, SCAN_ALLOC_URI, RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc:// failed");
	rz_core_bin_load(core, NULL, 0);
	const ut8 fp_code[] = {
		0x6a,
		0x2a, /* push 0x2a (matches ror13("*")=0x2a, must be skipped in code scan) */
		0xb8,
		0x9a,
		0xa6,
		0x87,
		0x6f, /* mov eax, 0x6f87a69a (murmur3 LoadLibraryA seed=0x12345678) */
		0xc3, /* ret */
	};
	mu_assert_true(rz_io_write_at(core->io, 0, fp_code, sizeof(fp_code)), "write fp_code failed");

	RzCoreApiHashOptions fp_opts = {
		.algo = "ror13",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};
	matches = rz_core_api_hash_scan_range(core, 0, sizeof(fp_code), &fp_opts);
	mu_assert_notnull(matches, "small-imm scan failed");
	mu_assert_eq(rz_pvector_len(matches), 0, "small immediate 0x2a must not match during code scan");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_ROR13_SMALL_OPERATOR, &fp_opts);
	mu_assert_notnull(matches, "explicit small-hash lookup failed");
	mu_assert_true(rz_pvector_len(matches) > 0, "explicit lookup of 0x2a must still work");
	rz_pvector_free(matches);

	RzCoreApiHashOptions seed_scan_opts = {
		.algo = "murmur3:0x12345678",
		.dll_filter = "kernel32",
		.dll_dir = TEST_BUILD_DLL_DIR,
	};
	matches = rz_core_api_hash_scan_range(core, 0, sizeof(fp_code), &seed_scan_opts);
	mu_assert_notnull(matches, "seeded murmur3 scan_range failed");
	mu_assert_true(has_match(matches, SCAN_ADDR_SEEDED_MOV, "murmur3-x86-32:0x12345678", "kernel32.dll", "LoadLibraryA"),
		"expected seeded murmur3 LoadLibraryA at offset 2");
	rz_pvector_free(matches);

	rz_core_free(core);
	mu_end;
}

static bool test_api_hash_winapi_export_sdb(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	RzCoreApiHashOptions opts = {
		.algo = "fnv1a",
		.dll_dir = TEST_BUILD_DLL_DIR,
		.api_hash_dir = TEST_BUILD_API_HASH_DIR,
		.types_dir = TEST_BUILD_TYPES_DIR,
	};

	/* Core DLLs generated from mingw-w64 defs: ntdll, kernelbase, wininet, winhttp, user32, advapi32, combase, winspool */
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_core_api_hash_lookup(core, HASH_FNV1A_NTALLOCATEVM, &opts);
	mu_assert_notnull(matches, "NtAllocateVirtualMemory lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "ntdll.dll", "NtAllocateVirtualMemory"),
		"expected ntdll.dll!NtAllocateVirtualMemory");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_INTERNETOPENA, &opts);
	mu_assert_notnull(matches, "InternetOpenA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "wininet.dll", "InternetOpenA"),
		"expected wininet.dll!InternetOpenA");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_WINHTTPOPEN, &opts);
	mu_assert_notnull(matches, "WinHttpOpen lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "winhttp.dll", "WinHttpOpen"),
		"expected winhttp.dll!WinHttpOpen");
	mu_assert_false(has_match(matches, UT64_MAX, "fnv1a", "windows", "WinHttpOpen"),
		"winapi.sdb real DLL mapping must supersede generic windows fallback");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_MESSAGEBOXA, &opts);
	mu_assert_notnull(matches, "MessageBoxA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "user32.dll", "MessageBoxA"),
		"expected user32.dll!MessageBoxA");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_REGOPENKEYEXA, &opts);
	mu_assert_notnull(matches, "RegOpenKeyExA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "advapi32.dll", "RegOpenKeyExA"),
		"expected advapi32.dll!RegOpenKeyExA");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "kernelbase.dll", "RegOpenKeyExA"),
		"expected kernelbase.dll!RegOpenKeyExA");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_PATHCCHCOMBINE, &opts);
	mu_assert_notnull(matches, "PathCchCombine lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "kernelbase.dll", "PathCchCombine"),
		"expected kernelbase.dll!PathCchCombine");
	rz_pvector_free(matches);

	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_COCREATEINSTANCE, &opts);
	mu_assert_notnull(matches, "CoCreateInstance lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "combase.dll", "CoCreateInstance"),
		"expected combase.dll!CoCreateInstance");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "ole32.dll", "CoCreateInstance"),
		"expected ole32.dll!CoCreateInstance");
	rz_pvector_free(matches);

	/* .drv extension preserved and filterable with or without .drv */
	opts.dll_filter = "winspool";
	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_OPENPRINTERA, &opts);
	mu_assert_notnull(matches, "OpenPrinterA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "winspool.drv", "OpenPrinterA"),
		"expected winspool.drv!OpenPrinterA");
	rz_pvector_free(matches);

	opts.dll_filter = "kernelbase.dll";
	matches = rz_core_api_hash_lookup(core, HASH_FNV1A_LOADLIBRARYA, &opts);
	mu_assert_notnull(matches, "kernelbase LoadLibraryA lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "fnv1a", "kernelbase.dll", "LoadLibraryA"),
		"expected kernelbase.dll!LoadLibraryA");
	mu_assert_false(has_match(matches, UT64_MAX, "fnv1a", "kernel32.dll", "LoadLibraryA"),
		"dll_filter=kernelbase.dll must exclude kernel32.dll");
	rz_pvector_free(matches);

	/* Per-DLL SDB with ExportName=1 value format and missing api_hash_dir graceful fallback */
	char *tmp_dir = rz_file_temp("rz_api_hash_sdb");
	mu_assert_notnull(tmp_dir, "rz_file_temp failed");
	mu_assert_true(rz_sys_mkdir(tmp_dir), "rz_sys_mkdir failed");
	char *sdb_path = rz_file_path_join(tmp_dir, "custommod.sdb");
	mu_assert_notnull(sdb_path, "rz_file_path_join failed");
	Sdb *custom_db = sdb_new(NULL, sdb_path, 0);
	mu_assert_notnull(custom_db, "sdb_new failed");
	sdb_set(custom_db, "MyCustomApi", "1");
	sdb_set(custom_db, "#ignored", "1");
	sdb_sync(custom_db);
	sdb_free(custom_db);

	RzCoreApiHashOptions custom_opts = {
		.algo = "ror13",
		.dll_dir = "/nonexistent/rizin/dll/sdb/dir",
		.api_hash_dir = tmp_dir,
	};
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_MYCUSTOMAPI, &custom_opts);
	mu_assert_notnull(matches, "per-DLL export SDB lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "custommod.dll", "MyCustomApi"),
		"expected custommod.dll!MyCustomApi from ExportName=1 SDB");
	rz_pvector_free(matches);

	/* Auto-loading *.txt wordlists from api_hash_dir alongside *.sdb */
	char *txt_path = rz_file_path_join(tmp_dir, "extra.txt");
	mu_assert_notnull(txt_path, "rz_file_path_join txt failed");
	const char *extra_wl = "# auto-loaded wordlist\nextradll.dll!MyCustomApi\n";
	mu_assert_true(rz_file_dump(txt_path, (const ut8 *)extra_wl, (int)strlen(extra_wl), false),
		"rz_file_dump extra.txt failed");

	matches = rz_core_api_hash_lookup(core, HASH_ROR13_MYCUSTOMAPI, &custom_opts);
	mu_assert_notnull(matches, "api_hash_dir txt auto-load lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "custommod.dll", "MyCustomApi"),
		"expected custommod.dll!MyCustomApi from ExportName=1 SDB");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "extradll.dll", "MyCustomApi"),
		"expected extradll.dll!MyCustomApi from auto-loaded *.txt wordlist");
	rz_pvector_free(matches);

	/* analysis.apihash.wordlist config var honored when options.wordlist_path is NULL */
	rz_config_set_string(core->config, "analysis.apihash.wordlist", txt_path);
	RzCoreApiHashOptions cfg_opts = {
		.algo = "ror13",
		.dll_dir = "/nonexistent/rizin/dll/sdb/dir",
	};
	matches = rz_core_api_hash_lookup(core, HASH_ROR13_MYCUSTOMAPI, &cfg_opts);
	mu_assert_notnull(matches, "analysis.apihash.wordlist lookup failed");
	mu_assert_true(has_match(matches, UT64_MAX, "ror13", "extradll.dll", "MyCustomApi"),
		"expected extradll.dll!MyCustomApi from analysis.apihash.wordlist");
	rz_pvector_free(matches);
	rz_config_set_string(core->config, "analysis.apihash.wordlist", "");

	rz_file_rm(txt_path);
	rz_file_rm(sdb_path);
	rz_file_rm(tmp_dir);
	free(txt_path);
	free(sdb_path);
	free(tmp_dir);

	rz_core_free(core);
	mu_end;
}

static bool write_test_rzah(const char *path) {
	/* Minimal RZAH v1:
	 * algos: [0] "my_custom32" (32-bit, sym), [1] "my_dll32" (32-bit, dll_sym), [2] "my_custom64" (64-bit, sym)
	 * libs:  [0] "kernel32.dll", [1] "ntdll.dll"
	 * syms:  [0] "VirtualAlloc" (libs=[0]), [1] "NtClose" (libs=[1]), [2] "BareStr" (libs=[])
	 * entries:
	 *   sym32: (0x12345678, algo=0, sym=0), (0x87654321, algo=0, sym=2)
	 *   dll32: (0xCAFEBABE, algo=1, sym=0, lib=0)
	 *   sym64: (0x1122334455667788, algo=2, sym=1)
	 */
	const char strings[] =
		"my_custom32\0" /* 0 */
		"Custom 32-bit\0" /* 12 */
		"my_dll32\0" /* 26 */
		"Custom DLL 32\0" /* 35 */
		"my_custom64\0" /* 49 */
		"Custom 64-bit\0" /* 61 */
		"kernel32.dll\0" /* 75 */
		"ntdll.dll\0" /* 88 */
		"VirtualAlloc\0" /* 98 */
		"NtClose\0" /* 111 */
		"BareStr\0"; /* 119 */
	const size_t str_sz = sizeof(strings); /* includes trailing NUL */
	const size_t hdr_sz = 168;
	const size_t algos_off = hdr_sz;
	const size_t libs_off = algos_off + 3 * 24;
	const size_t syms_off = libs_off + 2 * 4;
	const size_t ll_off = syms_off + 3 * 12;
	const size_t b_sz = 65537 * 4;
	const size_t sym32_b_off = ll_off + 2 * 4;
	const size_t sym32_e_off = sym32_b_off + b_sz;
	const size_t dll32_b_off = sym32_e_off + 2 * 12;
	const size_t dll32_e_off = dll32_b_off + b_sz;
	const size_t sym64_b_off = dll32_e_off + 1 * 16;
	const size_t sym64_e_off = sym64_b_off + b_sz;
	const size_t str_off = sym64_e_off + 1 * 16;
	const size_t total = str_off + str_sz;

	ut8 *buf = calloc(1, total);
	if (!buf) {
		return false;
	}
	memcpy(buf, "RZAH", 4);
	rz_write_le16(buf + 4, 1);
	rz_write_le32(buf + 8, 3);
	rz_write_le32(buf + 12, 2);
	rz_write_le32(buf + 16, 3);
	rz_write_le32(buf + 20, 2);
	rz_write_le64(buf + 24, 2);
	rz_write_le64(buf + 32, 1);
	rz_write_le64(buf + 40, 1);
	rz_write_le64(buf + 48, 0);
	rz_write_le64(buf + 56, algos_off);
	rz_write_le64(buf + 64, libs_off);
	rz_write_le64(buf + 72, syms_off);
	rz_write_le64(buf + 80, ll_off);
	rz_write_le64(buf + 88, sym32_b_off);
	rz_write_le64(buf + 96, sym32_e_off);
	rz_write_le64(buf + 104, dll32_b_off);
	rz_write_le64(buf + 112, dll32_e_off);
	rz_write_le64(buf + 120, sym64_b_off);
	rz_write_le64(buf + 128, sym64_e_off);
	rz_write_le64(buf + 152, str_off);
	rz_write_le64(buf + 160, str_sz);

	/* algos */
	rz_write_le32(buf + algos_off + 0, 0);
	rz_write_le32(buf + algos_off + 4, 12);
	buf[algos_off + 8] = 32;
	rz_write_le32(buf + algos_off + 24 + 0, 26);
	rz_write_le32(buf + algos_off + 24 + 4, 35);
	buf[algos_off + 24 + 8] = 32;
	buf[algos_off + 24 + 9] = 1;
	rz_write_le32(buf + algos_off + 48 + 0, 49);
	rz_write_le32(buf + algos_off + 48 + 4, 61);
	buf[algos_off + 48 + 8] = 64;

	/* libs */
	rz_write_le32(buf + libs_off + 0, 75);
	rz_write_le32(buf + libs_off + 4, 88);

	/* syms */
	rz_write_le32(buf + syms_off + 0, 98);
	rz_write_le32(buf + syms_off + 4, 0);
	rz_write_le16(buf + syms_off + 8, 1);
	rz_write_le32(buf + syms_off + 12 + 0, 111);
	rz_write_le32(buf + syms_off + 12 + 4, 1);
	rz_write_le16(buf + syms_off + 12 + 8, 1);
	rz_write_le32(buf + syms_off + 24 + 0, 119);
	rz_write_le32(buf + syms_off + 24 + 4, 0);
	rz_write_le16(buf + syms_off + 24 + 8, 0);

	/* lib_lists */
	rz_write_le32(buf + ll_off + 0, 0);
	rz_write_le32(buf + ll_off + 4, 1);

	/* sym32 entries + buckets */
	rz_write_le32(buf + sym32_e_off + 0, 0x12345678U);
	rz_write_le16(buf + sym32_e_off + 4, 0);
	rz_write_le32(buf + sym32_e_off + 8, 0);
	rz_write_le32(buf + sym32_e_off + 12 + 0, 0x87654321U);
	rz_write_le16(buf + sym32_e_off + 12 + 4, 0);
	rz_write_le32(buf + sym32_e_off + 12 + 8, 2);
	for (ut32 b = 0x1235; b <= 0x8765; b++) {
		rz_write_le32(buf + sym32_b_off + (size_t)b * 4, 1);
	}
	for (ut32 b = 0x8766; b < 65537; b++) {
		rz_write_le32(buf + sym32_b_off + (size_t)b * 4, 2);
	}

	/* dll32 entries + buckets */
	rz_write_le32(buf + dll32_e_off + 0, 0xCAFEBABEU);
	rz_write_le16(buf + dll32_e_off + 4, 1);
	rz_write_le32(buf + dll32_e_off + 8, 0);
	rz_write_le32(buf + dll32_e_off + 12, 0);
	for (ut32 b = 0xCAFF; b < 65537; b++) {
		rz_write_le32(buf + dll32_b_off + (size_t)b * 4, 1);
	}

	/* sym64 entries + buckets */
	rz_write_le64(buf + sym64_e_off + 0, 0x1122334455667788ULL);
	rz_write_le16(buf + sym64_e_off + 8, 2);
	rz_write_le32(buf + sym64_e_off + 12, 1);
	for (ut32 b = 0x1123; b < 65537; b++) {
		rz_write_le32(buf + sym64_b_off + (size_t)b * 4, 1);
	}

	memcpy(buf + str_off, strings, str_sz);
	bool ok = rz_file_dump(path, buf, (int)total, false);
	free(buf);
	return ok;
}

static bool test_api_hash_rzah_db(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");

	char *tmp_dir = rz_file_temp("rz_test_rzah");
	mu_assert_notnull(tmp_dir, "rz_file_temp failed");
	mu_assert_true(rz_sys_mkdir(tmp_dir), "rz_sys_mkdir failed");
	char *db_path = rz_file_path_join(tmp_dir, "sample.rzah");
	char *bad_path = rz_file_path_join(tmp_dir, "corrupt.rzah");
	mu_assert_true(write_test_rzah(db_path), "write_test_rzah failed");
	const ut8 bad_hdr[16] = { 'R', 'Z', 'A', 'H', 2, 0, 0, 0, 'b', 'a', 'd', '!' };
	mu_assert_true(rz_file_dump(bad_path, bad_hdr, sizeof(bad_hdr), false), "write bad rzah failed");

	/* 32-bit symbol lookup via explicit db_path */
	RzCoreApiHashOptions opts = {
		.algo = "my_custom32",
		.db_path = db_path,
		.dll_dir = "/nonexistent",
	};
	RzPVector *m = rz_core_api_hash_lookup(core, 0x12345678ULL, &opts);
	mu_assert_notnull(m, "rzah sym32 lookup failed");
	mu_assert_true(has_match(m, UT64_MAX, "my_custom32", "kernel32.dll", "VirtualAlloc"),
		"expected kernel32.dll!VirtualAlloc from rzah sym32");
	rz_pvector_free(m);

	/* Bare string (lib_count == 0) + xor_key */
	opts.xor_key = 0x11111111ULL;
	m = rz_core_api_hash_lookup(core, 0x87654321ULL ^ 0x11111111ULL, &opts);
	mu_assert_notnull(m, "rzah bare string lookup failed");
	mu_assert_true(has_match(m, UT64_MAX, "my_custom32", "custom", "BareStr"),
		"expected custom!BareStr with xor_key");
	rz_pvector_free(m);

	/* 32-bit DLL-dependent lookup + dll_filter */
	RzCoreApiHashOptions dll_opts = {
		.algo = "my_dll32",
		.db_path = tmp_dir,
		.dll_filter = "ntdll",
		.dll_dir = "/nonexistent",
	};
	m = rz_core_api_hash_lookup(core, 0xCAFEBABEULL, &dll_opts);
	mu_assert_notnull(m, "rzah dll32 filtered lookup failed");
	mu_assert_eq(rz_pvector_len(m), 0, "ntdll filter must exclude kernel32.dll match");
	rz_pvector_free(m);
	dll_opts.dll_filter = "kernel32";
	m = rz_core_api_hash_lookup(core, 0xCAFEBABEULL, &dll_opts);
	mu_assert_notnull(m, "rzah dll32 kernel32 lookup failed");
	mu_assert_true(has_match(m, UT64_MAX, "my_dll32", "kernel32.dll", "VirtualAlloc"),
		"expected kernel32.dll!VirtualAlloc from rzah dll32");
	rz_pvector_free(m);

	/* 64-bit lookup via analysis.apihash.db config + RzCoreApiHashDb */
	rz_config_set_string(core->config, "analysis.apihash.db", db_path);
	RzCoreApiHashOptions opts64 = {
		.algo = "my_custom64",
		.dll_dir = "/nonexistent",
	};
	RzCoreApiHashDb *db = rz_core_api_hash_db_new(core, &opts64);
	mu_assert_notnull(db, "rz_core_api_hash_db_new failed for rzah64");
	m = rz_core_api_hash_db_lookup(db, 0x1122334455667788ULL);
	mu_assert_notnull(m, "rzah64 db_lookup failed");
	mu_assert_true(has_match(m, UT64_MAX, "my_custom64", "ntdll.dll", "NtClose"),
		"expected ntdll.dll!NtClose from rzah64");
	RzCoreApiHashMatch *first = rz_pvector_at(m, 0);
	mu_assert_eq(first->bits, 64, "expected 64-bit width on rzah64 match");
	rz_pvector_free(m);
	rz_core_api_hash_db_free(db);
	rz_config_set_string(core->config, "analysis.apihash.db", "");

	/* Corrupt/truncated file alone is safely ignored; unknown algo returns NULL */
	RzCoreApiHashOptions bad_opts = {
		.algo = "my_custom32",
		.db_path = bad_path,
		.dll_dir = "/nonexistent",
	};
	mu_assert_null(rz_core_api_hash_lookup(core, 0x12345678ULL, &bad_opts),
		"corrupt rzah must not resolve unknown algo");

	rz_file_rm(bad_path);
	rz_file_rm(db_path);
	rz_file_rm(tmp_dir);
	free(bad_path);
	free(db_path);
	free(tmp_dir);
	rz_core_free(core);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_api_hash_lookup_known_win32);
	mu_run_test(test_api_hash_wordlist_and_db_index);
	mu_run_test(test_api_hash_scan_and_annotate);
	mu_run_test(test_api_hash_seeded_murmur3_xxhash_and_types_sdb);
	mu_run_test(test_api_hash_winapi_export_sdb);
	mu_run_test(test_api_hash_rzah_db);
	return tests_passed != tests_run;
}

mu_main(all_tests)
