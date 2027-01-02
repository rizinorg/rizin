// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static RzCore *setup_mem_core(const char *arch, int bits, ut64 base, const ut8 *code, size_t len, bool enable_deobf) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set(core->config, "asm.arch", arch);
	rz_config_set_i(core->config, "asm.bits", bits);
	rz_config_set_b(core->config, "analysis.deobf.cfg", enable_deobf);

	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, len > 0x200 ? len : (size_t)0x200);
	RzIOMap *map = NULL;
	RzIODesc *desc = rz_io_open_at(core->io, uri, RZ_PERM_RWX, 0, base, &map);
	if (!desc) {
		rz_core_free(core);
		return NULL;
	}
	rz_io_write_at(core->io, base, code, (int)len);
	if (map) {
		map->perm = RZ_PERM_RX;
	}
	return core;
}

bool test_cfg_repair_push_add_ret_x64(void) {
	/*
	 * 0x1000: push 0x1020          ; 68 20 10 00 00
	 * 0x1005: add qword [rsp], 0x10; 48 83 04 24 10
	 * 0x100a: ret                  ; c3
	 * 0x100b: junk                 ; ff ff
	 * ...
	 * 0x1030: mov eax, 1           ; b8 01 00 00 00
	 * 0x1035: ret                  ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0x68, 0x20, 0x10, 0x00, 0x00,
		0x48, 0x83, 0x04, 0x24, 0x10,
		0xc3,
		0xff, 0xff
	};
	const ut8 blk1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x30, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x1000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "fcn created");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "resolved push+add+ret into 2 BBs");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x1030, "bb0 jumps to 0x1030");
	mu_assert_eq(b0->fail, UT64_MAX, "bb0 has no fail edge");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x1030), "target bb at 0x1030");

	/* Verify jump hint was recorded */
	RzAnalysisHint *hint = rz_analysis_hint_get(core->analysis, 0x100a);
	mu_assert_notnull(hint, "hint recorded on ret");
	mu_assert_eq(hint->jump, 0x1030, "hint jump matches proven target");
	rz_analysis_hint_free(hint);

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_call_getpc_indirect_jmp_x64(void) {
	/*
	 * 0x2000: call 0x2005          ; e8 00 00 00 00
	 * 0x2005: pop rax              ; 58
	 * 0x2006: add rax, 0x1b        ; 48 83 c0 1b   -> 0x2005 + 0x1b = 0x2020
	 * 0x200a: jmp rax              ; ff e0
	 * 0x200c: junk                 ; ff ff
	 * 0x2020: xor eax, eax         ; 31 c0
	 * 0x2022: ret                  ; c3
	 */
	ut8 code[0x30];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0xe8, 0x00, 0x00, 0x00, 0x00,
		0x58,
		0x48, 0x83, 0xc0, 0x1b,
		0xff, 0xe0,
		0xff, 0xff
	};
	const ut8 blk1[] = { 0x31, 0xc0, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x20, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x2000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x2000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x2000);
	mu_assert_notnull(fcn, "fcn");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x2000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x2020, "call$+5 + pop + add + jmp rax resolves to 0x2020");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x2020), "target bb at 0x2020");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_opaque_and_non_opaque_cjmp_x64(void) {
	/*
	 * Opaque:
	 * 0x3000: xor eax, eax         ; 31 c0
	 * 0x3002: jz 0x3010            ; 74 0c
	 * 0x3004: junk bytes           ; e8 ff ff ff ff
	 * 0x3010: mov eax, 7           ; b8 07 00 00 00
	 * 0x3015: ret                  ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = { 0x31, 0xc0, 0x74, 0x0c, 0xe8, 0xff, 0xff, 0xff, 0xff };
	const ut8 blk1[] = { 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x10, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("x86", 64, 0x3000, code, sizeof(code), true);
	mu_assert_notnull(core, "core");
	rz_core_analysis_fcn(core, 0x3000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x3000);
	mu_assert_notnull(fcn, "fcn");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x3000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, 0x3010, "opaque jz folds to live target 0x3010");
	mu_assert_eq(b0->fail, UT64_MAX, "dead fallthrough junk pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x3004), "junk block not created");
	rz_core_free(core);

	/* Non-opaque: test edi, edi; jz 0x3010 -> both edges must be preserved */
	memset(code, 0x90, sizeof(code));
	const ut8 non_op[] = { 0x85, 0xff, 0x74, 0x0c, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, non_op, sizeof(non_op));
	memcpy(code + 0x10, blk1, sizeof(blk1));

	core = setup_mem_core("x86", 64, 0x3000, code, sizeof(code), true);
	mu_assert_notnull(core, "core non-opaque");
	rz_core_analysis_fcn(core, 0x3000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x3000);
	mu_assert_notnull(b0, "non-opaque bb0");
	mu_assert_eq(b0->jump, 0x3010, "non-opaque jump intact");
	mu_assert_eq(b0->fail, 0x3004, "non-opaque fail intact");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_disabled_by_default(void) {
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = {
		0x68, 0x20, 0x10, 0x00, 0x00,
		0x48, 0x83, 0x04, 0x24, 0x10,
		0xc3
	};
	memcpy(code, blk0, sizeof(blk0));

	RzCore *core = setup_mem_core("x86", 64, 0x1000, code, sizeof(code), false);
	mu_assert_notnull(core, "core disabled");
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(b0, "bb0");
	mu_assert_eq(b0->jump, UT64_MAX, "disabled mode does not rewrite ret");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_arm64_adr_add_br(void) {
	/*
	 * 0x4000: adr x0, 0x4010       ; 80 00 00 10
	 * 0x4004: add x0, x0, #0x10    ; 00 40 00 91 -> 0x4020
	 * 0x4008: br x0                ; 00 00 1f d6
	 * 0x4020: ret                  ; c0 03 5f d6
	 */
	ut8 code[0x30];
	memset(code, 0, sizeof(code));
	const ut8 blk0[] = {
		0x80, 0x00, 0x00, 0x10,
		0x00, 0x40, 0x00, 0x91,
		0x00, 0x00, 0x1f, 0xd6
	};
	const ut8 blk1[] = { 0xc0, 0x03, 0x5f, 0xd6 };
	memcpy(code, blk0, sizeof(blk0));
	memcpy(code + 0x20, blk1, sizeof(blk1));

	RzCore *core = setup_mem_core("arm", 64, 0x4000, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 core");
	rz_core_analysis_fcn(core, 0x4000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x4000);
	mu_assert_notnull(b0, "arm64 bb0");
	mu_assert_eq(b0->jump, 0x4020, "arm64 adr+add+br resolves to 0x4020");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4020), "arm64 target bb");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_ro_mem_and_thunk(void) {
	/*
	 * x86-64 RO-memory indirect jump:
	 * 0x5000: mov rax, qword [rip + 0x19] ; 48 8b 05 19 00 00 00 -> reads [0x5020] = 0x5030
	 * 0x5007: jmp rax                     ; ff e0
	 * 0x5020: dq 0x0000000000005030
	 * 0x5030: ret                         ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 blk0[] = { 0x48, 0x8b, 0x05, 0x19, 0x00, 0x00, 0x00, 0xff, 0xe0 };
	memcpy(code, blk0, sizeof(blk0));
	rz_write_le64(code + 0x20, 0x5030ULL);
	code[0x30] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x5000, code, sizeof(code), true);
	mu_assert_notnull(core, "ro core");
	rz_config_set_i(core->config, "analysis.deobf.max_window", 16);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);
	rz_core_analysis_fcn(core, 0x5000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x5000);
	mu_assert_notnull(b0, "ro bb0");
	mu_assert_eq(b0->jump, 0x5030, "RO memory indirect jump resolves to 0x5030");
	rz_core_free(core);

	/* Same binary with ro_mem=false must NOT resolve the memory load */
	core = setup_mem_core("x86", 64, 0x5000, code, sizeof(code), true);
	mu_assert_notnull(core, "no-ro core");
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", false);
	rz_core_analysis_fcn(core, 0x5000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x5000);
	mu_assert_notnull(b0, "no-ro bb0");
	mu_assert_eq(b0->jump, UT64_MAX, "ro_mem=false keeps indirect jump unresolved");
	rz_core_free(core);

	/* x86-32 get-PC thunk: call 0x6040 (mov eax, [esp]; ret); add eax, 0x1b; jmp eax -> 0x6020 */
	ut8 code32[0x50];
	memset(code32, 0x90, sizeof(code32));
	const ut8 blk32[] = {
		0xe8, 0x3b, 0x00, 0x00, 0x00, /* 0x6000: call 0x6040 (ret_addr=0x6005) */
		0x83, 0xc0, 0x1b, /* 0x6005: add eax, 0x1b -> 0x6020 */
		0xff, 0xe0 /* 0x6008: jmp eax */
	};
	const ut8 thunk32[] = { 0x8b, 0x04, 0x24, 0xc3 }; /* 0x6040: mov eax, [esp]; ret */
	memcpy(code32, blk32, sizeof(blk32));
	code32[0x20] = 0xc3;
	memcpy(code32 + 0x40, thunk32, sizeof(thunk32));

	core = setup_mem_core("x86", 32, 0x6000, code32, sizeof(code32), true);
	mu_assert_notnull(core, "x86-32 thunk core");
	rz_core_analysis_fcn(core, 0x6000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x6000);
	mu_assert_notnull(b0, "x86-32 thunk bb0");
	mu_assert_eq(b0->jump, 0x6020, "x86-32 get-PC thunk resolves jmp eax to 0x6020");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_ucall_havoc_and_self_loop_x64(void) {
	/*
	 * Indirect call (UCALL) must clobber volatile registers so post-call test/jz is NOT pruned:
	 * 0x7000: 31 c0          xor eax, eax
	 * 0x7002: ff d3          call rbx
	 * 0x7004: 85 c0          test eax, eax
	 * 0x7006: 74 18          jz 0x7020
	 * 0x7008: c3             ret
	 * 0x7020: c3             ret
	 */
	ut8 code[0x30];
	memset(code, 0x90, sizeof(code));
	const ut8 ucall_seq[] = { 0x31, 0xc0, 0xff, 0xd3, 0x85, 0xc0, 0x74, 0x18, 0xc3 };
	memcpy(code, ucall_seq, sizeof(ucall_seq));
	code[0x20] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x7000, code, sizeof(code), true);
	mu_assert_notnull(core, "ucall core");
	rz_core_analysis_fcn(core, 0x7000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x7000);
	mu_assert_notnull(b0, "ucall bb0");
	mu_assert_eq(b0->jump, 0x7020, "post-UCALL jz keeps jump target");
	mu_assert_eq(b0->fail, 0x7008, "post-UCALL jz keeps fail target (not falsely pruned)");
	rz_core_free(core);

	/*
	 * Self-loop backward branch must NOT be pruned using pre-loop register state:
	 * 0x7100: 31 c0          xor eax, eax
	 * 0x7102: ff c0          inc eax
	 * 0x7104: 83 f8 05       cmp eax, 5
	 * 0x7107: 72 f9          jb 0x7102
	 * 0x7109: c3             ret
	 */
	ut8 loop_code[0x20];
	memset(loop_code, 0x90, sizeof(loop_code));
	const ut8 loop_seq[] = { 0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x05, 0x72, 0xf9, 0xc3 };
	memcpy(loop_code, loop_seq, sizeof(loop_seq));

	core = setup_mem_core("x86", 64, 0x7100, loop_code, sizeof(loop_code), true);
	mu_assert_notnull(core, "loop core");
	rz_core_analysis_fcn(core, 0x7100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *bloop = rz_analysis_get_block_at(core->analysis, 0x7102);
	mu_assert_notnull(bloop, "loop header block split at 0x7102");
	mu_assert_eq(bloop->jump, 0x7102, "self-loop jb keeps back-edge");
	mu_assert_eq(bloop->fail, 0x7109, "self-loop jb keeps loop-exit fallthrough");
	rz_core_free(core);

	/*
	 * Unlifted empty-IL instruction (cpuid) must clobber registers so post-cpuid test/jz is NOT pruned:
	 * 0x7200: 31 c9          xor ecx, ecx
	 * 0x7202: 0f a2          cpuid
	 * 0x7204: 85 c9          test ecx, ecx
	 * 0x7206: 74 18          jz 0x7220
	 * 0x7208: c3             ret
	 * 0x7220: c3             ret
	 */
	ut8 cpuid_code[0x30];
	memset(cpuid_code, 0x90, sizeof(cpuid_code));
	const ut8 cpuid_seq[] = { 0x31, 0xc9, 0x0f, 0xa2, 0x85, 0xc9, 0x74, 0x18, 0xc3 };
	memcpy(cpuid_code, cpuid_seq, sizeof(cpuid_seq));
	cpuid_code[0x20] = 0xc3;

	core = setup_mem_core("x86", 64, 0x7200, cpuid_code, sizeof(cpuid_code), true);
	mu_assert_notnull(core, "cpuid core");
	rz_core_analysis_fcn(core, 0x7200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x7200);
	mu_assert_notnull(b0, "cpuid bb0");
	mu_assert_eq(b0->jump, 0x7220, "post-cpuid jz keeps jump target");
	mu_assert_eq(b0->fail, 0x7208, "post-cpuid jz keeps fail target");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_trampoline_folding_x86(void) {
	/*
	 * SmokeLoader-style chained unconditional jump trampolines over junk bytes:
	 * 0x8000: 85 c0          test eax, eax
	 * 0x8002: 74 08          jz 0x800c          (-> tramp1 -> tramp2 -> 0x8020)
	 * 0x8004: eb 12          jmp 0x8018         (fallthrough tramp3 -> 0x8028)
	 * 0x8006: ff ff ff ff ff ff  junk
	 * 0x800c: eb 06          jmp 0x8014         (tramp1)
	 * 0x800e: cc cc cc cc cc cc  junk
	 * 0x8014: eb 0a          jmp 0x8020         (tramp2 -> real_true)
	 * 0x8016: cc cc
	 * 0x8018: eb 0e          jmp 0x8028         (tramp3 -> real_false)
	 * ...
	 * 0x8020: b8 01 00 00 00 mov eax, 1
	 * 0x8025: c3             ret
	 * 0x8028: b8 02 00 00 00 mov eax, 2
	 * 0x802d: c3             ret
	 */
	ut8 code[0x40];
	memset(code, 0xcc, sizeof(code));
	const ut8 entry[] = { 0x85, 0xc0, 0x74, 0x08, 0xeb, 0x12 };
	const ut8 tramp1[] = { 0xeb, 0x06 };
	const ut8 tramp2[] = { 0xeb, 0x0a };
	const ut8 tramp3[] = { 0xeb, 0x0e };
	const ut8 real_t[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 real_f[] = { 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, entry, sizeof(entry));
	memcpy(code + 0x0c, tramp1, sizeof(tramp1));
	memcpy(code + 0x14, tramp2, sizeof(tramp2));
	memcpy(code + 0x18, tramp3, sizeof(tramp3));
	memcpy(code + 0x20, real_t, sizeof(real_t));
	memcpy(code + 0x28, real_f, sizeof(real_f));

	RzCore *core = setup_mem_core("x86", 32, 0x8000, code, sizeof(code), true);
	mu_assert_notnull(core, "trampoline core");
	rz_core_analysis_fcn(core, 0x8000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x8000);
	mu_assert_notnull(fcn, "trampoline fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "all 4 intermediate trampolines collapsed and pruned");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x8000);
	mu_assert_notnull(b0, "entry bb");
	mu_assert_eq(b0->jump, 0x8020, "jump arm bypassed tramp1->tramp2 to 0x8020");
	mu_assert_eq(b0->fail, 0x8028, "fail arm bypassed tramp0->tramp3 to 0x8028");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x800c), "tramp1 pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x8014), "tramp2 pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x8018), "tramp3 pruned");
	rz_core_free(core);

	/* Trampoline cycle (T1 <-> T2) must terminate safely without infinite loop */
	ut8 cyc[0x20];
	memset(cyc, 0x90, sizeof(cyc));
	const ut8 cyc_entry[] = { 0x85, 0xc0, 0x74, 0x04, 0xc3 }; /* 0x8100: test eax,eax; jz 0x8108; ret */
	const ut8 cyc_t1[] = { 0xeb, 0x02 }; /* 0x8108: jmp 0x810c */
	const ut8 cyc_t2[] = { 0xeb, 0xfa }; /* 0x810c: jmp 0x8108 */
	memcpy(cyc, cyc_entry, sizeof(cyc_entry));
	memcpy(cyc + 0x08, cyc_t1, sizeof(cyc_t1));
	memcpy(cyc + 0x0c, cyc_t2, sizeof(cyc_t2));

	core = setup_mem_core("x86", 32, 0x8100, cyc, sizeof(cyc), true);
	mu_assert_notnull(core, "cycle core");
	rz_core_analysis_fcn(core, 0x8100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	b0 = rz_analysis_get_block_at(core->analysis, 0x8100);
	mu_assert_notnull(b0, "cycle entry bb");
	mu_assert_eq(b0->jump, 0x8108, "trampoline cycle left untouched");
	mu_assert_eq(b0->fail, 0x8104, "non-cycle arm intact");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_arm64_tbz_opaque(void) {
	/*
	 * ARM64 TBZ lifts as BRANCH(bit, NULL, JMP(tgt)) (jump in false_eff).
	 * Case 1 (taken): bit 0 of x0 == 0 -> jump to 0x4114, prune fallthrough 0x4108.
	 *   0x4100: mov x0, #0          ; 00 00 80 d2
	 *   0x4104: tbz x0, #0, 0x4114  ; 80 00 00 36
	 *   0x4108: mov x0, #2          ; 40 00 80 d2
	 *   0x410c: ret                 ; c0 03 5f d6
	 *   0x4114: mov x0, #7          ; e0 00 80 d2
	 *   0x4118: ret                 ; c0 03 5f d6
	 */
	ut8 code[0x30];
	memset(code, 0, sizeof(code));
	const ut8 taken_seq[] = {
		0x00, 0x00, 0x80, 0xd2,
		0x80, 0x00, 0x00, 0x36,
		0x40, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	const ut8 tgt_seq[] = {
		0xe0, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	memcpy(code, taken_seq, sizeof(taken_seq));
	memcpy(code + 0x14, tgt_seq, sizeof(tgt_seq));

	RzCore *core = setup_mem_core("arm", 64, 0x4100, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 tbz taken core");
	rz_core_analysis_fcn(core, 0x4100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x4100);
	mu_assert_notnull(b0, "arm64 tbz taken bb0");
	mu_assert_eq(b0->jump, 0x4114, "opaque taken tbz folds to jump target 0x4114");
	mu_assert_eq(b0->fail, UT64_MAX, "opaque taken tbz drops fail edge");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4114), "live tbz target kept");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4108), "dead tbz fallthrough pruned");
	rz_core_free(core);

	/*
	 * Case 2 (not-taken): bit 0 of x0 == 1 -> fall through to 0x4208, prune 0x4214.
	 *   0x4200: mov x0, #1          ; 20 00 80 d2
	 *   0x4204: tbz x0, #0, 0x4214  ; 80 00 00 36
	 *   0x4208: mov x0, #2          ; 40 00 80 d2
	 *   0x420c: ret                 ; c0 03 5f d6
	 *   0x4214: mov x0, #7          ; e0 00 80 d2
	 *   0x4218: ret                 ; c0 03 5f d6
	 */
	memset(code, 0, sizeof(code));
	const ut8 not_taken_seq[] = {
		0x20, 0x00, 0x80, 0xd2,
		0x80, 0x00, 0x00, 0x36,
		0x40, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	memcpy(code, not_taken_seq, sizeof(not_taken_seq));
	memcpy(code + 0x14, tgt_seq, sizeof(tgt_seq));

	core = setup_mem_core("arm", 64, 0x4200, code, sizeof(code), true);
	mu_assert_notnull(core, "arm64 tbz not-taken core");
	rz_core_analysis_fcn(core, 0x4200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	b0 = rz_analysis_get_block_at(core->analysis, 0x4200);
	mu_assert_notnull(b0, "arm64 tbz not-taken bb0");
	mu_assert_eq(b0->jump, 0x4208, "opaque not-taken tbz folds to fallthrough 0x4208");
	mu_assert_eq(b0->fail, UT64_MAX, "opaque not-taken tbz drops dead target");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4208), "live tbz fallthrough kept");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4214), "dead tbz jump target pruned");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_shared_epilogue_not_rewritten(void) {
	/*
	 * Two predecessors share `jmp rax` at 0x900c:
	 *   0x9000: test edi, edi           ; 85 ff
	 *   0x9002: jz 0x9012               ; 74 0e
	 *   0x9004: mov rax, 0x9030         ; 48 c7 c0 30 90 00 00
	 *   0x900b: nop                     ; 90
	 *   0x900c: jmp rax                 ; ff e0       <-- shared join point
	 *   0x9012: mov rax, rbx            ; 48 89 d8
	 *   0x9015: jmp 0x900c              ; eb f5
	 *   0x9030: ret                     ; c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 jmp_seq[] = {
		0x85, 0xff,
		0x74, 0x0e,
		0x48, 0xc7, 0xc0, 0x30, 0x90, 0x00, 0x00,
		0x90,
		0xff, 0xe0
	};
	const ut8 other_jmp[] = { 0x48, 0x89, 0xd8, 0xeb, 0xf5 };
	memcpy(code, jmp_seq, sizeof(jmp_seq));
	memcpy(code + 0x12, other_jmp, sizeof(other_jmp));
	code[0x30] = 0xc3;

	RzCore *core = setup_mem_core("x86", 64, 0x9000, code, sizeof(code), true);
	mu_assert_notnull(core, "shared jmp core");
	rz_core_analysis_fcn(core, 0x9000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *shared_jmp = rz_analysis_get_block_at(core->analysis, 0x900c);
	mu_assert_notnull(shared_jmp, "shared jmp rax split into own block");
	mu_assert_eq(shared_jmp->jump, UT64_MAX, "shared jmp rax not falsely rewritten to 0x9030");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x9030), "spurious target block not created");
	RzAnalysisHint *hint = rz_analysis_hint_get(core->analysis, 0x900c);
	mu_assert_true(!hint || hint->jump == UT64_MAX, "no spurious jump hint on shared jmp rax");
	rz_analysis_hint_free(hint);
	rz_core_free(core);

	/*
	 * Two predecessors share `ret` at 0x9109:
	 *   0x9100: test edi, edi           ; 85 ff
	 *   0x9102: jz 0x910c               ; 74 08
	 *   0x9104: push 0x9130             ; 68 30 91 00 00
	 *   0x9109: ret                     ; c3          <-- shared join point
	 *   0x910c: nop                     ; 90
	 *   0x910d: jmp 0x9109              ; eb fa
	 *   0x9130: ret                     ; c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 ret_seq[] = {
		0x85, 0xff,
		0x74, 0x08,
		0x68, 0x30, 0x91, 0x00, 0x00,
		0xc3
	};
	const ut8 other_ret[] = { 0x90, 0xeb, 0xfa };
	memcpy(code, ret_seq, sizeof(ret_seq));
	memcpy(code + 0x0c, other_ret, sizeof(other_ret));
	code[0x30] = 0xc3;

	core = setup_mem_core("x86", 64, 0x9100, code, sizeof(code), true);
	mu_assert_notnull(core, "shared ret core");
	rz_core_analysis_fcn(core, 0x9100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *shared_ret = rz_analysis_get_block_at(core->analysis, 0x9109);
	mu_assert_notnull(shared_ret, "shared ret split into own block");
	mu_assert_eq(shared_ret->jump, UT64_MAX, "shared ret not falsely rewritten to 0x9130");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x9130), "spurious ret target block not created");
	hint = rz_analysis_hint_get(core->analysis, 0x9109);
	mu_assert_true(!hint || hint->jump == UT64_MAX, "no spurious jump hint on shared ret");
	rz_analysis_hint_free(hint);
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_config_max_window_clamp(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_i(core->config, "analysis.deobf.max_window", 0);
	mu_assert_eq(rz_config_get_i(core->config, "analysis.deobf.max_window"), 1, "clamped low value synced to config node");
	mu_assert_eq(rz_analysis_get_options(core->analysis)->deobf_max_window, 1, "clamped low value synced to analysis opt");

	rz_config_set_i(core->config, "analysis.deobf.max_window", 999);
	mu_assert_eq(rz_config_get_i(core->config, "analysis.deobf.max_window"), 256, "clamped high value synced to config node");
	mu_assert_eq(rz_analysis_get_options(core->analysis)->deobf_max_window, 256, "clamped high value synced to analysis opt");

	rz_core_free(core);
	mu_end;
}

static void add_test_bin_section(RzBinObject *obj, const char *name, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return;
	}
	sec->name = rz_str_dup(name);
	sec->vaddr = vaddr;
	sec->vsize = vsize;
	sec->size = vsize;
	sec->perm = perm;
	sec->is_segment = false;
	rz_pvector_push(obj->sections, sec);
}

bool test_cfg_repair_bin_sections_rebase_and_perms(void) {
	/*
	 * Simulate a PIE/rebased binary (baddr_shift = 0x400000) mapped into a single RX IO map:
	 *   .text                 : vaddr 0x1000 -> 0x401000 (RZ_PERM_RX)
	 *   .rodata               : vaddr 0x2000 -> 0x402000 (RZ_PERM_R)
	 *   __DATA_CONST.__auth_got: vaddr 0x3000 -> 0x403000 (RZ_PERM_R, dynamic reloc section)
	 */
	const ut64 baddr = 0x400000;
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_b(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x4000", RZ_PERM_RWX, baddr);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x4000", baddr);
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, baddr, 0, false);
		opt.filename = "rebased_test";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	mu_assert_notnull(bf, "bin file");
	mu_assert_notnull(bf->o, "bin object");

	bf->o->baddr_shift = baddr;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	add_test_bin_section(bf->o, ".text", 0x1000, 0x1000, RZ_PERM_RX);
	add_test_bin_section(bf->o, ".rodata", 0x2000, 0x1000, RZ_PERM_R);
	add_test_bin_section(bf->o, "__DATA_CONST.__auth_got", 0x3000, 0x1000, RZ_PERM_R);

	/* Ensure IO map is RX so non-X target rejection must come from section perm check */
	RzIOMap *map = rz_io_map_get(core->io, baddr + 0x1000);
	mu_assert_notnull(map, "io map");
	map->perm = RZ_PERM_RX;

	/*
	 * 0x401000: mov rax, qword [rip + 0xff9] ; reads [0x402000] = 0x401030 (.rodata)
	 * 0x401007: jmp rax
	 * 0x401030: ret
	 * 0x401100: mov rax, qword [rip + 0x1ef9]; reads [0x403000] = 0x401030 (__auth_got)
	 * 0x401107: jmp rax
	 */
	ut8 ro_fn[] = { 0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xff, 0xe0 };
	ut8 got_fn[] = { 0x48, 0x8b, 0x05, 0xf9, 0x1e, 0x00, 0x00, 0xff, 0xe0 };
	ut8 ret_op[] = { 0xc3 };
	ut8 ptr_buf[8];
	rz_write_le64(ptr_buf, baddr + 0x1030);

	map->perm = RZ_PERM_RWX;
	rz_io_write_at(core->io, baddr + 0x1000, ro_fn, sizeof(ro_fn));
	rz_io_write_at(core->io, baddr + 0x1030, ret_op, sizeof(ret_op));
	rz_io_write_at(core->io, baddr + 0x1100, got_fn, sizeof(got_fn));
	rz_io_write_at(core->io, baddr + 0x2000, ptr_buf, sizeof(ptr_buf));
	rz_io_write_at(core->io, baddr + 0x3000, ptr_buf, sizeof(ptr_buf));
	map->perm = RZ_PERM_RX;

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.deobf.cfg", true);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);

	/* Target validation must accept .text (RX) and reject .rodata (R-only inside RX IO map),
	 * header addresses outside sections, and unmapped gaps. */
	mu_assert_true(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x1030), ".text target accepted");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x2000), ".rodata target rejected despite RX IO map");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x0040), "header address outside sections rejected");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x9000), "unmapped address rejected");

	/* Rebased .rodata pointer load resolves */
	rz_core_analysis_fcn(core, baddr + 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_ro = rz_analysis_get_block_at(core->analysis, baddr + 0x1000);
	mu_assert_notnull(b_ro, "rodata bb");
	mu_assert_eq(b_ro->jump, baddr + 0x1030, "rebased .rodata indirect jump resolves");

	/* Mach-O __DATA_CONST.__auth_got pointer load is rejected */
	rz_core_analysis_fcn(core, baddr + 0x1100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_got = rz_analysis_get_block_at(core->analysis, baddr + 0x1100);
	mu_assert_notnull(b_got, "auth_got bb");
	mu_assert_eq(b_got->jump, UT64_MAX, "Mach-O __auth_got indirect jump stays unresolved");

	/* Physical mode (io.va=false) skips virtual section checks */
	core->io->va = false;
	mu_assert_true(rz_analysis_cfg_repair_is_valid_target(core->analysis, 0x40), "io.va=false validates against physical desc bounds");
	core->io->va = true;

	rz_core_free(core);
	mu_end;
}

static RzCore *setup_bin_mem_core(ut64 baddr, ut64 map_size, RzBinFile **bf_out) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	char uri[64];
	rz_strf(uri, "malloc://%" PFMT64u, map_size);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, baddr);
	if (!cf) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, uri, baddr);
	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, baddr, 0, false);
		opt.filename = "synthetic_bin_test";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		return NULL;
	}
	bf->o->baddr_shift = baddr;
	bf->o->opts.baseaddr = baddr;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	*bf_out = bf;
	return core;
}

static void add_test_bin_segment(RzBinObject *obj, const char *name, ut64 vaddr, ut64 vsize, ut32 perm) {
	RzBinSection *seg = RZ_NEW0(RzBinSection);
	if (!seg) {
		return;
	}
	seg->name = rz_str_dup(name);
	seg->vaddr = vaddr;
	seg->vsize = vsize;
	seg->size = vsize;
	seg->perm = perm;
	seg->is_segment = true;
	rz_pvector_push(obj->sections, seg);
}

bool test_cfg_repair_bin_ro_reloc_iat_and_sectionless(void) {
	const ut64 baddr = 0x500000;
	RzBinFile *bf = NULL;
	RzCore *core = setup_bin_mem_core(baddr, 0x6000, &bf);
	mu_assert_notnull(core, "core");

	/* Sections with an unmapped inter-section gap [0x1500..0x2000) */
	add_test_bin_section(bf->o, ".text", 0x1000, 0x500, RZ_PERM_RX);
	add_test_bin_section(bf->o, ".rodata", 0x2000, 0x1000, RZ_PERM_R);
	add_test_bin_section(bf->o, ".data.rel.ro.local", 0x3000, 0x1000, RZ_PERM_R);
	add_test_bin_section(bf->o, "1.__DATA_CONST.__const", 0x4000, 0x1000, RZ_PERM_R);

	/* Dynamic reloc at unshifted 0x2100 (VA 0x502100) inside .rodata */
	RzPVector *relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_notnull(relocs, "relocs vec");
	RzBinReloc *rel = RZ_NEW0(RzBinReloc);
	mu_assert_notnull(rel, "reloc");
	rel->vaddr = 0x2100;
	rel->type = RZ_BIN_RELOC_64;
	rz_pvector_push(relocs, rel);
	rz_bin_reloc_storage_free(bf->o->relocs);
	bf->o->relocs = rz_bin_reloc_storage_new(relocs);

	/* Imported symbol at unshifted 0x2200 (VA 0x502200) inside .rodata,
	 * plus a normal non-imported symbol and a PE CFG guard symbol at 0x2600.
	 */
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	RzBinSymbol *norm_sym = RZ_NEW0(RzBinSymbol);
	mu_assert_notnull(norm_sym, "norm sym");
	norm_sym->name = rz_str_dup("ro_table");
	norm_sym->is_imported = false;
	norm_sym->vaddr = 0x2000;
	rz_pvector_push(bf->o->symbols, norm_sym);

	RzBinSymbol *imp_sym = RZ_NEW0(RzBinSymbol);
	mu_assert_notnull(imp_sym, "imp sym");
	imp_sym->name = rz_str_dup("imp.kernel32.ExitProcess");
	imp_sym->is_imported = true;
	imp_sym->vaddr = 0x2200;
	rz_pvector_push(bf->o->symbols, imp_sym);

	RzBinSymbol *guard_sym = RZ_NEW0(RzBinSymbol);
	mu_assert_notnull(guard_sym, "guard sym");
	guard_sym->name = rz_str_dup("__guard_dispatch_icall_fptr");
	guard_sym->is_imported = false;
	guard_sym->vaddr = 0x2600;
	rz_pvector_push(bf->o->symbols, guard_sym);

	/* PE IMAGE_DIRECTORY_ENTRY_IAT [0x2300..0x2320) and LOAD_CONFIG at RVA 0x2400
	 * pointing GuardCFCheckDispatch (+0x78) to slot VA baddr+0x2500.
	 */
	RzStructuredData *sd = rz_structured_data_new_map();
	RzStructuredData *pe64 = rz_structured_data_map_add_map(sd, "pe64");
	RzStructuredData *iat = rz_structured_data_map_add_map(pe64, "IMAGE_DIRECTORY_ENTRY_IAT");
	rz_structured_data_map_add_unsigned(iat, "VirtualAddress", 0x2300, true);
	rz_structured_data_map_add_unsigned(iat, "Size", 0x20, false);
	RzStructuredData *lc = rz_structured_data_map_add_map(pe64, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG");
	rz_structured_data_map_add_unsigned(lc, "VirtualAddress", 0x2400, true);
	rz_structured_data_map_add_unsigned(lc, "Size", 0x80, false);
	rz_structured_data_free(bf->o->structured_data);
	bf->o->structured_data = sd;

	RzIOMap *map = rz_io_map_get(core->io, baddr + 0x1000);
	mu_assert_notnull(map, "io map");
	map->perm = RZ_PERM_RWX;

	/* Target ret at baddr + 0x10a0 */
	ut8 ret_op[] = { 0xc3 };
	rz_io_write_at(core->io, baddr + 0x10a0, ret_op, sizeof(ret_op));
	ut8 ptr_buf[8];
	rz_write_le64(ptr_buf, baddr + 0x10a0);

	/* Populate LoadConfig GuardCFCheckDispatch at RVA 0x2400 + 0x78 with unshifted slot VA 0x2500 */
	ut8 lc_buf[0x80];
	memset(lc_buf, 0, sizeof(lc_buf));
	rz_write_le64(lc_buf + 0x78, 0x2500ULL);
	rz_io_write_at(core->io, baddr + 0x2400, lc_buf, sizeof(lc_buf));

	/* Write pointer to 0x5010a0 at each RO test slot */
	const ut64 slots[] = { 0x2000, 0x2100, 0x2104, 0x2200, 0x2300, 0x2500, 0x2600, 0x3000, 0x4000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(slots); i++) {
		if (slots[i] == 0x2104) {
			/* Partial overlap into 8-byte reloc starting at 0x2100 */
			ut8 lo32[4];
			rz_write_le32(lo32, (ut32)(baddr + 0x10a0));
			rz_io_write_at(core->io, baddr + 0x2104, lo32, sizeof(lo32));
			continue;
		}
		rz_io_write_at(core->io, baddr + slots[i], ptr_buf, sizeof(ptr_buf));
	}
	/* Emit mov rax, [rip + disp]; jmp rax stubs (or 32-bit mov eax, [rip + disp] for 0x2104) */
	for (size_t i = 0; i < RZ_ARRAY_SIZE(slots); i++) {
		ut64 fn_rva = 0x1000 + i * 0x10;
		if (slots[i] == 0x2104) {
			st32 disp = (st32)((st64)slots[i] - (st64)(fn_rva + 6));
			ut8 stub32[8] = { 0x8b, 0x05, 0, 0, 0, 0, 0xff, 0xe0 };
			rz_write_le32(stub32 + 2, (ut32)disp);
			rz_io_write_at(core->io, baddr + fn_rva, stub32, sizeof(stub32));
			continue;
		}
		st32 disp = (st32)((st64)slots[i] - (st64)(fn_rva + 7));
		ut8 stub[9] = { 0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xff, 0xe0 };
		rz_write_le32(stub + 3, (ut32)disp);
		rz_io_write_at(core->io, baddr + fn_rva, stub, sizeof(stub));
	}
	map->perm = RZ_PERM_RX;

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.deobf.cfg", true);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);

	/* Gap between .text and .rodata rejected even inside RX IO map */
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x1800), "inter-section gap rejected");

	/* Clean .rodata slot resolves */
	rz_core_analysis_fcn(core, baddr + 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_clean = rz_analysis_get_block_at(core->analysis, baddr + 0x1000);
	mu_assert_notnull(b_clean, "clean rodata bb");
	mu_assert_eq(b_clean->jump, baddr + 0x10a0, "clean .rodata slot resolves");

	/* Reloc (exact & partial overlap), imported symbol, PE IAT, LoadConfig GuardCF,
	 * GuardCF symbol, .data.rel.ro.local, and __DATA_CONST.__const all rejected.
	 */
	const char *reject_labels[] = {
		"reloc-overlapping .rodata slot rejected",
		"partial-reloc-overlapping .rodata slot rejected",
		"imported-symbol .rodata slot rejected",
		"PE IMAGE_DIRECTORY_ENTRY_IAT slot rejected",
		"PE LoadConfig GuardCFCheckDispatch slot rejected",
		"PE __guard_dispatch_icall_fptr symbol slot rejected",
		".data.rel.ro.local section rejected",
		"Mach-O __DATA_CONST.__const section rejected",
	};
	for (size_t i = 1; i < RZ_ARRAY_SIZE(slots); i++) {
		ut64 fn_va = baddr + 0x1000 + i * 0x10;
		rz_core_analysis_fcn(core, fn_va, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
		RzAnalysisBlock *bb = rz_analysis_get_block_at(core->analysis, fn_va);
		mu_assert_notnull(bb, reject_labels[i - 1]);
		mu_assert_eq(bb->jump, UT64_MAX, reject_labels[i - 1]);
	}
	rz_core_free(core);

	/* Sectionless ELF fallback: only segments (is_segment=true), zero non-segment sections */
	bf = NULL;
	core = setup_bin_mem_core(baddr, 0x4000, &bf);
	mu_assert_notnull(core, "sectionless core");
	add_test_bin_segment(bf->o, "LOAD0", 0x1000, 0x1000, RZ_PERM_RX);
	add_test_bin_segment(bf->o, "LOAD1", 0x2000, 0x1000, RZ_PERM_R);

	map = rz_io_map_get(core->io, baddr + 0x1000);
	mu_assert_notnull(map, "sectionless map");
	map->perm = RZ_PERM_RWX;
	ut8 seg_fn[] = { 0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xff, 0xe0 }; /* [baddr+0x2000] */
	rz_io_write_at(core->io, baddr + 0x1000, seg_fn, sizeof(seg_fn));
	rz_io_write_at(core->io, baddr + 0x1030, ret_op, sizeof(ret_op));
	rz_write_le64(ptr_buf, baddr + 0x1030);
	rz_io_write_at(core->io, baddr + 0x2000, ptr_buf, sizeof(ptr_buf));
	map->perm = RZ_PERM_RX;

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.deobf.cfg", true);
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);

	mu_assert_true(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x1030), "sectionless RX segment accepted");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x2000), "sectionless R-only segment rejected");
	mu_assert_false(rz_analysis_cfg_repair_is_valid_target(core->analysis, baddr + 0x3500), "sectionless outside-segment rejected");

	rz_core_analysis_fcn(core, baddr + 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisBlock *b_seg = rz_analysis_get_block_at(core->analysis, baddr + 0x1000);
	mu_assert_notnull(b_seg, "sectionless ro bb");
	mu_assert_eq(b_seg->jump, baddr + 0x1030, "sectionless RO segment indirect jump resolves");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_trycatch_handler_preserved(void) {
	/*
	 * Function with opaque jz (prunes dead fallthrough 0x401004) AND a trycatch handler at 0x401040.
	 * The trycatch handler BB must NOT be pruned by cfg_repair_prune_unreachable_bbs().
	 */
	const ut64 baddr = 0x400000;
	RzBinFile *bf = NULL;
	RzCore *core = setup_bin_mem_core(baddr, 0x2000, &bf);
	mu_assert_notnull(core, "trycatch core");

	add_test_bin_section(bf->o, ".text", 0x1000, 0x1000, RZ_PERM_RX);
	if (!bf->o->trycatch) {
		bf->o->trycatch = rz_pvector_new((RzPVectorFree)rz_bin_trycatch_free);
	}
	RzBinTrycatch *tc = rz_bin_trycatch_new(0, baddr + 0x1000, baddr + 0x1020, baddr + 0x1040, 0);
	mu_assert_notnull(tc, "trycatch entry");
	rz_pvector_push(bf->o->trycatch, tc);

	RzIOMap *map = rz_io_map_get(core->io, baddr + 0x1000);
	mu_assert_notnull(map, "io map");
	map->perm = RZ_PERM_RWX;
	const ut8 entry_seq[] = {
		0x31, 0xc0, /* 0x401000: xor eax, eax */
		0x74, 0x0c, /* 0x401002: jz 0x401010 (always taken) */
		0xb8, 0x09, 0x00, 0x00, 0x00, 0xc3 /* 0x401004: dead mov eax, 9; ret */
	};
	const ut8 live_seq[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 }; /* 0x401010 */
	const ut8 catch_seq[] = { 0xb8, 0xff, 0x00, 0x00, 0x00, 0xc3 }; /* 0x401040 */
	rz_io_write_at(core->io, baddr + 0x1000, entry_seq, sizeof(entry_seq));
	rz_io_write_at(core->io, baddr + 0x1010, live_seq, sizeof(live_seq));
	rz_io_write_at(core->io, baddr + 0x1040, catch_seq, sizeof(catch_seq));
	map->perm = RZ_PERM_RX;

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.trycatch", true);
	rz_config_set_b(core->config, "analysis.deobf.cfg", true);

	rz_core_analysis_fcn(core, baddr + 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, baddr + 0x1000);
	mu_assert_notnull(fcn, "trycatch fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "entry + live + trycatch handler preserved (dead branch pruned)");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, baddr + 0x1004), "dead fallthrough pruned");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, baddr + 0x1010), "live branch kept");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, baddr + 0x1040), "trycatch handler preserved");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_mjmp_not_folded_by_trampoline(void) {
	/*
	 * Indirect memory jump (MJMP) must NOT be collapsed as a direct JMP trampoline:
	 *   0x9500: test eax, eax              ; 85 c0
	 *   0x9502: jz 0x9510                  ; 74 0c
	 *   0x9504: ret                        ; c3
	 *   0x9510: jmp qword [rip + 0x0a]     ; ff 25 0a 00 00 00 -> [0x9520] = 0x9530
	 *   0x9520: dq 0x9530
	 *   0x9530: mov eax, 1; ret            ; b8 01 00 00 00 c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 entry[] = { 0x85, 0xc0, 0x74, 0x0c, 0xc3 };
	const ut8 mjmp[] = { 0xff, 0x25, 0x0a, 0x00, 0x00, 0x00 };
	const ut8 tgt[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, entry, sizeof(entry));
	memcpy(code + 0x10, mjmp, sizeof(mjmp));
	rz_write_le64(code + 0x20, 0x9530ULL);
	memcpy(code + 0x30, tgt, sizeof(tgt));

	RzCore *core = setup_mem_core("x86", 64, 0x9500, code, sizeof(code), true);
	mu_assert_notnull(core, "mjmp core");
	rz_config_set_b(core->config, "analysis.deobf.ro_mem", true);
	rz_core_analysis_fcn(core, 0x9500, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x9500);
	mu_assert_notnull(b0, "entry bb");
	mu_assert_eq(b0->jump, 0x9510, "MJMP block not bypassed by trampoline pass");
	RzAnalysisBlock *bm = rz_analysis_get_block_at(core->analysis, 0x9510);
	mu_assert_notnull(bm, "MJMP block preserved");
	mu_assert_eq(bm->jump, 0x9530, "MJMP target resolved via RO mem");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x9530), "MJMP target block analyzed");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_complementary_jcc_jncc_x64(void) {
	/*
	 * Positive 1: jz T; jnz T with unknown flags (test edi, edi) -> folds unconditionally to T,
	 * pruning jnz block and dead junk between jnz and T:
	 *   0xa000: test edi, edi     ; 85 ff
	 *   0xa002: jz 0xa020         ; 74 1c
	 *   0xa004: jnz 0xa020        ; 75 1a
	 *   0xa006: junk              ; e8 ff ff ff ff
	 *   0xa020: mov eax, 42; ret  ; b8 2a 00 00 00 c3
	 */
	ut8 code[0x40];
	memset(code, 0x90, sizeof(code));
	const ut8 pair1[] = { 0x85, 0xff, 0x74, 0x1c, 0x75, 0x1a, 0xe8, 0xff, 0xff, 0xff, 0xff };
	const ut8 tgt1[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, pair1, sizeof(pair1));
	memcpy(code + 0x20, tgt1, sizeof(tgt1));

	RzCore *core = setup_mem_core("x86", 64, 0xa000, code, sizeof(code), true);
	mu_assert_notnull(core, "jz/jnz core");
	rz_core_analysis_fcn(core, 0xa000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0xa000);
	mu_assert_notnull(fcn, "jz/jnz fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "jz/jnz + junk collapsed to 2 BBs");
	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0xa000);
	mu_assert_notnull(b0, "jz/jnz entry bb");
	mu_assert_eq(b0->jump, 0xa020, "jz/jnz folds jump to 0xa020");
	mu_assert_eq(b0->fail, UT64_MAX, "jz/jnz clears fail edge");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xa004), "jnz block pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xa006), "junk block pruned");
	RzAnalysisHint *hint = rz_analysis_hint_get(core->analysis, 0xa002);
	mu_assert_notnull(hint, "hint recorded on jz");
	mu_assert_eq(hint->jump, 0xa020, "hint jump matches folded target");
	rz_analysis_hint_free(hint);
	rz_core_free(core);

	/*
	 * Positive 2: De Morgan complementary pair ja T; jbe T with unknown flags:
	 *   0xa100: cmp edi, esi      ; 39 f7
	 *   0xa102: ja 0xa120         ; 77 1c
	 *   0xa104: jbe 0xa120        ; 76 1a
	 *   0xa106: junk              ; cc cc cc cc
	 *   0xa120: mov eax, 5; ret   ; b8 05 00 00 00 c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 pair2[] = { 0x39, 0xf7, 0x77, 0x1c, 0x76, 0x1a, 0xcc, 0xcc, 0xcc, 0xcc };
	const ut8 tgt2[] = { 0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, pair2, sizeof(pair2));
	memcpy(code + 0x20, tgt2, sizeof(tgt2));

	core = setup_mem_core("x86", 64, 0xa100, code, sizeof(code), true);
	mu_assert_notnull(core, "ja/jbe core");
	rz_core_analysis_fcn(core, 0xa100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	fcn = rz_analysis_get_function_at(core->analysis, 0xa100);
	mu_assert_notnull(fcn, "ja/jbe fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "ja/jbe collapsed to 2 BBs");
	b0 = rz_analysis_get_block_at(core->analysis, 0xa100);
	mu_assert_notnull(b0, "ja/jbe bb0");
	mu_assert_eq(b0->jump, 0xa120, "ja/jbe jump folded to 0xa120");
	mu_assert_eq(b0->fail, UT64_MAX, "ja/jbe fail cleared");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xa104), "jbe block pruned");
	rz_core_free(core);

	/*
	 * Negative: non-complementary jbe T; jg T (unsigned <= vs signed >) must NOT be folded!
	 *   0xa200: cmp edi, esi      ; 39 f7
	 *   0xa202: jbe 0xa220        ; 76 1c
	 *   0xa204: jg 0xa220         ; 7f 1a
	 *   0xa206: mov eax, 2; ret   ; b8 02 00 00 00 c3
	 *   0xa220: mov eax, 1; ret   ; b8 01 00 00 00 c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 non_comp[] = { 0x39, 0xf7, 0x76, 0x1c, 0x7f, 0x1a, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 tgt3[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, non_comp, sizeof(non_comp));
	memcpy(code + 0x20, tgt3, sizeof(tgt3));

	core = setup_mem_core("x86", 64, 0xa200, code, sizeof(code), true);
	mu_assert_notnull(core, "jbe/jg core");
	rz_core_analysis_fcn(core, 0xa200, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	b0 = rz_analysis_get_block_at(core->analysis, 0xa200);
	mu_assert_notnull(b0, "jbe/jg bb0");
	mu_assert_eq(b0->jump, 0xa220, "non-complementary jbe jump intact");
	mu_assert_eq(b0->fail, 0xa204, "non-complementary jbe fail intact");
	RzAnalysisBlock *b1 = rz_analysis_get_block_at(core->analysis, 0xa204);
	mu_assert_notnull(b1, "jg block preserved");
	mu_assert_eq(b1->jump, 0xa220, "jg jump intact");
	mu_assert_eq(b1->fail, 0xa206, "jg fallthrough intact");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0xa206), "fallthrough block preserved");
	rz_core_free(core);

	/*
	 * Positive 3 (arch-independent ARM64): tbz x0, #0, 0x4314; tbnz x0, #0, 0x4314 (unknown x0)
	 *   0x4300: tbz x0, #0, 0x4314   ; a0 00 00 36  (imm14 = +5 -> +0x14)
	 *   0x4304: tbnz x0, #0, 0x4314  ; 80 00 00 37  (imm14 = +4 -> +0x10)
	 *   0x4308: mov x0, #2; ret      ; 40 00 80 d2, c0 03 5f d6 (dead)
	 *   0x4314: mov x0, #7; ret      ; e0 00 80 d2, c0 03 5f d6 (live)
	 */
	ut8 arm_code[0x30];
	memset(arm_code, 0, sizeof(arm_code));
	const ut8 arm_pair[] = {
		0xa0, 0x00, 0x00, 0x36,
		0x80, 0x00, 0x00, 0x37,
		0x40, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6,
		0x1f, 0x20, 0x03, 0xd5,
		0xe0, 0x00, 0x80, 0xd2,
		0xc0, 0x03, 0x5f, 0xd6
	};
	memcpy(arm_code, arm_pair, sizeof(arm_pair));

	core = setup_mem_core("arm", 64, 0x4300, arm_code, sizeof(arm_code), true);
	mu_assert_notnull(core, "arm64 tbz/tbnz core");
	rz_core_analysis_fcn(core, 0x4300, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	fcn = rz_analysis_get_function_at(core->analysis, 0x4300);
	mu_assert_notnull(fcn, "arm64 tbz/tbnz fcn");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "arm64 tbz/tbnz collapsed to 2 BBs");
	b0 = rz_analysis_get_block_at(core->analysis, 0x4300);
	mu_assert_notnull(b0, "arm64 tbz/tbnz bb0");
	mu_assert_eq(b0->jump, 0x4314, "arm64 tbz/tbnz jump folded to 0x4314");
	mu_assert_eq(b0->fail, UT64_MAX, "arm64 tbz/tbnz fail cleared");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4304), "arm64 tbnz block pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x4308), "arm64 dead block pruned");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_stale_xref_and_trampoline_opaque(void) {
	/*
	 * 1. Opaque NOT-TAKEN jnz must delete stale code xref to dead jump target 0xb010:
	 *   0xb000: xor eax, eax      ; 31 c0
	 *   0xb002: jnz 0xb010        ; 75 0c
	 *   0xb004: mov eax, 7; ret   ; b8 07 00 00 00 c3
	 *   0xb010: mov eax, 9; ret   ; b8 09 00 00 00 c3
	 */
	ut8 code[0x30];
	memset(code, 0x90, sizeof(code));
	const ut8 not_taken[] = { 0x31, 0xc0, 0x75, 0x0c, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 dead_blk[] = { 0xb8, 0x09, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, not_taken, sizeof(not_taken));
	memcpy(code + 0x10, dead_blk, sizeof(dead_blk));

	RzCore *core = setup_mem_core("x86", 64, 0xb000, code, sizeof(code), true);
	mu_assert_notnull(core, "stale xref core");
	rz_core_analysis_fcn(core, 0xb000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0xb000);
	mu_assert_notnull(b0, "stale xref bb0");
	mu_assert_eq(b0->jump, 0xb004, "not-taken opaque jnz folds to fallthrough 0xb004");
	mu_assert_eq(b0->fail, UT64_MAX, "fail edge cleared");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xb010), "dead jump target pruned");

	RzList *dead_xrefs = rz_analysis_xrefs_get_to(core->analysis, 0xb010);
	mu_assert_null(dead_xrefs, "stale code xref to dead target 0xb010 deleted");
	RzList *live_xrefs = rz_analysis_xrefs_get_to(core->analysis, 0xb004);
	mu_assert_notnull(live_xrefs, "live code xref to 0xb004 recorded");
	RzAnalysisXRef *xr = rz_list_first_val(live_xrefs);
	mu_assert_notnull(xr, "live xref item");
	mu_assert_eq(xr->from, 0xb002, "live xref originates at jnz");
	rz_list_free(live_xrefs);
	rz_core_free(core);

	/*
	 * 2. Opaque taken jz targeting a trampoline must preserve trampoline-redirected bb->jump:
	 *   0xb100: xor eax, eax      ; 31 c0
	 *   0xb102: jz 0xb110         ; 74 0c  (trampoline -> 0xb120)
	 *   0xb104: mov eax, 9; ret   ; b8 09 00 00 00 c3 (dead)
	 *   0xb110: jmp 0xb120        ; eb 0e
	 *   0xb120: mov eax, 7; ret   ; b8 07 00 00 00 c3
	 */
	memset(code, 0x90, sizeof(code));
	const ut8 tramp_op[] = { 0x31, 0xc0, 0x74, 0x0c, 0xb8, 0x09, 0x00, 0x00, 0x00, 0xc3 };
	const ut8 tramp[] = { 0xeb, 0x0e };
	const ut8 real_tgt[] = { 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3 };
	memcpy(code, tramp_op, sizeof(tramp_op));
	memcpy(code + 0x10, tramp, sizeof(tramp));
	memcpy(code + 0x20, real_tgt, sizeof(real_tgt));

	core = setup_mem_core("x86", 64, 0xb100, code, sizeof(code), true);
	mu_assert_notnull(core, "tramp opaque core");
	rz_core_analysis_fcn(core, 0xb100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	b0 = rz_analysis_get_block_at(core->analysis, 0xb100);
	mu_assert_notnull(b0, "tramp opaque bb0");
	mu_assert_eq(b0->jump, 0xb120, "opaque jz keeps trampoline-redirected target 0xb120");
	mu_assert_eq(b0->fail, UT64_MAX, "dead fail edge cleared");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xb104), "dead fallthrough pruned");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0xb110), "bypassed trampoline pruned");
	dead_xrefs = rz_analysis_xrefs_get_to(core->analysis, 0xb110);
	mu_assert_null(dead_xrefs, "stale xref to bypassed trampoline 0xb110 deleted");
	rz_core_free(core);
	mu_end;
}

bool test_cfg_repair_mips_delay_slot_opaque(void) {
	/*
	 * MIPS32 big-endian opaque branch with delay slot modifying tested register:
	 *   0x4000: ori $t0, $zero, 0     ; 34 08 00 00
	 *   0x4004: beq $t0, $zero, 0x4014; 11 00 00 03 (delay=1, always taken)
	 *   0x4008: ori $t0, $zero, 1     ; 34 08 00 01 (delay slot — runs after beq test)
	 *   0x400c: jr $ra; nop           ; 03 e0 00 08, 00 00 00 00 (dead)
	 *   0x4014: jr $ra; nop           ; 03 e0 00 08, 00 00 00 00 (live)
	 */
	ut8 code[0x30];
	memset(code, 0, sizeof(code));
	const ut8 seq[] = {
		0x34, 0x08, 0x00, 0x00,
		0x11, 0x00, 0x00, 0x03,
		0x34, 0x08, 0x00, 0x01,
		0x03, 0xe0, 0x00, 0x08,
		0x00, 0x00, 0x00, 0x00,
		0x03, 0xe0, 0x00, 0x08,
		0x00, 0x00, 0x00, 0x00
	};
	memcpy(code, seq, sizeof(seq));

	RzCore *core = setup_mem_core("mips", 32, 0x4000, code, sizeof(code), true);
	mu_assert_notnull(core, "mips core");
	rz_config_set_b(core->config, "cfg.bigendian", true);
	rz_core_analysis_fcn(core, 0x4000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0 = rz_analysis_get_block_at(core->analysis, 0x4000);
	mu_assert_notnull(b0, "mips bb0");
	mu_assert_eq(b0->jump, 0x4014, "MIPS delay-slot opaque beq folds to 0x4014");
	mu_assert_eq(b0->fail, UT64_MAX, "MIPS dead fallthrough cleared");
	mu_assert_null(rz_analysis_get_block_at(core->analysis, 0x400c), "MIPS dead fallthrough block pruned");
	mu_assert_notnull(rz_analysis_get_block_at(core->analysis, 0x4014), "MIPS live target block kept");

	rz_core_free(core);
	mu_end;
}

static bool test_cfg_repair_same_target_cjmp_x86(void) {
	/*
	 * Same-target conditional jump without any trampoline blocks in the function:
	 *   0x4000: test eax, eax  ; 85 c0
	 *   0x4002: jz 0x4004      ; 74 00  (jump == fail == 0x4004)
	 *   0x4004: nop            ; 90
	 *   0x4005: ret            ; c3
	 */
	ut8 code[0x20];
	memset(code, 0x90, sizeof(code));
	const ut8 seq[] = { 0x85, 0xc0, 0x74, 0x00, 0x90, 0xc3 };
	memcpy(code, seq, sizeof(seq));

	RzCore *core_on = setup_mem_core("x86", 32, 0x4000, code, sizeof(code), true);
	mu_assert_notnull(core_on, "x86 core (cfg_repair on)");
	rz_core_analysis_fcn(core_on, 0x4000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0_on = rz_analysis_get_block_at(core_on->analysis, 0x4000);
	mu_assert_notnull(b0_on, "bb0 on");
	mu_assert_eq(b0_on->jump, 0x4004, "same-target cjmp keeps jump 0x4004");
	mu_assert_eq(b0_on->fail, UT64_MAX, "same-target cjmp clears redundant fail edge");
	mu_assert_notnull(rz_analysis_get_block_at(core_on->analysis, 0x4004), "target block preserved");
	rz_core_free(core_on);

	RzCore *core_off = setup_mem_core("x86", 32, 0x4000, code, sizeof(code), false);
	mu_assert_notnull(core_off, "x86 core (cfg_repair off)");
	rz_core_analysis_fcn(core_off, 0x4000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);

	RzAnalysisBlock *b0_off = rz_analysis_get_block_at(core_off->analysis, 0x4000);
	mu_assert_notnull(b0_off, "bb0 off");
	mu_assert_eq(b0_off->jump, 0x4004, "disabled cfg_repair keeps jump");
	mu_assert_eq(b0_off->fail, 0x4004, "disabled cfg_repair leaves fail == jump");
	rz_core_free(core_off);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_cfg_repair_push_add_ret_x64);
	mu_run_test(test_cfg_repair_call_getpc_indirect_jmp_x64);
	mu_run_test(test_cfg_repair_opaque_and_non_opaque_cjmp_x64);
	mu_run_test(test_cfg_repair_disabled_by_default);
	mu_run_test(test_cfg_repair_arm64_adr_add_br);
	mu_run_test(test_cfg_repair_ro_mem_and_thunk);
	mu_run_test(test_cfg_repair_ucall_havoc_and_self_loop_x64);
	mu_run_test(test_cfg_repair_trampoline_folding_x86);
	mu_run_test(test_cfg_repair_arm64_tbz_opaque);
	mu_run_test(test_cfg_repair_shared_epilogue_not_rewritten);
	mu_run_test(test_cfg_repair_config_max_window_clamp);
	mu_run_test(test_cfg_repair_bin_sections_rebase_and_perms);
	mu_run_test(test_cfg_repair_bin_ro_reloc_iat_and_sectionless);
	mu_run_test(test_cfg_repair_trycatch_handler_preserved);
	mu_run_test(test_cfg_repair_mjmp_not_folded_by_trampoline);
	mu_run_test(test_cfg_repair_complementary_jcc_jncc_x64);
	mu_run_test(test_cfg_repair_stale_xref_and_trampoline_opaque);
	mu_run_test(test_cfg_repair_mips_delay_slot_opaque);
	mu_run_test(test_cfg_repair_same_target_cjmp_x86);
	return tests_passed != tests_run;
}

mu_main(all_tests)
