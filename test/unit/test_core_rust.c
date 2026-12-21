// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include "minunit.h"

#define RUST_TEST_RAW_BUF_SIZE        64
#define RUST_TEST_MEM_SIZE            0x3000
#define RUST_TEST_TEXT_VA             0x1000
#define RUST_TEST_TEXT_SIZE           0x100
#define RUST_TEST_RODATA_VA           0x2000
#define RUST_TEST_RODATA_SIZE         0x100
#define RUST_TEST_STR2_OFF            0x40
#define RUST_TEST_USER_MAIN_VA        0x1040
#define RUST_TEST_LANG_START_SHORT_VA 0x1020
#define RUST_TEST_LANG_START_VA       0x1080
#define RUST_TEST_ARCH_BITS_64        64
#define RUST_TEST_ARCH_BITS_32        32
#define RUST_TEST_X64_LEA_LEN         7
#define RUST_TEST_X64_CALL_LEN        5
#define RUST_TEST_X64_JMP_REL8_LEN    2
#define RUST_TEST_X64_WRAPPER_MIN_PAD 16
#define RUST_TEST_ARM64_GAP_BB_SZ     9
#define RUST_TEST_ARM64_ALIGNED_PC    0x100c
#define RUST_TEST_ARM64_INSN_SZ       4
#define RUST_TEST_ARM64_ADRP_P1_X0    0xb0000000U
#define RUST_TEST_ARM64_ADRP_P1_X1    0xb0000001U
#define RUST_TEST_ARM64_ADD_X0_0      0x91000000U
#define RUST_TEST_ARM64_ADD_X1_0      0x91000021U
#define RUST_TEST_ARM64_CMP_X0_0      0xf100001fU
#define RUST_TEST_ARM64_ADD_X0_SP_8   0x910023e0U
#define RUST_TEST_ARM64_ADR_X8_40     0x10000208U
#define RUST_TEST_ARM64_ADR_X0_40     0x10000200U
#define RUST_TEST_ARM64_STR_X8_SP_8   0xf90007e8U
#define RUST_TEST_ARM64_STR_XZR_SP_8  0xf90007ffU
#define RUST_TEST_ARM64_MOVZ_X0_0     0xd2800000U
#define RUST_TEST_ARM64_MOVZ_X1       0xd2800001U
#define RUST_TEST_ARM64_IMM16_SH      5
#define RUST_TEST_ARM64_BL_OP         0x94000000U
#define RUST_TEST_ARM64_RET           0xd65f03c0U

static RzCore *rust_test_core_new(const char *arch, const ut8 *mem, size_t mem_size) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_bool(core->config, "scr.interactive", false);
	char uri[RUST_TEST_RAW_BUF_SIZE];
	rz_strf(uri, "malloc://%" PFMTSZu, mem_size);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	if (!cf) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, uri, 0);
	rz_io_write_at(core->io, 0, mem, (int)mem_size);

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_rust";
		rz_bin_open_io(bin, &opt);
		bf = rz_bin_cur(bin);
	}
	rz_config_set_string(core->config, "asm.arch", arch);
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_64);
	if (!bf || !bf->o) {
		rz_core_free(core);
		return NULL;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}
	RzBinSection *text = RZ_NEW0(RzBinSection);
	RzBinSection *rodata = RZ_NEW0(RzBinSection);
	if (!bf->o->sections || !bf->o->strings || !text || !rodata) {
		rz_bin_section_free(text);
		rz_bin_section_free(rodata);
		rz_core_free(core);
		return NULL;
	}
	text->name = rz_str_dup(".text");
	text->vaddr = RUST_TEST_TEXT_VA;
	text->paddr = RUST_TEST_TEXT_VA;
	text->vsize = RUST_TEST_TEXT_SIZE;
	text->size = RUST_TEST_TEXT_SIZE;
	text->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, text);

	rodata->name = rz_str_dup(".rodata");
	rodata->vaddr = RUST_TEST_RODATA_VA;
	rodata->paddr = RUST_TEST_RODATA_VA;
	rodata->vsize = RUST_TEST_RODATA_SIZE;
	rodata->size = RUST_TEST_RODATA_SIZE;
	rodata->perm = RZ_PERM_R;
	rz_pvector_push(bf->o->sections, rodata);
	return core;
}

static size_t emit_x64_lea_rip(ut8 *dst, ut8 modrm, ut64 pc, ut64 target) {
	dst[0] = 0x48;
	dst[1] = 0x8d;
	dst[2] = modrm;
	rz_write_le32(dst + 3, (ut32)(st32)(target - (pc + RUST_TEST_X64_LEA_LEN)));
	return RUST_TEST_X64_LEA_LEN;
}

static size_t emit_x64_lea_rax_rip(ut8 *dst, ut64 pc, ut64 target) {
	return emit_x64_lea_rip(dst, 0x05, pc, target);
}

static size_t emit_x64_call_rel32(ut8 *dst, ut64 pc, ut64 target) {
	dst[0] = 0xe8;
	rz_write_le32(dst + 1, (ut32)(st32)(target - (pc + RUST_TEST_X64_CALL_LEN)));
	return RUST_TEST_X64_CALL_LEN;
}

static ut32 arm64_encode_bl(ut64 pc, ut64 target) {
	ut32 imm26 = (ut32)(((st64)(target - pc) >> 2) & 0x03ffffffU);
	return RUST_TEST_ARM64_BL_OP | imm26;
}

static bool test_rust_metadata_api_edge_cases(void) {
	rz_core_rust_info_free(NULL);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* No bin object loaded: returns NULL / 0 cleanly */
	mu_assert_null(rz_core_analysis_recover_rust_metadata(core), "recover without bin returns NULL");
	mu_assert_eq(rz_core_analysis_resolve_rust_strings(core), 0, "resolve_rust_strings without bin");

	/* Raw IO buffer with no bin object */
	RzCoreFile *cf = rz_core_file_open(core, "malloc://64", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc://64");
	mu_assert_notnull(rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0, RUST_TEST_RAW_BUF_SIZE), "map malloc://64");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	mu_assert_null(rz_core_analysis_recover_rust_metadata(core), "recover on raw buffer returns NULL");
	mu_assert_eq(rz_core_analysis_resolve_rust_strings(core), 0, "resolve_rust_strings on raw buffer");

	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_indirect_jmp_resets_stack_slots(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s1 = "stack_pair_ok";
	const char *s2 = "stale_after_jmp";
	const ut64 s1_va = RUST_TEST_RODATA_VA;
	const ut64 s2_va = RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF;
	memcpy(mem + s1_va, s1, strlen(s1));
	memcpy(mem + s2_va, s2, strlen(s2));

	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	/* Valid stack pair: lea rax, [s1]; mov [rsp+0x10], rax; mov qword [rsp+0x18], len(s1) */
	size_t n = emit_x64_lea_rax_rip(p, pc, s1_va);
	p += n;
	pc += n;
	const ut8 store_ptr1[] = { 0x48, 0x89, 0x44, 0x24, 0x10 };
	memcpy(p, store_ptr1, sizeof(store_ptr1));
	p += sizeof(store_ptr1);
	pc += sizeof(store_ptr1);
	const ut8 store_len1_hdr[] = { 0x48, 0xc7, 0x44, 0x24, 0x18 };
	memcpy(p, store_len1_hdr, sizeof(store_len1_hdr));
	p += sizeof(store_len1_hdr);
	rz_write_le32(p, (ut32)strlen(s1));
	p += sizeof(ut32);
	pc += sizeof(store_len1_hdr) + sizeof(ut32);

	/* Indirect JMP between ptr store and len store must clear stack slots */
	n = emit_x64_lea_rax_rip(p, pc, s2_va);
	p += n;
	pc += n;
	const ut8 store_ptr2[] = { 0x48, 0x89, 0x44, 0x24, 0x20 };
	memcpy(p, store_ptr2, sizeof(store_ptr2));
	p += sizeof(store_ptr2);
	pc += sizeof(store_ptr2);
	const ut8 jmp_rax[] = { 0xff, 0xe0 };
	memcpy(p, jmp_rax, sizeof(jmp_rax));
	p += sizeof(jmp_rax);
	pc += sizeof(jmp_rax);
	const ut8 store_len2_hdr[] = { 0x48, 0xc7, 0x44, 0x24, 0x28 };
	memcpy(p, store_len2_hdr, sizeof(store_len2_hdr));
	p += sizeof(store_len2_hdr);
	rz_write_le32(p, (ut32)strlen(s2));
	p += sizeof(ut32);
	*p++ = 0xc3; /* ret */
	ut64 bb_size = (ut64)(p - (mem + RUST_TEST_TEXT_VA));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_x64",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, bb_size);
	mu_assert_notnull(fcn, "create x64 fcn");
	mu_assert_notnull(bb, "create x64 bb");
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 metadata");
	mu_assert_eq(info->code_strings_recovered, 1, "only pre-jmp stack pair recovered");
	mu_assert_notnull(rz_flag_get_i(core->flags, s1_va), "valid stack pair flagged");
	mu_assert_null(rz_flag_get_i(core->flags, s2_va), "stale post-indirect-jmp slot not paired");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm64_unaligned_gap_recovery(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	const char *s = "arm64_gap_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s, strlen(s));

	/* Uncovered gap starts at 0x1009 after a 9-byte block; code begins at 4-byte aligned 0x100c */
	ut8 *p = mem + RUST_TEST_ARM64_ALIGNED_PC;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X0);
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_MOVZ_X1 | ((ut32)strlen(s) << RUST_TEST_ARM64_IMM16_SH));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.test_arm64",
		RUST_TEST_TEXT_VA, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, RUST_TEST_TEXT_VA, RUST_TEST_ARM64_GAP_BB_SZ);
	mu_assert_notnull(fcn, "create arm64 fcn");
	mu_assert_notnull(bb, "create arm64 bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 metadata");
	mu_assert_eq(info->code_strings_recovered, 1, "arm64 uncovered gap aligned to 4 bytes");
	mu_assert_notnull(rz_flag_get_i(core->flags, RUST_TEST_RODATA_VA), "arm64 gap string flagged");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_main_jmp_rel8_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");
	memset(mem + RUST_TEST_TEXT_VA, 0x90, RUST_TEST_X64_WRAPPER_MIN_PAD);

	/* Valid wrapper: lea rdi, [rip+user_main]; jmp rel8 lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	size_t n = emit_x64_lea_rip(p, 0x3d, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	p[0] = 0xeb;
	p[1] = (ut8)(st8)(RUST_TEST_LANG_START_SHORT_VA - (pc + RUST_TEST_X64_JMP_REL8_LEN));

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x86 jmp rel8");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 jmp rel8 main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x64 jmp rel8 user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_SHORT_VA, "x64 jmp rel8 lang_start");
	mu_assert_notnull(rz_flag_get(core->flags, "sym.rust.main"), "sym.rust.main flagged");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Clobbered arg0: lea rdi, [rip+user_main]; xor edi, edi; jmp rel8 lang_start */
	memset(mem + RUST_TEST_TEXT_VA, 0x90, RUST_TEST_X64_WRAPPER_MIN_PAD);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	n = emit_x64_lea_rip(p, 0x3d, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	p[0] = 0x31; /* xor edi, edi */
	p[1] = 0xff;
	p += 2;
	pc += 2;
	p[0] = 0xeb;
	p[1] = (ut8)(st8)(RUST_TEST_LANG_START_SHORT_VA - (pc + RUST_TEST_X64_JMP_REL8_LEN));

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "clobbered rdi does not recover main");
	mu_assert_eq(info->lang_start_addr, UT64_MAX, "clobbered rdi does not recover lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x64_main_stack_fat_ptr_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	/* Stack fat-pointer wrapper: lea rax, user_main; mov [rsp+8], rax; lea rdi, [rsp+8]; lea rsi, vtable; call lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	size_t n = emit_x64_lea_rax_rip(p, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	const ut8 mov_rsp8_rax[] = { 0x48, 0x89, 0x44, 0x24, 0x08 };
	memcpy(p, mov_rsp8_rax, sizeof(mov_rsp8_rax));
	p += sizeof(mov_rsp8_rax);
	pc += sizeof(mov_rsp8_rax);
	const ut8 lea_rdi_rsp8[] = { 0x48, 0x8d, 0x7c, 0x24, 0x08 };
	memcpy(p, lea_rdi_rsp8, sizeof(lea_rdi_rsp8));
	p += sizeof(lea_rdi_rsp8);
	pc += sizeof(lea_rdi_rsp8);
	/* Writing SysV argv (rcx) after lea rdi, [rsp+8] must not clobber arg0_stack_reg */
	const ut8 mov_rcx_rbx[] = { 0x48, 0x89, 0xd9 };
	memcpy(p, mov_rcx_rbx, sizeof(mov_rcx_rbx));
	p += sizeof(mov_rcx_rbx);
	pc += sizeof(mov_rcx_rbx);
	n = emit_x64_lea_rip(p, 0x35, pc, RUST_TEST_RODATA_VA);
	p += n;
	pc += n;
	n = emit_x64_call_rel32(p, pc, RUST_TEST_LANG_START_VA);
	p += n;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new x86 fat ptr");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 fat ptr main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x64 stack fat ptr user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x64 stack fat ptr lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Overwriting [rsp+8] with non-text register rbx invalidates stack_fn_va */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	n = emit_x64_lea_rax_rip(p, pc, RUST_TEST_USER_MAIN_VA);
	p += n;
	pc += n;
	memcpy(p, mov_rsp8_rax, sizeof(mov_rsp8_rax));
	p += sizeof(mov_rsp8_rax);
	pc += sizeof(mov_rsp8_rax);
	const ut8 mov_rsp8_rbx[] = { 0x48, 0x89, 0x5c, 0x24, 0x08 };
	memcpy(p, mov_rsp8_rbx, sizeof(mov_rsp8_rbx));
	p += sizeof(mov_rsp8_rbx);
	pc += sizeof(mov_rsp8_rbx);
	memcpy(p, lea_rdi_rsp8, sizeof(lea_rdi_rsp8));
	p += sizeof(lea_rdi_rsp8);
	pc += sizeof(lea_rdi_rsp8);
	n = emit_x64_lea_rip(p, 0x35, pc, RUST_TEST_RODATA_VA);
	p += n;
	pc += n;
	n = emit_x64_call_rel32(p, pc, RUST_TEST_LANG_START_VA);
	p += n;
	*p++ = 0xc3;

	core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86 fat ptr clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x64 fat ptr clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "overwritten stack slot does not recover main");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm64_main_adr_str_sp_and_clobber(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "alloc mem");

	/* Valid ARM64 wrapper: ADR x8, user_main; STR x8, [sp, #8]; ADD x0, sp, #8; ADRP+ADD x1, vtable; BL lang_start */
	ut64 pc = RUST_TEST_TEXT_VA;
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X8_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_X8_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X1);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X1_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	/* CMP x0, #0 (SUBS xzr, x0, #0) writes XZR (rd=31, S=1) and must not wipe SP slot */
	rz_write_le32(p, RUST_TEST_ARM64_CMP_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm adr/str");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 adr/str main");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "arm64 ADR+STR[sp] user main");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "arm64 ADR+STR[sp] lang_start");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Stack slot overwritten by STR xzr, [sp, #8] must invalidate stack_fn_va */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X8_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_X8_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_STR_XZR_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X0_SP_8);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADRP_P1_X1);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_ADD_X1_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	/* CMP x0, #0 (SUBS xzr, x0, #0) writes XZR (rd=31, S=1) and must not wipe SP slot */
	rz_write_le32(p, RUST_TEST_ARM64_CMP_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(core, "rust_test_core_new arm str clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 str clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "STR xzr clobbers tracked stack slot");
	rz_core_rust_info_free(info);
	rz_core_free(core);

	/* Direct ADR x0 clobbered by MOVZ x0, #0 must invalidate x0 */
	memset(mem + RUST_TEST_TEXT_VA, 0, RUST_TEST_TEXT_SIZE);
	pc = RUST_TEST_TEXT_VA;
	p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p, RUST_TEST_ARM64_ADR_X0_40);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_MOVZ_X0_0);
	p += RUST_TEST_ARM64_INSN_SZ;
	pc += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, arm64_encode_bl(pc, RUST_TEST_LANG_START_VA));
	p += RUST_TEST_ARM64_INSN_SZ;
	rz_write_le32(p, RUST_TEST_ARM64_RET);

	core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm movz clobber");
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm64 movz clobber metadata");
	mu_assert_eq(info->main_addr, UT64_MAX, "MOVZ x0 clobbers ADR x0 candidate");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_x86_32_strings_and_main(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_pic[] = "rust_x86_32_pic_str";
	static const char s_push[] = "rust_x86_32_push_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s_pic, sizeof(s_pic) - 1);
	memcpy(mem + RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF, s_push, sizeof(s_push) - 1);

	/*
	 * main @ 0x1000: PIC lang_start_internal wrapper + code &str literals:
	 *   call $+5; pop ebx; add ebx, 0x1000  -> ebx = 0x2005 (GOT)
	 *   lea edx, [ebx - 0x1005 + 0x40]      -> edx = 0x1040 (user_main)
	 *   mov [ebp - 0xc], edx
	 *   lea edx, [ebx - 5]                  -> edx = 0x2000 (vtable in .rodata)
	 *   lea esi, [ebp - 0xc]
	 *   push edx; push esi; call 0x1080     -> lang_start_internal
	 *   ret
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	// call $+5 (0x1005)
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	// pop ebx (ebx = 0x1005)
	*p++ = 0x5b;
	// add ebx, 0x1000 (ebx = 0x2005)
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x1000);
	p += 4;
	// lea edx, [ebx + (0x1040 - 0x2005)]
	*p++ = 0x8d;
	*p++ = 0x93;
	rz_write_le32(p, (ut32)(RUST_TEST_USER_MAIN_VA - 0x2005));
	p += 4;
	// mov [ebp - 0xc], edx
	*p++ = 0x89;
	*p++ = 0x55;
	*p++ = 0xf4;
	// lea edx, [ebx - 5] -> 0x2000 (.rodata vtable)
	*p++ = 0x8d;
	*p++ = 0x93;
	rz_write_le32(p, (ut32)(RUST_TEST_RODATA_VA - 0x2005));
	p += 4;
	// lea esi, [ebp - 0xc]
	*p++ = 0x8d;
	*p++ = 0x75;
	*p++ = 0xf4;
	// push edx; push esi; call 0x1080; ret
	*p++ = 0x52;
	*p++ = 0x56;
	ut64 call_pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(RUST_TEST_LANG_START_VA - (call_pc + 5)));
	p += 4;
	*p++ = 0xc3;

	/* user_main @ 0x1040: PIC LEA + MOV imm32 &str, and cdecl PUSH len; PUSH ptr &str */
	p = mem + RUST_TEST_USER_MAIN_VA;
	// call $+5 (0x1045); pop ebx; add ebx, 0xfbb -> ebx = 0x2000
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x5b;
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x2000 - 0x1045);
	p += 4;
	// lea eax, [ebx + 0] (0x2000); mov edx, len(s_pic)
	*p++ = 0x8d;
	*p++ = 0x83;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_pic) - 1));
	p += 4;
	// push imm8 len(s_push); push imm32 (0x2040)
	*p++ = 0x6a;
	*p++ = (ut8)(sizeof(s_push) - 1);
	*p++ = 0x68;
	rz_write_le32(p, RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF);
	p += 4;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 rust metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x86-32 PIC user main recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x86-32 PIC lang_start recovered");
	mu_assert_true(info->code_strings_recovered >= 2, "x86-32 PIC + push code strings recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA),
		"x86-32 PIC string registered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA + RUST_TEST_STR2_OFF),
		"x86-32 push string registered");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm32_strings_and_main(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_arm[] = "rust_arm32_literal";
	memcpy(mem + RUST_TEST_RODATA_VA, s_arm, sizeof(s_arm) - 1);

	/*
	 * main @ 0x1000: ARM32 PIC literal-pool lang_start_internal wrapper:
	 *   0x1000: ldr r0, [pc, #0x24]   ; lit @ 0x102c = 0x1040 - 0x1010 = 0x30
	 *   0x1004: ldr r1, [pc, #0x24]   ; lit @ 0x1030 = 0x2000 - 0x1018 = 0xfe8
	 *   0x1008: add r0, pc, r0        ; pc+8 = 0x1010 -> r0 = 0x1040
	 *   0x100c: str r0, [sp, #4]
	 *   0x1010: add r1, pc, r1        ; pc+8 = 0x1018 -> r1 = 0x2000 (.rodata vtable)
	 *   0x1014: add r0, sp, #4
	 *   0x1018: bl  0x1080            ; lang_start_internal
	 *   0x101c: bx  lr
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, 0xe59f0024U); // ldr r0, [pc, #0x24]
	rz_write_le32(p + 0x04, 0xe59f1024U); // ldr r1, [pc, #0x24]
	rz_write_le32(p + 0x08, 0xe08f0000U); // add r0, pc, r0
	rz_write_le32(p + 0x0c, 0xe58d0004U); // str r0, [sp, #4]
	rz_write_le32(p + 0x10, 0xe08f1001U); // add r1, pc, r1
	rz_write_le32(p + 0x14, 0xe28d0004U); // add r0, sp, #4
	// bl 0x1080 from 0x1018: (0x1080 - (0x1018 + 8)) >> 2 = 0x60 >> 2 = 0x18
	rz_write_le32(p + 0x18, 0xeb000018U);
	rz_write_le32(p + 0x1c, 0xe12fff1eU); // bx lr
	rz_write_le32(p + 0x2c, RUST_TEST_USER_MAIN_VA - 0x1010);
	rz_write_le32(p + 0x30, RUST_TEST_RODATA_VA - 0x1018);

	/* user_main @ 0x1040: MOVW/MOVT r0, 0x2000; MOV r1, #len; BX LR */
	p = mem + RUST_TEST_USER_MAIN_VA;
	// movw r0, #0x2000: cond=e, 00110000, imm4=2, rd=0, imm12=0 -> 0xe3020000
	rz_write_le32(p + 0x00, 0xe3020000U);
	// movt r0, #0x0000: 0xe3400000
	rz_write_le32(p + 0x04, 0xe3400000U);
	// mov r1, #(sizeof(s_arm) - 1)
	rz_write_le32(p + 0x08, 0xe3a01000U | (ut32)(sizeof(s_arm) - 1));
	rz_write_le32(p + 0x0c, 0xe12fff1eU); // bx lr

	RzCore *core = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new arm32");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover arm32 rust metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "arm32 PIC user main recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "arm32 PIC lang_start recovered");
	mu_assert_true(info->code_strings_recovered >= 1, "arm32 code string recovered");
	mu_assert_notnull(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, RUST_TEST_RODATA_VA),
		"arm32 string registered");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_stripped_panic_noreturn_propagation(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	/* Place a core::panic::Location at 0x2000 pointing to "src/app.rs" at 0x2020 */
	static const char path[] = "src/app.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 42);
	rz_write_le32(mem + loc_va + 20, 5);

	/*
	 * Two panic sites calling stripped diverging panic fn @ 0x1060 (no RET, ends in ud2),
	 * and two sites calling a returning #[track_caller] fn @ 0x1080 (contains RET).
	 */
	const ut64 panic_fn_va = 0x1060;
	const ut64 track_caller_va = 0x1080;
	ut8 *p = mem + RUST_TEST_TEXT_VA;

	// Site 1 @ 0x1000: lea rdi, [rip + disp -> 0x2000]; call 0x1060
	ut64 pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(panic_fn_va - (pc + 5)));
	p += 4;

	// Site 2 @ 0x100c: lea rdi, [rip + disp -> 0x2000]; call 0x1060
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(panic_fn_va - (pc + 5)));
	p += 4;

	// Track-caller site 1 @ 0x1018: lea rdi, [rip + disp -> 0x2000]; call 0x1080
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(track_caller_va - (pc + 5)));
	p += 4;

	// Track-caller site 2 @ 0x1024: lea rdi, [rip + disp -> 0x2000]; call 0x1080
	pc = (ut64)(p - mem);
	*p++ = 0x48;
	*p++ = 0x8d;
	*p++ = 0x3d;
	rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
	p += 4;
	pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(track_caller_va - (pc + 5)));
	p += 4;
	*p++ = 0xc3;

	// Stripped diverging panic callee @ 0x1060: ud2 (0f 0b)
	mem[panic_fn_va] = 0x0f;
	mem[panic_fn_va + 1] = 0x0b;

	// Returning #[track_caller] callee @ 0x1080: xor eax, eax; ret
	mem[track_caller_va] = 0x31;
	mem[track_caller_va + 1] = 0xc0;
	mem[track_caller_va + 2] = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new noreturn");

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover noreturn metadata");
	mu_assert_eq(info->noreturn_panics_marked, 1, "exactly 1 diverging panic callee marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, panic_fn_va),
		"diverging panic callee marked noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, track_caller_va),
		"returning #[track_caller] callee must NOT be marked noreturn");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_noreturn_false_positive_guards(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char path[] = "src/guard.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x20;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le64(mem + loc_va, path_va);
	rz_write_le64(mem + loc_va + 8, sizeof(path) - 1);
	rz_write_le32(mem + loc_va + 16, 10);
	rz_write_le32(mem + loc_va + 20, 1);

	const ut64 helper_va = 0x1050;
	const ut64 long_ret_va = 0x1060; // >48 NOPs + call helper + ret (must NOT be noreturn)
	const ut64 ujmp_va = 0x10b0; // jmp rax (must NOT be noreturn)
	const ut64 jmp_ret_va = 0x10b8; // jmp helper (must NOT be noreturn)
	const ut64 data_only_target_va = 0x10c0; // ud2, only referenced from non-exec .rodata
	const ut64 trap_va = 0x10c8; // ud2 (noreturn)
	const ut64 tail_trap_va = 0x10d0; // jmp trap_va (fixed-point noreturn)

	// helper @ 0x1050: ret
	mem[helper_va] = 0xc3;
	// long_ret @ 0x1060: call helper; 50x nop; ret
	mem[long_ret_va] = 0xe8;
	rz_write_le32(mem + long_ret_va + 1, (ut32)(helper_va - (long_ret_va + 5)));
	memset(mem + long_ret_va + 5, 0x90, 50);
	mem[long_ret_va + 55] = 0xc3;
	// ujmp @ 0x10b0: jmp rax (ff e0)
	mem[ujmp_va] = 0xff;
	mem[ujmp_va + 1] = 0xe0;
	// jmp_ret @ 0x10b8: jmp helper
	mem[jmp_ret_va] = 0xe9;
	rz_write_le32(mem + jmp_ret_va + 1, (ut32)(helper_va - (jmp_ret_va + 5)));
	// data_only_target @ 0x10c0: ud2
	mem[data_only_target_va] = 0x0f;
	mem[data_only_target_va + 1] = 0x0b;
	// trap @ 0x10c8: ud2
	mem[trap_va] = 0x0f;
	mem[trap_va + 1] = 0x0b;
	// tail_trap @ 0x10d0: jmp trap_va
	mem[tail_trap_va] = 0xe9;
	rz_write_le32(mem + tail_trap_va + 1, (ut32)(trap_va - (tail_trap_va + 5)));

	// Call sites in .text (each with trailing ud2 so call_count >= 1 suffices)
	const ut64 targets[] = { long_ret_va, ujmp_va, jmp_ret_va, trap_va, tail_trap_va };
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		ut64 pc = (ut64)(p - mem);
		*p++ = 0x48;
		*p++ = 0x8d;
		*p++ = 0x3d;
		rz_write_le32(p, (ut32)(loc_va - (pc + 7)));
		p += 4;
		pc = (ut64)(p - mem);
		*p++ = 0xe8;
		rz_write_le32(p, (ut32)(targets[i] - (pc + 5)));
		p += 4;
		*p++ = 0x0f;
		*p++ = 0x0b;
	}

	// Non-executable bytes in .rodata @ 0x2080 decoding as: call data_only_target_va; ud2
	const ut64 data_xref_pc = RUST_TEST_RODATA_VA + 0x80;
	mem[data_xref_pc] = 0xe8;
	rz_write_le32(mem + data_xref_pc + 1, (ut32)(data_only_target_va - (data_xref_pc + 5)));
	mem[data_xref_pc + 5] = 0x0f;
	mem[data_xref_pc + 6] = 0x0b;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new noreturn guards");
	rz_analysis_xrefs_set(core->analysis, data_xref_pc, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);

	// Tier 1 symbol checks: payload/drop_in_place rejected, real panic & v0 rust_begin_unwind accepted
	const ut64 sym_payload_va = 0x10d8;
	const ut64 sym_drop_va = 0x10dc;
	const ut64 sym_real_va = 0x10e0;
	const ut64 sym_v0_va = 0x10e4;
	rz_analysis_create_function(core->analysis,
		"<std::panicking::begin_panic::PanicPayload<A> as core::panic::PanicPayload>::take_box",
		sym_payload_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"core::ptr::drop_in_place<std::panicking::begin_panic_handler::FormatStringPayload>",
		sym_drop_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"std::panicking::begin_panic::h1234", sym_real_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(core->analysis,
		"__rustc[8068f81614cfe5c]::rust_begin_unwind", sym_v0_va, RZ_ANALYSIS_FCN_TYPE_FCN);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover noreturn guards metadata");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, long_ret_va),
		"long returning callee with call must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, ujmp_va),
		"indirect-jmp thunk must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, jmp_ret_va),
		"tail-jmp to returning helper must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, data_only_target_va),
		"non-exec xref source must NOT propagate noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, trap_va),
		"trap callee marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, tail_trap_va),
		"tail-jmp to known noreturn callee marked noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, sym_payload_va),
		"PanicPayload::take_box must NOT be noreturn");
	mu_assert_false(rz_analysis_noreturn_at_addr(core->analysis, sym_drop_va),
		"drop_in_place<FormatStringPayload> must NOT be noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, sym_real_va),
		"std::panicking::begin_panic marked noreturn");
	mu_assert_true(rz_analysis_noreturn_at_addr(core->analysis, sym_v0_va),
		"v0 __rustc::rust_begin_unwind marked noreturn");

	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_rust_arm_thumb_skip_and_cret(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_arm[] = "rust_thumb_guard";
	memcpy(mem + RUST_TEST_RODATA_VA, s_arm, sizeof(s_arm) - 1);

	// Valid ARM32 MOVW/MOVT + MOV r1, #len @ 0x1000
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	rz_write_le32(p + 0x00, 0xe3020000U); // movw r0, #0x2000
	rz_write_le32(p + 0x04, 0xe3400000U); // movt r0, #0x0000
	rz_write_le32(p + 0x08, 0xe3a01000U | (ut32)(sizeof(s_arm) - 1));
	rz_write_le32(p + 0x0c, 0xe12fff1eU); // bx lr

	// Thumb mode (asm.bits == 16): ARM32 decoder must NOT run
	RzCore *thumb = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(thumb, "rust_test_core_new arm thumb");
	rz_config_set_integer(thumb->config, "asm.bits", 16);
	RzCoreRustInfo *tinfo = rz_core_analysis_recover_rust_metadata(thumb);
	mu_assert_notnull(tinfo, "recover thumb metadata");
	mu_assert_eq(tinfo->code_strings_recovered, 0, "ARM32 decoder must not run in Thumb mode");
	rz_core_rust_info_free(tinfo);
	rz_core_free(thumb);

	// ARM32 analyzed callee with conditional return popeq {r4, pc} (0x08bd8010)
	memset(mem, 0, RUST_TEST_MEM_SIZE);
	static const char path[] = "src/arm.rs";
	const ut64 loc_va = RUST_TEST_RODATA_VA;
	const ut64 path_va = RUST_TEST_RODATA_VA + 0x10;
	memcpy(mem + path_va, path, sizeof(path) - 1);
	rz_write_le32(mem + loc_va, (ut32)path_va);
	rz_write_le32(mem + loc_va + 4, (ut32)(sizeof(path) - 1));
	rz_write_le32(mem + loc_va + 8, 7);
	rz_write_le32(mem + loc_va + 12, 2);

	const ut64 cret_fn_va = 0x1040;
	rz_write_le32(mem + cret_fn_va, 0x08bd8010U); // popeq {r4, pc}
	rz_write_le32(mem + cret_fn_va + 4, 0xe7f000f0U); // udf (trap)
	// Call site @ 0x1000: bl 0x1040; bl 0x1040 (via two xrefs)
	rz_write_le32(mem + RUST_TEST_TEXT_VA, 0xeb00000eU); // bl 0x1040
	rz_write_le32(mem + RUST_TEST_TEXT_VA + 4, 0xe7f000f0U); // udf

	RzCore *arm = rust_test_core_new("arm", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(arm, "rust_test_core_new arm32 cret");
	rz_config_set_integer(arm->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	RzAnalysisFunction *fcn = rz_analysis_create_function(arm->analysis, "sym.cret_fn",
		cret_fn_va, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(arm->analysis, cret_fn_va, 8);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);
	rz_analysis_xrefs_set(arm->analysis, RUST_TEST_TEXT_VA, loc_va, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzCoreRustInfo *ainfo = rz_core_analysis_recover_rust_metadata(arm);
	mu_assert_notnull(ainfo, "recover arm32 cret metadata");
	mu_assert_false(rz_analysis_noreturn_at_addr(arm->analysis, cret_fn_va),
		"ARM32 function with conditional return (CRET) must NOT be noreturn");
	rz_core_rust_info_free(ainfo);
	rz_core_free(arm);
	mu_end;
}

static bool test_rust_x86_32_got_eax_and_clobbers(void) {
	ut8 *mem = calloc(1, RUST_TEST_MEM_SIZE);
	mu_assert_notnull(mem, "calloc mem");

	static const char s_stale[] = "stale_got_str";
	memcpy(mem + RUST_TEST_RODATA_VA, s_stale, sizeof(s_stale) - 1);

	/*
	 * main @ 0x1000 using 5-byte ADD eax, imm32 (0x05):
	 *   call $+5 (0x1005); pop eax; add eax, 0x0ffb -> eax = 0x2000
	 *   lea edx, [eax - 0xfc0] -> 0x1040 (user_main)
	 *   push edx; call 0x1080; ret
	 */
	ut8 *p = mem + RUST_TEST_TEXT_VA;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x58; // pop eax
	*p++ = 0x05; // add eax, imm32
	rz_write_le32(p, 0x2000 - 0x1005);
	p += 4;
	*p++ = 0x8d; // lea edx, [eax + disp32]
	*p++ = 0x90;
	rz_write_le32(p, (ut32)(RUST_TEST_USER_MAIN_VA - 0x2000));
	p += 4;
	*p++ = 0x52; // push edx
	ut64 call_pc = (ut64)(p - mem);
	*p++ = 0xe8;
	rz_write_le32(p, (ut32)(RUST_TEST_LANG_START_VA - (call_pc + 5)));
	p += 4;
	*p++ = 0xc3;

	/* user_main @ 0x1040: lea ebx, [ebx + 0x100] must NOT keep old GOT base */
	p = mem + RUST_TEST_USER_MAIN_VA;
	*p++ = 0xe8;
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0x5b; // pop ebx (0x1045)
	*p++ = 0x81;
	*p++ = 0xc3;
	rz_write_le32(p, 0x2000 - 0x1045); // ebx = 0x2000
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x9b; // lea ebx, [ebx + 0x100] -> overwrites ebx (outside .rodata)
	rz_write_le32(p, 0x100);
	p += 4;
	*p++ = 0x8d;
	*p++ = 0x83; // lea eax, [ebx + 0] -> must NOT resolve to 0x2000
	rz_write_le32(p, 0);
	p += 4;
	*p++ = 0xba;
	rz_write_le32(p, (ut32)(sizeof(s_stale) - 1));
	p += 4;
	*p++ = 0xc3;

	RzCore *core = rust_test_core_new("x86", mem, RUST_TEST_MEM_SIZE);
	free(mem);
	mu_assert_notnull(core, "rust_test_core_new x86-32 got");
	rz_config_set_integer(core->config, "asm.bits", RUST_TEST_ARCH_BITS_32);
	rz_flag_set(core->flags, "main", RUST_TEST_TEXT_VA, 1);

	RzCoreRustInfo *info = rz_core_analysis_recover_rust_metadata(core);
	mu_assert_notnull(info, "recover x86-32 got metadata");
	mu_assert_eq(info->main_addr, RUST_TEST_USER_MAIN_VA, "x86-32 ADD eax, imm32 wrapper recovered");
	mu_assert_eq(info->lang_start_addr, RUST_TEST_LANG_START_VA, "x86-32 ADD eax, imm32 lang_start recovered");
	mu_assert_eq(info->code_strings_recovered, 0, "stale GOT base after self-LEA must not emit string");
	rz_core_rust_info_free(info);
	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rust_metadata_api_edge_cases);
	mu_run_test(test_rust_x64_indirect_jmp_resets_stack_slots);
	mu_run_test(test_rust_arm64_unaligned_gap_recovery);
	mu_run_test(test_rust_x64_main_jmp_rel8_and_clobber);
	mu_run_test(test_rust_x64_main_stack_fat_ptr_and_clobber);
	mu_run_test(test_rust_arm64_main_adr_str_sp_and_clobber);
	mu_run_test(test_rust_x86_32_strings_and_main);
	mu_run_test(test_rust_arm32_strings_and_main);
	mu_run_test(test_rust_stripped_panic_noreturn_propagation);
	mu_run_test(test_rust_noreturn_false_positive_guards);
	mu_run_test(test_rust_arm_thumb_skip_and_cret);
	mu_run_test(test_rust_x86_32_got_eax_and_clobbers);
	return tests_passed != tests_run;
}

mu_main(all_tests)
