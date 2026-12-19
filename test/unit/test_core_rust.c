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

bool all_tests() {
	mu_run_test(test_rust_metadata_api_edge_cases);
	mu_run_test(test_rust_x64_indirect_jmp_resets_stack_slots);
	mu_run_test(test_rust_arm64_unaligned_gap_recovery);
	mu_run_test(test_rust_x64_main_jmp_rel8_and_clobber);
	mu_run_test(test_rust_x64_main_stack_fat_ptr_and_clobber);
	mu_run_test(test_rust_arm64_main_adr_str_sp_and_clobber);
	return tests_passed != tests_run;
}

mu_main(all_tests)
