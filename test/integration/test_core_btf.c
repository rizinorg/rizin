// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool test_btf_xdp_flowtable(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/bpf/xdp_flowtable.bpf.o", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open xdp_flowtable.bpf.o");
	rz_core_bin_load(core, "bins/bpf/xdp_flowtable.bpf.o", UT64_MAX);

	RzCoreBtfInfo *info = rz_core_btf_parse_and_load(core, true);
	mu_assert_notnull(info, "rz_core_btf_parse_and_load succeeded");
	mu_assert("parsed BTF types", info->total_types >= 50);
	mu_assert("loaded BTF structs", info->structs_loaded >= 10);
	mu_assert("loaded BTF unions", info->unions_loaded >= 5);
	mu_assert("loaded BTF typedefs", info->typedefs_loaded >= 1);
	mu_assert("loaded BTF funcs", info->funcs_loaded >= 1);
	mu_assert("parsed BTF.ext func_info", rz_pvector_len(info->func_infos) >= 1);
	mu_assert("parsed BTF.ext line_info", rz_pvector_len(info->line_infos) >= 10);
	mu_assert("parsed BTF.ext core_relos", rz_pvector_len(info->core_relos) >= 10);
	rz_core_btf_info_free(info);

	// Verify RzTypeDB actually contains recovered BTF struct
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(typedb, "typedb");
	RzBaseType *xdp_md = rz_type_db_get_base_type(typedb, "xdp_md");
	mu_assert_notnull(xdp_md, "struct xdp_md loaded into RzTypeDB");
	mu_assert_eq(xdp_md->kind, RZ_BASE_TYPE_KIND_STRUCT, "xdp_md is struct");

	// Verify CLI commands aalb & aalbj
	char *out = rz_core_cmd_str(core, "aalb");
	mu_assert_notnull(out, "aalb output");
	mu_assert_notnull(strstr(out, "BTF types:"), "aalb summary");
	mu_assert_notnull(strstr(out, "BTF.ext:"), "aalb ext summary");
	free(out);

	char *json = rz_core_cmd_str(core, "aalbj");
	mu_assert_notnull(json, "aalbj output");
	mu_assert_notnull(strstr(json, "\"core_relos\":["), "aalbj core_relos");
	mu_assert_notnull(strstr(json, "\"func_info\":["), "aalbj func_info");
	free(json);

	rz_core_free(core);
	mu_end;
}

static bool test_btf_missing_section(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_file_open(core, "malloc://0x100", RZ_PERM_RW, 0);
	rz_core_bin_load(core, NULL, 0);
	mu_assert_null(rz_core_btf_parse_and_load(core, true), "no .BTF returns NULL");
	mu_assert_false(rz_core_analysis_recover_btf(core, NULL), "recover returns false without .BTF");
	rz_core_free(core);
	mu_end;
}

static void write_elf64_shdr(ut8 *p, ut32 sh_name, ut32 sh_type, ut64 sh_offset, ut64 sh_size) {
	rz_write_le32(p + 0, sh_name);
	rz_write_le32(p + 4, sh_type);
	rz_write_le64(p + 24, sh_offset);
	rz_write_le64(p + 32, sh_size);
}

static RzCore *open_synthetic_btf_elf(const ut8 *btf, size_t btf_len, const ut8 *ext, size_t ext_len) {
	static const char shstrtab[] = "\0.shstrtab\0.BTF\0.BTF.ext";
	const size_t shstr_len = sizeof(shstrtab);
	const ut16 shnum = ext ? 4 : 3;
	const size_t shstr_off = 64 + (size_t)shnum * 64;
	const size_t btf_off = shstr_off + shstr_len;
	const size_t ext_off = btf_off + btf_len;
	const size_t total = ext_off + (ext ? ext_len : 0);

	ut8 *img = calloc(1, total);
	if (!img) {
		return NULL;
	}
	memcpy(img, "\x7f"
		    "ELF\x02\x01\x01\x00",
		8);
	rz_write_le16(img + 16, 1); // ET_REL
	rz_write_le16(img + 18, 247); // EM_BPF
	rz_write_le32(img + 20, 1); // EV_CURRENT
	rz_write_le64(img + 40, 64); // e_shoff
	rz_write_le16(img + 52, 64); // e_ehsize
	rz_write_le16(img + 58, 64); // e_shentsize
	rz_write_le16(img + 60, shnum);
	rz_write_le16(img + 62, 1); // e_shstrndx

	write_elf64_shdr(img + 64 + 64, 1, 3, shstr_off, shstr_len);
	write_elf64_shdr(img + 64 + 128, 11, 1, btf_off, btf_len);
	if (ext) {
		write_elf64_shdr(img + 64 + 192, 16, 1, ext_off, ext_len);
	}
	memcpy(img + shstr_off, shstrtab, shstr_len);
	memcpy(img + btf_off, btf, btf_len);
	if (ext) {
		memcpy(img + ext_off, ext, ext_len);
	}

	RzCore *core = rz_core_new();
	if (!core) {
		free(img);
		return NULL;
	}
	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, total);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RW, 0);
	if (!cf ||
		rz_io_fd_write_at(core->io, cf->fd, 0, img, total) != (int)total ||
		!rz_core_bin_load(core, uri, UT64_MAX)) {
		free(img);
		rz_core_free(core);
		return NULL;
	}
	free(img);
	return core;
}

static bool test_btf_unterminated_strtab(void) {
	const ut32 n_bad = 256;
	const ut32 n_types = 1 + n_bad;
	const size_t type_len = (size_t)n_types * 12;
	const size_t tail_len = 65536;
	const size_t str_len = 4 + tail_len; // "\0ok\0" followed by unterminated 'A's
	const size_t btf_len = 24 + type_len + str_len;

	ut8 *btf = calloc(1, btf_len);
	mu_assert_notnull(btf, "alloc btf");
	rz_write_le16(btf + 0, 0xEB9F);
	btf[2] = 1;
	rz_write_le32(btf + 4, 24);
	rz_write_le32(btf + 8, 0);
	rz_write_le32(btf + 12, (ut32)type_len);
	rz_write_le32(btf + 16, (ut32)type_len);
	rz_write_le32(btf + 20, (ut32)str_len);

	// type 1: struct "ok" (name_off=1, kind=4, vlen=0)
	rz_write_le32(btf + 24 + 0, 1);
	rz_write_le32(btf + 24 + 4, 4U << 24);
	rz_write_le32(btf + 24 + 8, 4);
	for (ut32 i = 0; i < n_bad; i++) {
		ut8 *t = btf + 24 + (size_t)(i + 1) * 12;
		rz_write_le32(t + 0, 4); // points into unterminated tail
		rz_write_le32(t + 4, 4U << 24);
		rz_write_le32(t + 8, 4);
	}

	ut8 *str = btf + 24 + type_len;
	memcpy(str, "\0ok\0", 4);
	memset(str + 4, 'A', tail_len);

	RzCore *core = open_synthetic_btf_elf(btf, btf_len, NULL, 0);
	free(btf);
	mu_assert_notnull(core, "open synthetic btf elf");

	RzCoreBtfInfo *info = rz_core_btf_parse_and_load(core, true);
	mu_assert_notnull(info, "parse succeeded");
	mu_assert_eq(info->total_types, n_types, "total_types");
	mu_assert_eq(info->structs_loaded, n_types, "structs_loaded");
	rz_core_btf_info_free(info);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(rz_type_db_get_base_type(typedb, "ok"), "valid NUL-terminated struct kept");
	mu_assert_notnull(rz_type_db_get_base_type(typedb, "btf_struct_2"), "unterminated name falls back to anonymous");

	rz_core_free(core);
	mu_end;
}

static bool test_btf_enum_signedness_and_unresolved_ext(void) {
	// String table: "\0u_enum\0s_enum\0val_hi\0missing_sec\0my_fn\00:0\0"
	const char strtab[] = "\0u_enum\0s_enum\0val_hi\0missing_sec\0my_fn\0"
			      "0:0";
	const ut32 off_u = 1;
	const ut32 off_s = 8;
	const ut32 off_val = 15;
	const ut32 off_sec = 22;
	const ut32 off_fn = 34;
	const ut32 off_acc = 40;
	const size_t str_len = sizeof(strtab);

	// 2 enums (20 bytes each) + 1 func_proto (12) + 1 func (12) = 64 bytes
	ut8 types[64];
	memset(types, 0, sizeof(types));
	// type 1: unsigned BTF_KIND_ENUM (kflag=0, kind=6, vlen=1)
	rz_write_le32(types + 0, off_u);
	rz_write_le32(types + 4, (6U << 24) | 1U);
	rz_write_le32(types + 8, 4);
	rz_write_le32(types + 12, off_val);
	rz_write_le32(types + 16, 0x80000001U);
	// type 2: signed BTF_KIND_ENUM (kflag=1, kind=6, vlen=1)
	rz_write_le32(types + 20, off_s);
	rz_write_le32(types + 24, (1U << 31) | (6U << 24) | 1U);
	rz_write_le32(types + 28, 4);
	rz_write_le32(types + 32, off_val);
	rz_write_le32(types + 36, 0x80000001U);
	// type 3: BTF_KIND_FUNC_PROTO (kind=13, vlen=0, ret=0)
	rz_write_le32(types + 40, 0);
	rz_write_le32(types + 44, 13U << 24);
	rz_write_le32(types + 48, 0);
	// type 4: BTF_KIND_FUNC (kind=12, vlen=0, type=3)
	rz_write_le32(types + 52, off_fn);
	rz_write_le32(types + 56, 12U << 24);
	rz_write_le32(types + 60, 3);

	const size_t btf_len = 24 + sizeof(types) + str_len;
	ut8 btf[24 + sizeof(types) + sizeof(strtab)];
	memset(btf, 0, sizeof(btf));
	rz_write_le16(btf + 0, 0xEB9F);
	btf[2] = 1;
	rz_write_le32(btf + 4, 24);
	rz_write_le32(btf + 8, 0);
	rz_write_le32(btf + 12, (ut32)sizeof(types));
	rz_write_le32(btf + 16, (ut32)sizeof(types));
	rz_write_le32(btf + 20, (ut32)str_len);
	memcpy(btf + 24, types, sizeof(types));
	memcpy(btf + 24 + sizeof(types), strtab, str_len);

	// .BTF.ext: 32-byte header + fi(4+8+8=20) + li(4+8+16=28) + cr(4+8+16=28) = 108 bytes
	ut8 ext[32 + 20 + 28 + 28];
	memset(ext, 0, sizeof(ext));
	rz_write_le16(ext + 0, 0xEB9F);
	ext[2] = 1;
	rz_write_le32(ext + 4, 32);
	rz_write_le32(ext + 8, 0);
	rz_write_le32(ext + 12, 20);
	rz_write_le32(ext + 16, 20);
	rz_write_le32(ext + 20, 28);
	rz_write_le32(ext + 24, 48);
	rz_write_le32(ext + 28, 28);
	// func_info
	ut8 *p = ext + 32;
	rz_write_le32(p + 0, 8);
	rz_write_le32(p + 4, off_sec);
	rz_write_le32(p + 8, 1);
	rz_write_le32(p + 12, 0x10);
	rz_write_le32(p + 16, 4);
	// line_info
	p += 20;
	rz_write_le32(p + 0, 16);
	rz_write_le32(p + 4, off_sec);
	rz_write_le32(p + 8, 1);
	rz_write_le32(p + 12, 0x20);
	// core_relo
	p += 28;
	rz_write_le32(p + 0, 16);
	rz_write_le32(p + 4, off_sec);
	rz_write_le32(p + 8, 1);
	rz_write_le32(p + 12, 0x30);
	rz_write_le32(p + 16, 1);
	rz_write_le32(p + 20, off_acc);
	rz_write_le32(p + 24, 0);

	RzCore *core = open_synthetic_btf_elf(btf, btf_len, ext, sizeof(ext));
	mu_assert_notnull(core, "open synthetic btf+ext elf");

	RzCoreBtfInfo *info = rz_core_btf_parse_and_load(core, true);
	mu_assert_notnull(info, "parse succeeded");
	mu_assert_eq(info->enums_loaded, 2, "enums_loaded");
	mu_assert_eq(info->funcs_loaded, 1, "funcs_loaded");
	mu_assert_eq(rz_pvector_len(info->func_infos), 1, "1 func_info");
	mu_assert_eq(rz_pvector_len(info->line_infos), 1, "1 line_info");
	mu_assert_eq(rz_pvector_len(info->core_relos), 1, "1 core_relo");

	const RzCoreBtfFuncInfo *fi = rz_pvector_at(info->func_infos, 0);
	const RzCoreBtfLineInfo *li = rz_pvector_at(info->line_infos, 0);
	const RzCoreBtfCoreRelo *cr = rz_pvector_at(info->core_relos, 0);
	mu_assert_eq(fi->addr, UT64_MAX, "unresolved func_info addr is UT64_MAX");
	mu_assert_eq(li->addr, UT64_MAX, "unresolved line_info addr is UT64_MAX");
	mu_assert_eq(cr->addr, UT64_MAX, "unresolved core_relo addr is UT64_MAX");
	rz_core_btf_info_free(info);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *ue = rz_type_db_get_base_type(typedb, "u_enum");
	RzBaseType *se = rz_type_db_get_base_type(typedb, "s_enum");
	mu_assert_notnull(ue, "u_enum loaded");
	mu_assert_notnull(se, "s_enum loaded");
	const RzTypeEnumCase *uc = rz_vector_index_ptr(&ue->enum_data.cases, 0);
	const RzTypeEnumCase *sc = rz_vector_index_ptr(&se->enum_data.cases, 0);
	mu_assert_eq(uc->val, (st64)0x80000001ULL, "unsigned enum preserves 0x80000001");
	mu_assert_eq(sc->val, (st64)(st32)0x80000001U, "signed enum sign-extends 0x80000001");

	mu_assert_true(rz_core_analysis_recover_btf(core, NULL), "recover succeeded");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x10), "no func comment at 0x10");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x30), "no core_relo comment at 0x30");

	rz_core_free(core);
	mu_end;
}

static bool test_btf_rebase_physical_and_malformed_ext(void) {
	// 1. Rebased BTF ELF (baddr_shift != 0) + io.va = false physical mode
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/bpf/xdp_flowtable.bpf.o", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open xdp_flowtable.bpf.o");
	const ut64 custom_baddr = 0x20000000ULL;
	mu_assert_true(rz_core_bin_load(core, "bins/bpf/xdp_flowtable.bpf.o", custom_baddr), "load rebased bpf");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "baddr_shift non-zero");

	const RzBinSection *xdp_sec = NULL;
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	void **sit;
	rz_pvector_foreach (secs, sit) {
		const RzBinSection *s = *sit;
		if (s && !s->is_segment && s->name && RZ_STR_EQ(s->name, "xdp.frags")) {
			xdp_sec = s;
			break;
		}
	}
	mu_assert_notnull(xdp_sec, "found xdp.frags section");

	size_t depth_before = rz_stack_size(core->intr->break_stack);
	RzCoreBtfInfo *info = rz_core_btf_parse_and_load(core, false);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced");
	mu_assert_notnull(info, "rebased btf parse");
	mu_assert("rebased func_infos present", rz_pvector_len(info->func_infos) >= 1);
	const RzCoreBtfFuncInfo *fi = rz_pvector_at(info->func_infos, 0);
	ut64 expected_va = rz_bin_object_addr_with_base(obj, xdp_sec->vaddr) + fi->insn_off;
	mu_assert_eq(fi->addr, expected_va, "func_info addr includes baddr_shift");
	rz_core_btf_info_free(info);

	rz_config_set_b(core->config, "io.va", false);
	info = rz_core_btf_parse_and_load(core, false);
	mu_assert_notnull(info, "physical btf parse");
	mu_assert("physical func_infos present", rz_pvector_len(info->func_infos) >= 1);
	fi = rz_pvector_at(info->func_infos, 0);
	mu_assert_eq(fi->addr, xdp_sec->paddr + fi->insn_off, "func_info addr uses paddr when io.va=false");
	rz_core_btf_info_free(info);
	rz_core_free(core);

	// 2. Malformed .BTF.ext: oversized rec_sz, num*rec_sz 32-bit overflow, off+len wraparound, rec_sz==0
	const char strtab[] = "\0s\0";
	ut8 btf[24 + 12 + sizeof(strtab)];
	memset(btf, 0, sizeof(btf));
	rz_write_le16(btf + 0, 0xEB9F);
	btf[2] = 1;
	rz_write_le32(btf + 4, 24);
	rz_write_le32(btf + 8, 0);
	rz_write_le32(btf + 12, 12);
	rz_write_le32(btf + 16, 12);
	rz_write_le32(btf + 20, (ut32)sizeof(strtab));
	rz_write_le32(btf + 24 + 0, 1);
	rz_write_le32(btf + 24 + 4, 4U << 24);
	rz_write_le32(btf + 24 + 8, 4);
	memcpy(btf + 36, strtab, sizeof(strtab));

	// Case A: rec_sz > BTF_EXT_MAX_REC_SIZE (func_info), num*rec_sz u32 wrap (line_info), off+len wrap (core_relo)
	ut8 ext_bad[32 + 20 + 28];
	memset(ext_bad, 0, sizeof(ext_bad));
	rz_write_le16(ext_bad + 0, 0xEB9F);
	ext_bad[2] = 1;
	rz_write_le32(ext_bad + 4, 32);
	rz_write_le32(ext_bad + 8, 0);
	rz_write_le32(ext_bad + 12, 20);
	rz_write_le32(ext_bad + 16, 20);
	rz_write_le32(ext_bad + 20, 28);
	rz_write_le32(ext_bad + 24, 0xfffffff0U); // off+len wraps u32
	rz_write_le32(ext_bad + 28, 0x20U);
	// func_info: oversized rec_sz = 4096 (> 1024 cap)
	rz_write_le32(ext_bad + 32 + 0, 4096);
	rz_write_le32(ext_bad + 32 + 4, 1);
	rz_write_le32(ext_bad + 32 + 8, 1);
	// line_info: rec_sz = 16, num = 0x10000001 (32-bit product wraps to 16)
	rz_write_le32(ext_bad + 52 + 0, 16);
	rz_write_le32(ext_bad + 52 + 4, 1);
	rz_write_le32(ext_bad + 52 + 8, 0x10000001U);

	core = open_synthetic_btf_elf(btf, sizeof(btf), ext_bad, sizeof(ext_bad));
	mu_assert_notnull(core, "open malformed ext elf");
	info = rz_core_btf_parse_and_load(core, false);
	mu_assert_notnull(info, "btf parse survives malformed ext");
	mu_assert_eq(rz_pvector_len(info->func_infos), 0, "oversized rec_sz rejected");
	mu_assert_eq(rz_pvector_len(info->line_infos), 0, "num*rec_sz u32 overflow rejected");
	mu_assert_eq(rz_pvector_len(info->core_relos), 0, "off+len u32 wraparound rejected");
	rz_core_btf_info_free(info);
	rz_core_free(core);

	// Case B: rec_sz == 0 (must not infinite loop)
	ut8 ext_zero[32 + 12];
	memset(ext_zero, 0, sizeof(ext_zero));
	rz_write_le16(ext_zero + 0, 0xEB9F);
	ext_zero[2] = 1;
	rz_write_le32(ext_zero + 4, 32);
	rz_write_le32(ext_zero + 8, 0);
	rz_write_le32(ext_zero + 12, 12);
	rz_write_le32(ext_zero + 32 + 0, 0); // rec_sz == 0
	rz_write_le32(ext_zero + 32 + 4, 1);
	rz_write_le32(ext_zero + 32 + 8, 1);

	core = open_synthetic_btf_elf(btf, sizeof(btf), ext_zero, sizeof(ext_zero));
	mu_assert_notnull(core, "open zero rec_sz ext elf");
	info = rz_core_btf_parse_and_load(core, false);
	mu_assert_notnull(info, "btf parse survives zero rec_sz");
	mu_assert_eq(rz_pvector_len(info->func_infos), 0, "zero rec_sz rejected");
	rz_core_btf_info_free(info);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_btf_xdp_flowtable);
	mu_run_test(test_btf_missing_section);
	mu_run_test(test_btf_unterminated_strtab);
	mu_run_test(test_btf_enum_signedness_and_unresolved_ext);
	mu_run_test(test_btf_rebase_physical_and_malformed_ext);
	return tests_passed != tests_run;
}

mu_main(all_tests)
