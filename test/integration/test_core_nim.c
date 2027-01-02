// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static void put_shdr64(ut8 *b, size_t off, ut32 name, ut32 type, ut64 flags,
	ut64 addr, ut64 foff, ut64 size, ut32 link, ut32 info, ut64 entsize) {
	rz_write_le32(b + off + 0, name);
	rz_write_le32(b + off + 4, type);
	rz_write_le64(b + off + 8, flags);
	rz_write_le64(b + off + 16, addr);
	rz_write_le64(b + off + 24, foff);
	rz_write_le64(b + off + 32, size);
	rz_write_le32(b + off + 40, link);
	rz_write_le32(b + off + 44, info);
	rz_write_le64(b + off + 48, 8);
	rz_write_le64(b + off + 56, entsize);
}

static void put_phdr64(ut8 *b, size_t off, ut32 flags, ut64 foff, ut64 vaddr, ut64 size) {
	rz_write_le32(b + off + 0, 1); // PT_LOAD
	rz_write_le32(b + off + 4, flags);
	rz_write_le64(b + off + 8, foff);
	rz_write_le64(b + off + 16, vaddr);
	rz_write_le64(b + off + 24, vaddr);
	rz_write_le64(b + off + 32, size);
	rz_write_le64(b + off + 40, size);
	rz_write_le64(b + off + 48, 0x1000);
}

static void put_sym64(ut8 *b, size_t off, ut32 name, ut16 shndx, ut64 val, ut64 size) {
	rz_write_le32(b + off + 0, name);
	b[off + 4] = 0x11; // STB_GLOBAL | STT_OBJECT
	b[off + 5] = 0;
	rz_write_le16(b + off + 6, shndx);
	rz_write_le64(b + off + 8, val);
	rz_write_le64(b + off + 16, size);
}

/**
 * Build a minimal 64-bit little-endian ELF image (0x4000 bytes) with:
 * - .text   at file 0x1000, vaddr 0x401000 (PF_R | PF_X)
 * - .rodata at file 0x2000, vaddr 0x402000 (PF_R), size = rodata_sz
 * - optional .symtab / .strtab
 */
static ut8 *build_min_elf64(const ut8 *text, size_t text_sz,
	const ut8 *rodata, size_t rodata_sz,
	const char *const *sym_names, const ut64 *sym_addrs, size_t nsyms,
	size_t *out_sz) {
	const size_t ro_alloc = rodata_sz > 0x1000 ? ((rodata_sz + 0xfff) & ~(size_t)0xfff) : 0x1000;
	const size_t meta_base = 0x2000 + ro_alloc;
	const size_t total = meta_base + 0x1000;
	ut8 *b = calloc(1, total);
	if (!b) {
		return NULL;
	}
	memcpy(b, "\x7f"
		  "ELF",
		4);
	b[4] = 2; // ELFCLASS64
	b[5] = 1; // ELFDATA2LSB
	b[6] = 1; // EV_CURRENT
	rz_write_le16(b + 16, 2); // ET_EXEC
	rz_write_le16(b + 18, 62); // EM_X86_64
	rz_write_le32(b + 20, 1); // EV_CURRENT
	rz_write_le64(b + 32, 64); // e_phoff
	rz_write_le64(b + 40, meta_base + 0x800); // e_shoff
	rz_write_le16(b + 52, 64); // e_ehsize
	rz_write_le16(b + 54, 56); // e_phentsize
	rz_write_le16(b + 56, 2); // e_phnum
	rz_write_le16(b + 58, 64); // e_shentsize
	rz_write_le16(b + 60, nsyms ? 6 : 4); // e_shnum
	rz_write_le16(b + 62, 1); // e_shstrndx

	put_phdr64(b, 64, 5, 0x1000, 0x401000, 0x1000); // PF_R | PF_X
	put_phdr64(b, 64 + 56, 4, 0x2000, 0x402000, ro_alloc); // PF_R

	static const char shstr[] = "\0.shstrtab\0.text\0.rodata\0.strtab\0.symtab\0";
	memcpy(b + meta_base, shstr, sizeof(shstr));
	if (text && text_sz) {
		memcpy(b + 0x1000, text, text_sz);
	}
	if (rodata && rodata_sz) {
		memcpy(b + 0x2000, rodata, rodata_sz);
	}

	put_shdr64(b, meta_base + 0x800 + 64 * 1, 1, 3, 0, 0, meta_base, sizeof(shstr), 0, 0, 0);
	put_shdr64(b, meta_base + 0x800 + 64 * 2, 11, 1, 6, 0x401000, 0x1000, text_sz ? text_sz : 16, 0, 0, 0);
	put_shdr64(b, meta_base + 0x800 + 64 * 3, 17, 1, 2, 0x402000, 0x2000, rodata_sz, 0, 0, 0);

	if (nsyms) {
		size_t stroff = 1;
		for (size_t i = 0; i < nsyms; i++) {
			size_t len = strlen(sym_names[i]) + 1;
			memcpy(b + meta_base + 0x100 + stroff, sym_names[i], len);
			put_sym64(b, meta_base + 0x200 + 24 * (i + 1), (ut32)stroff, 3, sym_addrs[i], 48);
			stroff += len;
		}
		put_shdr64(b, meta_base + 0x800 + 64 * 4, 25, 3, 0, 0, meta_base + 0x100, stroff, 0, 0, 0);
		put_shdr64(b, meta_base + 0x800 + 64 * 5, 33, 2, 0, 0, meta_base + 0x200, 24 * (nsyms + 1), 4, 1, 24);
	}

	*out_sz = total;
	return b;
}

static bool test_nim_chatserver_elf(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open chatserver-dbg");
	rz_core_bin_load(core, "bins/nim/chatserver-dbg", UT64_MAX);

	const char *lang = rz_config_get(core->config, "bin.lang");
	mu_assert_streq(lang, "nim", "bin.lang detected as nim");

	RzCoreNimInfo *info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "rz_core_nim_parse");
	mu_assert_eq(info->nim_version, 1, "Nim 1.x ABI detected");
	mu_assert_neq(info->nim_main, UT64_MAX, "NimMain found");
	mu_assert_neq(info->nim_main_module, UT64_MAX, "NimMainModule found");
	mu_assert("recovered Nim strings", rz_pvector_len(info->strings) >= 10);
	mu_assert("recovered TNimType RTTI", rz_pvector_len(info->types) >= 10);

	bool saw_div_zero = false;
	void **it;
	rz_pvector_foreach (info->strings, it) {
		const RzCoreNimString *ns = *it;
		if (ns->value && !strcmp(ns->value, "division by zero")) {
			saw_div_zero = true;
			break;
		}
	}
	mu_assert_true(saw_div_zero, "recovered 'division by zero' NimStringDesc");
	rz_core_nim_info_free(info);

	char *out = rz_core_cmd_str(core, "aalN");
	mu_assert_notnull(out, "aalN output");
	mu_assert_notnull(strstr(out, "Nim ABI: v1"), "aalN summary");
	mu_assert_notnull(strstr(out, "division by zero"), "aalN string line");
	free(out);

	char *json = rz_core_cmd_str(core, "aalNj");
	mu_assert_notnull(json, "aalNj output");
	mu_assert_notnull(strstr(json, "\"nim_version\":1"), "aalNj version");
	mu_assert_notnull(strstr(json, "\"strings\":["), "aalNj strings");
	mu_assert_notnull(strstr(json, "\"types\":["), "aalNj types");
	free(json);

	mu_assert_notnull(rz_flag_get(core->flags, "nim.main"), "nim.main flag created");
	mu_assert_notnull(rz_flag_get(core->flags, "nim.main_module"), "nim.main_module flag created");

	// Also verify io.ff=false path uses zero-initialized section buffer.
	rz_config_set_b(core->config, "io.ff", false);
	info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "rz_core_nim_parse with io.ff=false");
	mu_assert("recovered Nim strings with io.ff=false", rz_pvector_len(info->strings) >= 10);
	rz_core_nim_info_free(info);

	rz_core_free(core);
	mu_end;
}

static RzCore *open_elf_in_core(const ut8 *elf, size_t elf_sz) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	char *uri = rz_str_newf("malloc://%" PFMTSZu, elf_sz);
	RzCoreFile *cf = uri ? rz_core_file_open(core, uri, RZ_PERM_RW, 0) : NULL;
	RzIODesc *desc = cf ? rz_io_desc_get(core->io, cf->fd) : NULL;
	if (!desc || rz_io_desc_write(desc, elf, (int)elf_sz) != (int)elf_sz ||
		!rz_core_bin_load(core, uri, UT64_MAX)) {
		free(uri);
		rz_core_free(core);
		return NULL;
	}
	free(uri);
	return core;
}

static bool test_nim_stripped_single_vs_double_marker(void) {
	// Single marker must NOT classify a stripped ELF as Nim.
	const char single[] = "some prefix NimMainModule suffix";
	size_t elf_sz = 0;
	ut8 *elf = build_min_elf64(NULL, 0, (const ut8 *)single, sizeof(single), NULL, NULL, 0, &elf_sz);
	mu_assert_notnull(elf, "build single-marker elf");
	RzCore *core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open single-marker elf");
	const char *lang = rz_config_get(core->config, "bin.lang");
	mu_assert("single marker is not nim", !lang || strcmp(lang, "nim") != 0);
	rz_core_free(core);

	// Two distinct markers classify a stripped ELF as Nim.
	const char both[] = "/system/fatal.nim\0system/iterators.nim";
	elf = build_min_elf64(NULL, 0, (const ut8 *)both, sizeof(both), NULL, NULL, 0, &elf_sz);
	mu_assert_notnull(elf, "build double-marker elf");
	core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open double-marker elf");
	mu_assert_streq(rz_config_get(core->config, "bin.lang"), "nim", "two markers detected as nim");
	rz_core_free(core);

	// Marker spanning the 64 KiB chunk boundary is still detected via carry-over overlap.
	const size_t large_sz = 65536 + 256;
	ut8 *large_ro = calloc(1, large_sz);
	mu_assert_notnull(large_ro, "alloc large rodata");
	memcpy(large_ro + 16, "/system/fatal.nim", strlen("/system/fatal.nim"));
	memcpy(large_ro + 65536 - 7, "system/iterators.nim", strlen("system/iterators.nim"));
	elf = build_min_elf64(NULL, 0, large_ro, large_sz, NULL, NULL, 0, &elf_sz);
	free(large_ro);
	mu_assert_notnull(elf, "build chunk-boundary elf");
	core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open chunk-boundary elf");
	mu_assert_streq(rz_config_get(core->config, "bin.lang"), "nim", "chunk-boundary marker detected as nim");
	rz_core_free(core);
	mu_end;
}

static bool test_nim_v2_rtti_and_string_edges(void) {
	ut8 text[32] = { 0 };
	memcpy(text, "EXEC_CODE", 10);

	// Layout inside .rodata (vaddr 0x402000):
	// 0x00: TNimTypeV2 (valid name at +32, fake display at +24, size = 40)
	// 0x40: TNimTypeV2 (traceImpl at +32 in .text -> fallback to sym->name, size = 1ULL << 32 -> 0)
	// 0x80: TNimTypeV2 (second type with same name "MyRealType" to test flag collision)
	// 0xc0: "FAKE_DISPLAY\0"
	// 0xd0: "MyRealType\0"
	// 0xe0: bogus v2 header 0xc000000000000005 + "bogus\0" (top sign bit set -> rejected)
	// 0xf0: trailing 2-byte v2 header 0x4000000000000002 + "hi\0" (ends at 0xfb = rodata_sz)
	ut8 ro[0xfb] = { 0 };
	// Type 0
	rz_write_le64(ro + 0x08, 40);
	rz_write_le64(ro + 0x18, 0x4020c0); // display (offset 3*word)
	rz_write_le64(ro + 0x20, 0x4020d0); // name (offset 4*word)
	// Type 1
	rz_write_le64(ro + 0x48, 1ULL << 32); // oversized / multiple of 2^32
	rz_write_le64(ro + 0x60, 0x401000); // traceImpl in executable .text
	// Type 2 (colliding name)
	rz_write_le64(ro + 0x88, 16);
	rz_write_le64(ro + 0xa0, 0x4020d0); // name = "MyRealType"

	memcpy(ro + 0xc0, "FAKE_DISPLAY", 13);
	memcpy(ro + 0xd0, "MyRealType", 11);

	// Sign-bit set header (must be ignored)
	rz_write_le64(ro + 0xe0, 0xc000000000000005ULL);
	memcpy(ro + 0xe8, "bogus", 6);

	// Trailing short v2 string (11 bytes total: 8 + 2 + 1)
	rz_write_le64(ro + 0xf0, 0x4000000000000002ULL);
	memcpy(ro + 0xf8, "hi", 3);

	const char *sym_names[] = { "NTIv2_named", "NTIv2_exec", "NTIv2_dup" };
	const ut64 sym_addrs[] = { 0x402000, 0x402040, 0x402080 };
	size_t elf_sz = 0;
	ut8 *elf = build_min_elf64(text, sizeof(text), ro, sizeof(ro), sym_names, sym_addrs, 3, &elf_sz);
	mu_assert_notnull(elf, "build v2 elf");

	RzCore *core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open v2 elf");

	RzCoreNimInfo *info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "rz_core_nim_parse");
	mu_assert_eq(info->nim_version, 2, "Nim 2.x ABI detected");
	mu_assert_eq(rz_pvector_len(info->strings), 1, "only trailing valid v2 string recovered");
	const RzCoreNimString *ns = rz_pvector_at(info->strings, 0);
	mu_assert_streq(ns->value, "hi", "trailing 2-byte v2 string recovered");

	mu_assert_eq(rz_pvector_len(info->types), 3, "3 TNimTypeV2 descriptors");
	bool saw_named = false, saw_exec = false, saw_dup = false;
	void **it;
	rz_pvector_foreach (info->types, it) {
		const RzCoreNimType *nt = *it;
		if (nt->vaddr == 0x402000) {
			mu_assert_streq(nt->name, "MyRealType", "name read from 4*word, not display");
			mu_assert_eq(nt->size, 40, "type 0 size");
			saw_named = true;
		} else if (nt->vaddr == 0x402040) {
			mu_assert_streq(nt->name, "NTIv2_exec", "executable traceImpl skipped");
			mu_assert_eq(nt->size, 0, "oversized TNimTypeV2 size ignored");
			saw_exec = true;
		} else if (nt->vaddr == 0x402080) {
			mu_assert_streq(nt->name, "MyRealType", "dup type name");
			saw_dup = true;
		}
	}
	mu_assert_true(saw_named && saw_exec && saw_dup, "all 3 types verified");
	rz_core_nim_info_free(info);

	mu_assert_true(rz_core_analysis_recover_nim(core, NULL), "recover_nim");
	RzFlagItem *f0 = rz_flag_get(core->flags, "nim.rtti.MyRealType");
	RzFlagItem *f1 = rz_flag_get(core->flags, "nim.rtti.MyRealType.402080");
	RzFlagItem *fe = rz_flag_get(core->flags, "nim.rtti.NTIv2_exec");
	mu_assert_notnull(f0, "first MyRealType flag");
	mu_assert_notnull(f1, "colliding MyRealType flag preserved via set_next");
	mu_assert_eq(f0->offset, 0x402000, "first flag offset");
	mu_assert_eq(f1->offset, 0x402080, "second flag offset");
	mu_assert_notnull(fe, "exec fallback flag");
	mu_assert_eq(fe->size, 1, "zeroed oversized type gets flag size 1");

	rz_core_free(core);
	mu_end;
}

static bool test_nim_empty_buffer(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_null(rz_core_nim_parse(core), "no bin object returns NULL");
	mu_assert_false(rz_core_analysis_recover_nim(core, NULL), "recover returns false without bin object");
	rz_core_free(core);
	mu_end;
}

static bool test_nim_rebase_physical_and_flagspace(void) {
	// 1. Rebased real Nim binary (baddr_shift != 0) + flagspace preservation + comments
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "bins/nim/chatserver-dbg", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open chatserver-dbg");
	const ut64 custom_baddr = 0x10000000ULL;
	mu_assert_true(rz_core_bin_load(core, "bins/nim/chatserver-dbg", custom_baddr), "load rebased nim");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "baddr_shift is non-zero");

	size_t depth_before = rz_stack_size(core->intr->break_stack);
	RzCoreNimInfo *info = rz_core_nim_parse(core);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced");
	mu_assert_notnull(info, "rebased nim parse");
	mu_assert_neq(info->nim_main, UT64_MAX, "rebased NimMain found");
	mu_assert("rebased NimMain shifted above custom_baddr", info->nim_main >= custom_baddr);
	mu_assert("rebased strings recovered", rz_pvector_len(info->strings) >= 10);
	mu_assert("rebased types recovered", rz_pvector_len(info->types) >= 10);
	ut64 first_type_va = ((const RzCoreNimType *)rz_pvector_at(info->types, 0))->vaddr;
	mu_assert("rebased RTTI shifted above custom_baddr", first_type_va >= custom_baddr);
	rz_core_nim_info_free(info);

	rz_flag_space_set(core->flags, "custom_nim_fs");
	mu_assert_true(rz_core_analysis_recover_nim(core, NULL), "recover_nim rebased");
	mu_assert_streq(rz_flag_space_cur_name(core->flags), "custom_nim_fs", "flagspace preserved");
	const char *rtti_cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, first_type_va);
	mu_assert_notnull(rtti_cmt, "RTTI comment added");
	mu_assert_notnull(strstr(rtti_cmt, "Nim RTTI"), "RTTI comment content");

	// 2. Physical mode (io.va = false) on chatserver-dbg
	rz_config_set_b(core->config, "io.va", false);
	info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "physical nim parse");
	mu_assert_neq(info->nim_main, UT64_MAX, "physical NimMain found");
	mu_assert("physical NimMain below custom_baddr", info->nim_main < custom_baddr);
	mu_assert("physical strings recovered", rz_pvector_len(info->strings) >= 10);
	rz_core_nim_info_free(info);
	rz_core_free(core);

	// 3. Physical mode (io.va = false) with TNimTypeV2 name pointer resolution
	ut8 ro[0x100] = { 0 };
	rz_write_le64(ro + 0x08, 24);
	rz_write_le64(ro + 0x20, 0x402080); // name_ptr -> .rodata + 0x80 (paddr 0x2080)
	memcpy(ro + 0x80, "PhysNimType", 12);
	rz_write_le64(ro + 0xa0, 0x4000000000000005ULL);
	memcpy(ro + 0xa8, "hello", 6);
	const char *sym_names[] = { "NTIv2_phys" };
	const ut64 sym_addrs[] = { 0x402000 };
	size_t elf_sz = 0;
	ut8 *elf = build_min_elf64(NULL, 0, ro, sizeof(ro), sym_names, sym_addrs, 1, &elf_sz);
	mu_assert_notnull(elf, "build phys v2 elf");
	core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open phys v2 elf");
	rz_config_set_b(core->config, "io.va", false);
	info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "physical v2 parse");
	mu_assert_eq(rz_pvector_len(info->types), 1, "1 physical v2 type");
	const RzCoreNimType *nt = rz_pvector_at(info->types, 0);
	mu_assert_eq(nt->vaddr, 0x2000ULL, "physical v2 type paddr");
	mu_assert_streq(nt->name, "PhysNimType", "physical v2 name_ptr resolved");
	mu_assert_eq(rz_pvector_len(info->strings), 1, "1 physical v2 string");
	mu_assert_eq(((const RzCoreNimString *)rz_pvector_at(info->strings, 0))->str_vaddr, 0x20a8ULL, "physical string paddr");
	rz_core_nim_info_free(info);
	rz_core_free(core);
	mu_end;
}

static bool test_nim_utf8_string_validation(void) {
	// Layout inside .rodata:
	// 0x00: valid UTF-8 v2 string "caf\xc3\xa9" (5 bytes) -> recovered
	// 0x20: C1 control U+0085 ("\xc2\x85" + "ab", 4 bytes) -> rejected
	// 0x40: UTF-8 surrogate U+D800 ("\xed\xa0\x80" + "a", 4 bytes) -> rejected
	ut8 ro[0x60] = { 0 };
	rz_write_le64(ro + 0x00, 0x4000000000000005ULL);
	memcpy(ro + 0x08, "caf\xc3\xa9", 6);
	rz_write_le64(ro + 0x20, 0x4000000000000004ULL);
	memcpy(ro + 0x28, "\xc2\x85"
			  "ab",
		5);
	rz_write_le64(ro + 0x40, 0x4000000000000004ULL);
	memcpy(ro + 0x48, "\xed\xa0\x80"
			  "a",
		5);

	size_t elf_sz = 0;
	ut8 *elf = build_min_elf64(NULL, 0, ro, sizeof(ro), NULL, NULL, 0, &elf_sz);
	mu_assert_notnull(elf, "build utf8 validation elf");
	RzCore *core = open_elf_in_core(elf, elf_sz);
	free(elf);
	mu_assert_notnull(core, "open utf8 validation elf");

	RzCoreNimInfo *info = rz_core_nim_parse(core);
	mu_assert_notnull(info, "rz_core_nim_parse");
	mu_assert_eq(rz_pvector_len(info->strings), 1, "only valid printable UTF-8 string recovered");
	const RzCoreNimString *ns = rz_pvector_at(info->strings, 0);
	mu_assert_streq(ns->value, "caf\xc3\xa9", "printable UTF-8 string preserved");
	rz_core_nim_info_free(info);
	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_nim_chatserver_elf);
	mu_run_test(test_nim_stripped_single_vs_double_marker);
	mu_run_test(test_nim_v2_rtti_and_string_edges);
	mu_run_test(test_nim_empty_buffer);
	mu_run_test(test_nim_rebase_physical_and_flagspace);
	mu_run_test(test_nim_utf8_string_validation);
	return tests_passed != tests_run;
}

mu_main(all_tests)
