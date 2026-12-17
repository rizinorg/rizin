// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "../unit/minunit.h"

#define TEST_PE_DOS_LFANEW_OFF     0x3c
#define TEST_PE_NT_SIG_SIZE        4
#define TEST_PE_FILE_HDR_SIZE      20
#define TEST_PE_FILE_MACHINE_OFF   4
#define TEST_PE_FILE_NSECTS_OFF    6
#define TEST_PE_FILE_OPTSZ_OFF     20
#define TEST_PE_OPT_MAGIC_OFF      24
#define TEST_PE_OPT_EP_OFF         (TEST_PE_OPT_MAGIC_OFF + 16)
#define TEST_PE_OPT_SA_OFF         (TEST_PE_OPT_MAGIC_OFF + 32)
#define TEST_PE_OPT_FA_OFF         (TEST_PE_OPT_MAGIC_OFF + 36)
#define TEST_PE_OPT_SOI_OFF        (TEST_PE_OPT_MAGIC_OFF + 56)
#define TEST_PE_OPT_SOH_OFF        (TEST_PE_OPT_MAGIC_OFF + 60)
#define TEST_PE32_DATADIR_OFF      (TEST_PE_OPT_MAGIC_OFF + 96)
#define TEST_PE64_DATADIR_OFF      (TEST_PE_OPT_MAGIC_OFF + 112)
#define TEST_PE_DATADIR_TOTAL_SIZE (16 * 8)
#define TEST_PE_SECT_HDR_SIZE      40
#define TEST_PE_SECT_VSIZE_OFF     8
#define TEST_PE_SECT_VADDR_OFF     12
#define TEST_PE_SECT_RAWSZ_OFF     16
#define TEST_PE_SECT_RAWPTR_OFF    20
#define TEST_PE_MAGIC_PE32         0x10b
#define TEST_PE_MAGIC_PE32PLUS     0x20b
#define TEST_PE_INVALID_MACHINE    0xdead
#define TEST_PE_NON_POW2_ALIGN     0x1234
#define TEST_PE_EXCESS_SECTIONS    120
#define TEST_PE_EXCESS_OPTSZ       0x500
#define TEST_PE_SMALL_SOH          0x40
#define TEST_PE_SMALL_SA           0x100
#define TEST_PE_LARGER_FA          0x200
#define TEST_PE_TRUNC_TAIL         0x800
#define TEST_PE_HEAVY_TRUNC_LEN    0x4200
#define TEST_PE_UNALIGNED_VA       0x1600
#define TEST_PE_EP_WIPE_LEN        32
#define TEST_ZIP_PREFIX_SIZE       0x40
#define TEST_DOS_MZ_WIPE_LEN       2
#define TEST_TINY_BUF_LEN          1
#define TEST_TRUNC_NT_EXTRA        16

static RzBinFile *open_pe_bytes(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

/**
 * \brief Maps an on-disk PE binary into virtual (SizeOfImage) memory layout
 *
 * Keeps the original section header PointerToRawData and SizeOfRawData fields
 * unchanged, matching a raw memory dump of a loaded module.
 */
static ut8 *build_virtual_memdump(const ut8 *raw, size_t raw_len, size_t *out_len) {
	if (raw_len < TEST_PE_DOS_LFANEW_OFF + sizeof(ut32)) {
		return NULL;
	}
	ut32 lfanew = rz_read_le32(raw + TEST_PE_DOS_LFANEW_OFF);
	if (lfanew + TEST_PE_OPT_SOH_OFF + sizeof(ut32) > raw_len) {
		return NULL;
	}
	ut16 nsects = rz_read_le16(raw + lfanew + TEST_PE_FILE_NSECTS_OFF);
	ut16 opt_sz = rz_read_le16(raw + lfanew + TEST_PE_FILE_OPTSZ_OFF);
	ut32 size_of_image = rz_read_le32(raw + lfanew + TEST_PE_OPT_SOI_OFF);
	ut32 size_of_headers = rz_read_le32(raw + lfanew + TEST_PE_OPT_SOH_OFF);
	if (!size_of_image || size_of_headers > size_of_image) {
		return NULL;
	}
	ut8 *dump = calloc(1, size_of_image);
	if (!dump) {
		return NULL;
	}
	size_t hdr_copy = RZ_MIN((size_t)size_of_headers, raw_len);
	memcpy(dump, raw, hdr_copy);

	size_t sect_off = (size_t)lfanew + TEST_PE_NT_SIG_SIZE + TEST_PE_FILE_HDR_SIZE + opt_sz;
	for (ut16 i = 0; i < nsects; i++) {
		size_t off = sect_off + (size_t)i * TEST_PE_SECT_HDR_SIZE;
		if (off + TEST_PE_SECT_HDR_SIZE > raw_len) {
			break;
		}
		ut32 va = rz_read_le32(raw + off + TEST_PE_SECT_VADDR_OFF);
		ut32 raw_sz = rz_read_le32(raw + off + TEST_PE_SECT_RAWSZ_OFF);
		ut32 raw_ptr = rz_read_le32(raw + off + TEST_PE_SECT_RAWPTR_OFF);
		if (!raw_sz || raw_ptr >= raw_len || va >= size_of_image) {
			continue;
		}
		size_t avail_src = raw_len - raw_ptr;
		size_t avail_dst = size_of_image - va;
		size_t copy_len = RZ_MIN((size_t)raw_sz, RZ_MIN(avail_src, avail_dst));
		memcpy(dump + va, raw + raw_ptr, copy_len);
	}
	*out_len = size_of_image;
	return dump;
}

static void zero_pe_data_directories(ut8 *img, size_t len) {
	ut32 lfanew = rz_read_le32(img + TEST_PE_DOS_LFANEW_OFF);
	ut16 magic = rz_read_le16(img + lfanew + TEST_PE_OPT_MAGIC_OFF);
	size_t dd_off = lfanew + (magic == TEST_PE_MAGIC_PE32PLUS ? TEST_PE64_DATADIR_OFF : TEST_PE32_DATADIR_OFF);
	if (dd_off + TEST_PE_DATADIR_TOTAL_SIZE <= len) {
		memset(img + dd_off, 0, TEST_PE_DATADIR_TOTAL_SIZE);
	}
}

static bool test_pe32_virtual_memdump(void) {
	size_t raw_len = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/cm01.exe", &raw_len);
	mu_assert_notnull(raw, "slurp cm01.exe");

	size_t dump_len = 0;
	ut8 *dump = build_virtual_memdump(raw, raw_len, &dump_len);
	mu_assert_notnull(dump, "build virtual memdump");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// Baseline on-disk PE
	RzBinFile *bf_raw = open_pe_bytes(bin, raw, raw_len, "cm01_raw.exe");
	mu_assert_notnull(bf_raw, "open raw cm01.exe");
	mu_assert_streq(bf_raw->o->plugin->name, "pe", "raw plugin is pe");
	Sdb *pe_db_raw = sdb_ns(bf_raw->sdb, "pe", false);
	mu_assert_notnull(pe_db_raw, "raw pe sdb");
	mu_assert_false(sdb_bool_get(pe_db_raw, "memdump"), "raw PE is not memdump");
	mu_assert_false(sdb_bool_get(pe_db_raw, "wiped_dos_header"), "raw PE has intact DOS header");

	const RzStructuredData *sd_raw = rz_bin_object_get_structured_data(bf_raw->o);
	mu_assert_notnull(sd_raw, "raw structured data");
	char *json_raw = rz_structured_data_to_json(sd_raw);
	mu_assert_notnull(json_raw, "raw json");
	mu_assert_null(strstr(json_raw, "\"MEMDUMP\""), "normal PE omits MEMDUMP block");
	free(json_raw);

	ut64 baddr = bf_raw->o->opts.baseaddr;
	const RzPVector *entries_raw = rz_bin_object_get_entries(bf_raw->o);
	mu_assert_true(rz_pvector_len(entries_raw) >= 1, "raw entrypoint");
	ut64 raw_ep_vaddr = ((RzBinAddr *)rz_pvector_at(entries_raw, 0))->vaddr;
	size_t raw_imports_count = rz_pvector_len(rz_bin_object_get_imports(bf_raw->o));
	size_t raw_symbols_count = rz_pvector_len(rz_bin_object_get_symbols(bf_raw->o));
	size_t raw_relocs_count = bf_raw->o->relocs ? bf_raw->o->relocs->relocs_count : 0;
	mu_assert_true(raw_imports_count > 0, "baseline has imports");
	mu_assert_true(raw_relocs_count > 0, "baseline has relocs");
	rz_bin_file_delete(bin, bf_raw);

	// Virtual-mapped memory dump
	RzBinFile *bf = open_pe_bytes(bin, dump, dump_len, "cm01_memdump.bin");
	mu_assert_notnull(bf, "open memdump cm01.exe");
	mu_assert_streq(bf->o->plugin->name, "pe", "memdump plugin is pe");

	Sdb *pe_db = sdb_ns(bf->sdb, "pe", false);
	mu_assert_notnull(pe_db, "memdump pe sdb");
	mu_assert_true(sdb_bool_get(pe_db, "memdump"), "memdump flag set");
	mu_assert_false(sdb_bool_get(pe_db, "wiped_dos_header"), "DOS header intact");

	const RzStructuredData *sd = rz_bin_object_get_structured_data(bf->o);
	mu_assert_notnull(sd, "memdump structured data");
	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "memdump json");
	mu_assert_notnull(strstr(json, "\"MEMDUMP\""), "MEMDUMP block present");
	mu_assert_notnull(strstr(json, "\"VirtualLayout\":true"), "VirtualLayout is true");
	mu_assert_notnull(strstr(json, "\"WipedDosHeader\":false"), "WipedDosHeader is false");
	free(json);

	// Sections map 1:1 (paddr == rva)
	RzPVector *sections = rz_bin_object_get_sections(bf->o);
	mu_assert_true(rz_pvector_len(sections) >= 6, "all 6 sections present");
	void **it;
	rz_pvector_foreach (sections, it) {
		RzBinSection *sec = *it;
		ut64 expected_rva = sec->vaddr - baddr;
		mu_assert_eq(sec->paddr, expected_rva, "section paddr == VirtualAddress");
		mu_assert_eq(sec->size, RZ_MIN(sec->vsize, dump_len - sec->paddr), "section size clamped to buffer");
	}
	rz_pvector_free(sections);

	// Entrypoint, imports, symbols, relocs, strings
	const RzPVector *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_true(rz_pvector_len(entries) >= 1, "memdump entrypoint");
	const RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->vaddr, raw_ep_vaddr, "entry vaddr matches baseline");
	mu_assert_eq(ep->paddr, raw_ep_vaddr - baddr, "entry paddr == RVA in memdump");

	mu_assert_eq(rz_pvector_len(rz_bin_object_get_imports(bf->o)), raw_imports_count, "imports match baseline");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_symbols(bf->o)), raw_symbols_count, "symbols match baseline");
	mu_assert_notnull(bf->o->relocs, "memdump relocs");
	mu_assert_eq(bf->o->relocs->relocs_count, raw_relocs_count, "relocs match baseline");

	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	bool found_str = false;
	rz_pvector_foreach (strings, it) {
		RzBinString *s = *it;
		if (s->string && strstr(s->string, "CrackMe")) {
			found_str = true;
			break;
		}
	}
	mu_assert_true(found_str, "strings recovered from virtual-mapped sections");

	rz_bin_free(bin);
	free(dump);
	free(raw);
	mu_end;
}

static bool test_pe64_virtual_memdump_and_debug(void) {
	size_t raw_len = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/rizin_vs2019_debug.exe", &raw_len);
	mu_assert_notnull(raw, "slurp rizin_vs2019_debug.exe");

	size_t dump_len = 0;
	ut8 *dump = build_virtual_memdump(raw, raw_len, &dump_len);
	mu_assert_notnull(dump, "build pe64 virtual memdump");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	RzBinFile *bf_raw = open_pe_bytes(bin, raw, raw_len, "vs2019_raw.exe");
	mu_assert_notnull(bf_raw, "open raw pe64");
	ut64 baddr = bf_raw->o->opts.baseaddr;
	ut64 raw_ep_vaddr = ((RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf_raw->o), 0))->vaddr;
	size_t raw_imports = rz_pvector_len(rz_bin_object_get_imports(bf_raw->o));
	char *raw_guid = rz_str_dup(bf_raw->o->info->guid);
	char *raw_pdb = rz_str_dup(bf_raw->o->info->debug_file_name);
	mu_assert_notnull(raw_guid, "baseline has CodeView GUID");
	mu_assert_notnull(raw_pdb, "baseline has PDB path");
	rz_bin_file_delete(bin, bf_raw);

	RzBinFile *bf = open_pe_bytes(bin, dump, dump_len, "vs2019_memdump.bin");
	mu_assert_notnull(bf, "open pe64 memdump");
	mu_assert_streq(bf->o->plugin->name, "pe64", "plugin is pe64");
	mu_assert_true(sdb_bool_get(sdb_ns(bf->sdb, "pe", false), "memdump"), "pe64 memdump flag set");

	const RzStructuredData *sd = rz_bin_object_get_structured_data(bf->o);
	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "pe64 memdump json");
	mu_assert_notnull(strstr(json, "\"VirtualLayout\":true"), "pe64 VirtualLayout true");
	free(json);

	const RzBinAddr *ep = rz_pvector_at(rz_bin_object_get_entries(bf->o), 0);
	mu_assert_eq(ep->vaddr, raw_ep_vaddr, "pe64 entry vaddr");
	mu_assert_eq(ep->paddr, raw_ep_vaddr - baddr, "pe64 entry paddr == RVA");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_imports(bf->o)), raw_imports, "pe64 imports match");
	mu_assert_streq(bf->o->info->guid, raw_guid, "pe64 CodeView GUID recovered from memdump");
	mu_assert_streq(bf->o->info->debug_file_name, raw_pdb, "pe64 PDB path recovered from memdump");

	free(raw_guid);
	free(raw_pdb);
	rz_bin_free(bin);
	free(dump);
	free(raw);
	mu_end;
}

static bool test_pe_dotnet_virtual_memdump(void) {
	size_t raw_len = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/dotnet20.exe", &raw_len);
	mu_assert_notnull(raw, "slurp dotnet20.exe");

	size_t dump_len = 0;
	ut8 *dump = build_virtual_memdump(raw, raw_len, &dump_len);
	mu_assert_notnull(dump, "build dotnet virtual memdump");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	RzBinFile *bf = open_pe_bytes(bin, dump, dump_len, "dotnet20_memdump.bin");
	mu_assert_notnull(bf, "open dotnet memdump");
	mu_assert_streq(bf->o->plugin->name, "pe", "plugin is pe");
	mu_assert_true(sdb_bool_get(sdb_ns(bf->sdb, "pe", false), "memdump"), "dotnet memdump detected");
	mu_assert_streq(bf->o->info->lang, "cil", "CLR detected in memdump");
	const RzPVector *classes = rz_bin_object_get_classes(bf->o);
	mu_assert_notnull(classes, "CLR classes in memdump");
	mu_assert_true(rz_pvector_len(classes) >= 2, "CLR TypeDef classes recovered");

	rz_bin_free(bin);
	free(dump);
	free(raw);
	mu_end;
}

static bool test_pe_wiped_dos_header_recovery(void) {
	const char *paths[] = {
		"bins/pe/cm01.exe",
		"bins/pe/testapp-msvc64.exe",
	};
	const char *expected_plugins[] = { "pe", "pe64" };

	for (size_t i = 0; i < RZ_ARRAY_SIZE(paths); i++) {
		size_t raw_len = 0;
		ut8 *raw = (ut8 *)rz_file_slurp(paths[i], &raw_len);
		mu_assert_notnull(raw, "slurp PE for wiped DOS test");
		ut32 lfanew = rz_read_le32(raw + TEST_PE_DOS_LFANEW_OFF);

		RzBin *bin = rz_bin_new();
		mu_assert_notnull(bin, "rz_bin_new");

		RzBinFile *bf_base = open_pe_bytes(bin, raw, raw_len, paths[i]);
		mu_assert_notnull(bf_base, "open baseline PE");
		ut64 baddr = bf_base->o->opts.baseaddr;
		ut64 base_ep_vaddr = ((RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf_base->o), 0))->vaddr;
		ut64 base_ep_paddr = ((RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf_base->o), 0))->paddr;
		size_t base_imports = rz_pvector_len(rz_bin_object_get_imports(bf_base->o));
		rz_bin_file_delete(bin, bf_base);

		// Case A: zero entire DOS header + stub up to NT header (both MZ and e_lfanew zeroed)
		ut8 *wiped_full = malloc(raw_len);
		mu_assert_notnull(wiped_full, "alloc wiped_full");
		memcpy(wiped_full, raw, raw_len);
		memset(wiped_full, 0, lfanew);

		RzBinFile *bf_full = open_pe_bytes(bin, wiped_full, raw_len, "wiped_full.bin");
		mu_assert_notnull(bf_full, "open fully wiped DOS header PE");
		mu_assert_streq(bf_full->o->plugin->name, expected_plugins[i], "plugin matched");
		Sdb *pe_db = sdb_ns(bf_full->sdb, "pe", false);
		mu_assert_true(sdb_bool_get(pe_db, "wiped_dos_header"), "wiped_dos_header flag set");
		mu_assert_false(sdb_bool_get(pe_db, "memdump"), "raw layout stays non-memdump");
		const RzBinAddr *ep_full = rz_pvector_at(rz_bin_object_get_entries(bf_full->o), 0);
		mu_assert_eq(ep_full->vaddr, base_ep_vaddr, "wiped_full entry vaddr");
		mu_assert_eq(ep_full->paddr, base_ep_paddr, "wiped_full entry paddr");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_imports(bf_full->o)), base_imports, "wiped_full imports");
		rz_bin_file_delete(bin, bf_full);
		free(wiped_full);

		// Case B: wipe only MZ signature bytes, leaving e_lfanew intact (fast path)
		ut8 *wiped_mz = malloc(raw_len);
		mu_assert_notnull(wiped_mz, "alloc wiped_mz");
		memcpy(wiped_mz, raw, raw_len);
		memset(wiped_mz, 0, TEST_DOS_MZ_WIPE_LEN);

		RzBinFile *bf_mz = open_pe_bytes(bin, wiped_mz, raw_len, "wiped_mz.bin");
		mu_assert_notnull(bf_mz, "open wiped MZ PE");
		mu_assert_streq(bf_mz->o->plugin->name, expected_plugins[i], "wiped MZ plugin matched");
		mu_assert_true(sdb_bool_get(sdb_ns(bf_mz->sdb, "pe", false), "wiped_dos_header"), "wiped MZ flag set");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_imports(bf_mz->o)), base_imports, "wiped MZ imports");
		rz_bin_file_delete(bin, bf_mz);
		free(wiped_mz);

		// Case C: combined virtual-mapped memory dump + wiped DOS header
		size_t dump_len = 0;
		ut8 *dump = build_virtual_memdump(raw, raw_len, &dump_len);
		mu_assert_notnull(dump, "build combined memdump");
		memset(dump, 0, lfanew);

		RzBinFile *bf_both = open_pe_bytes(bin, dump, dump_len, "wiped_memdump.bin");
		mu_assert_notnull(bf_both, "open combined wiped memdump");
		mu_assert_streq(bf_both->o->plugin->name, expected_plugins[i], "combined plugin matched");
		Sdb *both_db = sdb_ns(bf_both->sdb, "pe", false);
		mu_assert_true(sdb_bool_get(both_db, "wiped_dos_header"), "combined wiped_dos_header");
		mu_assert_true(sdb_bool_get(both_db, "memdump"), "combined memdump");

		char *json = rz_structured_data_to_json(rz_bin_object_get_structured_data(bf_both->o));
		mu_assert_notnull(json, "combined json");
		mu_assert_notnull(strstr(json, "\"VirtualLayout\":true"), "combined VirtualLayout true");
		mu_assert_notnull(strstr(json, "\"WipedDosHeader\":true"), "combined WipedDosHeader true");
		free(json);

		const RzBinAddr *ep_both = rz_pvector_at(rz_bin_object_get_entries(bf_both->o), 0);
		mu_assert_eq(ep_both->vaddr, base_ep_vaddr, "combined entry vaddr");
		mu_assert_eq(ep_both->paddr, base_ep_vaddr - baddr, "combined entry paddr == RVA");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_imports(bf_both->o)), base_imports, "combined imports");

		rz_bin_free(bin);
		free(dump);
		free(raw);
	}
	mu_end;
}

static bool test_pe_memdump_fallbacks_and_truncation(void) {
	size_t raw_len = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/cm01.exe", &raw_len);
	mu_assert_notnull(raw, "slurp cm01.exe");

	size_t dump_len = 0;
	ut8 *dump = build_virtual_memdump(raw, raw_len, &dump_len);
	mu_assert_notnull(dump, "build memdump");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// Case A: directory-less mapped dump with zeroed PointerToRawData/SizeOfRawData (Phase 2a)
	ut8 *dump_broken = malloc(dump_len);
	mu_assert_notnull(dump_broken, "alloc dump_broken");
	memcpy(dump_broken, dump, dump_len);
	zero_pe_data_directories(dump_broken, dump_len);
	ut32 lfanew = rz_read_le32(dump_broken + TEST_PE_DOS_LFANEW_OFF);
	ut16 nsects = rz_read_le16(dump_broken + lfanew + TEST_PE_FILE_NSECTS_OFF);
	ut16 opt_sz = rz_read_le16(dump_broken + lfanew + TEST_PE_FILE_OPTSZ_OFF);
	size_t sect_off = (size_t)lfanew + TEST_PE_NT_SIG_SIZE + TEST_PE_FILE_HDR_SIZE + opt_sz;
	for (ut16 i = 0; i < nsects; i++) {
		size_t off = sect_off + (size_t)i * TEST_PE_SECT_HDR_SIZE;
		rz_write_le32(dump_broken + off + TEST_PE_SECT_RAWSZ_OFF, 0);
		rz_write_le32(dump_broken + off + TEST_PE_SECT_RAWPTR_OFF, 0);
	}
	RzBinFile *bf_a = open_pe_bytes(bin, dump_broken, dump_len, "broken_raw_memdump.bin");
	mu_assert_notnull(bf_a, "open broken-raw memdump");
	mu_assert_true(sdb_bool_get(sdb_ns(bf_a->sdb, "pe", false), "memdump"), "Phase 2a detected memdump");
	rz_bin_file_delete(bin, bf_a);
	free(dump_broken);

	// Case B: directory-less mapped dump with intact raw pointers and zeroed header gap (Phase 2b)
	ut8 *dump_nodir = malloc(dump_len);
	mu_assert_notnull(dump_nodir, "alloc dump_nodir");
	memcpy(dump_nodir, dump, dump_len);
	zero_pe_data_directories(dump_nodir, dump_len);
	RzBinFile *bf_b = open_pe_bytes(bin, dump_nodir, dump_len, "nodir_memdump.bin");
	mu_assert_notnull(bf_b, "open directory-less memdump");
	mu_assert_true(sdb_bool_get(sdb_ns(bf_b->sdb, "pe", false), "memdump"), "Phase 2b detected memdump");
	rz_bin_file_delete(bin, bf_b);
	free(dump_nodir);

	// Case C: truncated mapped dump clamps last section size to available bytes
	size_t trunc_len = dump_len - TEST_PE_TRUNC_TAIL;
	RzBinFile *bf_c = open_pe_bytes(bin, dump, trunc_len, "trunc_memdump.bin");
	mu_assert_notnull(bf_c, "open truncated memdump");
	mu_assert_true(sdb_bool_get(sdb_ns(bf_c->sdb, "pe", false), "memdump"), "truncated memdump detected");
	RzPVector *secs = rz_bin_object_get_sections(bf_c->o);
	RzBinSection *last_sec = rz_pvector_at(secs, rz_pvector_len(secs) - 1);
	mu_assert_eq(last_sec->size, trunc_len - last_sec->paddr, "truncated last section clamped");
	rz_pvector_free(secs);
	rz_bin_file_delete(bin, bf_c);

	// Case D: heavily truncated dump where later sections start past EOF (size becomes 0)
	RzBinFile *bf_d = open_pe_bytes(bin, dump, TEST_PE_HEAVY_TRUNC_LEN, "heavy_trunc_memdump.bin");
	mu_assert_notnull(bf_d, "open heavily truncated memdump");
	mu_assert_true(sdb_bool_get(sdb_ns(bf_d->sdb, "pe", false), "memdump"), "heavily truncated memdump detected");
	RzPVector *d_secs = rz_bin_object_get_sections(bf_d->o);
	RzBinSection *d_last = rz_pvector_at(d_secs, rz_pvector_len(d_secs) - 1);
	mu_assert_eq(d_last->size, 0, "past-EOF section has size 0");
	rz_pvector_free(d_secs);
	rz_bin_file_delete(bin, bf_d);

	// Case E: section-unaligned memory dump where section 1 starts mid-page inside section 0's aligned span
	ut8 *unaligned = malloc(dump_len);
	mu_assert_notnull(unaligned, "alloc unaligned");
	memcpy(unaligned, dump, dump_len);
	size_t sec1_off = sect_off + TEST_PE_SECT_HDR_SIZE;
	rz_write_le32(unaligned + sec1_off + TEST_PE_SECT_VADDR_OFF, TEST_PE_UNALIGNED_VA);
	RzBinFile *bf_e = open_pe_bytes(bin, unaligned, dump_len, "unaligned_memdump.bin");
	mu_assert_notnull(bf_e, "open unaligned memdump");
	mu_assert_true(sdb_bool_get(sdb_ns(bf_e->sdb, "pe", false), "memdump"), "unaligned memdump detected");
	RzPVector *e_secs = rz_bin_object_get_sections(bf_e->o);
	RzBinSection *e_sec0 = rz_pvector_at(e_secs, 0);
	mu_assert_eq(e_sec0->vsize, TEST_PE_UNALIGNED_VA - e_sec0->paddr, "section 0 vsize clamped before unaligned section 1");
	rz_pvector_free(e_secs);
	rz_bin_file_delete(bin, bf_e);
	free(unaligned);

	// Case F: directory-less on-disk PE padded to SizeOfImage must NOT trigger Phase 2b memdump
	ut8 *padded_raw = calloc(1, dump_len);
	mu_assert_notnull(padded_raw, "alloc padded_raw");
	memcpy(padded_raw, raw, raw_len);
	zero_pe_data_directories(padded_raw, dump_len);
	RzBinFile *bf_f = open_pe_bytes(bin, padded_raw, dump_len, "padded_raw.exe");
	mu_assert_notnull(bf_f, "open padded raw PE");
	mu_assert_false(sdb_bool_get(sdb_ns(bf_f->sdb, "pe", false), "memdump"), "padded raw PE not misclassified");
	rz_bin_file_delete(bin, bf_f);
	free(padded_raw);

	// Case G: directory-less mapped dump with zeroed entrypoint bytes rejected by Phase 2b
	ut8 *zero_ep = malloc(dump_len);
	mu_assert_notnull(zero_ep, "alloc zero_ep");
	memcpy(zero_ep, dump, dump_len);
	zero_pe_data_directories(zero_ep, dump_len);
	ut32 ep_rva = rz_read_le32(zero_ep + lfanew + TEST_PE_OPT_EP_OFF);
	memset(zero_ep + ep_rva, 0, TEST_PE_EP_WIPE_LEN);
	RzBinFile *bf_g = open_pe_bytes(bin, zero_ep, dump_len, "zero_ep_nodir.bin");
	mu_assert_notnull(bf_g, "open zero_ep_nodir");
	mu_assert_false(sdb_bool_get(sdb_ns(bf_g->sdb, "pe", false), "memdump"), "zeroed EP rejected by Phase 2b");
	rz_bin_file_delete(bin, bf_g);
	free(zero_ep);

	rz_bin_free(bin);
	free(dump);
	free(raw);
	mu_end;
}

static bool test_pe_wiped_dos_false_positive_guards(void) {
	size_t raw_len = 0;
	ut8 *raw = (ut8 *)rz_file_slurp("bins/pe/cm01.exe", &raw_len);
	mu_assert_notnull(raw, "slurp cm01.exe");
	ut32 lfanew = rz_read_le32(raw + TEST_PE_DOS_LFANEW_OFF);
	ut16 nsects = rz_read_le16(raw + lfanew + TEST_PE_FILE_NSECTS_OFF);
	ut16 opt_sz = rz_read_le16(raw + lfanew + TEST_PE_FILE_OPTSZ_OFF);
	size_t sect_off = (size_t)lfanew + TEST_PE_NT_SIG_SIZE + TEST_PE_FILE_HDR_SIZE + opt_sz;

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// Case 0: 1-byte buffer rejected cleanly
	const ut8 tiny[TEST_TINY_BUF_LEN] = { 0 };
	RzBinFile *bf_tiny = open_pe_bytes(bin, tiny, sizeof(tiny), "tiny.bin");
	mu_assert_notnull(bf_tiny, "open tiny buffer");
	mu_assert_true(RZ_STR_NE(bf_tiny->o->plugin->name, "pe"), "1-byte buffer not pe");
	rz_bin_file_delete(bin, bf_tiny);

	// Case 1: embedded intact PE inside a ZIP-prefixed container must NOT trigger wiped-DOS recovery
	size_t container_len = TEST_ZIP_PREFIX_SIZE + raw_len;
	ut8 *container = calloc(1, container_len);
	mu_assert_notnull(container, "alloc container");
	memcpy(container, "PK\x03\x04", 4);
	memcpy(container + TEST_ZIP_PREFIX_SIZE, raw, raw_len);
	RzBinFile *bf_zip = open_pe_bytes(bin, container, container_len, "embedded.zip");
	mu_assert_notnull(bf_zip, "open container as fallback");
	mu_assert_true(RZ_STR_NE(bf_zip->o->plugin->name, "pe"), "embedded PE not misclassified as pe");
	mu_assert_true(RZ_STR_NE(bf_zip->o->plugin->name, "pe64"), "embedded PE not misclassified as pe64");
	rz_bin_file_delete(bin, bf_zip);
	free(container);

	// Cases 2..8: wiped DOS header + invalid NT header fields must all be rejected
	ut8 *mut = malloc(raw_len);
	mu_assert_notnull(mut, "alloc mut");

	// Invalid Machine
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le16(mut + lfanew + TEST_PE_FILE_MACHINE_OFF, TEST_PE_INVALID_MACHINE);
	RzBinFile *bf = open_pe_bytes(bin, mut, raw_len, "bad_machine.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "invalid Machine rejected");
	rz_bin_file_delete(bin, bf);

	// Zero sections and excess sections
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le16(mut + lfanew + TEST_PE_FILE_NSECTS_OFF, 0);
	bf = open_pe_bytes(bin, mut, raw_len, "zero_sects.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "0 sections rejected");
	rz_bin_file_delete(bin, bf);

	rz_write_le16(mut + lfanew + TEST_PE_FILE_NSECTS_OFF, TEST_PE_EXCESS_SECTIONS);
	bf = open_pe_bytes(bin, mut, raw_len, "excess_sects.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "excess sections rejected");
	rz_bin_file_delete(bin, bf);

	// Invalid SizeOfOptionalHeader (0 and > max)
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le16(mut + lfanew + TEST_PE_FILE_OPTSZ_OFF, 0);
	bf = open_pe_bytes(bin, mut, raw_len, "zero_optsz.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "0 SizeOfOptionalHeader rejected");
	rz_bin_file_delete(bin, bf);

	rz_write_le16(mut + lfanew + TEST_PE_FILE_OPTSZ_OFF, TEST_PE_EXCESS_OPTSZ);
	bf = open_pe_bytes(bin, mut, raw_len, "excess_optsz.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "excess SizeOfOptionalHeader rejected");
	rz_bin_file_delete(bin, bf);

	// Non-power-of-two SectionAlignment and SA < FA
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le32(mut + lfanew + TEST_PE_OPT_SA_OFF, TEST_PE_NON_POW2_ALIGN);
	bf = open_pe_bytes(bin, mut, raw_len, "bad_align.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "non-pow2 SectionAlignment rejected");
	rz_bin_file_delete(bin, bf);

	rz_write_le32(mut + lfanew + TEST_PE_OPT_SA_OFF, TEST_PE_SMALL_SA);
	rz_write_le32(mut + lfanew + TEST_PE_OPT_FA_OFF, TEST_PE_LARGER_FA);
	bf = open_pe_bytes(bin, mut, raw_len, "sa_lt_fa.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "SA < FA rejected");
	rz_bin_file_delete(bin, bf);

	// Zero SizeOfImage and too-small SizeOfHeaders
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le32(mut + lfanew + TEST_PE_OPT_SOI_OFF, 0);
	bf = open_pe_bytes(bin, mut, raw_len, "zero_soi.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "0 SizeOfImage rejected");
	rz_bin_file_delete(bin, bf);

	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	rz_write_le32(mut + lfanew + TEST_PE_OPT_SOH_OFF, TEST_PE_SMALL_SOH);
	bf = open_pe_bytes(bin, mut, raw_len, "small_soh.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "small SizeOfHeaders rejected");
	rz_bin_file_delete(bin, bf);

	// Truncated right after PE\0\0 signature
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	bf = open_pe_bytes(bin, mut, (size_t)lfanew + TEST_TRUNC_NT_EXTRA, "trunc_nt.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "truncated NT header rejected");
	rz_bin_file_delete(bin, bf);

	// All section VirtualAddresses zeroed
	memcpy(mut, raw, raw_len);
	memset(mut, 0, lfanew);
	for (ut16 i = 0; i < nsects; i++) {
		size_t off = sect_off + (size_t)i * TEST_PE_SECT_HDR_SIZE;
		rz_write_le32(mut + off + TEST_PE_SECT_VADDR_OFF, 0);
	}
	bf = open_pe_bytes(bin, mut, raw_len, "zero_vas.bin");
	mu_assert_true(RZ_STR_NE(bf->o->plugin->name, "pe"), "all-zero section VAs rejected");
	rz_bin_file_delete(bin, bf);

	// Forced "pe" plugin on non-PE buffer fails cleanly in bin_pe_init_hdr
	rz_bin_force_plugin(bin, "pe");
	memset(mut, 0, raw_len);
	bf = open_pe_bytes(bin, mut, raw_len, "forced_zero.bin");
	mu_assert_null(bf, "forced pe plugin rejects all-zero buffer");
	rz_bin_force_plugin(bin, NULL);

	free(mut);
	rz_bin_free(bin);
	free(raw);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_pe32_virtual_memdump);
	mu_run_test(test_pe64_virtual_memdump_and_debug);
	mu_run_test(test_pe_dotnet_virtual_memdump);
	mu_run_test(test_pe_wiped_dos_header_recovery);
	mu_run_test(test_pe_memdump_fallbacks_and_truncation);
	mu_run_test(test_pe_wiped_dos_false_positive_guards);
	return tests_passed != tests_run;
}

mu_main(all_tests)
