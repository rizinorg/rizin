// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include "../../librz/bin/format/pe/pe.h"
#include "minunit.h"

#define TEST_TEXT_RVA   0x1000
#define TEST_TEXT_PADDR 0x200
#define TEST_TEXT_SIZE  0x2000
#define TEST_SYMTBL_OFF (TEST_TEXT_PADDR + TEST_TEXT_SIZE)
#define TEST_PE32_BASE  0x00400000ULL
#define TEST_PE64_BASE  0x140000000ULL

/**
 * \brief Writes a minimal valid PE32 or PE32+ image header with one .text section.
 */
static void init_minimal_pe(ut8 *buf, bool is_pe64, ut32 sym_tbl_off, ut32 num_syms,
	ut32 export_rva, ut32 export_size) {
	// DOS header
	buf[0x00] = 'M';
	buf[0x01] = 'Z';
	rz_write_le32(buf + 0x3c, 0x40); // e_lfanew

	// NT signature
	buf[0x40] = 'P';
	buf[0x41] = 'E';

	// COFF file header at 0x44
	rz_write_le16(buf + 0x44, is_pe64 ? PE_IMAGE_FILE_MACHINE_AMD64 : PE_IMAGE_FILE_MACHINE_I386);
	rz_write_le16(buf + 0x46, 1); // NumberOfSections
	rz_write_le32(buf + 0x4c, sym_tbl_off); // PointerToSymbolTable
	rz_write_le32(buf + 0x50, num_syms); // NumberOfSymbols
	rz_write_le16(buf + 0x54, is_pe64 ? 0xf0 : 0xe0); // SizeOfOptionalHeader
	rz_write_le16(buf + 0x56, 0x0002); // Characteristics (EXECUTABLE_IMAGE)

	// Optional header at 0x58
	rz_write_le16(buf + 0x58, is_pe64 ? PE_IMAGE_FILE_TYPE_PE32PLUS : PE_IMAGE_FILE_TYPE_PE32);
	rz_write_le32(buf + 0x68, TEST_TEXT_RVA); // AddressOfEntryPoint
	rz_write_le32(buf + 0x6c, TEST_TEXT_RVA); // BaseOfCode
	if (is_pe64) {
		rz_write_le64(buf + 0x70, TEST_PE64_BASE); // ImageBase
	} else {
		rz_write_le32(buf + 0x70, TEST_TEXT_RVA + TEST_TEXT_SIZE); // BaseOfData
		rz_write_le32(buf + 0x74, (ut32)TEST_PE32_BASE); // ImageBase
	}
	rz_write_le32(buf + 0x78, 0x1000); // SectionAlignment
	rz_write_le32(buf + 0x7c, 0x200); // FileAlignment
	rz_write_le32(buf + 0x90, 0x4000); // SizeOfImage
	rz_write_le32(buf + 0x94, TEST_TEXT_PADDR); // SizeOfHeaders
	rz_write_le16(buf + 0x9c, 3); // Subsystem (CUI)

	const size_t n_dirs_off = is_pe64 ? 0xc4 : 0xb4;
	const size_t export_dir_off = is_pe64 ? 0xc8 : 0xb8;
	const size_t sect_off = is_pe64 ? 0x148 : 0x138;
	rz_write_le32(buf + n_dirs_off, 16); // NumberOfRvaAndSizes
	rz_write_le32(buf + export_dir_off, export_rva);
	rz_write_le32(buf + export_dir_off + 4, export_size);

	// Section 0: .text
	memcpy(buf + sect_off, ".text", 5);
	rz_write_le32(buf + sect_off + 8, TEST_TEXT_SIZE); // VirtualSize
	rz_write_le32(buf + sect_off + 12, TEST_TEXT_RVA); // VirtualAddress
	rz_write_le32(buf + sect_off + 16, TEST_TEXT_SIZE); // SizeOfRawData
	rz_write_le32(buf + sect_off + 20, TEST_TEXT_PADDR); // PointerToRawData
	rz_write_le32(buf + sect_off + 36, IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ);
}

static void write_coff_sym(ut8 *dst, const char *short_name, ut32 str_index,
	ut32 value, ut16 secnum, ut16 symtype, ut8 symclass, ut8 numaux) {
	memset(dst, 0, COFF_SYMBOL_SIZE);
	if (short_name) {
		size_t len = strlen(short_name);
		memcpy(dst, short_name, RZ_MIN(len, 8));
	} else {
		rz_write_le32(dst, 0);
		rz_write_le32(dst + 4, str_index);
	}
	rz_write_le32(dst + 8, value);
	rz_write_le16(dst + 12, secnum);
	rz_write_le16(dst + 14, symtype);
	dst[16] = symclass;
	dst[17] = numaux;
}

static const RzBinSymbol *find_symbol_by_vaddr(const RzPVector /*<RzBinSymbol *>*/ *syms, ut64 vaddr) {
	void **it;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->vaddr == vaddr) {
			return sym;
		}
	}
	return NULL;
}

static bool run_coff_long_names_case(bool is_pe64) {
	// 8 symbol records (0..7):
	//  0: short name (8 chars, no NUL)
	//  1: long name > 256 bytes (600 chars) with 1 aux record
	//  2: aux record whose raw bytes match secnum=1, symtype=32 (must be skipped!)
	//  3: unterminated string-table entry > PE_MAX_SYMBOL_NAME_LEN (must cap at PE_MAX_SYMBOL_NAME_LEN)
	//  4: out-of-bounds string-table index (must fall back to unk_*)
	//  5: non-function symbol (.file) with 1 aux record
	//  6: bogus aux record matching secnum=1, symtype=32 (must be skipped!) + large numaux clamp check on last sym
	const ut32 num_syms = 8;
	const size_t str_tbl_off = TEST_SYMTBL_OFF + (size_t)num_syms * COFF_SYMBOL_SIZE;

	const size_t long_len = 600;
	const size_t overcap_len = PE_MAX_SYMBOL_NAME_LEN + 256;
	const size_t long_idx = 4;
	const size_t overcap_idx = long_idx + long_len + 1;
	const size_t str_tbl_size = overcap_idx + overcap_len;
	const size_t total_size = str_tbl_off + str_tbl_size;

	ut8 *raw = calloc(1, total_size);
	if (!raw) {
		mu_fail("calloc failed");
		return false;
	}

	init_minimal_pe(raw, is_pe64, TEST_SYMTBL_OFF, num_syms, 0, 0);

	// Populate COFF string table
	rz_write_le32(raw + str_tbl_off, (ut32)str_tbl_size);
	char expected_long[601];
	memset(expected_long, 'a', long_len);
	memcpy(expected_long, "long_prefix_", 12);
	memcpy(expected_long + long_len - 12, "_long_suffix", 12);
	expected_long[long_len] = '\0';
	memcpy(raw + str_tbl_off + long_idx, expected_long, long_len + 1);

	// Unterminated over-cap string running straight to EOF (no NUL byte)
	memset(raw + str_tbl_off + overcap_idx, 'Z', overcap_len);

	// Symbol 0: exact 8-byte short name
	write_coff_sym(raw + TEST_SYMTBL_OFF + 0 * COFF_SYMBOL_SIZE, "eightchr", 0, 0x10, 1, 32, 2, 0);
	// Symbol 1: 600-byte long name + 1 aux record
	write_coff_sym(raw + TEST_SYMTBL_OFF + 1 * COFF_SYMBOL_SIZE, NULL, (ut32)long_idx, 0x20, 1, 32, 2, 1);
	// Record 2: aux record crafted to look like a .text function (must be skipped!)
	write_coff_sym(raw + TEST_SYMTBL_OFF + 2 * COFF_SYMBOL_SIZE, "bogusaux", 0, 0x25, 1, 32, 2, 0);
	// Symbol 3: unterminated string-table entry exceeding PE_MAX_SYMBOL_NAME_LEN
	write_coff_sym(raw + TEST_SYMTBL_OFF + 3 * COFF_SYMBOL_SIZE, NULL, (ut32)overcap_idx, 0x30, 1, 32, 2, 0);
	// Symbol 4: OOB string-table index -> unk_* fallback
	write_coff_sym(raw + TEST_SYMTBL_OFF + 4 * COFF_SYMBOL_SIZE, NULL, 0x7fffffff, 0x40, 1, 32, 2, 0);
	// Symbol 5: non-.text symbol with 1 aux record
	write_coff_sym(raw + TEST_SYMTBL_OFF + 5 * COFF_SYMBOL_SIZE, ".file", 0, 0, 0, 0, 103, 1);
	// Record 6: aux record of .file crafted to look like .text function (must be skipped!)
	write_coff_sym(raw + TEST_SYMTBL_OFF + 6 * COFF_SYMBOL_SIZE, "fileaux1", 0, 0x55, 1, 32, 2, 0);
	// Symbol 7: last symbol with excessive numaux (200) -> must clamp safely
	write_coff_sym(raw + TEST_SYMTBL_OFF + 7 * COFF_SYMBOL_SIZE, "tailfn", 0, 0x60, 1, 32, 2, 200);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, total_size);
	free(raw);
	if (!buf) {
		mu_fail("rz_buf_new_with_bytes failed");
		return false;
	}

	RzBin *bin = rz_bin_new();
	if (!bin) {
		rz_buf_free(buf);
		mu_fail("rz_bin_new failed");
		return false;
	}

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = is_pe64 ? "coff_long_pe64.exe" : "coff_long_pe32.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "PE binfile loaded");
	mu_assert_notnull(bf->o, "PE object loaded");
	mu_assert_streq(bf->o->plugin->name, is_pe64 ? "pe64" : "pe", "expected PE plugin");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols vector");
	mu_assert_eq(rz_pvector_len(syms), 5, "only 5 real .text functions (aux records skipped)");

	const ut64 base = is_pe64 ? TEST_PE64_BASE : TEST_PE32_BASE;

	const RzBinSymbol *s_short = find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x10);
	mu_assert_notnull(s_short, "short 8-char symbol present");
	mu_assert_streq(s_short->name, "eightchr", "exact 8-char short name");

	const RzBinSymbol *s_long = find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x20);
	mu_assert_notnull(s_long, "long 600-char symbol present");
	mu_assert_eq(strlen(s_long->name), long_len, "600-char symbol not truncated");
	mu_assert_streq(s_long->name, expected_long, "600-char symbol content intact");

	mu_assert_null(find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x25), "function aux record skipped");
	mu_assert_null(find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x55), ".file aux record skipped");

	const RzBinSymbol *s_cap = find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x30);
	mu_assert_notnull(s_cap, "capped unterminated symbol present");
	mu_assert_eq(strlen(s_cap->name), PE_MAX_SYMBOL_NAME_LEN, "unterminated string capped at PE_MAX_SYMBOL_NAME_LEN");

	const RzBinSymbol *s_unk = find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x40);
	mu_assert_notnull(s_unk, "OOB index fallback symbol present");
	mu_assert_streq(s_unk->name, "unk_3", "OOB string-table index falls back to unk_3");

	const RzBinSymbol *s_tail = find_symbol_by_vaddr(syms, base + TEST_TEXT_RVA + 0x60);
	mu_assert_notnull(s_tail, "tail symbol with clamped numaux present");
	mu_assert_streq(s_tail->name, "tailfn", "tail symbol name intact");

	rz_bin_free(bin);
	rz_buf_free(buf);
	return true;
}

static bool test_pe32_coff_long_symbol_names(void) {
	mu_assert_true(run_coff_long_names_case(false), "PE32 COFF long symbol names");
	mu_end;
}

static bool test_pe64_coff_long_symbol_names(void) {
	mu_assert_true(run_coff_long_names_case(true), "PE64 COFF long symbol names");
	mu_end;
}

static bool test_pe_long_export_and_coff_combined(void) {
	// Export directory inside .text at RVA 0x1100 (file offset 0x300), size 0x400:
	//  - export 0: named export with 400-byte name
	//  - export 1: ordinal-only export (Ordinal_2)
	//  - export 2: forwarded export ("OTHER.Target")
	// Plus 1 COFF symbol table entry > 256 bytes appended after exports.
	const ut32 num_syms = 1;
	const size_t str_tbl_off = TEST_SYMTBL_OFF + COFF_SYMBOL_SIZE;
	const size_t coff_name_len = 320;
	const size_t total_size = str_tbl_off + 4 + coff_name_len + 1;

	ut8 *raw = calloc(1, total_size);
	if (!raw) {
		mu_fail("calloc failed");
		return false;
	}

	const ut32 exp_rva = TEST_TEXT_RVA + 0x100;
	const ut32 exp_size = 0x500;
	init_minimal_pe(raw, true, TEST_SYMTBL_OFF, num_syms, exp_rva, exp_size);

	const size_t exp_off = TEST_TEXT_PADDR + 0x100; // maps to exp_rva
	const ut32 dll_name_rva = exp_rva + 0x40;
	const ut32 funcs_rva = exp_rva + 0x60;
	const ut32 names_rva = exp_rva + 0x80;
	const ut32 ords_rva = exp_rva + 0xa0;
	const ut32 fwd_rva = exp_rva + 0xc0;
	const ut32 long_exp_rva = exp_rva + 0x100;

	// IMAGE_EXPORT_DIRECTORY
	rz_write_le32(raw + exp_off + 0x0c, dll_name_rva); // Name
	rz_write_le32(raw + exp_off + 0x10, 1); // Base
	rz_write_le32(raw + exp_off + 0x14, 3); // NumberOfFunctions
	rz_write_le32(raw + exp_off + 0x18, 2); // NumberOfNames
	rz_write_le32(raw + exp_off + 0x1c, funcs_rva); // AddressOfFunctions
	rz_write_le32(raw + exp_off + 0x20, names_rva); // AddressOfNames
	rz_write_le32(raw + exp_off + 0x24, ords_rva); // AddressOfOrdinals

	memcpy(raw + TEST_TEXT_PADDR + (dll_name_rva - TEST_TEXT_RVA), "longtest.dll", 13);

	// AddressOfFunctions[0..2]
	const size_t funcs_off = TEST_TEXT_PADDR + (funcs_rva - TEST_TEXT_RVA);
	rz_write_le32(raw + funcs_off + 0, TEST_TEXT_RVA + 0x10);
	rz_write_le32(raw + funcs_off + 4, TEST_TEXT_RVA + 0x20);
	rz_write_le32(raw + funcs_off + 8, fwd_rva); // inside export dir -> forwarder

	// AddressOfNames[0..1] -> export 0 (long name), export 2 (forwarded)
	const size_t names_off = TEST_TEXT_PADDR + (names_rva - TEST_TEXT_RVA);
	rz_write_le32(raw + names_off + 0, long_exp_rva);
	rz_write_le32(raw + names_off + 4, exp_rva + 0xe0);

	// AddressOfOrdinals[0..1]
	const size_t ords_off = TEST_TEXT_PADDR + (ords_rva - TEST_TEXT_RVA);
	rz_write_le16(raw + ords_off + 0, 0);
	rz_write_le16(raw + ords_off + 2, 2);

	memcpy(raw + TEST_TEXT_PADDR + (fwd_rva - TEST_TEXT_RVA), "OTHER.Target", 13);
	memcpy(raw + TEST_TEXT_PADDR + (exp_rva + 0xe0 - TEST_TEXT_RVA), "fwd_export", 11);

	char expected_exp[401];
	memset(expected_exp, 'e', 400);
	memcpy(expected_exp, "exp_start_", 10);
	memcpy(expected_exp + 392, "_exp_end", 8);
	expected_exp[400] = '\0';
	memcpy(raw + TEST_TEXT_PADDR + (long_exp_rva - TEST_TEXT_RVA), expected_exp, 401);

	// Appended COFF symbol > 256 bytes
	char expected_coff[321];
	memset(expected_coff, 'c', coff_name_len);
	memcpy(expected_coff, "coff_sym_", 9);
	expected_coff[coff_name_len] = '\0';
	rz_write_le32(raw + str_tbl_off, (ut32)(4 + coff_name_len + 1));
	memcpy(raw + str_tbl_off + 4, expected_coff, coff_name_len + 1);
	write_coff_sym(raw + TEST_SYMTBL_OFF, NULL, 4, 0x30, 1, 32, 2, 0);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, total_size);
	free(raw);
	if (!buf) {
		mu_fail("rz_buf_new_with_bytes failed");
		return false;
	}

	RzBin *bin = rz_bin_new();
	if (!bin) {
		rz_buf_free(buf);
		mu_fail("rz_bin_new failed");
		return false;
	}

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "combined_exports_coff.dll";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "PE64 DLL binfile loaded");
	mu_assert_notnull(bf->o, "PE64 DLL object loaded");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols vector");
	mu_assert_eq(rz_pvector_len(syms), 4, "3 DLL exports + 1 COFF symbol");

	const RzBinSymbol *s0 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x10);
	mu_assert_notnull(s0, "long named export present");
	mu_assert_eq(strlen(s0->name), 400, "400-byte export name not truncated");
	mu_assert_streq(s0->name, expected_exp, "long export name matches");
	mu_assert_streq(s0->libname, "longtest.dll", "export libname matches");

	const RzBinSymbol *s1 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x20);
	mu_assert_notnull(s1, "ordinal export present");
	mu_assert_streq(s1->name, "Ordinal_2", "ordinal export name matches");

	const RzBinSymbol *s2 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + fwd_rva);
	mu_assert_notnull(s2, "forwarded export present");
	mu_assert_streq(s2->name, "fwd_export", "forwarded export name matches");
	mu_assert_streq(s2->forwarder, "OTHER.Target", "forwarder target matches");

	const RzBinSymbol *s3 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x30);
	mu_assert_notnull(s3, "appended COFF symbol present");
	mu_assert_streq(s3->name, expected_coff, "appended COFF symbol name intact");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

static bool test_pe_export_error_paths_no_leak(void) {
	// Case A (mode 0): export 0 succeeds with heap-allocated name, export 1 fails AddressOfNames read (beach path)
	// Case B (mode 1): export 0 succeeds, export 1 has OOB name RVA (end path returning partial exports)
	// Case C (mode 2): invalid PointerToSymbolTable past EOF
	// Case D (mode 3): NumberOfSymbols * COFF_SYMBOL_SIZE > bin->size
	// Case E (mode 4): PointerToSymbolTable within 8 bytes of EOF (max_records == 0)
	// Case F (mode 5): COFF symbol table ends at EOF (no string table -> unk_0 fallback)
	const size_t total_size = TEST_SYMTBL_OFF;
	for (int mode = 0; mode < 6; mode++) {
		ut8 *raw = calloc(1, total_size);
		if (!raw) {
			mu_fail("calloc failed");
			return false;
		}
		const ut32 exp_rva = TEST_TEXT_RVA + 0x100;
		const ut32 exp_size = 0x200;
		if (mode == 2) {
			init_minimal_pe(raw, false, (ut32)(total_size + 0x100), 10, 0, 0);
		} else if (mode == 3) {
			init_minimal_pe(raw, false, TEST_TEXT_PADDR, 0x100000, 0, 0);
		} else if (mode == 4) {
			init_minimal_pe(raw, false, (ut32)(total_size - 8), 1, 0, 0);
		} else if (mode == 5) {
			const ut32 off = (ut32)(total_size - COFF_SYMBOL_SIZE);
			init_minimal_pe(raw, false, off, 1, 0, 0);
			write_coff_sym(raw + off, NULL, 4, 0x10, 1, 32, 2, 0);
		} else {
			init_minimal_pe(raw, false, 0, 0, exp_rva, exp_size);
			const size_t exp_off = TEST_TEXT_PADDR + 0x100;
			const ut32 funcs_rva = exp_rva + 0x40;
			const ut32 ords_rva = exp_rva + 0x60;
			const ut32 names_rva = (mode == 0) ? (TEST_TEXT_RVA + TEST_TEXT_SIZE - 4) : (exp_rva + 0x80);

			rz_write_le32(raw + exp_off + 0x10, 1); // Base
			rz_write_le32(raw + exp_off + 0x14, 2); // NumberOfFunctions
			rz_write_le32(raw + exp_off + 0x18, 2); // NumberOfNames
			rz_write_le32(raw + exp_off + 0x1c, funcs_rva);
			rz_write_le32(raw + exp_off + 0x20, names_rva);
			rz_write_le32(raw + exp_off + 0x24, ords_rva);

			const size_t funcs_off = TEST_TEXT_PADDR + (funcs_rva - TEST_TEXT_RVA);
			rz_write_le32(raw + funcs_off + 0, TEST_TEXT_RVA + 0x10);
			rz_write_le32(raw + funcs_off + 4, TEST_TEXT_RVA + 0x20);

			const size_t ords_off = TEST_TEXT_PADDR + (ords_rva - TEST_TEXT_RVA);
			rz_write_le16(raw + ords_off + 0, 0);
			rz_write_le16(raw + ords_off + 2, 1);

			const ut32 name0_rva = exp_rva + 0xa0;
			memcpy(raw + TEST_TEXT_PADDR + (name0_rva - TEST_TEXT_RVA), "first_ok", 9);

			if (mode == 0) {
				// names[0] sits in last 4 bytes of file; names[1] read hits EOF -> goto beach
				rz_write_le32(raw + total_size - 4, name0_rva);
			} else {
				// names[0] valid, names[1] points past EOF -> goto end (partial exports)
				const size_t names_off = TEST_TEXT_PADDR + (names_rva - TEST_TEXT_RVA);
				rz_write_le32(raw + names_off + 0, name0_rva);
				rz_write_le32(raw + names_off + 4, 0x0fffffff);
			}
		}

		RzBuffer *buf = rz_buf_new_with_bytes(raw, total_size);
		free(raw);
		if (!buf) {
			mu_fail("rz_buf_new_with_bytes failed");
			return false;
		}
		RzBin *bin = rz_bin_new();
		if (!bin) {
			rz_buf_free(buf);
			mu_fail("rz_bin_new failed");
			return false;
		}
		RzBinOptions opt;
		rz_bin_options_init(&opt, 0, 0, 0, false);
		opt.filename = "pe_export_err.dll";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, "PE binfile opened");
		mu_assert_notnull(bf->o, "PE object opened");
		const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
		mu_assert_notnull(syms, "symbols vector");
		if (mode == 0 || mode == 2 || mode == 3 || mode == 4) {
			mu_assert_eq(rz_pvector_len(syms), 0, "error/OOB path yields 0 exports");
		} else if (mode == 1) {
			mu_assert_eq(rz_pvector_len(syms), 1, "partial export path returns first valid export");
			const RzBinSymbol *s0 = rz_pvector_at(syms, 0);
			mu_assert_streq(s0->name, "first_ok", "partial export name intact");
		} else {
			mu_assert_eq(rz_pvector_len(syms), 1, "missing string table falls back to unk_0");
			const RzBinSymbol *s0 = rz_pvector_at(syms, 0);
			mu_assert_streq(s0->name, "unk_0", "missing string table fallback name");
		}
		rz_bin_free(bin);
		rz_buf_free(buf);
	}
	mu_end;
}

static bool test_pe_coff_strtab_bounds_and_growth(void) {
	// Verify string-table size header enforcement against trailing overlay bytes:
	//  - index == 0 (inside 4-byte size field) -> unk_*
	//  - index == 3 (inside 4-byte size field) -> unk_*
	//  - index >= str_tbl_size pointing into trailing overlay -> unk_*
	//  - unterminated string inside string table followed by overlay -> stops at str_tbl_size
	// Plus >64 symbols (70 total) to exercise geometric growth in parse_symbol_table().
	const ut32 num_syms = 70;
	const size_t str_tbl_off = TEST_SYMTBL_OFF + (size_t)num_syms * COFF_SYMBOL_SIZE;
	const char *unterm = "cut_at_end"; // 10 bytes, no NUL before str_tbl_size
	const size_t str_tbl_size = 4 + strlen(unterm);
	const char *overlay = "OVERLAY_DATA_MUST_NOT_LEAK\0";
	const size_t overlay_len = strlen(overlay) + 1;
	const size_t total_size = str_tbl_off + str_tbl_size + overlay_len;

	ut8 *raw = calloc(1, total_size);
	if (!raw) {
		mu_fail("calloc failed");
		return false;
	}

	init_minimal_pe(raw, true, TEST_SYMTBL_OFF, num_syms, 0, 0);
	rz_write_le32(raw + str_tbl_off, (ut32)str_tbl_size);
	memcpy(raw + str_tbl_off + 4, unterm, strlen(unterm));
	memcpy(raw + str_tbl_off + str_tbl_size, overlay, overlay_len);

	// 0: index == 0 -> must reject and fall back to unk_0
	write_coff_sym(raw + TEST_SYMTBL_OFF + 0 * COFF_SYMBOL_SIZE, NULL, 0, 0x10, 1, 32, 2, 0);
	// 1: index == 3 -> must reject and fall back to unk_1
	write_coff_sym(raw + TEST_SYMTBL_OFF + 1 * COFF_SYMBOL_SIZE, NULL, 3, 0x14, 1, 32, 2, 0);
	// 2: index == str_tbl_size (points into overlay) -> must reject and fall back to unk_2
	write_coff_sym(raw + TEST_SYMTBL_OFF + 2 * COFF_SYMBOL_SIZE, NULL, (ut32)str_tbl_size, 0x18, 1, 32, 2, 0);
	// 3: index == 4 (unterminated at str_tbl_size) -> must stop before overlay
	write_coff_sym(raw + TEST_SYMTBL_OFF + 3 * COFF_SYMBOL_SIZE, NULL, 4, 0x1c, 1, 32, 2, 0);
	// 4..69: short-named functions to force geometric buffer growth past initial 64-slot cap
	for (ut32 i = 4; i < num_syms; i++) {
		char sname[9];
		snprintf(sname, sizeof(sname), "fn_%04u", i);
		write_coff_sym(raw + TEST_SYMTBL_OFF + (size_t)i * COFF_SYMBOL_SIZE, sname, 0, 0x20 + i * 4, 1, 32, 2, 0);
	}

	RzBuffer *buf = rz_buf_new_with_bytes(raw, total_size);
	free(raw);
	if (!buf) {
		mu_fail("rz_buf_new_with_bytes failed");
		return false;
	}
	RzBin *bin = rz_bin_new();
	if (!bin) {
		rz_buf_free(buf);
		mu_fail("rz_bin_new failed");
		return false;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "coff_strtab_bounds.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "PE binfile opened");
	mu_assert_notnull(bf->o, "PE object opened");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols vector");
	mu_assert_eq(rz_pvector_len(syms), num_syms, "all 70 symbols parsed across geometric growth");

	const RzBinSymbol *s0 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x10);
	mu_assert_notnull(s0, "index==0 fallback present");
	mu_assert_streq(s0->name, "unk_0", "index==0 falls back to unk_0");

	const RzBinSymbol *s1 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x14);
	mu_assert_notnull(s1, "index==3 fallback present");
	mu_assert_streq(s1->name, "unk_1", "index==3 falls back to unk_1");

	const RzBinSymbol *s2 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x18);
	mu_assert_notnull(s2, "index>=str_tbl_size fallback present");
	mu_assert_streq(s2->name, "unk_2", "index>=str_tbl_size falls back to unk_2 instead of reading overlay");

	const RzBinSymbol *s3 = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x1c);
	mu_assert_notnull(s3, "bounded string-table symbol present");
	mu_assert_streq(s3->name, "cut_at_end", "unterminated string stops at str_tbl_size before overlay");

	const RzBinSymbol *s_last = find_symbol_by_vaddr(syms, TEST_PE64_BASE + TEST_TEXT_RVA + 0x20 + 69 * 4);
	mu_assert_notnull(s_last, "last grown symbol present");
	mu_assert_streq(s_last->name, "fn_0069", "last grown symbol name intact");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pe32_coff_long_symbol_names);
	mu_run_test(test_pe64_coff_long_symbol_names);
	mu_run_test(test_pe_long_export_and_coff_combined);
	mu_run_test(test_pe_export_error_paths_no_leak);
	mu_run_test(test_pe_coff_strtab_bounds_and_growth);
	return tests_passed != tests_run;
}

mu_main(all_tests)
