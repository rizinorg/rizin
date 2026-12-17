// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_bin.h>
#include <rz_util.h>
#include "../unit/minunit.h"

static RzBinFile *open_pe_bytes_baddr(RzBin *bin, const ut8 *data, size_t len, const char *name, ut64 baddr) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, baddr, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static RzBinFile *open_pe_bytes(RzBin *bin, const ut8 *data, size_t len, const char *name) {
	return open_pe_bytes_baddr(bin, data, len, name, UT64_MAX);
}

static st64 find_bytes(const ut8 *hay, size_t hlen, const ut8 *needle, size_t nlen) {
	const ut8 *p = rz_mem_mem(hay, hlen, needle, nlen);
	return p ? (st64)(p - hay) : -1;
}

static bool test_dotnet_valid_binaries(void) {
	const char *paths[] = {
		"bins/pe/dotnet20.exe",
		"bins/pe/ch22.exe",
		"bins/cil/AStyleWhore.exe",
		// the CLR data directory is after the NumberOfRvaAndSizes ones
		"bins/pe/tinynet.exe",
		"bins/pe/pemixed.exe",
		"bins/pe/mitigation_dynamic.exe",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(paths); i++) {
		size_t sz = 0;
		ut8 *data = (ut8 *)rz_file_slurp(paths[i], &sz);
		mu_assert_notnull(data, "slurp .NET PE");

		RzBin *bin = rz_bin_new();
		mu_assert_notnull(bin, "rz_bin_new");
		RzBinFile *bf = open_pe_bytes(bin, data, sz, paths[i]);
		mu_assert_notnull(bf, "open .NET PE");
		mu_assert_notnull(bf->o, "bin object");
		mu_assert_notnull(bf->o->info, "bin info");
		if (i < 4) {
			mu_assert_streq(bf->o->info->lang, "cil", "pure-IL lang is cil");
		}

		// Verify structured data contains CLR metadata
		const RzStructuredData *sd = rz_bin_object_get_structured_data(bf->o);
		mu_assert_notnull(sd, "structured data");
		char *json = rz_structured_data_to_json(sd);
		mu_assert_notnull(json, "structured data json");
		mu_assert_notnull(strstr(json, "\"CLR\""), "CLR key present");
		mu_assert_notnull(strstr(json, "\"Metadata\""), "Metadata key present");
		mu_assert_notnull(strstr(json, "\"RowCounts\""), "RowCounts key present");
		mu_assert_notnull(strstr(json, "\"Module\""), "Module key present");
		mu_assert_notnull(strstr(json, "\"Assembly\""), "Assembly key present");
		mu_assert_notnull(strstr(json, "\"AssemblyRefs\""), "AssemblyRefs key present");
		free(json);

		// Verify CLR classes and managed entrypoint
		const RzPVector *classes = rz_bin_object_get_classes(bf->o);
		mu_assert_notnull(classes, "CLR classes");
		if (i != 3) {
			mu_assert_true(rz_pvector_len(classes) >= 2, "at least 2 TypeDef classes");
		}
		if (i < 4) {
			const RzBinAddr *main_addr = rz_bin_object_get_special_symbol(bf->o, RZ_BIN_SPECIAL_SYMBOL_MAIN);
			mu_assert_notnull(main_addr, "CLR EntryPointToken resolved as MAIN");
			mu_assert_true(main_addr->vaddr > 0x400000, "valid managed main vaddr");
		}
		if (i == 0) {
			const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
			bool found_ctor = false;
			void **sit;
			rz_pvector_foreach (syms, sit) {
				RzBinSymbol *sym = *sit;
				if (sym->name && RZ_STR_EQ(sym->name, "HelloWorld::.ctor")) {
					mu_assert_true((sym->method_flags & RZ_BIN_METH_CONSTRUCTOR) != 0,
						"HelloWorld::.ctor symbol has RZ_BIN_METH_CONSTRUCTOR");
					found_ctor = true;
				}
			}
			mu_assert_true(found_ctor, "HelloWorld::.ctor found in symbols");
		}
		const RzPVector *tcs = rz_bin_file_get_trycatch(bf);
		mu_assert_notnull(tcs, "trycatch vector");
		if (i == 1 || i == 2) {
			mu_assert_true(rz_pvector_len(tcs) >= 5, "at least 5 EH clauses");
		}

		// Verify get_offset bounds checks (RID 0, huge RID, unknown type)
		mu_assert_neq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "valid MethodDef RID 1");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 0), UT64_MAX, "RID 0 returns UT64_MAX");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', -1), UT64_MAX, "negative RID returns UT64_MAX");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 999999), UT64_MAX, "OOB RID returns UT64_MAX");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'x', 1), UT64_MAX, "unknown type returns UT64_MAX");

		rz_bin_free(bin);
		free(data);
	}
	mu_end;
}

static bool test_dotnet_non_clr_pe(void) {
	const char *paths[] = {
		"bins/pe/fakenet.exe",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(paths); i++) {
		size_t sz = 0;
		ut8 *data = (ut8 *)rz_file_slurp(paths[i], &sz);
		mu_assert_notnull(data, "slurp non-CLR PE");

		RzBin *bin = rz_bin_new();
		RzBinFile *bf = open_pe_bytes(bin, data, sz, paths[i]);
		mu_assert_notnull(bf, "open PE");
		mu_assert_notnull(bf->o, "bin object");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "no CLR returns UT64_MAX");
		mu_assert_eq(rz_pvector_len(rz_bin_file_get_trycatch(bf)), 0, "no CLR trycatch");
		rz_bin_free(bin);
		free(data);
	}
	mu_end;
}

static bool test_dotnet_uncompressed_and_extradata(void) {
	size_t sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/pe/dotnet20.exe", &sz);
	mu_assert_notnull(orig, "slurp dotnet20.exe");

	st64 bsjb_off = find_bytes(orig, sz, (const ut8 *)"BSJB", 4);
	mu_assert_true(bsjb_off > 0, "found BSJB");
	st64 tilde_name_off = find_bytes(orig + bsjb_off, sz - bsjb_off, (const ut8 *)"#~\0", 3);
	mu_assert_true(tilde_name_off > 0, "found #~ stream header");
	tilde_name_off += bsjb_off;

	// Case 1: rename "#~" -> "#-" (uncompressed metadata tables stream)
	ut8 *copy = rz_mem_dup(orig, sz);
	mu_assert_notnull(copy, "dup");
	copy[tilde_name_off + 1] = '-';
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, copy, sz, "uncompressed.exe");
	mu_assert_notnull(bf, "open #- PE");
	char *json = rz_structured_data_to_json(rz_bin_object_get_structured_data(bf->o));
	mu_assert_notnull(json, "json");
	mu_assert_notnull(strstr(json, "\"Compressed\":false"), "#- marked uncompressed");
	mu_assert_true(rz_pvector_len(rz_bin_object_get_symbols(bf->o)) >= 2, "methods still parsed");
	free(json);
	rz_bin_free(bin);
	free(copy);

	// Case 2: HeapSizes |= 0x40 (ExtraData) by inserting 4 bytes after rowcounts in #~ stream
	ut32 tilde_rel = rz_read_le32(orig + tilde_name_off - 8);
	ut32 tilde_sz = rz_read_le32(orig + tilde_name_off - 4);
	ut64 tilde_abs = (ut64)bsjb_off + tilde_rel;
	mu_assert_true(tilde_abs + 24 < sz, "tilde header in bounds");
	ut64 valid = rz_read_le64(orig + tilde_abs + 8);
	ut32 ntables = rz_bits_count_ones_ut64(valid);
	ut64 insert_pos = tilde_abs + 24 + (ut64)ntables * 4;
	mu_assert_true(insert_pos < sz, "insert_pos in bounds");

	// Expand buffer by 4 bytes inside #~ (note: only #~ is at end or we bump following stream offsets)
	ut8 *ex = malloc(sz + 4);
	mu_assert_notnull(ex, "alloc extra");
	memcpy(ex, orig, insert_pos);
	rz_write_le32(ex + insert_pos, 0x11223344);
	memcpy(ex + insert_pos + 4, orig + insert_pos, sz - insert_pos);
	ex[tilde_abs + 6] |= 0x40; // DOTNET_HEAP_EXTRA_DATA
	rz_write_le32(ex + tilde_name_off - 4, tilde_sz + 4);
	// Bump offsets of streams located after #~
	ut32 ver_len = rz_read_le32(ex + bsjb_off + 12);
	ut16 nstreams = rz_read_le16(ex + bsjb_off + 18 + ver_len);
	ut64 sh_off = (ut64)bsjb_off + 20 + ver_len;
	for (ut16 s = 0; s < nstreams && sh_off + 8 < sz; s++) {
		ut32 soff = rz_read_le32(ex + sh_off);
		if (soff > tilde_rel) {
			rz_write_le32(ex + sh_off, soff + 4);
		}
		sh_off += 8;
		while (sh_off < sz && ex[sh_off] != '\0') {
			sh_off++;
		}
		sh_off = (sh_off + 1 + 3) & ~3ull;
	}
	// Bump CLR metadata_size so md_limit covers the shifted streams
	st64 clr_off = find_bytes(orig, sz, (const ut8 *)"\x48\x00\x00\x00\x02\x00\x05\x00", 8);
	if (clr_off > 0) {
		ut32 md_sz = rz_read_le32(ex + clr_off + 12);
		rz_write_le32(ex + clr_off + 12, md_sz + 4);
	}
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, ex, sz + 4, "extradata.exe");
	mu_assert_notnull(bf, "open ExtraData PE");
	mu_assert_neq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "MethodDef parsed after ExtraData");
	rz_bin_free(bin);
	free(ex);

	free(orig);
	mu_end;
}

static bool test_dotnet_malformed_mutations(void) {
	size_t sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/pe/ch22.exe", &sz);
	mu_assert_notnull(orig, "slurp ch22.exe");

	st64 bsjb_off = find_bytes(orig, sz, (const ut8 *)"BSJB", 4);
	mu_assert_true(bsjb_off > 0, "found BSJB");
	st64 tilde_name_off = find_bytes(orig + bsjb_off, sz - bsjb_off, (const ut8 *)"#~\0", 3);
	mu_assert_true(tilde_name_off > 0, "found #~");
	tilde_name_off += bsjb_off;
	ut32 tilde_rel = rz_read_le32(orig + tilde_name_off - 8);
	ut64 tilde_abs = (ut64)bsjb_off + tilde_rel;

	// 1. Corrupt CLR HeaderSize (cb < 0x48)
	st64 clr_off = find_bytes(orig, sz, (const ut8 *)"\x48\x00\x00\x00\x02\x00\x05\x00", 8);
	if (clr_off > 0) {
		ut8 *bad_cb = rz_mem_dup(orig, sz);
		rz_write_le32(bad_cb + clr_off, 0x10);
		RzBin *b_cb = rz_bin_new();
		RzBinFile *bf_cb = open_pe_bytes(b_cb, bad_cb, sz, "bad_cb.exe");
		mu_assert_notnull(bf_cb, "bad cb still opens PE");
		mu_assert_eq(bf_cb->o->plugin->get_offset(bf_cb, 'd', 1), UT64_MAX, "bad cb rejects CLR");
		rz_bin_free(b_cb);
		free(bad_cb);
	}

	// 1b. Corrupt BSJB signature
	ut8 *mut = rz_mem_dup(orig, sz);
	mut[bsjb_off] = 'X';
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, mut, sz, "bad_bsjb.exe");
	mu_assert_notnull(bf, "bad BSJB still opens PE");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "bad BSJB yields no methods");
	rz_bin_free(bin);
	free(mut);

	// 2. Huge VersionStringLength
	mut = rz_mem_dup(orig, sz);
	rz_write_le32(mut + bsjb_off + 12, 0x7fffffffu);
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, mut, sz, "huge_verlen.exe");
	mu_assert_notnull(bf, "huge verlen handled safely");
	rz_bin_free(bin);
	free(mut);

	// 3. Unknown table bit set in Valid mask (bit 63)
	mut = rz_mem_dup(orig, sz);
	ut64 valid = rz_read_le64(mut + tilde_abs + 8);
	rz_write_le64(mut + tilde_abs + 8, valid | (1ull << 63));
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, mut, sz, "bad_table_bit.exe");
	mu_assert_notnull(bf, "unknown table bit handled safely");
	rz_bin_free(bin);
	free(mut);

	// 4. Huge row count overflowing #~ stream bounds
	mut = rz_mem_dup(orig, sz);
	rz_write_le32(mut + tilde_abs + 24, 0x7fffffffu);
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, mut, sz, "huge_rowcount.exe");
	mu_assert_notnull(bf, "huge rowcount rejected without OOM");
	rz_bin_free(bin);
	free(mut);

	// 5. Truncated #~ stream
	mut = rz_mem_dup(orig, sz);
	rz_write_le32(mut + tilde_name_off - 4, 16);
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, mut, sz, "trunc_tilde.exe");
	mu_assert_notnull(bf, "truncated #~ handled safely");
	rz_bin_free(bin);
	free(mut);

	// 6. Corrupt method header (format bits 0x00 on first IL method)
	mut = rz_mem_dup(orig, sz);
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, orig, sz, "ch22_ref.exe");
	mu_assert_notnull(bf, "ref open");
	ut64 m1_vaddr = bf->o->plugin->get_offset(bf, 'd', 1);
	size_t orig_syms = rz_pvector_len(rz_bin_object_get_symbols(bf->o));
	rz_bin_free(bin);
	mu_assert_true(m1_vaddr > 0x400000, "valid method vaddr");
	// Corrupt first method's header byte (at paddr = rva - 0x2000 + 0x200 for .text; search exact paddr from symbol)
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, orig, sz, "ch22_ref2.exe");
	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	ut64 bad_hdr_paddr = UT64_MAX;
	void **it;
	rz_pvector_foreach (syms, it) {
		RzBinSymbol *s = *it;
		if (s->vaddr == m1_vaddr && s->paddr > 12) {
			// Check tiny (1 byte before) vs fat (12 bytes before)
			if ((orig[s->paddr - 1] & 0x03) == 0x02) {
				bad_hdr_paddr = s->paddr - 1;
			} else if ((orig[s->paddr - 12] & 0x03) == 0x03) {
				bad_hdr_paddr = s->paddr - 12;
			}
			break;
		}
	}
	rz_bin_free(bin);
	if (bad_hdr_paddr != UT64_MAX && bad_hdr_paddr < sz) {
		mut[bad_hdr_paddr] = 0x00; // invalid header format bits
		bin = rz_bin_new();
		bf = open_pe_bytes(bin, mut, sz, "bad_mhdr.exe");
		mu_assert_notnull(bf, "corrupt method header opens cleanly");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "bad header get_offset fails cleanly");
		// Must not drop all remaining symbols!
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_symbols(bf->o)), orig_syms - 1,
			"only corrupt method skipped, remaining preserved");
		rz_bin_free(bin);

		// Fat header with invalid size_dwords < 3 (flags = 0x1003 -> size_dwords = 1)
		mut[bad_hdr_paddr] = 0x03;
		mut[bad_hdr_paddr + 1] = 0x10;
		bin = rz_bin_new();
		bf = open_pe_bytes(bin, mut, sz, "bad_fat_mhdr.exe");
		mu_assert_notnull(bf, "bad fat header opens cleanly");
		mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 1), UT64_MAX, "bad fat header rejected");
		rz_bin_free(bin);
	}
	free(mut);

	// 7. Corrupt #US compressed length (truncated 2-byte / 4-byte / invalid 0xe0)
	st64 us_name_off = find_bytes(orig + bsjb_off, sz - bsjb_off, (const ut8 *)"#US\0", 4);
	if (us_name_off > 0) {
		us_name_off += bsjb_off;
		ut32 us_rel = rz_read_le32(orig + us_name_off - 8);
		ut64 us_abs = (ut64)bsjb_off + us_rel;
		const ut8 bad_us_bytes[] = { 0xe0, 0x80, 0xc0 };
		for (size_t k = 0; k < RZ_ARRAY_SIZE(bad_us_bytes); k++) {
			mut = rz_mem_dup(orig, sz);
			mut[us_abs + 1] = bad_us_bytes[k];
			rz_write_le32(mut + us_name_off - 4, 2);
			bin = rz_bin_new();
			bf = open_pe_bytes(bin, mut, sz, "bad_us.exe");
			mu_assert_notnull(bf, "corrupt #US handled safely");
			rz_bin_free(bin);
			free(mut);
		}
	}

	free(orig);
	mu_end;
}

static bool test_dotnet_cil_enrichment_and_imports(void) {
	// 1. AStyleWhore.exe: P/Invoke ImplMap imports, ModuleRef+AssemblyRef libs, get_name, enrich_asm
	size_t sz = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/cil/AStyleWhore.exe", &sz);
	mu_assert_notnull(data, "slurp AStyleWhore.exe");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinFile *bf = open_pe_bytes(bin, data, sz, "bins/cil/AStyleWhore.exe");
	mu_assert_notnull(bf, "open AStyleWhore.exe");

	// P/Invoke imports
	const RzPVector *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, "imports vector");
	bool found_ver = false;
	bool found_main = false;
	void **it;
	rz_pvector_foreach (imports, it) {
		RzBinImport *imp = *it;
		if (imp->libname && RZ_STR_EQ(imp->libname, "AStyle.dll")) {
			if (imp->name && RZ_STR_EQ(imp->name, "AStyleGetVersion")) {
				found_ver = true;
			} else if (imp->name && RZ_STR_EQ(imp->name, "AStyleMainUtf16")) {
				found_main = true;
			}
		}
	}
	mu_assert_true(found_ver, "P/Invoke AStyleGetVersion imported from AStyle.dll");
	mu_assert_true(found_main, "P/Invoke AStyleMainUtf16 imported from AStyle.dll");

	// CLR libs (ModuleRef + AssemblyRef)
	const RzPVector *libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, "libs vector");
	bool found_astyle = false;
	bool found_mscorlib = false;
	rz_pvector_foreach (libs, it) {
		const char *lib = *it;
		if (RZ_STR_EQ(lib, "AStyle.dll")) {
			found_astyle = true;
		} else if (RZ_STR_EQ(lib, "mscorlib")) {
			found_mscorlib = true;
		}
	}
	mu_assert_true(found_astyle, "ModuleRef AStyle.dll in libs");
	mu_assert_true(found_mscorlib, "AssemblyRef mscorlib in libs");

	// Constant table (0x0B) ELEMENT_TYPE_STRING extracted into strings
	const RzPVector *strings = rz_bin_object_get_strings(bf->o);
	mu_assert_notnull(strings, "strings vector");
	bool found_const_str = false;
	rz_pvector_foreach (strings, it) {
		RzBinString *bs = *it;
		if (bs->string && RZ_STR_EQ(bs->string, "AStyle.dll")) {
			found_const_str = true;
			break;
		}
	}
	mu_assert_true(found_const_str, "Constant table string AStyle.dll in strings");

	// get_name across token types
	char *n = bf->o->plugin->get_name(bf, 'c', 2);
	mu_assert_notnull(n, "TypeDef RID 2 resolved");
	free(n);
	n = bf->o->plugin->get_name(bf, 'd', 1);
	mu_assert_notnull(n, "MethodDef RID 1 resolved");
	free(n);
	n = bf->o->plugin->get_name(bf, 'm', 1);
	mu_assert_notnull(n, "MemberRef RID 1 resolved");
	free(n);
	n = bf->o->plugin->get_name(bf, 'f', 1);
	mu_assert_notnull(n, "Field RID 1 resolved");
	free(n);
	n = bf->o->plugin->get_name(bf, 't', 1);
	mu_assert_notnull(n, "TypeRef RID 1 resolved");
	free(n);
	n = bf->o->plugin->get_name(bf, 's', 1);
	mu_assert_notnull(n, "#US offset 1 resolved");
	free(n);
	mu_assert_null(bf->o->plugin->get_name(bf, 'd', 0), "RID 0 returns NULL");
	mu_assert_null(bf->o->plugin->get_name(bf, 'd', -1), "negative RID returns NULL");
	mu_assert_null(bf->o->plugin->get_name(bf, 'd', 0x01000000), "overflow RID returns NULL");
	mu_assert_null(bf->o->plugin->get_name(bf, 'd', 999999), "OOB RID returns NULL");
	mu_assert_null(bf->o->plugin->get_name(bf, 'z', 1), "unknown type returns NULL");

	rz_bin_free(bin);
	free(data);

	// 2. dotnet20.exe: get_name + get_offset('s', ...)
	data = (ut8 *)rz_file_slurp("bins/pe/dotnet20.exe", &sz);
	mu_assert_notnull(data, "slurp dotnet20.exe");
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, data, sz, "bins/pe/dotnet20.exe");
	mu_assert_notnull(bf, "open dotnet20.exe");

	char *e = bf->o->plugin->get_name(bf, 's', 1);
	mu_assert_notnull(e, "ldstr #US resolved");
	mu_assert_streq(e, "\" * a .NET 2.0 PE\"", "ldstr string content");
	free(e);

	e = bf->o->plugin->get_name(bf, 'm', 3);
	mu_assert_notnull(e, "MemberRef resolved");
	mu_assert_streq(e, "System.Console::WriteLine", "MemberRef content");
	free(e);

	// get_offset('s', ...) resolves #US string vaddr for CIL ldstr xrefs
	mu_assert_eq(bf->o->plugin->get_offset(bf, 's', 1), 0x0040226eu, "#US offset 1 vaddr");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 's', 0), UT64_MAX, "#US offset 0 returns UT64_MAX");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 's', 0x01000000), UT64_MAX, "#US overflow offset returns UT64_MAX");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 's', 999999), UT64_MAX, "#US OOB offset returns UT64_MAX");

	rz_bin_free(bin);

	// Rebased -B PE: get_offset shifts both MethodDef ('d') and #US ('s') by baddr_shift
	bin = rz_bin_new();
	bf = open_pe_bytes_baddr(bin, data, sz, "bins/pe/dotnet20.exe", 0x10000000u);
	mu_assert_notnull(bf, "open rebased dotnet20.exe");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'd', 1), 0x10002051u, "rebased MethodDef RID 1 vaddr");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 's', 1), 0x1000226eu, "rebased #US offset 1 vaddr");
	rz_bin_free(bin);
	free(data);

	// 3. ch22.exe: TypeSpec ('T') and MethodSpec ('M') token resolution
	data = (ut8 *)rz_file_slurp("bins/pe/ch22.exe", &sz);
	mu_assert_notnull(data, "slurp ch22.exe");
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, data, sz, "bins/pe/ch22.exe");
	mu_assert_notnull(bf, "open ch22.exe");

	e = bf->o->plugin->get_name(bf, 'T', 1);
	mu_assert_notnull(e, "TypeSpec resolved");
	free(e);

	e = bf->o->plugin->get_name(bf, 'M', 1);
	mu_assert_notnull(e, "MethodSpec resolved");
	free(e);

	rz_bin_free(bin);
	free(data);

	// 4. Non-CLR PE returns NULL from get_name
	data = (ut8 *)rz_file_slurp("bins/pe/fakenet.exe", &sz);
	mu_assert_notnull(data, "slurp fakenet.exe");
	bin = rz_bin_new();
	bf = open_pe_bytes(bin, data, sz, "bins/pe/fakenet.exe");
	mu_assert_notnull(bf, "open fakenet.exe");
	mu_assert_null(bf->o->plugin->get_name(bf, 'd', 1), "non-CLR get_name is NULL");
	rz_bin_free(bin);
	free(data);

	mu_end;
}

static bool test_dotnet_cil_switch_and_field_xrefs(void) {
	// 1. Reborn_Stub-strings.exe: FieldRVA get_offset('f', ...) + CIL op analysis
	size_t sz = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/pe/Reborn_Stub-strings.exe", &sz);
	mu_assert_notnull(data, "slurp Reborn_Stub-strings.exe");
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_pe_bytes(bin, data, sz, "bins/pe/Reborn_Stub-strings.exe");
	mu_assert_notnull(bf, "open Reborn_Stub-strings.exe");
	ut32 rva_rids[3] = { 0 };
	ut64 rva_vaddrs[3] = { 0 };
	size_t rva_found = 0;
	for (int rid = 1; rid <= 512 && rva_found < 3; rid++) {
		ut64 va = bf->o->plugin->get_offset(bf, 'f', rid);
		if (va != UT64_MAX) {
			rva_rids[rva_found] = (ut32)rid;
			rva_vaddrs[rva_found] = va;
			rva_found++;
		}
	}
	mu_assert_eq(rva_found, 3, "Reborn_Stub-strings.exe exposes 3 FieldRVA entries");
	mu_assert_eq(rva_vaddrs[0], 0x00402050u, "FieldRVA 0 vaddr");
	mu_assert_eq(rva_vaddrs[1], 0x00402b10u, "FieldRVA 1 vaddr");
	mu_assert_eq(rva_vaddrs[2], 0x0043ac90u, "FieldRVA 2 vaddr");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'f', 1), UT64_MAX, "non-FieldRVA field returns UT64_MAX");
	mu_assert_eq(bf->o->plugin->get_offset(bf, 'f', 0), UT64_MAX, "FieldRVA RID 0 returns UT64_MAX");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_bin_bind(bin, (RzBinBind *)rz_analysis_get_bin_bind(analysis));
	mu_assert_true(rz_analysis_use(analysis, "cil"), "use cil analysis plugin");

	// CIL switch with 3 signed 32-bit relative targets (+4, +16, -2) at addr 0x1000 (size = 1 + 4 + 12 = 17)
	const ut8 sw_bytes[] = {
		0x45,
		0x03,
		0x00,
		0x00,
		0x00,
		0x04,
		0x00,
		0x00,
		0x00,
		0x10,
		0x00,
		0x00,
		0x00,
		0xfe,
		0xff,
		0xff,
		0xff,
	};
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	int op_sz = rz_analysis_op(analysis, &op, 0x1000, sw_bytes, sizeof(sw_bytes), RZ_ANALYSIS_OP_MASK_BASIC);
	mu_assert_eq(op_sz, (int)sizeof(sw_bytes), "switch op size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SWITCH, "switch op type");
	mu_assert_eq(op.fail, 0x1011u, "switch default fallthrough");
	mu_assert_notnull(op.switch_op, "switch_op populated");
	mu_assert_eq(rz_pvector_len(op.switch_op->cases), 3, "3 switch cases");
	const ut64 exp_targets[] = { 0x1015u, 0x1021u, 0x100fu };
	void **it;
	ut32 ci = 0;
	rz_pvector_foreach (op.switch_op->cases, it) {
		const RzAnalysisCaseOp *cop = *it;
		mu_assert_eq(cop->value, ci, "switch case value");
		mu_assert_eq(cop->jump, exp_targets[ci], "switch case jump target");
		ci++;
	}
	rz_analysis_op_fini(&op);

	// switch with count == 0 -> no switch_op allocated, fail == addr + 5
	const ut8 sw_empty_bytes[] = { 0x45, 0x00, 0x00, 0x00, 0x00 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, sw_empty_bytes, sizeof(sw_empty_bytes), RZ_ANALYSIS_OP_MASK_BASIC),
		(int)sizeof(sw_empty_bytes), "empty switch op size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SWITCH, "empty switch op type");
	mu_assert_eq(op.fail, 0x1005u, "empty switch default fallthrough");
	mu_assert_null(op.switch_op, "empty switch allocates no switch_op");
	rz_analysis_op_fini(&op);

	// prefixed switch (volatile. switch) with 2 cases (+8, -4) at addr 0x1000 (size = 2 + 1 + 4 + 8 = 15)
	const ut8 sw_prefixed_bytes[] = {
		0xfe,
		0x13,
		0x45,
		0x02,
		0x00,
		0x00,
		0x00,
		0x08,
		0x00,
		0x00,
		0x00,
		0xfc,
		0xff,
		0xff,
		0xff,
	};
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, sw_prefixed_bytes, sizeof(sw_prefixed_bytes), RZ_ANALYSIS_OP_MASK_BASIC),
		(int)sizeof(sw_prefixed_bytes), "prefixed switch op size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SWITCH, "prefixed switch op type");
	mu_assert_eq(op.fail, 0x100fu, "prefixed switch default fallthrough");
	mu_assert_notnull(op.switch_op, "prefixed switch_op populated");
	mu_assert_eq(rz_pvector_len(op.switch_op->cases), 2, "2 prefixed switch cases");
	const ut64 exp_prefixed_targets[] = { 0x1017u, 0x100bu };
	ci = 0;
	rz_pvector_foreach (op.switch_op->cases, it) {
		const RzAnalysisCaseOp *cop = *it;
		mu_assert_eq(cop->value, ci, "prefixed switch case value");
		mu_assert_eq(cop->jump, exp_prefixed_targets[ci], "prefixed switch case jump target");
		ci++;
	}
	rz_analysis_op_fini(&op);

	// ldtoken Field (0x04000000 | rva_rids[0]) -> op.ptr == rva_vaddrs[0]
	ut8 ldtoken_field[5] = { 0xd0 };
	rz_write_le32(ldtoken_field + 1, 0x04000000u | rva_rids[0]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldtoken_field, sizeof(ldtoken_field), RZ_ANALYSIS_OP_MASK_BASIC), 5, "ldtoken field size");
	mu_assert_eq(op.ptr, rva_vaddrs[0], "ldtoken Field resolves FieldRVA ptr");
	rz_analysis_op_fini(&op);

	// ldtoken TypeDef (0x02000001) -> op.ptr == UT64_MAX
	const ut8 ldtoken_td[] = { 0xd0, 0x01, 0x00, 0x00, 0x02 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldtoken_td, sizeof(ldtoken_td), RZ_ANALYSIS_OP_MASK_BASIC), 5, "ldtoken typedef size");
	mu_assert_eq(op.ptr, UT64_MAX, "ldtoken TypeDef leaves ptr UT64_MAX");
	rz_analysis_op_fini(&op);

	// ldfld / ldsfld Field -> op.ptr == FieldRVA vaddr
	ut8 ldfld_bytes[5] = { 0x7b };
	rz_write_le32(ldfld_bytes + 1, 0x04000000u | rva_rids[2]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldfld_bytes, sizeof(ldfld_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 5, "ldfld size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_LOAD, "ldfld type");
	mu_assert_eq(op.ptr, rva_vaddrs[2], "ldfld resolves FieldRVA ptr");
	rz_analysis_op_fini(&op);

	ut8 ldsfld_bytes[5] = { 0x7e };
	rz_write_le32(ldsfld_bytes + 1, 0x04000000u | rva_rids[1]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldsfld_bytes, sizeof(ldsfld_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 5, "ldsfld size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_LOAD, "ldsfld type");
	mu_assert_eq(op.ptr, rva_vaddrs[1], "ldsfld resolves FieldRVA ptr");
	rz_analysis_op_fini(&op);

	// stfld / stsfld Field -> op.ptr == FieldRVA vaddr
	ut8 stfld_bytes[5] = { 0x7d };
	rz_write_le32(stfld_bytes + 1, 0x04000000u | rva_rids[1]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, stfld_bytes, sizeof(stfld_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 5, "stfld size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "stfld type");
	mu_assert_eq(op.ptr, rva_vaddrs[1], "stfld resolves FieldRVA ptr");
	rz_analysis_op_fini(&op);

	ut8 stsfld_bytes[5] = { 0x80 };
	rz_write_le32(stsfld_bytes + 1, 0x04000000u | rva_rids[0]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, stsfld_bytes, sizeof(stsfld_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 5, "stsfld size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "stsfld type");
	mu_assert_eq(op.ptr, rva_vaddrs[0], "stsfld resolves FieldRVA ptr");
	rz_analysis_op_fini(&op);

	// Non-field stores (stloc.0, stind.i4, and prefixed stind.i4 carrying a Field token) must NOT set op.ptr
	const ut8 stloc0_bytes[] = { 0x0a };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, stloc0_bytes, sizeof(stloc0_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 1, "stloc.0 size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "stloc.0 type");
	mu_assert_eq(op.ptr, UT64_MAX, "stloc.0 does not set op.ptr");
	rz_analysis_op_fini(&op);

	const ut8 stind_i4_bytes[] = { 0x54 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, stind_i4_bytes, sizeof(stind_i4_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 1, "stind.i4 size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "stind.i4 type");
	mu_assert_eq(op.ptr, UT64_MAX, "stind.i4 does not set op.ptr");
	rz_analysis_op_fini(&op);

	ut8 constrained_stind_bytes[7] = { 0xfe, 0x16, 0x00, 0x00, 0x00, 0x00, 0x54 };
	rz_write_le32(constrained_stind_bytes + 2, 0x04000000u | rva_rids[0]);
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, constrained_stind_bytes, sizeof(constrained_stind_bytes), RZ_ANALYSIS_OP_MASK_BASIC),
		(int)sizeof(constrained_stind_bytes), "constrained. stind.i4 size");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_STORE, "constrained. stind.i4 type");
	mu_assert_eq(op.ptr, UT64_MAX, "constrained. stind.i4 does not fall through to InlineField");
	rz_analysis_op_fini(&op);

	// ldtoken MethodDef (0x06000001) & ldftn MethodDef (0x06000001) -> op.ptr == methoddef 1 vaddr
	ut64 m1_vaddr = bf->o->plugin->get_offset(bf, 'd', 1);
	mu_assert_neq(m1_vaddr, UT64_MAX, "MethodDef 1 has valid vaddr");
	const ut8 ldtoken_md[] = { 0xd0, 0x01, 0x00, 0x00, 0x06 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldtoken_md, sizeof(ldtoken_md), RZ_ANALYSIS_OP_MASK_BASIC), 5, "ldtoken method size");
	mu_assert_eq(op.ptr, m1_vaddr, "ldtoken MethodDef resolves method vaddr");
	rz_analysis_op_fini(&op);

	const ut8 ldftn_bytes[] = { 0xfe, 0x06, 0x01, 0x00, 0x00, 0x06 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, ldftn_bytes, sizeof(ldftn_bytes), RZ_ANALYSIS_OP_MASK_BASIC), 6, "ldftn size");
	mu_assert_eq(op.ptr, m1_vaddr, "ldftn resolves method vaddr");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	rz_bin_free(bin);
	free(data);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_dotnet_valid_binaries);
	mu_run_test(test_dotnet_non_clr_pe);
	mu_run_test(test_dotnet_uncompressed_and_extradata);
	mu_run_test(test_dotnet_malformed_mutations);
	mu_run_test(test_dotnet_cil_enrichment_and_imports);
	mu_run_test(test_dotnet_cil_switch_and_field_xrefs);
	return tests_passed != tests_run;
}

mu_main(all_tests)
