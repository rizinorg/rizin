// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_core.h>
#include <rz_il/rz_il_validate.h>
#include <rz_util.h>
#include "../unit/minunit.h"

#define CIL_TEST_SLOT_BYTES       8u
#define CIL_TEST_ARG_FRAME_OFFSET 0x80000u
#define CIL_TEST_STACK_TOP        0x800u
#define CIL_TEST_FRAME_BASE       0x1000u

static RzCore *cil_test_new_mem_core(void) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	if (!rz_core_file_open(core, "malloc://0x102000", RZ_PERM_RWX, 0)) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, NULL, 0);
	rz_config_set_string(core->config, "asm.arch", "cil");
	rz_config_set_integer(core->config, "asm.bits", 64);
	return core;
}

static bool cil_test_write_slot(RzIO *io, ut64 fp, ut16 idx, bool is_arg, ut64 val) {
	ut8 raw[CIL_TEST_SLOT_BYTES];
	rz_write_le64(raw, val);
	ut64 addr = fp + (is_arg ? CIL_TEST_ARG_FRAME_OFFSET : 0) + (ut64)idx * CIL_TEST_SLOT_BYTES;
	return rz_io_write_at(io, addr, raw, sizeof(raw));
}

static bool cil_test_read_slot(RzIO *io, ut64 fp, ut16 idx, bool is_arg, ut64 *out) {
	ut8 raw[CIL_TEST_SLOT_BYTES] = { 0 };
	ut64 addr = fp + (is_arg ? CIL_TEST_ARG_FRAME_OFFSET : 0) + (ut64)idx * CIL_TEST_SLOT_BYTES;
	if (!rz_io_read_at_mapped(io, addr, raw, sizeof(raw))) {
		return false;
	}
	*out = rz_read_le64(raw);
	return true;
}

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

static bool test_cil_rzil_dotnet20_validate(void) {
	// Real .NET PE32 binary (dotnet20.exe): verify CIL IL config, default asm.bits=32,
	// and RzIL lifting + validation on real managed method instructions.
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "bins/pe/dotnet20.exe", RZ_PERM_R, 0);
	mu_assert_notnull(cf, "open dotnet20.exe");
	rz_core_bin_load(core, NULL, UT64_MAX);
	rz_config_set_string(core->config, "asm.arch", "cil");
	mu_assert_eq(rz_config_get_integer(core->config, "asm.bits"), 32, "dotnet20.exe defaults to PE32 asm.bits=32");

	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "cil il vm setup on PE32 dotnet20.exe");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "cil il_vm non-null on PE32");
	RzILValidateGlobalContext *vctx = rz_il_validate_global_context_new_from_vm(il_vm->vm);
	mu_assert_notnull(vctx, "cil validate context on dotnet20.exe");

	RzBinObject *bo = rz_bin_cur_object(core->bin);
	mu_assert_notnull(bo, "dotnet20.exe bin object");
	const RzPVector *syms = rz_bin_object_get_symbols(bo);
	mu_assert_notnull(syms, "dotnet20.exe symbols");
	size_t real_lifted = 0;
	void **sit;
	rz_pvector_foreach (syms, sit) {
		RzBinSymbol *sym = *sit;
		if (!sym->vaddr || !sym->size) {
			continue;
		}
		ut8 *mbytes = RZ_NEWS0(ut8, sym->size);
		mu_assert_notnull(mbytes, "alloc method bytes");
		if (rz_io_read_at_mapped(core->io, sym->vaddr, mbytes, sym->size)) {
			size_t moff = 0;
			while (moff < sym->size) {
				RzAnalysisOp aop = { 0 };
				int step = rz_analysis_op(core->analysis, &aop, sym->vaddr + moff,
					mbytes + moff, sym->size - moff,
					RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
				if (step <= 0) {
					rz_analysis_op_fini(&aop);
					break;
				}
				if (aop.il_op) {
					RzILValidateReport report = NULL;
					bool valid = rz_il_validate_effect(aop.il_op, vctx, NULL, NULL, &report);
					mu_assert_true(valid, report ? report : "dotnet20.exe RzIL effect validates");
					free(report);
					real_lifted++;
				}
				rz_analysis_op_fini(&aop);
				moff += (size_t)step;
			}
		}
		free(mbytes);
	}
	mu_assert_true(real_lifted >= 3, "lifted and validated real CIL instructions from dotnet20.exe");
	rz_il_validate_global_context_free(vctx);
	rz_core_free(core);
	mu_end;
}

static bool test_cil_rzil_xor_loops(void) {
	RzCore *core = cil_test_new_mem_core();
	mu_assert_notnull(core, "core xor");

	// 1. Pointer-based XOR-decryptor loop:
	//    for (loc0 = 0; loc0 < arg1; loc0++) *(uint8_t *)(arg0 + loc0) ^= (uint8_t)arg2;
	const ut64 code_addr = 0x100;
	const ut64 data_addr = 0x200;
	// clang-format off
	const ut8 xor_loop[] = {
		0x16,       // +0:  ldc.i4.0
		0x0a,       // +1:  stloc.0
		0x06,       // +2:  ldloc.0
		0x03,       // +3:  ldarg.1
		0x2f, 0x0e, // +4:  bge.s +14 -> +20 (ret)
		0x02,       // +6:  ldarg.0
		0x06,       // +7:  ldloc.0
		0x58,       // +8:  add
		0x25,       // +9:  dup
		0x47,       // +10: ldind.u1
		0x04,       // +11: ldarg.2
		0x61,       // +12: xor
		0x52,       // +13: stind.i1
		0x06,       // +14: ldloc.0
		0x17,       // +15: ldc.i4.1
		0x58,       // +16: add
		0x0a,       // +17: stloc.0
		0x2b, 0xee, // +18: br.s -18 -> +2
		0x2a,       // +20: ret
	};
	// clang-format on
	const ut8 enc[] = { 'H' ^ 0x5a, 'E' ^ 0x5a, 'L' ^ 0x5a, 'L' ^ 0x5a, 'O' ^ 0x5a };
	mu_assert_true(rz_io_write_at(core->io, code_addr, xor_loop, sizeof(xor_loop)), "write xor loop");
	mu_assert_true(rz_io_write_at(core->io, data_addr, enc, sizeof(enc)), "write encrypted payload");

	rz_core_seek(core, code_addr, true);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	mu_assert_notnull(reg, "cil reg profile loaded");
	rz_reg_setv(reg, "pc", code_addr);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, data_addr), "set arg0");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 1, true, sizeof(enc)), "set arg1");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 2, true, 0x5a), "set arg2");

	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "cil il_vm");
	for (int step = 0; step < 200; step++) {
		if (rz_bv_to_ut64(il_vm->vm->pc) == code_addr + 20) {
			break;
		}
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "cil il step succeeds");
	}
	mu_assert_eq(rz_bv_to_ut64(il_vm->vm->pc), code_addr + 20, "reached ret");
	mu_assert_eq(rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons),
		RZ_ANALYSIS_IL_STEP_UNIMPLEMENTED_IL, "ret halts IL stepping");
	mu_assert_eq(rz_bv_to_ut64(il_vm->vm->pc), code_addr + 20, "pc stays at ret");

	ut8 dec[6] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, data_addr, dec, 5), "read decrypted bytes");
	mu_assert_streq((const char *)dec, "HELLO", "CIL RzIL loop decrypted XOR payload");

	// 2. byte[] XOR-decryptor using ldelem.u1 + stelem.i1 + extended local (loc 20)
	const ut64 arr_code = 0x500;
	const ut64 arr_data = 0x600;
	// clang-format off
	const ut8 arr_xor_loop[] = {
		0x16,       // +0:  ldc.i4.0
		0x13, 0x14, // +1:  stloc.s 20
		0x11, 0x14, // +3:  ldloc.s 20
		0x03,       // +5:  ldarg.1
		0x2f, 0x12, // +6:  bge.s +18 -> +26 (ret)
		0x02,       // +8:  ldarg.0
		0x11, 0x14, // +9:  ldloc.s 20
		0x02,       // +11: ldarg.0
		0x11, 0x14, // +12: ldloc.s 20
		0x91,       // +14: ldelem.u1
		0x04,       // +15: ldarg.2
		0x61,       // +16: xor
		0x9c,       // +17: stelem.i1
		0x11, 0x14, // +18: ldloc.s 20
		0x17,       // +20: ldc.i4.1
		0x58,       // +21: add
		0x13, 0x14, // +22: stloc.s 20
		0x2b, 0xe9, // +24: br.s -23 -> +3
		0x2a,       // +26: ret
	};
	// clang-format on
	const ut8 enc2[] = { 'W' ^ 0x33, 'O' ^ 0x33, 'R' ^ 0x33, 'L' ^ 0x33, 'D' ^ 0x33 };
	mu_assert_true(rz_io_write_at(core->io, arr_code, arr_xor_loop, sizeof(arr_xor_loop)), "write ldelem/stelem xor loop");
	mu_assert_true(rz_io_write_at(core->io, arr_data, enc2, sizeof(enc2)), "write enc2 payload");

	rz_reg_setv(reg, "pc", arr_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, arr_data), "set array arg0");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 1, true, sizeof(enc2)), "set array arg1");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 2, true, 0x33), "set array arg2");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup for array xor");
	il_vm = rz_analysis_get_il_vm(core->analysis);
	for (int step = 0; step < 300; step++) {
		if (rz_bv_to_ut64(il_vm->vm->pc) == arr_code + 26) {
			break;
		}
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "cil array il step succeeds");
	}
	mu_assert_eq(rz_bv_to_ut64(il_vm->vm->pc), arr_code + 26, "array xor loop reached ret");
	ut8 dec2[6] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, arr_data, dec2, 5), "read dec2 bytes");
	mu_assert_streq((const char *)dec2, "WORLD", "ldelem.u1/stelem.i1 + extended local decrypted payload");

	rz_core_free(core);
	mu_end;
}

static bool test_cil_rzil_op_validation(void) {
	RzCore *core = cil_test_new_mem_core();
	mu_assert_notnull(core, "core ops");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup ops");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "cil il_vm");
	RzILValidateGlobalContext *vctx = rz_il_validate_global_context_new_from_vm(il_vm->vm);
	mu_assert_notnull(vctx, "cil validate context");

	// clang-format off
	const ut8 ops_seq[] = {
		0x18, 0x19, 0x59, 0x26,                                     // ldc.i4.2, ldc.i4.3, sub, pop
		0x1a, 0x1b, 0x5a, 0x26,                                     // ldc.i4.4, ldc.i4.5, mul, pop
		0x1c, 0x18, 0x5b, 0x26,                                     // ldc.i4.6, ldc.i4.2, div, pop
		0x1d, 0x18, 0x5c, 0x26,                                     // ldc.i4.7, ldc.i4.2, div.un, pop
		0x1e, 0x19, 0x5d, 0x26,                                     // ldc.i4.8, ldc.i4.3, rem, pop
		0x15, 0x18, 0x5e, 0x26,                                     // ldc.i4.m1, ldc.i4.2, rem.un, pop
		0x1f, 0x10, 0x20, 0x05, 0x00, 0x00, 0x00, 0x5f, 0x26,       // ldc.i4.s 16, ldc.i4 5, and, pop
		0x21, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x60, 0x26, // ldc.i8, or, pop
		0x17, 0x18, 0x62, 0x17, 0x63, 0x17, 0x64, 0x65, 0x66,       // shl, shr, shr.un, neg, not
		0x67, 0xd2, 0x68, 0xd1, 0x69, 0x6d, 0x6a,                   // conv.{i1,u1,i2,u2,i4,u4,i8}
		0x0b, 0x07, 0x0c, 0x08, 0x0d, 0x09,                         // stloc.{1..3}, ldloc.{1..3}
		0x13, 0x04, 0x11, 0x04, 0x10, 0x03, 0x0e, 0x03, 0x05,       // stloc.s 4, ldloc.s 4, starg.s 3, ldarg.s 3, ldarg.3
		0xfe, 0x01, 0xfe, 0x02, 0xfe, 0x03, 0xfe, 0x04, 0xfe, 0x05, // ceq, cgt, cgt.un, clt, clt.un
		0xfe, 0x09, 0x00, 0x00, 0xfe, 0x0b, 0x00, 0x00,             // ldarg 0, starg 0
		0xfe, 0x0c, 0x00, 0x00, 0xfe, 0x0e, 0x00, 0x00,             // ldloc 0, stloc 0
		0x46, 0x48, 0x49, 0x4a, 0x4b, 0x4c,                         // ldind.{i1,i2,u2,i4,u4,i8}
		0x53, 0x54, 0x55,                                           // stind.{i2,i4,i8}
		0x2c, 0x00, 0x2d, 0x00, 0x2e, 0x00, 0x30, 0x00, 0x31, 0x00, // brfalse.s, brtrue.s, beq.s, bgt.s, ble.s
		0x32, 0x00, 0x33, 0x00, 0x34, 0x00, 0x35, 0x00, 0x36, 0x00, 0x37, 0x00, // blt.s, bne.un.s, bge.un.s, bgt.un.s, ble.un.s, blt.un.s
		0x00,                                                       // nop
		0x0f, 0x02,                                                 // ldarga.s 2
		0x12, 0x02,                                                 // ldloca.s 2
		0x10, 0x0a,                                                 // starg.s 10
		0x0e, 0x0a,                                                 // ldarg.s 10
		0x13, 0x14,                                                 // stloc.s 20
		0x11, 0x14,                                                 // ldloc.s 20
		0xfe, 0x0a, 0x02, 0x00,                                     // ldarga 2
		0xfe, 0x0d, 0x02, 0x00,                                     // ldloca 2
		0xfe, 0x0b, 0x0a, 0x00,                                     // starg 10
		0xfe, 0x09, 0x0a, 0x00,                                     // ldarg 10
		0xfe, 0x0e, 0x14, 0x00,                                     // stloc 20
		0xfe, 0x0c, 0x14, 0x00,                                     // ldloc 20
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x9a,       // ldelem.{i1,u1,i2,u2,i4,u4,i8,i,ref}
		0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa2,                         // stelem.{i,i1,i2,i4,i8,ref}
	};
	// clang-format on
	size_t off = 0;
	while (off < sizeof(ops_seq)) {
		RzAnalysisOp aop = { 0 };
		int step = rz_analysis_op(core->analysis, &aop, 0x400 + off, ops_seq + off, sizeof(ops_seq) - off, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
		mu_assert_true(step > 0, "cil op decoded");
		mu_assert_notnull(aop.il_op, "cil op lifted to RzIL");
		RzILValidateReport report = NULL;
		bool valid = rz_il_validate_effect(aop.il_op, vctx, NULL, NULL, &report);
		mu_assert_true(valid, report ? report : "cil ops_seq RzIL effect validates");
		free(report);
		rz_analysis_op_fini(&aop);
		off += (size_t)step;
	}

	// Method-terminating, trap, and floating-point ops must remain unlifted (NULL)
	// clang-format off
	const ut8 unlifted_seq[] = {
		0x2a,                                                       // ret
		0x01,                                                       // break
		0xdc,                                                       // endfinally
		0xfe, 0x11,                                                 // endfilter
		0x22, 0x00, 0x00, 0x80, 0x3f,                               // ldc.r4 1.0f
		0x23, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f,       // ldc.r8 1.0
		0x4e, 0x4f,                                                 // ldind.{r4,r8}
		0x56, 0x57,                                                 // stind.{r4,r8}
		0x98, 0x99,                                                 // ldelem.{r4,r8}
		0xa0, 0xa1,                                                 // stelem.{r4,r8}
	};
	// clang-format on
	off = 0;
	while (off < sizeof(unlifted_seq)) {
		RzAnalysisOp aop = { 0 };
		int step = rz_analysis_op(core->analysis, &aop, 0x500 + off, unlifted_seq + off, sizeof(unlifted_seq) - off, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
		mu_assert_true(step > 0, "unlifted cil op decoded");
		mu_assert_null(aop.il_op, "ret/trap/float cil op returns NULL il_op");
		rz_analysis_op_fini(&aop);
		off += (size_t)step;
	}

	rz_il_validate_global_context_free(vctx);
	rz_core_free(core);
	mu_end;
}

static bool test_cil_rzil_frame_coherence(void) {
	// Regression: stloc.0 / ldloca.s 0 / ldind.i4 storage coherence, plus no collision
	// between ldloc 256 (fp + 0x800) and ldarg 0 (fp + 0x80000).
	RzCore *core = cil_test_new_mem_core();
	mu_assert_notnull(core, "core coherence");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	mu_assert_notnull(reg, "cil reg profile");

	const ut64 coh_code = 0x540;
	// clang-format off
	const ut8 coh_prog[] = {
		0x20, 0x78, 0x56, 0x34, 0x12, // ldc.i4 0x12345678
		0x0a,                         // stloc.0
		0x12, 0x00,                   // ldloca.s 0
		0x4a,                         // ldind.i4
		0x0b,                         // stloc.1
		0xfe, 0x0c, 0x00, 0x01,       // ldloc 256
		0xfe, 0x09, 0x00, 0x00,       // ldarg 0
		0x59,                         // sub
		0x0c,                         // stloc.2
		0x2a,                         // ret
	};
	// clang-format on
	mu_assert_true(rz_io_write_at(core->io, coh_code, coh_prog, sizeof(coh_prog)), "write coherence prog");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 256, false, 0x5000), "set loc256");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, 0x1000), "set arg0 for non-collision");
	rz_reg_setv(reg, "pc", coh_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup coherence");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "cil il_vm");
	for (int step = 0; step < 9; step++) {
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "coherence step");
	}
	ut64 loc1_val = 0;
	ut64 loc2_val = 0;
	mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 1, false, &loc1_val), "read loc1");
	mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 2, false, &loc2_val), "read loc2");
	mu_assert_eq(loc1_val, 0x12345678u, "stloc.0 -> ldloca.s 0 -> ldind.i4 coherent");
	mu_assert_eq(loc2_val, 0x4000u, "ldloc 256 and ldarg 0 do not collide");

	rz_core_free(core);
	mu_end;
}

static bool test_cil_rzil_switch_and_rem(void) {
	RzCore *core = cil_test_new_mem_core();
	mu_assert_notnull(core, "core switch");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	mu_assert_notnull(reg, "cil reg profile");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup");
	RzAnalysisILVM *il_vm = rz_analysis_get_il_vm(core->analysis);
	mu_assert_notnull(il_vm, "cil il_vm");
	RzILValidateGlobalContext *vctx = rz_il_validate_global_context_new_from_vm(il_vm->vm);
	mu_assert_notnull(vctx, "cil validate context");

	// 1. CIL switch dispatch (matched case, default fallthrough, and prefixed volatile. switch)
	const ut64 sw_code = 0x580;
	// clang-format off
	const ut8 sw_prog[] = {
		0x02,                         // +0:  ldarg.0
		0x45, 0x02, 0x00, 0x00, 0x00, // +1:  switch count=2
		0x03, 0x00, 0x00, 0x00,       //      case 0 -> +14 + 3 = +17
		0x06, 0x00, 0x00, 0x00,       //      case 1 -> +14 + 6 = +20
		0x16,                         // +14: default: ldc.i4.0
		0x0a,                         // +15: stloc.0
		0x2a,                         // +16: ret
		0x1b,                         // +17: case 0: ldc.i4.5
		0x0a,                         // +18: stloc.0
		0x2a,                         // +19: ret
		0x1d,                         // +20: case 1: ldc.i4.7
		0x0a,                         // +21: stloc.0
		0x2a,                         // +22: ret
	};
	// clang-format on
	mu_assert_true(rz_io_write_at(core->io, sw_code, sw_prog, sizeof(sw_prog)), "write switch prog");

	RzAnalysisOp sw_op = { 0 };
	mu_assert_eq(rz_analysis_op(core->analysis, &sw_op, sw_code + 1, sw_prog + 1, sizeof(sw_prog) - 1, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL), 13, "decode switch");
	mu_assert_notnull(sw_op.il_op, "switch lifted");
	RzILValidateReport sw_report = NULL;
	mu_assert_true(rz_il_validate_effect(sw_op.il_op, vctx, NULL, NULL, &sw_report), sw_report ? sw_report : "switch validates");
	free(sw_report);
	rz_analysis_op_fini(&sw_op);

	// Case 1 -> loc0 == 7
	rz_reg_setv(reg, "pc", sw_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, 1), "set switch arg0=1");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, 0), "clear switch loc0");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup switch case 1");
	il_vm = rz_analysis_get_il_vm(core->analysis);
	for (int step = 0; step < 4; step++) {
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "switch case 1 step");
	}
	ut64 sw_loc0 = 0;
	mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, &sw_loc0), "read switch loc0");
	mu_assert_eq(sw_loc0, 7, "switch case 1 dispatched to ldc.i4.7");

	// Default (arg0 = 99) -> loc0 == 0
	rz_reg_setv(reg, "pc", sw_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, 99), "set switch arg0=99");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, 9), "seed switch loc0=9");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup switch default");
	il_vm = rz_analysis_get_il_vm(core->analysis);
	for (int step = 0; step < 4; step++) {
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "switch default step");
	}
	mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, &sw_loc0), "read default loc0");
	mu_assert_eq(sw_loc0, 0, "switch out-of-range fell through to default");

	// Prefixed `volatile. switch` (0xFE 0x13 0x45 ...) lifts, validates, and dispatches cleanly
	const ut64 psw_code = 0x5c0;
	// clang-format off
	const ut8 psw_prog[] = {
		0x02,                         // +0:  ldarg.0
		0xfe, 0x13,                   // +1:  volatile. prefix
		0x45, 0x02, 0x00, 0x00, 0x00, // +3:  switch count=2 (total size = 15, ends at +16)
		0x03, 0x00, 0x00, 0x00,       //      case 0 -> +16 + 3 = +19
		0x06, 0x00, 0x00, 0x00,       //      case 1 -> +16 + 6 = +22
		0x16,                         // +16: default: ldc.i4.0
		0x0a,                         // +17: stloc.0
		0x2a,                         // +18: ret
		0x1b,                         // +19: case 0: ldc.i4.5
		0x0a,                         // +20: stloc.0
		0x2a,                         // +21: ret
		0x1d,                         // +22: case 1: ldc.i4.7
		0x0a,                         // +23: stloc.0
		0x2a,                         // +24: ret
	};
	// clang-format on
	mu_assert_true(rz_io_write_at(core->io, psw_code, psw_prog, sizeof(psw_prog)), "write prefixed switch prog");
	RzAnalysisOp psw_op = { 0 };
	mu_assert_eq(rz_analysis_op(core->analysis, &psw_op, psw_code + 1, psw_prog + 1, sizeof(psw_prog) - 1, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL), 15, "decode volatile. switch");
	mu_assert_notnull(psw_op.il_op, "prefixed volatile. switch lifted");
	RzILValidateReport psw_report = NULL;
	mu_assert_true(rz_il_validate_effect(psw_op.il_op, vctx, NULL, NULL, &psw_report), psw_report ? psw_report : "prefixed switch validates");
	free(psw_report);
	rz_analysis_op_fini(&psw_op);

	rz_reg_setv(reg, "pc", psw_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, 1), "set prefixed switch arg0=1");
	mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, 0), "clear prefixed switch loc0");
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup prefixed switch");
	il_vm = rz_analysis_get_il_vm(core->analysis);
	for (int step = 0; step < 4; step++) {
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "prefixed switch step");
	}
	mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, &sw_loc0), "read prefixed switch loc0");
	mu_assert_eq(sw_loc0, 7, "prefixed volatile. switch case 1 dispatched to ldc.i4.7");

	// Empty switch (count == 0) pops index and falls through
	const ut8 empty_sw[] = { 0x45, 0x00, 0x00, 0x00, 0x00 };
	RzAnalysisOp empty_op = { 0 };
	mu_assert_eq(rz_analysis_op(core->analysis, &empty_op, 0x6f0, empty_sw, sizeof(empty_sw), RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL), 5, "empty switch decodes");
	mu_assert_notnull(empty_op.il_op, "empty switch lifted");
	RzILValidateReport empty_report = NULL;
	mu_assert_true(rz_il_validate_effect(empty_op.il_op, vctx, NULL, NULL, &empty_report), empty_report ? empty_report : "empty switch validates");
	free(empty_report);
	rz_analysis_op_fini(&empty_op);

	// 5-case switch verifies balanced BST dispatch across all leaves and out-of-range default
	const ut64 sw5_code = 0x720;
	// clang-format off
	const ut8 sw5_prog[] = {
		0x02,                         // +0:  ldarg.0
		0x45, 0x05, 0x00, 0x00, 0x00, // +1:  switch count=5 (size=25, ends at +26)
		0x03, 0x00, 0x00, 0x00,       //      case 0 -> +29
		0x06, 0x00, 0x00, 0x00,       //      case 1 -> +32
		0x09, 0x00, 0x00, 0x00,       //      case 2 -> +35
		0x0c, 0x00, 0x00, 0x00,       //      case 3 -> +38
		0x0f, 0x00, 0x00, 0x00,       //      case 4 -> +41
		0x16, 0x0a, 0x2a,             // +26: default: ldc.i4.0; stloc.0; ret
		0x17, 0x0a, 0x2a,             // +29: case 0:  ldc.i4.1; stloc.0; ret
		0x18, 0x0a, 0x2a,             // +32: case 1:  ldc.i4.2; stloc.0; ret
		0x19, 0x0a, 0x2a,             // +35: case 2:  ldc.i4.3; stloc.0; ret
		0x1a, 0x0a, 0x2a,             // +38: case 3:  ldc.i4.4; stloc.0; ret
		0x1b, 0x0a, 0x2a,             // +41: case 4:  ldc.i4.5; stloc.0; ret
	};
	// clang-format on
	mu_assert_true(rz_io_write_at(core->io, sw5_code, sw5_prog, sizeof(sw5_prog)), "write 5-case switch");
	const ut64 sw5_inputs[] = { 0, 1, 2, 3, 4, 5, 0xffffffffu };
	const ut64 sw5_expect[] = { 1, 2, 3, 4, 5, 0, 0 };
	for (size_t k = 0; k < RZ_ARRAY_SIZE(sw5_inputs); k++) {
		rz_reg_setv(reg, "pc", sw5_code);
		rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
		rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
		mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, true, sw5_inputs[k]), "set sw5 arg0");
		mu_assert_true(cil_test_write_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, 99), "seed sw5 loc0");
		mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup sw5");
		il_vm = rz_analysis_get_il_vm(core->analysis);
		for (int step = 0; step < 4; step++) {
			RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
			mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "sw5 step");
		}
		mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, 0, false, &sw_loc0), "read sw5 loc0");
		mu_assert_eq(sw_loc0, sw5_expect[k], "5-case BST switch matched expected target");
	}

	// Oversized switch (count == 257 > CIL_IL_MAX_SWITCH_CASES) decodes without lifting
	ut8 big_sw[1 + 4 + 257 * 4] = { 0 };
	big_sw[0] = 0x45;
	rz_write_le32(big_sw + 1, 257);
	RzAnalysisOp big_op = { 0 };
	int big_step = rz_analysis_op(core->analysis, &big_op, 0x700, big_sw, sizeof(big_sw), RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_IL);
	mu_assert_eq(big_step, (int)sizeof(big_sw), "oversized switch decodes");
	mu_assert_null(big_op.il_op, "oversized switch (> 256 cases) leaves il_op NULL");
	rz_analysis_op_fini(&big_op);

	// 2. ECMA-335 III.3.55 signed remainder semantics (truncated division, sign matches dividend)
	const ut64 rem_code = 0x640;
	// clang-format off
	const ut8 rem_prog[] = {
		0x1d, 0x1f, 0xfd, 0x5d, 0x0a,       // +7 rem -3 -> loc0 (+1)
		0x1f, 0xf9, 0x19, 0x5d, 0x0b,       // -7 rem +3 -> loc1 (-1)
		0x1f, 0xf9, 0x1f, 0xfd, 0x5d, 0x0c, // -7 rem -3 -> loc2 (-1)
		0x1f, 0xf9, 0x19, 0x5b, 0x0d,       // -7 div +3 -> loc3 (-2)
		0x1d, 0x19, 0x5e, 0x13, 0x04,       // 7 rem.un 3 -> loc4 (1)
		0x2a,                               // ret
	};
	// clang-format on
	mu_assert_true(rz_io_write_at(core->io, rem_code, rem_prog, sizeof(rem_prog)), "write rem prog");
	rz_reg_setv(reg, "pc", rem_code);
	rz_reg_setv(reg, "sp", CIL_TEST_STACK_TOP);
	rz_reg_setv(reg, "fp", CIL_TEST_FRAME_BASE);
	mu_assert_true(rz_analysis_il_vm_setup(core->analysis), "il vm setup rem");
	il_vm = rz_analysis_get_il_vm(core->analysis);
	for (int step = 0; step < 20; step++) {
		RzAnalysisILStepResult sr = rz_analysis_il_vm_step(core->analysis, il_vm, reg, core->cons);
		mu_assert_eq(sr, RZ_ANALYSIS_IL_STEP_RESULT_SUCCESS, "rem step");
	}
	ut64 got[5] = { 0 };
	for (ut16 i = 0; i < 5; i++) {
		mu_assert_true(cil_test_read_slot(core->io, CIL_TEST_FRAME_BASE, i, false, &got[i]), "read rem slot");
	}
	mu_assert_eq(got[0], 1u, "+7 rem -3 == +1");
	mu_assert_eq((st64)got[1], -1, "-7 rem +3 == -1");
	mu_assert_eq((st64)got[2], -1, "-7 rem -3 == -1");
	mu_assert_eq((st64)got[3], -2, "-7 div +3 == -2");
	mu_assert_eq(got[4], 1u, "7 rem.un 3 == 1");

	rz_il_validate_global_context_free(vctx);
	rz_core_free(core);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_dotnet_valid_binaries);
	mu_run_test(test_dotnet_non_clr_pe);
	mu_run_test(test_dotnet_uncompressed_and_extradata);
	mu_run_test(test_dotnet_malformed_mutations);
	mu_run_test(test_dotnet_cil_enrichment_and_imports);
	mu_run_test(test_cil_rzil_dotnet20_validate);
	mu_run_test(test_cil_rzil_xor_loops);
	mu_run_test(test_cil_rzil_op_validation);
	mu_run_test(test_cil_rzil_frame_coherence);
	mu_run_test(test_cil_rzil_switch_and_rem);
	return tests_passed != tests_run;
}

mu_main(all_tests)
