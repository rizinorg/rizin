// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include "minunit.h"

static bool test_nativeaot_hydrate_opcodes(void) {
	// Exercise all 6 DehydratedData opcodes (0..5) + extended payload encodings (29, 30, 31)
	const ut64 src_va = 0x2000;
	const ut64 fixups[2] = { 0x140009000ULL, 0x14000A000ULL };
	ut8 stream[128] = { 0 };
	size_t p = 0;

	// rel_dest = -0x1000 -> dest_va = 0x1000
	rz_write_le32(stream + p, (ut32)(st32)-0x1000);
	p += 4;
	// cmd 0 (Copy), short payload 4 -> "ABCD"
	stream[p++] = (ut8)((4 << 3) | 0);
	memcpy(stream + p, "ABCD", 4);
	p += 4;
	// cmd 1 (ZeroFill), extended payload 29 (u8 + 28 = 30 zero bytes)
	stream[p++] = (ut8)((29 << 3) | 1);
	stream[p++] = 2; // 2 + 28 = 30
	// cmd 2 (RelPtr32Reloc), fixup[0]
	stream[p++] = (ut8)((0 << 3) | 2);
	// cmd 3 (PtrReloc), fixup[1]
	stream[p++] = (ut8)((1 << 3) | 3);
	// cmd 4 (InlineRelPtr32Reloc), count 1, rel = 0x40
	stream[p++] = (ut8)((1 << 3) | 4);
	ut64 rel4_src = src_va + p;
	rz_write_le32(stream + p, 0x40);
	p += 4;
	// cmd 5 (InlinePtrReloc), count 1, rel = 0x80
	stream[p++] = (ut8)((1 << 3) | 5);
	ut64 rel5_src = src_va + p;
	rz_write_le32(stream + p, 0x80);
	p += 4;
	// cmd 1 (ZeroFill), extended payload 30 (u16 + 28 = 32 zero bytes)
	stream[p++] = (ut8)((30 << 3) | 1);
	rz_write_le16(stream + p, 4);
	p += 2;
	// cmd 1 (ZeroFill), extended payload 31 (u32 + 28 = 29 zero bytes)
	stream[p++] = (ut8)((31 << 3) | 1);
	rz_write_le32(stream + p, 1);
	p += 4;

	ut64 dest_va = 0;
	size_t out_len = 0;
	ut8 *out = rz_core_nativeaot_hydrate(stream, p, src_va, 8, fixups, 2, 4096, &dest_va, &out_len);
	mu_assert_notnull(out, "hydrate succeeded");
	mu_assert_eq(dest_va, 0x1000ULL, "dest_va matches rel_dest");
	// 4 + 30 + 4 + 8 + 4 + 8 + 32 + 29 = 119
	mu_assert_eq(out_len, 119, "hydrated length matches");
	mu_assert_memeq(out, (const ut8 *)"ABCD", 4, "Copy bytes match");
	mu_assert_eq(rz_read_le32(out + 34), (ut32)(fixups[0] - (dest_va + 34)), "RelPtr32Reloc resolved");
	mu_assert_eq(rz_read_le64(out + 38), fixups[1], "PtrReloc resolved");
	mu_assert_eq(rz_read_le32(out + 46), (ut32)((rel4_src + 0x40) - (dest_va + 46)), "InlineRelPtr32Reloc resolved");
	mu_assert_eq(rz_read_le64(out + 50), rel5_src + 0x80, "InlinePtrReloc resolved");
	free(out);

	// 32-bit word_size hydration check
	ut8 *out32 = rz_core_nativeaot_hydrate(stream, p, src_va, 4, fixups, 2, 4096, &dest_va, &out_len);
	mu_assert_notnull(out32, "32-bit hydrate succeeded");
	mu_assert_eq(out_len, 111, "32-bit hydrated length matches");
	mu_assert_eq(rz_read_le32(out32 + 38), (ut32)fixups[1], "32-bit PtrReloc resolved");
	free(out32);

	// Error paths: truncated stream, invalid opcode 6, exceeded max_out
	ut8 bad_op[5] = { 0, 0, 0, 0, 6 };
	mu_assert_null(rz_core_nativeaot_hydrate(bad_op, sizeof(bad_op), src_va, 8, NULL, 0, 64, &dest_va, &out_len), "invalid cmd rejected");
	mu_assert_null(rz_core_nativeaot_hydrate(stream, 2, src_va, 8, NULL, 0, 64, &dest_va, &out_len), "short input rejected");
	mu_assert_null(rz_core_nativeaot_hydrate(stream, p, src_va, 8, fixups, 2, 16, &dest_va, &out_len), "max_out overflow rejected");

	// Small max_out (< 4096) succeeds without over-allocating past cap, and signed 64-bit boundary wraps cleanly
	ut8 small_stream[9] = { 0 };
	rz_write_le32(small_stream, 1); // rel_dest = +1
	small_stream[4] = (ut8)((4 << 3) | 0);
	memcpy(small_stream + 5, "WXYZ", 4);
	ut8 *out_wrap_hi = rz_core_nativeaot_hydrate(small_stream, sizeof(small_stream), 0x7fffffffffffffffULL, 8, NULL, 0, 16, &dest_va, &out_len);
	mu_assert_notnull(out_wrap_hi, "wrap past INT64_MAX succeeded");
	mu_assert_eq(dest_va, 0x8000000000000000ULL, "dest_va wrapped past INT64_MAX");
	mu_assert_eq(out_len, 4, "small max_out length matches");
	mu_assert_memeq(out_wrap_hi, (const ut8 *)"WXYZ", 4, "small max_out bytes match");
	free(out_wrap_hi);

	rz_write_le32(small_stream, (ut32)(st32)-1); // rel_dest = -1
	ut8 *out_wrap_lo = rz_core_nativeaot_hydrate(small_stream, sizeof(small_stream), 0x8000000000000000ULL, 8, NULL, 0, 16, &dest_va, &out_len);
	mu_assert_notnull(out_wrap_lo, "wrap below INT64_MIN succeeded");
	mu_assert_eq(dest_va, 0x7fffffffffffffffULL, "dest_va wrapped below INT64_MIN");
	free(out_wrap_lo);
	mu_end;
}

static void append_utf16_str(ut8 *dst, size_t *pos, ut64 mt_va, const char *ascii) {
	ut32 slen = (ut32)strlen(ascii);
	rz_write_le64(dst + *pos, mt_va);
	*pos += 8;
	rz_write_le32(dst + *pos, slen);
	*pos += 4;
	for (ut32 i = 0; i < slen; i++) {
		rz_write_le16(dst + *pos, (ut16)(ut8)ascii[i]);
		*pos += 2;
	}
	rz_write_le16(dst + *pos, 0);
	*pos += 2;
	*pos = RZ_ROUND(*pos, 8);
}

static bool test_nativeaot_parse_and_command(void) {
	// Build a minimal in-memory NativeAOT image at VA 0x0:
	//   0x0000: ReadyToRunHeader ("RTR\0" v9.1, 6 sections, 24B rows)
	//   0x0200: EagerCctor (205): 2 int32 rel32 entries -> 0x0500, 0x0520
	//   0x0240: CommonFixupsTable (327): 1 entry -> MT at 0x0600
	//   0x0280: EmbeddedMetadata (313): 0xDEADDFFD magic
	//   0x0300: DehydratedData (207): hydrates to dest_va = 0x1000 containing FrozenObjectRegion (206) with 4 System.String objects
	ut8 img[0x800];
	memset(img, 0, sizeof(img));

	// Prepare hydrated payload (4 frozen strings using MT 0x0600)
	ut8 frozen_plain[256];
	memset(frozen_plain, 0, sizeof(frozen_plain));
	size_t fpos = 0;
	append_utf16_str(frozen_plain, &fpos, 0x0600, "NativeAOT_Alpha");
	append_utf16_str(frozen_plain, &fpos, 0x0600, "NativeAOT_Beta");
	append_utf16_str(frozen_plain, &fpos, 0x0600, "NativeAOT_Gamma");
	append_utf16_str(frozen_plain, &fpos, 0x0600, "NativeAOT_Delta");

	// Encode DehydratedData at 0x0300 targeting dest_va = 0x1000 (rel = +0x0D00)
	// Use PtrReloc(0) for each string's MT and Copy for the length + UTF-16LE bytes!
	ut8 dehyd[512];
	size_t dpos = 0;
	rz_write_le32(dehyd + dpos, 0x0D00);
	dpos += 4;
	// Simply copy the entire frozen_plain via extended Copy (29: u8 + 28)
	dehyd[dpos++] = (ut8)((29 << 3) | 0);
	dehyd[dpos++] = (ut8)(fpos - 28);
	memcpy(dehyd + dpos, frozen_plain, fpos);
	dpos += fpos;
	memcpy(img + 0x0300, dehyd, dpos);

	// EagerCctor (205) at 0x0200
	rz_write_le32(img + 0x0200, (ut32)(st32)(0x0500 - 0x0200));
	rz_write_le32(img + 0x0204, (ut32)(st32)(0x0520 - 0x0204));

	// CommonFixupsTable (327) at 0x0240
	rz_write_le32(img + 0x0240, (ut32)(st32)(0x0600 - 0x0240));

	// EmbeddedMetadata (313) at 0x0280
	rz_write_le32(img + 0x0280, 0xDEADDFFDU);

	// ReadyToRunHeader at 0x0000
	memcpy(img, "RTR\0", 4);
	rz_write_le16(img + 4, 9); // major
	rz_write_le16(img + 6, 1); // minor
	rz_write_le32(img + 8, 0); // flags
	rz_write_le16(img + 12, 6); // nsecs
	img[14] = 24; // entry_size
	img[15] = 1; // entry_type

	const struct {
		st32 id;
		ut32 flags;
		ut64 start;
		ut64 end;
	} rows[6] = {
		{ 204, 0, 0x0600, 0 },
		{ 205, 1, 0x0200, 0x0208 },
		{ 206, 1, 0x1000, 0x1000 + fpos },
		{ 207, 1, 0x0300, 0x0300 + dpos },
		{ 313, 1, 0x0280, 0x0290 },
		{ 327, 1, 0x0240, 0x0244 },
	};
	for (size_t i = 0; i < 6; i++) {
		ut8 *r = img + 16 + i * 24;
		rz_write_le32(r + 0, (ut32)rows[i].id);
		rz_write_le32(r + 4, rows[i].flags);
		rz_write_le64(r + 8, rows[i].start);
		rz_write_le64(r + 16, rows[i].end);
	}

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x800", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, NULL, 0);
	rz_io_write_at(core->io, 0, img, sizeof(img));

	RzCoreNativeAotInfo *info = rz_core_nativeaot_parse(core);
	mu_assert_notnull(info, "rz_core_nativeaot_parse succeeded");
	mu_assert_eq(info->major_version, 9, "major version");
	mu_assert_eq(info->minor_version, 1, "minor version");
	mu_assert_eq(rz_pvector_len(info->sections), 6, "6 ReadyToRun sections");
	mu_assert_eq(rz_vector_len(&info->eager_cctors), 2, "2 eager cctors");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&info->eager_cctors, 0), 0x0500ULL, "cctor[0]");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&info->eager_cctors, 1), 0x0520ULL, "cctor[1]");
	mu_assert_true(info->has_native_format_metadata, "NativeFormat magic detected");
	mu_assert_eq(info->hydrated_addr, 0x1000ULL, "hydrated_addr");
	mu_assert_eq(info->hydrated_size, fpos, "hydrated_size");
	mu_assert_eq(rz_pvector_len(info->strings), 4, "4 frozen strings extracted");
	const RzCoreNativeAotString *s0 = rz_pvector_at(info->strings, 0);
	mu_assert_streq(s0->value, "NativeAOT_Alpha", "first frozen string matches");
	mu_assert_eq(s0->vaddr, 0x1000ULL, "first string vaddr matches");
	rz_core_nativeaot_info_free(info);

	// Test CLI commands aaln & aalnj and verify flags/metadata
	char *out_std = rz_core_cmd_str(core, "aaln");
	mu_assert_notnull(out_std, "aaln output");
	mu_assert_notnull(strstr(out_std, "NativeAOT ReadyToRun v9.1"), "aaln banner");
	mu_assert_notnull(strstr(out_std, "frozen_strings: 4"), "aaln string count");
	free(out_std);

	char *out_json = rz_core_cmd_str(core, "aalnj");
	mu_assert_notnull(out_json, "aalnj output");
	mu_assert_notnull(strstr(out_json, "\"NativeAOT_Delta\""), "aalnj contains string");
	mu_assert_notnull(strstr(out_json, "\"has_native_format_metadata\":true"), "aalnj metadata flag");
	free(out_json);

	RzFlagItem *fi = rz_flag_get(core->flags, "sym.nativeaot.rtr_header");
	mu_assert_notnull(fi, "rtr_header flag created");
	mu_assert_eq(fi->offset, 0ULL, "rtr_header flag offset");
	RzFlagItem *fc = rz_flag_get(core->flags, "sym.nativeaot.cctor.0");
	mu_assert_notnull(fc, "cctor.0 flag created");
	mu_assert_eq(fc->offset, 0x0500ULL, "cctor.0 flag offset");

	rz_core_free(core);

	// Negative test: empty non-NativeAOT image returns NULL
	RzCore *core_empty = rz_core_new();
	mu_assert_notnull(core_empty, "core_empty");
	rz_core_file_open(core_empty, "malloc://0x100", RZ_PERM_RW, 0);
	rz_core_bin_load(core_empty, NULL, 0);
	mu_assert_null(rz_core_nativeaot_parse(core_empty), "non-NativeAOT returns NULL");
	mu_assert_false(rz_core_analysis_recover_nativeaot(core_empty, NULL), "recover returns false on empty");
	rz_core_free(core_empty);

	// 32-bit ReadyToRun (entry_size=16) + direct FrozenObjectRegion (no DehydratedData) + non-dominant MT + surrogate pair
	ut8 img32[0x600];
	memset(img32, 0, sizeof(img32));
	memcpy(img32, "RTR\0", 4);
	rz_write_le16(img32 + 4, 8);
	rz_write_le16(img32 + 6, 0);
	rz_write_le32(img32 + 8, 0);
	const st32 ids32[12] = { 200, 201, 202, 203, 206, 208, 209, 210, 211, 213, 301, 319 };
	rz_write_le16(img32 + 12, 12);
	img32[14] = 16;
	img32[15] = 1;
	for (size_t i = 0; i < 12; i++) {
		ut8 *r = img32 + 16 + i * 16;
		rz_write_le32(r + 0, (ut32)ids32[i]);
		rz_write_le32(r + 4, 1);
		if (ids32[i] == 206) {
			rz_write_le32(r + 8, 0x300);
			rz_write_le32(r + 12, 0x360);
		} else {
			rz_write_le32(r + 8, 0x200);
			rz_write_le32(r + 12, 0x204);
		}
	}
	// 32-bit frozen System.String at 0x300: [MT:4][len:4][UTF-16LE "Hi\t" + surrogate pair U+1F600][0]
	rz_write_le32(img32 + 0x300, 0x10004);
	rz_write_le32(img32 + 0x304, 5);
	rz_write_le16(img32 + 0x308, 'H');
	rz_write_le16(img32 + 0x30a, 'i');
	rz_write_le16(img32 + 0x30c, '\t');
	rz_write_le16(img32 + 0x30e, 0xD83D);
	rz_write_le16(img32 + 0x310, 0xDE00);
	rz_write_le16(img32 + 0x312, 0);

	RzCore *core32 = rz_core_new();
	mu_assert_notnull(core32, "core32");
	rz_core_file_open(core32, "malloc://0x600", RZ_PERM_RW, 0);
	rz_core_bin_load(core32, NULL, 0);
	rz_io_write_at(core32->io, 0, img32, sizeof(img32));
	RzCoreNativeAotInfo *info32 = rz_core_nativeaot_parse(core32);
	mu_assert_notnull(info32, "32-bit NativeAOT parsed");
	mu_assert_eq(info32->entry_size, 16, "entry_size=16");
	mu_assert_eq(rz_pvector_len(info32->strings), 1, "1 direct frozen string");
	rz_core_nativeaot_info_free(info32);
	rz_core_free(core32);
	mu_end;
}

static bool test_nativeaot_edge_cases(void) {
	// Verify: (1) HasEndPointer (flags & 1) gates range consumers, (2) dominant MT filtering drops decoys
	// in forward order, and (3) 3-byte BMP UTF-16LE strings are not truncated in string metadata.
	ut8 img[0x600];
	memset(img, 0, sizeof(img));

	// Frozen strings at 0x200: 1 decoy MT + 3 dominant MT strings (first has 20x U+4E2D -> 60 UTF-8 bytes > 54B object size)
	size_t fpos = 0x200;
	append_utf16_str(img, &fpos, 0x9999, "DecoyString");
	ut64 cjk_va = fpos;
	rz_write_le64(img + fpos, 0x0600);
	fpos += 8;
	rz_write_le32(img + fpos, 20);
	fpos += 4;
	for (ut32 i = 0; i < 20; i++) {
		rz_write_le16(img + fpos, 0x4E2D); // '中' (3 bytes in UTF-8: E4 B8 AD)
		fpos += 2;
	}
	rz_write_le16(img + fpos, 0);
	fpos = RZ_ROUND(fpos + 2, 8);
	append_utf16_str(img, &fpos, 0x0600, "KeepSecond");
	append_utf16_str(img, &fpos, 0x0600, "KeepThird");

	// EagerCctor data at 0x180 and EmbeddedMetadata magic at 0x190, both with flags = 0 (must be ignored)
	rz_write_le32(img + 0x180, 0x20);
	rz_write_le32(img + 0x190, 0xDEADDFFDU);

	memcpy(img, "RTR\0", 4);
	rz_write_le16(img + 4, 9);
	rz_write_le16(img + 6, 0);
	rz_write_le32(img + 8, 0);
	rz_write_le16(img + 12, 3);
	img[14] = 24;
	img[15] = 1;
	const struct {
		st32 id;
		ut32 flags;
		ut64 start;
		ut64 end;
	} rows[3] = {
		{ 205, 0, 0x180, 0x184 }, // flags == 0: ignored despite end > start
		{ 206, 1, 0x200, fpos },
		{ 313, 0, 0x190, 0x1a0 }, // flags == 0: ignored despite end > start
	};
	for (size_t i = 0; i < 3; i++) {
		ut8 *r = img + 16 + i * 24;
		rz_write_le32(r + 0, (ut32)rows[i].id);
		rz_write_le32(r + 4, rows[i].flags);
		rz_write_le64(r + 8, rows[i].start);
		rz_write_le64(r + 16, rows[i].end);
	}

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	mu_assert_notnull(rz_core_file_open(core, "malloc://0x600", RZ_PERM_RW, 0), "open malloc");
	rz_core_bin_load(core, NULL, 0);
	rz_io_write_at(core->io, 0, img, sizeof(img));

	RzCoreNativeAotInfo *info = rz_core_nativeaot_parse(core);
	mu_assert_notnull(info, "parse succeeded");
	mu_assert_eq(rz_vector_len(&info->eager_cctors), 0, "cctor without HasEndPointer ignored");
	mu_assert_false(info->has_native_format_metadata, "metadata without HasEndPointer ignored");
	mu_assert_eq(rz_pvector_len(info->strings), 3, "decoy MT filtered out");
	mu_assert_streq(((const RzCoreNativeAotString *)rz_pvector_at(info->strings, 1))->value, "KeepSecond", "second kept string in order");
	mu_assert_streq(((const RzCoreNativeAotString *)rz_pvector_at(info->strings, 2))->value, "KeepThird", "third kept string in order");
	rz_core_nativeaot_info_free(info);

	mu_assert_true(rz_core_analysis_recover_nativeaot(core, NULL), "recover succeeded");
	const char *meta_str = rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, cjk_va);
	mu_assert_notnull(meta_str, "CJK string metadata registered");
	mu_assert_eq(strlen(meta_str), 60, "20x U+4E2D UTF-8 string not truncated");
	rz_core_free(core);
	mu_end;
}

static bool test_bin_language_csharp(void) {
	mu_assert_eq(rz_bin_language_to_id("csharp"), RZ_BIN_LANGUAGE_CSHARP, "csharp -> id");
	mu_assert_eq(rz_bin_language_to_id("c#"), RZ_BIN_LANGUAGE_CSHARP, "c# -> id");
	mu_assert_streq(rz_bin_language_to_string(RZ_BIN_LANGUAGE_CSHARP), "csharp", "id -> csharp");

	RzBinInfo info = { 0 };
	RzPVector empty = { 0 };
	RzPVector sections = { 0 };
	rz_pvector_init(&empty, NULL);
	rz_pvector_init(&sections, NULL);

	RzBinSection s_managed = { .name = "1.__TEXT.__managed", .is_segment = false };
	RzBinSection s_hydrated = { .name = "5.__DATA.__hydrated", .is_segment = false };
	rz_pvector_push(&sections, &s_managed);
	rz_pvector_push(&sections, &s_hydrated);

	RzBinObject obj = {
		.info = &info,
		.imports = &empty,
		.libs = &empty,
		.symbols = &empty,
		.sections = &sections,
	};
	RzBinFile bf = { .o = &obj };

	info.rclass = "mach0";
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_CSHARP, "Mach-O prefixed NativeAOT sections detected");

	info.lang = NULL;
	s_managed.is_segment = true;
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "Mach-O segment ignored");

	info.lang = NULL;
	s_managed.is_segment = false;
	info.rclass = "elf";
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_C, "ELF does not match Mach-O prefixed sections");

	info.lang = NULL;
	s_managed.name = ".managed";
	s_hydrated.name = "hydrated";
	mu_assert_eq(rz_bin_language_detect(&bf), RZ_BIN_LANGUAGE_CSHARP, "ELF NativeAOT sections detected");

	rz_pvector_fini(&sections);
	rz_pvector_fini(&empty);
	mu_end;
}

static void put_aot_shdr64(ut8 *b, size_t off, ut32 name, ut32 type, ut64 flags,
	ut64 addr, ut64 foff, ut64 size) {
	rz_write_le32(b + off + 0, name);
	rz_write_le32(b + off + 4, type);
	rz_write_le64(b + off + 8, flags);
	rz_write_le64(b + off + 16, addr);
	rz_write_le64(b + off + 24, foff);
	rz_write_le64(b + off + 32, size);
	rz_write_le64(b + off + 48, 8);
}

static void put_aot_phdr64(ut8 *b, size_t off, ut32 flags, ut64 foff, ut64 vaddr, ut64 size) {
	rz_write_le32(b + off + 0, 1); // PT_LOAD
	rz_write_le32(b + off + 4, flags);
	rz_write_le64(b + off + 8, foff);
	rz_write_le64(b + off + 16, vaddr);
	rz_write_le64(b + off + 24, vaddr);
	rz_write_le64(b + off + 32, size);
	rz_write_le64(b + off + 40, size);
	rz_write_le64(b + off + 48, 0x1000);
}

static bool test_nativeaot_rebase_physical_and_flagspace(void) {
	// Synthetic ELF64 (ET_DYN/ET_EXEC) in memory:
	//   .text   paddr 0x1000, vaddr 0x401000
	//   .rodata paddr 0x2000, vaddr 0x402000 (contains RTR header, EagerCctor, Metadata, DehydratedData)
	const size_t total = 0x4000;
	ut8 *elf = calloc(1, total);
	mu_assert_notnull(elf, "alloc elf");

	memcpy(elf, "\x7f"
		    "ELF\x02\x01\x01\x00",
		8);
	rz_write_le16(elf + 16, 2); // ET_EXEC
	rz_write_le16(elf + 18, 62); // EM_X86_64
	rz_write_le32(elf + 20, 1); // EV_CURRENT
	rz_write_le64(elf + 32, 64); // e_phoff
	rz_write_le64(elf + 40, 0x3800); // e_shoff
	rz_write_le16(elf + 52, 64);
	rz_write_le16(elf + 54, 56);
	rz_write_le16(elf + 56, 2);
	rz_write_le16(elf + 58, 64);
	rz_write_le16(elf + 60, 4);
	rz_write_le16(elf + 62, 1);

	put_aot_phdr64(elf, 64, 5, 0x1000, 0x401000, 0x1000);
	put_aot_phdr64(elf, 64 + 56, 4, 0x2000, 0x402000, 0x1000);

	static const char shstr[] = "\0.shstrtab\0.text\0.rodata\0";
	memcpy(elf + 0x3000, shstr, sizeof(shstr));
	put_aot_shdr64(elf, 0x3800 + 64 * 1, 1, 3, 0, 0, 0x3000, sizeof(shstr));
	put_aot_shdr64(elf, 0x3800 + 64 * 2, 11, 1, 6, 0x401000, 0x1000, 0x100);
	put_aot_shdr64(elf, 0x3800 + 64 * 3, 17, 1, 2, 0x402000, 0x2000, 0x600);

	// Populate .rodata at file offset 0x2000 (file VA 0x402000)
	ut8 *ro = elf + 0x2000;
	ut8 frozen_plain[128] = { 0 };
	size_t fpos = 0;
	append_utf16_str(frozen_plain, &fpos, 0x402600, "Rebased_AOT_Str");

	// DehydratedData at 0x402300 targeting virtual hydrated addr 0x403000 (rel = +0xD00)
	ut8 dehyd[256] = { 0 };
	size_t dpos = 0;
	rz_write_le32(dehyd + dpos, 0x0D00);
	dpos += 4;
	dehyd[dpos++] = (ut8)((29 << 3) | 0);
	dehyd[dpos++] = (ut8)(fpos - 28);
	memcpy(dehyd + dpos, frozen_plain, fpos);
	dpos += fpos;
	memcpy(ro + 0x300, dehyd, dpos);

	// EagerCctor at 0x402200 -> points to .text+0x40 (file VA 0x401040)
	rz_write_le32(ro + 0x200, (ut32)(st32)(0x401040 - 0x402200));
	// EmbeddedMetadata at 0x402280
	rz_write_le32(ro + 0x280, 0xDEADDFFDU);

	// ReadyToRunHeader at 0x402000
	memcpy(ro, "RTR\0", 4);
	rz_write_le16(ro + 4, 9);
	rz_write_le16(ro + 6, 0);
	rz_write_le32(ro + 8, 0);
	rz_write_le16(ro + 12, 4);
	ro[14] = 24;
	ro[15] = 1;
	const struct {
		st32 id;
		ut32 flags;
		ut64 start;
		ut64 end;
	} rows[4] = {
		{ 205, 1, 0x402200, 0x402204 },
		{ 206, 1, 0x403000, 0x403000 + fpos },
		{ 207, 1, 0x402300, 0x402300 + dpos },
		{ 313, 1, 0x402280, 0x402290 },
	};
	for (size_t i = 0; i < 4; i++) {
		ut8 *r = ro + 16 + i * 24;
		rz_write_le32(r + 0, (ut32)rows[i].id);
		rz_write_le32(r + 4, rows[i].flags);
		rz_write_le64(r + 8, rows[i].start);
		rz_write_le64(r + 16, rows[i].end);
	}

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, total);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "open malloc elf");
	mu_assert_eq(rz_io_fd_write_at(core->io, cf->fd, 0, elf, total), (int)total, "write elf");
	free(elf);

	const ut64 custom_baddr = 0x10000000ULL;
	mu_assert_true(rz_core_bin_load(core, uri, custom_baddr), "load rebased elf");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_neq(obj->baddr_shift, 0, "baddr_shift non-zero");

	ut64 expected_rtr = rz_bin_object_addr_with_base(obj, 0x402000);
	ut64 expected_cctor = rz_bin_object_addr_with_base(obj, 0x401040);
	ut64 expected_hyd = rz_bin_object_addr_with_base(obj, 0x403000);

	size_t depth_before = rz_stack_size(core->intr->break_stack);
	RzCoreNativeAotInfo *info = rz_core_nativeaot_parse(core);
	mu_assert_eq(rz_stack_size(core->intr->break_stack), depth_before, "break_stack balanced");
	mu_assert_notnull(info, "rebased nativeaot parse");
	mu_assert_eq(info->rtr_header_addr, expected_rtr, "rtr_header_addr rebased");
	mu_assert_eq(rz_vector_len(&info->eager_cctors), 1, "1 rebased cctor");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&info->eager_cctors, 0), expected_cctor, "cctor rebased");
	mu_assert_true(info->has_native_format_metadata, "rebased metadata detected");
	mu_assert_eq(info->hydrated_addr, expected_hyd, "hydrated_addr rebased");
	mu_assert_eq(rz_pvector_len(info->strings), 1, "1 rebased frozen string");
	mu_assert_streq(((const RzCoreNativeAotString *)rz_pvector_at(info->strings, 0))->value, "Rebased_AOT_Str", "rebased string matches");
	rz_core_nativeaot_info_free(info);

	// Flagspace preservation + non-clobbering comments
	rz_flag_space_set(core->flags, "custom_aot_fs");
	mu_assert_true(rz_core_analysis_recover_nativeaot(core, NULL), "recover_nativeaot rebased");
	mu_assert_streq(rz_flag_space_cur_name(core->flags), "custom_aot_fs", "flagspace preserved");
	const char *hcmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, expected_rtr);
	mu_assert_notnull(hcmt, "rtr header comment added");
	mu_assert_notnull(strstr(hcmt, "NativeAOT ReadyToRun"), "rtr header comment content");
	const char *ccmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, expected_cctor);
	mu_assert_notnull(ccmt, "cctor comment added");

	// Physical mode (io.va = false)
	rz_config_set_b(core->config, "io.va", false);
	info = rz_core_nativeaot_parse(core);
	mu_assert_notnull(info, "physical nativeaot parse");
	mu_assert_eq(info->rtr_header_addr, 0x2000ULL, "physical rtr_header_addr uses paddr");
	mu_assert_eq(rz_vector_len(&info->eager_cctors), 1, "1 physical cctor");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(&info->eager_cctors, 0), 0x1040ULL, "physical cctor uses paddr");
	mu_assert_true(info->has_native_format_metadata, "physical metadata detected");
	mu_assert_eq(rz_pvector_len(info->strings), 1, "1 physical hydrated string");
	mu_assert_streq(((const RzCoreNativeAotString *)rz_pvector_at(info->strings, 0))->value, "Rebased_AOT_Str", "physical string matches");
	rz_core_nativeaot_info_free(info);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_nativeaot_hydrate_opcodes);
	mu_run_test(test_nativeaot_parse_and_command);
	mu_run_test(test_nativeaot_edge_cases);
	mu_run_test(test_bin_language_csharp);
	mu_run_test(test_nativeaot_rebase_physical_and_flagspace);
	return tests_passed != tests_run;
}

mu_main(all_tests)
