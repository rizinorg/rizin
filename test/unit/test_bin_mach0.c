// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_endian.h>
#include <rz_bin.h>
#include "../../librz/bin/format/mach0/mach0_defines.h"
#include "../../librz/bin/format/mach0/dyldcache.h"
#include "../../librz/bin/format/mach0/kernelcache.h"
#include "minunit.h"

/*
 * In real dyld, the dyld_chained_ptr_* structs are parsed by simply
 * reinterpreting a 64bit value as the respective bitfield struct. This of
 * course only works on little endian hosts, but we want to be
 * endian-independent, so we define or own readers.
 * The tests below compare the output of our readers against the dyld-style
 * reinterpretation to make sure we are parsing correctly. For adding tests for
 * a new struct, simply add a TEST_READ_DEF(...) and
 * mu_run_test(test_dyld_chained_..._read); line.
 */

#if !RZ_SYS_ENDIAN

#define SAMPLES 10000

static ut64 rand_ut64() {
	ut64 r = 0;
	for (int i = 0; i < 8; i++) {
		r = (rand() % 0xff) | (r << 8);
	}
	return r;
}

static void memset_rand(ut8 *dst, size_t size) {
	for (size_t i = 0; i < size; i++) {
		dst[i] = (ut8)rand();
	}
}

#define TEST_READ_DEF(name, size) \
	bool test_##name##_read() { \
		RZ_STATIC_ASSERT(sizeof(struct name) == sizeof(ut##size)); \
		for (int i = 0; i < SAMPLES; i++) { \
			ut##size raw_val = rand_ut64(); /* this is the value we want to parse */ \
\
			/* Parse with our endian-independent function */ \
			struct name s; \
			/* some compilers incorrectly optimized the following without volatile */ \
			volatile ut##size *s_direct = (ut##size *)&s; \
			*s_direct = rand_ut64(); /* init with garbage */ \
			name##_read(&s, raw_val); \
\
			/* Compare our parsed value against a direct copy into the struct. */ \
			/* This only works on little endian hosts! */ \
			if (*s_direct != raw_val) { /* manual check to avoid rz_strf below */ \
				char message[128]; \
				snprintf(message, sizeof(message), #name "_read(0x%" PFMT64x ")", (ut64)raw_val); \
				mu_assert_eq(*s_direct, raw_val, message); \
			} \
		} \
		mu_end; \
	}

TEST_READ_DEF(dyld_chained_ptr_arm64e_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_64_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_64_bind, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_cache_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_cache_auth_rebase, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_bind24, 64)
TEST_READ_DEF(dyld_chained_ptr_arm64e_auth_bind24, 64)
TEST_READ_DEF(dyld_chained_ptr_32_rebase, 32)
TEST_READ_DEF(dyld_chained_ptr_32_bind, 32)

#define TEST_READ_BUF_DEF(name) \
	bool test_##name##_read() { \
		for (int i = 0; i < SAMPLES; i++) { \
			ut8 raw_val[sizeof(struct name)]; /* this is the value we want to parse */ \
			memset_rand(raw_val, sizeof(raw_val)); \
\
			/* Parse with our endian-independent function */ \
			struct name s; \
			memset_rand((ut8 *)&s, sizeof(s)); /* init with garbage */ \
			name##_read(&s, raw_val); \
\
			/* Compare our parsed value against a direct copy of the struct. */ \
			/* This only works on little endian hosts! */ \
			mu_assert_memeq((const ut8 *)&s, raw_val, sizeof(s), "read mismatch"); \
		} \
		mu_end; \
	}

TEST_READ_BUF_DEF(dyld_chained_import);
TEST_READ_BUF_DEF(dyld_chained_import_addend);
TEST_READ_BUF_DEF(dyld_chained_import_addend64);

#endif

static void init_synthetic_dyldcache_header(ut8 *raw, size_t total_size, ut64 slide_off, ut64 slide_size) {
	memset(raw, 0, total_size);
	memcpy(raw, "dyld_v1   arm64", 16);
	rz_write_le32(raw + 0x10, 0x100); // mappingOffset
	rz_write_le32(raw + 0x14, 2); // mappingCount
	rz_write_le32(raw + 0x18, 0x160); // imagesOffset
	rz_write_le32(raw + 0x1c, 1); // imagesCount
	rz_write_le64(raw + 0x20, 0x180000000ULL); // dyldBaseAddress
	rz_write_le64(raw + 0x28, (ut64)total_size); // codeSignatureOffset (stops multi-hdr loop)
	rz_write_le64(raw + 0x30, 0); // codeSignatureSize
	rz_write_le64(raw + 0x38, slide_off); // slideInfoOffset
	rz_write_le64(raw + 0x40, slide_size); // slideInfoSize

	// map[0]: header/text [0x0, 0x1000)
	rz_write_le64(raw + 0x100, 0x180000000ULL);
	rz_write_le64(raw + 0x108, 0x1000);
	rz_write_le64(raw + 0x110, 0);
	rz_write_le32(raw + 0x118, 5);
	rz_write_le32(raw + 0x11c, 5);

	// map[1]: data [0x1000, 0x2000)
	rz_write_le64(raw + 0x120, 0x180001000ULL);
	rz_write_le64(raw + 0x128, 0x1000);
	rz_write_le64(raw + 0x130, 0x1000);
	rz_write_le32(raw + 0x138, 3);
	rz_write_le32(raw + 0x13c, 3);

	// img[0] at 0x160 pointing to minimal MH_MAGIC_64 header at pa 0x400
	rz_write_le64(raw + 0x160, 0x180000400ULL); // address
	rz_write_le32(raw + 0x178, 0x180); // pathFileOffset
	memcpy(raw + 0x180, "/usr/lib/libtest.dylib", sizeof("/usr/lib/libtest.dylib"));
	rz_write_le32(raw + 0x400, MH_MAGIC_64);
}

static void write_slide_v1(ut8 *slide, ut32 toc_off, ut32 toc_cnt, ut32 ent_off, ut32 ent_cnt, ut32 ent_sz) {
	rz_write_le32(slide + 0, 1); // version
	rz_write_le32(slide + 4, toc_off);
	rz_write_le32(slide + 8, toc_cnt);
	rz_write_le32(slide + 12, ent_off);
	rz_write_le32(slide + 16, ent_cnt);
	rz_write_le32(slide + 20, ent_sz);
}

static void write_slide_v2(ut8 *slide, ut32 page_sz, ut32 ps_off, ut32 ps_cnt, ut32 pe_off, ut32 pe_cnt) {
	rz_write_le32(slide + 0, 2); // version
	rz_write_le32(slide + 4, page_sz);
	rz_write_le32(slide + 8, ps_off);
	rz_write_le32(slide + 12, ps_cnt);
	rz_write_le32(slide + 16, pe_off);
	rz_write_le32(slide + 20, pe_cnt);
	rz_write_le64(slide + 24, 0x00ffff0000000000ULL); // delta_mask
	rz_write_le64(slide + 32, 0x180000000ULL); // value_add
}

static void write_slide_v3(ut8 *slide, ut32 page_sz, ut32 ps_cnt, ut16 first_start) {
	rz_write_le32(slide + 0, 3); // version
	rz_write_le32(slide + 4, page_sz);
	rz_write_le32(slide + 8, ps_cnt);
	rz_write_le32(slide + 12, 0); // padding
	rz_write_le64(slide + 16, 0x180000000ULL); // auth_value_add
	rz_write_le16(slide + 24, first_start);
}

bool test_dyldcache_slide_info_bounds(void) {
	ut8 raw[0x1010];
	const ut64 slide_off = 0x200;
	const ut64 slide_sz = 0x100;

	// v2: overflowing page_starts_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 0x80000001U, 40, 0);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 bad page_starts buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 bad page_starts cache");
	mu_assert_notnull(cache->rebase_infos, "rebase_infos container");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v2 overflowing page_starts rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: overflowing page_extras_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0x80000001U);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 bad page_extras buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 bad page_extras cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v2 overflowing page_extras rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: valid with non-empty page_extras
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 1);
	rz_write_le16(raw + slide_off + 40, DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE);
	rz_write_le16(raw + slide_off + 42, DYLD_CACHE_SLIDE_PAGE_ATTR_END);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v2 valid extras buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 valid extras cache");
	mu_assert_notnull(cache->rebase_infos->entries[0].info, "v2 valid extras info");
	mu_assert_eq(((RzDyldRebaseInfo2 *)cache->rebase_infos->entries[0].info)->page_extras_count, 1, "v2 page_extras_count");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: overflowing toc_count * 2 rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 0x80000001U, 24, 0, 128);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 bad toc buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 bad toc cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v1 overflowing toc_count rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: overflowing entries_count * entries_size rejected cleanly
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 0x02000001U, 128);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 bad entries buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 bad entries cache");
	mu_assert_null(cache->rebase_infos->entries[0].info, "v1 overflowing entries_count rejected");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

bool test_dyldcache_rebase_v1_v2_v3_bounds(void) {
	ut8 raw[0x2000];
	ut8 out[0x1000];
	const ut64 slide_off = 0x200;
	const ut64 slide_sz = 0x100;

	// v1: valid full-page rebase (also covers rem == 0 in buf_read) + OOB toc_entry
	init_synthetic_dyldcache_header(raw, sizeof(raw), slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0); // toc[0] = 0
	raw[slide_off + 26] = 0x01; // bit 0 set: rebase offset 0
	rz_write_le64(raw + 0x1000, 0x180000000ULL);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "v1 full buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 full cache");
	RzDyldRebaseInfo1 *ri1 = (RzDyldRebaseInfo1 *)cache->rebase_infos->entries[0].info;
	mu_assert_notnull(ri1, "v1 rebase info");
	mu_assert_eq(ri1->entries_count, 1, "v1 entries_count stored");
	ri1->slide = 0x2000;
	RzBuffer *rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 0x1000), 0x1000, "v1 full page read");
	mu_assert_eq(rz_read_le64(out), 0x180002000ULL, "v1 rebased pointer");

	// Out-of-range toc_entry must break cleanly without OOB read
	ri1->toc[0] = 5;
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 oob toc read");
	mu_assert_eq(rz_read_le64(out), 0x180000000ULL, "v1 oob toc leaves data unchanged");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: truncated page (12B) hitting count - in_buf < 8 at offset 8
	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0);
	raw[slide_off + 26] = 0x05; // bits 0 and 2 set (offsets 0 and 8)
	rz_write_le64(raw + 0x1000, 0x180000000ULL);
	rz_write_le32(raw + 0x1008, 0x11223344U);
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v1 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 12B cache");
	cache->rebase_infos->entries[0].info->slide = 0x1000;
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v1 12B read");
	mu_assert_eq(rz_read_le64(out), 0x180001000ULL, "v1 first qword rebased");
	mu_assert_eq(rz_read_le32(out + 8), 0x11223344U, "v1 trailing 4B untouched");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: truncated page (< 8B) hitting count < 8 guard
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 1, 128);
	rz_write_le16(raw + slide_off + 24, 0);
	raw[slide_off + 26] = 0x01;
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v1 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v1 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v1: empty toc (!rebase_info->toc) and empty entries (!rebase_info->entries) + short read fallback
	init_synthetic_dyldcache_header(raw, 0x1010, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 0, 26, 1, 128);
	buf = rz_buf_new_with_bytes(raw, 0x1010);
	mu_assert_notnull(buf, "v1 null toc buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 null toc cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 null toc rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 null toc read");
	// Read past EOF so internal_result < page_offset + len triggers fallback path
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1008, out, 32), 8, "buf_read short fallback");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x1010, slide_off, slide_sz);
	write_slide_v1(raw + slide_off, 24, 1, 26, 0, 128);
	buf = rz_buf_new_with_bytes(raw, 0x1010);
	mu_assert_notnull(buf, "v1 null entries buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v1 null entries cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v1 null entries rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 8), 8, "v1 null entries read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v2: short page (< 8B) and truncated pointer (position > count - 8)
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0);
	rz_write_le16(raw + slide_off + 40, 0);
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v2 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v2 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v2 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v2(raw + slide_off, 4096, 40, 1, 42, 0);
	rz_write_le16(raw + slide_off + 40, 2); // first_rebase_off = 2 * 4 = 8 > 12 - 8
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v2 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v2 12B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v2 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v2 truncated pointer break");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// v3: short page (< 8B) and truncated pointer (position > count - 8)
	init_synthetic_dyldcache_header(raw, 0x1004, slide_off, slide_sz);
	write_slide_v3(raw + slide_off, 4096, 1, 0);
	buf = rz_buf_new_with_bytes(raw, 0x1004);
	mu_assert_notnull(buf, "v3 4B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v3 4B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v3 4B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 4), 4, "v3 4B short page read");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	init_synthetic_dyldcache_header(raw, 0x100c, slide_off, slide_sz);
	write_slide_v3(raw + slide_off, 4096, 1, 8); // first_rebase_off = 8 > 12 - 8
	buf = rz_buf_new_with_bytes(raw, 0x100c);
	mu_assert_notnull(buf, "v3 12B buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "v3 12B cache");
	rbuf = rz_dyldcache_new_rebasing_buf(cache);
	mu_assert_notnull(rbuf, "v3 12B rebasing buf");
	mu_assert_eq(rz_buf_read_at(rbuf, 0x1000, out, 12), 12, "v3 truncated pointer break");
	rz_buf_free(rbuf);
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

static size_t write_uleb128(ut8 *dst, ut64 val) {
	size_t n = 0;
	do {
		ut8 b = val & 0x7f;
		val >>= 7;
		if (val) {
			b |= 0x80;
		}
		dst[n++] = b;
	} while (val);
	return n;
}

static void init_minimal_mach0_64(ut8 *raw, size_t total_size, ut32 cputype, ut32 cpusubtype,
	ut32 bind_off, ut32 bind_size, ut32 export_off, ut32 export_size) {
	memset(raw, 0, total_size);
	// struct mach_header_64 (32 bytes)
	rz_write_le32(raw + 0x00, MH_MAGIC_64);
	rz_write_le32(raw + 0x04, cputype);
	rz_write_le32(raw + 0x08, cpusubtype);
	rz_write_le32(raw + 0x0c, MH_EXECUTE);
	rz_write_le32(raw + 0x10, 2); // ncmds
	rz_write_le32(raw + 0x14, 72 + 48); // sizeofcmds
	rz_write_le32(raw + 0x18, 0); // flags
	rz_write_le32(raw + 0x1c, 0); // reserved

	// LC_SEGMENT_64 at 0x20 (72 bytes)
	ut8 *seg = raw + 0x20;
	rz_write_le32(seg + 0x00, LC_SEGMENT_64);
	rz_write_le32(seg + 0x04, 72);
	memcpy(seg + 0x08, "__TEXT", 6);
	rz_write_le64(seg + 0x18, 0x100000000ULL); // vmaddr
	rz_write_le64(seg + 0x20, 0x1000); // vmsize
	rz_write_le64(seg + 0x28, 0); // fileoff
	rz_write_le64(seg + 0x30, total_size); // filesize
	rz_write_le32(seg + 0x38, 5); // maxprot
	rz_write_le32(seg + 0x3c, 5); // initprot
	rz_write_le32(seg + 0x40, 0); // nsects
	rz_write_le32(seg + 0x44, 0); // flags

	// LC_DYLD_INFO_ONLY at 0x68 (48 bytes)
	ut8 *dyld = raw + 0x68;
	rz_write_le32(dyld + 0x00, LC_DYLD_INFO_ONLY);
	rz_write_le32(dyld + 0x04, 48);
	rz_write_le32(dyld + 0x10, bind_off);
	rz_write_le32(dyld + 0x14, bind_size);
	rz_write_le32(dyld + 0x28, export_off);
	rz_write_le32(dyld + 0x2c, export_size);
}

bool test_mach0_threaded_apply_before_set_segment(void) {
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;

	// Case 1: BIND_SUBOPCODE_THREADED_APPLY before any SET_SEGMENT (seg_idx == -1)
	const ut8 opcodes_neg_seg[] = {
		BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_APPLY,
		BIND_OPCODE_DONE,
	};
	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E,
		bind_off, sizeof(opcodes_neg_seg), 0, 0);
	memcpy(raw + bind_off, opcodes_neg_seg, sizeof(opcodes_neg_seg));

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "threaded apply neg seg buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "threaded apply neg seg open");
	mu_assert_notnull(bf->o, "threaded apply neg seg bin obj");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: BIND_SUBOPCODE_THREADED_APPLY after valid SET_SEGMENT without table size (must not leak cf->starts[0])
	const ut8 opcodes_no_table[] = {
		BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0,
		0x00,
		BIND_OPCODE_THREADED | BIND_SUBOPCODE_THREADED_APPLY,
		BIND_OPCODE_DONE,
	};
	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E,
		bind_off, sizeof(opcodes_no_table), 0, 0);
	memcpy(raw + bind_off, opcodes_no_table, sizeof(opcodes_no_table));

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "threaded apply no table buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "threaded apply no table open");
	mu_assert_notnull(bf->o, "threaded apply no table bin obj");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_bind_uleb_times_wraparound(void) {
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;

	// Case 1: skip + wordsize wraps ut64 to 0 (skip = UT64_MAX - 7, count = UT64_MAX)
	ut8 op1[64];
	size_t n1 = 0;
	op1[n1++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op1[n1++] = 0x00;
	op1[n1++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op1[n1++] = '_';
	op1[n1++] = 'a';
	op1[n1++] = 0x00;
	op1[n1++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	n1 += write_uleb128(op1 + n1, UT64_MAX);
	n1 += write_uleb128(op1 + n1, UT64_MAX - 7);
	op1[n1++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n1, 0, 0);
	memcpy(raw + bind_off, op1, n1);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "wraparound case 1 buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "wraparound case 1 open");
	mu_assert_notnull(bf->o, "wraparound case 1 obj");
	rz_bin_object_patch_relocs(bf, bf->o);
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: skip + wordsize == UT64_MAX, seg_off + step wraps ut64
	ut8 op2[64];
	size_t n2 = 0;
	op2[n2++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op2[n2++] = 0x08;
	op2[n2++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op2[n2++] = '_';
	op2[n2++] = 'b';
	op2[n2++] = 0x00;
	op2[n2++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	n2 += write_uleb128(op2 + n2, UT64_MAX);
	n2 += write_uleb128(op2 + n2, UT64_MAX - 8);
	op2[n2++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n2, 0, 0);
	memcpy(raw + bind_off, op2, n2);

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "wraparound case 2 buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "wraparound case 2 open");
	mu_assert_notnull(bf->o, "wraparound case 2 obj");
	rz_bin_object_patch_relocs(bf, bf->o);
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 3: valid strided bind still emits expected relocs
	ut8 op3[32];
	size_t n3 = 0;
	op3[n3++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	op3[n3++] = 0x10;
	op3[n3++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	op3[n3++] = '_';
	op3[n3++] = 'c';
	op3[n3++] = 0x00;
	op3[n3++] = BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB;
	op3[n3++] = 2; // count = 2
	op3[n3++] = 8; // skip = 8 (step = 16)
	op3[n3++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n3, 0, 0);
	memcpy(raw + bind_off, op3, n3);

	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "valid strided bind buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "valid strided bind open");
	mu_assert_notnull(bf->o, "valid strided bind obj");
	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, bf->o);
	mu_assert_notnull(relocs, "valid strided bind relocs");
	mu_assert_eq(relocs->relocs_count, 2, "valid strided bind count");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_dyldcache_multi_header_maps_bounds(void) {
	ut8 raw[0x800];
	memset(raw, 0, sizeof(raw));

	// Header 0 at 0x0: mappingOffset = 0, mappingCount = UT32_MAX, imagesCount = 1, slideInfo set
	memcpy(raw + 0x00, "dyld_v1   arm64", 16);
	rz_write_le32(raw + 0x10, 0); // mappingOffset = 0 (skipped)
	rz_write_le32(raw + 0x14, UT32_MAX); // mappingCount = 0xFFFFFFFF
	rz_write_le32(raw + 0x18, 0x160); // imagesOffset
	rz_write_le32(raw + 0x1c, 1); // imagesCount
	rz_write_le64(raw + 0x20, 0x180000000ULL);
	rz_write_le64(raw + 0x28, 0x400); // codeSignatureOffset -> header 1 at 0x400
	rz_write_le64(raw + 0x30, 0);
	rz_write_le64(raw + 0x38, 0x200); // slideInfoOffset (triggers get_rebase_infos legacy path)
	rz_write_le64(raw + 0x40, 0x40); // slideInfoSize

	// Header 0 img[0] at 0x160
	rz_write_le64(raw + 0x160, 0x180000200ULL);
	rz_write_le32(raw + 0x178, 0x180);
	memcpy(raw + 0x180, "/usr/lib/libhdr0.dylib", sizeof("/usr/lib/libhdr0.dylib"));

	// Header 1 at 0x400: valid single map + single image
	ut8 *h1 = raw + 0x400;
	memcpy(h1 + 0x00, "dyld_v1   arm64", 16);
	rz_write_le32(h1 + 0x10, 0x100); // mappingOffset -> 0x500
	rz_write_le32(h1 + 0x14, 1); // mappingCount = 1
	rz_write_le32(h1 + 0x18, 0x160); // imagesOffset -> 0x560
	rz_write_le32(h1 + 0x1c, 1); // imagesCount = 1
	rz_write_le64(h1 + 0x20, 0x180000000ULL);
	rz_write_le64(h1 + 0x28, 0x400); // codeSignatureOffset -> stops at 0x800
	rz_write_le64(h1 + 0x30, 0);

	// Header 1 map[0] at 0x500 covering [0x180000000, 0x180000400) -> fileOffset 0 (+0x400)
	rz_write_le64(h1 + 0x100, 0x180000000ULL);
	rz_write_le64(h1 + 0x108, 0x400);
	rz_write_le64(h1 + 0x110, 0);
	rz_write_le32(h1 + 0x118, 5);
	rz_write_le32(h1 + 0x11c, 5);

	// Header 1 img[0] at 0x560 pointing to MH_MAGIC_64 at 0x600
	rz_write_le64(h1 + 0x160, 0x180000200ULL);
	rz_write_le32(h1 + 0x178, 0x180);
	memcpy(h1 + 0x180, "/usr/lib/libhdr1.dylib", sizeof("/usr/lib/libhdr1.dylib"));
	rz_write_le32(h1 + 0x200, MH_MAGIC_64);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "multi-header dyldcache buf");
	RzDyldCache *cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "multi-header dyldcache loaded");
	mu_assert_eq(cache->n_hdr, 2, "two headers parsed");
	mu_assert_eq(cache->n_maps, 1, "one valid map loaded");
	mu_assert_notnull(cache->maps_count, "maps_count allocated");
	mu_assert_eq(cache->maps_count[0], 0, "hdr 0 loaded 0 maps");
	mu_assert_eq(cache->maps_count[1], 1, "hdr 1 loaded 1 map");
	mu_assert_notnull(cache->bins, "bins populated from hdr 1");
	mu_assert_eq(rz_list_length(cache->bins), 1, "single valid bin image");
	mu_assert_null(cache->rebase_infos, "rebase_infos skipped when n_maps <= 1");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	// Also test Header 0 with non-zero mappingOffset + huge mappingCount exceeding buffer size
	rz_write_le32(raw + 0x10, 0x100);
	rz_write_le32(raw + 0x14, 0x20000000U);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "oob mappingCount dyldcache buf");
	cache = rz_dyldcache_new_buf(buf);
	mu_assert_notnull(cache, "oob mappingCount dyldcache loaded");
	mu_assert_eq(cache->n_maps, 1, "oob hdr 0 maps skipped without OOM");
	mu_assert_eq(cache->maps_count[0], 0, "hdr 0 oob maps count is 0");
	mu_assert_eq(cache->maps_count[1], 1, "hdr 1 valid maps count is 1");
	rz_dyldcache_free(cache);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_walk_exports_bounds_and_dag(void) {
	// Case 1: export_size = UT32_MAX exceeding file size (must not attempt 4 GiB calloc)
	ut8 raw_oom[0x200];
	init_minimal_mach0_64(raw_oom, sizeof(raw_oom), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, 0x100, UT32_MAX);
	RzBuffer *buf = rz_buf_new_with_bytes(raw_oom, sizeof(raw_oom));
	mu_assert_notnull(buf, "export oob buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "export oob open");
	mu_assert_notnull(bf->o, "export oob obj");
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_true(!syms || rz_pvector_empty(syms), "export oob yields no symbols");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 2: 64-node exponential DAG export trie (2^63 paths without cycles)
	enum { DAG_NODES = 64 };
	ut32 node_off[DAG_NODES];
	ut8 trie[1024];
	memset(trie, 0, sizeof(trie));
	// Compute fixed 10-byte slots for nodes 0..62 (2-byte ULEB128 offsets via padding / exact pass)
	// First pass: place node 63 (leaf) at offset 0? No, root MUST be at offset 0!
	// Place each internal node i (0..62) at offset i * 10, leaf 63 at 63 * 10 = 630.
	// Every target offset is in [10..630]; encode exact ULEB128 for each edge.
	for (ut32 i = 0; i < DAG_NODES; i++) {
		node_off[i] = i * 10;
	}
	for (ut32 i = 0; i < DAG_NODES - 1; i++) {
		ut8 *p = trie + node_off[i];
		*p++ = 0; // terminal len = 0
		*p++ = 2; // child_count = 2
		*p++ = 'a';
		*p++ = '\0';
		p += write_uleb128(p, node_off[i + 1]);
		*p++ = 'b';
		*p++ = '\0';
		p += write_uleb128(p, node_off[i + 1]);
	}
	// Leaf node 63: terminal symbol (len=2, flags=0, offset=0x10), child_count=0
	ut8 *leaf = trie + node_off[DAG_NODES - 1];
	leaf[0] = 2;
	leaf[1] = 0;
	leaf[2] = 0x10;
	leaf[3] = 0;
	const ut32 trie_size = node_off[DAG_NODES - 1] + 4;

	ut8 raw_dag[0x400];
	const ut32 export_off = 0x100;
	init_minimal_mach0_64(raw_dag, sizeof(raw_dag), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, export_off, trie_size);
	memcpy(raw_dag + export_off, trie, trie_size);

	buf = rz_buf_new_with_bytes(raw_dag, sizeof(raw_dag));
	mu_assert_notnull(buf, "export dag buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "export dag open");
	mu_assert_notnull(bf->o, "export dag obj");
	syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_true(!syms || rz_pvector_len(syms) <= 2, "export dag aborted cleanly without hang");
	rz_bin_free(bin);
	rz_buf_free(buf);

	// Case 3: valid export trie with two symbols still parses cleanly
	const ut8 valid_trie[] = {
		// offset 0 (root): len=0, child_count=2, "_foo\0"->14, "_bar\0"->18
		0x00,
		0x02,
		'_',
		'f',
		'o',
		'o',
		0x00,
		14,
		'_',
		'b',
		'a',
		'r',
		0x00,
		18,
		// offset 14: terminal len=2, flags=0, off=0x20, child_count=0
		0x02,
		0x00,
		0x20,
		0x00,
		// offset 18: terminal len=2, flags=0, off=0x40, child_count=0
		0x02,
		0x00,
		0x40,
		0x00,
	};
	ut8 raw_valid[0x200];
	init_minimal_mach0_64(raw_valid, sizeof(raw_valid), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		0, 0, export_off, sizeof(valid_trie));
	memcpy(raw_valid + export_off, valid_trie, sizeof(valid_trie));

	buf = rz_buf_new_with_bytes(raw_valid, sizeof(raw_valid));
	mu_assert_notnull(buf, "valid export buf");
	bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "mach0";
	bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "valid export open");
	mu_assert_notnull(bf->o, "valid export obj");
	syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "valid export syms");
	mu_assert_eq(rz_pvector_len(syms), 2, "valid export count");
	rz_bin_free(bin);
	rz_buf_free(buf);

	mu_end;
}

bool test_mach0_relocs_far_apart(void) {
	// two binds 4 GiB apart: comparing them through an int difference made them equal
	ut8 raw[0x200];
	const ut32 bind_off = 0x100;
	ut8 ops[32];
	size_t n = 0;
	ops[n++] = BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB | 0;
	ops[n++] = 0x00;
	ops[n++] = BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM;
	ops[n++] = '_';
	ops[n++] = 'a';
	ops[n++] = 0x00;
	ops[n++] = BIND_OPCODE_DO_BIND; // at 0x100000000, then seg_off += 8
	ops[n++] = BIND_OPCODE_ADD_ADDR_ULEB;
	n += write_uleb128(ops + n, 0x100000000ULL - 8);
	ops[n++] = BIND_OPCODE_DO_BIND; // at 0x200000000
	ops[n++] = BIND_OPCODE_DONE;

	init_minimal_mach0_64(raw, sizeof(raw), CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL,
		bind_off, (ut32)n, 0, 0);
	rz_write_le64(raw + 0x20 + 0x20, 0x200000000ULL + 0x1000); // __TEXT vmsize
	memcpy(raw + bind_off, ops, n);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "far apart relocs buf");
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, true);
	opt.filename = "mach0";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "far apart relocs open");
	mu_assert_notnull(bf->o, "far apart relocs obj");
	RzBinRelocStorage *relocs = rz_bin_object_patch_relocs(bf, bf->o);
	mu_assert_notnull(relocs, "far apart relocs");
	mu_assert_eq(relocs->relocs_count, 2, "both relocs are kept");
	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

bool test_xnu_kernelcache_detection_bad_cmdsize(void) {
	// ncmds = UT32_MAX with a zero cmdsize used to read the same command UT32_MAX times
	ut8 raw[0x100] = { 0 };
	rz_write_le32(raw + 0x00, MH_MAGIC_64);
	rz_write_le32(raw + 0x04, CPU_TYPE_ARM64);
	rz_write_le32(raw + 0x0c, MH_EXECUTE);
	rz_write_le32(raw + 0x10, UT32_MAX); // ncmds
	rz_write_le32(raw + 0x18, MH_PIE); // flags
	rz_write_le32(raw + 0x20, LC_UNIXTHREAD);
	rz_write_le32(raw + 0x24, 0); // cmdsize

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "kernelcache detection buf");
	mu_assert_false(rz_xnu_kernelcache_buf_is_kernelcache(buf), "not a kernelcache");
	rz_buf_free(buf);
	mu_end;
}

static void init_synthetic_sep64_image(ut8 *raw, size_t total_size, ut64 n_apps, ut64 init_off) {
	memset(raw, 0, total_size);
	rz_write_le32(raw + 1 * 4, 0x10003fe2U); // adr
	rz_write_le32(raw + 2 * 4, 0xd518c002U); // msr vbar_el1
	rz_write_le32(raw + 512 * 4, 0x14000000U); // exception vector start
	rz_write_le32(raw + 1023 * 4, 0x14000000U); // exception vector end
	rz_write_le32(raw + 1028 * 4, 0x326e6f69U); // "ion2"
	rz_write_le64(raw + 1029 * 4, 0x10f8ULL); // hdr_offset (read as le32 by check_buffer and le64 by ctx_new)

	// RSepHdr64 at 0x10f8:
	//   +0x00 kernel_uuid[16]
	//   +0x10 unknown0, +0x18 kernel_base_paddr, +0x20 kernel_max_paddr
	//   +0x28 app_images_base_paddr, +0x30 app_images_max_paddr, +0x38 paddr_max (offset 56)
	//   +0x58 init_base_paddr
	//   +0x90 init_name[16], +0xa0 init_uuid[16], +0xb0 unknown10, +0xb8 unknown11, +0xc0 n_apps
	const size_t h = 0x10f8;
	rz_write_le64(raw + h + 0x18, 0x1000ULL); // kernel_base_paddr
	rz_write_le64(raw + h + 0x38, (ut64)total_size); // paddr_max == file size
	rz_write_le64(raw + h + 0x58, init_off); // init_base_paddr
	memcpy(raw + h + 0x90, "INITNAME1234    ", 16); // 12 non-NUL chars
	rz_write_le64(raw + h + 0xc0, n_apps);
}

bool test_sep64_malformed_bounds(void) {
	ut8 raw[0x2000];
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	bin->use_xtr = true;
	RzBinXtrPlugin *xtr = ht_sp_find(bin->binxtrs, "xtr.sep64", NULL);
	mu_assert_notnull(xtr, "xtr.sep64 plugin registered");
	RzBinFile cur = { 0 };
	bin->cur = &cur;

	// Case 1: huge n_apps must be rejected before allocation inside xtr.sep64
	init_synthetic_sep64_image(raw, sizeof(raw), 0x10000000ULL, 0x1400);
	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 huge n_apps buf");
	mu_assert_true(xtr->check_buffer(buf), "sep64 check_buffer matches case 1");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 0), "huge n_apps rejected by sep64");
	mu_assert_null(cur.xtr_obj, "xtr_obj stays NULL on huge n_apps");
	rz_buf_free(buf);

	// Case 2: negative idx and slice offset within 1024 bytes of EOF must return NULL cleanly
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1fc0);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 near-eof buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, -1), "negative idx rejected");
	mu_assert_notnull(cur.xtr_obj, "valid header parsed before slice checks");
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "slice offset within 1024B of EOF returns NULL without abort");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 3: overflowing LC_SEGMENT_64 fileoff+filesize rejected directly in init slice (idx 2)
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 16, 1); // ncmds
	rz_write_le32(raw + 0x1400 + 20, 72); // sizeofcmds
	rz_write_le32(raw + 0x1420, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1420 + 4, 72); // cmdsize
	memcpy(raw + 0x1420 + 8, "__DATA__DATA__DA", 16); // non-NUL-terminated 16-byte segname
	rz_write_le64(raw + 0x1420 + 40, UT64_MAX - 8); // fileoff
	rz_write_le64(raw + 0x1420 + 48, 0x100); // filesize -> overflows
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 overflow seg buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "overflowing LC_SEGMENT_64 rejected");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 4: truncated & misaligned cmdsize (< sizeof(segment_command_64)) rejected without OOB/UB
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 16, 2);
	rz_write_le32(raw + 0x1400 + 20, 25);
	rz_write_le32(raw + 0x1420, 0x99); // unknown cmd with misaligned size 9
	rz_write_le32(raw + 0x1420 + 4, 9);
	rz_write_le32(raw + 0x1429, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1429 + 4, 16); // truncated segment_command_64
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 short cmd buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "misaligned/truncated LC_SEGMENT_64 rejected");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 5: unbounded info->total_size (> whole_size) rejected before calloc() DoS
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 16, 2);
	rz_write_le32(raw + 0x1400 + 20, 144);
	rz_write_le32(raw + 0x1420, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1420 + 4, 72);
	memcpy(raw + 0x1420 + 8, "__TEXT\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1420 + 40, 0);
	rz_write_le64(raw + 0x1420 + 48, 0x100);
	rz_write_le32(raw + 0x1468, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1468 + 4, 72);
	memcpy(raw + 0x1468 + 8, "__DATA\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1468 + 40, 0x40000000ULL);
	rz_write_le64(raw + 0x1468 + 48, 0x10);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 huge total_size buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "huge total_size rejected without allocation");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 6: valid init slice extracts cleanly and get_proper_name() stops at 12 non-space chars
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	memcpy(raw + 0x10f8 + 0x90, "INITNAME12345678", 16); // non-space byte 12
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 4, CPU_TYPE_ARM64);
	rz_write_le32(raw + 0x1400 + 16, 2);
	rz_write_le32(raw + 0x1400 + 20, 144);
	rz_write_le32(raw + 0x1420, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1420 + 4, 72);
	memcpy(raw + 0x1420 + 8, "__TEXT\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1420 + 40, 0);
	rz_write_le64(raw + 0x1420 + 48, 0x100);
	rz_write_le32(raw + 0x1468, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1468 + 4, 72);
	memcpy(raw + 0x1468 + 8, "__DATA\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1468 + 40, 0x100);
	rz_write_le64(raw + 0x1468 + 48, 0x40);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 valid init buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	RzBinXtrData *xtr_data = xtr->extract_from_buffer(bin, buf, 2);
	mu_assert_notnull(xtr_data, "valid init slice extracted");
	mu_assert_eq(xtr_data->size, 0x140, "extracted init slice size");
	mu_assert_notnull(xtr_data->metadata, "extracted metadata");
	mu_assert_streq(xtr_data->metadata->libname, "INITNAME1234", "get_proper_name capped to 12 chars");
	rz_bin_xtrdata_free(xtr_data);
	// oneshotall_buffer returns boot slice and stops cleanly when kernel slice (idx 1) is invalid
	RzList *all = xtr->extractall_from_buffer(bin, buf);
	mu_assert_notnull(all, "extractall_from_buffer succeeds on valid image");
	mu_assert_eq(rz_list_length(all), 1, "extractall_from_buffer returns boot slice and stops cleanly on invalid kernel");
	rz_list_free(all);
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 7: idx == 0 kernel_base_paddr > whole_size, max_size < hdr_size, and cmdsize < sizeof(load_command)
	init_synthetic_sep64_image(raw, sizeof(raw), 1, sizeof(raw) - 8);
	rz_write_le64(raw + 0x10f8 + 0x18, (ut64)sizeof(raw) + 0x100); // kernel_base_paddr > whole_size
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 bad boot/hdr_size buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 0), "idx 0 out-of-bounds kernel_base_paddr rejected");
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 1), "idx 1 out-of-bounds kernel_base_paddr rejected");
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "idx 2 max_size < mach_header_64 rejected");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 8: cmdsize < sizeof(struct load_command) rejected
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 16, 1);
	rz_write_le32(raw + 0x1400 + 20, 16);
	rz_write_le32(raw + 0x1420, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1420 + 4, 4); // < sizeof(struct load_command)
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 tiny cmdsize buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 2), "cmdsize < sizeof(load_command) rejected");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 9: app slice (idx 3) exercises extract_slice() total_size and phys_data bounds guards
	init_synthetic_sep64_image(raw, sizeof(raw), 1, 0x1400);
	// RSepApp64 starts at 0x10f8 + sizeof(RSepHdr64) = 0x10f8 + 0xc8 = 0x11c0:
	//   +0x00 phys_text, +0x08 size_text, +0x10 phys_data, +0x18 size_data, ..., +0x50 app_name[16]
	const size_t app0 = 0x10f8 + 0xc8;
	rz_write_le64(raw + app0 + 0x00, 0x1400ULL); // phys_text
	rz_write_le64(raw + app0 + 0x10, (ut64)sizeof(raw) - 0x10); // phys_data out of bounds for 0x40 __DATA
	memcpy(raw + app0 + 0x50, "APP0NAME        ", 16);
	rz_write_le32(raw + 0x1400, MH_MAGIC_64);
	rz_write_le32(raw + 0x1400 + 4, CPU_TYPE_ARM64);
	rz_write_le32(raw + 0x1400 + 16, 2);
	rz_write_le32(raw + 0x1400 + 20, 144);
	rz_write_le32(raw + 0x1420, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1420 + 4, 72);
	memcpy(raw + 0x1420 + 8, "__TEXT\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1420 + 40, 0);
	rz_write_le64(raw + 0x1420 + 48, 0x100);
	rz_write_le32(raw + 0x1468, LC_SEGMENT_64);
	rz_write_le32(raw + 0x1468 + 4, 72);
	memcpy(raw + 0x1468 + 8, "__DATA\0\0\0\0\0\0\0\0\0\0", 16);
	rz_write_le64(raw + 0x1468 + 40, 0x100);
	rz_write_le64(raw + 0x1468 + 48, 0x40);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 app0 bad phys_data buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 3), "app slice out-of-bounds phys_data rejected in extract_slice");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	// Case 10: app slice (idx 3) with total_size > whole_size rejected directly in extract_slice()
	rz_write_le64(raw + app0 + 0x10, 0x1500ULL);
	rz_write_le64(raw + 0x1468 + 40, 0x40000000ULL); // total_size > whole_size
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "sep64 app0 huge total_size buf");
	cur.buf = buf;
	cur.xtr_obj = NULL;
	mu_assert_null(xtr->extract_from_buffer(bin, buf, 3), "app slice huge total_size rejected in extract_slice");
	xtr->destroy(bin);
	cur.xtr_obj = NULL;
	rz_buf_free(buf);

	bin->cur = NULL;
	rz_bin_free(bin);
	mu_end;
}

bool all_tests() {
	srand(time(0));
#if !RZ_SYS_ENDIAN
	mu_run_test(test_dyld_chained_ptr_arm64e_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_bind_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_bind_read);
	mu_run_test(test_dyld_chained_ptr_64_rebase_read);
	mu_run_test(test_dyld_chained_ptr_64_bind_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_cache_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_cache_auth_rebase_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_bind24_read);
	mu_run_test(test_dyld_chained_ptr_arm64e_auth_bind24_read);
	mu_run_test(test_dyld_chained_ptr_32_rebase_read);
	mu_run_test(test_dyld_chained_ptr_32_bind_read);
	mu_run_test(test_dyld_chained_import_read);
	mu_run_test(test_dyld_chained_import_addend_read);
	mu_run_test(test_dyld_chained_import_addend64_read);
#endif
	mu_run_test(test_dyldcache_slide_info_bounds);
	mu_run_test(test_dyldcache_rebase_v1_v2_v3_bounds);
	mu_run_test(test_mach0_threaded_apply_before_set_segment);
	mu_run_test(test_mach0_bind_uleb_times_wraparound);
	mu_run_test(test_dyldcache_multi_header_maps_bounds);
	mu_run_test(test_mach0_walk_exports_bounds_and_dag);
	mu_run_test(test_mach0_relocs_far_apart);
	mu_run_test(test_xnu_kernelcache_detection_bad_cmdsize);
	mu_run_test(test_sep64_malformed_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
