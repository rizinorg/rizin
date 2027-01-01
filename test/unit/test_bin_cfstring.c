// SPDX-FileCopyrightText: 2026 Andriy Brukhovetskyy <abrukhovetskyy@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include <rz_util.h>
#include "minunit.h"

#define TEST_VADDR_BASE    0x10000
#define TEST_CFSTR_CONST   0x07c0
#define TEST_CFSTR_UTF16   (0x07c0 | 0x0010)
#define TEST_CFSTR_MAX_LEN 4096

typedef struct {
	RzBinFile bf;
	RzBinObject obj;
	RzBinInfo info;
	ut8 data[0x600];
} CfstrCtx;

static void write_cfstr_entry(ut8 *dst, int bits, bool be, ut64 flags, ut64 cstr_vaddr, ut64 str_len) {
	if (bits == 64) {
		rz_write_ble64(dst, 0, be);
		rz_write_ble64(dst + 8, flags, be);
		rz_write_ble64(dst + 16, cstr_vaddr, be);
		rz_write_ble64(dst + 24, str_len, be);
	} else {
		rz_write_ble32(dst, 0, be);
		rz_write_ble32(dst + 4, (ut32)flags, be);
		rz_write_ble32(dst + 8, (ut32)cstr_vaddr, be);
		rz_write_ble32(dst + 12, (ut32)str_len, be);
	}
}

static void add_section(RzBinObject *obj, const char *name, ut64 paddr, ut64 size, bool is_data) {
	RzBinSection *sec = rz_bin_section_new(name);
	sec->paddr = paddr;
	sec->size = size;
	sec->vaddr = TEST_VADDR_BASE + paddr;
	sec->vsize = size;
	sec->is_data = is_data;
	sec->has_strings = is_data;
	rz_pvector_push(obj->sections, sec);
}

static void add_map(RzBinObject *obj, ut64 paddr, ut64 psize, ut64 vaddr, ut64 vsize) {
	RzBinMap *m = RZ_NEW0(RzBinMap);
	m->paddr = paddr;
	m->psize = psize;
	m->vaddr = vaddr;
	m->vsize = vsize;
	rz_pvector_push(obj->maps, m);
}

static void cfstr_ctx_init(CfstrCtx *ctx, size_t buf_size, int reported_size, bool has_info, int bits, bool be) {
	ctx->obj.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	ctx->obj.maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (has_info) {
		ctx->info.bits = bits;
		ctx->info.big_endian = be;
		ctx->obj.info = &ctx->info;
	}
	ctx->bf.o = &ctx->obj;
	ctx->bf.buf = rz_buf_new_with_bytes(ctx->data, buf_size);
	ctx->bf.size = reported_size;
}

static void cfstr_ctx_fini(CfstrCtx *ctx) {
	rz_buf_free(ctx->bf.buf);
	rz_pvector_free(ctx->obj.sections);
	rz_pvector_free(ctx->obj.maps);
}

static const RzBinString *find_string_at(const RzPVector /*<RzBinString *>*/ *strings, ut64 vaddr) {
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *bs = *it;
		if (bs->vaddr == vaddr) {
			return bs;
		}
	}
	return NULL;
}

static RzPVector /*<RzBinString *>*/ *run_scan(RzBinFile *bf) {
	RzBinStringSearchOpt opt;
	rz_bin_string_search_opt_init(&opt);
	opt.max_threads = 1;
	opt.min_length = 4;
	return rz_bin_file_strings(bf, &opt);
}

bool test_cfstring_le64_and_guards(void) {
	CfstrCtx ctx = { 0 };
	const size_t file_size = 0x400;

	// Offset 0x000: scanned __cstring data section (hits strings_db)
	memcpy(ctx.data + 0x000, "FromDB\0", 7);

	// Offset 0x040: inline UTF-8 (outside data section, so not in strings_db)
	memcpy(ctx.data + 0x040, "InlineU8", 8);

	// Offset 0x060: inline UTF-16LE "Cafe"
	const ut8 utf16le[] = { 'C', 0, 'a', 0, 'f', 0, 'e', 0 };
	memcpy(ctx.data + 0x060, utf16le, sizeof(utf16le));

	// Offset 0x080: NUL-leading string -> RZ_STR_ISEMPTY(decoded)
	memcpy(ctx.data + 0x080, "\0\0\0\0\0", 5);

	// Offset 0x090: NUL-leading UTF-16LE string -> RZ_STR_ISEMPTY(decoded)
	memset(ctx.data + 0x090, 0, 8);

	// Offset 0x3fc: near end of file_size (4 bytes remaining) for truncation checks
	memcpy(ctx.data + 0x3fc, "ABCD", 4);

	// Offset 0x100: __cfstring table (15 entries * 32 bytes = 0x1e0, ends at 0x2e0)
	ut64 tbl = 0x100;
	ut8 *p = ctx.data + tbl;
	write_cfstr_entry(p + 0 * 32, 64, false, TEST_CFSTR_CONST, 0, 6); // cstr_vaddr == 0
	write_cfstr_entry(p + 1 * 32, 64, false, TEST_CFSTR_CONST, UT64_MAX, 6); // cstr_vaddr == UT64_MAX
	write_cfstr_entry(p + 2 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x000, 6); // strings_db hit
	write_cfstr_entry(p + 3 * 32, 64, false, 0x0000, TEST_VADDR_BASE + 0x040, 8); // invalid flags
	write_cfstr_entry(p + 4 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 0); // str_len == 0
	write_cfstr_entry(p + 5 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 3); // str_len < min_length
	write_cfstr_entry(p + 6 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, TEST_CFSTR_MAX_LEN + 1); // str_len > max
	write_cfstr_entry(p + 7 * 32, 64, false, TEST_CFSTR_CONST, 0xdead0000, 4); // unmapped -> cstr_paddr == UT64_MAX
	write_cfstr_entry(p + 8 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + file_size, 4); // cstr_paddr >= bf->size
	write_cfstr_entry(p + 9 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x3fc, 8); // truncated UTF-8
	write_cfstr_entry(p + 10 * 32, 64, false, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x3fc, 4); // truncated UTF-16
	write_cfstr_entry(p + 11 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x080, 4); // NUL-leading UTF-8
	write_cfstr_entry(p + 12 * 32, 64, false, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x090, 4); // NUL-leading UTF-16
	write_cfstr_entry(p + 13 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8); // valid inline UTF-8
	write_cfstr_entry(p + 14 * 32, 64, false, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x060, 4); // valid inline UTF-16LE

	cfstr_ctx_init(&ctx, file_size, (int)file_size, true, 64, false);
	// Map extends slightly beyond file_size so entry 8 resolves to paddr == file_size
	add_map(&ctx.obj, 0, file_size + 0x20, TEST_VADDR_BASE, file_size + 0x20);
	add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x20, true);
	add_section(&ctx.obj, "__DATA.__cfstring", tbl, 15 * 32, false);
	// Undersized __cfstring section (< 32 bytes for 64-bit)
	add_section(&ctx.obj, "__DATA.__cfstring_tiny", 0x300, 16, false);

	RzPVector *strings = run_scan(&ctx.bf);
	mu_assert_notnull(strings, "strings vector");

	const RzBinString *s_db = find_string_at(strings, TEST_VADDR_BASE + tbl + 2 * 32);
	mu_assert_notnull(s_db, "strings_db hit entry");
	mu_assert_streq(s_db->string, "cstr.FromDB", "strings_db hit text");
	mu_assert_eq(s_db->paddr, tbl + 2 * 32, "strings_db hit paddr");

	const RzBinString *s_u8 = find_string_at(strings, TEST_VADDR_BASE + tbl + 13 * 32);
	mu_assert_notnull(s_u8, "inline UTF-8 entry");
	mu_assert_streq(s_u8->string, "cstr.InlineU8", "inline UTF-8 text");
	mu_assert_eq(s_u8->type, RZ_STRING_ENC_UTF8, "inline UTF-8 type");
	mu_assert_eq(s_u8->length, 8, "inline UTF-8 length");
	mu_assert_eq(s_u8->size, 8, "inline UTF-8 size");

	const RzBinString *s_u16 = find_string_at(strings, TEST_VADDR_BASE + tbl + 14 * 32);
	mu_assert_notnull(s_u16, "inline UTF-16LE entry");
	mu_assert_streq(s_u16->string, "cstr.Cafe", "inline UTF-16LE text");
	mu_assert_eq(s_u16->type, RZ_STRING_ENC_UTF16LE, "inline UTF-16LE type");
	mu_assert_eq(s_u16->length, 4, "inline UTF-16LE length");
	mu_assert_eq(s_u16->size, 8, "inline UTF-16LE size");

	// Guarded entries must not be emitted
	const size_t skipped[] = { 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(skipped); i++) {
		mu_assert_null(find_string_at(strings, TEST_VADDR_BASE + tbl + skipped[i] * 32), "skipped entry absent");
	}
	// 1 scanned __cstring + 3 valid __cfstring entries
	mu_assert_eq(rz_pvector_len(strings), 4, "total string count");

	rz_pvector_free(strings);
	cfstr_ctx_fini(&ctx);
	mu_end;
}

bool test_cfstring_be64_utf16(void) {
	CfstrCtx ctx = { 0 };
	const size_t file_size = 0x200;

	// Inline UTF-16BE "Hola!"
	const ut8 utf16be[] = { 0, 'H', 0, 'o', 0, 'l', 0, 'a', 0, '!' };
	memcpy(ctx.data + 0x040, utf16be, sizeof(utf16be));

	const ut64 tbl = 0x100;
	write_cfstr_entry(ctx.data + tbl, 64, true, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x040, 5);

	cfstr_ctx_init(&ctx, file_size, (int)file_size, true, 64, true);
	add_map(&ctx.obj, 0, file_size, TEST_VADDR_BASE, file_size);
	add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
	add_section(&ctx.obj, "__DATA.__cfstring", tbl, 32, false);

	RzPVector *strings = run_scan(&ctx.bf);
	mu_assert_notnull(strings, "strings vector");

	const RzBinString *s = find_string_at(strings, TEST_VADDR_BASE + tbl);
	mu_assert_notnull(s, "UTF-16BE entry");
	mu_assert_streq(s->string, "cstr.Hola!", "UTF-16BE text");
	mu_assert_eq(s->type, RZ_STRING_ENC_UTF16BE, "UTF-16BE type");
	mu_assert_eq(s->length, 5, "UTF-16BE length");
	mu_assert_eq(s->size, 10, "UTF-16BE size");

	rz_pvector_free(strings);
	cfstr_ctx_fini(&ctx);
	mu_end;
}

bool test_cfstring_no_info_default_32le(void) {
	CfstrCtx ctx = { 0 };
	const size_t file_size = 0x200;

	memcpy(ctx.data + 0x040, "Def32", 5);
	const ut8 utf16le[] = { 'W', 0, 'i', 0, 'd', 0, 'e', 0 };
	memcpy(ctx.data + 0x060, utf16le, sizeof(utf16le));

	const ut64 tbl = 0x100;
	write_cfstr_entry(ctx.data + tbl, 32, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 5);
	write_cfstr_entry(ctx.data + tbl + 16, 32, false, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x060, 4);

	cfstr_ctx_init(&ctx, file_size, (int)file_size, false, 0, false);
	add_map(&ctx.obj, 0, file_size, TEST_VADDR_BASE, file_size);
	add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
	add_section(&ctx.obj, "__DATA.__cfstring", tbl, 32, false);

	RzPVector *strings = run_scan(&ctx.bf);
	mu_assert_notnull(strings, "strings vector");

	const RzBinString *s_u8 = find_string_at(strings, TEST_VADDR_BASE + tbl);
	mu_assert_notnull(s_u8, "32-bit default UTF-8 entry");
	mu_assert_streq(s_u8->string, "cstr.Def32", "32-bit default UTF-8 text");
	mu_assert_eq(s_u8->type, RZ_STRING_ENC_UTF8, "32-bit default UTF-8 type");

	const RzBinString *s_u16 = find_string_at(strings, TEST_VADDR_BASE + tbl + 16);
	mu_assert_notnull(s_u16, "32-bit default UTF-16LE entry");
	mu_assert_streq(s_u16->string, "cstr.Wide", "32-bit default UTF-16LE text");
	mu_assert_eq(s_u16->type, RZ_STRING_ENC_UTF16LE, "32-bit default UTF-16LE type");

	rz_pvector_free(strings);
	cfstr_ctx_fini(&ctx);
	mu_end;
}

bool test_cfstring_short_read(void) {
	CfstrCtx ctx = { 0 };
	const size_t actual_size = 0x124;
	const int reported_size = 0x200;

	// Entry at 0x100 points to 0x120 (only 4 bytes present in actual buffer) requesting 8 bytes
	memcpy(ctx.data + 0x120, "PART", 4);
	write_cfstr_entry(ctx.data + 0x100, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x120, 8);

	cfstr_ctx_init(&ctx, actual_size, reported_size, true, 64, false);
	add_map(&ctx.obj, 0, (ut64)reported_size, TEST_VADDR_BASE, (ut64)reported_size);
	add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
	add_section(&ctx.obj, "__DATA.__cfstring", 0x100, 32, false);
	// Second __cfstring section starts at 0x118 (< reported_size), size 32, only 12 bytes readable (< cfstr_size)
	add_section(&ctx.obj, "__DATA.__cfstring_short", 0x118, 32, false);
	// Third __cfstring section starts past actual buffer size (sec_buf_off >= limit)
	add_section(&ctx.obj, "__DATA.__cfstring_past", 0x140, 32, false);

	RzPVector *strings = run_scan(&ctx.bf);
	mu_assert_notnull(strings, "strings vector");
	mu_assert_eq(rz_pvector_len(strings), 0, "short-read entries ignored");

	rz_pvector_free(strings);
	cfstr_ctx_fini(&ctx);
	mu_end;
}

bool test_cfstring_baddr_shift_and_size_clamp(void) {
	CfstrCtx ctx = { 0 };
	const size_t file_size = 0x200;

	memcpy(ctx.data + 0x040, "Shifted8", 8);
	const ut8 utf16le[] = { 'S', 0, 'h', 0, 'i', 0, 'f', 0, 't', 0 };
	memcpy(ctx.data + 0x060, utf16le, sizeof(utf16le));

	const ut64 tbl = 0x100;
	write_cfstr_entry(ctx.data + tbl, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8);
	write_cfstr_entry(ctx.data + tbl + 32, 64, false, TEST_CFSTR_UTF16, TEST_VADDR_BASE + 0x060, 5);

	cfstr_ctx_init(&ctx, file_size, (int)file_size, true, 64, false);
	ctx.obj.baddr_shift = 0x10000000;
	add_map(&ctx.obj, 0, file_size, TEST_VADDR_BASE, file_size);
	add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
	// Intentionally oversized section->size to verify allocation clamping against remaining buffer
	add_section(&ctx.obj, "__DATA.__cfstring", tbl, 0x7fffffff, false);

	RzBinStringSearchOpt opt;
	rz_bin_string_search_opt_init(&opt);
	opt.max_threads = 1;
	opt.min_length = 4;
	opt.max_region_size = 0;
	RzPVector *strings = rz_bin_file_strings(&ctx.bf, &opt);
	mu_assert_notnull(strings, "strings vector with baddr_shift");

	const RzBinString *s_u8 = find_string_at(strings, TEST_VADDR_BASE + tbl);
	mu_assert_notnull(s_u8, "shifted inline UTF-8 entry");
	mu_assert_streq(s_u8->string, "cstr.Shifted8", "shifted inline UTF-8 text");
	mu_assert_eq(s_u8->paddr, tbl, "shifted inline UTF-8 paddr");

	const RzBinString *s_u16 = find_string_at(strings, TEST_VADDR_BASE + tbl + 32);
	mu_assert_notnull(s_u16, "shifted inline UTF-16LE entry");
	mu_assert_streq(s_u16->string, "cstr.Shift", "shifted inline UTF-16LE text");
	mu_assert_eq(s_u16->paddr, tbl + 32, "shifted inline UTF-16LE paddr");

	rz_pvector_free(strings);
	cfstr_ctx_fini(&ctx);
	mu_end;
}

bool test_cfstring_map_and_loadaddr_guards(void) {
	// 1) NULL o->maps must cleanly skip inline CFString lookups
	{
		CfstrCtx ctx = { 0 };
		const size_t file_size = 0x200;
		memcpy(ctx.data + 0x040, "NoMapStr", 8);
		write_cfstr_entry(ctx.data + 0x100, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8);

		cfstr_ctx_init(&ctx, file_size, (int)file_size, true, 64, false);
		rz_pvector_free(ctx.obj.maps);
		ctx.obj.maps = NULL;
		add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
		add_section(&ctx.obj, "__DATA.__cfstring", 0x100, 32, false);

		RzPVector *strings = run_scan(&ctx.bf);
		mu_assert_notnull(strings, "strings vector with NULL maps");
		mu_assert_eq(rz_pvector_len(strings), 0, "NULL maps skips inline entries");

		rz_pvector_free(strings);
		cfstr_ctx_fini(&ctx);
	}

	// 2) BSS map (delta >= psize), map paddr overflow, and loadaddr bounds
	{
		CfstrCtx ctx = { 0 };
		const size_t file_size = 0x200;
		const ut64 loadaddr = 0x20;

		// Buffer offset 0x040 corresponds to file paddr 0x060 (0x040 + loadaddr)
		memcpy(ctx.data + 0x040, "LoadAddr", 8);

		// Table at buffer offset 0x100 (file paddr 0x120)
		const ut64 tbl_buf = 0x100;
		const ut64 tbl_paddr = tbl_buf + loadaddr;
		ut8 *p = ctx.data + tbl_buf;
		// Entry 0: delta >= map->psize (BSS region at TEST_VADDR_BASE + 0x300)
		write_cfstr_entry(p + 0 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x300, 8);
		// Entry 1: map->paddr + delta overflows UT64_MAX
		write_cfstr_entry(p + 1 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x510, 8);
		// Entry 2: resolved paddr (0x10) < loadaddr (0x20)
		write_cfstr_entry(p + 2 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x710, 8);
		// Entry 3: valid entry with loadaddr subtraction (paddr 0x60 -> buf off 0x40)
		write_cfstr_entry(p + 3 * 32, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x060, 8);

		cfstr_ctx_init(&ctx, file_size, (int)file_size, true, 64, false);
		ctx.obj.opts.loadaddr = loadaddr;
		// Main map: paddr 0x20..0x220 -> vaddr TEST_VADDR_BASE+0x20..+0x220
		add_map(&ctx.obj, loadaddr, file_size, TEST_VADDR_BASE + loadaddr, file_size);
		// BSS map: psize 0x10, vsize 0x100 -> delta 0x80 >= psize
		add_map(&ctx.obj, loadaddr, 0x10, TEST_VADDR_BASE + 0x280, 0x100);
		// Overflowing paddr map: paddr UT64_MAX - 8, delta 0x10 -> overflows
		add_map(&ctx.obj, UT64_MAX - 8, 0x40, TEST_VADDR_BASE + 0x500, 0x40);
		// Below-loadaddr map: paddr 0x00, delta 0x10 -> paddr 0x10 < loadaddr 0x20
		add_map(&ctx.obj, 0, 0x40, TEST_VADDR_BASE + 0x700, 0x40);

		add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
		// Section with paddr < loadaddr must be skipped
		add_section(&ctx.obj, "__DATA.__cfstring_below_load", 0x10, 32, false);
		add_section(&ctx.obj, "__DATA.__cfstring", tbl_paddr, 4 * 32, false);

		RzPVector *strings = run_scan(&ctx.bf);
		mu_assert_notnull(strings, "strings vector with loadaddr");

		mu_assert_null(find_string_at(strings, TEST_VADDR_BASE + tbl_paddr + 0 * 32), "BSS entry skipped");
		mu_assert_null(find_string_at(strings, TEST_VADDR_BASE + tbl_paddr + 1 * 32), "overflow entry skipped");
		mu_assert_null(find_string_at(strings, TEST_VADDR_BASE + tbl_paddr + 2 * 32), "below-loadaddr entry skipped");

		const RzBinString *s = find_string_at(strings, TEST_VADDR_BASE + tbl_paddr + 3 * 32);
		mu_assert_notnull(s, "valid loadaddr entry");
		mu_assert_streq(s->string, "cstr.LoadAddr", "valid loadaddr text");
		mu_assert_eq(s->paddr, tbl_buf + 3 * 32, "valid loadaddr paddr");

		rz_pvector_free(strings);
		cfstr_ctx_fini(&ctx);
	}
	mu_end;
}

typedef struct {
	const ut8 *data;
	ut64 reported_size;
	ut64 fail_at;
	ut64 fail_return;
	ut64 offset;
} ShortReadBufCtx;

static bool short_buf_init(RzBuffer *b, const void *user) {
	b->priv = (void *)user;
	return true;
}

static st64 short_buf_seek(RzBuffer *b, st64 addr, int whence) {
	ShortReadBufCtx *ctx = b->priv;
	ut64 sz = ctx->reported_size == UT64_MAX ? 0x200 : ctx->reported_size;
	ctx->offset = rz_seek_offset(ctx->offset, sz, addr, whence);
	return (st64)ctx->offset;
}

static ut64 short_buf_get_size(RzBuffer *b) {
	ShortReadBufCtx *ctx = b->priv;
	return ctx->reported_size;
}

static st64 short_buf_read(RzBuffer *b, ut8 *buf, ut64 len) {
	ShortReadBufCtx *ctx = b->priv;
	if (ctx->offset == ctx->fail_at) {
		ut64 n = RZ_MIN(len, ctx->fail_return);
		if (n) {
			memcpy(buf, ctx->data + ctx->offset, n);
			ctx->offset += n;
		}
		return (st64)n;
	}
	ut64 sz = ctx->reported_size == UT64_MAX ? 0x200 : ctx->reported_size;
	ut64 avail = ctx->offset < sz ? RZ_MIN(len, sz - ctx->offset) : 0;
	if (avail) {
		memcpy(buf, ctx->data + ctx->offset, avail);
		ctx->offset += avail;
	}
	return (st64)avail;
}

static const RzBufferMethods short_buf_methods = {
	.init = short_buf_init,
	.read = short_buf_read,
	.get_size = short_buf_get_size,
	.seek = short_buf_seek,
};

bool test_cfstring_buf_io_errors(void) {
	// 1) buf_size == UT64_MAX
	{
		CfstrCtx ctx = { 0 };
		write_cfstr_entry(ctx.data + 0x100, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8);
		cfstr_ctx_init(&ctx, 0x200, 0x200, true, 64, false);
		rz_buf_free(ctx.bf.buf);
		ShortReadBufCtx bctx = { .data = ctx.data, .reported_size = UT64_MAX, .fail_at = UT64_MAX };
		ctx.bf.buf = rz_buf_new_with_methods(&short_buf_methods, &bctx, RZ_BUFFER_CUSTOM);
		add_map(&ctx.obj, 0, 0x200, TEST_VADDR_BASE, 0x200);
		add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
		add_section(&ctx.obj, "__DATA.__cfstring", 0x100, 32, false);

		RzPVector *strings = run_scan(&ctx.bf);
		mu_assert_notnull(strings, "strings vector on UT64_MAX buf_size");
		mu_assert_eq(rz_pvector_len(strings), 0, "UT64_MAX buf_size skipped");

		rz_pvector_free(strings);
		cfstr_ctx_fini(&ctx);
	}

	// 2) Short read on __cfstring table (< cfstr_size)
	{
		CfstrCtx ctx = { 0 };
		write_cfstr_entry(ctx.data + 0x100, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8);
		cfstr_ctx_init(&ctx, 0x200, 0x200, true, 64, false);
		rz_buf_free(ctx.bf.buf);
		ShortReadBufCtx bctx = { .data = ctx.data, .reported_size = 0x200, .fail_at = 0x100, .fail_return = 4 };
		ctx.bf.buf = rz_buf_new_with_methods(&short_buf_methods, &bctx, RZ_BUFFER_CUSTOM);
		add_map(&ctx.obj, 0, 0x200, TEST_VADDR_BASE, 0x200);
		add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
		add_section(&ctx.obj, "__DATA.__cfstring", 0x100, 32, false);

		RzPVector *strings = run_scan(&ctx.bf);
		mu_assert_notnull(strings, "strings vector on table short read");
		mu_assert_eq(rz_pvector_len(strings), 0, "table short read skipped");

		rz_pvector_free(strings);
		cfstr_ctx_fini(&ctx);
	}

	// 3) Short read on inline string payload (< byte_len)
	{
		CfstrCtx ctx = { 0 };
		memcpy(ctx.data + 0x040, "Payload8", 8);
		write_cfstr_entry(ctx.data + 0x100, 64, false, TEST_CFSTR_CONST, TEST_VADDR_BASE + 0x040, 8);
		cfstr_ctx_init(&ctx, 0x200, 0x200, true, 64, false);
		rz_buf_free(ctx.bf.buf);
		ShortReadBufCtx bctx = { .data = ctx.data, .reported_size = 0x200, .fail_at = 0x040, .fail_return = 2 };
		ctx.bf.buf = rz_buf_new_with_methods(&short_buf_methods, &bctx, RZ_BUFFER_CUSTOM);
		add_map(&ctx.obj, 0, 0x200, TEST_VADDR_BASE, 0x200);
		add_section(&ctx.obj, "__TEXT.__cstring", 0x000, 0x10, true);
		add_section(&ctx.obj, "__DATA.__cfstring", 0x100, 32, false);

		RzPVector *strings = run_scan(&ctx.bf);
		mu_assert_notnull(strings, "strings vector on payload short read");
		mu_assert_eq(rz_pvector_len(strings), 0, "payload short read skipped");

		rz_pvector_free(strings);
		cfstr_ctx_fini(&ctx);
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_cfstring_le64_and_guards);
	mu_run_test(test_cfstring_be64_utf16);
	mu_run_test(test_cfstring_no_info_default_32le);
	mu_run_test(test_cfstring_short_read);
	mu_run_test(test_cfstring_baddr_shift_and_size_clamp);
	mu_run_test(test_cfstring_map_and_loadaddr_guards);
	mu_run_test(test_cfstring_buf_io_errors);
	return tests_passed != tests_run;
}

mu_main(all_tests)
