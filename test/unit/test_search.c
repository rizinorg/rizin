// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>
#include "minunit.h"

#define SLOW_BUF_SIZE  0x40000
#define PATTERN_PERIOD 0x1000
#define SLOW_N_HITS    (SLOW_BUF_SIZE / PATTERN_PERIOD)
// makes the search last about 640 ms, much longer than the cancel check interval
#define SLOW_READ_USEC_PER_KIB 2500

typedef struct {
	ut64 offset;
} SlowBufCtx;

static bool slow_buf_init(RzBuffer *b, const void *user) {
	b->priv = (void *)user;
	return true;
}

static bool slow_buf_seek(RzBuffer *b, ut64 addr, int whence, RZ_OUT RZ_NULLABLE ut64 *new_offset) {
	SlowBufCtx *ctx = b->priv;
	ut64 val = 0;
	if (!rz_seek_offset_u64(ctx->offset, SLOW_BUF_SIZE, addr, whence, &val)) {
		return false;
	}
	ctx->offset = val;
	if (new_offset) {
		*new_offset = val;
	}
	return true;
}

static ut64 slow_buf_get_size(RzBuffer *b) {
	return SLOW_BUF_SIZE;
}

static bool slow_buf_read(RzBuffer *b, ut8 *buf, ut64 len, RZ_OUT RZ_NULLABLE ut64 *nread) {
	SlowBufCtx *ctx = b->priv;
	ut64 size = ctx->offset < SLOW_BUF_SIZE ? RZ_MIN(len, SLOW_BUF_SIZE - ctx->offset) : 0;
	rz_sys_usleep(SLOW_READ_USEC_PER_KIB * (size / 1024));
	for (ut64 i = 0; i < size; i++) {
		buf[i] = (ctx->offset + i) % PATTERN_PERIOD ? 0 : 'R';
	}
	ctx->offset += size;
	if (nread) {
		*nread = size;
	}
	return true;
}

static const RzBufferMethods slow_buf_methods = {
	.init = slow_buf_init,
	.read = slow_buf_read,
	.get_size = slow_buf_get_size,
	.seek = slow_buf_seek,
};

static RzList /*<RzSearchHit *>*/ *slow_search(RzInterrupt *intr) {
	SlowBufCtx buf_ctx = { 0 };
	RzBuffer *buf = rz_buf_new_with_methods(&slow_buf_methods, &buf_ctx, RZ_BUFFER_CUSTOM);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchCollection *col = rz_search_collection_bytes();
	RzList *hits = NULL;
	if (buf && opt && col &&
		rz_search_opt_set_find_options(opt, rz_search_find_opt_new()) &&
		rz_search_opt_get_find_options(opt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_chunk_size(opt, 1) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_opt_set_interrupt(opt, intr) &&
		rz_search_collection_bytes_add(col, "R", (const ut8 *)"R", (const ut8 *)"\xff", 1)) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	return hits;
}

static bool test_search_not_interrupted(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	RzList *hits = slow_search(intr);
	rz_interrupt_free(intr);
	mu_assert_notnull(hits, "search failed");
	size_t n_hits = rz_list_length(hits);
	rz_list_free(hits);
	mu_assert_eq(n_hits, SLOW_N_HITS, "hits");
	mu_end;
}

static bool test_search_interrupted(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	rz_interrupt_raise(intr);
	RzList *hits = slow_search(intr);
	rz_interrupt_free(intr);
	mu_assert_notnull(hits, "search failed");
	size_t n_hits = rz_list_length(hits);
	rz_list_free(hits);
	mu_assert_true(n_hits < SLOW_N_HITS, "search stops when interrupted");
	mu_end;
}

static RzList /*<RzSearchHit *>*/ *run_crypto_search(const ut8 *data, size_t len, RzSearchCollectionCryptographicType type, bool overlap) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_cryptographic();
	RzList /*<RzSearchHit *>*/ *hits = NULL;
	if (buf && opt && fopt && col &&
		rz_search_find_opt_set_overlap_match(fopt, overlap) &&
		rz_search_opt_set_find_options(opt, fopt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_chunk_size(opt, 2) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_collection_cryptographic_add(col, type)) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	return hits;
}

static bool test_search_crypto_constants_api(void) {
	RzSearchCollectionCryptographicType type = RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ENUM_SIZE;
	mu_assert_true(rz_search_collection_cryptographic_name_to_type("constants", &type), "resolve constants");
	mu_assert_eq(type, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, "constants enum value");

	RzSearchCollection *col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc crypto collection");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "add aes128");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "duplicate add aes128");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "add constants");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "duplicate add constants");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL), "add all includes constants");
	rz_search_collection_free(col);

	// Buffer shorter than min_len returns 0 hits
	const ut8 tiny[2] = { 0x63, 0x7c };
	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(tiny, sizeof(tiny), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "tiny buffer search");
	mu_assert_eq(rz_list_length(hits), 0, "tiny buffer has no hits");
	rz_list_free(hits);

	// Longest-match-first: 20-byte SHA-1 H0 wins over 16-byte MD5 H0;
	// 16-byte MD5 H0 followed by non-SHA1 bytes matches md5_h0_le.
	ut8 hash_buf[64] = { 0 };
	const ut8 sha1_iv[20] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xf0, 0xe1, 0xd2, 0xc3
	};
	memcpy(hash_buf, sha1_iv, sizeof(sha1_iv));
	memcpy(hash_buf + 32, sha1_iv, 16);
	hits = run_crypto_search(hash_buf, sizeof(hash_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "hash iv search");
	mu_assert_eq(rz_list_length(hits), 2, "two hash iv hits");
	RzSearchHit *h0 = rz_list_get_n(hits, 0);
	RzSearchHit *h1 = rz_list_get_n(hits, 1);
	mu_assert_eq(h0->address, 0, "sha1_h0 offset");
	mu_assert_eq(h0->size, 20, "sha1_h0 size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(h0), "sha1_h0_le", "sha1_h0_le wins over md5_h0_le");
	mu_assert_eq(h1->address, 32, "md5_h0 offset");
	mu_assert_eq(h1->size, 16, "md5_h0 size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(h1), "md5_h0_le", "md5_h0_le matches standalone");
	rz_list_free(hits);

	// MurmurHash3_x86_32 companion window: match when c2 within 256B, reject when alone or too far
	ut8 mmh_buf[320] = { 0 };
	const ut8 mmh_c1[4] = { 0x51, 0x2d, 0x9e, 0xcc };
	const ut8 mmh_c2[4] = { 0x93, 0x35, 0x87, 0x1b };
	// Lone c1 at 0x00 with c2 beyond 256-byte window at 0x110 -> no match
	memcpy(mmh_buf + 0x00, mmh_c1, 4);
	memcpy(mmh_buf + 0x110, mmh_c2, 4);
	// Trailing c1 at end of buffer (no room for companion) -> no match
	memcpy(mmh_buf + sizeof(mmh_buf) - 4, mmh_c1, 4);
	hits = run_crypto_search(mmh_buf, sizeof(mmh_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "murmur3 negative search");
	mu_assert_eq(rz_list_length(hits), 0, "lone/out-of-window murmur3 c1 rejected");
	rz_list_free(hits);

	// Place c2 within window (+20 bytes) and also test RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL + overlap
	memcpy(mmh_buf + 0x14, mmh_c2, 4);
	hits = run_crypto_search(mmh_buf, sizeof(mmh_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL, true);
	mu_assert_notnull(hits, "murmur3 positive ALL search");
	mu_assert_eq(rz_list_length(hits), 1, "paired murmur3_x86_32 matched");
	RzSearchHit *mh = rz_list_get_n(hits, 0);
	mu_assert_eq(mh->address, 0, "murmur3 hit offset");
	mu_assert_streq_free(rz_search_hit_detail_as_string(mh), "murmur3_x86_32_le", "murmur3_x86_32_le detail");
	rz_list_free(hits);

	// Paired malware constants (TEA/XTEA, RC5/RC6, FNV-1a 32-bit, inline ChaCha20) and BLAKE3 perm
	ut8 mal_buf[256] = { 0 };
	const ut8 tea_delta[4] = { 0xb9, 0x79, 0x37, 0x9e };
	const ut8 tea_sum[4] = { 0x20, 0x37, 0xef, 0xc6 };
	const ut8 rc5_p32[4] = { 0x63, 0x51, 0xe1, 0xb7 };
	const ut8 fnv_basis[4] = { 0xc5, 0x9d, 0x1c, 0x81 };
	const ut8 fnv_prime[4] = { 0x93, 0x01, 0x00, 0x01 };
	const ut8 blake3_perm[16] = { 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 };
	memcpy(mal_buf + 0x00, tea_delta, 4);
	memcpy(mal_buf + 0x10, tea_sum, 4);
	memcpy(mal_buf + 0x20, rc5_p32, 4);
	memcpy(mal_buf + 0x30, tea_delta, 4);
	memcpy(mal_buf + 0x40, fnv_basis, 4);
	memcpy(mal_buf + 0x50, fnv_prime, 4);
	memcpy(mal_buf + 0x60, "expa", 4);
	memcpy(mal_buf + 0x68, "nd 3", 4);
	memcpy(mal_buf + 0x80, blake3_perm, 16);
	hits = run_crypto_search(mal_buf, sizeof(mal_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "malware constants search");
	mu_assert_eq(rz_list_length(hits), 5, "five malware constant hits");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "tea_xtea_le", "tea_xtea_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "rc5_rc6_32_le", "rc5_rc6_32_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "fnv1a_32_le", "fnv1a_32_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 3)), "chacha20_sigma_inline", "chacha20_sigma_inline");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 4)), "blake3_msg_perm", "blake3_msg_perm");
	rz_list_free(hits);
	mu_end;
}

int all_tests() {
	mu_run_test(test_search_not_interrupted);
	mu_run_test(test_search_interrupted);
	mu_run_test(test_search_crypto_constants_api);
	return tests_passed != tests_run;
}

mu_main(all_tests)
