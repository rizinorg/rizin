// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_search.h>
#include <rz_util.h>
#include <rz_crypto/rz_aes.h>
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

static st64 slow_buf_seek(RzBuffer *b, st64 addr, int whence) {
	SlowBufCtx *ctx = b->priv;
	ctx->offset = rz_seek_offset(ctx->offset, SLOW_BUF_SIZE, addr, whence);
	return ctx->offset;
}

static ut64 slow_buf_get_size(RzBuffer *b) {
	return SLOW_BUF_SIZE;
}

static st64 slow_buf_read(RzBuffer *b, ut8 *buf, ut64 len) {
	SlowBufCtx *ctx = b->priv;
	ut64 size = ctx->offset < SLOW_BUF_SIZE ? RZ_MIN(len, SLOW_BUF_SIZE - ctx->offset) : 0;
	rz_sys_usleep(SLOW_READ_USEC_PER_KIB * (size / 1024));
	for (ut64 i = 0; i < size; i++) {
		buf[i] = (ctx->offset + i) % PATTERN_PERIOD ? 0 : 'R';
	}
	ctx->offset += size;
	return size;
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
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_collection_cryptographic_add(col, type) &&
		rz_search_opt_set_chunk_size(opt, rz_search_cryptographic_get_element_size(col))) {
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

static bool test_search_crypto_constants_extended(void) {
	// 3GPP baseband, NIST LWC Ascon, Korean/Japanese ciphers, DES S1, and CRC-16 tables
	ut8 ext_buf[768] = { 0 };
	const ut8 zuc_s0[64] = {
		0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33,
		0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
		0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5,
		0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
		0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91,
		0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
		0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6,
		0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38
	};
	const ut8 snow3g_sq[64] = {
		0x25, 0x24, 0x73, 0x67, 0xd7, 0xae, 0x5c, 0x30,
		0xa4, 0xee, 0x6e, 0xcb, 0x7d, 0xb5, 0x82, 0xdb,
		0xe4, 0x8e, 0x48, 0x49, 0x4f, 0x5d, 0x6a, 0x78,
		0x70, 0x88, 0xe8, 0x5f, 0x5e, 0x84, 0x65, 0xe2,
		0xd8, 0xe9, 0xcc, 0xed, 0x40, 0x2f, 0x11, 0x28,
		0x57, 0xd2, 0xac, 0xe3, 0x4a, 0x15, 0x1b, 0xb9,
		0xb2, 0x80, 0x85, 0xa6, 0x2e, 0x02, 0x47, 0x29,
		0x07, 0x4b, 0x0e, 0xc1, 0x51, 0xaa, 0x89, 0xd4
	};
	const ut8 kasumi_s7[64] = {
		0x36, 0x32, 0x3e, 0x38, 0x16, 0x22, 0x5e, 0x60,
		0x26, 0x06, 0x3f, 0x5d, 0x02, 0x12, 0x7b, 0x21,
		0x37, 0x71, 0x27, 0x72, 0x15, 0x43, 0x41, 0x0c,
		0x2f, 0x49, 0x2e, 0x1b, 0x19, 0x6f, 0x7c, 0x51,
		0x35, 0x09, 0x79, 0x4f, 0x34, 0x3c, 0x3a, 0x30,
		0x65, 0x7f, 0x28, 0x78, 0x68, 0x46, 0x47, 0x2b,
		0x14, 0x7a, 0x48, 0x3d, 0x17, 0x6d, 0x0d, 0x64,
		0x4d, 0x01, 0x10, 0x07, 0x52, 0x0a, 0x69, 0x62
	};
	const ut8 ascon_rc[12] = {
		0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
		0x78, 0x69, 0x5a, 0x4b
	};
	const ut8 lea_delta_le[32] = {
		0xdb, 0xe9, 0xef, 0xc3, 0x02, 0x6b, 0x62, 0x44,
		0x8a, 0x7c, 0xe2, 0x79, 0xec, 0x30, 0xdf, 0x78,
		0x9e, 0xa4, 0x5e, 0x71, 0x0a, 0xda, 0x85, 0xc7,
		0x2a, 0xf2, 0x4e, 0xe0, 0x57, 0x09, 0xc4, 0xe5
	};
	const ut8 aria_c2_be[16] = {
		0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20,
		0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0
	};
	const ut8 des_s1[16] = {
		0x0e, 0x04, 0x0d, 0x01, 0x02, 0x0f, 0x0b, 0x08,
		0x03, 0x0a, 0x06, 0x0c, 0x05, 0x09, 0x00, 0x07
	};
	const ut8 crc16_xmodem_le[16] = {
		0x00, 0x00, 0x21, 0x10, 0x42, 0x20, 0x63, 0x30,
		0x84, 0x40, 0xa5, 0x50, 0xc6, 0x60, 0xe7, 0x70
	};
	const ut8 crc16_arc_le[16] = {
		0x00, 0x00, 0xc1, 0xc0, 0x81, 0xc1, 0x40, 0x01,
		0x01, 0xc3, 0xc0, 0x03, 0x80, 0x02, 0x41, 0xc2
	};
	memcpy(ext_buf + 0x000, zuc_s0, sizeof(zuc_s0));
	memcpy(ext_buf + 0x050, snow3g_sq, sizeof(snow3g_sq));
	memcpy(ext_buf + 0x0a0, kasumi_s7, sizeof(kasumi_s7));
	memcpy(ext_buf + 0x100, ascon_rc, sizeof(ascon_rc));
	memcpy(ext_buf + 0x120, lea_delta_le, sizeof(lea_delta_le));
	memcpy(ext_buf + 0x150, aria_c2_be, sizeof(aria_c2_be));
	memcpy(ext_buf + 0x170, des_s1, sizeof(des_s1));
	memcpy(ext_buf + 0x190, crc16_xmodem_le, sizeof(crc16_xmodem_le));
	memcpy(ext_buf + 0x1b0, crc16_arc_le, sizeof(crc16_arc_le));

	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(ext_buf, sizeof(ext_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "extended constants search");
	mu_assert_eq(rz_list_length(hits), 9, "nine extended constant hits");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "zuc_s0", "zuc_s0");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "snow3g_sq", "snow3g_sq");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "kasumi_s7", "kasumi_s7");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 3)), "ascon_rc", "ascon_rc");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 4)), "lea_delta_le", "lea_delta_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 5)), "aria_c2_be", "aria_c2_be");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 6)), "des_s1", "des_s1");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 7)), "crc16_ccitt_xmodem_le", "crc16_ccitt_xmodem_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 8)), "crc16_arc_le", "crc16_arc_le");
	rz_list_free(hits);

	// Companion-gated pairs: A5/1 (R1 + R3) and ML-DSA (q + QINV in either order)
	ut8 pair_buf[512] = { 0 };
	const ut8 a51_r1[4] = { 0x00, 0x20, 0x07, 0x00 };
	const ut8 a51_r3[4] = { 0x80, 0x00, 0x70, 0x00 };
	const ut8 mldsa_q[4] = { 0x01, 0xe0, 0x7f, 0x00 };
	const ut8 mldsa_qinv[4] = { 0x01, 0x20, 0x80, 0x03 };
	// Lone constants must be rejected
	memcpy(pair_buf + 0x00, a51_r1, 4);
	memcpy(pair_buf + 0x40, mldsa_q, 4);
	hits = run_crypto_search(pair_buf, sizeof(pair_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "lone pair constants search");
	mu_assert_eq(rz_list_length(hits), 0, "lone A5/1 R1 and ML-DSA q rejected");
	rz_list_free(hits);

	// Paired within window (test both q->qinv and qinv->q orders)
	memset(pair_buf, 0, sizeof(pair_buf));
	memcpy(pair_buf + 0x00, a51_r1, 4);
	memcpy(pair_buf + 0x10, a51_r3, 4);
	memcpy(pair_buf + 0x40, mldsa_q, 4);
	memcpy(pair_buf + 0x50, mldsa_qinv, 4);
	memcpy(pair_buf + 0x180, mldsa_qinv, 4);
	memcpy(pair_buf + 0x190, mldsa_q, 4);
	hits = run_crypto_search(pair_buf, sizeof(pair_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "paired A5/1 and ML-DSA search");
	mu_assert_eq(rz_list_length(hits), 3, "A5/1 and both ML-DSA orders matched");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "a51_taps_le", "a51_taps_le");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "mldsa_mont_le", "mldsa_mont_le q->qinv");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "mldsa_mont_le", "mldsa_mont_le qinv->q");
	rz_list_free(hits);

	// 16-bit DSP word-widened byte tables (LE & BE), while word-oriented tables are not widened
	ut8 dsp_buf[512] = { 0 };
	const ut8 aes_prefix[32] = {
		0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
		0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
		0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
		0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
	};
	const ut8 bf_p_prefix[32] = {
		0x88, 0x6a, 0x3f, 0x24, 0xd3, 0x08, 0xa3, 0x85,
		0x2e, 0x8a, 0x19, 0x13, 0x44, 0x73, 0x70, 0x03,
		0x22, 0x38, 0x09, 0xa4, 0xd0, 0x31, 0x9f, 0x29,
		0x98, 0xfa, 0x2e, 0x08, 0x89, 0x6c, 0x4e, 0xec
	};
	for (size_t i = 0; i < 32; i++) {
		dsp_buf[0x20 + 2 * i] = aes_prefix[i]; // w16le
		dsp_buf[0x80 + 2 * i + 1] = aes_prefix[i]; // w16be
		dsp_buf[0x120 + 2 * i] = bf_p_prefix[i]; // 32-bit word table: must NOT match widened
	}
	for (size_t i = 0; i < sizeof(ascon_rc); i++) {
		dsp_buf[0x190 + 2 * i] = ascon_rc[i]; // w16le
	}
	hits = run_crypto_search(dsp_buf, sizeof(dsp_buf), RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "dsp widened constants search");
	mu_assert_eq(rz_list_length(hits), 3, "three widened DSP constant hits");
	RzSearchHit *w0 = rz_list_get_n(hits, 0);
	RzSearchHit *w1 = rz_list_get_n(hits, 1);
	RzSearchHit *w2 = rz_list_get_n(hits, 2);
	mu_assert_eq(w0->address, 0x20, "aes_sbox_w16le offset");
	mu_assert_eq(w0->size, 64, "aes_sbox_w16le size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w0), "aes_sbox_w16le", "aes_sbox_w16le");
	mu_assert_eq(w1->address, 0x80, "aes_sbox_w16be offset");
	mu_assert_eq(w1->size, 64, "aes_sbox_w16be size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w1), "aes_sbox_w16be", "aes_sbox_w16be");
	mu_assert_eq(w2->address, 0x190, "ascon_rc_w16le offset");
	mu_assert_eq(w2->size, 24, "ascon_rc_w16le size");
	mu_assert_streq_free(rz_search_hit_detail_as_string(w2), "ascon_rc_w16le", "ascon_rc_w16le");
	rz_list_free(hits);

	// Zero false positives on 64 KiB pseudo-random data
	ut8 *rand_buf = malloc(65536);
	mu_assert_notnull(rand_buf, "alloc rand_buf");
	ut32 seed = 0x12345678;
	for (size_t i = 0; i < 65536; i++) {
		seed = seed * 1664525u + 1013904223u;
		rand_buf[i] = (ut8)(seed >> 24);
	}
	hits = run_crypto_search(rand_buf, 65536, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	mu_assert_notnull(hits, "random buffer search");
	mu_assert_eq(rz_list_length(hits), 0, "no false positives on 64 KiB random data");
	rz_list_free(hits);
	free(rand_buf);
	mu_end;
}

static bool test_search_regexp_keyword_str(void) {
	RzSearch *s = rz_search_new(RZ_SEARCH_REGEXP);
	mu_assert_notnull(s, "search");
	// Keywords made by rz_search_keyword_new_str() are used as regex patterns.
	RzSearchKeyword *kw = rz_search_keyword_new_str("l+o", NULL, NULL, 0);
	mu_assert_notnull(kw, "keyword");
	mu_assert_eq(kw->bin_keyword[kw->keyword_length], 0, "keyword is NUL-terminated");
	rz_search_kw_add(s, kw);
	const ut8 buf[] = "hello world";
	int hits = rz_search_regexp_update(s, 0, buf, sizeof(buf) - 1);
	mu_assert_eq(hits, 1, "one regexp hit");
	rz_search_free(s);
	mu_end;
}

static bool test_search_crypto_element_size(void) {
	RzSearchCollection *bcol = rz_search_collection_bytes();
	mu_assert_notnull(bcol, "alloc bytes collection");
	mu_assert_eq(rz_search_cryptographic_get_element_size(bcol), 0, "non-crypto collection returns 0");
	rz_search_collection_free(bcol);

	RzSearchCollection *col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc crypto collection");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0, "empty crypto collection returns 0");
	rz_search_collection_free(col);

	static const struct {
		RzSearchCollectionCryptographicType type;
		ut64 expected;
	} cases[] = {
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_192, 32 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_256, 40 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_BE, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_SM4_LE, 24 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, 256 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ECC, 0x800 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_PKCS8_PRIVKEY, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_X509, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_PGP, 0x4000 },
		{ RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ALL, 0x4000 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		col = rz_search_collection_cryptographic();
		mu_assert_notnull(col, "alloc single crypto collection");
		mu_assert_true(rz_search_collection_cryptographic_add(col, cases[i].type), "add crypto method");
		mu_assert_eq(rz_search_cryptographic_get_element_size(col), cases[i].expected, "single method element size");
		rz_search_collection_free(col);
	}

	col = rz_search_collection_cryptographic();
	mu_assert_notnull(col, "alloc combined crypto collection");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128), "add aes128");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 24, "aes128 size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_256), "add aes256");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 40, "aes256 raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS), "add constants");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 256, "constants raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_ECC), "add ecc");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x800, "ecc raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA), "add rsa");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x4000, "rsa raises max size");
	mu_assert_true(rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_192), "add aes192");
	mu_assert_eq(rz_search_cryptographic_get_element_size(col), 0x4000, "smaller method does not shrink max size");
	rz_search_collection_free(col);
	mu_end;
}

static bool test_search_crypto_chunk_boundary(void) {
	// AES-128 expanded key (FIPS-197 Appendix A.1) crossing 0x1000 and 0x2000 chunk boundaries
	const ut8 aes128_exp[24] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
		0xa0, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1
	};
	ut8 *aes_buf = calloc(1, 0x3000);
	if (!aes_buf) {
		mu_fail("alloc aes_buf");
		return false;
	}
	memcpy(aes_buf + 0x0ff0, aes128_exp, sizeof(aes128_exp));
	memcpy(aes_buf + 0x1fff, aes128_exp, sizeof(aes128_exp));
	RzList /*<RzSearchHit *>*/ *hits = run_crypto_search(aes_buf, 0x3000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_AES_128, false);
	free(aes_buf);
	mu_assert_notnull(hits, "aes boundary search");
	mu_assert_eq(rz_list_length(hits), 2, "both boundary-crossing aes128 keys found");
	RzSearchHit *h0 = rz_list_get_n(hits, 0);
	RzSearchHit *h1 = rz_list_get_n(hits, 1);
	mu_assert_eq(h0->address, 0x0ff0, "aes128 hit crossing 0x1000");
	mu_assert_eq(h0->size, 16, "aes128 hit size");
	mu_assert_eq(h1->address, 0x1fff, "aes128 hit starting 1 byte before 0x2000");
	mu_assert_eq(h1->size, 16, "aes128 second hit size");
	rz_list_free(hits);

	// Constants crossing 0x4000 and 0x8000 chunk boundaries (chunk_size = 0x4000, element_size = 256)
	ut8 *const_buf = calloc(1, 0x9000);
	if (!const_buf) {
		mu_fail("alloc const_buf");
		return false;
	}
	const ut8 mmh_c1[4] = { 0x51, 0x2d, 0x9e, 0xcc };
	const ut8 mmh_c2[4] = { 0x93, 0x35, 0x87, 0x1b };
	const ut8 sha1_iv[20] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
		0xf0, 0xe1, 0xd2, 0xc3
	};
	memcpy(const_buf + 0x3ff0, RZ_AES_SBOX, sizeof(RZ_AES_SBOX));
	memcpy(const_buf + 0x7ff0, mmh_c1, sizeof(mmh_c1));
	memcpy(const_buf + 0x8020, mmh_c2, sizeof(mmh_c2));
	// Inside chunk 1 overlap tail [0x8000, 0x80ff) and chunk 2 start -> must deduplicate to 1 hit
	memcpy(const_buf + 0x8040, sha1_iv, sizeof(sha1_iv));
	hits = run_crypto_search(const_buf, 0x9000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_CONSTANTS, false);
	free(const_buf);
	mu_assert_notnull(hits, "constants boundary search");
	mu_assert_eq(rz_list_length(hits), 3, "three constants hits without overlap duplicates");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x3ff0, "aes_sbox crossing 0x4000");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 0)), "aes_sbox", "aes_sbox detail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 0x7ff0, "murmur3 companion crossing 0x8000");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 1)), "murmur3_x86_32_le", "murmur3 detail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 0x8040, "sha1_h0 in overlap tail");
	mu_assert_streq_free(rz_search_hit_detail_as_string(rz_list_get_n(hits, 2)), "sha1_h0_le", "sha1_h0_le detail");
	rz_list_free(hits);

	// RSA DER crossing 0x1000 and 0x100000 (chunk_size = 0x100000, element_size = 0x4000)
	const ut8 rsa_small_hdr[6] = { 0x30, 0x62, 0x02, 0x01, 0x00, 0x02 };
	const ut8 rsa_med_hdr[8] = { 0x30, 0x82, 0x01, 0x28, 0x02, 0x01, 0x00, 0x02 };
	ut8 *rsa_buf = calloc(1, 0x105000);
	if (!rsa_buf) {
		mu_fail("alloc rsa_buf");
		return false;
	}
	memcpy(rsa_buf + 0x0fe0, rsa_small_hdr, sizeof(rsa_small_hdr));
	memcpy(rsa_buf + 0x0fff80, rsa_med_hdr, sizeof(rsa_med_hdr));
	// Inside chunk 0 overlap tail [0x100000, 0x103fff) and chunk 1 start -> must deduplicate to 1 hit
	memcpy(rsa_buf + 0x100200, rsa_small_hdr, sizeof(rsa_small_hdr));
	hits = run_crypto_search(rsa_buf, 0x105000, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA, false);
	free(rsa_buf);
	mu_assert_notnull(hits, "rsa boundary search");
	mu_assert_eq(rz_list_length(hits), 3, "three rsa hits without overlap duplicates");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x0fe0, "small rsa crossing 0x1000");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->size, 100, "small rsa size");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 0x0fff80, "rsa crossing 0x100000 chunk boundary");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->size, 300, "med rsa size");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 0x100200, "rsa in overlap tail");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->size, 100, "overlap tail rsa size");
	rz_list_free(hits);

	// Caller-configured larger element_size (e.g. search.chunk=0x6000) must not be shrunk
	const ut8 rsa_large_hdr[8] = { 0x30, 0x82, 0x4f, 0xfc, 0x02, 0x01, 0x00, 0x02 };
	ut8 *large_buf = calloc(1, 0x188000);
	if (!large_buf) {
		mu_fail("alloc large_buf");
		return false;
	}
	memcpy(large_buf + 0x17e000, rsa_large_hdr, sizeof(rsa_large_hdr));
	RzBuffer *buf = rz_buf_new_with_bytes(large_buf, 0x188000);
	free(large_buf);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_cryptographic();
	hits = NULL;
	if (buf && opt && fopt && col &&
		rz_search_opt_set_find_options(opt, fopt) &&
		rz_search_opt_set_max_threads(opt, 1) &&
		rz_search_opt_set_show_progress(opt, RZ_SEARCH_PROGRESS_DISABLED) &&
		rz_search_collection_cryptographic_add(col, RZ_SEARCH_COLLECTION_CRYPTOGRAPHIC_RSA) &&
		rz_search_opt_set_chunk_size(opt, 0x6000) &&
		rz_search_opt_set_chunk_size(opt, rz_search_cryptographic_get_element_size(col))) {
		hits = rz_search_on_buffer(opt, col, buf, NULL);
	}
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	mu_assert_notnull(hits, "large rsa search with user search.chunk");
	mu_assert_eq(rz_list_length(hits), 1, "0x5000 rsa crossing 0x180000 boundary found");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0x17e000, "large rsa offset");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->size, 0x5000, "large rsa size");
	rz_list_free(hits);
	mu_end;
}

static bool test_search_pattern_find(void) {
	const ut8 data[] = "ABCDABCDABCDXYXYXY";
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io");
	mu_assert_notnull(rz_io_open_at(io, "malloc://18", RZ_PERM_RW, 0644, 0, NULL), "open");
	mu_assert_true(rz_io_write_at(io, 0, data, 18), "write");
	RzSearch *s = rz_search_new(RZ_SEARCH_PATTERN);
	mu_assert_notnull(s, "search");
	rz_io_bind(io, &s->iob);
	rz_search_pattern_size(s, 3);

	RzPVector *patterns = rz_search_pattern_find(s, 0, 18);
	mu_assert_notnull(patterns, "patterns");
	mu_assert_eq(rz_pvector_len(patterns), 2, "patterns found");
	RzSearchPattern *pattern = rz_pvector_at(patterns, 0);
	mu_assert_eq(pattern->size, 3, "size");
	mu_assert_memeq(pattern->bytes, (const ut8 *)"ABC", 3, "bytes of the first pattern");
	mu_assert_eq(rz_vector_len(pattern->addresses), 3, "addresses of the first pattern");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(pattern->addresses, 0), 0, "first address");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(pattern->addresses, 2), 8, "last address");
	pattern = rz_pvector_at(patterns, 1);
	mu_assert_memeq(pattern->bytes, (const ut8 *)"DAB", 3, "bytes of the second pattern");
	mu_assert_eq(rz_vector_len(pattern->addresses), 2, "addresses of the second pattern");
	mu_assert_eq(*(ut64 *)rz_vector_index_ptr(pattern->addresses, 1), 7, "second address");
	rz_pvector_free(patterns);

	patterns = rz_search_pattern_find(s, 12, 18);
	mu_assert_notnull(patterns, "patterns of a range");
	mu_assert_eq(rz_pvector_len(patterns), 0, "the occurrences of a pattern do not overlap");
	rz_pvector_free(patterns);

	patterns = rz_search_pattern_find(s, 18, 18);
	mu_assert_notnull(patterns, "empty range");
	mu_assert_eq(rz_pvector_len(patterns), 0, "no patterns in empty range");
	rz_pvector_free(patterns);

	patterns = rz_search_pattern_find(s, 0, 2);
	mu_assert_notnull(patterns, "range shorter than pattern");
	mu_assert_eq(rz_pvector_len(patterns), 0, "no patterns in short range");
	rz_pvector_free(patterns);

	rz_search_pattern_size(s, 0);
	mu_assert_null(rz_search_pattern_find(s, 0, 18), "invalid pattern size");

	rz_search_pattern_size(s, 2000);
	mu_assert_null(rz_search_pattern_find(s, 0, 18), "pattern size above max");

	rz_search_free(s);
	rz_io_free(io);
	mu_end;
}

static RzList /*<RzSearchHit *>*/ *run_bytes_pattern_search(
	const ut8 *data, size_t len, const char *pattern_str,
	size_t align, bool overlap, RzThreadNCores max_threads,
	size_t max_hits, RzSearchProgress progress, const RzList /*<RzInterval *>*/ *ranges) {
	RzBuffer *buf = rz_buf_new_with_bytes(data, len);
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_bytes();
	RzSearchBytesPattern *pat = rz_search_parse_byte_pattern(pattern_str, "pat");
	RzList /*<RzSearchHit *>*/ *hits = NULL;
	if (buf && opt && fopt && col && pat &&
		rz_search_find_opt_set_alignment(fopt, align) &&
		rz_search_find_opt_set_overlap_match(fopt, overlap) &&
		rz_search_opt_set_find_options(opt, fopt) &&
		rz_search_opt_set_max_threads(opt, max_threads) &&
		rz_search_opt_set_max_hits(opt, max_hits) &&
		rz_search_opt_set_show_progress(opt, progress) &&
		rz_search_opt_set_chunk_size(opt, rz_search_bytes_pattern_len(pat)) &&
		rz_search_collection_bytes_add_pattern(col, pat)) {
		pat = NULL;
		hits = rz_search_on_buffer(opt, col, buf, ranges);
	}
	rz_search_bytes_pattern_free(pat);
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	return hits;
}

static bool test_search_bytes_masked_and_anchor_edges(void) {
	// Leading wildcards (..4889), interior wildcards (48..89..57), trailing wildcards (4889..)
	const ut8 buf1[] = {
		0xaa, 0x48, 0x89, 0x11, // 0: ..4889, 1: 4889..
		0x48, 0x22, 0x89, 0x33, 0x57, // 4: 48..89..57
		0xbb, 0x48, 0x89, 0xcc, // 9: ..4889, 10: 4889..
		0x48, 0x89 // 13: exact trailing 4889, 12: ..4889 ending at exact EOF (15)
	};
	RzList *hits = run_bytes_pattern_search(buf1, sizeof(buf1), "..4889", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "..4889 search");
	mu_assert_eq(rz_list_length(hits), 3, "..4889 hit count");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "..4889 hit 0 at start");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 9, "..4889 hit 1");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 12, "..4889 hit 2 at exact EOF");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(buf1, sizeof(buf1), "48..89..57", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "interior wildcard search");
	mu_assert_eq(rz_list_length(hits), 1, "interior wildcard hit count");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 4, "interior wildcard offset");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->size, 5, "interior wildcard size");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(buf1, sizeof(buf1), "4889..", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "trailing wildcard search");
	mu_assert_eq(rz_list_length(hits), 2, "trailing wildcard hit count (truncated EOF excluded)");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 1, "trailing wildcard hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 10, "trailing wildcard hit 1");
	rz_list_free(hits);

	// Partial nibble masks: nibble-only (no 0xff anchor, fallback path) and mixed nibble + 0xff anchor
	const ut8 nib_buf[] = { 0x19, 0x27, 0xa0, 0x0f, 0xf9, 0xe7, 0xa9, 0x07, 0xa5, 0x07 };
	hits = run_bytes_pattern_search(nib_buf, sizeof(nib_buf), "a907:0f0f", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "nibble-only 0f0f search");
	mu_assert_eq(rz_list_length(hits), 3, "nibble-only 0f0f matches 1927, f9e7, a907");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "0f0f hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 4, "0f0f hit 1");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 6, "0f0f hit 2");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(nib_buf, sizeof(nib_buf), "a907:f0f0", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "nibble-only f0f0 search");
	mu_assert_eq(rz_list_length(hits), 3, "nibble-only f0f0 matches a00f, a907, a507");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 2, "f0f0 hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 6, "f0f0 hit 1");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 8, "f0f0 hit 2");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(nib_buf, sizeof(nib_buf), "a907:0fff", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "mixed nibble 0fff search");
	mu_assert_eq(rz_list_length(hits), 1, "mixed 0fff matches only a907");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 6, "0fff hit 0");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(nib_buf, sizeof(nib_buf), "a907:f0ff", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "mixed nibble f0ff search");
	mu_assert_eq(rz_list_length(hits), 2, "mixed f0ff matches a907 and a507");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 6, "f0ff hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 8, "f0ff hit 1");
	rz_list_free(hits);

	// All-wildcard patterns (....) with and without overlap and with alignment
	const ut8 wild_buf[6] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 };
	hits = run_bytes_pattern_search(wild_buf, sizeof(wild_buf), "....", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "all-wildcard non-overlap");
	mu_assert_eq(rz_list_length(hits), 3, ".... non-overlap hits at 0, 2, 4");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, ".... hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 2, ".... hit 1");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 4, ".... hit 2");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(wild_buf, sizeof(wild_buf), "....", 1, true, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "all-wildcard overlap");
	mu_assert_eq(rz_list_length(hits), 5, ".... overlap hits at 0..4");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(wild_buf, sizeof(wild_buf), "....", 4, true, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "all-wildcard aligned");
	mu_assert_eq(rz_list_length(hits), 2, ".... align=4 hits at 0, 4");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, ".... align=4 hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 4, ".... align=4 hit 1");
	rz_list_free(hits);

	// Overlapping vs non-overlapping matches (exact 2-byte fast path & masked)
	const ut8 ov_buf[] = { 0x41, 0x41, 0x41, 0x41, 0xaa, 0x41, 0xbb, 0x41 };
	hits = run_bytes_pattern_search(ov_buf, sizeof(ov_buf), "4141", 1, true, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "4141 overlap");
	mu_assert_eq(rz_list_length(hits), 3, "4141 overlap hits at 0, 1, 2");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(ov_buf, sizeof(ov_buf), "4141", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "4141 non-overlap");
	mu_assert_eq(rz_list_length(hits), 2, "4141 non-overlap hits at 0, 2");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "4141 hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 2, "4141 hit 1");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(ov_buf, sizeof(ov_buf), "41..41", 1, true, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "41..41 overlap");
	mu_assert_eq(rz_list_length(hits), 4, "41..41 overlap hits at 0, 1, 3, 5");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "41..41 ov hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 1, "41..41 ov hit 1");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 3, "41..41 ov hit 2");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 3))->address, 5, "41..41 ov hit 3");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(ov_buf, sizeof(ov_buf), "41..41", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "41..41 non-overlap");
	mu_assert_eq(rz_list_length(hits), 2, "41..41 non-overlap hits at 0, 3");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "41..41 hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 3, "41..41 hit 1");
	rz_list_free(hits);

	// Alignment with unaligned anchor hits skipped cleanly
	const ut8 align_buf[] = {
		0x00, 0xde, 0xad, 0xbe, // unaligned at 1
		0xde, 0xad, 0xbe, 0x00, // aligned at 4
		0x00, 0x00, 0xde, 0xad, 0xbe, // unaligned at 10
		0x00, 0x00, 0x00,
		0xde, 0xad, 0xbe, 0xef // aligned at 16
	};
	hits = run_bytes_pattern_search(align_buf, sizeof(align_buf), "de..be", 4, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "aligned masked search");
	mu_assert_eq(rz_list_length(hits), 2, "aligned hits at 4 and 16 only");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 4, "aligned hit 0");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 16, "aligned hit 1");
	rz_list_free(hits);

	// Zero-byte / 0xff-prefixed patterns, pattern_len == buf_size, and pattern_len > buf_size
	const ut8 zbuf[] = { 0x00, 0x00, 0x48, 0x89, 0x00, 0x00, 0x00, 0x00 };
	hits = run_bytes_pattern_search(zbuf, sizeof(zbuf), "00004889", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "00-prefixed exact search");
	mu_assert_eq(rz_list_length(hits), 1, "00004889 hit");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 0, "00004889 offset");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(zbuf, sizeof(zbuf), "00000000", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "all-zero exact search");
	mu_assert_eq(rz_list_length(hits), 1, "00000000 hit at offset 4");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 4, "00000000 offset");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(zbuf, 4, "00004889", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "pattern_len == buf_size");
	mu_assert_eq(rz_list_length(hits), 1, "exact-fit hit");
	rz_list_free(hits);

	hits = run_bytes_pattern_search(zbuf, 3, "00004889", 1, false, 1, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "pattern_len > buf_size");
	mu_assert_eq(rz_list_length(hits), 0, "oversized pattern yields 0 hits");
	rz_list_free(hits);

	// Multi-pattern collection (NULL mask, all-0xff mask, masked, nibble-only) + rz_search_bytes_pattern_copy(NULL mask)
	const ut8 mp_buf[] = { 0x11, 0x22, 0x33, 0x44, 0xaa, 0x55, 0xbb, 0x19, 0x27, 0x99 };
	RzBuffer *buf = rz_buf_new_with_bytes(mp_buf, sizeof(mp_buf));
	RzSearchOpt *opt = rz_search_opt_new();
	RzSearchFindOpt *fopt = rz_search_find_opt_new();
	RzSearchCollection *col = rz_search_collection_bytes();
	mu_assert_notnull(buf, "mp buf");
	mu_assert_notnull(opt, "mp opt");
	mu_assert_notnull(fopt, "mp fopt");
	mu_assert_notnull(col, "mp col");
	mu_assert_true(rz_search_opt_set_find_options(opt, fopt), "mp set fopt");
	mu_assert_true(rz_search_opt_set_max_threads(opt, 2), "mp set threads");
	mu_assert_true(rz_search_opt_set_chunk_size(opt, 4), "mp set chunk");
	const ut8 p_exact[2] = { 0x22, 0x33 };
	const ut8 p_allff[2] = { 0x33, 0x44 };
	const ut8 mask_ff[2] = { 0xff, 0xff };
	mu_assert_true(rz_search_collection_bytes_add(col, "exact", p_exact, NULL, 2), "add NULL-mask pattern");
	mu_assert_true(rz_search_collection_bytes_add(col, "allff", p_allff, mask_ff, 2), "add all-0xff mask pattern");
	RzSearchBytesPattern *p_exact_orig = rz_search_parse_byte_pattern("99", "single");
	mu_assert_notnull(p_exact_orig, "parse 1-byte exact");
	RzSearchBytesPattern *p_exact_copy = rz_search_bytes_pattern_copy(p_exact_orig);
	mu_assert_notnull(p_exact_copy, "copy NULL-mask pattern");
	rz_search_bytes_pattern_free(p_exact_orig);
	mu_assert_true(rz_search_collection_bytes_add_pattern(col, p_exact_copy), "add copied 1-byte pattern");
	RzSearchBytesPattern *p_masked = rz_search_parse_byte_pattern("..55..", "mid");
	RzSearchBytesPattern *p_nib = rz_search_parse_byte_pattern("a907:0f0f", "nib");
	mu_assert_true(rz_search_collection_bytes_add_pattern(col, p_masked), "add masked");
	mu_assert_true(rz_search_collection_bytes_add_pattern(col, p_nib), "add nibble");

	hits = rz_search_on_buffer(opt, col, buf, NULL);
	mu_assert_notnull(hits, "multi-pattern search");
	mu_assert_eq(rz_list_length(hits), 5, "5 multi-pattern hits sorted by address");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 0))->address, 1, "mp hit 0 (exact)");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 1))->address, 2, "mp hit 1 (allff)");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 2))->address, 4, "mp hit 2 (..55..)");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 3))->address, 7, "mp hit 3 (0f0f)");
	mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, 4))->address, 9, "mp hit 4 (1-byte 99 at EOF)");
	rz_list_free(hits);
	rz_search_collection_free(col);
	rz_search_opt_free(opt);
	rz_buf_free(buf);
	mu_end;
}

static bool test_search_multithread_adaptive_boundaries_and_progress(void) {
	// 320 KiB buffer (> 256 KiB adaptive threshold) with boundary-crossing masked patterns
	// at 0x0, 0x0fffc (4 KiB), 0x3fffc (256 KiB adaptive boundary), and exact EOF.
	const size_t total = 0x50000;
	ut8 *big = calloc(1, total);
	mu_assert_notnull(big, "alloc big buffer");
	const ut8 sig[8] = { 0x48, 0x89, 0x5c, 0x24, 0x11, 0x57, 0x48, 0xec };
	const size_t positions[] = { 0, 0x0fffc, 0x3fffc, total - sizeof(sig) };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(positions); i++) {
		memcpy(big + positions[i], sig, sizeof(sig));
	}

	// Multi-threaded adaptive search (4 threads)
	RzList *hits = run_bytes_pattern_search(big, total, "48895c24..5748ec", 1, false, 4, 0, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "mt adaptive masked search");
	mu_assert_eq(rz_list_length(hits), RZ_ARRAY_SIZE(positions), "all 4 boundary hits found without dupes");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(positions); i++) {
		mu_assert_eq(((RzSearchHit *)rz_list_get_n(hits, i))->address, positions[i], "boundary hit address");
	}
	rz_list_free(hits);

	// max_hits truncation with multi-threading
	hits = run_bytes_pattern_search(big, total, "48895c24..5748ec", 1, false, 4, 2, RZ_SEARCH_PROGRESS_DISABLED, NULL);
	mu_assert_notnull(hits, "mt max_hits search");
	mu_assert_eq(rz_list_length(hits), 2, "truncated to max_hits=2");
	rz_list_free(hits);

	// Progress mode (cancel_th active with cond timedwait) completes promptly and matches identically
	ut64 t0 = rz_time_now_mono();
	hits = run_bytes_pattern_search(big, total, "48895c24..5748ec", 1, false, 4, 0, RZ_SEARCH_PROGRESS_NUM_HITS, NULL);
	ut64 elapsed_us = rz_time_now_mono() - t0;
	mu_assert_notnull(hits, "progress mode search");
	mu_assert_eq(rz_list_length(hits), RZ_ARRAY_SIZE(positions), "progress mode hit count");
	// Previously blocked >= 100ms in usleep; cond signal wakes cancel_th immediately.
	mu_assert_true(elapsed_us < 500000, "progress mode finishes promptly");
	rz_list_free(hits);

	free(big);
	mu_end;
}

int all_tests() {
	mu_run_test(test_search_not_interrupted);
	mu_run_test(test_search_interrupted);
	mu_run_test(test_search_crypto_constants_api);
	mu_run_test(test_search_crypto_constants_extended);
	mu_run_test(test_search_regexp_keyword_str);
	mu_run_test(test_search_crypto_element_size);
	mu_run_test(test_search_crypto_chunk_boundary);
	mu_run_test(test_search_pattern_find);
	mu_run_test(test_search_bytes_masked_and_anchor_edges);
	mu_run_test(test_search_multithread_adaptive_boundaries_and_progress);
	return tests_passed != tests_run;
}

mu_main(all_tests)
