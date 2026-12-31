// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_io.h>
#include "minunit.h"
#include "test_sdb.h"

static bool test_io_cache_serialize_empty(void) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");

	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "sdb new");
	rz_serialize_io_cache_save(db, io);

	Sdb *empty_ref = sdb_new0();
	mu_assert_notnull(empty_ref, "empty ref");
	assert_sdb_eq(db, empty_ref, "empty cache produces empty sdb");

	// Pre-populate stale cache and verify loading empty db clears it while preserving io->cached
	io->cached = RZ_PERM_R | RZ_PERM_W;
	const ut8 stale[4] = { 0xde, 0xad, 0xbe, 0xef };
	mu_assert_true(rz_io_cache_write(io, 0x10, stale, sizeof(stale)), "write stale cache");
	mu_assert_eq(rz_pvector_len(&io->cache), 1, "stale entry present");

	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_true(rz_serialize_io_cache_load(db, io, res), "load empty cache");
	mu_assert_true(rz_list_empty(res), "no errors");
	mu_assert_eq(rz_pvector_len(&io->cache), 0, "stale cache cleared");
	mu_assert_eq(io->cached, RZ_PERM_R | RZ_PERM_W, "io->cached preserved");

	rz_serialize_result_info_free(res);
	sdb_free(empty_ref);
	sdb_free(db);
	rz_io_free(io);
	mu_end;
}

static bool test_io_cache_serialize_roundtrip_overlapping(void) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");
	RzIODesc *desc = rz_io_open_at(io, "malloc://0x100", RZ_PERM_RW, 0, 0, NULL);
	mu_assert_notnull(desc, "open malloc");

	ut8 orig[0x20];
	memset(orig, 0x11, sizeof(orig));
	mu_assert_true(rz_io_write_at(io, 0x10, orig, sizeof(orig)), "init underlying bytes");

	io->cached = RZ_PERM_R | RZ_PERM_W;
	const ut8 p0[8] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
	const ut8 p1[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
	const ut8 p2[6] = { 0xfe, 0xff, 0x00, 0xee, 0x10, 0x20 };
	const ut8 p3[4] = { 0xde, 0xad, 0xbe, 0xef };
	mu_assert_true(rz_io_cache_write(io, 0x10, p0, sizeof(p0)), "patch 0");
	mu_assert_true(rz_io_cache_write(io, 0x12, p1, sizeof(p1)), "patch 1");
	mu_assert_true(rz_io_cache_write(io, 0x14, p2, sizeof(p2)), "patch 2");
	mu_assert_true(rz_io_cache_write(io, 0xffffffff80001000ULL, p3, sizeof(p3)), "patch 3 high addr");
	// Zero-length cache entry is skipped on save
	mu_assert_true(rz_io_cache_write(io, 0x30, p0, 0), "zero-length entry");

	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "sdb new");
	rz_serialize_io_cache_save(db, io);

	Sdb *ref = sdb_new0();
	mu_assert_notnull(ref, "ref sdb");
	sdb_set(ref, "0", "{\"addr\":16,\"size\":8,\"data\":\"AAECAwQFBgc=\"}");
	sdb_set(ref, "1", "{\"addr\":18,\"size\":4,\"data\":\"qrvM3Q==\"}");
	sdb_set(ref, "2", "{\"addr\":20,\"size\":6,\"data\":\"/v8A7hAg\"}");
	sdb_set(ref, "3", "{\"addr\":18446744071562072064,\"size\":4,\"data\":\"3q2+7w==\"}");
	assert_sdb_eq(db, ref, "serialized io cache sdb");

	// Load into a fresh RzIO with the same underlying bytes
	RzIO *io2 = rz_io_new();
	mu_assert_notnull(io2, "io2 new");
	RzIODesc *desc2 = rz_io_open_at(io2, "malloc://0x100", RZ_PERM_RW, 0, 0, NULL);
	mu_assert_notnull(desc2, "open malloc 2");
	mu_assert_true(rz_io_write_at(io2, 0x10, orig, sizeof(orig)), "init underlying bytes 2");
	io2->cached = RZ_PERM_R | RZ_PERM_W;

	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_true(rz_serialize_io_cache_load(db, io2, res), "load io cache");
	mu_assert_true(rz_list_empty(res), "no errors");
	mu_assert_eq(rz_pvector_len(&io2->cache), 4, "4 entries restored");

	const ut8 expect[10] = { 0x00, 0x01, 0xaa, 0xbb, 0xfe, 0xff, 0x00, 0xee, 0x10, 0x20 };
	ut8 got[10] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(io2, 0x10, got, sizeof(got)), "read patched region");
	mu_assert_memeq(got, expect, sizeof(expect), "overlapping patch order preserved");

	ut8 got_hi[4] = { 0 };
	size_t copied = 0;
	mu_assert_true(rz_io_cache_read(io2, 0xffffffff80001000ULL, got_hi, sizeof(got_hi), &copied), "read high addr");
	mu_assert_eq(copied, 4, "high addr bytes copied");
	mu_assert_memeq(got_hi, p3, sizeof(p3), "high addr bytes match");

	// Invalidate overlapping range and confirm original underlying bytes are restored
	int inv = rz_io_cache_invalidate(io2, 0x10, 0x1a);
	mu_assert_eq(inv, 3, "invalidated 3 overlapping entries");
	memset(got, 0, sizeof(got));
	mu_assert_true(rz_io_read_at_mapped(io2, 0x10, got, sizeof(got)), "read restored region");
	mu_assert_memeq(got, orig, sizeof(got), "original bytes restored after invalidate");

	rz_serialize_result_info_free(res);
	rz_io_free(io2);
	sdb_free(ref);
	sdb_free(db);
	rz_io_free(io);
	mu_end;
}

static bool test_io_cache_close_all_reuses_cache(void) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");
	mu_assert_notnull(rz_io_open_at(io, "malloc://0x20", RZ_PERM_RW, 0, 0, NULL), "open 1");
	io->cached = RZ_PERM_R | RZ_PERM_W;

	const ut8 p1[4] = { 0x90, 0x90, 0x90, 0x90 };
	mu_assert_true(rz_io_cache_write(io, 0, p1, sizeof(p1)), "write cache before close_all");
	mu_assert_true(rz_io_close_all(io), "close all");
	mu_assert_eq(rz_pvector_len(&io->cache), 0, "cache cleared by close_all");
	mu_assert_eq(io->cached, 0, "cached flag reset by close_all");

	mu_assert_notnull(rz_io_open_at(io, "malloc://0x20", RZ_PERM_RW, 0, 0, NULL), "open 2");
	io->cached = RZ_PERM_R | RZ_PERM_W;
	const ut8 p2[4] = { 0xcc, 0xcc, 0xcc, 0xcc };
	mu_assert_true(rz_io_cache_write(io, 0, p2, sizeof(p2)), "write cache after close_all");

	ut8 got[4] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(io, 0, got, sizeof(got)), "read after close_all");
	mu_assert_memeq(got, p2, sizeof(p2), "cache works after close_all");

	rz_io_free(io);
	mu_end;
}

static bool assert_invalid_sdb_fails(const char *k, const char *v, const char *msg) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");
	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "sdb new");
	sdb_set(db, k, v);

	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	bool ok = rz_serialize_io_cache_load(db, io, res);
	mu_assert_false(ok, msg);
	mu_assert_false(rz_list_empty(res), "error diagnostic recorded");
	mu_assert_eq(rz_pvector_len(&io->cache), 0, "no cache entries loaded on error");
	// Also verify NULL res path does not crash
	mu_assert_false(rz_serialize_io_cache_load(db, io, NULL), msg);

	rz_serialize_result_info_free(res);
	sdb_free(db);
	rz_io_free(io);
	return true;
}

static bool test_io_cache_serialize_invalid(void) {
	// Invalid keys
	mu_assert_true(assert_invalid_sdb_fails("abc", "{\"addr\":0,\"size\":1,\"data\":\"AA==\"}", "non-numeric key"), "non-numeric");
	mu_assert_true(assert_invalid_sdb_fails("-1", "{\"addr\":0,\"size\":1,\"data\":\"AA==\"}", "negative key"), "negative");
	mu_assert_true(assert_invalid_sdb_fails("1a", "{\"addr\":0,\"size\":1,\"data\":\"AA==\"}", "trailing garbage key"), "trailing");
	mu_assert_true(assert_invalid_sdb_fails("99999999999999999999999999", "{\"addr\":0,\"size\":1,\"data\":\"AA==\"}", "overflow key"), "overflow key");

	// Malformed JSON and missing/wrong fields
	mu_assert_true(assert_invalid_sdb_fails("0", "not json", "malformed json"), "malformed");
	mu_assert_true(assert_invalid_sdb_fails("0", "[1,2,3]", "json array"), "array");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"size\":1,\"data\":\"AA==\"}", "missing addr"), "missing addr");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"data\":\"AA==\"}", "missing size"), "missing size");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1}", "missing data"), "missing data");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":\"0\",\"size\":1,\"data\":\"AA==\"}", "addr wrong type"), "addr type");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":\"1\",\"data\":\"AA==\"}", "size wrong type"), "size type");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":123}", "data wrong type"), "data type");

	// Bounds and overflow checks
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":-10,\"size\":1,\"data\":\"AA==\"}", "negative addr"), "negative addr");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":-1,\"data\":\"AA==\"}", "negative size"), "negative size");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":0,\"data\":\"AA==\"}", "zero size"), "zero size");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":67108865,\"data\":\"AA==\"}", "oversize entry"), "oversize");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":18446744073709551613,\"size\":8,\"data\":\"AAAAAAAAAAA=\"}", "addr+size overflow"), "overflow");

	// Base64 validation and decoded length checks
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"\"}", "empty base64"), "empty b64");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"AA\"}", "unpadded non-multiple-of-4 base64"), "unpadded b64");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"AA=\"}", "malformed 3-char padded base64"), "malformed pad");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"!!!!\"}", "invalid base64 chars"), "bad b64 chars");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"A~-_\"}", "non-b64 ascii chars"), "non-b64 ascii");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"A\"}", "truncated 1-char b64"), "1-char b64");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"AA=A\"}", "padding mid-string"), "mid pad");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"A===\"}", "excess padding"), "excess pad");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":1,\"data\":\"AAAAAAAA\"}", "excess base64 length"), "excess len");
	mu_assert_true(assert_invalid_sdb_fails("0", "{\"addr\":0,\"size\":4,\"data\":\"AA==\"}", "decoded length mismatch"), "len mismatch");

	// Unknown JSON keys are ignored on otherwise valid entries
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");
	Sdb *extra_db = sdb_new0();
	sdb_set(extra_db, "0", "{\"addr\":0,\"size\":1,\"data\":\"AA==\",\"extra\":true}");
	mu_assert_true(rz_serialize_io_cache_load(extra_db, io, NULL), "unknown json field ignored");
	mu_assert_eq(rz_pvector_len(&io->cache), 1, "entry loaded with extra field");
	sdb_free(extra_db);

	// Duplicate numeric index keys ("0" and "00")
	Sdb *dup_db = sdb_new0();
	sdb_set(dup_db, "0", "{\"addr\":0,\"size\":1,\"data\":\"AA==\"}");
	sdb_set(dup_db, "00", "{\"addr\":1,\"size\":1,\"data\":\"AQ==\"}");
	RzSerializeResultInfo *res = rz_serialize_result_info_new();
	mu_assert_false(rz_serialize_io_cache_load(dup_db, io, res), "duplicate index rejected");
	mu_assert_false(rz_serialize_io_cache_load(dup_db, io, NULL), "duplicate index rejected with null res");
	mu_assert_eq(rz_pvector_len(&io->cache), 1, "existing cache untouched on key validation error");
	rz_serialize_result_info_free(res);
	sdb_free(dup_db);

	// Mid-load failure rolls back previously applied entries
	Sdb *rollback_db = sdb_new0();
	sdb_set(rollback_db, "0", "{\"addr\":0,\"size\":2,\"data\":\"kJA=\"}");
	sdb_set(rollback_db, "1", "{\"addr\":2,\"size\":2,\"data\":\"!!!!\"}");
	res = rz_serialize_result_info_new();
	mu_assert_false(rz_serialize_io_cache_load(rollback_db, io, res), "partial failure returns false");
	mu_assert_eq(rz_pvector_len(&io->cache), 0, "partial cache rolled back");
	rz_serialize_result_info_free(res);
	sdb_free(rollback_db);

	rz_io_free(io);
	mu_end;
}

static bool test_io_cache_skip_committed_on_save(void) {
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "io new");
	mu_assert_notnull(rz_io_open_at(io, "malloc://0x20", RZ_PERM_RW, 0, 0, NULL), "open malloc");
	io->cached = RZ_PERM_R | RZ_PERM_W;

	const ut8 p_commit[2] = { 0xaa, 0xbb };
	const ut8 p_dirty[2] = { 0xcc, 0xdd };
	mu_assert_true(rz_io_cache_write(io, 0x0, p_commit, sizeof(p_commit)), "write commit patch");
	rz_io_cache_commit(io, 0x0, 0x2);
	mu_assert_true(rz_io_cache_write(io, 0x4, p_dirty, sizeof(p_dirty)), "write dirty patch");

	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "sdb new");
	rz_serialize_io_cache_save(db, io);

	Sdb *ref = sdb_new0();
	mu_assert_notnull(ref, "ref sdb");
	sdb_set(ref, "0", "{\"addr\":4,\"size\":2,\"data\":\"zN0=\"}");
	assert_sdb_eq(db, ref, "committed cache entry skipped on save");

	sdb_free(ref);
	sdb_free(db);
	rz_io_free(io);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_io_cache_serialize_empty);
	mu_run_test(test_io_cache_serialize_roundtrip_overlapping);
	mu_run_test(test_io_cache_close_all_reuses_cache);
	mu_run_test(test_io_cache_serialize_invalid);
	mu_run_test(test_io_cache_skip_committed_on_save);
	return tests_passed != tests_run;
}

mu_main(all_tests)
