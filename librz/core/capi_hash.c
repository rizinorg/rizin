// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include <rz_hash.h>
#include <rz_util/ht_sp.h>
#include <rz_util/ht_up.h>
#include <rz_util/rz_file.h>
#include <rz_util/rz_path.h>
#include <rz_util/rz_str.h>
#include <rz_util/rz_strbuf.h>
#include <rz_vector.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include "core_private.h"

#define API_HASH_MAX_DIGEST_SIZE  8
#define API_HASH_MAX_OP_IMMS      16
#define API_HASH_MAX_INSN_SIZE    32
#define API_HASH_SCAN_CHUNK_SIZE  (64U * 1024U)
#define API_HASH_MIN_SCAN_IMM     0x10000U
#define API_HASH_SIGNEXT32_SHIFT  32
#define API_HASH_DLL_EXT          ".dll"
#define API_HASH_DRV_EXT          ".drv"
#define API_HASH_EXE_EXT          ".exe"
#define API_HASH_SYS_EXT          ".sys"
#define API_HASH_SDB_EXT          ".sdb"
#define API_HASH_TXT_EXT          ".txt"
#define API_HASH_SDB_TXT_EXT      ".sdb.txt"
#define API_HASH_RZAH_EXT         ".rzah"
#define API_HASH_DIR_NAME         "api_hash"
#define API_HASH_CFG_DB           "analysis.apihash.db"
#define API_HASH_CFG_WORDLIST     "analysis.apihash.wordlist"
#define API_HASH_DEFAULT_VAL      "1"
#define API_HASH_WIN_TYPES_PREFIX "functions-windows"
#define API_HASH_WIN_TYPES_VALUE  "func"
#define API_HASH_WIN_GENERIC_DLL  "windows"
#define API_HASH_CUSTOM_DLL_NAME  "custom"
#define API_HASH_ALGO_ALL         "all"
#define API_HASH_ALGO_ROR13       "ror13"
#define API_HASH_ALGO_ROR13_MSF   "ror13_msf"
#define API_HASH_ALGO_FLETCHER32  "fletcher32"
#define API_HASH_ALGO_MURMUR3     "murmur3-x86-32"
#define API_HASH_ALGO_MURMUR3_SH  "murmur3"
#define API_HASH_ALGO_XXHASH32    "xxhash32"

typedef enum {
	API_HASH_READ_BE32 = 0,
	API_HASH_READ_LE32,
	API_HASH_READ_BE64_LOW32,
	API_HASH_READ_ROR13_MSF,
	API_HASH_READ_MURMUR3_32,
	API_HASH_READ_XXHASH32,
} ApiHashReadMode;

typedef struct {
	const char *name;
	const char *plugin_name;
	const char *description;
	ApiHashReadMode read_mode;
} ApiHashAlgoSpec;

typedef struct {
	char *name;
	const RzHashPlugin *plugin;
	ApiHashReadMode read_mode;
	ut32 seed;
	bool has_seed;
} ApiHashActiveAlgo;

typedef struct {
	char *name; ///< Normalized DLL name, e.g. "kernel32.dll"
	ut32 ror13_utf16_hash; ///< Cached ROR13(UTF-16LE(UPPER(name) + NUL))
	bool has_ror13_hash;
} ApiHashDll;

typedef struct {
	char *name; ///< Export name, e.g. "LoadLibraryA"
	RzVector /*<ut32>*/ dll_indices; ///< Indices into dict->dlls exporting this name
} ApiHashExport;

typedef struct {
	RzPVector /*<ApiHashDll *>*/ *dlls;
	HtSP /*<void *>*/ *dll_by_lower;
	RzPVector /*<ApiHashExport *>*/ *exports;
	HtSP /*<ApiHashExport *>*/ *export_by_name;
} ApiHashDict;

typedef struct {
	ut32 export_idx;
	ut32 dll_idx;
} ApiHashIndexEntry;

typedef struct {
	char *key; ///< Cache key "<algo_name>|<lowercase>|<include_dll_prefix>"
	char *algo_name; ///< Resolved algorithm name
	HtUP /*<RzVector<ApiHashIndexEntry> *>*/ *index; ///< Raw (un-XORed) ut32 digest -> entries
} ApiHashAlgoIndex;

typedef struct rzah_db_t RzahDb;

struct rz_core_api_hash_db_t {
	ApiHashDict *dict;
	RzPVector /*<ApiHashAlgoIndex *>*/ *algo_indexes;
	HtSP /*<ApiHashAlgoIndex *>*/ *algo_index_by_key;
	RzPVector /*<RzahDb *>*/ *rzah_dbs;
	char *algo_filter;
	char *dll_filter_stem;
	ut64 xor_key;
	ut64 seed;
	bool has_seed;
};

static const ApiHashAlgoSpec builtin_algos[] = {
	{ API_HASH_ALGO_ROR13, API_HASH_ALGO_ROR13, "ROR13 shellcode API hash", API_HASH_READ_BE32 },
	{ API_HASH_ALGO_ROR13_MSF, API_HASH_ALGO_ROR13, "Metasploit ROR13 (UTF-16LE upper DLL + export)", API_HASH_READ_ROR13_MSF },
	{ "djb2", "djb2", "DJB2 hash (low 32 bits)", API_HASH_READ_BE64_LOW32 },
	{ "fnv1a", "fnv1a", "FNV-1a 32-bit hash", API_HASH_READ_BE32 },
	{ "crc32", "crc32", "CRC-32 (IEEE 802.3)", API_HASH_READ_BE32 },
	{ "crc32c", "crc32c", "CRC-32C (Castagnoli)", API_HASH_READ_BE32 },
	{ API_HASH_ALGO_MURMUR3, API_HASH_ALGO_MURMUR3, "MurmurHash3 x86 32-bit (supports murmur3[:<seed>])", API_HASH_READ_MURMUR3_32 },
	{ API_HASH_ALGO_XXHASH32, API_HASH_ALGO_XXHASH32, "xxHash32 (supports xxhash32[:<seed>])", API_HASH_READ_XXHASH32 },
	{ "adler32", "adler32", "Adler-32 checksum", API_HASH_READ_LE32 },
	{ "jenkins", "jenkins", "Jenkins one-at-a-time 32-bit hash", API_HASH_READ_BE32 },
};

static void api_hash_active_algo_free(void *ptr) {
	ApiHashActiveAlgo *a = ptr;
	free(a->name);
	free(a);
}

static void api_hash_algo_index_free(void *ptr) {
	ApiHashAlgoIndex *ai = ptr;
	if (!ai) {
		return;
	}
	free(ai->key);
	free(ai->algo_name);
	ht_up_free(ai->index);
	free(ai);
}

static void api_hash_dll_free(void *ptr) {
	ApiHashDll *d = ptr;
	free(d->name);
	free(d);
}

static void api_hash_export_free(void *ptr) {
	ApiHashExport *e = ptr;
	free(e->name);
	rz_vector_fini(&e->dll_indices);
	free(e);
}

static void api_hash_dict_free(ApiHashDict *dict) {
	ht_sp_free(dict->export_by_name);
	rz_pvector_free(dict->exports);
	ht_sp_free(dict->dll_by_lower);
	rz_pvector_free(dict->dlls);
	free(dict);
}

static ApiHashDict *api_hash_dict_new(void) {
	ApiHashDict *dict = RZ_NEW0(ApiHashDict);
	if (!dict) {
		return NULL;
	}
	dict->dlls = rz_pvector_new(api_hash_dll_free);
	dict->dll_by_lower = ht_sp_new(HT_STR_DUP, NULL, NULL);
	dict->exports = rz_pvector_new(api_hash_export_free);
	dict->export_by_name = ht_sp_new(HT_STR_DUP, NULL, NULL);
	if (!dict->dlls || !dict->dll_by_lower || !dict->exports || !dict->export_by_name) {
		api_hash_dict_free(dict);
		return NULL;
	}
	return dict;
}

/**
 * \brief Free a resolved API hash match.
 */
RZ_API void rz_core_api_hash_match_free(RZ_NULLABLE RzCoreApiHashMatch *match) {
	if (!match) {
		return;
	}
	free(match->algo);
	free(match->dll);
	free(match->name);
	free(match);
}

static RzCoreApiHashMatch *api_hash_match_new(ut64 addr, ut64 hash, ut8 bits, const char *algo,
	const char *dll, const char *name) {
	RzCoreApiHashMatch *m = RZ_NEW0(RzCoreApiHashMatch);
	if (!m) {
		return NULL;
	}
	m->addr = addr;
	m->hash = hash;
	m->bits = bits;
	m->algo = rz_str_dup(algo);
	m->dll = rz_str_dup(dll);
	m->name = rz_str_dup(name);
	if (!m->algo || !m->dll || !m->name) {
		rz_core_api_hash_match_free(m);
		return NULL;
	}
	return m;
}

static int api_hash_match_cmp(const void *a, const void *b, void *user) {
	(void)user;
	const RzCoreApiHashMatch *ma = a;
	const RzCoreApiHashMatch *mb = b;
	if (ma->addr != mb->addr) {
		return ma->addr < mb->addr ? -1 : 1;
	}
	int c = strcmp(ma->algo, mb->algo);
	if (c != 0) {
		return c;
	}
	c = strcmp(ma->dll, mb->dll);
	if (c != 0) {
		return c;
	}
	c = strcmp(ma->name, mb->name);
	if (c != 0) {
		return c;
	}
	if (ma->hash != mb->hash) {
		return ma->hash < mb->hash ? -1 : 1;
	}
	if (ma->bits != mb->bits) {
		return ma->bits < mb->bits ? -1 : 1;
	}
	return 0;
}

static void api_hash_matches_sort_dedup(RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	rz_pvector_sort(matches, api_hash_match_cmp, NULL);
	size_t n = rz_pvector_len(matches);
	if (n < 2) {
		return;
	}
	size_t w = 1;
	for (size_t r = 1; r < n; r++) {
		RzCoreApiHashMatch *prev = rz_pvector_at(matches, w - 1);
		RzCoreApiHashMatch *cur = rz_pvector_at(matches, r);
		if (api_hash_match_cmp(prev, cur, NULL) == 0) {
			rz_core_api_hash_match_free(cur);
			continue;
		}
		if (w != r) {
			rz_pvector_set(matches, w, cur);
		}
		w++;
	}
	while (rz_pvector_len(matches) > w) {
		rz_pvector_pop(matches);
	}
}

static int str_cmp_cb(const void *a, const void *b, void *user);
static bool api_hash_dll_matches_filter(const char *dll_name, RZ_NULLABLE const char *filter_stem);

#define RZAH_MAGIC                 "RZAH"
#define RZAH_VERSION               1
#define RZAH_HEADER_SIZE           168
#define RZAH_BUCKET_COUNT          65537U
#define RZAH_ALGO_SIZE             24U
#define RZAH_LIB_SIZE              4U
#define RZAH_SYM_SIZE              12U
#define RZAH_LIB_LIST_SIZE         4U
#define RZAH_SYM32_ENTRY_SIZE      12U
#define RZAH_DLL32_ENTRY_SIZE      16U
#define RZAH_SYM64_ENTRY_SIZE      16U
#define RZAH_DLL64_ENTRY_SIZE      24U
#define RZAH_ALGO_FLAG_LOW_ENTROPY 1U

struct rzah_db_t {
	RzMmap *mmap;
	const ut8 *buf;
	ut64 len;
	ut32 algo_count;
	ut32 lib_count;
	ut32 sym_count;
	ut32 lib_list_count;
	ut32 sym32_count;
	ut32 dll32_count;
	ut32 sym64_count;
	ut32 dll64_count;
	ut64 algos_off;
	ut64 libs_off;
	ut64 syms_off;
	ut64 lib_lists_off;
	ut64 sym32_buckets_off;
	ut64 sym32_entries_off;
	ut64 dll32_buckets_off;
	ut64 dll32_entries_off;
	ut64 sym64_buckets_off;
	ut64 sym64_entries_off;
	ut64 dll64_buckets_off;
	ut64 dll64_entries_off;
	ut64 strings_off;
	ut64 strings_size;
};

static bool rzah_check_range(ut64 file_len, ut64 off, ut64 count, ut64 elem_sz) {
	if (count == 0) {
		return true;
	}
	if (UT64_MUL_OVFCHK(count, elem_sz)) {
		return false;
	}
	ut64 bytes = count * elem_sz;
	if (off < RZAH_HEADER_SIZE || UT64_ADD_OVFCHK(off, bytes) || off + bytes > file_len) {
		return false;
	}
	return true;
}

static bool rzah_check_buckets(const ut8 *buf, ut64 file_len, ut64 buckets_off, ut32 count) {
	if (count == 0) {
		return true;
	}
	if (!rzah_check_range(file_len, buckets_off, RZAH_BUCKET_COUNT, sizeof(ut32))) {
		return false;
	}
	const ut8 *p = buf + buckets_off;
	ut32 prev = rz_read_le32(p);
	if (prev != 0) {
		return false;
	}
	for (ut32 i = 1; i < RZAH_BUCKET_COUNT; i++) {
		ut32 cur = rz_read_le32(p + ((ut64)i * sizeof(ut32)));
		if (cur < prev || cur > count) {
			return false;
		}
		prev = cur;
	}
	return prev == count;
}

static const char *rzah_str(const RzahDb *db, ut32 off) {
	if ((ut64)off >= db->strings_size) {
		return NULL;
	}
	return (const char *)(db->buf + db->strings_off + off);
}

static void rzah_db_free(void *ptr) {
	RzahDb *db = ptr;
	if (!db) {
		return;
	}
	rz_file_mmap_free(db->mmap);
	free(db);
}

static RzahDb *rzah_db_open(const char *path) {
	if (!rz_file_is_regular(path)) {
		return NULL;
	}
	RzMmap *mm = rz_file_mmap(path, O_RDONLY, 0, 0);
	if (!mm) {
		return NULL;
	}
	if (!mm->buf || mm->len == UT64_MAX || mm->len < RZAH_HEADER_SIZE) {
		RZ_LOG_WARN("api_hash: ignoring invalid RZAH database '%s'\n", path);
		rz_file_mmap_free(mm);
		return NULL;
	}
	RzahDb *db = RZ_NEW0(RzahDb);
	if (!db) {
		rz_file_mmap_free(mm);
		return NULL;
	}
	db->mmap = mm;
	db->buf = mm->buf;
	db->len = mm->len;

	const ut8 *h = db->buf;
	if (memcmp(h, RZAH_MAGIC, 4) != 0 || rz_read_le16(h + 4) != RZAH_VERSION) {
		goto err;
	}
	db->algo_count = rz_read_le32(h + 8);
	db->lib_count = rz_read_le32(h + 12);
	db->sym_count = rz_read_le32(h + 16);
	db->lib_list_count = rz_read_le32(h + 20);
	ut64 sym32_c = rz_read_le64(h + 24);
	ut64 dll32_c = rz_read_le64(h + 32);
	ut64 sym64_c = rz_read_le64(h + 40);
	ut64 dll64_c = rz_read_le64(h + 48);
	if (db->algo_count > UT16_MAX || sym32_c > UT32_MAX || dll32_c > UT32_MAX || sym64_c > UT32_MAX || dll64_c > UT32_MAX) {
		goto err;
	}
	db->sym32_count = (ut32)sym32_c;
	db->dll32_count = (ut32)dll32_c;
	db->sym64_count = (ut32)sym64_c;
	db->dll64_count = (ut32)dll64_c;

	db->algos_off = rz_read_le64(h + 56);
	db->libs_off = rz_read_le64(h + 64);
	db->syms_off = rz_read_le64(h + 72);
	db->lib_lists_off = rz_read_le64(h + 80);
	db->sym32_buckets_off = rz_read_le64(h + 88);
	db->sym32_entries_off = rz_read_le64(h + 96);
	db->dll32_buckets_off = rz_read_le64(h + 104);
	db->dll32_entries_off = rz_read_le64(h + 112);
	db->sym64_buckets_off = rz_read_le64(h + 120);
	db->sym64_entries_off = rz_read_le64(h + 128);
	db->dll64_buckets_off = rz_read_le64(h + 136);
	db->dll64_entries_off = rz_read_le64(h + 144);
	db->strings_off = rz_read_le64(h + 152);
	db->strings_size = rz_read_le64(h + 160);

	if (db->strings_size == 0 ||
		!rzah_check_range(db->len, db->strings_off, db->strings_size, 1) ||
		db->buf[db->strings_off + db->strings_size - 1] != '\0') {
		goto err;
	}
	if (!rzah_check_range(db->len, db->algos_off, db->algo_count, RZAH_ALGO_SIZE) ||
		!rzah_check_range(db->len, db->libs_off, db->lib_count, RZAH_LIB_SIZE) ||
		!rzah_check_range(db->len, db->syms_off, db->sym_count, RZAH_SYM_SIZE) ||
		!rzah_check_range(db->len, db->lib_lists_off, db->lib_list_count, RZAH_LIB_LIST_SIZE) ||
		!rzah_check_range(db->len, db->sym32_entries_off, db->sym32_count, RZAH_SYM32_ENTRY_SIZE) ||
		!rzah_check_range(db->len, db->dll32_entries_off, db->dll32_count, RZAH_DLL32_ENTRY_SIZE) ||
		!rzah_check_range(db->len, db->sym64_entries_off, db->sym64_count, RZAH_SYM64_ENTRY_SIZE) ||
		!rzah_check_range(db->len, db->dll64_entries_off, db->dll64_count, RZAH_DLL64_ENTRY_SIZE)) {
		goto err;
	}
	if (!rzah_check_buckets(db->buf, db->len, db->sym32_buckets_off, db->sym32_count) ||
		!rzah_check_buckets(db->buf, db->len, db->dll32_buckets_off, db->dll32_count) ||
		!rzah_check_buckets(db->buf, db->len, db->sym64_buckets_off, db->sym64_count) ||
		!rzah_check_buckets(db->buf, db->len, db->dll64_buckets_off, db->dll64_count)) {
		goto err;
	}
	for (ut32 i = 0; i < db->algo_count; i++) {
		const ut8 *a = db->buf + db->algos_off + ((ut64)i * RZAH_ALGO_SIZE);
		ut32 name_off = rz_read_le32(a);
		ut32 desc_off = rz_read_le32(a + 4);
		ut8 bits = a[8];
		if (!rzah_str(db, name_off) || !rzah_str(db, desc_off) || (bits != 32 && bits != 64)) {
			goto err;
		}
	}
	return db;

err:
	RZ_LOG_WARN("api_hash: ignoring invalid RZAH database '%s'\n", path);
	rzah_db_free(db);
	return NULL;
}

static bool rzah_algo_matches(const RzahDb *db, ut16 algo_id, RZ_NULLABLE const char *algo_filter,
	ut64 seed, bool has_seed, const char **out_name, ut8 *out_bits) {
	if (algo_id >= db->algo_count) {
		return false;
	}
	const ut8 *a = db->buf + db->algos_off + ((ut64)algo_id * RZAH_ALGO_SIZE);
	const char *name = rzah_str(db, rz_read_le32(a));
	if (!name) {
		return false;
	}
	if (RZ_STR_ISEMPTY(algo_filter)) {
		if (rz_read_le16(a + 10) & RZAH_ALGO_FLAG_LOW_ENTROPY) {
			return false;
		}
	} else {
		size_t flen = strlen(algo_filter);
		bool exact = RZ_STR_EQ(algo_filter, name);
		bool prefixed = has_seed && strncmp(name, algo_filter, flen) == 0 && name[flen] == ':';
		if (!exact && !prefixed) {
			return false;
		}
	}
	if (has_seed && rz_read_le64(a + 16) != seed) {
		return false;
	}
	if (out_name) {
		*out_name = name;
	}
	if (out_bits) {
		*out_bits = a[8];
	}
	return true;
}

static bool rzah_dbs_has_algo(const RzPVector /*<RzahDb *>*/ *dbs, const char *algo_name,
	ut64 seed, bool has_seed) {
	if (!dbs || RZ_STR_ISEMPTY(algo_name)) {
		return false;
	}
	void **it;
	rz_pvector_foreach (dbs, it) {
		const RzahDb *db = *it;
		for (ut32 i = 0; i < db->algo_count; i++) {
			if (rzah_algo_matches(db, (ut16)i, algo_name, seed, has_seed, NULL, NULL)) {
				return true;
			}
		}
	}
	return false;
}

static void rzah_emit_sym(const RzahDb *db, ut64 addr, ut64 query_hash, ut8 bits,
	const char *algo_name, ut32 sym_id, ut32 explicit_lib_id, bool has_lib_id,
	RZ_NULLABLE const char *dll_filter_stem, RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	if (sym_id >= db->sym_count) {
		return;
	}
	const ut8 *s = db->buf + db->syms_off + ((ut64)sym_id * RZAH_SYM_SIZE);
	const char *sym_name = rzah_str(db, rz_read_le32(s));
	if (!sym_name) {
		return;
	}
	if (has_lib_id) {
		if (explicit_lib_id >= db->lib_count) {
			return;
		}
		const char *dll = rzah_str(db, rz_read_le32(db->buf + db->libs_off + ((ut64)explicit_lib_id * RZAH_LIB_SIZE)));
		if (!dll || !api_hash_dll_matches_filter(dll, dll_filter_stem)) {
			return;
		}
		RzCoreApiHashMatch *m = api_hash_match_new(addr, query_hash, bits, algo_name, dll, sym_name);
		if (m && !rz_pvector_push(matches, m)) {
			rz_core_api_hash_match_free(m);
		}
		return;
	}
	ut32 ll_off = rz_read_le32(s + 4);
	ut16 ll_cnt = rz_read_le16(s + 8);
	if (ll_cnt == 0) {
		if (!api_hash_dll_matches_filter(API_HASH_CUSTOM_DLL_NAME, dll_filter_stem)) {
			return;
		}
		RzCoreApiHashMatch *m = api_hash_match_new(addr, query_hash, bits, algo_name, API_HASH_CUSTOM_DLL_NAME, sym_name);
		if (m && !rz_pvector_push(matches, m)) {
			rz_core_api_hash_match_free(m);
		}
		return;
	}
	if ((ut64)ll_off + ll_cnt > db->lib_list_count) {
		return;
	}
	for (ut16 i = 0; i < ll_cnt; i++) {
		ut32 lib_id = rz_read_le32(db->buf + db->lib_lists_off + (((ut64)ll_off + i) * RZAH_LIB_LIST_SIZE));
		if (lib_id >= db->lib_count) {
			continue;
		}
		const char *dll = rzah_str(db, rz_read_le32(db->buf + db->libs_off + ((ut64)lib_id * RZAH_LIB_SIZE)));
		if (!dll || !api_hash_dll_matches_filter(dll, dll_filter_stem)) {
			continue;
		}
		RzCoreApiHashMatch *m = api_hash_match_new(addr, query_hash, bits, algo_name, dll, sym_name);
		if (m && !rz_pvector_push(matches, m)) {
			rz_core_api_hash_match_free(m);
		}
	}
}

static void rzah_search_table(const RzahDb *db, ut64 buckets_off, ut64 entries_off, ut32 count,
	ut32 elem_sz, bool is64, bool has_lib, ut64 needle, ut64 query_hash,
	const RzVector /*<ut64>*/ *addrs, ut64 single_addr,
	RZ_NULLABLE const char *algo_filter, ut64 seed, bool has_seed,
	RZ_NULLABLE const char *dll_filter_stem, RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	if (count == 0) {
		return;
	}
	ut32 bidx = is64 ? (ut32)(needle >> 48) : (ut32)((needle >> 16) & 0xFFFFU);
	ut32 lo = rz_read_le32(db->buf + buckets_off + ((ut64)bidx * sizeof(ut32)));
	ut32 bucket_hi = rz_read_le32(db->buf + buckets_off + (((ut64)bidx + 1) * sizeof(ut32)));
	ut32 hi = bucket_hi;
	while (lo < hi) {
		ut32 mid = lo + (hi - lo) / 2;
		const ut8 *e = db->buf + entries_off + ((ut64)mid * elem_sz);
		ut64 hv = is64 ? rz_read_le64(e) : (ut64)rz_read_le32(e);
		if (hv < needle) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	for (ut32 i = lo; i < bucket_hi; i++) {
		const ut8 *e = db->buf + entries_off + ((ut64)i * elem_sz);
		ut64 hv = is64 ? rz_read_le64(e) : (ut64)rz_read_le32(e);
		if (hv != needle) {
			break;
		}
		ut16 algo_id = is64 ? rz_read_le16(e + 8) : rz_read_le16(e + 4);
		ut32 sym_id = is64 ? rz_read_le32(e + 12) : rz_read_le32(e + 8);
		ut32 lib_id = 0;
		if (has_lib) {
			lib_id = is64 ? rz_read_le32(e + 16) : rz_read_le32(e + 12);
		}
		const char *algo_name = NULL;
		ut8 bits = 32;
		if (!rzah_algo_matches(db, algo_id, algo_filter, seed, has_seed, &algo_name, &bits)) {
			continue;
		}
		if (addrs) {
			for (size_t k = 0; k < rz_vector_len(addrs); k++) {
				const ut64 *ap = rz_vector_index_ptr(addrs, k);
				rzah_emit_sym(db, *ap, query_hash, bits, algo_name, sym_id, lib_id, has_lib, dll_filter_stem, matches);
			}
		} else {
			rzah_emit_sym(db, single_addr, query_hash, bits, algo_name, sym_id, lib_id, has_lib, dll_filter_stem, matches);
		}
	}
}

static void rzah_db_lookup_one(const RzahDb *db, ut64 query_hash,
	const RzVector /*<ut64>*/ *addrs, ut64 single_addr, ut64 xor_key,
	RZ_NULLABLE const char *algo_filter, ut64 seed, bool has_seed,
	RZ_NULLABLE const char *dll_filter_stem, RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	if (query_hash <= UT32_MAX) {
		ut64 needle32 = (ut64)((ut32)query_hash ^ (ut32)xor_key);
		rzah_search_table(db, db->sym32_buckets_off, db->sym32_entries_off, db->sym32_count,
			RZAH_SYM32_ENTRY_SIZE, false, false, needle32, query_hash, addrs, single_addr,
			algo_filter, seed, has_seed, dll_filter_stem, matches);
		rzah_search_table(db, db->dll32_buckets_off, db->dll32_entries_off, db->dll32_count,
			RZAH_DLL32_ENTRY_SIZE, false, true, needle32, query_hash, addrs, single_addr,
			algo_filter, seed, has_seed, dll_filter_stem, matches);
	}
	ut64 needle64 = query_hash ^ xor_key;
	rzah_search_table(db, db->sym64_buckets_off, db->sym64_entries_off, db->sym64_count,
		RZAH_SYM64_ENTRY_SIZE, true, false, needle64, query_hash, addrs, single_addr,
		algo_filter, seed, has_seed, dll_filter_stem, matches);
	rzah_search_table(db, db->dll64_buckets_off, db->dll64_entries_off, db->dll64_count,
		RZAH_DLL64_ENTRY_SIZE, true, true, needle64, query_hash, addrs, single_addr,
		algo_filter, seed, has_seed, dll_filter_stem, matches);
}

static void rzah_load_path(RzPVector /*<RzahDb *>*/ *out, const char *path) {
	if (RZ_STR_ISEMPTY(path)) {
		return;
	}
	if (rz_file_is_directory(path)) {
		RzList /*<char *>*/ *files = rz_sys_dir(path);
		if (!files) {
			return;
		}
		rz_list_sort(files, str_cmp_cb, NULL);
		RzListIter *it;
		char *fname;
		rz_list_foreach (files, it, fname) {
			if (!rz_str_endswith_icase(fname, API_HASH_RZAH_EXT)) {
				continue;
			}
			char *full = rz_file_path_join(path, fname);
			if (!full) {
				continue;
			}
			RzahDb *db = rzah_db_open(full);
			free(full);
			if (db && !rz_pvector_push(out, db)) {
				rzah_db_free(db);
			}
		}
		rz_list_free(files);
		return;
	}
	RzahDb *db = rzah_db_open(path);
	if (db && !rz_pvector_push(out, db)) {
		rzah_db_free(db);
	}
}

static void rzah_load_default_dirs(RzCore *core, RzPVector /*<RzahDb *>*/ *out) {
	char *sys_fmt = rz_path_system(core->sys_path, RZ_SDB_FORMAT);
	if (sys_fmt) {
		char *sys_dir = rz_file_path_join(sys_fmt, API_HASH_DIR_NAME);
		if (sys_dir) {
			rzah_load_path(out, sys_dir);
			free(sys_dir);
		}
		free(sys_fmt);
	}
	char *home_fmt = rz_path_home_prefix(RZ_SDB_FORMAT);
	if (home_fmt) {
		char *home_dir = rz_file_path_join(home_fmt, API_HASH_DIR_NAME);
		if (home_dir) {
			rzah_load_path(out, home_dir);
			free(home_dir);
		}
		free(home_fmt);
	}
}

static RzPVector /*<RzahDb *>*/ *rzah_dbs_load(RzCore *core, RZ_NULLABLE const RzCoreApiHashOptions *options) {
	RzPVector /*<RzahDb *>*/ *dbs = rz_pvector_new(rzah_db_free);
	if (!dbs) {
		return NULL;
	}
	const char *cfg_db = (options && RZ_STR_ISNOTEMPTY(options->db_path))
		? options->db_path
		: (core->config ? rz_config_get_string(core->config, API_HASH_CFG_DB) : NULL);
	if (RZ_STR_ISNOTEMPTY(cfg_db)) {
		RzList /*<char *>*/ *parts = rz_str_split_duplist(cfg_db, RZ_SYS_ENVSEP, true);
		if (parts) {
			RzListIter *it;
			char *part;
			rz_list_foreach (parts, it, part) {
				rzah_load_path(dbs, part);
			}
			rz_list_free(parts);
		}
	}
	if (options && RZ_STR_ISNOTEMPTY(options->api_hash_dir)) {
		rzah_load_path(dbs, options->api_hash_dir);
	} else if (RZ_STR_ISEMPTY(cfg_db) && (!options || RZ_STR_ISEMPTY(options->dll_dir))) {
		rzah_load_default_dirs(core, dbs);
	}
	return dbs;
}

typedef struct {
	const RzPVector /*<RzahDb *>*/ *dbs;
	ut64 xor_key;
	const char *algo_filter;
	ut64 seed;
	bool has_seed;
	const char *dll_filter_stem;
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches;
} RzahTargetsCtx;

static bool rzah_targets_cb(void *user, const ut64 key, const void *value) {
	RzahTargetsCtx *ctx = user;
	const RzVector /*<ut64>*/ *addrs = value;
	void **it;
	rz_pvector_foreach (ctx->dbs, it) {
		const RzahDb *db = *it;
		rzah_db_lookup_one(db, key, addrs, UT64_MAX, ctx->xor_key, ctx->algo_filter,
			ctx->seed, ctx->has_seed, ctx->dll_filter_stem, ctx->matches);
	}
	return true;
}

static bool api_hash_is_builtin_compatible(RzHash *hash, const char *name, ut64 seed, bool has_seed) {
	if (RZ_STR_ISEMPTY(name)) {
		return false;
	}
	if (has_seed) {
		if (seed > UT32_MAX) {
			return false;
		}
		if (RZ_STR_EQ(name, API_HASH_ALGO_MURMUR3) || RZ_STR_EQ(name, API_HASH_ALGO_XXHASH32)) {
			return true;
		}
		const RzHashPlugin *plugin = rz_hash_plugin_by_name(hash, name);
		return plugin && plugin->set_seed != NULL;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(builtin_algos); i++) {
		if (RZ_STR_EQ(name, builtin_algos[i].name)) {
			return true;
		}
	}
	const RzHashPlugin *plugin = rz_hash_plugin_by_name(hash, name);
	if (!plugin) {
		return false;
	}
	void *ctx = plugin->context_new();
	if (!ctx) {
		return false;
	}
	RzHashSize dsize = plugin->digest_size(ctx);
	plugin->context_free(ctx);
	return dsize == sizeof(ut32) || dsize == sizeof(ut64);
}

static bool api_hash_parse_algo_filter(RZ_NULLABLE const char *algo_name, ut32 opt_seed,
	char **out_base, ut64 *out_seed, bool *out_has_seed, bool *out_select_all) {
	*out_base = NULL;
	*out_seed = opt_seed;
	*out_has_seed = opt_seed != 0;
	*out_select_all = RZ_STR_ISEMPTY(algo_name) || RZ_STR_EQ(algo_name, API_HASH_ALGO_ALL);
	if (*out_select_all) {
		return true;
	}
	const char *colon = strchr(algo_name, ':');
	if (colon) {
		if (colon == algo_name) {
			RZ_LOG_ERROR("api_hash: empty algorithm name in '%s'\n", algo_name);
			return false;
		}
		const char *seed_str = colon + 1;
		if (RZ_STR_ISEMPTY(seed_str) || isspace((unsigned char)seed_str[0]) ||
			seed_str[0] == '-' || seed_str[0] == '+') {
			RZ_LOG_ERROR("api_hash: invalid seed '%s'\n", seed_str);
			return false;
		}
		errno = 0;
		char *end = NULL;
		unsigned long long val = strtoull(seed_str, &end, 0);
		if (errno == ERANGE || !end || end == seed_str || *end != '\0') {
			RZ_LOG_ERROR("api_hash: invalid seed '%s'\n", seed_str);
			return false;
		}
		*out_seed = (ut64)val;
		*out_has_seed = true;
		*out_base = rz_str_ndup(algo_name, (size_t)(colon - algo_name));
	} else {
		*out_base = rz_str_dup(algo_name);
	}
	if (!*out_base) {
		return false;
	}
	if (RZ_STR_EQ(*out_base, API_HASH_ALGO_MURMUR3_SH)) {
		free(*out_base);
		*out_base = rz_str_dup(API_HASH_ALGO_MURMUR3);
		return *out_base != NULL;
	}
	return true;
}

static bool api_hash_compute_raw(const RzHashPlugin *plugin, void *ctx, ApiHashReadMode mode,
	ut32 seed, bool has_seed, const ut8 *data, size_t len, ut32 *out) {
	if (mode == API_HASH_READ_MURMUR3_32) {
		*out = rz_hash_murmur3_x86_32(data, len, seed);
		return true;
	}
	if (mode == API_HASH_READ_XXHASH32) {
		*out = rz_hash_xxhash_seeded(data, len, seed);
		return true;
	}
	ut8 digest[API_HASH_MAX_DIGEST_SIZE] = { 0 };
	if (!plugin->init(ctx)) {
		return false;
	}
	if (has_seed && plugin->set_seed && !plugin->set_seed(ctx, seed)) {
		return false;
	}
	if (!plugin->update(ctx, data, len) || !plugin->final(ctx, digest)) {
		return false;
	}
	switch (mode) {
	case API_HASH_READ_LE32:
		*out = rz_read_le32(digest);
		return true;
	case API_HASH_READ_BE64_LOW32:
		*out = (ut32)rz_read_be64(digest);
		return true;
	case API_HASH_READ_BE32:
	case API_HASH_READ_ROR13_MSF:
	default:
		*out = rz_read_be32(digest);
		return true;
	}
}

static bool api_hash_compute_dll_utf16_ror13(const RzHashPlugin *plugin, void *ctx,
	const char *dll_name, ut32 *out) {
	size_t len = strlen(dll_name);
	size_t utf16_len = (len + 1) * sizeof(ut16);
	ut8 *buf = calloc(utf16_len, 1);
	if (!buf) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		ut16 ch = (ut16)(unsigned char)toupper((unsigned char)dll_name[i]);
		rz_write_le16(buf + (i * sizeof(ut16)), ch);
	}
	bool ok = api_hash_compute_raw(plugin, ctx, API_HASH_READ_BE32, 0, false, buf, utf16_len, out);
	free(buf);
	return ok;
}

static char *api_hash_strip_ext_lower(const char *name) {
	static const char *exts[] = {
		API_HASH_DLL_EXT,
		API_HASH_DRV_EXT,
		API_HASH_EXE_EXT,
		API_HASH_SYS_EXT,
	};
	char *lower = rz_str_dup(name);
	if (!lower) {
		return NULL;
	}
	rz_str_case(lower, false);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(exts); i++) {
		if (rz_str_endswith(lower, exts[i])) {
			lower[strlen(lower) - strlen(exts[i])] = '\0';
			break;
		}
	}
	return lower;
}

static bool api_hash_dll_matches_filter(const char *dll_name, RZ_NULLABLE const char *filter_stem) {
	if (RZ_STR_ISEMPTY(filter_stem)) {
		return true;
	}
	char *stem = api_hash_strip_ext_lower(dll_name);
	if (!stem) {
		return false;
	}
	bool match = RZ_STR_EQ(stem, filter_stem);
	free(stem);
	return match;
}

static char *api_hash_normalize_dll_name(const char *stem) {
	if (rz_str_endswith_icase(stem, API_HASH_DLL_EXT) ||
		rz_str_endswith_icase(stem, API_HASH_DRV_EXT) ||
		rz_str_endswith_icase(stem, API_HASH_EXE_EXT) ||
		rz_str_endswith_icase(stem, API_HASH_SYS_EXT)) {
		return rz_str_dup(stem);
	}
	return rz_str_newf("%s%s", stem, API_HASH_DLL_EXT);
}

static ut32 api_hash_dict_add_dll(ApiHashDict *dict, const char *dll_name) {
	char *lower = rz_str_dup(dll_name);
	if (!lower) {
		return UT32_MAX;
	}
	rz_str_case(lower, false);
	bool found = false;
	void *existing = ht_sp_find(dict->dll_by_lower, lower, &found);
	if (found) {
		free(lower);
		return (ut32)((size_t)existing - 1);
	}
	ApiHashDll *dll = RZ_NEW0(ApiHashDll);
	if (!dll) {
		free(lower);
		return UT32_MAX;
	}
	dll->name = rz_str_dup(dll_name);
	if (!dll->name) {
		free(lower);
		free(dll);
		return UT32_MAX;
	}
	ut32 idx = (ut32)rz_pvector_len(dict->dlls);
	if (!rz_pvector_push(dict->dlls, dll)) {
		free(lower);
		api_hash_dll_free(dll);
		return UT32_MAX;
	}
	ht_sp_insert(dict->dll_by_lower, lower, (void *)((size_t)idx + 1));
	free(lower);
	return idx;
}

static bool api_hash_dict_add_export(ApiHashDict *dict, ut32 dll_idx, const char *export_name) {
	bool found = false;
	ApiHashExport *exp = ht_sp_find(dict->export_by_name, export_name, &found);
	if (!found || !exp) {
		exp = RZ_NEW0(ApiHashExport);
		if (!exp) {
			return false;
		}
		exp->name = rz_str_dup(export_name);
		if (!exp->name) {
			free(exp);
			return false;
		}
		rz_vector_init(&exp->dll_indices, sizeof(ut32), NULL, NULL);
		if (!rz_pvector_push(dict->exports, exp)) {
			api_hash_export_free(exp);
			return false;
		}
		ht_sp_insert(dict->export_by_name, exp->name, exp);
	}
	for (size_t i = 0; i < rz_vector_len(&exp->dll_indices); i++) {
		ut32 *cur = rz_vector_index_ptr(&exp->dll_indices, i);
		if (*cur == dll_idx) {
			return true;
		}
	}
	return rz_vector_push(&exp->dll_indices, &dll_idx) != NULL;
}

typedef struct {
	ApiHashDict *dict;
	ut32 dll_idx;
} SdbLoadCtx;

static bool sdb_load_export_cb(void *user, const SdbKv *kv) {
	SdbLoadCtx *ctx = user;
	const char *k = sdbkv_key(kv);
	const char *v = sdbkv_value(kv);
	if (RZ_STR_ISEMPTY(k) || k[0] == '#' || RZ_STR_ISEMPTY(v)) {
		return true;
	}
	api_hash_dict_add_export(ctx->dict, ctx->dll_idx, v);
	return true;
}

static int str_cmp_cb(const void *a, const void *b, void *user) {
	(void)user;
	return strcmp((const char *)a, (const char *)b);
}

static bool api_hash_load_sdb_dir(ApiHashDict *dict, const char *dir_path,
	RZ_NULLABLE const char *filter_stem) {
	if (RZ_STR_ISEMPTY(dir_path) || !rz_file_is_directory(dir_path)) {
		return false;
	}
	RzList /*<char *>*/ *files = rz_sys_dir(dir_path);
	if (!files) {
		return false;
	}
	rz_list_sort(files, str_cmp_cb, NULL);

	bool loaded_any = false;
	RzListIter *it;
	char *fname;
	rz_list_foreach (files, it, fname) {
		if (!rz_str_endswith_icase(fname, API_HASH_SDB_EXT)) {
			continue;
		}
		size_t stem_len = strlen(fname) - strlen(API_HASH_SDB_EXT);
		char *stem = rz_str_ndup(fname, stem_len);
		if (!stem) {
			continue;
		}
		if (!api_hash_dll_matches_filter(stem, filter_stem)) {
			free(stem);
			continue;
		}
		char *full_path = rz_file_path_join(dir_path, fname);
		char *dll_name = api_hash_normalize_dll_name(stem);
		free(stem);
		if (!full_path || !dll_name) {
			free(full_path);
			free(dll_name);
			continue;
		}
		Sdb *db = sdb_new(NULL, full_path, 0);
		if (db) {
			ut32 dll_idx = api_hash_dict_add_dll(dict, dll_name);
			if (dll_idx != UT32_MAX) {
				SdbLoadCtx lctx = {
					.dict = dict,
					.dll_idx = dll_idx,
				};
				sdb_foreach(db, sdb_load_export_cb, &lctx);
				loaded_any = true;
			}
			sdb_free(db);
		}
		free(full_path);
		free(dll_name);
	}
	rz_list_free(files);
	return loaded_any;
}

static bool api_hash_load_wordlist(ApiHashDict *dict, const char *wordlist_path,
	RZ_NULLABLE const char *filter_stem) {
	char *content = rz_file_slurp(wordlist_path, NULL);
	if (!content) {
		RZ_LOG_ERROR("api_hash: cannot read wordlist '%s'\n", wordlist_path);
		return false;
	}
	char *cur = content;
	while (cur && *cur) {
		char *nl = strchr(cur, '\n');
		if (nl) {
			*nl = '\0';
		}
		rz_str_trim(cur);
		if (RZ_STR_ISNOTEMPTY(cur) && cur[0] != '#') {
			char *bang = strchr(cur, '!');
			const char *exp_name = cur;
			char *dll_name = NULL;
			if (bang) {
				*bang = '\0';
				exp_name = bang + 1;
				rz_str_trim(cur);
				dll_name = RZ_STR_ISNOTEMPTY(cur)
					? api_hash_normalize_dll_name(cur)
					: rz_str_dup(API_HASH_CUSTOM_DLL_NAME);
			} else {
				dll_name = rz_str_dup(API_HASH_CUSTOM_DLL_NAME);
			}
			if (dll_name && RZ_STR_ISNOTEMPTY(exp_name) &&
				api_hash_dll_matches_filter(dll_name, filter_stem)) {
				ut32 dll_idx = api_hash_dict_add_dll(dict, dll_name);
				if (dll_idx != UT32_MAX) {
					api_hash_dict_add_export(dict, dll_idx, exp_name);
				}
			}
			free(dll_name);
		}
		cur = nl ? nl + 1 : NULL;
	}
	free(content);
	return true;
}

typedef struct {
	ApiHashDict *dict;
	const char *default_dll;
	RZ_NULLABLE const char *filter_stem;
} ExportMapLoadCtx;

static void api_hash_add_filtered_export(ApiHashDict *dict, const char *raw_dll,
	const char *export_name, RZ_NULLABLE const char *filter_stem) {
	if (RZ_STR_ISEMPTY(raw_dll)) {
		return;
	}
	char *dll_name = api_hash_normalize_dll_name(raw_dll);
	if (!dll_name) {
		return;
	}
	if (api_hash_dll_matches_filter(dll_name, filter_stem)) {
		ut32 dll_idx = api_hash_dict_add_dll(dict, dll_name);
		if (dll_idx != UT32_MAX) {
			api_hash_dict_add_export(dict, dll_idx, export_name);
		}
	}
	free(dll_name);
}

static bool sdb_load_export_map_cb(void *user, const SdbKv *kv) {
	ExportMapLoadCtx *ctx = user;
	const char *k = sdbkv_key(kv);
	const char *v = sdbkv_value(kv);
	if (RZ_STR_ISEMPTY(k) || k[0] == '#') {
		return true;
	}
	if (RZ_STR_ISEMPTY(v) || RZ_STR_EQ(v, API_HASH_DEFAULT_VAL)) {
		api_hash_add_filtered_export(ctx->dict, ctx->default_dll, k, ctx->filter_stem);
		return true;
	}
	const char *cur = v;
	while (*cur) {
		const char *comma = strchr(cur, ',');
		size_t tok_len = comma ? (size_t)(comma - cur) : strlen(cur);
		while (tok_len > 0 && isspace((unsigned char)*cur)) {
			cur++;
			tok_len--;
		}
		while (tok_len > 0 && isspace((unsigned char)cur[tok_len - 1])) {
			tok_len--;
		}
		if (tok_len > 0) {
			char *tok = rz_str_ndup(cur, tok_len);
			if (tok) {
				api_hash_add_filtered_export(ctx->dict, tok, k, ctx->filter_stem);
				free(tok);
			}
		}
		cur = comma ? comma + 1 : cur + tok_len;
	}
	return true;
}

static bool api_hash_load_export_sdb_dir(ApiHashDict *dict, const char *dir_path,
	RZ_NULLABLE const char *filter_stem) {
	if (RZ_STR_ISEMPTY(dir_path) || !rz_file_is_directory(dir_path)) {
		return false;
	}
	RzList /*<char *>*/ *files = rz_sys_dir(dir_path);
	if (!files) {
		return false;
	}
	rz_list_sort(files, str_cmp_cb, NULL);

	bool loaded_any = false;
	RzListIter *it;
	char *fname;
	rz_list_foreach (files, it, fname) {
		if (rz_str_endswith_icase(fname, API_HASH_TXT_EXT) &&
			!rz_str_endswith_icase(fname, API_HASH_SDB_TXT_EXT)) {
			char *wl_path = rz_file_path_join(dir_path, fname);
			if (wl_path) {
				loaded_any |= api_hash_load_wordlist(dict, wl_path, filter_stem);
				free(wl_path);
			}
			continue;
		}
		if (!rz_str_endswith_icase(fname, API_HASH_SDB_EXT)) {
			continue;
		}
		size_t stem_len = strlen(fname) - strlen(API_HASH_SDB_EXT);
		char *stem = rz_str_ndup(fname, stem_len);
		char *full_path = rz_file_path_join(dir_path, fname);
		if (!stem || !full_path) {
			free(stem);
			free(full_path);
			continue;
		}
		Sdb *db = sdb_new(NULL, full_path, 0);
		if (db) {
			ExportMapLoadCtx lctx = {
				.dict = dict,
				.default_dll = stem,
				.filter_stem = filter_stem,
			};
			sdb_foreach(db, sdb_load_export_map_cb, &lctx);
			loaded_any = true;
			sdb_free(db);
		}
		free(stem);
		free(full_path);
	}
	rz_list_free(files);
	return loaded_any;
}

typedef struct {
	ApiHashDict *dict;
	ut32 dll_idx;
} TypesLoadCtx;

static bool sdb_load_types_func_cb(void *user, const SdbKv *kv) {
	TypesLoadCtx *ctx = user;
	const char *k = sdbkv_key(kv);
	const char *v = sdbkv_value(kv);
	if (RZ_STR_ISEMPTY(k) || !RZ_STR_EQ(v, API_HASH_WIN_TYPES_VALUE)) {
		return true;
	}
	bool found = false;
	ht_sp_find(ctx->dict->export_by_name, k, &found);
	if (found) {
		return true;
	}
	api_hash_dict_add_export(ctx->dict, ctx->dll_idx, k);
	return true;
}

static bool api_hash_load_types_dir(ApiHashDict *dict, const char *dir_path,
	RZ_NULLABLE const char *filter_stem) {
	if (RZ_STR_ISEMPTY(dir_path) || !rz_file_is_directory(dir_path)) {
		return false;
	}
	if (!api_hash_dll_matches_filter(API_HASH_WIN_GENERIC_DLL, filter_stem)) {
		return false;
	}
	char *full_path = rz_file_path_join(dir_path, API_HASH_WIN_TYPES_PREFIX API_HASH_SDB_EXT);
	if (!full_path || !rz_file_exists(full_path)) {
		free(full_path);
		return false;
	}
	bool loaded = false;
	Sdb *db = sdb_new(NULL, full_path, 0);
	if (db) {
		ut32 dll_idx = api_hash_dict_add_dll(dict, API_HASH_WIN_GENERIC_DLL);
		if (dll_idx != UT32_MAX) {
			TypesLoadCtx lctx = {
				.dict = dict,
				.dll_idx = dll_idx,
			};
			sdb_foreach(db, sdb_load_types_func_cb, &lctx);
			loaded = true;
		}
		sdb_free(db);
	}
	free(full_path);
	return loaded;
}

static ApiHashDict *api_hash_dict_load(RzCore *core, RZ_NULLABLE const RzCoreApiHashOptions *options) {
	ApiHashDict *dict = api_hash_dict_new();
	if (!dict) {
		return NULL;
	}
	char *filter_stem = NULL;
	if (options && RZ_STR_ISNOTEMPTY(options->dll_filter)) {
		filter_stem = api_hash_strip_ext_lower(options->dll_filter);
	}

	bool loaded_sdb = false;
	if (options && RZ_STR_ISNOTEMPTY(options->dll_dir)) {
		loaded_sdb = api_hash_load_sdb_dir(dict, options->dll_dir, filter_stem);
	} else {
		char *sys_fmt = rz_path_system(core->sys_path, RZ_SDB_FORMAT);
		if (sys_fmt) {
			char *sys_dll = rz_file_path_join(sys_fmt, "dll");
			if (sys_dll) {
				loaded_sdb |= api_hash_load_sdb_dir(dict, sys_dll, filter_stem);
				free(sys_dll);
			}
			free(sys_fmt);
		}
		char *home_fmt = rz_path_home_prefix(RZ_SDB_FORMAT);
		if (home_fmt) {
			char *home_dll = rz_file_path_join(home_fmt, "dll");
			if (home_dll) {
				loaded_sdb |= api_hash_load_sdb_dir(dict, home_dll, filter_stem);
				free(home_dll);
			}
			free(home_fmt);
		}
	}

	if (options && RZ_STR_ISNOTEMPTY(options->api_hash_dir)) {
		loaded_sdb |= api_hash_load_export_sdb_dir(dict, options->api_hash_dir, filter_stem);
	} else if (!options || RZ_STR_ISEMPTY(options->dll_dir)) {
		char *sys_fmt = rz_path_system(core->sys_path, RZ_SDB_FORMAT);
		if (sys_fmt) {
			char *sys_api_hash = rz_file_path_join(sys_fmt, API_HASH_DIR_NAME);
			if (sys_api_hash) {
				loaded_sdb |= api_hash_load_export_sdb_dir(dict, sys_api_hash, filter_stem);
				free(sys_api_hash);
			}
			free(sys_fmt);
		}
		char *home_fmt = rz_path_home_prefix(RZ_SDB_FORMAT);
		if (home_fmt) {
			char *home_api_hash = rz_file_path_join(home_fmt, API_HASH_DIR_NAME);
			if (home_api_hash) {
				loaded_sdb |= api_hash_load_export_sdb_dir(dict, home_api_hash, filter_stem);
				free(home_api_hash);
			}
			free(home_fmt);
		}
	}

	if (options && RZ_STR_ISNOTEMPTY(options->types_dir)) {
		loaded_sdb |= api_hash_load_types_dir(dict, options->types_dir, filter_stem);
	} else if (!options || RZ_STR_ISEMPTY(options->dll_dir)) {
		char *sys_types = rz_path_system(core->sys_path, RZ_SDB_TYPES);
		if (sys_types) {
			loaded_sdb |= api_hash_load_types_dir(dict, sys_types, filter_stem);
			free(sys_types);
		}
		char *home_types = rz_path_home_prefix(RZ_SDB_TYPES);
		if (home_types) {
			loaded_sdb |= api_hash_load_types_dir(dict, home_types, filter_stem);
			free(home_types);
		}
	}

	bool loaded_wl = false;
	const char *wordlist_path = (options && RZ_STR_ISNOTEMPTY(options->wordlist_path))
		? options->wordlist_path
		: (core->config ? rz_config_get_string(core->config, API_HASH_CFG_WORDLIST) : NULL);
	if (RZ_STR_ISNOTEMPTY(wordlist_path)) {
		loaded_wl = api_hash_load_wordlist(dict, wordlist_path, filter_stem);
	}

	if (!loaded_sdb && !loaded_wl && rz_pvector_empty(dict->exports)) {
		RZ_LOG_WARN("api_hash: no DLL export databases loaded\n");
	}
	free(filter_stem);
	return dict;
}

static bool api_hash_mode_direct_seeded(ApiHashReadMode mode) {
	return mode == API_HASH_READ_MURMUR3_32 || mode == API_HASH_READ_XXHASH32;
}

static bool api_hash_algo_supports_seed(RZ_NULLABLE const RzHashPlugin *plugin, ApiHashReadMode mode) {
	return api_hash_mode_direct_seeded(mode) || (plugin && plugin->set_seed != NULL);
}

static bool api_hash_parse_seed(const char *str, ut32 *out) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	char *end = NULL;
	unsigned long long val = strtoull(str, &end, 0);
	if (!end || end == str || *end != '\0' || val > UT32_MAX) {
		return false;
	}
	*out = (ut32)val;
	return true;
}

static bool api_hash_push_algo(RzPVector /*<ApiHashActiveAlgo *>*/ *out, const char *name,
	const RzHashPlugin *plugin, ApiHashReadMode mode, ut32 seed, bool has_seed) {
	if (has_seed && !api_hash_algo_supports_seed(plugin, mode)) {
		RZ_LOG_ERROR("api_hash: algorithm '%s' does not support custom seeds\n", name);
		return false;
	}
	ApiHashActiveAlgo *active = RZ_NEW0(ApiHashActiveAlgo);
	if (!active) {
		return false;
	}
	active->name = has_seed ? rz_str_newf("%s:0x%x", name, seed) : rz_str_dup(name);
	active->plugin = plugin;
	active->read_mode = mode;
	active->seed = seed;
	active->has_seed = has_seed;
	if (!active->name || !rz_pvector_push(out, active)) {
		api_hash_active_algo_free(active);
		return false;
	}
	return true;
}

static bool api_hash_resolve_algo(RzHash *hash, const char *name, ut32 opt_seed,
	RzPVector /*<ApiHashActiveAlgo *>*/ *out) {
	char *base_owned = NULL;
	const char *base_name = name;
	ut32 seed = opt_seed;
	bool has_seed = opt_seed != 0;

	if (RZ_STR_ISNOTEMPTY(name)) {
		const char *colon = strchr(name, ':');
		if (colon) {
			if (!api_hash_parse_seed(colon + 1, &seed)) {
				RZ_LOG_ERROR("api_hash: invalid seed '%s'\n", colon + 1);
				return false;
			}
			has_seed = true;
			base_owned = rz_str_ndup(name, (size_t)(colon - name));
			if (!base_owned) {
				return false;
			}
			base_name = base_owned;
		}
		if (RZ_STR_EQ(base_name, API_HASH_ALGO_MURMUR3_SH)) {
			base_name = API_HASH_ALGO_MURMUR3;
		}
	}

	bool select_all = RZ_STR_ISEMPTY(base_name) || RZ_STR_EQ(base_name, API_HASH_ALGO_ALL);
	if (select_all && has_seed) {
		RZ_LOG_ERROR("api_hash: custom seed requires selecting a seeded algorithm (e.g. murmur3:0x...)\n");
		free(base_owned);
		return false;
	}

	for (size_t i = 0; i < RZ_ARRAY_SIZE(builtin_algos); i++) {
		const ApiHashAlgoSpec *spec = &builtin_algos[i];
		if (!select_all && !RZ_STR_EQ(base_name, spec->name)) {
			continue;
		}
		const RzHashPlugin *plugin = rz_hash_plugin_by_name(hash, spec->plugin_name);
		if (!plugin && !api_hash_mode_direct_seeded(spec->read_mode)) {
			continue;
		}
		if (!api_hash_push_algo(out, spec->name, plugin, spec->read_mode, seed, has_seed)) {
			free(base_owned);
			return false;
		}
		if (!select_all) {
			free(base_owned);
			return true;
		}
	}

	if (select_all) {
		free(base_owned);
		return !rz_pvector_empty(out);
	}

	const RzHashPlugin *plugin = rz_hash_plugin_by_name(hash, base_name);
	if (!plugin) {
		RZ_LOG_ERROR("api_hash: unknown hash algorithm '%s'\n", base_name);
		free(base_owned);
		return false;
	}
	void *ctx = plugin->context_new();
	if (!ctx) {
		free(base_owned);
		return false;
	}
	RzHashSize dsize = plugin->digest_size(ctx);
	plugin->context_free(ctx);

	ApiHashReadMode mode;
	if (dsize == sizeof(ut32)) {
		mode = RZ_STR_EQ(base_name, API_HASH_ALGO_FLETCHER32)
			? API_HASH_READ_LE32
			: API_HASH_READ_BE32;
	} else if (dsize == sizeof(ut64)) {
		mode = API_HASH_READ_BE64_LOW32;
	} else {
		RZ_LOG_ERROR("api_hash: algorithm '%s' digest size %u is not 32-bit or 64-bit\n",
			base_name, dsize);
		free(base_owned);
		return false;
	}
	bool ok = api_hash_push_algo(out, base_name, plugin, mode, seed, has_seed);
	free(base_owned);
	return ok;
}

static bool api_hash_has_uppercase(const char *s) {
	for (const char *p = s; *p; p++) {
		if (isupper((unsigned char)*p)) {
			return true;
		}
	}
	return false;
}

typedef void (*ApiHashEmitFn)(ut32 digest, ut32 export_idx, ut32 dll_idx, ut32 algo_idx, void *user);

static bool api_hash_iterate_algo(RzCore *core, ApiHashDict *dict,
	const ApiHashActiveAlgo *algo, ut32 algo_idx, ut32 xor_key,
	bool lowercase, bool include_dll_prefix,
	ApiHashEmitFn emit, void *user) {
	if (rz_interrupt_is_breaked(core->intr)) {
		return true;
	}
	bool direct_seeded = api_hash_mode_direct_seeded(algo->read_mode);
	void *ctx = direct_seeded ? NULL : algo->plugin->context_new();
	if (!direct_seeded && !ctx) {
		return false;
	}

	if (algo->read_mode == API_HASH_READ_ROR13_MSF) {
		for (size_t didx = 0; didx < rz_pvector_len(dict->dlls); didx++) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ApiHashDll *dll = rz_pvector_at(dict->dlls, didx);
			if (!dll->has_ror13_hash) {
				if (api_hash_compute_dll_utf16_ror13(algo->plugin, ctx, dll->name, &dll->ror13_utf16_hash)) {
					dll->has_ror13_hash = true;
				}
			}
		}
		for (size_t eidx = 0; eidx < rz_pvector_len(dict->exports); eidx++) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ApiHashExport *exp = rz_pvector_at(dict->exports, eidx);
			ut32 exp_hash = 0;
			size_t len_with_nul = strlen(exp->name) + 1;
			if (!api_hash_compute_raw(algo->plugin, ctx, API_HASH_READ_BE32, 0, false,
				    (const ut8 *)exp->name, len_with_nul, &exp_hash)) {
				continue;
			}
			for (size_t k = 0; k < rz_vector_len(&exp->dll_indices); k++) {
				ut32 *didx_ptr = rz_vector_index_ptr(&exp->dll_indices, k);
				ApiHashDll *dll = rz_pvector_at(dict->dlls, *didx_ptr);
				if (!dll->has_ror13_hash) {
					continue;
				}
				ut32 combined = (ut32)(dll->ror13_utf16_hash + exp_hash) ^ xor_key;
				emit(combined, (ut32)eidx, *didx_ptr, algo_idx, user);
			}
		}
	} else {
		for (size_t eidx = 0; eidx < rz_pvector_len(dict->exports); eidx++) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ApiHashExport *exp = rz_pvector_at(dict->exports, eidx);
			size_t name_len = strlen(exp->name);
			ut32 raw = 0;
			if (api_hash_compute_raw(algo->plugin, ctx, algo->read_mode, algo->seed, algo->has_seed,
				    (const ut8 *)exp->name, name_len, &raw)) {
				ut32 digest = raw ^ xor_key;
				for (size_t k = 0; k < rz_vector_len(&exp->dll_indices); k++) {
					ut32 *didx_ptr = rz_vector_index_ptr(&exp->dll_indices, k);
					emit(digest, (ut32)eidx, *didx_ptr, algo_idx, user);
				}
			}

			if (lowercase && api_hash_has_uppercase(exp->name)) {
				char *lower = rz_str_dup(exp->name);
				if (lower) {
					rz_str_case(lower, false);
					ut32 lraw = 0;
					if (api_hash_compute_raw(algo->plugin, ctx, algo->read_mode, algo->seed, algo->has_seed,
						    (const ut8 *)lower, name_len, &lraw)) {
						ut32 ldigest = lraw ^ xor_key;
						for (size_t k = 0; k < rz_vector_len(&exp->dll_indices); k++) {
							ut32 *didx_ptr = rz_vector_index_ptr(&exp->dll_indices, k);
							emit(ldigest, (ut32)eidx, *didx_ptr, algo_idx, user);
						}
					}
					free(lower);
				}
			}

			if (include_dll_prefix) {
				for (size_t k = 0; k < rz_vector_len(&exp->dll_indices); k++) {
					ut32 *didx_ptr = rz_vector_index_ptr(&exp->dll_indices, k);
					ApiHashDll *dll = rz_pvector_at(dict->dlls, *didx_ptr);
					char *prefixed = rz_str_newf("%s!%s", dll->name, exp->name);
					if (!prefixed) {
						continue;
					}
					ut32 praw = 0;
					if (api_hash_compute_raw(algo->plugin, ctx, algo->read_mode, algo->seed, algo->has_seed,
						    (const ut8 *)prefixed, strlen(prefixed), &praw)) {
						emit(praw ^ xor_key, (ut32)eidx, *didx_ptr, algo_idx, user);
					}
					free(prefixed);
				}
			}
		}
	}

	if (ctx) {
		algo->plugin->context_free(ctx);
	}
	return true;
}

static bool api_hash_iterate_dict(RzCore *core, ApiHashDict *dict,
	RzPVector /*<ApiHashActiveAlgo *>*/ *algos,
	RZ_NULLABLE const RzCoreApiHashOptions *options,
	ApiHashEmitFn emit, void *user) {
	ut32 xor_key = options ? (ut32)options->xor_key : 0;
	bool lowercase = options ? options->lowercase : false;
	bool include_dll_prefix = options ? options->include_dll_prefix : false;

	for (size_t aidx = 0; aidx < rz_pvector_len(algos); aidx++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ApiHashActiveAlgo *algo = rz_pvector_at(algos, aidx);
		if (!api_hash_iterate_algo(core, dict, algo, (ut32)aidx, xor_key,
			    lowercase, include_dll_prefix, emit, user)) {
			return false;
		}
	}
	return true;
}

static void algo_index_emit_cb(ut32 digest, ut32 export_idx, ut32 dll_idx, RZ_UNUSED ut32 algo_idx, void *user) {
	HtUP /*<RzVector<ApiHashIndexEntry> *>*/ *index = user;
	bool found = false;
	RzVector /*<ApiHashIndexEntry>*/ *bucket = ht_up_find(index, (ut64)digest, &found);
	if (!found || !bucket) {
		bucket = rz_vector_new(sizeof(ApiHashIndexEntry), NULL, NULL);
		if (!bucket) {
			return;
		}
		if (!ht_up_insert(index, (ut64)digest, bucket)) {
			rz_vector_free(bucket);
			return;
		}
	}
	ApiHashIndexEntry entry = {
		.export_idx = export_idx,
		.dll_idx = dll_idx,
	};
	rz_vector_push(bucket, &entry);
}

static RzCoreApiHashDb *api_hash_db_alloc(ApiHashDict *dict) {
	RzCoreApiHashDb *db = RZ_NEW0(RzCoreApiHashDb);
	if (!db) {
		api_hash_dict_free(dict);
		return NULL;
	}
	db->dict = dict;
	db->algo_indexes = rz_pvector_new(api_hash_algo_index_free);
	db->algo_index_by_key = ht_sp_new(HT_STR_CONST, NULL, NULL);
	if (!db->algo_indexes || !db->algo_index_by_key) {
		rz_core_api_hash_db_free(db);
		return NULL;
	}
	return db;
}

static ApiHashAlgoIndex *api_hash_db_ensure_algo(RzCore *core, RzCoreApiHashDb *db,
	const ApiHashActiveAlgo *algo, bool lowercase, bool include_dll_prefix) {
	char *key = rz_str_newf("%s|%d|%d", algo->name, lowercase ? 1 : 0, include_dll_prefix ? 1 : 0);
	if (!key) {
		return NULL;
	}
	ApiHashAlgoIndex *existing = ht_sp_find(db->algo_index_by_key, key, NULL);
	if (existing) {
		free(key);
		return existing;
	}
	ApiHashAlgoIndex *ai = RZ_NEW0(ApiHashAlgoIndex);
	if (!ai) {
		free(key);
		return NULL;
	}
	ai->key = key;
	ai->algo_name = rz_str_dup(algo->name);
	ai->index = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!ai->algo_name || !ai->index) {
		api_hash_algo_index_free(ai);
		return NULL;
	}
	if (!api_hash_iterate_algo(core, db->dict, algo, 0, 0,
		    lowercase, include_dll_prefix, algo_index_emit_cb, ai->index) ||
		rz_interrupt_is_breaked(core->intr)) {
		api_hash_algo_index_free(ai);
		return NULL;
	}
	if (!rz_pvector_push(db->algo_indexes, ai)) {
		api_hash_algo_index_free(ai);
		return NULL;
	}
	if (!ht_sp_insert(db->algo_index_by_key, ai->key, ai)) {
		rz_pvector_pop(db->algo_indexes);
		api_hash_algo_index_free(ai);
		return NULL;
	}
	return ai;
}

static void api_hash_algo_index_lookup(const ApiHashDict *dict, const ApiHashAlgoIndex *ai,
	ut64 query_hash, ut64 xor_key, RZ_NULLABLE const RzVector /*<ut64>*/ *addrs, ut64 single_addr,
	RZ_NULLABLE const char *dll_filter_stem, RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	if (query_hash > UT32_MAX) {
		return;
	}
	ut32 needle = (ut32)query_hash ^ (ut32)xor_key;
	bool found = false;
	RzVector /*<ApiHashIndexEntry>*/ *bucket = ht_up_find(ai->index, (ut64)needle, &found);
	if (!found || !bucket) {
		return;
	}
	for (size_t i = 0; i < rz_vector_len(bucket); i++) {
		ApiHashIndexEntry *entry = rz_vector_index_ptr(bucket, i);
		ApiHashExport *exp = rz_pvector_at(dict->exports, entry->export_idx);
		ApiHashDll *dll = rz_pvector_at(dict->dlls, entry->dll_idx);
		if (!api_hash_dll_matches_filter(dll->name, dll_filter_stem)) {
			continue;
		}
		if (addrs) {
			for (size_t k = 0; k < rz_vector_len(addrs); k++) {
				const ut64 *ap = rz_vector_index_ptr(addrs, k);
				RzCoreApiHashMatch *m = api_hash_match_new(*ap, (ut64)(ut32)query_hash, 32,
					ai->algo_name, dll->name, exp->name);
				if (m && !rz_pvector_push(matches, m)) {
					rz_core_api_hash_match_free(m);
				}
			}
		} else {
			RzCoreApiHashMatch *m = api_hash_match_new(single_addr, (ut64)(ut32)query_hash, 32,
				ai->algo_name, dll->name, exp->name);
			if (m && !rz_pvector_push(matches, m)) {
				rz_core_api_hash_match_free(m);
			}
		}
	}
}

static bool api_hash_use_core_cache(RZ_NULLABLE const RzCoreApiHashOptions *options) {
	if (!options) {
		return true;
	}
	return RZ_STR_ISEMPTY(options->dll_dir) &&
		RZ_STR_ISEMPTY(options->api_hash_dir) &&
		RZ_STR_ISEMPTY(options->types_dir) &&
		RZ_STR_ISEMPTY(options->wordlist_path) &&
		RZ_STR_ISEMPTY(options->db_path);
}

static bool api_hash_db_ensure_dict(RzCore *core, RzCoreApiHashDb *db) {
	if (db->dict) {
		return true;
	}
	db->dict = api_hash_dict_load(core, NULL);
	return db->dict != NULL;
}

static RzCoreApiHashDb *api_hash_get_cached_db(RzCore *core) {
	if (!core->api_hash_db) {
		RzCoreApiHashDb *db = api_hash_db_alloc(NULL);
		if (!db) {
			return NULL;
		}
		db->rzah_dbs = rzah_dbs_load(core, NULL);
		if (!db->rzah_dbs) {
			rz_core_api_hash_db_free(db);
			return NULL;
		}
		core->api_hash_db = db;
	}
	return core->api_hash_db;
}

/**
 * \brief Invalidate the cached API hash database on \p core.
 */
RZ_IPI void rz_core_api_hash_cache_invalidate(RZ_NULLABLE RzCore *core) {
	if (!core) {
		return;
	}
	RZ_FREE_CUSTOM(core->api_hash_db, rz_core_api_hash_db_free);
}

/**
 * \brief Build an O(1) indexed API hash database from DLL SDB export files.
 */
RZ_API RZ_OWN RzCoreApiHashDb *rz_core_api_hash_db_new(RZ_NONNULL RzCore *core,
	RZ_NULLABLE const RzCoreApiHashOptions *options) {
	rz_return_val_if_fail(core && core->hash, NULL);

	RzCoreApiHashDb *db = NULL;
	ApiHashDict *dict = NULL;
	RzPVector /*<ApiHashActiveAlgo *>*/ *algos = rz_pvector_new(api_hash_active_algo_free);
	RzPVector /*<RzahDb *>*/ *rzah_dbs = rzah_dbs_load(core, options);
	char *algo_base = NULL;
	if (!algos || !rzah_dbs) {
		goto err;
	}
	const char *algo_name = options ? options->algo : NULL;
	ut32 opt_seed = options ? options->seed : 0;
	ut64 filter_seed = 0;
	bool has_seed = false;
	bool select_all = true;
	if (!api_hash_parse_algo_filter(algo_name, opt_seed, &algo_base, &filter_seed, &has_seed, &select_all)) {
		goto err;
	}
	bool in_rzah = !select_all && rzah_dbs_has_algo(rzah_dbs, algo_base, filter_seed, has_seed);
	bool has_builtin = false;
	if (select_all || !in_rzah || api_hash_is_builtin_compatible(core->hash, algo_base, filter_seed, has_seed)) {
		has_builtin = api_hash_resolve_algo(core->hash, algo_name, opt_seed, algos);
	}
	if (!has_builtin && !in_rzah) {
		goto err;
	}

	db = api_hash_db_alloc(NULL);
	if (!db) {
		goto err;
	}
	db->rzah_dbs = rzah_dbs;
	rzah_dbs = NULL;
	db->algo_filter = algo_base;
	algo_base = NULL;
	db->xor_key = options ? options->xor_key : 0;
	db->seed = filter_seed;
	db->has_seed = has_seed;
	if (options && RZ_STR_ISNOTEMPTY(options->dll_filter)) {
		db->dll_filter_stem = api_hash_strip_ext_lower(options->dll_filter);
		if (!db->dll_filter_stem) {
			goto err;
		}
	}

	if (has_builtin && !rz_pvector_empty(algos)) {
		dict = api_hash_dict_load(core, options);
		if (!dict) {
			goto err;
		}
		db->dict = dict;
		bool lowercase = options ? options->lowercase : false;
		bool include_dll_prefix = options ? options->include_dll_prefix : false;
		for (size_t i = 0; i < rz_pvector_len(algos); i++) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ApiHashActiveAlgo *a = rz_pvector_at(algos, i);
			if (!api_hash_db_ensure_algo(core, db, a, lowercase, include_dll_prefix)) {
				if (rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				goto err;
			}
		}
	}
	rz_pvector_free(algos);
	return db;

err:
	free(algo_base);
	rz_pvector_free(rzah_dbs);
	rz_core_api_hash_db_free(db);
	rz_pvector_free(algos);
	return NULL;
}

/**
 * \brief Free an indexed API hash database.
 */
RZ_API void rz_core_api_hash_db_free(RZ_NULLABLE RzCoreApiHashDb *db) {
	if (!db) {
		return;
	}
	ht_sp_free(db->algo_index_by_key);
	rz_pvector_free(db->algo_indexes);
	if (db->dict) {
		api_hash_dict_free(db->dict);
	}
	rz_pvector_free(db->rzah_dbs);
	free(db->algo_filter);
	free(db->dll_filter_stem);
	free(db);
}

/**
 * \brief Look up a 32-bit or 64-bit hash in a pre-built API hash database.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreApiHashMatch *>*/ *rz_core_api_hash_db_lookup(
	RZ_NONNULL const RzCoreApiHashDb *db, ut64 hash) {
	rz_return_val_if_fail(db, NULL);

	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = rz_pvector_new((RzPVectorFree)rz_core_api_hash_match_free);
	if (!matches) {
		return NULL;
	}
	if (db->dict && db->algo_indexes) {
		void **it;
		rz_pvector_foreach (db->algo_indexes, it) {
			const ApiHashAlgoIndex *ai = *it;
			api_hash_algo_index_lookup(db->dict, ai, hash, db->xor_key, NULL, UT64_MAX,
				db->dll_filter_stem, matches);
		}
	}
	if (db->rzah_dbs) {
		void **it;
		rz_pvector_foreach (db->rzah_dbs, it) {
			const RzahDb *rdb = *it;
			rzah_db_lookup_one(rdb, hash, NULL, UT64_MAX, db->xor_key, db->algo_filter,
				db->seed, db->has_seed, db->dll_filter_stem, matches);
		}
	}
	api_hash_matches_sort_dedup(matches);
	return matches;
}

typedef struct {
	const ApiHashDict *dict;
	const RzPVector /*<ApiHashAlgoIndex *>*/ *algo_indexes;
	ut64 xor_key;
	RZ_NULLABLE const char *dll_filter_stem;
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches;
} CachedTargetsCtx;

static bool cached_targets_cb(void *user, const ut64 key, const void *value) {
	CachedTargetsCtx *ctx = user;
	const RzVector /*<ut64>*/ *addrs = value;
	void **it;
	rz_pvector_foreach (ctx->algo_indexes, it) {
		const ApiHashAlgoIndex *ai = *it;
		api_hash_algo_index_lookup(ctx->dict, ai, key, ctx->xor_key, addrs, UT64_MAX,
			ctx->dll_filter_stem, ctx->matches);
	}
	return true;
}

typedef struct {
	ApiHashDict *dict;
	RzPVector /*<ApiHashActiveAlgo *>*/ *algos;
	HtUP /*<RzVector<ut64> *>*/ *targets;
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches;
} QuerySetCtx;

static void query_set_emit_cb(ut32 digest, ut32 export_idx, ut32 dll_idx, ut32 algo_idx, void *user) {
	QuerySetCtx *qctx = user;
	bool found = false;
	RzVector /*<ut64>*/ *addrs = ht_up_find(qctx->targets, (ut64)digest, &found);
	if (!found || !addrs) {
		return;
	}
	ApiHashExport *exp = rz_pvector_at(qctx->dict->exports, export_idx);
	ApiHashDll *dll = rz_pvector_at(qctx->dict->dlls, dll_idx);
	ApiHashActiveAlgo *algo = rz_pvector_at(qctx->algos, algo_idx);
	for (size_t i = 0; i < rz_vector_len(addrs); i++) {
		ut64 *addr_ptr = rz_vector_index_ptr(addrs, i);
		RzCoreApiHashMatch *m = api_hash_match_new(*addr_ptr, digest, 32, algo->name, dll->name, exp->name);
		if (m && !rz_pvector_push(qctx->matches, m)) {
			rz_core_api_hash_match_free(m);
		}
	}
}

static bool targets_add_addr(HtUP /*<RzVector<ut64> *>*/ *targets, ut64 hash, ut64 addr) {
	bool found = false;
	RzVector /*<ut64>*/ *addrs = ht_up_find(targets, hash, &found);
	if (!found || !addrs) {
		addrs = rz_vector_new(sizeof(ut64), NULL, NULL);
		if (!addrs) {
			return false;
		}
		if (!ht_up_insert(targets, hash, addrs)) {
			rz_vector_free(addrs);
			return false;
		}
	}
	return rz_vector_push(addrs, &addr) != NULL;
}

static RzPVector /*<RzCoreApiHashMatch *>*/ *api_hash_resolve_targets(RzCore *core,
	HtUP /*<RzVector<ut64> *>*/ *targets,
	RZ_NULLABLE const RzCoreApiHashOptions *options) {
	RzPVector /*<ApiHashActiveAlgo *>*/ *algos = rz_pvector_new(api_hash_active_algo_free);
	RzPVector /*<RzahDb *>*/ *owned_rzah_dbs = NULL;
	const RzPVector /*<RzahDb *>*/ *rzah_dbs = NULL;
	RzCoreApiHashDb *cached = NULL;
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = NULL;
	ApiHashDict *dict = NULL;
	char *algo_base = NULL;
	char *dll_filter_stem = NULL;
	bool use_cache = api_hash_use_core_cache(options);
	if (!algos) {
		goto err;
	}
	if (use_cache) {
		cached = api_hash_get_cached_db(core);
		if (!cached) {
			goto err;
		}
		rzah_dbs = cached->rzah_dbs;
	} else {
		owned_rzah_dbs = rzah_dbs_load(core, options);
		if (!owned_rzah_dbs) {
			goto err;
		}
		rzah_dbs = owned_rzah_dbs;
	}
	const char *algo_name = options ? options->algo : NULL;
	ut32 opt_seed = options ? options->seed : 0;
	ut64 filter_seed = 0;
	bool has_seed = false;
	bool select_all = true;
	if (!api_hash_parse_algo_filter(algo_name, opt_seed, &algo_base, &filter_seed, &has_seed, &select_all)) {
		goto err;
	}
	bool in_rzah = !select_all && rzah_dbs_has_algo(rzah_dbs, algo_base, filter_seed, has_seed);
	bool has_builtin = false;
	if (select_all || !in_rzah || api_hash_is_builtin_compatible(core->hash, algo_base, filter_seed, has_seed)) {
		has_builtin = api_hash_resolve_algo(core->hash, algo_name, opt_seed, algos);
	}
	if (!has_builtin && !in_rzah) {
		goto err;
	}
	matches = rz_pvector_new((RzPVectorFree)rz_core_api_hash_match_free);
	if (!matches) {
		goto err;
	}
	if (ht_up_size(targets) == 0) {
		free(algo_base);
		rz_pvector_free(owned_rzah_dbs);
		rz_pvector_free(algos);
		return matches;
	}
	if (options && RZ_STR_ISNOTEMPTY(options->dll_filter)) {
		dll_filter_stem = api_hash_strip_ext_lower(options->dll_filter);
		if (!dll_filter_stem) {
			goto err;
		}
	}
	if (rzah_dbs && !rz_pvector_empty(rzah_dbs)) {
		RzahTargetsCtx rctx = {
			.dbs = rzah_dbs,
			.xor_key = options ? options->xor_key : 0,
			.algo_filter = algo_base,
			.seed = filter_seed,
			.has_seed = has_seed,
			.dll_filter_stem = dll_filter_stem,
			.matches = matches,
		};
		ht_up_foreach(targets, rzah_targets_cb, &rctx);
	}
	if (has_builtin && !rz_pvector_empty(algos)) {
		if (use_cache) {
			if (!api_hash_db_ensure_dict(core, cached)) {
				goto err;
			}
			RzPVector /*<ApiHashAlgoIndex *>*/ *selected = rz_pvector_new(NULL);
			if (!selected) {
				goto err;
			}
			bool lowercase = options ? options->lowercase : false;
			bool include_dll_prefix = options ? options->include_dll_prefix : false;
			for (size_t i = 0; i < rz_pvector_len(algos); i++) {
				if (rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				ApiHashActiveAlgo *a = rz_pvector_at(algos, i);
				ApiHashAlgoIndex *ai = api_hash_db_ensure_algo(core, cached, a, lowercase, include_dll_prefix);
				if (!ai) {
					if (rz_interrupt_is_breaked(core->intr)) {
						break;
					}
					rz_pvector_free(selected);
					goto err;
				}
				if (!rz_pvector_push(selected, ai)) {
					rz_pvector_free(selected);
					goto err;
				}
			}
			CachedTargetsCtx cctx = {
				.dict = cached->dict,
				.algo_indexes = selected,
				.xor_key = options ? options->xor_key : 0,
				.dll_filter_stem = dll_filter_stem,
				.matches = matches,
			};
			ht_up_foreach(targets, cached_targets_cb, &cctx);
			rz_pvector_free(selected);
		} else {
			dict = api_hash_dict_load(core, options);
			if (!dict) {
				goto err;
			}
			QuerySetCtx qctx = {
				.dict = dict,
				.algos = algos,
				.targets = targets,
				.matches = matches,
			};
			bool ok = api_hash_iterate_dict(core, dict, algos, options, query_set_emit_cb, &qctx);
			api_hash_dict_free(dict);
			dict = NULL;
			if (!ok) {
				goto err;
			}
		}
	}
	free(dll_filter_stem);
	free(algo_base);
	rz_pvector_free(owned_rzah_dbs);
	rz_pvector_free(algos);
	api_hash_matches_sort_dedup(matches);
	return matches;

err:
	if (dict) {
		api_hash_dict_free(dict);
	}
	free(dll_filter_stem);
	free(algo_base);
	rz_pvector_free(owned_rzah_dbs);
	rz_pvector_free(matches);
	rz_pvector_free(algos);
	return NULL;
}

/**
 * \brief Resolve a single 32-bit or 64-bit API hash value against DLL export databases.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreApiHashMatch *>*/ *rz_core_api_hash_lookup(
	RZ_NONNULL RzCore *core, ut64 hash, RZ_NULLABLE const RzCoreApiHashOptions *options) {
	rz_return_val_if_fail(core && core->hash, NULL);

	HtUP /*<RzVector<ut64> *>*/ *targets = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!targets) {
		return NULL;
	}
	if (!targets_add_addr(targets, hash, UT64_MAX)) {
		ht_up_free(targets);
		return NULL;
	}
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = api_hash_resolve_targets(core, targets, options);
	ht_up_free(targets);
	return matches;
}

static void maybe_collect_imm(ut64 imm, ut64 addr, ut64 *seen, size_t *seen_len,
	HtUP /*<RzVector<ut64> *>*/ *targets) {
	if (imm == 0 || imm == UT64_MAX) {
		return;
	}
	ut64 upper = imm >> API_HASH_SIGNEXT32_SHIFT;
	ut64 val = (upper == 0 || upper == UT32_MAX) ? (ut64)(ut32)imm : imm;
	if (val < API_HASH_MIN_SCAN_IMM || val == UT32_MAX) {
		return;
	}
	for (size_t i = 0; i < *seen_len; i++) {
		if (seen[i] == val) {
			return;
		}
	}
	if (*seen_len < API_HASH_MAX_OP_IMMS) {
		seen[(*seen_len)++] = val;
	}
	targets_add_addr(targets, val, addr);
}

static void collect_op_immediates(RzAnalysisOp *op, ut64 addr,
	HtUP /*<RzVector<ut64> *>*/ *targets) {
	ut64 seen[API_HASH_MAX_OP_IMMS];
	size_t seen_len = 0;

	if (op->val != UT64_MAX) {
		maybe_collect_imm(op->val, addr, seen, &seen_len, targets);
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(op->src); i++) {
		if (op->src[i] && op->src[i]->type == RZ_ANALYSIS_VAL_IMM) {
			maybe_collect_imm(op->src[i]->imm, addr, seen, &seen_len, targets);
		}
	}
}

static void collect_immediates_in_range(RzCore *core, ut64 start, ut64 size,
	HtUP /*<RzVector<ut64> *>*/ *targets) {
	if (size == 0) {
		return;
	}
	ut64 end = UT64_ADD_OVFCHK(start, size) ? UT64_MAX : start + size;
	size_t chunk_cap = size < API_HASH_SCAN_CHUNK_SIZE ? (size_t)size : API_HASH_SCAN_CHUNK_SIZE;
	ut8 *buf = RZ_NEWS0(ut8, chunk_cap);
	if (!buf) {
		return;
	}
	ut64 cur = start;
	while (cur < end && !rz_interrupt_is_breaked(core->intr)) {
		ut64 remaining = end - cur;
		size_t to_read = remaining < chunk_cap ? (size_t)remaining : chunk_cap;
		memset(buf, 0, to_read);
		if (!rz_io_read_at_mapped(core->io, cur, buf, to_read)) {
			if (UT64_ADD_OVFCHK(cur, to_read)) {
				break;
			}
			cur += to_read;
			continue;
		}
		size_t off = 0;
		while (off < to_read && !rz_interrupt_is_breaked(core->intr)) {
			size_t avail = to_read - off;
			if (avail < API_HASH_MAX_INSN_SIZE && to_read < remaining && off > 0) {
				break;
			}
			ut64 pc = cur + off;
			RzAnalysisOp op;
			rz_analysis_op_init(&op);
			int oplen = rz_analysis_op(core->analysis, &op, pc, buf + off, avail,
				RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
			if (oplen < 1 || op.size < 1) {
				rz_analysis_op_fini(&op);
				off++;
				continue;
			}
			collect_op_immediates(&op, pc, targets);
			size_t step = (size_t)op.size;
			rz_analysis_op_fini(&op);
			if (step > avail) {
				step = avail;
			}
			off += step;
		}
		if (off == 0) {
			break;
		}
		if (UT64_ADD_OVFCHK(cur, off)) {
			break;
		}
		cur += off;
	}
	free(buf);
}

/**
 * \brief Scan instructions in an address range for 32-bit immediate API hashes.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreApiHashMatch *>*/ *rz_core_api_hash_scan_range(
	RZ_NONNULL RzCore *core, ut64 addr, ut64 size,
	RZ_NULLABLE const RzCoreApiHashOptions *options) {
	rz_return_val_if_fail(core && core->hash && core->analysis, NULL);

	HtUP /*<RzVector<ut64> *>*/ *targets = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!targets) {
		return NULL;
	}
	collect_immediates_in_range(core, addr, size, targets);
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = api_hash_resolve_targets(core, targets, options);
	ht_up_free(targets);
	return matches;
}

/**
 * \brief Scan all basic blocks of a function for 32-bit immediate API hashes.
 */
RZ_API RZ_OWN RzPVector /*<RzCoreApiHashMatch *>*/ *rz_core_api_hash_scan_function(
	RZ_NONNULL RzCore *core, RZ_NONNULL RzAnalysisFunction *fcn,
	RZ_NULLABLE const RzCoreApiHashOptions *options) {
	rz_return_val_if_fail(core && core->hash && core->analysis && fcn, NULL);

	HtUP /*<RzVector<ut64> *>*/ *targets = ht_up_new(NULL, (HtUPFreeValue)rz_vector_free);
	if (!targets) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = *it;
		collect_immediates_in_range(core, bb->addr, bb->size, targets);
	}
	RzPVector /*<RzCoreApiHashMatch *>*/ *matches = api_hash_resolve_targets(core, targets, options);
	ht_up_free(targets);
	return matches;
}

static char *api_hash_format_group_comment(const RzPVector /*<RzCoreApiHashMatch *>*/ *matches,
	size_t start_idx, size_t end_idx) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (size_t i = start_idx; i < end_idx; i++) {
		const RzCoreApiHashMatch *m = rz_pvector_at(matches, i);
		if (i > start_idx) {
			rz_strbuf_append(&sb, ", ");
		}
		rz_strbuf_appendf(&sb, "%s!%s (%s)", m->dll, m->name, m->algo);
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief Annotate matched call-site addresses with Rizin comments.
 *
 * Groups multiple matches at the same address into a single comment and
 * avoids duplicating an already-present annotation.
 *
 * \return Number of distinct addresses annotated.
 */
RZ_API size_t rz_core_api_hash_annotate(RZ_NONNULL RzCore *core,
	RZ_NONNULL const RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	rz_return_val_if_fail(core && core->analysis && matches, 0);

	size_t annotated = 0;
	size_t n = rz_pvector_len(matches);
	size_t i = 0;
	while (i < n) {
		const RzCoreApiHashMatch *first = rz_pvector_at(matches, i);
		if (first->addr == UT64_MAX) {
			i++;
			continue;
		}
		size_t j = i + 1;
		while (j < n) {
			const RzCoreApiHashMatch *next = rz_pvector_at(matches, j);
			if (next->addr != first->addr) {
				break;
			}
			j++;
		}
		char *cmt = api_hash_format_group_comment(matches, i, j);
		if (cmt) {
			const char *existing = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, first->addr);
			if (RZ_STR_ISEMPTY(existing)) {
				rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, first->addr, cmt);
				annotated++;
			} else if (!strstr(existing, cmt)) {
				char *merged = rz_str_newf("%s; %s", existing, cmt);
				if (merged) {
					rz_meta_set_string(core->analysis, RZ_META_TYPE_COMMENT, first->addr, merged);
					free(merged);
					annotated++;
				}
			}
			free(cmt);
		}
		i = j;
	}
	return annotated;
}

/**
 * \brief Print resolved API hash matches in the requested output mode.
 */
RZ_API RzCmdStatus rz_core_api_hash_matches_print(RZ_NONNULL RzCore *core,
	RZ_NONNULL const RzPVector /*<RzCoreApiHashMatch *>*/ *matches,
	bool include_addr, RZ_NONNULL RZ_OUT RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->cons && matches && state, RZ_CMD_STATUS_ERROR);

	rz_cmd_state_output_array_start(state);
	if (include_addr) {
		rz_cmd_state_output_set_columnsf(state, "XXsss", "addr", "hash", "algo", "dll", "name");
	} else {
		rz_cmd_state_output_set_columnsf(state, "Xsss", "hash", "algo", "dll", "name");
	}

	PJ *pj = state->d.pj;
	void **it;
	rz_pvector_foreach (matches, it) {
		const RzCoreApiHashMatch *m = *it;
		switch (state->mode) {
		case RZ_OUTPUT_MODE_STANDARD:
			if (include_addr) {
				if (m->bits == 64) {
					rz_cons_printf(core->cons, "0x%08" PFMT64x " 0x%016" PFMT64x " %s %s!%s\n",
						m->addr, m->hash, m->algo, m->dll, m->name);
				} else {
					rz_cons_printf(core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " %s %s!%s\n",
						m->addr, m->hash, m->algo, m->dll, m->name);
				}
			} else {
				if (m->bits == 64) {
					rz_cons_printf(core->cons, "0x%016" PFMT64x " %s %s!%s\n",
						m->hash, m->algo, m->dll, m->name);
				} else {
					rz_cons_printf(core->cons, "0x%08" PFMT64x " %s %s!%s\n",
						m->hash, m->algo, m->dll, m->name);
				}
			}
			break;
		case RZ_OUTPUT_MODE_TABLE:
			if (include_addr) {
				rz_table_add_rowf(state->d.t, "XXsss", m->addr, (ut64)m->hash,
					m->algo, m->dll, m->name);
			} else {
				rz_table_add_rowf(state->d.t, "Xsss", (ut64)m->hash,
					m->algo, m->dll, m->name);
			}
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(pj);
			if (include_addr) {
				pj_kn(pj, "addr", m->addr);
			}
			pj_kn(pj, "hash", (ut64)m->hash);
			pj_ks(pj, "algo", m->algo);
			pj_ks(pj, "dll", m->dll);
			pj_ks(pj, "name", m->name);
			pj_end(pj);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			if (include_addr) {
				rz_cons_printf(core->cons, "0x%08" PFMT64x " %s!%s\n",
					m->addr, m->dll, m->name);
			} else {
				rz_cons_printf(core->cons, "%s!%s\n", m->dll, m->name);
			}
			break;
		default:
			rz_warn_if_reached();
			return RZ_CMD_STATUS_NONEXISTINGCMD;
		}
	}

	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}

/**
 * \brief Print Rizin comment commands (`CCu`) for resolved API hash call-sites.
 */
RZ_API void rz_core_api_hash_commands_print(RZ_NONNULL RzCore *core,
	RZ_NONNULL const RzPVector /*<RzCoreApiHashMatch *>*/ *matches) {
	rz_return_if_fail(core && core->cons && matches);

	size_t n = rz_pvector_len(matches);
	size_t i = 0;
	while (i < n) {
		const RzCoreApiHashMatch *first = rz_pvector_at(matches, i);
		if (first->addr == UT64_MAX) {
			i++;
			continue;
		}
		size_t j = i + 1;
		while (j < n) {
			const RzCoreApiHashMatch *next = rz_pvector_at(matches, j);
			if (next->addr != first->addr) {
				break;
			}
			j++;
		}
		char *cmt = api_hash_format_group_comment(matches, i, j);
		if (cmt) {
			rz_cons_printf(core->cons, "CCu %s @ 0x%08" PFMT64x "\n", cmt, first->addr);
			free(cmt);
		}
		i = j;
	}
}

/**
 * \brief Print built-in supported API hash algorithms.
 */
RZ_API RzCmdStatus rz_core_api_hash_algos_print(RZ_NONNULL RzCore *core,
	RZ_NONNULL RZ_OUT RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->cons && core->hash && state, RZ_CMD_STATUS_ERROR);

	rz_cmd_state_output_array_start(state);
	rz_cmd_state_output_set_columnsf(state, "ss", "name", "description");

	PJ *pj = state->d.pj;
	HtSP /*<void *>*/ *seen = ht_sp_new(HT_STR_DUP, NULL, NULL);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(builtin_algos); i++) {
		const ApiHashAlgoSpec *spec = &builtin_algos[i];
		if (!rz_hash_plugin_by_name(core->hash, spec->plugin_name)) {
			continue;
		}
		if (seen) {
			ht_sp_insert(seen, spec->name, (void *)1);
		}
		switch (state->mode) {
		case RZ_OUTPUT_MODE_STANDARD:
			rz_cons_printf(core->cons, "%-16s %s\n", spec->name, spec->description);
			break;
		case RZ_OUTPUT_MODE_TABLE:
			rz_table_add_rowf(state->d.t, "ss", spec->name, spec->description);
			break;
		case RZ_OUTPUT_MODE_JSON:
			pj_o(pj);
			pj_ks(pj, "name", spec->name);
			pj_ks(pj, "description", spec->description);
			pj_end(pj);
			break;
		case RZ_OUTPUT_MODE_QUIET:
			rz_cons_println(core->cons, spec->name);
			break;
		default:
			ht_sp_free(seen);
			rz_warn_if_reached();
			return RZ_CMD_STATUS_NONEXISTINGCMD;
		}
	}

	RzCoreApiHashDb *cached = api_hash_get_cached_db(core);
	const RzPVector /*<RzahDb *>*/ *rzah_dbs = cached ? cached->rzah_dbs : NULL;
	if (rzah_dbs) {
		void **it;
		rz_pvector_foreach (rzah_dbs, it) {
			const RzahDb *rdb = *it;
			for (ut32 i = 0; i < rdb->algo_count; i++) {
				const ut8 *a = rdb->buf + rdb->algos_off + ((ut64)i * RZAH_ALGO_SIZE);
				const char *name = rzah_str(rdb, rz_read_le32(a));
				const char *desc = rzah_str(rdb, rz_read_le32(a + 4));
				if (!name) {
					continue;
				}
				bool found = false;
				if (seen && (ht_sp_find(seen, name, &found), found)) {
					continue;
				}
				if (seen) {
					ht_sp_insert(seen, name, (void *)1);
				}
				const char *d = desc ? desc : "";
				switch (state->mode) {
				case RZ_OUTPUT_MODE_STANDARD:
					rz_cons_printf(core->cons, "%-16s %s\n", name, d);
					break;
				case RZ_OUTPUT_MODE_TABLE:
					rz_table_add_rowf(state->d.t, "ss", name, d);
					break;
				case RZ_OUTPUT_MODE_JSON:
					pj_o(pj);
					pj_ks(pj, "name", name);
					pj_ks(pj, "description", d);
					pj_end(pj);
					break;
				case RZ_OUTPUT_MODE_QUIET:
					rz_cons_println(core->cons, name);
					break;
				default:
					ht_sp_free(seen);
					rz_warn_if_reached();
					return RZ_CMD_STATUS_NONEXISTINGCMD;
				}
			}
		}
	}
	ht_sp_free(seen);

	rz_cmd_state_output_array_end(state);
	return RZ_CMD_STATUS_OK;
}
