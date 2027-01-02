// SPDX-FileCopyrightText: 2022-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_list.h>
#include <rz_search.h>
#include <rz_types.h>
#include <rz_util.h>
#include <rz_vector.h>

typedef struct search_interval_t {
	ut64 paddr;
	ut64 psize;
	/**
	 * Bytes scanned before and after the interval; the strings starting there belong to the
	 * neighbour intervals, but the scan needs them to find whole the strings crossing the
	 * interval boundaries. It is 0 when the interval boundaries are real (i.e. sections).
	 */
	ut64 margin;
} SearchInterval;

typedef struct shared_data_t {
	RzThreadLock *lock;
	RzBinFile *bf;
	HtUP *strings_db;
	RzStrEnc string_encoding;
	size_t max_uni_blocks;
	size_t buffer_size;
	size_t min_str_length;
	bool check_ascii_freq;
	bool prefer_big_endian;
	RzVector /*<RzCodePoint>*/ *user_unprintable;
} SharedData;

typedef struct search_thread_data_t {
	RzThreadQueue /*<SearchInterval *>*/ *intervals;
	RzPVector /*<RzBinString *>*/ *results;
	SharedData *shared;
	RzAtomicBool *loop;
} SearchThreadData;

static st64 shared_data_read_at(SharedData *sd, ut64 addr, ut8 *buf, ut64 size) {
	rz_th_lock_enter(sd->lock);
	st64 ret = rz_buf_read_at(sd->bf->buf, addr, buf, size);
	rz_th_lock_leave(sd->lock);
	return ret;
}

static bool shared_ht_up_insert(SharedData *sd, const ut64 key, void *value) {
	rz_th_lock_enter(sd->lock);
	bool ret = ht_up_insert(sd->strings_db, key, value);
	rz_th_lock_leave(sd->lock);
	return ret;
}

static bool is_data_section(RzBinFile *a, RzBinSection *s) {
	if (s->has_strings || s->is_data) {
		return true;
	} else if (!s->name) {
		return false;
	}
	// Rust binaries contains the _const section which is a data section.
	return strstr(s->name, "_const") != NULL;
}

static RzBinString *to_bin_string(RzDetectedString *src) {
	RzBinString *dst = RZ_NEW0(RzBinString);
	if (!dst) {
		rz_detected_string_free(src);
		RZ_LOG_ERROR("bin_file_strings: cannot allocate RzBinString.\n");
		return NULL;
	}

	dst->string = src->string;
	dst->size = src->size;
	dst->length = src->length;
	dst->type = src->encoding;
	dst->paddr = src->addr;
	dst->vaddr = src->addr;

	// variables has been transfered to RzBinString
	free(src->byte_mem_map);
	free(src);
	return dst;
}

static RzPVector /*<RzBinString *>*/ *string_wildcard_search(
	RzBinFile *bf,
	const RzList /*<RzInterval *>*/ *intervals,
	const RzBinStringSearchOpt *opt) {
	// If the string encoding doesn't need scanning,
	// we can create a wildcard pattern and search it.
	// This speeds up the string search a lot.
	RzSearchOpt *search_opts = rz_search_opt_new();
	if (!search_opts) {
		RZ_LOG_ERROR("bin_file_strings: search_opts NULL check failed!\n");
		return NULL;
	}
	size_t n_threads = opt->max_threads ? opt->max_threads : rz_th_max_threads(0);
	// We only search with one thread, because this function
	// was already dispatched into its own thread.
	rz_search_opt_set_max_threads(search_opts, n_threads);
	rz_search_opt_set_show_progress_from_str(search_opts, "no");
	if (opt->max_region_size) {
		rz_search_opt_set_chunk_size(search_opts, opt->max_region_size);
	}

	// The find options allow to configure string specific settings.
	RzSearchFindOpt *find_opts = rz_search_find_opt_new();
	if (!find_opts) {
		rz_search_opt_free(search_opts);
		RZ_LOG_ERROR("bin_file_strings: find_opts NULL check failed!\n");
		return NULL;
	}

	size_t match_alignment = rz_string_enc_code_point_width(opt->string_encoding);
	if (!match_alignment) {
		rz_warn_if_reached();
		match_alignment = 1;
	}

	rz_search_find_opt_set_alignment(find_opts, match_alignment);
	rz_search_find_opt_set_overlap_match(find_opts, false);
	if (!rz_search_opt_set_find_options(search_opts, find_opts)) {
		rz_search_opt_free(search_opts);
		RZ_LOG_ERROR("bin_file_strings: Setting find options failed!\n");
		return NULL;
	}
	rz_search_find_opt_set_alignment(find_opts, match_alignment);
	rz_search_find_opt_set_overlap_match(find_opts, false);

	RzSearchCollection *collection = rz_search_collection_strings(NULL, n_threads);
	if (!collection) {
		rz_search_opt_free(search_opts);
		RZ_LOG_ERROR("bin_file_strings: Collection NULL check failed!\n");
		return NULL;
	}

	char *wildcard = rz_regex_create_wildcard_pattern(opt->min_length, 0);
	if (!wildcard) {
		RZ_LOG_ERROR("bin_file_strings: Failed to create wildcard pattern!\n");
		rz_search_collection_free(collection);
		rz_search_opt_free(search_opts);
		return NULL;
	}
	if (!rz_search_collection_string_add(collection, wildcard, RZ_REGEX_EXTENDED, match_alignment, opt->string_encoding)) {
		RZ_LOG_ERROR("bin_file_strings: Failed to add wildcard pattern!\n");
		free(wildcard);
		rz_search_collection_free(collection);
		rz_search_opt_free(search_opts);
		return NULL;
	}
	free(wildcard);

	RzList *hits = rz_search_on_buffer(search_opts, collection, bf->buf, intervals);
	rz_search_collection_free(collection);
	rz_search_opt_free(search_opts);

	if (!hits) {
		RZ_LOG_ERROR("bin_file_strings: rz_search_on_buffer() failed!\n");
		return NULL;
	}
	RzPVector *bin_strings = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!bin_strings) {
		rz_list_free(hits);
		return NULL;
	}
	RzListIter *it;
	RzSearchHit *hit;
	rz_list_foreach (hits, it, hit) {
		RzBinString *bfs = RZ_NEW0(RzBinString);
		if (!bfs) {
			goto convert_error;
		}
		bfs->string = RZ_NEWS0(char, hit->size + 1);
		if (!bfs->string) {
			rz_bin_string_free(bfs);
			goto convert_error;
		}
		if (rz_buf_read_at(bf->buf, hit->address, (ut8 *)bfs->string, hit->size) == 0) {
			RZ_LOG_WARN("bin_file_strings: Failed read RzBinString data at paddr: 0x%" PFMT64x "\n", hit->address);
			rz_bin_string_free(bfs);
			continue;
		}
		ut8 *utf8_str = NULL;
		if (!(opt->string_encoding == RZ_STRING_ENC_8BIT || opt->string_encoding == RZ_STRING_ENC_UTF8)) {
			// Convert to UTF-8.
			switch (opt->string_encoding) {
			default:
				rz_warn_if_reached();
				break;
			case RZ_STRING_ENC_UTF16LE:
			case RZ_STRING_ENC_UTF16BE:
				utf8_str = rz_str_utf16_to_utf8((ut8 *)bfs->string, hit->size, opt->string_encoding == RZ_STRING_ENC_UTF16BE);
				break;
			case RZ_STRING_ENC_UTF32LE:
			case RZ_STRING_ENC_UTF32BE:
				utf8_str = rz_str_utf32_to_utf8((ut8 *)bfs->string, hit->size, opt->string_encoding == RZ_STRING_ENC_UTF32BE);
				break;
			}
		}
		if (utf8_str) {
			free(bfs->string);
			bfs->string = (char *)utf8_str;
		}
		ut64 length;
		rz_search_hit_detail_get_unsigned(hit->detail, &length);
		bfs->length = length;
		bfs->size = hit->size;
		bfs->paddr = hit->address;
		if (bf->o) {
			// only available when rzbin is used.
			bfs->paddr += bf->o->boffset;
			bfs->vaddr = rz_bin_object_p2v(bf->o, bfs->paddr);
		}
		bfs->type = opt->string_encoding;
		rz_pvector_push(bin_strings, bfs);
	}
	rz_list_free(hits);
	return bin_strings;

convert_error:
	rz_pvector_free(bin_strings);
	rz_list_free(hits);
	RZ_LOG_ERROR("bin_file_strings: Critical convert error.\n");
	return NULL;
}

/**
 * \brief Scans the strings starting within [paddr, paddr + interval_size).
 *
 * The scan begins \p margin bytes before the interval and ends \p margin bytes after it
 * (within the file): the scanner needs to see the whole string crossing the start of the
 * interval to skip it, and the whole string crossing its end to report it complete.
 * Only the strings starting within the interval are returned.
 *
 * \param shared        The data shared between the search threads.
 * \param paddr         Start of the interval.
 * \param interval_size Size of the interval.
 * \param margin        Bytes scanned before and after the interval.
 * \return The detected strings, or NULL when there are none or on failure.
 */
static RzList /*<RzDetectedString *>*/ *string_scan_range(SharedData *shared, const ut64 paddr, const ut64 interval_size, const ut64 margin) {
	ut64 file_size = shared->bf->size;
	ut64 itv_end = paddr + interval_size;
	ut64 scan_begin = paddr > margin ? paddr - margin : 0;
	ut64 scan_end = UT64_ADD_OVFCHK(itv_end, margin) ? UT64_MAX : itv_end + margin;
	if (margin && scan_end > file_size) {
		scan_end = RZ_MAX(file_size, itv_end);
	}
	ut64 scan_size = scan_end - scan_begin;

	RzList *found = rz_list_newf((RzListFree)rz_detected_string_free);
	if (!found) {
		return NULL;
	}

	// ensure the scan buffer size is less or equal to the the actual scanned size.
	size_t buffer_size = RZ_MIN(shared->buffer_size, scan_size);

	RzUtilStrScanOptions scan_opt = {
		.max_str_length = buffer_size,
		.min_str_length = shared->min_str_length,
		.prefer_big_endian = shared->prefer_big_endian,
		.check_ascii_freq = shared->check_ascii_freq,
		.user_unprintable = shared->user_unprintable,
	};

	ut8 *buf = calloc(scan_size, 1);
	if (!buf) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate string seac buffer.\n");
		rz_list_free(found);
		return NULL;
	}

	shared_data_read_at(shared, scan_begin, buf, scan_size);

	int count = rz_scan_strings_raw(buf, found, &scan_opt, scan_begin, scan_end, shared->string_encoding);
	free(buf);

	if (count <= 0) {
		RZ_FREE_CUSTOM(found, rz_list_free);
		return NULL;
	}

	// drops the strings of the margins, which belong to the neighbour intervals.
	RzListIter *it, *tmp;
	RzDetectedString *ds;
	rz_list_foreach_safe (found, it, tmp, ds) {
		if (ds->addr < paddr || ds->addr >= itv_end) {
			rz_list_delete(found, it);
		}
	}
	if (rz_list_empty(found)) {
		RZ_FREE_CUSTOM(found, rz_list_free);
	}
	return found;
}

static void *search_string_thread_runner(SearchThreadData *std) {
	SearchInterval *itv = NULL;
	RzDetectedString *detected = NULL;
	ut64 paddr = 0, psize = 0, margin = 0;
	bool loop = true;
	SharedData *shared = std->shared;
	const RzBinFile *bf = shared->bf; // this data is always RO

	do {
		void *data = NULL;
		if (!rz_th_queue_pop(std->intervals, false, &data) || !data) {
			break;
		}
		itv = (SearchInterval *)data;
		paddr = itv->paddr;
		psize = itv->psize;
		margin = itv->margin;
		free(itv);
		RZ_LOG_DEBUG("[%p] searching between [0x%08" PFMT64x " : 0x%08" PFMT64x "]\n", std, paddr, paddr + psize);

		RzList *list = string_scan_range(shared, paddr, psize, margin);
		while (list && rz_atomic_bool_get(std->loop)) {
			detected = rz_list_pop_head(list);
			if (!detected) {
				break;
			}

			RzBinString *bstr = to_bin_string(detected);
			if (!bstr || !rz_pvector_push(std->results, bstr)) {
				rz_bin_string_free(bstr);
				loop = false;
				break;
			} else if (!bf->o) {
				continue;
			}

			// find virt address.
			bstr->paddr += bf->o->boffset;
			bstr->vaddr = rz_bin_object_p2v(bf->o, bstr->paddr);

			shared_ht_up_insert(shared, bstr->vaddr, bstr);
		}

		rz_list_free(list);
	} while (loop && rz_atomic_bool_get(std->loop));

	RZ_LOG_DEBUG("[%p] died\n", std);
	return NULL;
}

static void bin_file_string_search_free(SearchThreadData *std) {
	if (!std) {
		return;
	}
	rz_pvector_free(std->results);
	rz_atomic_bool_free(std->loop);
	free(std);
}

static void interrupt_thread(RzThread *thread) {
	if (!thread) {
		return;
	}
	SearchThreadData *std = (SearchThreadData *)rz_th_get_user(thread);
	rz_atomic_bool_set(std->loop, false);
	rz_th_wait(thread);
}

static void interrupt_pool(RzThreadPool *pool) {
	size_t pool_size = rz_th_pool_size(pool);
	for (size_t i = 0; i < pool_size; ++i) {
		RzThread *th = rz_th_pool_get_thread(pool, i);
		interrupt_thread(th);
	}
}

static bool create_string_search_thread(RzThreadPool *pool, RzThreadQueue /*<SearchInterval *>*/ *intervals, SharedData *shared) {
	SearchThreadData *std = RZ_NEW0(SearchThreadData);
	if (!std) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate SearchThreadData.\n");
		return false;
	}

	std->results = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!std->results) {
		bin_file_string_search_free(std);
		return false;
	}
	std->shared = shared;
	std->intervals = intervals;
	std->loop = rz_atomic_bool_new(true);

	RzThread *thread = rz_th_new((RzThreadFunction)search_string_thread_runner, std);
	if (!thread) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate RzThread\n");
		bin_file_string_search_free(std);
		return false;
	} else if (!rz_th_pool_add_thread(pool, thread)) {
		RZ_LOG_ERROR("bin_file_strings: cannot add thread to pool\n");
		interrupt_thread(thread);
		bin_file_string_search_free(std);
		rz_th_free(thread);
		return false;
	}
	return true;
}

#define CFSTRING_FLAG_CONST_MASK  0x07c0
#define CFSTRING_FLAG_IS_UNICODE  0x0010
#define CFSTRING_MAX_INLINE_LEN   4096
#define CFSTRING_MAX_SECTION_SIZE RZ_BIN_STRING_SEARCH_MAX_REGION_SIZE

/**
 * \brief Translate an unshifted virtual address from a \c __cfstring entry to a buffer offset.
 *
 * Unlike \c rz_bin_object_v2p(), which matches shifted virtual addresses against
 * \c rz_bin_object_addr_with_base(), \c __cfstring entries store link-time file virtual
 * addresses that correspond directly to unshifted \c map->vaddr values regardless of
 * \c o->baddr_shift.
 */
static ut64 cfstring_vaddr_to_buf_off(RZ_NONNULL const RzBinObject *o, ut64 vaddr) {
	if (!o->maps) {
		return UT64_MAX;
	}
	void **iter;
	rz_pvector_foreach_prev(o->maps, iter) {
		const RzBinMap *map = *iter;
		if (vaddr >= map->vaddr && vaddr - map->vaddr < map->vsize) {
			ut64 delta = vaddr - map->vaddr;
			if (delta >= map->psize || UT64_ADD_OVFCHK(map->paddr, delta)) {
				return UT64_MAX;
			}
			ut64 paddr = map->paddr + delta;
			return paddr >= o->opts.loadaddr ? paddr - o->opts.loadaddr : UT64_MAX;
		}
	}
	return UT64_MAX;
}

/**
 * \brief Create a \c cstr.-prefixed \p RzBinString for a CFString entry and record it.
 *
 * \param strings_db Hash table mapping virtual addresses to discovered \p RzBinString items.
 * \param results    Output vector receiving ownership of the allocated \p RzBinString.
 * \param text       Decoded string text without the \c cstr. prefix.
 * \param type       String encoding.
 * \param length     String length in code units.
 * \param size       String size in bytes.
 * \param paddr      Buffer-relative physical offset of the CFString entry.
 * \param vaddr      Virtual address of the CFString entry.
 * \return true on success, false on allocation failure.
 */
static bool cfstring_add(HtUP *strings_db, RzPVector /*<RzBinString *>*/ *results,
	const char *text, RzStrEnc type, ut32 length, ut32 size, ut64 paddr, ut64 vaddr) {
	RzBinString *bs = RZ_NEW0(RzBinString);
	if (!bs) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate RzBinString\n");
		return false;
	}
	bs->string = rz_str_newf("cstr.%s", text);
	if (!bs->string) {
		free(bs);
		return false;
	}
	bs->type = type;
	bs->length = length;
	bs->size = size;
	bs->vaddr = vaddr;
	bs->paddr = paddr;
	if (!rz_pvector_push(results, bs)) {
		rz_bin_string_free(bs);
		return false;
	}
	ht_up_insert(strings_db, bs->vaddr, bs);
	return true;
}

static void string_scan_range_cfstring(RzBinFile *bf, HtUP *strings_db, RzPVector /*<RzBinString *>*/ *results, const RzBinSection *section, size_t min_length) {
	// load objc/swift strings from CFstring table section

	RzBinObject *o = bf->o;
	const int bits = o->info ? o->info->bits : 32;
	const bool be = o->info && o->info->big_endian;
	const ut64 cfstr_size = (bits == 64) ? 32 : 16;
	const ut64 word_size = (bits == 64) ? 8 : 4;
	const ut64 loadaddr = o->opts.loadaddr;
	const ut64 buf_size = rz_buf_size(bf->buf);
	if (buf_size == UT64_MAX || bf->size <= 0 || section->size < cfstr_size || section->paddr < loadaddr) {
		return;
	}
	const ut64 limit = RZ_MIN(buf_size, (ut64)bf->size);
	const ut64 sec_buf_off = section->paddr - loadaddr;
	if (sec_buf_off >= limit) {
		return;
	}
	const ut64 read_size = RZ_MIN(RZ_MIN(section->size, limit - sec_buf_off), (ut64)CFSTRING_MAX_SECTION_SIZE);
	if (read_size < cfstr_size) {
		return;
	}

	ut8 *sbuf = calloc((size_t)read_size, 1);
	if (!sbuf) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate RzBinString.\n");
		return;
	}

	st64 nread = rz_buf_read_at(bf->buf, sec_buf_off, sbuf, (size_t)read_size);
	if (nread < (st64)cfstr_size) {
		free(sbuf);
		return;
	}
	const ut64 avail = (ut64)nread;
	for (ut64 i = 0; i <= avail - cfstr_size; i += cfstr_size) {
		const ut8 *entry = sbuf + i;
		const ut64 cfstr_paddr = sec_buf_off + i;
		const ut64 cfstr_vaddr = section->vaddr + i;
		const ut64 flags = (bits == 64) ? rz_read_ble64(entry + word_size, be) : rz_read_ble32(entry + word_size, be);
		const ut64 cstr_vaddr = (bits == 64) ? rz_read_ble64(entry + word_size * 2, be) : rz_read_ble32(entry + word_size * 2, be);
		const ut64 str_len = (bits == 64) ? rz_read_ble64(entry + word_size * 3, be) : rz_read_ble32(entry + word_size * 3, be);
		if (!cstr_vaddr || cstr_vaddr == UT64_MAX) {
			continue;
		}

		const char *text = NULL;
		char *decoded = NULL;
		RzStrEnc enc = RZ_STRING_ENC_UTF8;
		ut32 str_length = 0;
		ut32 str_size = 0;
		RzBinString *s = ht_up_find(strings_db, cstr_vaddr, NULL);
		if (s) {
			text = s->string;
			enc = s->type;
			str_length = s->length;
			str_size = s->size;
		} else {
			if ((flags & CFSTRING_FLAG_CONST_MASK) != CFSTRING_FLAG_CONST_MASK || !str_len || str_len < min_length || str_len > CFSTRING_MAX_INLINE_LEN) {
				continue;
			}
			const ut64 cstr_paddr = cfstring_vaddr_to_buf_off(o, cstr_vaddr);
			if (cstr_paddr == UT64_MAX || cstr_paddr >= limit) {
				continue;
			}
			const bool is_utf16 = (flags & CFSTRING_FLAG_IS_UNICODE) != 0;
			const ut64 byte_len = is_utf16 ? str_len * 2 : str_len;
			if (byte_len > limit - cstr_paddr) {
				continue;
			}
			ut8 *raw = malloc(byte_len);
			if (!raw) {
				break;
			}
			if (rz_buf_read_at(bf->buf, cstr_paddr, raw, byte_len) != (st64)byte_len) {
				free(raw);
				continue;
			}
			// rz_str_utf16_to_utf8() takes big_endian in utf16.c despite its header parameter name.
			decoded = is_utf16
				? (char *)rz_str_utf16_to_utf8(raw, byte_len, be)
				: rz_str_ndup((const char *)raw, byte_len);
			free(raw);
			if (RZ_STR_ISEMPTY(decoded)) {
				free(decoded);
				continue;
			}
			text = decoded;
			enc = is_utf16 ? (be ? RZ_STRING_ENC_UTF16BE : RZ_STRING_ENC_UTF16LE) : RZ_STRING_ENC_UTF8;
			str_length = (ut32)str_len;
			str_size = (ut32)byte_len;
		}
		bool added = cfstring_add(strings_db, results, text, enc, str_length, str_size, cfstr_paddr, cfstr_vaddr);
		free(decoded);
		if (!added) {
			break;
		}
	}
	free(sbuf);
}

static int string_compare_sort(const RzBinString *a, const RzBinString *b, void *user) {
	if (b->paddr > a->paddr) {
		return -1;
	} else if (b->paddr < a->paddr) {
		return 1;
	} else if (b->vaddr > a->vaddr) {
		return -1;
	} else if (b->vaddr < a->vaddr) {
		return 1;
	}
	return 0;
}

static void scan_cfstring_table(RzBinFile *bf, HtUP *strings_db, RzPVector /*<RzBinString *>*/ *results, ut64 max_region_size, size_t min_length) {
	void **iter = NULL;
	RzBinSection *section = NULL;
	RzBinObject *o = bf->o;
	if (!o) {
		return;
	}
	rz_pvector_foreach (o->sections, iter) {
		section = *iter;
		if (!section->name || section->paddr >= bf->size) {
			continue;
		} else if (max_region_size && section->size > max_region_size) {
			RZ_LOG_WARN("bin_file_strings: search interval size (0x%" PFMT64x
				    ") exceeds max region size (0x%" PFMT64x "), skipping it.\n",
				section->size, max_region_size);
			continue;
		}

		if (strstr(section->name, "__cfstring")) {
			string_scan_range_cfstring(bf, strings_db, results, section, min_length);
		}
	}
}

/**
 * \brief  Sets the RzBinStringSearchOpt struct to its default options.
 *
 * \param  opt   The RzBinStringSearchOpt struct to initialize.
 */
RZ_API void rz_bin_string_search_opt_init(RZ_NONNULL RzBinStringSearchOpt *opt) {
	rz_return_if_fail(opt);
	opt->max_threads = RZ_THREAD_N_CORES_ALL_AVAILABLE;
	opt->min_length = RZ_BIN_STRING_SEARCH_MIN_STRING;
	opt->max_length = RZ_BIN_STRING_SEARCH_BUFFER_SIZE;
	opt->max_region_size = RZ_BIN_STRING_SEARCH_MAX_REGION_SIZE;
	opt->raw_alignment = RZ_BIN_STRING_SEARCH_RAW_FILE_ALIGNMENT;
	opt->string_encoding = RZ_STRING_ENC_GUESS;
	opt->check_ascii_freq = RZ_BIN_STRING_SEARCH_CHECK_ASCII_FREQ;
	opt->user_unprintable = NULL;
	opt->mode = RZ_BIN_STRING_SEARCH_MODE_AUTO;
}

/**
 * \brief Generates the intervals where the strings are searched.
 *
 * In raw mode the file is split in one interval per thread when the strings are scanned, or in
 * more intervals when they would exceed the max region size; each interval is scanned with a
 * margin around it, so the strings crossing the boundaries are found whole. The wildcard search splits the buffer in its own overlapping windows, thus it receives
 * the whole file as a single interval: the boundaries of the intervals end the search.
 *
 * \param bf               The RzBinFile to search.
 * \param opt              The string search options.
 * \param pool_size        The number of search threads.
 * \param scan_for_strings True when the strings are scanned (the list does not own the intervals),
 *                         false when they are searched with a wildcard pattern.
 * \return The list of SearchInterval, or NULL on failure.
 */
static RzList /*<RzInterval *>*/ *gen_intervals(RzBinFile *bf, const RzBinStringSearchOpt *opt, size_t pool_size, bool scan_for_strings) {
	bool has_sections = bf->o && !rz_pvector_empty(bf->o->sections);
	const size_t raw_alignment = opt->raw_alignment;
	RzBinStringSearchMode mode = opt->mode;
	RzList *intervals = scan_for_strings ? rz_list_new() : rz_list_newf((RzListFree)rz_itv_free);
	if (!intervals) {
		goto fail;
	}

	if (mode == RZ_BIN_STRING_SEARCH_MODE_AUTO && !has_sections) {
		mode = RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY;
	}

	if (mode == RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY && !scan_for_strings) {
		// the wildcard search handles its own windows: one interval for the whole file.
		SearchInterval *itv = RZ_NEW0(SearchInterval);
		if (!itv) {
			RZ_LOG_ERROR("bin_file_strings: cannot allocate SearchInterval.\n");
			goto fail;
		}
		itv->paddr = 0;
		itv->psize = bf->size;
		if (!rz_list_push(intervals, itv)) {
			free(itv);
			RZ_LOG_ERROR("bin_file_strings: failed to push SearchInterval.\n");
			goto fail;
		}
	} else if (mode == RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY) {
		// returns all the strings found on the RzBinFile.
		// a string has at most max_length code points of RZ_UNICODE_MAX_BYTES_PER_CHAR bytes each.
		ut64 margin = (ut64)opt->max_length * RZ_UNICODE_MAX_BYTES_PER_CHAR;
		ut64 section_size = bf->size / pool_size;
		if (section_size & (raw_alignment - 1)) {
			section_size += raw_alignment;
			section_size &= ~(raw_alignment - 1);
		}
		if (opt->max_region_size && section_size > opt->max_region_size) {
			// more intervals than threads: the threads take them from a queue.
			ut64 region_size = opt->max_region_size & ~(raw_alignment - 1);
			if (!region_size) {
				region_size = raw_alignment;
			}
			RZ_LOG_WARN("bin_file_strings: region size 0x%" PFMT64x " exceeds the limits, shrunk down to 0x%" PFMT64x ".\n",
				section_size, region_size);
			section_size = region_size;
		}
		if (!section_size) {
			section_size += raw_alignment;
		}

		for (ut64 from = 0; from < bf->size; from += section_size) {
			SearchInterval *itv = RZ_NEW0(SearchInterval);
			if (!itv) {
				RZ_LOG_ERROR("bin_file_strings: cannot allocate SearchInterval.\n");
				goto fail;
			}

			itv->paddr = from;
			itv->psize = section_size;
			itv->margin = margin;
			if ((itv->paddr + itv->psize) > bf->size) {
				itv->psize = bf->size - itv->paddr;
			}
			if (!rz_list_push(intervals, itv)) {
				RZ_LOG_ERROR("bin_file_strings: failed to push SearchInterval.\n");
				goto fail;
			}
		}
	} else if (has_sections) {
		// returns only the strings found on the RzBinFile but within the data section
		void **iter = NULL;
		RzBinSection *section = NULL;
		RzBinObject *o = bf->o;
		rz_pvector_foreach (o->sections, iter) {
			section = *iter;
			if (section->paddr >= bf->size) {
				continue;
			} else if (opt->max_region_size && section->size > opt->max_region_size) {
				RZ_LOG_WARN("bin_file_strings: search interval size (0x%" PFMT64x
					    ") exceeds max region size (0x%" PFMTSZx "), skipping it.\n",
					section->size, opt->max_region_size);
				continue;
			}

			if (!is_data_section(bf, section)) {
				continue;
			}

			SearchInterval *itv = RZ_NEW0(SearchInterval);
			if (!itv) {
				RZ_LOG_ERROR("bin_file_strings: cannot allocate SearchInterval.\n");
				goto fail;
			}

			itv->paddr = section->paddr;
			itv->psize = section->size;
			if ((itv->paddr + itv->psize) > bf->size) {
				itv->psize = bf->size - itv->paddr;
			}
			if (!rz_list_push(intervals, itv)) {
				RZ_LOG_ERROR("bin_file_strings: failed to push SearchInterval.\n");
				goto fail;
			}
		}
	} else {
		RZ_LOG_WARN("The binary loader searches strings only in the read only sections, "
			    "but the binary has no sections.\n Please search strings manually with /z.\n");
	}
	return intervals;

fail:
	rz_list_free(intervals);
	return NULL;
}

/**
 * \brief Searches the strings of the data sections in a known encoding, which the
 * format knows from the target (i.e. UTF-16 for the 16 bits char of the TMS320 C28x).
 *
 * The other options are the ones of the user (RzBin.str_search_cfg); an encoding chosen
 * by the user is kept.
 *
 * \param bf The RzBinFile to search the strings in
 * \param encoding The encoding of the strings of the target
 * \return The strings found, or NULL on failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_file_strings_encoded(RZ_NONNULL RzBinFile *bf, RzStrEnc encoding) {
	rz_return_val_if_fail(bf, NULL);
	RzBinStringSearchOpt opt;
	if (bf->rbin) {
		opt = bf->rbin->str_search_cfg;
	} else {
		rz_bin_string_search_opt_init(&opt);
	}
	opt.mode = RZ_BIN_STRING_SEARCH_MODE_READ_ONLY_SECTIONS;
	if (opt.string_encoding == RZ_STRING_ENC_GUESS) {
		opt.string_encoding = encoding;
	}
	return rz_bin_file_strings(bf, &opt);
}

/**
 * \brief  Generates a RzList struct containing RzBinString from a given RzBinFile.
 * The search is performed multi-threaded.
 *
 * \param  bf   The RzBinFile to use for searching for strings
 * \param  opt  The options regarding the string search.
 *
 * \return On success returns RzList pointer, otherwise NULL
 */
RZ_API RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_file_strings(RZ_NONNULL RzBinFile *bf, RZ_NONNULL const RzBinStringSearchOpt *opt) {
	rz_return_val_if_fail(bf && opt, NULL);

	HtUP *strings_db = NULL;
	RzPVector *results = NULL;
	RzThreadQueue *intervals = NULL;
	RzThreadPool *pool = NULL;
	RzThreadLock *lock = NULL;
	size_t pool_size = 1;
	bool prefer_big_endian = false;
	RzList *itv_list = NULL;

	pool = rz_th_pool_new(opt->max_threads);
	if (!pool) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate thread pool.\n");
		goto fail;
	}
	pool_size = rz_th_pool_size(pool);
	bool scan_for_strings = rz_search_str_enc_needs_scanning(opt->string_encoding);
	itv_list = gen_intervals(bf, opt, pool_size, scan_for_strings);

	if (!itv_list) {
		RZ_LOG_ERROR("bin_file_strings: Failed to generate interval list.\n");
		goto fail;
	}

	if (!scan_for_strings) {
		// If scanning is not needed for the string search we
		// can instead just default to our normal string search
		// with a wildcard pattern.
		// It is much faster than scanning.
		RzPVector *res = string_wildcard_search(bf, itv_list, opt);
		rz_th_pool_free(pool);
		rz_list_free(itv_list);
		return res;
	}

	lock = rz_th_lock_new(false);
	if (!lock) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate thread lock.\n");
		goto fail;
	}

	intervals = rz_th_queue_new(RZ_THREAD_QUEUE_UNLIMITED, (RzListFree)free);
	if (!intervals) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate intervals queue.\n");
		goto fail;
	}

	strings_db = ht_up_new(NULL, NULL);
	if (!strings_db) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate string map.\n");
		goto fail;
	}

	RzListIter *it;
	RzInterval *itv;
	rz_list_foreach (itv_list, it, itv) {
		if (!rz_th_queue_push(intervals, itv, true)) {
			free(itv);
			RZ_LOG_ERROR("bin_file_strings: cannot append SearchInterval to list.\n");
			goto fail;
		}
	}
	rz_list_free(itv_list);
	itv_list = NULL;

	if (rz_th_queue_is_empty(intervals)) {
		// we just fail directly and return an empty vector, since there are no search intervals.
		goto fail;
	}

	if (bf->o) {
		const RzBinInfo *binfo = rz_bin_object_get_info(bf->o);
		// follow what RzBinInfo says only if the arch is set.
		prefer_big_endian = binfo && binfo->arch ? binfo->big_endian : false;
	}

	SharedData shared = {
		.lock = lock,
		.bf = bf,
		.strings_db = strings_db,
		.buffer_size = opt->max_length,
		.string_encoding = opt->string_encoding,
		.min_str_length = opt->min_length,
		.check_ascii_freq = opt->check_ascii_freq,
		.prefer_big_endian = prefer_big_endian,
		.user_unprintable = opt->user_unprintable,
	};

	if (shared.min_str_length < 1) {
		// always ensure string min length is at least 1
		shared.min_str_length = RZ_BIN_STRING_SEARCH_MIN_STRING;
	}

	RZ_LOG_VERBOSE("bin_file_strings: using %u threads\n", (ut32)pool_size);
	for (size_t i = 0; i < pool_size; ++i) {
		if (!create_string_search_thread(pool, intervals, &shared)) {
			interrupt_pool(pool);
			goto fail;
		}
	}

	rz_th_queue_close_when_empty(intervals);
	rz_th_pool_wait(pool);

	results = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!results) {
		RZ_LOG_ERROR("bin_file_strings: cannot allocate results list.\n");
		goto fail;
	}

	for (ut32 i = 0; i < pool_size; ++i) {
		RzThread *th = rz_th_pool_get_thread(pool, i);
		if (!th) {
			continue;
		}
		SearchThreadData *std = (SearchThreadData *)rz_th_get_user(th);
		if (std) {
			rz_pvector_join(results, std->results);
		}
	}

	if (opt->mode != RZ_BIN_STRING_SEARCH_MODE_RAW_BINARY) {
		scan_cfstring_table(bf, strings_db, results, opt->max_region_size, shared.min_str_length);
	}
	rz_pvector_sort(results, (RzPVectorComparator)string_compare_sort, NULL);

fail:
	if (pool) {
		for (ut32 i = 0; i < pool_size; ++i) {
			RzThread *th = rz_th_pool_get_thread(pool, i);
			if (!th) {
				continue;
			}
			SearchThreadData *std = (SearchThreadData *)rz_th_get_user(th);
			bin_file_string_search_free(std);
		}
		rz_th_pool_free(pool);
	}
	rz_list_free(itv_list);
	ht_up_free(strings_db);
	rz_th_lock_free(lock);
	rz_th_queue_free(intervals);
	return results;
}
