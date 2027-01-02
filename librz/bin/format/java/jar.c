// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "jar.h"
#include <rz_util/rz_str.h>
#include <zip.h>

#define JAR_BASE_VADDR               0x10000ULL
#define JAR_CLASS_ALIGN              16ULL
#define JAR_RESOURCE_ALIGN           0x1000ULL
#define JAR_MAX_ENTRIES              8192u
#define JAR_MAX_CLASS_SIZE           (16u * 1024u * 1024u)
#define JAR_MAX_TOTAL_CLASSES_SIZE   (128u * 1024u * 1024u)
#define JAR_MAX_RESOURCE_MAP_SIZE    (16u * 1024u * 1024u)
#define JAR_MAX_TOTAL_RESOURCES_SIZE (64u * 1024u * 1024u)
#define JAR_MAX_MANIFEST_SIZE        (1u * 1024u * 1024u)
#define JAR_READ_CHUNK_SIZE          16384u
#define JAR_MIN_CLASS_SIZE           32u

static inline ut64 align_up_u64(ut64 val, ut64 align) {
	if (align <= 1 || UT64_ADD_OVFCHK(val, align - 1)) {
		return val;
	}
	return (val + align - 1) & ~(align - 1);
}

static void jar_class_entry_free(RzBinJarClassEntry *ce) {
	if (!ce) {
		return;
	}
	free(ce->archive_path);
	free(ce->internal_name);
	rz_bin_java_class_free(ce->jclass);
	free(ce);
}

static void jar_resource_entry_free(RzBinJarResourceEntry *re) {
	if (!re) {
		return;
	}
	free(re->archive_path);
	free(re);
}

static bool has_zip_local_magic(const ut8 hdr[4]) {
	return hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x03 && hdr[3] == 0x04;
}

static bool has_java_class_magic(const ut8 hdr[4]) {
	return hdr[0] == 0xca && hdr[1] == 0xfe && hdr[2] == 0xba && hdr[3] == 0xbe;
}

static bool is_excluded_zip_container_entry(const char *name) {
	if (!name) {
		return false;
	}
	return !strcmp(name, "classes.dex") ||
		!strcmp(name, "AndroidManifest.xml") ||
		!strcmp(name, "word/document.xml") ||
		!strcmp(name, "xl/workbook.xml") ||
		!strcmp(name, "ppt/presentation.xml");
}

typedef struct jar_buf_source_t {
	RzBuffer *buf;
	ut64 size;
	ut64 offset;
	zip_error_t error;
} JarBufSource;

static zip_int64_t jar_buf_source_cb(void *userdata, void *data, zip_uint64_t len, zip_source_cmd_t cmd) {
	JarBufSource *ctx = (JarBufSource *)userdata;
	switch (cmd) {
	case ZIP_SOURCE_OPEN:
		ctx->offset = 0;
		return 0;
	case ZIP_SOURCE_READ: {
		if (ctx->offset >= ctx->size || len == 0) {
			return 0;
		}
		ut64 avail = ctx->size - ctx->offset;
		ut64 want = RZ_MIN(len, avail);
		want = RZ_MIN(want, (ut64)SIZE_MAX);
		want = RZ_MIN(want, (ut64)ST64_MAX);
		st64 nr = rz_buf_read_at(ctx->buf, ctx->offset, (ut8 *)data, (size_t)want);
		if (nr < 0) {
			zip_error_set(&ctx->error, ZIP_ER_READ, 0);
			return -1;
		}
		ctx->offset += (ut64)nr;
		return (zip_int64_t)nr;
	}
	case ZIP_SOURCE_CLOSE:
		return 0;
	case ZIP_SOURCE_STAT: {
		if (len < sizeof(zip_stat_t)) {
			zip_error_set(&ctx->error, ZIP_ER_INVAL, 0);
			return -1;
		}
		zip_stat_t *st = (zip_stat_t *)data;
		zip_stat_init(st);
		st->size = ctx->size;
		st->comp_size = ctx->size;
		st->comp_method = ZIP_CM_STORE;
		st->encryption_method = ZIP_EM_NONE;
		st->valid = ZIP_STAT_SIZE | ZIP_STAT_COMP_SIZE | ZIP_STAT_COMP_METHOD | ZIP_STAT_ENCRYPTION_METHOD;
		return (zip_int64_t)sizeof(*st);
	}
	case ZIP_SOURCE_ERROR:
		return zip_error_to_data(&ctx->error, data, len);
	case ZIP_SOURCE_FREE:
		zip_error_fini(&ctx->error);
		free(ctx);
		return 0;
	case ZIP_SOURCE_SEEK: {
		zip_int64_t new_off = zip_source_seek_compute_offset(ctx->offset, ctx->size, data, len, &ctx->error);
		if (new_off < 0) {
			return -1;
		}
		ctx->offset = (ut64)new_off;
		return 0;
	}
	case ZIP_SOURCE_TELL:
		if (ctx->offset > (ut64)ST64_MAX) {
			zip_error_set(&ctx->error, ZIP_ER_TELL, 0);
			return -1;
		}
		return (zip_int64_t)ctx->offset;
	case ZIP_SOURCE_SUPPORTS:
		return ZIP_SOURCE_SUPPORTS_SEEKABLE;
	default:
		zip_error_set(&ctx->error, ZIP_ER_OPNOTSUPP, 0);
		return -1;
	}
}

static zip_t *jar_open_zip_from_buf(RZ_NONNULL RzBuffer *buf) {
	ut64 sz = rz_buf_size(buf);
	if (sz == UT64_MAX || sz < 22 || sz > (ut64)ST64_MAX) {
		return NULL;
	}
	ut8 hdr[4] = { 0 };
	if (rz_buf_read_at(buf, 0, hdr, sizeof(hdr)) != sizeof(hdr) || !has_zip_local_magic(hdr)) {
		return NULL;
	}
	JarBufSource *ctx = RZ_NEW0(JarBufSource);
	if (!ctx) {
		return NULL;
	}
	ctx->buf = buf;
	ctx->size = sz;
	zip_error_init(&ctx->error);

	zip_error_t zerr;
	zip_error_init(&zerr);
	zip_source_t *src = zip_source_function_create(jar_buf_source_cb, ctx, &zerr);
	if (!src) {
		zip_error_fini(&zerr);
		zip_error_fini(&ctx->error);
		free(ctx);
		return NULL;
	}
	zip_t *za = zip_open_from_source(src, ZIP_RDONLY, &zerr);
	zip_error_fini(&zerr);
	if (!za) {
		zip_source_free(src);
		return NULL;
	}
	return za;
}

static bool jar_read_entry_bounded(zip_t *za, zip_uint64_t idx, size_t max_bytes,
	RZ_OUT ut8 **out_buf, RZ_OUT size_t *out_len) {
	*out_buf = NULL;
	*out_len = 0;

	zip_file_t *zf = zip_fopen_index(za, idx, 0);
	if (!zf) {
		return false;
	}
	size_t cap = 4096;
	zip_stat_t st;
	if (zip_stat_index(za, idx, 0, &st) == 0 && (st.valid & ZIP_STAT_SIZE)) {
		if (st.size > max_bytes) {
			zip_fclose(zf);
			return false;
		}
		if (st.size > cap) {
			cap = (size_t)st.size;
		}
	}
	if (cap > max_bytes) {
		cap = max_bytes;
	}
	ut8 *data = malloc(cap ? cap : 1);
	if (!data) {
		zip_fclose(zf);
		return false;
	}
	size_t total = 0;
	for (;;) {
		if (total == cap) {
			if (total >= max_bytes) {
				// Probe 1 extra byte to detect zip-bomb inflation past max_bytes
				ut8 probe = 0;
				zip_int64_t nr = zip_fread(zf, &probe, 1);
				zip_fclose(zf);
				if (nr != 0) {
					free(data);
					return false;
				}
				*out_buf = data;
				*out_len = total;
				return true;
			}
			size_t next_cap = cap <= max_bytes / 2 ? cap * 2 : max_bytes;
			ut8 *tmp = realloc(data, next_cap);
			if (!tmp) {
				free(data);
				zip_fclose(zf);
				return false;
			}
			data = tmp;
			cap = next_cap;
		}
		size_t want = RZ_MIN(cap - total, (size_t)JAR_READ_CHUNK_SIZE);
		zip_int64_t nr = zip_fread(zf, data + total, want);
		if (nr < 0) {
			free(data);
			zip_fclose(zf);
			return false;
		}
		if (nr == 0) {
			break;
		}
		total += (size_t)nr;
	}
	zip_fclose(zf);
	*out_buf = data;
	*out_len = total;
	return true;
}

/**
 * \brief Parses META-INF/MANIFEST.MF bytes and returns the internal JVM name of Main-Class
 *        (e.g. "com/example/App"), or NULL if absent.
 */
RZ_API RZ_OWN char *rz_bin_jar_parse_manifest_main_class(RZ_NONNULL const ut8 *data, size_t len) {
	rz_return_val_if_fail(data, NULL);
	if (len == 0) {
		return NULL;
	}
	const char *p = (const char *)data;
	const char *end = p + len;
	while (p < end) {
		const char *line_start = p;
		while (p < end && *p != '\n' && *p != '\r') {
			p++;
		}
		size_t line_len = (size_t)(p - line_start);
		if (p < end && *p == '\r') {
			p++;
		}
		if (p < end && *p == '\n') {
			p++;
		}
		if (line_len >= 11 && !rz_str_ncasecmp(line_start, "Main-Class:", 11)) {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			const char *val = line_start + 11;
			size_t vlen = line_len - 11;
			while (vlen > 0 && (*val == ' ' || *val == '\t')) {
				val++;
				vlen--;
			}
			rz_strbuf_append_n(&sb, val, vlen);
			// Handle JAR manifest RFC continuation lines starting with a single space
			while (p < end && *p == ' ') {
				p++;
				const char *cont_start = p;
				while (p < end && *p != '\n' && *p != '\r') {
					p++;
				}
				rz_strbuf_append_n(&sb, cont_start, (size_t)(p - cont_start));
				if (p < end && *p == '\r') {
					p++;
				}
				if (p < end && *p == '\n') {
					p++;
				}
			}
			char *res = rz_strbuf_drain_nofree(&sb);
			if (!res) {
				return NULL;
			}
			rz_str_trim(res);
			if (RZ_STR_ISEMPTY(res)) {
				free(res);
				return NULL;
			}
			rz_str_replace_char(res, '.', '/');
			return res;
		}
	}
	return NULL;
}

/**
 * \brief Returns true if \p buf is a valid ZIP archive containing at least one valid Java .class
 *        entry and is not an Android APK or Office OOXML container.
 */
RZ_API bool rz_bin_jar_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	zip_t *za = jar_open_zip_from_buf(buf);
	if (!za) {
		return false;
	}
	zip_int64_t n = zip_get_num_entries(za, 0);
	if (n <= 0) {
		zip_close(za);
		return false;
	}
	zip_uint64_t limit = RZ_MIN((zip_uint64_t)n, (zip_uint64_t)JAR_MAX_ENTRIES);
	bool found_valid_class = false;
	for (zip_uint64_t i = 0; i < limit; ++i) {
		const char *name = zip_get_name(za, i, 0);
		if (!name) {
			continue;
		}
		if (is_excluded_zip_container_entry(name)) {
			zip_close(za);
			return false;
		}
		if (!found_valid_class && rz_str_endswith(name, ".class")) {
			zip_stat_t st;
			if (zip_stat_index(za, i, 0, &st) == 0 && (st.valid & ZIP_STAT_SIZE) &&
				st.size >= JAR_MIN_CLASS_SIZE && st.size <= JAR_MAX_CLASS_SIZE) {
				zip_file_t *zf = zip_fopen_index(za, i, 0);
				if (zf) {
					ut8 magic[4] = { 0 };
					if (zip_fread(zf, magic, sizeof(magic)) == sizeof(magic) &&
						has_java_class_magic(magic)) {
						found_valid_class = true;
					}
					zip_fclose(zf);
				}
			}
		}
	}
	zip_close(za);
	return found_valid_class;
}

typedef struct jar_zip_item_t {
	zip_uint64_t index;
	const char *name;
} JarZipItem;

static int cmp_zip_item(const void *a, const void *b) {
	const JarZipItem *ia = (const JarZipItem *)a;
	const JarZipItem *ib = (const JarZipItem *)b;
	return strcmp(ia->name, ib->name);
}

static bool jar_append_bytes(ut8 **buf, size_t *len, size_t *cap, const ut8 *src, size_t src_len, size_t pad_align) {
	size_t aligned_len = (size_t)align_up_u64(*len, pad_align);
	if (aligned_len < *len || src_len > SIZE_MAX - aligned_len) {
		return false;
	}
	size_t needed = aligned_len + src_len;
	if (needed > *cap) {
		size_t next_cap = *cap ? *cap : 4096;
		while (next_cap < needed) {
			if (next_cap > SIZE_MAX / 2) {
				next_cap = needed;
				break;
			}
			next_cap *= 2;
		}
		ut8 *tmp = realloc(*buf, next_cap);
		if (!tmp) {
			return false;
		}
		*buf = tmp;
		*cap = next_cap;
	}
	if (aligned_len > *len) {
		memset(*buf + *len, 0, aligned_len - *len);
	}
	if (src_len > 0) {
		memcpy(*buf + aligned_len, src, src_len);
	}
	*len = needed;
	return true;
}

static char *jar_make_member_key(const char *cname, const char *mname, const char *desc) {
	return rz_str_newf("%s\x1f%s\x1f%s", cname, mname, desc);
}

static void jar_index_class(RzBinJar *jar, RzBinJarClassEntry *ce) {
	RzBinJavaClass *jc = ce->jclass;
	if (!jc || !ce->internal_name) {
		return;
	}
	ht_su_insert(jar->class_names, ce->internal_name, ce->vaddr);

	if (jc->methods) {
		for (ut32 i = 0; i < jc->methods_count; ++i) {
			const Method *method = jc->methods[i];
			if (!method || !method->attributes) {
				continue;
			}
			ut64 code_off = UT64_MAX;
			for (ut32 k = 0; k < method->attributes_count; ++k) {
				Attribute *attr = method->attributes[k];
				if (attr && attr->type == ATTRIBUTE_TYPE_CODE && attr->info) {
					code_off = ((AttributeCode *)attr->info)->code_offset;
					break;
				}
			}
			if (code_off == UT64_MAX) {
				continue;
			}
			char *mname = rz_bin_java_class_const_pool_resolve_index(jc, method->name_index);
			char *mdesc = rz_bin_java_class_const_pool_resolve_index(jc, method->descriptor_index);
			if (mname && mdesc) {
				char *key = jar_make_member_key(ce->internal_name, mname, mdesc);
				if (key) {
					ht_su_insert(jar->method_offsets, key, code_off);
					free(key);
				}
			}
			free(mname);
			free(mdesc);
		}
	}

	if (jc->fields) {
		for (ut32 i = 0; i < jc->fields_count; ++i) {
			const Field *field = jc->fields[i];
			if (!field) {
				continue;
			}
			char *fname = rz_bin_java_class_const_pool_resolve_index(jc, field->name_index);
			char *fdesc = rz_bin_java_class_const_pool_resolve_index(jc, field->descriptor_index);
			if (fname && fdesc) {
				char *key = jar_make_member_key(ce->internal_name, fname, fdesc);
				if (key) {
					ht_su_insert(jar->field_offsets, key, field->offset);
					free(key);
				}
			}
			free(fname);
			free(fdesc);
		}
	}
}

/**
 * \brief Loads a JAR archive buffer, extracting and parsing all .class members into a unified
 *        virtual address space and indexing cross-class methods, fields, and resources.
 */
RZ_API RZ_OWN RzBinJar *rz_bin_jar_new_buf(RZ_NONNULL RzBuffer *buf, ut64 loadaddr, RZ_NONNULL Sdb *kv) {
	rz_return_val_if_fail(buf && kv, NULL);
	zip_t *za = jar_open_zip_from_buf(buf);
	if (!za) {
		return NULL;
	}
	zip_int64_t n = zip_get_num_entries(za, 0);
	if (n <= 0) {
		zip_close(za);
		return NULL;
	}
	zip_uint64_t limit = RZ_MIN((zip_uint64_t)n, (zip_uint64_t)JAR_MAX_ENTRIES);
	JarZipItem *items = RZ_NEWS0(JarZipItem, (size_t)limit);
	if (!items) {
		zip_close(za);
		return NULL;
	}
	size_t item_count = 0;
	for (zip_uint64_t i = 0; i < limit; ++i) {
		const char *name = zip_get_name(za, i, 0);
		if (!name || RZ_STR_ISEMPTY(name) || name[strlen(name) - 1] == '/') {
			continue;
		}
		items[item_count].index = i;
		items[item_count].name = name;
		item_count++;
	}
	if (item_count > 1) {
		qsort(items, item_count, sizeof(JarZipItem), cmp_zip_item);
	}

	RzBinJar *jar = RZ_NEW0(RzBinJar);
	if (!jar) {
		free(items);
		zip_close(za);
		return NULL;
	}
	jar->classes = rz_pvector_new((RzPVectorFree)jar_class_entry_free);
	jar->resources = rz_pvector_new((RzPVectorFree)jar_resource_entry_free);
	jar->method_offsets = ht_su_new(HT_STR_DUP);
	jar->field_offsets = ht_su_new(HT_STR_DUP);
	jar->class_names = ht_su_new(HT_STR_DUP);
	jar->classes_vaddr = loadaddr ? loadaddr : JAR_BASE_VADDR;
	jar->resources_vaddr = UT64_MAX;

	Sdb *scratch_kv = sdb_new0();
	if (!jar->classes || !jar->resources || !jar->method_offsets || !jar->field_offsets || !jar->class_names || !scratch_kv) {
		sdb_free(scratch_kv);
		rz_bin_jar_free(jar);
		free(items);
		zip_close(za);
		return NULL;
	}

	ut8 *classes_raw = NULL;
	size_t classes_len = 0, classes_cap = 0;
	ut8 *res_raw = NULL;
	size_t res_len = 0, res_cap = 0;

	// First pass: extract and parse all .class entries
	for (size_t i = 0; i < item_count; ++i) {
		const char *name = items[i].name;
		if (!rz_str_endswith(name, ".class")) {
			continue;
		}
		if (classes_len >= JAR_MAX_TOTAL_CLASSES_SIZE) {
			break;
		}
		size_t budget = RZ_MIN((size_t)JAR_MAX_CLASS_SIZE, (size_t)(JAR_MAX_TOTAL_CLASSES_SIZE - classes_len));
		ut8 *cdata = NULL;
		size_t clen = 0;
		if (!jar_read_entry_bounded(za, items[i].index, budget, &cdata, &clen)) {
			continue;
		}
		if (clen < JAR_MIN_CLASS_SIZE || !has_java_class_magic(cdata)) {
			free(cdata);
			continue;
		}
		size_t aligned_off = (size_t)align_up_u64(classes_len, JAR_CLASS_ALIGN);
		if (UT64_ADD_OVFCHK(jar->classes_vaddr, aligned_off)) {
			free(cdata);
			continue;
		}
		ut64 class_vaddr = jar->classes_vaddr + aligned_off;
		if (UT64_ADD_OVFCHK(class_vaddr, clen)) {
			free(cdata);
			continue;
		}
		RzBuffer *cbuf = rz_buf_new_with_pointers(cdata, clen, false);
		if (!cbuf) {
			free(cdata);
			continue;
		}
		sdb_reset(scratch_kv);
		RzBinJavaClass *jc = rz_bin_java_class_new(cbuf, class_vaddr, scratch_kv);
		rz_buf_free(cbuf);
		if (!jc) {
			free(cdata);
			continue;
		}
		if (!jar_append_bytes(&classes_raw, &classes_len, &classes_cap, cdata, clen, JAR_CLASS_ALIGN)) {
			rz_bin_java_class_free(jc);
			free(cdata);
			continue;
		}
		free(cdata);

		RzBinJarClassEntry *ce = RZ_NEW0(RzBinJarClassEntry);
		if (!ce) {
			rz_bin_java_class_free(jc);
			continue;
		}
		ce->archive_path = rz_str_dup(name);
		ce->internal_name = rz_bin_java_class_internal_name(jc);
		if (!ce->internal_name) {
			size_t nlen = strlen(name);
			ce->internal_name = nlen > 6 ? rz_str_ndup(name, nlen - 6) : rz_str_dup(name);
		}
		ce->vaddr = class_vaddr;
		ce->size = clen;
		ce->jclass = jc;
		if (!rz_pvector_push(jar->classes, ce)) {
			jar_class_entry_free(ce);
			continue;
		}
		jar_index_class(jar, ce);
	}
	sdb_free(scratch_kv);

	if (rz_pvector_empty(jar->classes)) {
		free(classes_raw);
		free(res_raw);
		rz_bin_jar_free(jar);
		free(items);
		zip_close(za);
		return NULL;
	}

	jar->classes_buf = rz_buf_new_with_pointers(classes_raw, classes_len, true);
	if (!jar->classes_buf) {
		free(classes_raw);
		free(res_raw);
		rz_bin_jar_free(jar);
		free(items);
		zip_close(za);
		return NULL;
	}

	if (!UT64_ADD_OVFCHK(jar->classes_vaddr, classes_len)) {
		ut64 classes_end = jar->classes_vaddr + classes_len;
		if (!UT64_ADD_OVFCHK(classes_end, JAR_RESOURCE_ALIGN - 1)) {
			jar->resources_vaddr = align_up_u64(classes_end, JAR_RESOURCE_ALIGN);
		}
	}

	// Second pass: non-class entries (META-INF/MANIFEST.MF and embedded resources/payloads)
	for (size_t i = 0; i < item_count; ++i) {
		const char *name = items[i].name;
		if (rz_str_endswith(name, ".class")) {
			continue;
		}
		zip_stat_t st;
		ut64 uncomp_sz = 0, comp_sz = 0;
		if (zip_stat_index(za, items[i].index, 0, &st) == 0) {
			if (st.valid & ZIP_STAT_SIZE) {
				uncomp_sz = st.size;
			}
			if (st.valid & ZIP_STAT_COMP_SIZE) {
				comp_sz = st.comp_size;
			}
		}

		RzBinJarResourceEntry *re = RZ_NEW0(RzBinJarResourceEntry);
		if (!re) {
			continue;
		}
		re->archive_path = rz_str_dup(name);
		re->size = uncomp_sz;
		re->compressed_size = comp_sz;
		re->vaddr = UT64_MAX;
		re->mapped = false;

		bool is_manifest = !jar->main_class && !rz_str_casecmp(name, "META-INF/MANIFEST.MF");
		bool can_map = jar->resources_vaddr != UT64_MAX && res_len < JAR_MAX_TOTAL_RESOURCES_SIZE;
		size_t map_budget = can_map ? RZ_MIN((size_t)JAR_MAX_RESOURCE_MAP_SIZE, (size_t)(JAR_MAX_TOTAL_RESOURCES_SIZE - res_len)) : 0;
		size_t read_budget = is_manifest ? RZ_MAX(map_budget, (size_t)JAR_MAX_MANIFEST_SIZE) : map_budget;

		if (read_budget > 0) {
			ut8 *rdata = NULL;
			size_t rlen = 0;
			if (jar_read_entry_bounded(za, items[i].index, read_budget, &rdata, &rlen)) {
				re->size = rlen;
				if (is_manifest) {
					jar->main_class = rz_bin_jar_parse_manifest_main_class(rdata, rlen);
				}
				if (can_map && rlen > 0 && rlen <= map_budget) {
					size_t aligned_off = (size_t)align_up_u64(res_len, JAR_CLASS_ALIGN);
					if (!UT64_ADD_OVFCHK(jar->resources_vaddr, aligned_off) &&
						!UT64_ADD_OVFCHK(jar->resources_vaddr + aligned_off, rlen) &&
						jar_append_bytes(&res_raw, &res_len, &res_cap, rdata, rlen, JAR_CLASS_ALIGN)) {
						re->vaddr = jar->resources_vaddr + aligned_off;
						re->mapped = true;
					}
				}
				free(rdata);
			}
		}
		if (!rz_pvector_push(jar->resources, re)) {
			jar_resource_entry_free(re);
		}
	}

	if (res_raw && res_len > 0) {
		jar->resources_buf = rz_buf_new_with_pointers(res_raw, res_len, true);
		if (!jar->resources_buf) {
			free(res_raw);
			void **rit;
			rz_pvector_foreach (jar->resources, rit) {
				RzBinJarResourceEntry *re = *rit;
				re->mapped = false;
				re->vaddr = UT64_MAX;
			}
		}
	} else {
		free(res_raw);
	}

	sdb_num_set(kv, "jar.classes_count", rz_pvector_len(jar->classes));
	sdb_num_set(kv, "jar.resources_count", rz_pvector_len(jar->resources));

	free(items);
	zip_close(za);
	return jar;
}

RZ_API void rz_bin_jar_free(RZ_NULLABLE RzBinJar *jar) {
	if (!jar) {
		return;
	}
	rz_pvector_free(jar->classes);
	rz_pvector_free(jar->resources);
	free(jar->main_class);
	rz_buf_free(jar->classes_buf);
	rz_buf_free(jar->resources_buf);
	ht_su_free(jar->method_offsets);
	ht_su_free(jar->field_offsets);
	ht_su_free(jar->class_names);
	free(jar);
}

/**
 * \brief Binary-searches loaded classes in \p jar to find the class containing \p addr.
 */
RZ_API RZ_BORROW RzBinJavaClass *rz_bin_jar_class_at(RZ_NONNULL const RzBinJar *jar, ut64 addr) {
	rz_return_val_if_fail(jar && jar->classes, NULL);
	size_t lo = 0;
	size_t hi = rz_pvector_len(jar->classes);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		const RzBinJarClassEntry *ce = rz_pvector_at(jar->classes, mid);
		if (addr < ce->vaddr) {
			hi = mid;
		} else if (!UT64_ADD_OVFCHK(ce->vaddr, ce->size) && addr >= ce->vaddr + ce->size) {
			lo = mid + 1;
		} else {
			return ce->jclass;
		}
	}
	return NULL;
}

/**
 * \brief Returns the RzBinJavaClass corresponding to Main-Class (or the first loaded class).
 */
RZ_API RZ_BORROW RzBinJavaClass *rz_bin_jar_main_class(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar && jar->classes, NULL);
	if (jar->main_class) {
		void **it;
		rz_pvector_foreach (jar->classes, it) {
			const RzBinJarClassEntry *ce = *it;
			if (ce->internal_name && !strcmp(ce->internal_name, jar->main_class)) {
				return ce->jclass;
			}
		}
	}
	if (!rz_pvector_empty(jar->classes)) {
		const RzBinJarClassEntry *first = rz_pvector_at(jar->classes, 0);
		return first->jclass;
	}
	return NULL;
}

RZ_API RZ_OWN RzPVector /*<RzBinVirtualFile *>*/ *rz_bin_jar_virtual_files(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *vfiles = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);
	if (!vfiles) {
		return NULL;
	}
	if (jar->classes_buf) {
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (vf) {
			vf->name = rz_str_dup(RZ_JAR_VFILE_CLASSES);
			vf->buf = jar->classes_buf;
			vf->buf_owned = false;
			if (!rz_pvector_push(vfiles, vf)) {
				rz_bin_virtual_file_free(vf);
			}
		}
	}
	if (jar->resources_buf) {
		RzBinVirtualFile *vf = RZ_NEW0(RzBinVirtualFile);
		if (vf) {
			vf->name = rz_str_dup(RZ_JAR_VFILE_RESOURCES);
			vf->buf = jar->resources_buf;
			vf->buf_owned = false;
			if (!rz_pvector_push(vfiles, vf)) {
				rz_bin_virtual_file_free(vf);
			}
		}
	}
	return vfiles;
}

RZ_API RZ_OWN RzPVector /*<RzBinMap *>*/ *rz_bin_jar_maps(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!maps) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		// Map the full .class read-only so constant pool, strings, and fields are readable without exposing metadata as executable code.
		RzBinMap *map = RZ_NEW0(RzBinMap);
		if (map) {
			map->name = rz_str_dup(ce->archive_path);
			map->vfile_name = rz_str_dup(RZ_JAR_VFILE_CLASSES);
			map->paddr = ce->vaddr - jar->classes_vaddr;
			map->vaddr = ce->vaddr;
			map->psize = ce->size;
			map->vsize = ce->size;
			map->perm = RZ_PERM_R;
			if (!rz_pvector_push(maps, map)) {
				rz_bin_map_free(map);
			}
		}
		// Overlay executable maps strictly on method bytecode ranges so aar/aac only sweep real JVM bytecode.
		const RzBinJavaClass *jc = ce->jclass;
		if (jc && jc->methods) {
			for (ut32 m = 0; m < jc->methods_count; ++m) {
				const Method *method = jc->methods[m];
				if (!method || !method->attributes) {
					continue;
				}
				for (ut32 k = 0; k < method->attributes_count; ++k) {
					Attribute *attr = method->attributes[k];
					if (!attr || attr->type != ATTRIBUTE_TYPE_CODE || !attr->info) {
						continue;
					}
					const AttributeCode *ac = (const AttributeCode *)attr->info;
					if (ac->code_length == 0 || ac->code_offset < ce->vaddr ||
						UT64_ADD_OVFCHK(ac->code_offset, ac->code_length) ||
						UT64_ADD_OVFCHK(ce->vaddr, ce->size) ||
						ac->code_offset + ac->code_length > ce->vaddr + ce->size) {
						break;
					}
					RzBinMap *cmap = RZ_NEW0(RzBinMap);
					if (!cmap) {
						break;
					}
					cmap->name = rz_str_newf("%s.code.%u", ce->internal_name ? ce->internal_name : ce->archive_path, m);
					cmap->vfile_name = rz_str_dup(RZ_JAR_VFILE_CLASSES);
					cmap->paddr = ac->code_offset - jar->classes_vaddr;
					cmap->vaddr = ac->code_offset;
					cmap->psize = ac->code_length;
					cmap->vsize = ac->code_length;
					cmap->perm = RZ_PERM_R | RZ_PERM_X;
					if (!rz_pvector_push(maps, cmap)) {
						rz_bin_map_free(cmap);
					}
					break;
				}
			}
		}
	}
	if (jar->resources_buf) {
		ut64 rsz = rz_buf_size(jar->resources_buf);
		if (rsz > 0 && rsz != UT64_MAX) {
			RzBinMap *map = RZ_NEW0(RzBinMap);
			if (map) {
				map->name = rz_str_dup(RZ_JAR_VFILE_RESOURCES);
				map->vfile_name = rz_str_dup(RZ_JAR_VFILE_RESOURCES);
				map->paddr = 0;
				map->vaddr = jar->resources_vaddr;
				map->psize = rsz;
				map->vsize = rsz;
				map->perm = RZ_PERM_R;
				if (!rz_pvector_push(maps, map)) {
					rz_bin_map_free(map);
				}
			}
		}
	}
	return maps;
}

RZ_API RZ_OWN RzPVector /*<RzBinSection *>*/ *rz_bin_jar_sections(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!sections) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *csecs = rz_bin_java_class_as_sections(ce->jclass);
		if (!csecs) {
			continue;
		}
		char *prefix = rz_str_dup(ce->internal_name);
		if (prefix) {
			rz_str_replace_char(prefix, '/', '.');
		}
		void **sit;
		rz_pvector_foreach (csecs, sit) {
			RzBinSection *sec = *sit;
			*sit = NULL;
			if (prefix && sec->name) {
				char *prefixed = rz_str_newf("%s.%s", prefix, sec->name);
				if (prefixed) {
					free(sec->name);
					sec->name = prefixed;
				}
			}
			sec->paddr = sec->vaddr >= jar->classes_vaddr ? sec->vaddr - jar->classes_vaddr : sec->paddr;
			if (!rz_pvector_push(sections, sec)) {
				rz_bin_section_free(sec);
			}
		}
		free(prefix);
		rz_pvector_free(csecs);
	}
	rz_pvector_foreach (jar->resources, it) {
		const RzBinJarResourceEntry *re = *it;
		if (!re->mapped || re->vaddr == UT64_MAX) {
			continue;
		}
		char *sname = rz_str_newf("jar.resource.%s", re->archive_path);
		RzBinSection *sec = rz_bin_section_new(sname);
		free(sname);
		if (!sec) {
			continue;
		}
		sec->paddr = re->vaddr - jar->resources_vaddr;
		sec->vaddr = re->vaddr;
		sec->size = re->size;
		sec->vsize = re->size;
		sec->perm = RZ_PERM_R;
		if (!rz_pvector_push(sections, sec)) {
			rz_bin_section_free(sec);
		}
	}
	return sections;
}

static void jar_append_symbol_list(RzPVector /*<RzBinSymbol *>*/ *dst, RzList /*<RzBinSymbol *>*/ *src, ut64 base) {
	if (!src) {
		return;
	}
	RzListIter *iter;
	RzBinSymbol *sym;
	rz_list_foreach (src, iter, sym) {
		if (sym->vaddr != UT64_MAX && sym->vaddr >= base) {
			sym->paddr = sym->vaddr - base;
		}
		if (!rz_pvector_push(dst, sym)) {
			rz_bin_symbol_free(sym);
		}
	}
	src->free = NULL;
	rz_list_free(src);
}

RZ_API RZ_OWN RzPVector /*<RzBinSymbol *>*/ *rz_bin_jar_symbols(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		jar_append_symbol_list(ret, rz_bin_java_class_methods_as_symbols(ce->jclass), jar->classes_vaddr);
		jar_append_symbol_list(ret, rz_bin_java_class_fields_as_symbols(ce->jclass), jar->classes_vaddr);
		jar_append_symbol_list(ret, rz_bin_java_class_const_pool_as_symbols(ce->jclass), jar->classes_vaddr);
	}
	return ret;
}

RZ_API RZ_OWN RzPVector /*<RzBinImport *>*/ *rz_bin_jar_imports(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_import_free);
	if (!ret) {
		return NULL;
	}
	HtSU *seen = ht_su_new(HT_STR_DUP);
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *cimps = rz_bin_java_class_const_pool_as_imports(ce->jclass);
		if (!cimps) {
			continue;
		}
		void **iit;
		rz_pvector_foreach (cimps, iit) {
			RzBinImport *imp = *iit;
			*iit = NULL;
			// Skip internal references to classes defined inside this JAR
			char *internal = imp->libname ? rz_str_dup(imp->libname) : NULL;
			if (internal) {
				rz_str_replace_char(internal, '.', '/');
				bool is_local = false;
				ht_su_find(jar->class_names, internal, &is_local);
				free(internal);
				if (is_local) {
					rz_bin_import_free(imp);
					continue;
				}
			}
			char *dedup = rz_str_newf("%s\x1f%s\x1f%s\x1f%s",
				rz_str_get(imp->libname), rz_str_get(imp->name),
				rz_str_get(imp->descriptor), rz_str_get(imp->type));
			bool exists = false;
			if (seen && dedup) {
				ht_su_find(seen, dedup, &exists);
			}
			if (exists) {
				free(dedup);
				rz_bin_import_free(imp);
				continue;
			}
			if (seen && dedup) {
				ht_su_insert(seen, dedup, 1);
			}
			free(dedup);
			imp->ordinal = (ut32)rz_pvector_len(ret) + 1;
			if (!rz_pvector_push(ret, imp)) {
				rz_bin_import_free(imp);
			}
		}
		rz_pvector_free(cimps);
	}
	ht_su_free(seen);
	return ret;
}

RZ_API RZ_OWN RzPVector /*<RzBinClass *>*/ *rz_bin_jar_classes(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *cvec = rz_bin_java_class_as_classes(ce->jclass);
		if (!cvec) {
			continue;
		}
		void **cit;
		rz_pvector_foreach (cvec, cit) {
			RzBinClass *cls = *cit;
			*cit = NULL;
			cls->addr = ce->vaddr;
			if (!rz_pvector_push(ret, cls)) {
				rz_bin_class_free(cls);
			}
		}
		rz_pvector_free(cvec);
	}
	return ret;
}

RZ_API RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_jar_strings(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *cstrs = rz_bin_java_class_strings(ce->jclass);
		if (!cstrs) {
			continue;
		}
		void **sit;
		rz_pvector_foreach (cstrs, sit) {
			RzBinString *bstr = *sit;
			*sit = NULL;
			bstr->vaddr = bstr->paddr;
			if (bstr->vaddr >= jar->classes_vaddr) {
				bstr->paddr = bstr->vaddr - jar->classes_vaddr;
			}
			if (!rz_pvector_push(ret, bstr)) {
				rz_bin_string_free(bstr);
			}
		}
		rz_pvector_free(cstrs);
	}
	return ret;
}

RZ_API RZ_OWN RzPVector /*<RzBinTrycatch *>*/ *rz_bin_jar_trycatch(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_trycatch_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *ctcs = rz_bin_java_class_trycatch(ce->jclass);
		if (!ctcs) {
			continue;
		}
		void **tit;
		rz_pvector_foreach (ctcs, tit) {
			RzBinTrycatch *tc = *tit;
			*tit = NULL;
			if (!rz_pvector_push(ret, tc)) {
				rz_bin_trycatch_free(tc);
			}
		}
		rz_pvector_free(ctcs);
	}
	return ret;
}

RZ_API RZ_OWN RzBinSourceLineInfo *rz_bin_jar_lines(RZ_NONNULL const RzBinJar *jar, st64 shift) {
	rz_return_val_if_fail(jar, NULL);
	RzBinSourceLineInfoBuilder builder;
	rz_bin_source_line_info_builder_init(&builder);
	bool any = false;

	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		if (ce->jclass && rz_bin_java_class_lines_append(ce->jclass, &builder, shift)) {
			any = true;
		}
	}

	if (!any) {
		rz_bin_source_line_info_builder_fini(&builder);
		return NULL;
	}
	return rz_bin_source_line_info_builder_build_and_fini(&builder);
}

RZ_API RZ_OWN RzPVector /*<RzBinResource *>*/ *rz_bin_jar_resources(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_resource_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	size_t idx = 0;
	rz_pvector_foreach (jar->resources, it) {
		const RzBinJarResourceEntry *re = *it;
		RzBinResource *res = RZ_NEW0(RzBinResource);
		if (!res) {
			continue;
		}
		res->index = idx++;
		res->name = rz_str_dup(re->archive_path);
		res->type = rz_str_dup(!rz_str_casecmp(re->archive_path, "META-INF/MANIFEST.MF") ? "MANIFEST" : "RESOURCE");
		res->vaddr = re->mapped ? re->vaddr : UT64_MAX;
		res->paddr = re->mapped && re->vaddr >= jar->resources_vaddr ? re->vaddr - jar->resources_vaddr : UT64_MAX;
		res->size = re->size;
		if (!rz_pvector_push(ret, res)) {
			rz_bin_resource_free(res);
		}
	}
	return ret;
}

RZ_API RZ_OWN RzPVector /*<char *>*/ *rz_bin_jar_libraries(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *ret = rz_pvector_new(free);
	if (!ret) {
		return NULL;
	}
	HtSU *seen = ht_su_new(HT_STR_DUP);
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		RzPVector *clibs = rz_bin_java_class_as_libraries(ce->jclass);
		if (!clibs) {
			continue;
		}
		void **lit;
		rz_pvector_foreach (clibs, lit) {
			char *lib = *lit;
			*lit = NULL;
			bool is_local = false;
			ht_su_find(jar->class_names, lib, &is_local);
			if (is_local) {
				free(lib);
				continue;
			}
			bool exists = false;
			if (seen) {
				ht_su_find(seen, lib, &exists);
			}
			if (exists) {
				free(lib);
				continue;
			}
			if (seen) {
				ht_su_insert(seen, lib, 1);
			}
			if (!rz_pvector_push(ret, lib)) {
				free(lib);
			}
		}
		rz_pvector_free(clibs);
	}
	ht_su_free(seen);
	return ret;
}

static ut64 jar_find_main_vaddr(const RzBinJar *jar) {
	if (jar->main_class) {
		char *key = jar_make_member_key(jar->main_class, "main", "([Ljava/lang/String;)V");
		if (key) {
			bool found = false;
			ut64 off = ht_su_find(jar->method_offsets, key, &found);
			free(key);
			if (found) {
				return off;
			}
		}
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		ut64 off = rz_bin_java_class_method_code_offset(ce->jclass, "main", "([Ljava/lang/String;)V");
		if (off != UT64_MAX) {
			return off;
		}
	}
	return UT64_MAX;
}

RZ_API RZ_OWN RzBinAddr *rz_bin_jar_resolve_symbol(RZ_NONNULL const RzBinJar *jar, RzBinSpecialSymbol resolve) {
	rz_return_val_if_fail(jar, NULL);
	ut64 vaddr = UT64_MAX;
	if (resolve == RZ_BIN_SPECIAL_SYMBOL_MAIN || resolve == RZ_BIN_SPECIAL_SYMBOL_ENTRY) {
		vaddr = jar_find_main_vaddr(jar);
	}
	if (vaddr == UT64_MAX) {
		RzBinJavaClass *mc = rz_bin_jar_main_class(jar);
		if (mc) {
			RzBinAddr *ba = rz_bin_java_class_resolve_symbol(mc, resolve);
			if (ba && ba->paddr != UT64_MAX) {
				ba->vaddr = ba->paddr;
				if (ba->vaddr >= jar->classes_vaddr) {
					ba->paddr = ba->vaddr - jar->classes_vaddr;
				}
				return ba;
			}
			free(ba);
		}
		return NULL;
	}
	RzBinAddr *ret = RZ_NEW0(RzBinAddr);
	if (!ret) {
		return NULL;
	}
	ret->vaddr = vaddr;
	ret->paddr = vaddr >= jar->classes_vaddr ? vaddr - jar->classes_vaddr : vaddr;
	return ret;
}

RZ_API RZ_OWN RzPVector /*<RzBinAddr *>*/ *rz_bin_jar_entrypoints(RZ_NONNULL const RzBinJar *jar) {
	rz_return_val_if_fail(jar, NULL);
	RzPVector *vec = rz_pvector_new(free);
	if (!vec) {
		return NULL;
	}
	ut64 main_vaddr = jar_find_main_vaddr(jar);
	if (main_vaddr != UT64_MAX) {
		RzBinAddr *ep = RZ_NEW0(RzBinAddr);
		if (ep) {
			ep->vaddr = main_vaddr;
			ep->paddr = main_vaddr >= jar->classes_vaddr ? main_vaddr - jar->classes_vaddr : main_vaddr;
			if (!rz_pvector_push(vec, ep)) {
				free(ep);
			}
		}
	}
	void **it;
	rz_pvector_foreach (jar->classes, it) {
		const RzBinJarClassEntry *ce = *it;
		ut64 off = rz_bin_java_class_method_code_offset(ce->jclass, "main", "([Ljava/lang/String;)V");
		if (off != UT64_MAX && off != main_vaddr) {
			RzBinAddr *ep = RZ_NEW0(RzBinAddr);
			if (ep) {
				ep->vaddr = off;
				ep->paddr = off >= jar->classes_vaddr ? off - jar->classes_vaddr : off;
				if (!rz_pvector_push(vec, ep)) {
					free(ep);
				}
			}
		}
	}
	if (rz_pvector_empty(vec)) {
		RzBinJavaClass *mc = rz_bin_jar_main_class(jar);
		if (mc) {
			RzPVector *fallback = rz_bin_java_class_entrypoints(mc);
			if (fallback) {
				rz_pvector_foreach (fallback, it) {
					RzBinAddr *ep = *it;
					*it = NULL;
					if (ep->vaddr >= jar->classes_vaddr) {
						ep->paddr = ep->vaddr - jar->classes_vaddr;
					}
					if (!rz_pvector_push(vec, ep)) {
						free(ep);
					}
				}
				rz_pvector_free(fallback);
			}
		}
	}
	return vec;
}

/**
 * \brief Resolves a constant pool index at \p addr across all classes in \p jar.
 *
 * Methods ('m') and fields ('f') resolve across class boundaries via the JAR-wide symbol index;
 * strings ('s') and raw constant pool entries ('c') resolve within the owning class.
 */
RZ_API ut64 rz_bin_jar_resolve_offset_at(RZ_NONNULL const RzBinJar *jar, ut64 addr, int type, st32 idx) {
	rz_return_val_if_fail(jar && idx >= 0, UT64_MAX);
	RzBinJavaClass *jc = rz_bin_jar_class_at(jar, addr);
	if (!jc) {
		return UT64_MAX;
	}
	if (type == 'm' || type == 'f') {
		char *cname = NULL, *mname = NULL, *mdesc = NULL;
		if (!rz_bin_java_class_resolve_member_ref(jc, type, idx, &cname, &mname, &mdesc)) {
			return UT64_MAX;
		}
		char *key = jar_make_member_key(cname, mname, mdesc);
		free(cname);
		free(mname);
		free(mdesc);
		if (!key) {
			return UT64_MAX;
		}
		bool found = false;
		ut64 off = ht_su_find(type == 'm' ? jar->method_offsets : jar->field_offsets, key, &found);
		free(key);
		return found ? off : UT64_MAX;
	}
	return rz_bin_java_class_const_pool_resolve_offset(jc, type, idx);
}

/**
 * \brief Enriches JVM disassembly at \p addr using the owning class's constant pool and BootstrapMethods.
 */
RZ_API RZ_OWN char *rz_bin_jar_enrich_asm(RZ_NONNULL const RzBinJar *jar, ut64 addr, RZ_NONNULL const char *asm_str, int asm_len) {
	rz_return_val_if_fail(jar && asm_str, NULL);
	if (asm_len <= 0) {
		return NULL;
	}
	RzBinJavaClass *jc = rz_bin_jar_class_at(jar, addr);
	if (!jc) {
		return NULL;
	}
	return rz_bin_java_class_enrich_asm(jc, asm_str, asm_len);
}
