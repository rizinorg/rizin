// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include "../format/dotnet_apphost/apphost.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_dotnet_apphost;

static bool check_buffer(RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return rz_bin_dotnet_apphost_check_buffer(buf);
}

static void free_xtr(void *xtr_obj) {
	rz_bin_dotnet_apphost_free((DotNetAppHostBundle *)xtr_obj);
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur) {
		if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_dotnet_apphost) {
			return;
		}
		free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static bool load(RzBin *bin) {
	rz_return_val_if_fail(bin && bin->cur && bin->cur->buf, false);
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_dotnet_apphost) {
			return false;
		}
		free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_dotnet_apphost_new_from_buffer(bin->cur->buf);
	return bin->cur->xtr_obj != NULL;
}

static int size(RzBin *bin) {
	rz_return_val_if_fail(bin && bin->cur && bin->cur->xtr_obj, 0);
	DotNetAppHostBundle *bundle = (DotNetAppHostBundle *)bin->cur->xtr_obj;
	return (int)rz_pvector_len(bundle->entries);
}

static char *sanitize_libname(const char *path) {
	if (!path) {
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *p = path;
	bool first = true;
	while (*p) {
		while (*p == '/' || *p == '\\') {
			p++;
		}
		if (!*p) {
			break;
		}
		const char *start = p;
		while (*p && *p != '/' && *p != '\\') {
			p++;
		}
		size_t len = (size_t)(p - start);
		if (len == 1 && start[0] == '.') {
			continue;
		}
		if (len == 2 && start[0] == '.' && start[1] == '.') {
			rz_strbuf_fini(&sb);
			return NULL;
		}
		if (!first && !rz_strbuf_append_n(&sb, "_", 1)) {
			rz_strbuf_fini(&sb);
			return NULL;
		}
		first = false;
		for (size_t i = 0; i < len; i++) {
			unsigned char c = (unsigned char)start[i];
			char ch = (c < 0x20 || c == 0x7f || c == ':' || c == '*' || c == '?' ||
					  c == '"' || c == '<' || c == '>' || c == '|')
				? '_'
				: (char)c;
			if (!rz_strbuf_append_n(&sb, &ch, 1)) {
				rz_strbuf_fini(&sb);
				return NULL;
			}
		}
	}
	if (rz_strbuf_is_empty(&sb)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

static RzBinXtrData *extract_entry_at(DotNetAppHostBundle *bundle, RzBuffer *b, int idx, bool *extract_failed) {
	if (extract_failed) {
		*extract_failed = false;
	}
	if (!bundle || idx < 0 || (size_t)idx >= rz_pvector_len(bundle->entries)) {
		return NULL;
	}
	const DotNetBundleEntry *entry = rz_pvector_at(bundle->entries, (size_t)idx);
	if (!entry) {
		return NULL;
	}
	char *libname = sanitize_libname(entry->relative_path);
	if (!libname) {
		return NULL;
	}
	RzBuffer *ebuf = rz_bin_dotnet_apphost_extract_entry(b, entry);
	if (!ebuf) {
		free(libname);
		if (extract_failed) {
			*extract_failed = true;
		}
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		free(libname);
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->xtr_type = "dotnet_apphost";
	meta->libname = libname;

	ut64 esz = rz_buf_size(ebuf);
	ut64 data_off = entry->compressed_size > 0 ? 0 : entry->offset;
	RzBinXtrData *res = rz_bin_xtrdata_new(ebuf, data_off, esz, (ut32)rz_pvector_len(bundle->entries), meta);
	rz_buf_free(ebuf);
	if (!res) {
		free(meta->libname);
		free(meta->arch);
		free(meta->machine);
		free(meta->type);
		free(meta);
		return NULL;
	}
	return res;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	(void)bin;
	rz_return_val_if_fail(b, NULL);
	DotNetAppHostBundle *bundle = rz_bin_dotnet_apphost_new_from_buffer(b);
	if (!bundle) {
		return NULL;
	}
	RzBinXtrData *res = extract_entry_at(bundle, b, idx, NULL);
	rz_bin_dotnet_apphost_free(bundle);
	return res;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	(void)bin;
	rz_return_val_if_fail(b, NULL);
	DotNetAppHostBundle *bundle = rz_bin_dotnet_apphost_new_from_buffer(b);
	if (!bundle) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_dotnet_apphost_free(bundle);
		return NULL;
	}
	HtUU *failed_comp = ht_uu_new();
	ut64 total_extracted = 0;
	size_t n = rz_pvector_len(bundle->entries);
	for (size_t i = 0; i < n; i++) {
		const DotNetBundleEntry *entry = rz_pvector_at(bundle->entries, i);
		if (!entry) {
			continue;
		}
		if (entry->size > DOTNET_APPHOST_MAX_TOTAL_EXTRACT_BYTES ||
			total_extracted > DOTNET_APPHOST_MAX_TOTAL_EXTRACT_BYTES - entry->size) {
			RZ_LOG_WARN("dotnet_apphost: aggregate extraction budget exceeded, stopping at entry %zu\n", i);
			break;
		}
		if (entry->compressed_size > 0 && failed_comp) {
			bool found = false;
			ht_uu_find(failed_comp, entry->offset, &found);
			if (found) {
				continue;
			}
		}
		bool extract_failed = false;
		RzBinXtrData *d = extract_entry_at(bundle, b, (int)i, &extract_failed);
		if (!d) {
			if (extract_failed && entry->compressed_size > 0 && failed_comp) {
				ht_uu_insert(failed_comp, entry->offset, 1);
			}
			continue;
		}
		if (!rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			ht_uu_free(failed_comp);
			rz_list_free(res);
			rz_bin_dotnet_apphost_free(bundle);
			return NULL;
		}
		total_extracted += d->size;
	}
	ht_uu_free(failed_comp);
	rz_bin_dotnet_apphost_free(bundle);
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_dotnet_apphost = {
	.name = "xtr.dotnet_apphost",
	.desc = ".NET Single-File AppHost bundle extractor",
	.license = "LGPL3",
	.check_buffer = check_buffer,
	.load = &load,
	.destroy = &destroy,
	.size = &size,
	.extract_from_buffer = &oneshot_buffer,
	.extractall_from_buffer = &oneshotall_buffer,
	.free_xtr = &free_xtr,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN_XTR,
	.data = &rz_bin_xtr_plugin_dotnet_apphost,
	.version = RZ_VERSION
};
#endif
