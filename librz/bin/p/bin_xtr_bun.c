// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/bun/bun.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_bun;

static void free_xtr(void *xtr_obj) {
	rz_bin_bun_free((BunBundle *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_bun_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_bun) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		rz_bin_bun_free((BunBundle *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_bun_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_bun;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && (!bin->cur->curxtr || bin->cur->curxtr == &rz_bin_xtr_plugin_bun)) {
		rz_bin_bun_free((BunBundle *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		(bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_bun)) {
		return 0;
	}
	return (int)rz_pvector_len(((BunBundle *)bin->cur->xtr_obj)->entries);
}

static char *sanitize_xtr_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("unnamed");
	}
	const char *base = strrchr(raw, '/');
	const char *base2 = strrchr(raw, '\\');
	if (base2 && (!base || base2 > base)) {
		base = base2;
	}
	const char *name = (base && base[1]) ? (base + 1) : raw;
	if (!strcmp(name, ".") || !strcmp(name, "..")) {
		return rz_str_dup("unnamed");
	}
	char *out = rz_str_dup(name);
	if (out) {
		for (char *p = out; *p; p++) {
			ut8 c = (ut8)*p;
			if (c < 0x20 || c == '/' || c == '\\' || c == ':' ||
				c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*') {
				*p = '_';
			}
		}
	}
	return out;
}

static RzBinXtrData *extract_entry_at(BunBundle *bundle, RzBuffer *b, int idx) {
	if (!bundle || !b || idx < 0 || (size_t)idx >= rz_pvector_len(bundle->entries)) {
		return NULL;
	}
	const BunModuleEntry *ent = rz_pvector_at(bundle->entries, (size_t)idx);
	RzBuffer *ebuf = rz_bin_bun_extract_entry(b, ent);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->libname = sanitize_xtr_name(ent->name);
	if (rz_str_endswith(ent->name, ".wasm")) {
		meta->arch = rz_str_dup("wasm");
	}
	meta->machine = rz_str_dup("bunfs");
	meta->xtr_type = "bun";
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, ent->offset, ent->size, (ut32)rz_pvector_len(bundle->entries), meta);
	rz_buf_free(ebuf);
	if (!data) {
		free(meta->libname);
		free(meta->arch);
		free(meta->machine);
		free(meta);
	}
	return data;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	rz_return_val_if_fail(bin && b, NULL);
	BunBundle *bundle = rz_bin_bun_new_from_buffer(b);
	if (!bundle) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(bundle, b, idx);
	rz_bin_bun_free(bundle);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	BunBundle *bundle = rz_bin_bun_new_from_buffer(b);
	if (!bundle) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_bun_free(bundle);
		return NULL;
	}
	size_t n = rz_pvector_len(bundle->entries);
	for (size_t i = 0; i < n; i++) {
		RzBinXtrData *d = extract_entry_at(bundle, b, (int)i);
		if (d && !rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			break;
		}
	}
	rz_bin_bun_free(bundle);
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_bun = {
	.name = "xtr.bun",
	.desc = "Bun standalone executable bundle extractor",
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
	.data = &rz_bin_xtr_plugin_bun,
	.version = RZ_VERSION
};
#endif
