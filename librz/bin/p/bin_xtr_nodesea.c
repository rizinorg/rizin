// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/nodesea/nodesea.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_nodesea;

static void free_xtr(void *xtr_obj) {
	rz_bin_nodesea_free((NodeSeaBlob *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_nodesea_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_nodesea) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_nodesea) {
			return false;
		}
		rz_bin_nodesea_free((NodeSeaBlob *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_nodesea_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_nodesea;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_nodesea) {
		rz_bin_nodesea_free((NodeSeaBlob *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_nodesea) {
		return 0;
	}
	return 1;
}

static char *sanitize_nodesea_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("index.js");
	}
	const char *base = strrchr(raw, '/');
	const char *base2 = strrchr(raw, '\\');
	if (base2 && (!base || base2 > base)) {
		base = base2;
	}
	const char *name = (base && base[1]) ? (base + 1) : raw;
	if (!strcmp(name, ".") || !strcmp(name, "..")) {
		return rz_str_dup("index.js");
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

static RzBinXtrData *extract_entry_at(NodeSeaBlob *blob, RzBuffer *b, int idx) {
	if (!blob || !b || idx != 0) {
		return NULL;
	}
	RzBuffer *ebuf = rz_bin_nodesea_extract_code(b, blob);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->libname = sanitize_nodesea_name(blob->code_path);
	meta->machine = rz_str_dup("nodesea");
	meta->xtr_type = "nodesea";
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, blob->code_offset, blob->code_size, 1, meta);
	rz_buf_free(ebuf);
	if (!data) {
		free(meta->libname);
		free(meta->machine);
		free(meta);
	}
	return data;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	rz_return_val_if_fail(bin && b, NULL);
	NodeSeaBlob *blob = rz_bin_nodesea_new_from_buffer(b);
	if (!blob) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(blob, b, idx);
	rz_bin_nodesea_free(blob);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	NodeSeaBlob *blob = rz_bin_nodesea_new_from_buffer(b);
	if (!blob) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_nodesea_free(blob);
		return NULL;
	}
	RzBinXtrData *d = extract_entry_at(blob, b, 0);
	rz_bin_nodesea_free(blob);
	if (!d) {
		rz_list_free(res);
		return NULL;
	}
	if (!rz_list_append(res, d)) {
		rz_bin_xtrdata_free(d);
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_nodesea = {
	.name = "xtr.nodesea",
	.desc = "Node.js Single Executable Application (SEA) extractor",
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
	.data = &rz_bin_xtr_plugin_nodesea,
	.version = RZ_VERSION
};
#endif
