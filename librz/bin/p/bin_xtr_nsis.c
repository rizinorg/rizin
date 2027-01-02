// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/nsis/nsis.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_nsis;

static void free_xtr(void *xtr_obj) {
	rz_bin_nsis_free((NsisArchive *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_nsis_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_nsis) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		rz_bin_nsis_free((NsisArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_nsis_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_nsis;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_nsis) {
		rz_bin_nsis_free((NsisArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_nsis) {
		return 0;
	}
	return (int)rz_pvector_len(((const NsisArchive *)bin->cur->xtr_obj)->entries);
}

static RzBinXtrData *xtrdata_from_entry(const NsisArchive *arch, size_t idx) {
	if (!arch || !arch->entries || idx >= rz_pvector_len(arch->entries)) {
		return NULL;
	}
	const NsisEntry *ent = rz_pvector_at(arch->entries, idx);
	if (!ent || !ent->buf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		return NULL;
	}
	meta->libname = rz_str_dup(ent->libname ? ent->libname : "unnamed");
	meta->type = rz_str_dup(rz_bin_nsis_codec_name(arch->codec));
	if (ent->arch) {
		meta->arch = rz_str_dup(ent->arch);
	}
	if (ent->machine) {
		meta->machine = rz_str_dup(ent->machine);
	}
	if (!meta->libname || !meta->type ||
		(ent->arch && !meta->arch) || (ent->machine && !meta->machine)) {
		free(meta->libname);
		free(meta->arch);
		free(meta->machine);
		free(meta->type);
		free(meta);
		return NULL;
	}
	meta->bits = ent->bits;
	meta->xtr_type = "nsis";
	RzBinXtrData *data = rz_bin_xtrdata_new(ent->buf, 0, ent->size,
		(ut32)rz_pvector_len(arch->entries), meta);
	if (!data) {
		free(meta->libname);
		free(meta->arch);
		free(meta->machine);
		free(meta->type);
		free(meta);
	}
	return data;
}

static const NsisArchive *get_archive(RzBin *bin, RzBuffer *b, bool *owned_out) {
	*owned_out = false;
	if (bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_nsis &&
		bin->cur->buf == b && bin->cur->xtr_obj) {
		return (const NsisArchive *)bin->cur->xtr_obj;
	}
	NsisArchive *arch = rz_bin_nsis_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	*owned_out = true;
	return arch;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	rz_return_val_if_fail(bin && b, NULL);
	if (idx < 0) {
		return NULL;
	}
	bool owned = false;
	const NsisArchive *arch = get_archive(bin, b, &owned);
	if (!arch) {
		return NULL;
	}
	RzBinXtrData *data = xtrdata_from_entry(arch, (size_t)idx);
	if (owned) {
		rz_bin_nsis_free((NsisArchive *)arch);
	}
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	bool owned = false;
	const NsisArchive *arch = get_archive(bin, b, &owned);
	if (!arch) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		if (owned) {
			rz_bin_nsis_free((NsisArchive *)arch);
		}
		return NULL;
	}
	size_t n = rz_pvector_len(arch->entries);
	for (size_t i = 0; i < n; i++) {
		RzBinXtrData *d = xtrdata_from_entry(arch, i);
		if (!d) {
			continue;
		}
		if (!rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			break;
		}
	}
	if (owned) {
		rz_bin_nsis_free((NsisArchive *)arch);
	}
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_nsis = {
	.name = "xtr.nsis",
	.desc = "NSIS (Nullsoft Scriptable Install System) extractor",
	.license = "LGPL3",
	.check_buffer = &check_buffer,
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
	.data = &rz_bin_xtr_plugin_nsis,
	.version = RZ_VERSION
};
#endif
