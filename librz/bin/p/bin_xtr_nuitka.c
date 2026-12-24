// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/nuitka/nuitka.h"

static void free_xtr(void *xtr_obj) {
	rz_bin_nuitka_free((NuitkaArchive *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_nuitka_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	rz_bin_nuitka_free((NuitkaArchive *)bin->cur->xtr_obj);
	bin->cur->xtr_obj = rz_bin_nuitka_new_from_buffer(bin->cur->buf);
	return bin->cur->xtr_obj != NULL;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur) {
		rz_bin_nuitka_free((NuitkaArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj) {
		return 0;
	}
	return (int)rz_pvector_len(((NuitkaArchive *)bin->cur->xtr_obj)->entries);
}

static char *sanitize_nuitka_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("unnamed");
	}
	const char *base = strrchr(raw, '\\');
	const char *base2 = strrchr(raw, '/');
	if (base2 && (!base || base2 > base)) {
		base = base2;
	}
	const char *name = (base && base[1]) ? (base + 1) : raw;
	char *out = rz_str_dup(name);
	if (out) {
		for (char *p = out; *p; p++) {
			if (strchr("/\\:?*<>|\"", *p) || (unsigned char)*p < 0x20 || *p == 0x7f) {
				*p = '_';
			}
		}
	}
	return out;
}

static RzBinXtrData *extract_entry_at(NuitkaArchive *arch, int idx) {
	if (!arch || idx < 0 || (size_t)idx >= rz_pvector_len(arch->entries)) {
		return NULL;
	}
	const NuitkaEntry *ent = rz_pvector_at(arch->entries, (size_t)idx);
	RzBuffer *ebuf = rz_bin_nuitka_extract_entry(arch, ent);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->libname = sanitize_nuitka_name(ent->name);
	meta->machine = rz_str_dup("nuitka");
	meta->xtr_type = "nuitka";
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, ent->offset, ent->size, (ut32)rz_pvector_len(arch->entries), meta);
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
	NuitkaArchive *arch = rz_bin_nuitka_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(arch, idx);
	rz_bin_nuitka_free(arch);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	NuitkaArchive *arch = rz_bin_nuitka_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_nuitka_free(arch);
		return NULL;
	}
	size_t n = rz_pvector_len(arch->entries);
	for (size_t i = 0; i < n; i++) {
		RzBinXtrData *d = extract_entry_at(arch, (int)i);
		if (d) {
			rz_list_append(res, d);
		}
	}
	rz_bin_nuitka_free(arch);
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_nuitka = {
	.name = "xtr.nuitka",
	.desc = "Nuitka onefile container (KA) extractor",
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
	.data = &rz_bin_xtr_plugin_nuitka,
	.version = RZ_VERSION
};
#endif
