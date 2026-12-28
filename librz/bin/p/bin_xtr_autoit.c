// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/autoit/autoit.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_autoit;

static void free_xtr(void *xtr_obj) {
	rz_bin_autoit_free((AutoItArchive *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_autoit_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_autoit) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_autoit) {
			return false;
		}
		rz_bin_autoit_free((AutoItArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_autoit_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_autoit;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_autoit) {
		rz_bin_autoit_free((AutoItArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_autoit) {
		return 0;
	}
	return (int)rz_pvector_len(((AutoItArchive *)bin->cur->xtr_obj)->entries);
}

static void probe_pe_arch_bits(RzBuffer *ebuf, RzBinXtrMetadata *meta) {
	ut64 sz = rz_buf_size(ebuf);
	if (sz == UT64_MAX || sz < 0x40) {
		return;
	}
	ut8 hdr[0x40];
	if (rz_buf_read_at(ebuf, 0, hdr, sizeof(hdr)) != (st64)sizeof(hdr) ||
		hdr[0] != 'M' || hdr[1] != 'Z') {
		return;
	}
	ut32 pe_off = rz_read_le32(hdr + 0x3c);
	if (pe_off < 4 || (ut64)pe_off > sz - 6) {
		return;
	}
	ut8 pe6[6];
	if (rz_buf_read_at(ebuf, pe_off, pe6, sizeof(pe6)) != (st64)sizeof(pe6) ||
		memcmp(pe6, "PE\0\0", 4) != 0) {
		return;
	}
	ut16 mach = rz_read_le16(pe6 + 4);
	switch (mach) {
	case 0x014c:
		meta->arch = rz_str_dup("x86");
		meta->bits = 32;
		break;
	case 0x8664:
		meta->arch = rz_str_dup("x86");
		meta->bits = 64;
		break;
	case 0x01c0:
	case 0x01c4:
		meta->arch = rz_str_dup("arm");
		meta->bits = 32;
		break;
	case 0xaa64:
		meta->arch = rz_str_dup("arm");
		meta->bits = 64;
		break;
	default:
		break;
	}
}

static char *sanitize_autoit_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("script.au3");
	}
	const char *base = strrchr(raw, '\\');
	const char *base2 = strrchr(raw, '/');
	if (base2 && (!base || base2 > base)) {
		base = base2;
	}
	const char *name = (base && base[1]) ? (base + 1) : raw;
	if (!strcmp(name, ".") || !strcmp(name, "..")) {
		return rz_str_dup("script.au3");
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

static RzBinXtrData *extract_entry_at(AutoItArchive *arch, RzBuffer *b, int idx) {
	if (!arch || !b || idx < 0 || (size_t)idx >= rz_pvector_len(arch->entries)) {
		return NULL;
	}
	const AutoItEntry *ent = rz_pvector_at(arch->entries, (size_t)idx);
	RzBuffer *ebuf = rz_bin_autoit_extract_entry(b, ent);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->libname = sanitize_autoit_name(RZ_STR_ISNOTEMPTY(ent->path) ? ent->path : ent->type_tag);
	meta->machine = rz_str_dup(ent->type_tag);
	meta->xtr_type = "autoit";
	probe_pe_arch_bits(ebuf, meta);
	ut64 esz = rz_buf_size(ebuf);
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, ent->data_offset, esz, (ut32)rz_pvector_len(arch->entries), meta);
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
	AutoItArchive *arch = rz_bin_autoit_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(arch, b, idx);
	rz_bin_autoit_free(arch);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	AutoItArchive *arch = rz_bin_autoit_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_autoit_free(arch);
		return NULL;
	}
	size_t n = rz_pvector_len(arch->entries);
	ut64 total_extracted = 0;
	for (size_t i = 0; i < n; i++) {
		const AutoItEntry *ent = rz_pvector_at(arch->entries, i);
		ut64 expected = ent->is_compressed ? ent->uncomp_size : ent->comp_size;
		if (expected > AUTOIT_MAX_TOTAL_EXTRACT_BYTES - total_extracted) {
			break;
		}
		RzBinXtrData *d = extract_entry_at(arch, b, (int)i);
		if (!d) {
			continue;
		}
		if (d->size > AUTOIT_MAX_TOTAL_EXTRACT_BYTES - total_extracted ||
			!rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			break;
		}
		total_extracted += d->size;
	}
	rz_bin_autoit_free(arch);
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_autoit = {
	.name = "xtr.autoit",
	.desc = "AutoIt3 EA06 compiled script extractor",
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
	.data = &rz_bin_xtr_plugin_autoit,
	.version = RZ_VERSION
};
#endif
