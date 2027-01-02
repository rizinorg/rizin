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
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_dotnet_apphost) {
		free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static bool load(RzBin *bin) {
	rz_return_val_if_fail(bin && bin->cur && bin->cur->buf, false);
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_dotnet_apphost) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_dotnet_apphost) {
			return false;
		}
		free_xtr(bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_dotnet_apphost_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_dotnet_apphost;
	return true;
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_dotnet_apphost) {
		return 0;
	}
	DotNetAppHostBundle *bundle = (DotNetAppHostBundle *)bin->cur->xtr_obj;
	return (int)rz_pvector_len(bundle->entries);
}

static void probe_entry_arch_bits(RzBuffer *ebuf, RzBinXtrMetadata *meta) {
	ut64 sz = rz_buf_size(ebuf);
	if (sz == UT64_MAX || sz < 8) {
		return;
	}
	ut8 hdr[64] = { 0 };
	st64 rd = rz_buf_read_at(ebuf, 0, hdr, RZ_MIN((ut64)sizeof(hdr), sz));
	if (rd < 8) {
		return;
	}
	// PE
	if (rd >= 0x40 && hdr[0] == 'M' && hdr[1] == 'Z') {
		ut32 pe_off = rz_read_le32(hdr + 0x3c);
		if (pe_off >= 4 && (ut64)pe_off <= sz - 6) {
			ut8 pe6[6];
			if (rz_buf_read_at(ebuf, pe_off, pe6, sizeof(pe6)) == (st64)sizeof(pe6) &&
				!memcmp(pe6, "PE\0\0", 4)) {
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
				return;
			}
		}
	}
	// ELF
	if (rd >= 20 && !memcmp(hdr, "\x7f"
				     "ELF",
				4)) {
		bool be = hdr[5] == 2;
		int cls_bits = hdr[4] == 2 ? 64 : 32;
		ut16 em = be ? rz_read_be16(hdr + 18) : rz_read_le16(hdr + 18);
		const char *arch = NULL;
		int bits = cls_bits;
		switch (em) {
		case 3:
			arch = "x86";
			bits = 32;
			break;
		case 62:
			arch = "x86";
			bits = 64;
			break;
		case 40:
			arch = "arm";
			bits = 32;
			break;
		case 183:
			arch = "arm";
			bits = 64;
			break;
		case 8:
			arch = "mips";
			break;
		case 20:
			arch = "ppc";
			bits = 32;
			break;
		case 21:
			arch = "ppc";
			bits = 64;
			break;
		case 243:
			arch = "riscv";
			break;
		default:
			break;
		}
		if (arch) {
			meta->arch = rz_str_dup(arch);
			meta->bits = bits;
			meta->big_endian = be;
		}
		return;
	}
	// Mach-O
	if (rd >= 12) {
		ut32 magic = rz_read_be32(hdr);
		if (magic == 0xcefaedfeU || magic == 0xcffaedfeU ||
			magic == 0xfeedfaceU || magic == 0xfeedfacfU) {
			bool be = (magic == 0xfeedfaceU || magic == 0xfeedfacfU);
			ut32 cputype = be ? rz_read_be32(hdr + 4) : rz_read_le32(hdr + 4);
			const char *arch = NULL;
			int bits = 0;
			switch (cputype) {
			case 7:
				arch = "x86";
				bits = 32;
				break;
			case 0x01000007U:
				arch = "x86";
				bits = 64;
				break;
			case 12:
				arch = "arm";
				bits = 32;
				break;
			case 0x0100000cU:
				arch = "arm";
				bits = 64;
				break;
			case 18:
				arch = "ppc";
				bits = 32;
				break;
			case 0x01000012U:
				arch = "ppc";
				bits = 64;
				break;
			default:
				break;
			}
			if (arch) {
				meta->arch = rz_str_dup(arch);
				meta->bits = bits;
				meta->big_endian = be;
			}
			return;
		}
	}
	// WASM
	if (!memcmp(hdr, "\x00"
			 "asm\x01\x00\x00\x00",
		    8)) {
		meta->arch = rz_str_dup("wasm");
		meta->bits = 32;
	}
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

static RzBinXtrData *extract_entry_at(DotNetAppHostBundle *bundle, RzBuffer *b, int idx, ut64 max_extract_bytes, bool *extract_failed) {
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
	RzBuffer *ebuf = rz_bin_dotnet_apphost_extract_entry(b, entry, max_extract_bytes);
	if (!ebuf) {
		free(libname);
		if (extract_failed) {
			*extract_failed = true;
		}
		return NULL;
	}
	ut64 esz = rz_buf_size(ebuf);
	if (esz == UT64_MAX) {
		free(libname);
		rz_buf_free(ebuf);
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
	probe_entry_arch_bits(ebuf, meta);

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
	RzBinXtrData *res = extract_entry_at(bundle, b, idx, DOTNET_APPHOST_MAX_EXTRACT_BYTES, NULL);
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
		ut64 remaining_budget = DOTNET_APPHOST_MAX_TOTAL_EXTRACT_BYTES - total_extracted;
		if (entry->size > remaining_budget) {
			RZ_LOG_WARN("dotnet_apphost: aggregate extraction budget exceeded, stopping at entry %" PFMTSZu "\n", i);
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
		RzBinXtrData *d = extract_entry_at(bundle, b, (int)i, remaining_budget, &extract_failed);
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
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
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
