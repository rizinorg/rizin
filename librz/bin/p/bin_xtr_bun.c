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
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_bun) {
			return false;
		}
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
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_bun) {
		rz_bin_bun_free((BunBundle *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_bun) {
		return 0;
	}
	return (int)rz_pvector_len(((BunBundle *)bin->cur->xtr_obj)->entries);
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
	if (!memcmp(hdr, "\x00"
			 "asm\x01\x00\x00\x00",
		    8)) {
		meta->arch = rz_str_dup("wasm");
		meta->bits = 32;
	}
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
	probe_entry_arch_bits(ebuf, meta);
	if (!meta->arch && rz_str_endswith(ent->name, ".wasm")) {
		meta->arch = rz_str_dup("wasm");
		meta->bits = 32;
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
