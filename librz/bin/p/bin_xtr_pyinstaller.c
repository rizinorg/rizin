// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/pyinstaller/pyinstaller.h"

extern RzBinXtrPlugin rz_bin_xtr_plugin_pyinstaller;

static void free_xtr(void *xtr_obj) {
	rz_bin_pyinstaller_free((PyInstallerArchive *)xtr_obj);
}

static bool check_buffer(RzBuffer *b) {
	return b && rz_bin_pyinstaller_check_buffer(b);
}

static bool load(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->buf) {
		return false;
	}
	if (bin->cur->curxtr && bin->cur->curxtr != &rz_bin_xtr_plugin_pyinstaller) {
		return false;
	}
	if (bin->cur->xtr_obj) {
		if (bin->cur->curxtr != &rz_bin_xtr_plugin_pyinstaller) {
			return false;
		}
		rz_bin_pyinstaller_free((PyInstallerArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
	bin->cur->xtr_obj = rz_bin_pyinstaller_new_from_buffer(bin->cur->buf);
	if (!bin->cur->xtr_obj) {
		return false;
	}
	bin->cur->curxtr = &rz_bin_xtr_plugin_pyinstaller;
	return true;
}

static void destroy(RzBin *bin) {
	if (bin && bin->cur && bin->cur->curxtr == &rz_bin_xtr_plugin_pyinstaller) {
		rz_bin_pyinstaller_free((PyInstallerArchive *)bin->cur->xtr_obj);
		bin->cur->xtr_obj = NULL;
	}
}

static int size(RzBin *bin) {
	if (!bin || !bin->cur || !bin->cur->xtr_obj ||
		bin->cur->curxtr != &rz_bin_xtr_plugin_pyinstaller) {
		return 0;
	}
	PyInstallerArchive *arch = (PyInstallerArchive *)bin->cur->xtr_obj;
	return (int)rz_pvector_len(arch->entries);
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

static void xtr_metadata_free(RzBinXtrMetadata *meta) {
	if (!meta) {
		return;
	}
	free(meta->libname);
	free(meta->arch);
	free(meta->machine);
	free(meta->type);
	free(meta);
}

static char *sanitize_libname(const char *name) {
	if (!name || !*name) {
		return rz_str_dup("unnamed");
	}
	char *out = rz_str_dup(name);
	if (!out) {
		return NULL;
	}
	for (char *p = out; *p; p++) {
		ut8 ch = (ut8)*p;
		if (ch < 0x20 || ch == 0x7f || ch == '/' || ch == '\\' || ch == ':' ||
			ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|') {
			*p = '_';
		}
	}
	char *dotdot = out;
	while ((dotdot = strstr(dotdot, "..")) != NULL) {
		dotdot[0] = '_';
		dotdot[1] = '_';
		dotdot += 2;
	}
	return out;
}

static int pyi_pyc_bits(ut32 pyver) {
	// Python < 3.6 uses 16-bit/variable instructions; 3.6+ uses 16-bit wordcode (bits = 8 in bin_pyc).
	return (pyver > 0 && pyver < 36) ? 16 : 8;
}

static RzBinXtrData *extract_entry_at(PyInstallerArchive *arch, RzBuffer *b, int idx, ut64 max_bytes) {
	if (!arch || !b || idx < 0 || (size_t)idx >= rz_pvector_len(arch->entries)) {
		return NULL;
	}
	const PyInstallerEntry *ent = rz_pvector_at(arch->entries, (size_t)idx);
	RzBuffer *ebuf = rz_bin_pyinstaller_extract_entry(b, ent, max_bytes);
	if (!ebuf) {
		return NULL;
	}
	RzBinXtrMetadata *meta = RZ_NEW0(RzBinXtrMetadata);
	if (!meta) {
		rz_buf_free(ebuf);
		return NULL;
	}
	bool is_pyc = ent->typecode == 's' || ent->typecode == 'm' || ent->typecode == 'M';
	meta->libname = sanitize_libname(ent->name);
	meta->machine = rz_str_dup(rz_bin_pyinstaller_type_name(ent->typecode));
	if (is_pyc) {
		meta->arch = rz_str_dup("pyc");
		meta->bits = pyi_pyc_bits(arch->pyver);
	} else {
		probe_entry_arch_bits(ebuf, meta);
		if (!meta->arch) {
			meta->arch = rz_str_dup("unknown");
		}
	}
	meta->type = arch->pyver ? rz_str_newf("Python %u", arch->pyver) : NULL;
	if (!meta->libname || !meta->machine || !meta->arch || (arch->pyver && !meta->type)) {
		xtr_metadata_free(meta);
		rz_buf_free(ebuf);
		return NULL;
	}
	meta->xtr_type = "pyinstaller";
	ut64 esz = rz_buf_size(ebuf);
	RzBinXtrData *data = rz_bin_xtrdata_new(ebuf, ent->offset, esz, (ut32)rz_pvector_len(arch->entries), meta);
	rz_buf_free(ebuf);
	if (!data) {
		xtr_metadata_free(meta);
	}
	return data;
}

static RzBinXtrData *oneshot_buffer(RzBin *bin, RzBuffer *b, int idx) {
	rz_return_val_if_fail(bin && b, NULL);
	PyInstallerArchive *arch = rz_bin_pyinstaller_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzBinXtrData *data = extract_entry_at(arch, b, idx, PYI_MAX_EXTRACT_BYTES);
	rz_bin_pyinstaller_free(arch);
	return data;
}

static RzList /*<RzBinXtrData *>*/ *oneshotall_buffer(RzBin *bin, RzBuffer *b) {
	rz_return_val_if_fail(bin && b, NULL);
	PyInstallerArchive *arch = rz_bin_pyinstaller_new_from_buffer(b);
	if (!arch) {
		return NULL;
	}
	RzList *res = rz_list_newf(rz_bin_xtrdata_free);
	if (!res) {
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}
	RzSetU *seen_comp = rz_set_u_new();
	if (!seen_comp) {
		rz_list_free(res);
		rz_bin_pyinstaller_free(arch);
		return NULL;
	}
	ut64 remaining = PYI_MAX_TOTAL_EXTRACT_BYTES;
	size_t n = rz_pvector_len(arch->entries);
	for (size_t i = 0; i < n; i++) {
		const PyInstallerEntry *ent = rz_pvector_at(arch->entries, i);
		if (ent->cflag && ent->dlen > 0) {
			if (rz_set_u_contains(seen_comp, ent->offset)) {
				continue;
			}
			rz_set_u_add(seen_comp, ent->offset);
		}
		ut64 budget = ent->cflag ? remaining : PYI_MAX_EXTRACT_BYTES;
		RzBinXtrData *d = extract_entry_at(arch, b, (int)i, budget);
		if (!d) {
			continue;
		}
		if (!rz_list_append(res, d)) {
			rz_bin_xtrdata_free(d);
			rz_set_u_free(seen_comp);
			rz_list_free(res);
			rz_bin_pyinstaller_free(arch);
			return NULL;
		}
		if (ent->cflag) {
			remaining -= RZ_MIN(remaining, d->size);
		}
	}
	rz_set_u_free(seen_comp);
	rz_bin_pyinstaller_free(arch);
	if (rz_list_empty(res)) {
		rz_list_free(res);
		return NULL;
	}
	return res;
}

RzBinXtrPlugin rz_bin_xtr_plugin_pyinstaller = {
	.name = "xtr.pyinstaller",
	.desc = "PyInstaller CArchive (MEI) bundle extractor",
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
	.data = &rz_bin_xtr_plugin_pyinstaller,
	.version = RZ_VERSION
};
#endif
