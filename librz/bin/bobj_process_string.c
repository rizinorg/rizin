// SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only
#include <rz_bin.h>
#include <rz_util/rz_set.h>
#include "i/private.h"

#define DELPHI_STR_MAX_LEN     1024
#define DELPHI_STR_MAX_SECTION (16 * 1024 * 1024)
#define DELPHI_STR_MAX_COUNT   16384
#define DELPHI_UTF16_CODEPAGE  0x04b0

static bool delphi_is_printable_ascii(ut8 c) {
	return (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\r' || c == '\n';
}

static bool delphi_is_valid_utf16(const ut8 *buf, ut32 slen) {
	for (ut32 k = 0; k < slen; k++) {
		const ut16 ch = rz_read_at_le16(buf, (size_t)k * 2);
		if (ch < 0x80) {
			if (!delphi_is_printable_ascii((ut8)ch)) {
				return false;
			}
			continue;
		}
		if (ch <= 0x9f || ch >= 0xfffe) {
			return false;
		}
		if (ch >= 0xd800 && ch <= 0xdbff) {
			if (k + 1 >= slen) {
				return false;
			}
			const ut16 low = rz_read_at_le16(buf, (size_t)(k + 1) * 2);
			if (low < 0xdc00 || low > 0xdfff) {
				return false;
			}
			k++;
			continue;
		}
		if (ch >= 0xdc00 && ch <= 0xdfff) {
			return false;
		}
	}
	return true;
}

static bool delphi_push_string(RzPVector /*<RzBinString *>*/ *strings, RzSetU *seen_paddr, ut64 paddr, ut64 vaddr, ut32 size, ut32 length, RzStrEnc type, RZ_OWN char *text) {
	if (!text) {
		return false;
	}
	RzBinString *bs = RZ_NEW0(RzBinString);
	if (!bs) {
		free(text);
		return false;
	}
	bs->string = text;
	bs->paddr = paddr;
	bs->vaddr = vaddr;
	bs->size = size;
	bs->length = length;
	bs->type = type;
	if (!rz_pvector_push(strings, bs)) {
		rz_bin_string_free(bs);
		return false;
	}
	rz_set_u_add(seen_paddr, paddr);
	return true;
}

static void delphi_collect_literal_strings(RzBinFile *bf, RzBinObject *o, RzPVector /*<RzBinString *>*/ *strings, size_t min_len) {
	if (!bf || !bf->buf || !o->sections || !strings) {
		return;
	}
	if (min_len < 3) {
		min_len = 3;
	}
	const ut64 loadaddr = o->opts.loadaddr;
	const ut64 buf_size = rz_buf_size(bf->buf);
	if (!buf_size || buf_size == UT64_MAX) {
		return;
	}
	RzSetU *seen_paddr = rz_set_u_new();
	if (!seen_paddr) {
		return;
	}
	void **it;
	rz_pvector_foreach (strings, it) {
		const RzBinString *s = *it;
		if (s) {
			rz_set_u_add(seen_paddr, s->paddr);
		}
	}

	size_t added = 0;
	rz_pvector_foreach (o->sections, it) {
		if (added >= DELPHI_STR_MAX_COUNT) {
			break;
		}
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || RZ_STR_ISEMPTY(sec->name) ||
			sec->size < 12 || sec->size > DELPHI_STR_MAX_SECTION ||
			sec->paddr < loadaddr) {
			continue;
		}
		if (!RZ_STR_EQ(sec->name, "CODE") && !RZ_STR_EQ(sec->name, ".text") &&
			!RZ_STR_EQ(sec->name, ".itext")) {
			continue;
		}
		const ut64 buf_off = sec->paddr - loadaddr;
		if (buf_off >= buf_size) {
			continue;
		}
		const size_t sz = (size_t)RZ_MIN(sec->size, buf_size - buf_off);
		if (sz < 12) {
			continue;
		}
		ut8 *buf = malloc(sz);
		if (!buf) {
			continue;
		}
		st64 got = rz_buf_read_at(bf->buf, buf_off, buf, sz);
		if (got < 12) {
			free(buf);
			continue;
		}
		const size_t len = (size_t)got;
		for (size_t idx = 0; idx + 8 < len && added < DELPHI_STR_MAX_COUNT; idx++) {
			if (buf[idx] != 0xff || buf[idx + 1] != 0xff ||
				buf[idx + 2] != 0xff || buf[idx + 3] != 0xff) {
				continue;
			}
			const ut32 slen = rz_read_at_le32(buf, idx + 4);
			if (slen < min_len || slen > DELPHI_STR_MAX_LEN) {
				continue;
			}
			const size_t str_off = idx + 8;
			const ut64 str_paddr = buf_off + str_off;
			const ut64 str_vaddr = sec->vaddr + str_off;
			if (rz_set_u_contains(seen_paddr, str_paddr)) {
				continue;
			}

			// Delphi 2009+/XE+ UnicodeString: [cp=0x04b0 (2), elemSize=2 (2), refcnt=-1 (4), len (4), utf16le, 0x0000]
			if (idx >= 4 &&
				rz_read_at_le16(buf, idx - 4) == DELPHI_UTF16_CODEPAGE &&
				rz_read_at_le16(buf, idx - 2) == 2 &&
				str_off + (size_t)slen * 2 + 2 <= len &&
				buf[str_off + (size_t)slen * 2] == 0 &&
				buf[str_off + (size_t)slen * 2 + 1] == 0 &&
				delphi_is_valid_utf16(buf + str_off, slen)) {
				char *text = (char *)rz_str_utf16_to_utf8(buf + str_off, (size_t)slen * 2, false);
				if (RZ_STR_ISNOTEMPTY(text)) {
					if (delphi_push_string(strings, seen_paddr, str_paddr, str_vaddr,
						    slen * 2 + 2, slen, RZ_STRING_ENC_UTF16LE, text)) {
						added++;
						idx = str_off + (size_t)slen * 2 + 1;
						continue;
					}
				} else {
					free(text);
				}
			}

			// Delphi 2-2007 AnsiString: [refcnt=-1 (4), len (4), ascii, 0x00]
			if (str_off + slen + 1 <= len && buf[str_off + slen] == 0) {
				bool valid = true;
				for (ut32 k = 0; k < slen; k++) {
					if (!delphi_is_printable_ascii(buf[str_off + k])) {
						valid = false;
						break;
					}
				}
				if (valid) {
					char *text = rz_str_ndup((const char *)(buf + str_off), slen);
					if (delphi_push_string(strings, seen_paddr, str_paddr, str_vaddr,
						    slen + 1, slen, RZ_STRING_ENC_8BIT, text)) {
						added++;
						idx = str_off + slen;
					}
				}
			}
		}
		free(buf);
	}
	rz_set_u_free(seen_paddr);
}

RZ_IPI void rz_bin_set_and_process_strings(RzBinFile *bf, RzBinObject *o) {
	RzBin *bin = bf->rbin;

	rz_bin_string_database_free(o->strings);
	if (!(bin->filter_rules & RZ_BIN_REQ_STRINGS)) {
		o->strings = rz_bin_string_database_new(NULL);
		return;
	}

	RzPVector *strings = NULL;
	RzBinPlugin *plugin = o->plugin;

	/**
	 * We call rz_bin_file_strings only if the seach mode is not `auto`
	 * or if the plugin fails to generate the string vector.
	 */
	if (bin->str_search_cfg.mode != RZ_BIN_STRING_SEARCH_MODE_AUTO ||
		!plugin->strings ||
		!(strings = plugin->strings(bf))) {
		switch (bf->o->lang) {
		default:
			break;
		case RZ_BIN_LANGUAGE_GO:
		case RZ_BIN_LANGUAGE_RUST:
			bin->str_search_cfg.string_encoding = RZ_STRING_ENC_UTF8;
			break;
		}
		strings = rz_bin_file_strings(bf, &bin->str_search_cfg);
	}

	if (o->lang == RZ_BIN_LANGUAGE_PASCAL && strings) {
		delphi_collect_literal_strings(bf, o, strings, bin->str_search_cfg.min_length);
	}

	void **it;
	RzBinString *string;
	rz_pvector_foreach (strings, it) {
		string = *it;
		// rebase physical address
		string->paddr += o->opts.loadaddr;
	}

	o->strings = rz_bin_string_database_new(strings);
}
