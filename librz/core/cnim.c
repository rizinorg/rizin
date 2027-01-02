// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file cnim.c
 * \brief Nim binary analysis: NimStringDesc (1.x) / NimStrPayload (2.x) string
 *        literal recovery, TNimType/TNimTypeV2 RTTI enumeration, and NimMain
 *        entry point discovery.
 */

#include <rz_core.h>
#include "core_private.h"

#define NIM_STRLIT_FLAG_64    0x4000000000000000ULL
#define NIM_STRLIT_FLAG_32    0x40000000U
#define NIM_MAX_SECTION_SCAN  (8 * 1024 * 1024)
#define NIM_MAX_TOTAL_SCAN    (32 * 1024 * 1024)
#define NIM_MAX_STRING_LEN    4096U
#define NIM_MAX_STRINGS_TOTAL 8192U
#define NIM_MAX_TYPE_SIZE     0x100000ULL

static void nim_string_free(RzCoreNimString *s) {
	if (!s) {
		return;
	}
	free(s->value);
	free(s);
}

static void nim_type_free(RzCoreNimType *t) {
	if (!t) {
		return;
	}
	free(t->name);
	free(t);
}

/**
 * \brief Free an RzCoreNimInfo structure and all owned vectors.
 */
RZ_API void rz_core_nim_info_free(RZ_NULLABLE RzCoreNimInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->strings);
	rz_pvector_free(info->types);
	free(info);
}

static bool nim_is_valid_utf8_printable(const ut8 *bytes, size_t len) {
	if (len == 0 || len > NIM_MAX_STRING_LEN) {
		return false;
	}
	bool has_printable = false;
	for (size_t i = 0; i < len;) {
		ut8 c = bytes[i];
		if (c == 0) {
			return false;
		}
		if (c < 0x80) {
			if (c >= 0x20 && c <= 0x7e) {
				has_printable = true;
			} else if (c != '\t' && c != '\n' && c != '\r') {
				return false;
			}
			i++;
			continue;
		}
		RzCodePoint cp = 0;
		size_t consumed = rz_utf8_decode(bytes + i, len - i, &cp, true);
		if (consumed == 0 || !rz_unicode_code_point_is_printable(cp)) {
			return false;
		}
		has_printable = true;
		i += consumed;
	}
	return has_printable;
}

static const char *nim_kind_to_str(ut8 kind) {
	static const char *const kinds[] = {
		"tyNone", "tyBool", "tyChar", "tyEmpty", "tyArrayConstr", "tyNil",
		"tyExpr", "tyStmt", "tyTypeDesc", "tyGenericInvocation", "tyGenericBody",
		"tyGenericInst", "tyGenericParam", "tyDistinct", "tyEnum", "tyOrdinal",
		"tyArray", "tyObject", "tyTuple", "tySet", "tyRange", "tyPtr", "tyRef",
		"tyVar", "tySequence", "tyProc", "tyPointer", "tyOpenArray", "tyString",
		"tyCString", "tyForward", "tyInt", "tyInt8", "tyInt16", "tyInt32",
		"tyInt64", "tyFloat", "tyFloat32", "tyFloat64", "tyFloat128", "tyUInt",
		"tyUInt8", "tyUInt16", "tyUInt32", "tyUInt64"
	};
	return kind < RZ_ARRAY_SIZE(kinds) ? kinds[kind] : "tyUnknown";
}

static ut64 nim_file_va_to_paddr(RzBinObject *obj, ut64 file_va) {
	if (!obj || file_va == UT64_MAX) {
		return UT64_MAX;
	}
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	if (!secs) {
		return UT64_MAX;
	}
	void **it;
	rz_pvector_foreach (secs, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || sec->paddr == UT64_MAX || sec->vaddr == UT64_MAX || !sec->size) {
			continue;
		}
		if (file_va >= sec->vaddr && file_va - sec->vaddr < sec->size) {
			ut64 delta = file_va - sec->vaddr;
			return UT64_ADD_OVFCHK(sec->paddr, delta) ? UT64_MAX : sec->paddr + delta;
		}
	}
	return UT64_MAX;
}

static ut64 nim_resolve_addr(RzBinObject *obj, ut64 paddr, ut64 vaddr, bool use_va) {
	if (use_va) {
		if (vaddr == UT64_MAX || vaddr == 0) {
			return UT64_MAX;
		}
		if (obj->info && !obj->info->has_va) {
			return paddr;
		}
		return rz_bin_object_addr_with_base(obj, vaddr);
	}
	if (paddr != UT64_MAX) {
		return paddr;
	}
	if (vaddr != UT64_MAX && vaddr != 0) {
		return nim_file_va_to_paddr(obj, vaddr);
	}
	return UT64_MAX;
}

static void nim_scan_section_strings(const ut8 *buf, size_t sz, ut64 base_vaddr,
	bool is_64, bool be, RzCoreNimInfo *info, HtUP *seen, RzInterrupt *intr) {
	const size_t word = is_64 ? 8 : 4;
	const ut64 lit_flag = is_64 ? NIM_STRLIT_FLAG_64 : (ut64)NIM_STRLIT_FLAG_32;
	const ut64 len_mask = lit_flag - 1;
	size_t off = 0;

	while (off + word + 3 <= sz && rz_pvector_len(info->strings) < NIM_MAX_STRINGS_TOTAL) {
		if ((off & 0xfff) == 0 && rz_interrupt_is_breaked(intr)) {
			break;
		}
		ut64 w0 = is_64 ? rz_read_ble64(buf + off, be) : (ut64)rz_read_ble32(buf + off, be);

		// Case 1: Nim 1.x NimStringDesc: { NI len; NI cap = len | NIM_STRLIT_FLAG; char data[len+1]; }
		if (w0 >= 2 && w0 <= NIM_MAX_STRING_LEN && off + word * 2 + w0 < sz) {
			ut64 w1 = is_64 ? rz_read_ble64(buf + off + word, be) : (ut64)rz_read_ble32(buf + off + word, be);
			if (w1 == (w0 | lit_flag) && buf[off + word * 2 + w0] == '\0' &&
				nim_is_valid_utf8_printable(buf + off + word * 2, (size_t)w0) &&
				!UT64_ADD_OVFCHK(base_vaddr, off + word * 2)) {
				ut64 str_va = base_vaddr + off + word * 2;
				bool found = false;
				ht_up_find(seen, str_va, &found);
				if (!found) {
					RzCoreNimString *ns = RZ_NEW0(RzCoreNimString);
					if (ns) {
						ns->vaddr = base_vaddr + off;
						ns->str_vaddr = str_va;
						ns->len = (ut32)w0;
						ns->is_v2 = false;
						ns->value = rz_str_ndup((const char *)(buf + off + word * 2), (size_t)w0);
						if (ns->value && rz_pvector_push(info->strings, ns)) {
							ht_up_insert(seen, str_va, (void *)1);
						} else {
							nim_string_free(ns);
						}
					}
				}
				off += RZ_ROUND(word * 2 + (size_t)w0 + 1, word);
				continue;
			}
		}

		// Case 2: Nim 2.x NimStrPayload: { NI cap = len | NIM_STRLIT_FLAG; char data[len+1]; }
		if ((w0 & ~len_mask) == lit_flag) {
			ut64 slen = w0 & len_mask;
			if (slen >= 2 && slen <= NIM_MAX_STRING_LEN && off + word + slen < sz &&
				buf[off + word + slen] == '\0' &&
				nim_is_valid_utf8_printable(buf + off + word, (size_t)slen) &&
				!UT64_ADD_OVFCHK(base_vaddr, off + word)) {
				ut64 str_va = base_vaddr + off + word;
				bool found = false;
				ht_up_find(seen, str_va, &found);
				if (!found) {
					RzCoreNimString *ns = RZ_NEW0(RzCoreNimString);
					if (ns) {
						ns->vaddr = base_vaddr + off;
						ns->str_vaddr = str_va;
						ns->len = (ut32)slen;
						ns->is_v2 = true;
						ns->value = rz_str_ndup((const char *)(buf + off + word), (size_t)slen);
						if (ns->value && rz_pvector_push(info->strings, ns)) {
							ht_up_insert(seen, str_va, (void *)1);
						} else {
							nim_string_free(ns);
						}
					}
				}
				off += RZ_ROUND(word + (size_t)slen + 1, word);
				continue;
			}
		}

		off += word;
	}
}

static void nim_collect_symbols(RzCore *core, RzBinObject *obj, bool is_64, bool be, bool use_va, RzCoreNimInfo *info) {
	const RzPVector *syms = rz_bin_object_get_symbols(obj);
	if (!syms) {
		return;
	}
	const size_t word = is_64 ? 8 : 4;
	void **it;
	rz_pvector_foreach (syms, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzBinSymbol *sym = *it;
		if (!sym || RZ_STR_ISEMPTY(sym->name)) {
			continue;
		}
		ut64 sym_addr = nim_resolve_addr(obj, sym->paddr, sym->vaddr, use_va);
		if (sym_addr == UT64_MAX) {
			continue;
		}
		if (!strcmp(sym->name, "NimMain")) {
			info->nim_main = sym_addr;
		} else if (!strcmp(sym->name, "NimMainModule")) {
			info->nim_main_module = sym_addr;
		} else if (!strncmp(sym->name, "NTIv2", 5) || !strncmp(sym->name, "NTI", 3)) {
			bool is_v2 = !strncmp(sym->name, "NTIv2", 5);
			RzCoreNimType *nt = RZ_NEW0(RzCoreNimType);
			if (!nt) {
				continue;
			}
			nt->vaddr = sym_addr;
			nt->is_v2 = is_v2;
			// Try reading TNimType (Nim 1.x: { NI size; NI align; ut8 kind; ... })
			// or TNimTypeV2 (Nim 2.x: { void *destructor; NI size; st16 align; st16 depth;
			// uint32_t *display; [const char *name;] void *traceImpl; ... }).
			// The name field at 4 * word is emitted only with -d:nimTypeNames / -d:nimArcIds /
			// -d:nimOrcLeakDetector; otherwise 4 * word holds traceImpl (executable).
			ut8 hdr[48] = { 0 };
			if (rz_io_read_at_mapped(core->io, sym_addr, hdr, sizeof(hdr))) {
				if (is_v2) {
					ut64 sz_val = is_64 ? rz_read_ble64(hdr + word, be) : (ut64)rz_read_ble32(hdr + word, be);
					if (sz_val < NIM_MAX_TYPE_SIZE) {
						nt->size = sz_val;
					}
					ut64 name_ptr = is_64 ? rz_read_ble64(hdr + word * 4, be) : (ut64)rz_read_ble32(hdr + word * 4, be);
					ut64 name_io_addr = UT64_MAX;
					bool name_readable = false;
					if (name_ptr && name_ptr != UT64_MAX) {
						if (use_va) {
							name_io_addr = (obj->info && !obj->info->has_va) ? name_ptr : rz_bin_object_addr_with_base(obj, name_ptr);
							RzIOMap *map = rz_io_map_get(core->io, name_io_addr);
							name_readable = map && (map->perm & RZ_PERM_R) && !(map->perm & RZ_PERM_X);
						} else {
							name_io_addr = nim_file_va_to_paddr(obj, name_ptr);
							RzBinSection *nsec = (name_io_addr != UT64_MAX) ? rz_bin_get_section_at(obj, name_io_addr, false) : NULL;
							name_readable = nsec && (nsec->perm & RZ_PERM_R) && !(nsec->perm & RZ_PERM_X);
						}
					}
					char nbuf[128] = { 0 };
					if (name_readable && name_io_addr != UT64_MAX &&
						rz_io_read_at_mapped(core->io, name_io_addr, (ut8 *)nbuf, sizeof(nbuf) - 1)) {
						nbuf[sizeof(nbuf) - 1] = '\0';
						size_t nlen = strlen(nbuf);
						if (nlen >= 2 && nim_is_valid_utf8_printable((const ut8 *)nbuf, nlen)) {
							nt->name = rz_str_dup(nbuf);
						}
					}
				} else {
					ut64 sz_val = is_64 ? rz_read_ble64(hdr, be) : (ut64)rz_read_ble32(hdr, be);
					if (sz_val < NIM_MAX_TYPE_SIZE) {
						nt->size = sz_val;
					}
					nt->kind = hdr[word * 2];
				}
			}
			if (!nt->name) {
				nt->name = rz_str_dup(sym->name);
			}
			if (!nt->name || !rz_pvector_push(info->types, nt)) {
				nim_type_free(nt);
			}
		}
	}
}

/**
 * \brief Parse Nim string literals (1.x/2.x), TNimType RTTI descriptors, and NimMain entry points.
 * \param core Active RzCore instance.
 * \return Newly allocated RzCoreNimInfo (free with rz_core_nim_info_free()), or NULL on error.
 */
RZ_API RZ_OWN RzCoreNimInfo *rz_core_nim_parse(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, NULL);
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj || !core->io) {
		return NULL;
	}
	RzCoreNimInfo *info = RZ_NEW0(RzCoreNimInfo);
	if (!info) {
		return NULL;
	}
	info->nim_main = UT64_MAX;
	info->nim_main_module = UT64_MAX;
	info->strings = rz_pvector_new((RzPVectorFree)nim_string_free);
	info->types = rz_pvector_new((RzPVectorFree)nim_type_free);
	if (!info->strings || !info->types) {
		rz_core_nim_info_free(info);
		return NULL;
	}

	const RzBinInfo *binfo = obj->info;
	bool is_64 = binfo ? (binfo->bits == 64) : rz_asm_is_bits(core->rasm, 64);
	bool be = binfo ? binfo->big_endian : rz_config_get_b(core->config, "cfg.bigendian");
	const bool use_va = core->io->va;

	rz_interrupt_break_push(core->intr, NULL, NULL);

	nim_collect_symbols(core, obj, is_64, be, use_va, info);

	HtUP *seen = ht_up_new(NULL, NULL);
	const RzPVector *sections = rz_bin_object_get_sections_all(obj);
	if (sections && seen && !rz_interrupt_is_breaked(core->intr)) {
		size_t total_scanned = 0;
		void **sit;
		rz_pvector_foreach (sections, sit) {
			if (total_scanned >= NIM_MAX_TOTAL_SCAN || rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSection *sec = *sit;
			if (!sec || sec->is_segment || !sec->name || (sec->perm & RZ_PERM_X)) {
				continue;
			}
			ut64 sec_addr = nim_resolve_addr(obj, sec->paddr, sec->vaddr, use_va);
			ut64 sec_sz = use_va ? sec->vsize : sec->size;
			if (sec_addr == UT64_MAX || sec_sz == 0 || sec_sz > NIM_MAX_SECTION_SCAN) {
				continue;
			}
			if (!strstr(sec->name, "rodata") && !strstr(sec->name, "rdata") &&
				!strstr(sec->name, "__const") && !strstr(sec->name, "__cstring") &&
				!strstr(sec->name, ".data")) {
				continue;
			}
			size_t remaining = NIM_MAX_TOTAL_SCAN - total_scanned;
			size_t scan_sz = (size_t)RZ_MIN(sec_sz, (ut64)remaining);
			ut8 *buf = calloc(1, scan_sz);
			if (!buf) {
				continue;
			}
			total_scanned += scan_sz;
			if (rz_io_read_at_mapped(core->io, sec_addr, buf, scan_sz)) {
				nim_scan_section_strings(buf, scan_sz, sec_addr, is_64, be, info, seen, core->intr);
			}
			free(buf);
		}
	}
	ht_up_free(seen);
	rz_interrupt_break_pop(core->intr);

	size_t v1_cnt = 0, v2_cnt = 0;
	void **it;
	rz_pvector_foreach (info->strings, it) {
		const RzCoreNimString *ns = *it;
		if (ns->is_v2) {
			v2_cnt++;
		} else {
			v1_cnt++;
		}
	}
	if (v2_cnt > v1_cnt) {
		info->nim_version = 2;
	} else if (v1_cnt > 0) {
		info->nim_version = 1;
	}
	return info;
}

/**
 * \brief Recover and annotate Nim strings, RTTI descriptors, and NimMain entry points.
 * \param core Active RzCore instance.
 * \param state Optional command output state (standard or JSON).
 * \return true on success.
 */
RZ_API bool rz_core_analysis_recover_nim(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core, false);
	RzCoreNimInfo *info = rz_core_nim_parse(core);
	if (!info) {
		return false;
	}

	void **it;
	if (core->flags) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
		if (info->nim_main != UT64_MAX) {
			rz_flag_set(core->flags, "nim.main", info->nim_main, 1);
		}
		if (info->nim_main_module != UT64_MAX) {
			rz_flag_set(core->flags, "nim.main_module", info->nim_main_module, 1);
		}
		rz_pvector_foreach (info->types, it) {
			const RzCoreNimType *nt = *it;
			char *fname = rz_str_newf("nim.rtti.%s", nt->name);
			if (fname) {
				ut32 fsize = nt->size > UT32_MAX ? UT32_MAX : (nt->size ? (ut32)nt->size : 1);
				rz_flag_set_next(core->flags, fname, nt->vaddr, fsize);
				free(fname);
			}
		}
		rz_flag_space_pop(core->flags);

		rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNimString *ns = *it;
			char *fname = rz_str_newf("str.nim.%" PFMT64x, ns->str_vaddr);
			if (fname) {
				rz_flag_set(core->flags, fname, ns->str_vaddr, ns->len);
				free(fname);
			}
		}
		rz_flag_space_pop(core->flags);
	}

	if (core->analysis) {
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNimString *ns = *it;
			rz_meta_set(core->analysis, RZ_META_TYPE_STRING, ns->str_vaddr, ns->len, ns->value);
		}
		rz_pvector_foreach (info->types, it) {
			const RzCoreNimType *nt = *it;
			char *cmt = rz_str_newf("Nim RTTI [%s] %s (size=%" PFMT64u ")",
				nt->is_v2 ? "v2" : nim_kind_to_str(nt->kind), nt->name, nt->size);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, nt->vaddr);
				free(cmt);
			}
		}
	}

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		pj_kn(pj, "nim_version", info->nim_version);
		if (info->nim_main != UT64_MAX) {
			pj_kn(pj, "nim_main", info->nim_main);
		}
		if (info->nim_main_module != UT64_MAX) {
			pj_kn(pj, "nim_main_module", info->nim_main_module);
		}
		pj_ka(pj, "strings");
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNimString *ns = *it;
			pj_o(pj);
			pj_kn(pj, "vaddr", ns->vaddr);
			pj_kn(pj, "str_vaddr", ns->str_vaddr);
			pj_kn(pj, "len", ns->len);
			pj_kb(pj, "is_v2", ns->is_v2);
			pj_ks(pj, "value", ns->value);
			pj_end(pj);
		}
		pj_end(pj);
		pj_ka(pj, "types");
		rz_pvector_foreach (info->types, it) {
			const RzCoreNimType *nt = *it;
			pj_o(pj);
			pj_kn(pj, "vaddr", nt->vaddr);
			pj_ks(pj, "name", nt->name);
			pj_kn(pj, "size", nt->size);
			pj_ks(pj, "kind", nim_kind_to_str(nt->kind));
			pj_kb(pj, "is_v2", nt->is_v2);
			pj_end(pj);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "Nim ABI: v%u (strings: %" PFMTSZu ", types: %" PFMTSZu ")\n",
			info->nim_version, rz_pvector_len(info->strings), rz_pvector_len(info->types));
		if (info->nim_main != UT64_MAX) {
			rz_cons_printf(core->cons, "  NimMain:       0x%" PFMT64x "\n", info->nim_main);
		}
		if (info->nim_main_module != UT64_MAX) {
			rz_cons_printf(core->cons, "  NimMainModule: 0x%" PFMT64x "\n", info->nim_main_module);
		}
		rz_pvector_foreach (info->strings, it) {
			const RzCoreNimString *ns = *it;
			rz_cons_printf(core->cons, "  str  0x%" PFMT64x " [%s] len=%u \"%s\"\n",
				ns->str_vaddr, ns->is_v2 ? "v2" : "v1", ns->len, ns->value);
		}
		rz_pvector_foreach (info->types, it) {
			const RzCoreNimType *nt = *it;
			rz_cons_printf(core->cons, "  rtti 0x%" PFMT64x " [%s] %s (size=%" PFMT64u ")\n",
				nt->vaddr, nt->is_v2 ? "v2" : nim_kind_to_str(nt->kind), nt->name, nt->size);
		}
	}

	rz_core_nim_info_free(info);
	return true;
}
