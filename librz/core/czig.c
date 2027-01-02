// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file czig.c
 * \brief Zig binary analysis: main.main entry recovery, noreturn panic tagging,
 *        []const u8 slice string recovery, and Zig error-name enumeration.
 */

#include <rz_core.h>
#include "core_private.h"

#define ZIG_MAX_SECTION_SCAN   (8 * 1024 * 1024)
#define ZIG_MAX_TOTAL_SCAN     (32 * 1024 * 1024)
#define ZIG_MAX_SLICE_LEN      256U
#define ZIG_MAX_STRINGS_TOTAL  4096U
#define ZIG_MAX_FUNC_SCAN_SIZE (256 * 1024)

static void zig_string_free(RzCoreZigString *s) {
	if (!s) {
		return;
	}
	free(s->value);
	free(s);
}

static void zig_panic_free(RzCoreZigPanic *p) {
	if (!p) {
		return;
	}
	free(p->name);
	free(p);
}

/**
 * \brief Free an RzCoreZigInfo structure and all owned vectors.
 */
RZ_API void rz_core_zig_info_free(RZ_NULLABLE RzCoreZigInfo *info) {
	if (!info) {
		return;
	}
	rz_pvector_free(info->strings);
	rz_pvector_free(info->panics);
	rz_pvector_free(info->error_names);
	free(info);
}

static bool zig_is_valid_utf8_printable(const ut8 *bytes, size_t len) {
	if (len < 2 || len > ZIG_MAX_SLICE_LEN) {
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

static ut64 zig_file_va_to_paddr(RzBinObject *obj, ut64 file_va) {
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

static ut64 zig_resolve_addr(RzBinObject *obj, ut64 paddr, ut64 vaddr, bool use_va) {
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
		return zig_file_va_to_paddr(obj, vaddr);
	}
	return UT64_MAX;
}

static bool zig_addr_in_rodata(RzBinObject *obj, const RzPVector /*<RzBinSection *>*/ *sections,
	ut64 addr, ut64 len, bool use_va) {
	if (!sections || addr == 0 || addr == UT64_MAX || len == 0) {
		return false;
	}
	void **sit;
	rz_pvector_foreach (sections, sit) {
		const RzBinSection *sec = *sit;
		if (!sec || sec->is_segment || (sec->perm & RZ_PERM_X)) {
			continue;
		}
		ut64 sec_addr = zig_resolve_addr(obj, sec->paddr, sec->vaddr, use_va);
		ut64 sec_sz = use_va ? sec->vsize : sec->size;
		if (sec_addr == UT64_MAX || sec_sz == 0) {
			continue;
		}
		if (addr >= sec_addr && len <= sec_sz && addr - sec_addr <= sec_sz - len) {
			return true;
		}
	}
	return false;
}

static void zig_collect_symbols(RzCore *core, RzBinObject *obj, bool use_va, RzCoreZigInfo *info, HtUP *seen_panics) {
	const RzPVector *syms = rz_bin_object_get_symbols(obj);
	if (!syms) {
		return;
	}
	void **it;
	rz_pvector_foreach (syms, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzBinSymbol *sym = *it;
		if (!sym || RZ_STR_ISEMPTY(sym->name)) {
			continue;
		}
		ut64 sym_addr = zig_resolve_addr(obj, sym->paddr, sym->vaddr, use_va);
		if (sym_addr == UT64_MAX) {
			continue;
		}
		if (!strcmp(sym->name, "main.main") || !strcmp(sym->name, "root.main")) {
			info->zig_main = sym_addr;
		} else if (!strcmp(sym->name, "start.posixCallMainAndExit") ||
			!strcmp(sym->name, "start.callMain") ||
			(info->zig_start == UT64_MAX && !strcmp(sym->name, "start._start"))) {
			info->zig_start = sym_addr;
		} else if (strstr(sym->name, "FullPanic(") ||
			strstr(sym->name, "builtin.default_panic") ||
			strstr(sym->name, "debug.panicImpl")) {
			bool found = false;
			ht_up_find(seen_panics, sym_addr, &found);
			if (!found) {
				RzCoreZigPanic *zp = RZ_NEW0(RzCoreZigPanic);
				if (zp) {
					zp->vaddr = sym_addr;
					zp->name = rz_str_dup(sym->name);
					if (zp->name && rz_pvector_push(info->panics, zp)) {
						ht_up_insert(seen_panics, sym_addr, (void *)1);
					} else {
						zig_panic_free(zp);
					}
				}
			}
		}
	}
}

static void zig_collect_error_names(RzCore *core, RzBinObject *obj,
	const RzPVector /*<RzBinSection *>*/ *sections, bool use_va, RzCoreZigInfo *info) {
	static const char *const known_errors[] = {
		"OutOfMemory",
		"FileNotFound",
		"AccessDenied",
		"Unexpected",
		"InvalidUtf8",
		"BrokenPipe",
		"ConnectionResetByPeer",
		"EndOfStream",
		"WouldBlock",
		"NotDir",
		"IsDir",
		"PathAlreadyExists",
		"NoSpaceLeft",
		"StreamTooLong",
		"InvalidCharacter",
		"Overflow",
		"SystemResources",
		"InputOutput",
		"SharingViolation",
		"PipeBusy",
	};
	if (!sections) {
		return;
	}
	ut32 seen_mask = 0;
	size_t total_scanned = 0;
	void **sit;
	rz_pvector_foreach (sections, sit) {
		if (total_scanned >= ZIG_MAX_TOTAL_SCAN || rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzBinSection *sec = *sit;
		if (!sec || sec->is_segment || (sec->perm & RZ_PERM_X) || !sec->name) {
			continue;
		}
		ut64 sec_addr = zig_resolve_addr(obj, sec->paddr, sec->vaddr, use_va);
		ut64 sec_sz = use_va ? sec->vsize : sec->size;
		if (sec_addr == UT64_MAX || sec_sz == 0 || sec_sz > ZIG_MAX_SECTION_SCAN) {
			continue;
		}
		if (!strstr(sec->name, "rodata") && !strstr(sec->name, "rdata") &&
			!strstr(sec->name, "__cstring") && !strstr(sec->name, "__const")) {
			continue;
		}
		size_t remaining = ZIG_MAX_TOTAL_SCAN - total_scanned;
		size_t scan_sz = (size_t)RZ_MIN(sec_sz, (ut64)remaining);
		ut8 *buf = calloc(1, scan_sz);
		if (!buf) {
			continue;
		}
		total_scanned += scan_sz;
		if (rz_io_read_at_mapped(core->io, sec_addr, buf, scan_sz)) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(known_errors); i++) {
				if (rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				if (seen_mask & (1U << i)) {
					continue;
				}
				size_t elen = strlen(known_errors[i]);
				if (rz_mem_mem(buf, scan_sz, (const ut8 *)known_errors[i], elen)) {
					char *dup = rz_str_dup(known_errors[i]);
					if (dup && rz_pvector_push(info->error_names, dup)) {
						seen_mask |= (1U << i);
					} else {
						free(dup);
					}
				}
			}
		}
		free(buf);
	}
}

static void zig_scan_code_slices(RzCore *core, RzBinObject *obj, ut64 start, ut64 size,
	const RzPVector /*<RzBinSection *>*/ *sections, bool use_va, RzCoreZigInfo *info, HtUP *seen_strs) {
	if (!core || !core->analysis || size == 0 || size > ZIG_MAX_FUNC_SCAN_SIZE ||
		rz_interrupt_is_breaked(core->intr)) {
		return;
	}
	ut8 *buf = calloc(1, (size_t)size);
	if (!buf) {
		return;
	}
	if (!rz_io_read_at_mapped(core->io, start, buf, (size_t)size)) {
		free(buf);
		return;
	}

	ut64 last_ptr = UT64_MAX;
	ut64 last_ptr_pc = UT64_MAX;
	ut64 off = 0;
	while (off < size && rz_pvector_len(info->strings) < ZIG_MAX_STRINGS_TOTAL &&
		!rz_interrupt_is_breaked(core->intr)) {
		if (UT64_ADD_OVFCHK(start, off)) {
			break;
		}
		ut64 pc = start + off;
		RzAnalysisOp aop = { 0 };
		int sz = rz_analysis_op(core->analysis, &aop, pc, buf + off, size - off,
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		if (sz <= 0) {
			rz_analysis_op_fini(&aop);
			off++;
			continue;
		}
		if (aop.type == RZ_ANALYSIS_OP_TYPE_LEA && aop.ptr != UT64_MAX &&
			zig_addr_in_rodata(obj, sections, aop.ptr, 2, use_va)) {
			last_ptr = aop.ptr;
			last_ptr_pc = pc;
		} else if (aop.type == RZ_ANALYSIS_OP_TYPE_MOV && aop.val >= 2 && aop.val <= ZIG_MAX_SLICE_LEN &&
			last_ptr != UT64_MAX && pc >= last_ptr_pc && pc - last_ptr_pc <= 24) {
			ut64 slen = aop.val;
			if (zig_addr_in_rodata(obj, sections, last_ptr, slen, use_va)) {
				ut8 sbuf[ZIG_MAX_SLICE_LEN + 1] = { 0 };
				if (rz_io_read_at_mapped(core->io, last_ptr, sbuf, (size_t)slen) &&
					zig_is_valid_utf8_printable(sbuf, (size_t)slen)) {
					ut64 key = (last_ptr << 8) ^ slen;
					bool found = false;
					ht_up_find(seen_strs, key, &found);
					if (!found) {
						RzCoreZigString *zs = RZ_NEW0(RzCoreZigString);
						if (zs) {
							zs->pc = last_ptr_pc;
							zs->str_vaddr = last_ptr;
							zs->len = (ut32)slen;
							zs->value = rz_str_ndup((const char *)sbuf, (size_t)slen);
							if (zs->value && rz_pvector_push(info->strings, zs)) {
								ht_up_insert(seen_strs, key, (void *)1);
							} else {
								zig_string_free(zs);
							}
						}
					}
				}
			}
			last_ptr = UT64_MAX;
		} else if (aop.type == RZ_ANALYSIS_OP_TYPE_CALL || aop.type == RZ_ANALYSIS_OP_TYPE_RET ||
			aop.type == RZ_ANALYSIS_OP_TYPE_JMP) {
			last_ptr = UT64_MAX;
		}
		rz_analysis_op_fini(&aop);
		off += (ut64)sz;
	}
	free(buf);
}

/**
 * \brief Parse Zig metadata: main.main entry, noreturn panics, []const u8 slice strings, and error names.
 * \param core Active RzCore instance.
 * \return Newly allocated RzCoreZigInfo (free with rz_core_zig_info_free()), or NULL on error.
 */
RZ_API RZ_OWN RzCoreZigInfo *rz_core_zig_parse(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, NULL);
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj || !core->io) {
		return NULL;
	}
	RzCoreZigInfo *info = RZ_NEW0(RzCoreZigInfo);
	if (!info) {
		return NULL;
	}
	info->zig_main = UT64_MAX;
	info->zig_start = UT64_MAX;
	info->strings = rz_pvector_new((RzPVectorFree)zig_string_free);
	info->panics = rz_pvector_new((RzPVectorFree)zig_panic_free);
	info->error_names = rz_pvector_new(free);
	if (!info->strings || !info->panics || !info->error_names) {
		rz_core_zig_info_free(info);
		return NULL;
	}

	HtUP *seen_panics = ht_up_new(NULL, NULL);
	HtUP *seen_strs = ht_up_new(NULL, NULL);
	const RzPVector *sections = rz_bin_object_get_sections_all(obj);
	if (!seen_panics || !seen_strs) {
		ht_up_free(seen_panics);
		ht_up_free(seen_strs);
		rz_core_zig_info_free(info);
		return NULL;
	}

	const bool use_va = core->io->va;
	rz_interrupt_break_push(core->intr, NULL, NULL);

	zig_collect_symbols(core, obj, use_va, info, seen_panics);
	if (!rz_interrupt_is_breaked(core->intr)) {
		zig_collect_error_names(core, obj, sections, use_va, info);
	}

	// Scan analyzed functions (or main.main / start if present) for []const u8 slice pairs
	if (!rz_interrupt_is_breaked(core->intr)) {
		RzList *fcns = core->analysis ? rz_analysis_function_list(core->analysis) : NULL;
		if (fcns && !rz_list_empty(fcns)) {
			RzListIter *it;
			RzAnalysisFunction *fcn;
			rz_list_foreach (fcns, it, fcn) {
				if (!fcn || rz_pvector_len(info->strings) >= ZIG_MAX_STRINGS_TOTAL ||
					rz_interrupt_is_breaked(core->intr)) {
					break;
				}
				void **bit;
				rz_pvector_foreach (fcn->bbs, bit) {
					if (rz_pvector_len(info->strings) >= ZIG_MAX_STRINGS_TOTAL ||
						rz_interrupt_is_breaked(core->intr)) {
						break;
					}
					const RzAnalysisBlock *bb = *bit;
					zig_scan_code_slices(core, obj, bb->addr, bb->size, sections, use_va, info, seen_strs);
				}
			}
		} else if (info->zig_main != UT64_MAX) {
			zig_scan_code_slices(core, obj, info->zig_main, 4096, sections, use_va, info, seen_strs);
		}
	}

	rz_interrupt_break_pop(core->intr);
	ht_up_free(seen_panics);
	ht_up_free(seen_strs);
	return info;
}

/**
 * \brief Recover and annotate Zig entry points, noreturn panics, slice strings, and error names.
 * \param core Active RzCore instance.
 * \param state Optional command output state (standard or JSON).
 * \return true on success.
 */
RZ_API bool rz_core_analysis_recover_zig(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core, false);
	RzCoreZigInfo *info = rz_core_zig_parse(core);
	if (!info) {
		return false;
	}

	void **it;
	if (core->flags) {
		rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);
		if (info->zig_main != UT64_MAX) {
			rz_flag_set(core->flags, "zig.main", info->zig_main, 1);
		}
		if (info->zig_start != UT64_MAX) {
			rz_flag_set(core->flags, "zig.start", info->zig_start, 1);
		}
		rz_flag_space_pop(core->flags);

		rz_flag_space_push(core->flags, RZ_FLAGS_FS_STRINGS);
		rz_pvector_foreach (info->strings, it) {
			const RzCoreZigString *zs = *it;
			char *fname = rz_str_newf("str.zig.%" PFMT64x, zs->str_vaddr);
			if (fname) {
				rz_flag_set(core->flags, fname, zs->str_vaddr, zs->len);
				free(fname);
			}
		}
		rz_flag_space_pop(core->flags);
	}

	if (core->analysis) {
		rz_pvector_foreach (info->panics, it) {
			const RzCoreZigPanic *zp = *it;
			RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, zp->vaddr);
			if (fcn) {
				fcn->is_noreturn = true;
			}
			rz_analysis_noreturn_add(core->analysis, zp->name, zp->vaddr);
			char *cmt = rz_str_newf("Zig panic (noreturn): %s", zp->name);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, zp->vaddr);
				free(cmt);
			}
		}
		rz_pvector_foreach (info->strings, it) {
			const RzCoreZigString *zs = *it;
			rz_meta_set(core->analysis, RZ_META_TYPE_STRING, zs->str_vaddr, zs->len, zs->value);
			char *cmt = rz_str_newf("Zig slice[%u]: \"%s\"", zs->len, zs->value);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, zs->pc);
				free(cmt);
			}
		}
	}

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_o(pj);
		if (info->zig_main != UT64_MAX) {
			pj_kn(pj, "zig_main", info->zig_main);
		}
		if (info->zig_start != UT64_MAX) {
			pj_kn(pj, "zig_start", info->zig_start);
		}
		pj_ka(pj, "panics");
		rz_pvector_foreach (info->panics, it) {
			const RzCoreZigPanic *zp = *it;
			pj_o(pj);
			pj_kn(pj, "vaddr", zp->vaddr);
			pj_ks(pj, "name", zp->name);
			pj_end(pj);
		}
		pj_end(pj);
		pj_ka(pj, "strings");
		rz_pvector_foreach (info->strings, it) {
			const RzCoreZigString *zs = *it;
			pj_o(pj);
			pj_kn(pj, "pc", zs->pc);
			pj_kn(pj, "str_vaddr", zs->str_vaddr);
			pj_kn(pj, "len", zs->len);
			pj_ks(pj, "value", zs->value);
			pj_end(pj);
		}
		pj_end(pj);
		pj_ka(pj, "error_names");
		rz_pvector_foreach (info->error_names, it) {
			pj_s(pj, (const char *)*it);
		}
		pj_end(pj);
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_cons_printf(core->cons, "Zig analysis: panics=%" PFMTSZu ", slices=%" PFMTSZu ", errors=%" PFMTSZu "\n",
			rz_pvector_len(info->panics), rz_pvector_len(info->strings),
			rz_pvector_len(info->error_names));
		if (info->zig_main != UT64_MAX) {
			rz_cons_printf(core->cons, "  zig.main:  0x%" PFMT64x "\n", info->zig_main);
		}
		if (info->zig_start != UT64_MAX) {
			rz_cons_printf(core->cons, "  zig.start: 0x%" PFMT64x "\n", info->zig_start);
		}
		rz_pvector_foreach (info->panics, it) {
			const RzCoreZigPanic *zp = *it;
			rz_cons_printf(core->cons, "  panic 0x%" PFMT64x " %s (noreturn)\n", zp->vaddr, zp->name);
		}
		rz_pvector_foreach (info->strings, it) {
			const RzCoreZigString *zs = *it;
			rz_cons_printf(core->cons, "  slice 0x%" PFMT64x " -> 0x%" PFMT64x " len=%u \"%s\"\n",
				zs->pc, zs->str_vaddr, zs->len, zs->value);
		}
		if (!rz_pvector_empty(info->error_names)) {
			rz_cons_printf(core->cons, "  errors:");
			rz_pvector_foreach (info->error_names, it) {
				rz_cons_printf(core->cons, " %s", (const char *)*it);
			}
			rz_cons_printf(core->cons, "\n");
		}
	}

	rz_core_zig_info_free(info);
	return true;
}
