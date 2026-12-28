// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util.h>
#include <rz_flag.h>
#include "core_private.h"

#define EH_MAX_SECTION_BYTES           (16U * 1024U * 1024U)
#define EH_MAX_HANDLERS                16384U
#define EH_MAX_TRY_BLOCKS              512U
#define EH_MAX_CATCHES                 64U
#define EH_MAX_ACTIONS                 32U
#define EH_MAX_IP_MAP                  4096U
#define EH_FH4_MAX_TRY_ENTRY_BYTES     20U
#define EH_FH4_MAX_HANDLER_ENTRY_BYTES 32U
#define EH_FH4_MAX_TABLE_BYTES         (64U * 1024U)

#define DW_EH_PE_omit     0xffU
#define DW_EH_PE_absptr   0x00U
#define DW_EH_PE_uleb128  0x01U
#define DW_EH_PE_udata2   0x02U
#define DW_EH_PE_udata4   0x03U
#define DW_EH_PE_udata8   0x04U
#define DW_EH_PE_sleb128  0x09U
#define DW_EH_PE_sdata2   0x0aU
#define DW_EH_PE_sdata4   0x0bU
#define DW_EH_PE_sdata8   0x0cU
#define DW_EH_PE_pcrel    0x10U
#define DW_EH_PE_textrel  0x20U
#define DW_EH_PE_datarel  0x30U
#define DW_EH_PE_funcrel  0x40U
#define DW_EH_PE_indirect 0x80U

#define MSVC_EH3_MAGIC_MASK 0x1fffffffU
#define MSVC_EH3_MAGIC_MIN  0x19930520U
#define MSVC_EH3_MAGIC_MAX  0x19930522U

typedef struct {
	ut64 cie_offset;
	char aug[16];
	ut8 fde_enc;
	ut8 lsda_enc;
} ItaniumCie;

/**
 * \brief Frees an RzCoreEhHandler structure.
 * \param h Handler entry (may be NULL)
 */
RZ_API void rz_core_eh_handler_free(RZ_NULLABLE RzCoreEhHandler *h) {
	if (!h) {
		return;
	}
	free(h->catch_type);
	free(h);
}

static const char *eh_kind_to_str(RzCoreEhKind kind) {
	switch (kind) {
	case RZ_CORE_EH_ITANIUM_LSDA: return "itanium_lsda";
	case RZ_CORE_EH_MSVC_FH3: return "msvc_fh3";
	case RZ_CORE_EH_MSVC_FH4: return "msvc_fh4";
	default: return "unknown";
	}
}

static bool read_uleb128(const ut8 *buf, size_t len, size_t *pos, ut64 *out) {
	ut64 val = 0;
	unsigned int shift = 0;
	while (*pos < len) {
		ut8 b = buf[(*pos)++];
		if (shift < 64) {
			val |= (ut64)(b & 0x7fU) << shift;
		}
		if (!(b & 0x80U)) {
			*out = val;
			return true;
		}
		shift += 7;
		if (shift > 70) {
			return false;
		}
	}
	return false;
}

static bool read_sleb128(const ut8 *buf, size_t len, size_t *pos, st64 *out) {
	ut64 val = 0;
	unsigned int shift = 0;
	ut8 b = 0;
	while (*pos < len) {
		b = buf[(*pos)++];
		if (shift < 64) {
			val |= (ut64)(b & 0x7fU) << shift;
		}
		shift += 7;
		if (!(b & 0x80U)) {
			if (shift < 64 && (b & 0x40U)) {
				val |= (~0ULL << shift);
			}
			*out = (st64)val;
			return true;
		}
		if (shift > 70) {
			return false;
		}
	}
	return false;
}

static ut32 eh_encoding_size(ut8 enc, ut32 ptr_sz) {
	switch (enc & 0x0fU) {
	case DW_EH_PE_absptr: return ptr_sz;
	case DW_EH_PE_udata2:
	case DW_EH_PE_sdata2: return 2;
	case DW_EH_PE_udata4:
	case DW_EH_PE_sdata4: return 4;
	case DW_EH_PE_udata8:
	case DW_EH_PE_sdata8: return 8;
	default: return 0;
	}
}

static bool read_eh_pointer(const ut8 *buf, size_t len, size_t *pos, ut8 enc,
	ut64 base_va, ut64 datarel_base, ut32 ptr_sz, bool be, ut64 *out) {
	*out = 0;
	if (enc == DW_EH_PE_omit) {
		return true;
	}
	ut8 fmt = enc & 0x0fU;
	ut8 app = enc & 0x70U;
	ut64 here = base_va + *pos;
	ut64 raw = 0;
	bool is_signed = false;
	st64 sval = 0;

	switch (fmt) {
	case DW_EH_PE_absptr:
		if (*pos + ptr_sz > len) {
			return false;
		}
		raw = rz_read_ble(buf + *pos, be, (int)(ptr_sz * 8));
		*pos += ptr_sz;
		break;
	case DW_EH_PE_uleb128:
		if (!read_uleb128(buf, len, pos, &raw)) {
			return false;
		}
		break;
	case DW_EH_PE_udata2:
		if (*pos + 2 > len) {
			return false;
		}
		raw = rz_read_ble16(buf + *pos, be);
		*pos += 2;
		break;
	case DW_EH_PE_udata4:
		if (*pos + 4 > len) {
			return false;
		}
		raw = rz_read_ble32(buf + *pos, be);
		*pos += 4;
		break;
	case DW_EH_PE_udata8:
		if (*pos + 8 > len) {
			return false;
		}
		raw = rz_read_ble64(buf + *pos, be);
		*pos += 8;
		break;
	case DW_EH_PE_sleb128:
		if (!read_sleb128(buf, len, pos, &sval)) {
			return false;
		}
		is_signed = true;
		break;
	case DW_EH_PE_sdata2:
		if (*pos + 2 > len) {
			return false;
		}
		sval = (st16)rz_read_ble16(buf + *pos, be);
		*pos += 2;
		is_signed = true;
		break;
	case DW_EH_PE_sdata4:
		if (*pos + 4 > len) {
			return false;
		}
		sval = (st32)rz_read_ble32(buf + *pos, be);
		*pos += 4;
		is_signed = true;
		break;
	case DW_EH_PE_sdata8:
		if (*pos + 8 > len) {
			return false;
		}
		sval = (st64)rz_read_ble64(buf + *pos, be);
		*pos += 8;
		is_signed = true;
		break;
	default:
		return false;
	}

	ut64 val = is_signed ? (ut64)sval : raw;
	if (val != 0) {
		if (app == DW_EH_PE_pcrel) {
			val = here + val;
		} else if (app == DW_EH_PE_datarel) {
			val = datarel_base + val;
		}
		if (ptr_sz == 4) {
			val &= UT32_MAX;
		}
	}
	*out = val;
	return true;
}

static ut64 eh_va_to_io_addr(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 va_addr) {
	if (!core || !core->io || va_addr == UT64_MAX) {
		return UT64_MAX;
	}
	if (core->io->va || !obj) {
		return va_addr;
	}
	RzBinMap *m = rz_bin_object_get_map_at(obj, va_addr, true);
	if (m) {
		ut64 m_va = rz_bin_object_addr_with_base(obj, m->vaddr);
		if (va_addr >= m_va && (va_addr - m_va) < m->psize) {
			return m->paddr + (va_addr - m_va);
		}
	}
	const RzPVector *secs = rz_bin_object_get_sections_all(obj);
	if (secs) {
		void **it;
		rz_pvector_foreach (secs, it) {
			const RzBinSection *sec = *it;
			if (!sec || sec->is_segment || sec->paddr == UT64_MAX || !sec->size) {
				continue;
			}
			ut64 s_va = rz_bin_object_addr_with_base(obj, sec->vaddr);
			if (va_addr >= s_va && (va_addr - s_va) < sec->size) {
				return sec->paddr + (va_addr - s_va);
			}
		}
	}
	return UT64_MAX;
}

static ut64 eh_map_out_addr(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 va_addr) {
	if (!core || !core->io || core->io->va || !obj || va_addr == UT64_MAX) {
		return va_addr;
	}
	ut64 paddr = eh_va_to_io_addr(core, obj, va_addr);
	return paddr != UT64_MAX ? paddr : va_addr;
}

static int eh_nread_va(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 va_addr, ut8 *buf, size_t len) {
	ut64 io_addr = eh_va_to_io_addr(core, obj, va_addr);
	if (io_addr == UT64_MAX) {
		return -1;
	}
	return rz_io_nread_at(core->io, io_addr, buf, len);
}

static RZ_OWN HtUP /*<const char *>*/ *eh_build_name_map(RzCore *core, RZ_NULLABLE RzBinObject *obj) {
	HtUP *map = ht_up_new(NULL, NULL);
	if (!map) {
		return NULL;
	}
	if (obj) {
		const RzPVector *syms = rz_bin_object_get_symbols(obj);
		if (syms) {
			void **it;
			rz_pvector_foreach (syms, it) {
				const RzBinSymbol *sym = *it;
				if (!sym || sym->vaddr == UT64_MAX) {
					continue;
				}
				const char *nm = RZ_STR_ISNOTEMPTY(sym->dname) ? sym->dname : sym->name;
				if (RZ_STR_ISEMPTY(nm)) {
					continue;
				}
				ut64 sva = rz_bin_object_addr_with_base(obj, sym->vaddr);
				ht_up_insert(map, sva, (void *)nm);
			}
		}
		RzBinRelocStorage *relocs = obj->relocs;
		if (relocs && relocs->relocs) {
			for (size_t i = 0; i < relocs->relocs_count; i++) {
				const RzBinReloc *rel = relocs->relocs[i];
				if (!rel || rel->vaddr == UT64_MAX) {
					continue;
				}
				const char *nm = NULL;
				if (rel->import && RZ_STR_ISNOTEMPTY(rel->import->name)) {
					nm = rel->import->name;
				} else if (rel->symbol && RZ_STR_ISNOTEMPTY(rel->symbol->name)) {
					nm = rel->symbol->name;
				}
				if (nm) {
					ut64 rva = rz_bin_object_addr_with_base(obj, rel->vaddr);
					ht_up_insert(map, rva, (void *)nm);
				}
			}
		}
	}
	if (core->analysis) {
		RzList *fcns = rz_analysis_function_list(core->analysis);
		RzListIter *fit;
		RzAnalysisFunction *f;
		rz_list_foreach (fcns, fit, f) {
			if (f && RZ_STR_ISNOTEMPTY(f->name)) {
				ht_up_insert(map, f->addr, (void *)f->name);
			}
		}
	}
	return map;
}

static char *resolve_name_at(RzCore *core, RZ_NULLABLE RzBinObject *obj, RZ_NULLABLE HtUP *name_map, ut64 addr) {
	if (!addr || addr == UT64_MAX) {
		return NULL;
	}
	if (core->flags) {
		RzFlagItem *fi = rz_flag_get_i(core->flags, addr);
		if (!fi && !core->io->va && obj) {
			ut64 paddr = eh_va_to_io_addr(core, obj, addr);
			if (paddr != UT64_MAX) {
				fi = rz_flag_get_i(core->flags, paddr);
			}
		}
		if (fi && RZ_STR_ISNOTEMPTY(fi->name)) {
			return rz_str_dup(fi->name);
		}
	}
	if (name_map) {
		const char *nm = ht_up_find(name_map, addr, NULL);
		if (RZ_STR_ISNOTEMPTY(nm)) {
			return rz_str_dup(nm);
		}
	}
	return NULL;
}

static char *resolve_itanium_ttype(RzCore *core, RZ_NULLABLE RzBinObject *obj, RZ_NULLABLE HtUP *name_map,
	const ut8 *lbuf, size_t llen, ut64 lsda_va, size_t tt_base, ut8 tt_enc, st64 tt_idx,
	ut32 ptr_sz, bool be, bool *is_catch_all) {
	*is_catch_all = false;
	if (tt_idx <= 0 || tt_enc == DW_EH_PE_omit) {
		return NULL;
	}
	ut32 esz = eh_encoding_size(tt_enc, ptr_sz);
	if (!esz) {
		return NULL;
	}
	if (tt_base > llen || (ut64)tt_idx > tt_base / esz) {
		return NULL;
	}
	size_t delta = (size_t)tt_idx * (size_t)esz;
	size_t pos = tt_base - delta;
	ut64 target = 0;
	if (!read_eh_pointer(lbuf, llen, &pos, tt_enc, lsda_va, lsda_va, ptr_sz, be, &target)) {
		return NULL;
	}
	if (!target) {
		*is_catch_all = true;
		return NULL;
	}
	// Try direct symbol/reloc at target (handles GOT-slot relocations for DW_EH_PE_indirect)
	char *name = resolve_name_at(core, obj, name_map, target);
	if (name) {
		return name;
	}
	if (tt_enc & DW_EH_PE_indirect) {
		ut8 pbuf[8] = { 0 };
		if (eh_nread_va(core, obj, target, pbuf, (size_t)ptr_sz) == (int)ptr_sz) {
			ut64 deref = rz_read_ble(pbuf, be, (int)(ptr_sz * 8));
			if (deref) {
				name = resolve_name_at(core, obj, name_map, deref);
				if (name) {
					return name;
				}
				return rz_str_newf("0x%" PFMT64x, deref);
			}
		}
	}
	return rz_str_newf("0x%" PFMT64x, target);
}

static void parse_itanium_lsda_internal(RzCore *core, RZ_NULLABLE RzBinObject *obj, RZ_NULLABLE HtUP *name_map,
	const ut8 *lbuf, size_t llen, ut64 lsda_va, ut64 fcn_start, ut32 ptr_sz, bool be,
	RzPVector /*<RzCoreEhHandler *>*/ *out) {
	size_t pos = 0;
	if (pos + 2 > llen) {
		return;
	}
	ut8 lp_enc = lbuf[pos++];
	ut64 lp_start = fcn_start;
	if (lp_enc != DW_EH_PE_omit) {
		if (!read_eh_pointer(lbuf, llen, &pos, lp_enc, lsda_va, lsda_va, ptr_sz, be, &lp_start)) {
			return;
		}
	}
	if (pos >= llen) {
		return;
	}
	ut8 tt_enc = lbuf[pos++];
	size_t tt_base = 0;
	if (tt_enc != DW_EH_PE_omit) {
		ut64 tt_off = 0;
		if (!read_uleb128(lbuf, llen, &pos, &tt_off) || tt_off > llen - pos) {
			return;
		}
		tt_base = pos + (size_t)tt_off;
	}
	if (pos >= llen) {
		return;
	}
	ut8 cs_enc = lbuf[pos++];
	ut64 cs_len = 0;
	if (!read_uleb128(lbuf, llen, &pos, &cs_len) || cs_len > llen - pos) {
		return;
	}
	size_t cs_end = pos + (size_t)cs_len;
	size_t act_table = cs_end;

	const ut64 out_fcn = eh_map_out_addr(core, obj, fcn_start);
	const ut64 out_lsda = eh_map_out_addr(core, obj, lsda_va);

	while (pos < cs_end && rz_pvector_len(out) < EH_MAX_HANDLERS) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut64 cs_start = 0, cs_length = 0, cs_lpad = 0, cs_action = 0;
		if (!read_eh_pointer(lbuf, cs_end, &pos, cs_enc, lsda_va, lsda_va, ptr_sz, be, &cs_start) ||
			!read_eh_pointer(lbuf, cs_end, &pos, cs_enc, lsda_va, lsda_va, ptr_sz, be, &cs_length) ||
			!read_eh_pointer(lbuf, cs_end, &pos, cs_enc, lsda_va, lsda_va, ptr_sz, be, &cs_lpad) ||
			!read_uleb128(lbuf, cs_end, &pos, &cs_action)) {
			break;
		}
		if (!cs_lpad) {
			continue;
		}
		ut64 try_s = fcn_start + cs_start;
		ut64 try_e = try_s + cs_length;
		ut64 lpad = lp_start + cs_lpad;
		ut64 out_try_s = eh_map_out_addr(core, obj, try_s);
		ut64 out_try_e = (core->io->va || !obj) ? try_e : (UT64_ADD_OVFCHK(out_try_s, cs_length) ? UT64_MAX : out_try_s + cs_length);
		ut64 out_lpad = eh_map_out_addr(core, obj, lpad);

		if (cs_action == 0) {
			RzCoreEhHandler *h = RZ_NEW0(RzCoreEhHandler);
			if (!h) {
				break;
			}
			h->kind = RZ_CORE_EH_ITANIUM_LSDA;
			h->fcn_addr = out_fcn;
			h->try_start = out_try_s;
			h->try_end = out_try_e;
			h->handler_addr = out_lpad;
			h->lsda_addr = out_lsda;
			h->is_cleanup = true;
			h->catch_type = rz_str_dup("cleanup");
			if (!rz_pvector_push(out, h)) {
				rz_core_eh_handler_free(h);
			}
			continue;
		}

		// Walk action record chain
		if (cs_action - 1 >= llen - act_table) {
			continue;
		}
		size_t act_pos = act_table + (size_t)(cs_action - 1);
		for (ut32 step = 0; step < EH_MAX_ACTIONS && act_pos < llen && rz_pvector_len(out) < EH_MAX_HANDLERS; step++) {
			size_t cur = act_pos;
			st64 tt_idx = 0, next_off = 0;
			if (!read_sleb128(lbuf, llen, &cur, &tt_idx)) {
				break;
			}
			size_t next_field = cur;
			if (!read_sleb128(lbuf, llen, &cur, &next_off)) {
				break;
			}
			RzCoreEhHandler *h = RZ_NEW0(RzCoreEhHandler);
			if (!h) {
				break;
			}
			h->kind = RZ_CORE_EH_ITANIUM_LSDA;
			h->fcn_addr = out_fcn;
			h->try_start = out_try_s;
			h->try_end = out_try_e;
			h->handler_addr = out_lpad;
			h->lsda_addr = out_lsda;
			h->action_id = tt_idx;
			if (tt_idx == 0) {
				h->is_cleanup = true;
				h->catch_type = rz_str_dup("cleanup");
			} else if (tt_idx > 0) {
				bool is_catch_all = false;
				char *tname = resolve_itanium_ttype(core, obj, name_map, lbuf, llen, lsda_va, tt_base, tt_enc, tt_idx, ptr_sz, be, &is_catch_all);
				if (is_catch_all) {
					h->is_catch_all = true;
					h->catch_type = rz_str_dup("...");
				} else {
					h->catch_type = tname;
				}
			} else {
				h->catch_type = rz_str_newf("filter_%" PFMT64d, tt_idx);
			}
			if (!rz_pvector_push(out, h)) {
				rz_core_eh_handler_free(h);
			}
			if (next_off == 0) {
				break;
			}
			size_t next_pos = 0;
			if (next_off > 0) {
				if ((ut64)next_off >= llen - next_field) {
					break;
				}
				next_pos = next_field + (size_t)next_off;
			} else {
				ut64 back = (ut64)(-(next_off + 1)) + 1ULL;
				if (back > next_field - act_table) {
					break;
				}
				next_pos = next_field - (size_t)back;
			}
			if (next_pos == act_pos) {
				break;
			}
			act_pos = next_pos;
		}
	}
}

/**
 * \brief Parses a single Itanium C++ ABI LSDA record into RzCoreEhHandler entries.
 */
RZ_API void rz_core_eh_parse_itanium_lsda(RZ_NONNULL RzCore *core, RZ_NONNULL const ut8 *lbuf, size_t llen,
	ut64 lsda_va, ut64 fcn_start, ut32 ptr_sz, bool be, RZ_NONNULL RzPVector /*<RzCoreEhHandler *>*/ *out) {
	rz_return_if_fail(core && core->io && lbuf && out && (ptr_sz == 4 || ptr_sz == 8));
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	HtUP *name_map = eh_build_name_map(core, obj);
	parse_itanium_lsda_internal(core, obj, name_map, lbuf, llen, lsda_va, fcn_start, ptr_sz, be, out);
	ht_up_free(name_map);
}

static void parse_itanium_eh_frame(RzCore *core, RzBinObject *obj, HtUP *name_map,
	const RzBinSection *eh_sec, const RzBinSection *lsda_sec,
	ut32 ptr_sz, bool be, RzPVector /*<RzCoreEhHandler *>*/ *out) {
	if (!eh_sec || !lsda_sec || !eh_sec->size || !lsda_sec->size ||
		eh_sec->size > EH_MAX_SECTION_BYTES || lsda_sec->size > EH_MAX_SECTION_BYTES) {
		return;
	}
	const bool va = core->io->va;
	const ut64 eh_va = rz_bin_object_addr_with_base(obj, eh_sec->vaddr);
	const ut64 lsda_sec_va = rz_bin_object_addr_with_base(obj, lsda_sec->vaddr);
	const ut64 eh_io = va ? eh_va : eh_sec->paddr;
	const ut64 lsda_io = va ? lsda_sec_va : lsda_sec->paddr;
	if (eh_io == UT64_MAX || lsda_io == UT64_MAX) {
		return;
	}
	ut8 *eh = calloc(1, (size_t)eh_sec->size);
	ut8 *lsda_buf = calloc(1, (size_t)lsda_sec->size);
	HtUP *cies = ht_up_new(NULL, free);
	if (!eh || !lsda_buf || !cies) {
		free(eh);
		free(lsda_buf);
		ht_up_free(cies);
		return;
	}
	int eh_nr = rz_io_nread_at(core->io, eh_io, eh, (size_t)eh_sec->size);
	int lsda_nr = rz_io_nread_at(core->io, lsda_io, lsda_buf, (size_t)lsda_sec->size);
	if (eh_nr < 8 || lsda_nr < 4) {
		free(eh);
		free(lsda_buf);
		ht_up_free(cies);
		return;
	}

	size_t pos = 0;
	while (pos + 4 <= (size_t)eh_nr) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut64 length = rz_read_ble32(eh + pos, be);
		if (length == 0) {
			break;
		}
		size_t rec_start = pos + 4;
		if (length == UT32_MAX) {
			if (rec_start + 8 > (size_t)eh_nr) {
				break;
			}
			length = rz_read_ble64(eh + rec_start, be);
			rec_start += 8;
		}
		if (length > (size_t)eh_nr - rec_start || length < 4) {
			break;
		}
		size_t rec_end = rec_start + (size_t)length;
		ut32 cie_id = rz_read_ble32(eh + rec_start, be);

		if (cie_id == 0) {
			size_t cpos = rec_start + 4;
			if (cpos < rec_end) {
				ut8 ver = eh[cpos++];
				size_t aug_start = cpos;
				while (cpos < rec_end && eh[cpos] != 0) {
					cpos++;
				}
				if (cpos < rec_end) {
					size_t aug_len = cpos - aug_start;
					cpos++; // skip NUL
					if (ver >= 4 && cpos + 2 <= rec_end) {
						cpos += 2; // address_size, segment_selector_size
					}
					ut64 dummy_u = 0;
					st64 dummy_s = 0;
					bool ok = read_uleb128(eh, rec_end, &cpos, &dummy_u) &&
						read_sleb128(eh, rec_end, &cpos, &dummy_s);
					if (ok) {
						if (ver == 1) {
							ok = cpos < rec_end;
							if (ok) {
								cpos++;
							}
						} else {
							ok = read_uleb128(eh, rec_end, &cpos, &dummy_u);
						}
					}
					ItaniumCie *cie = ok ? RZ_NEW0(ItaniumCie) : NULL;
					if (cie) {
						cie->cie_offset = pos;
						cie->fde_enc = DW_EH_PE_absptr;
						cie->lsda_enc = DW_EH_PE_omit;
						size_t copy_n = RZ_MIN(aug_len, sizeof(cie->aug) - 1);
						memcpy(cie->aug, eh + aug_start, copy_n);
						if (cie->aug[0] == 'z' && read_uleb128(eh, rec_end, &cpos, &dummy_u)) {
							for (size_t i = 1; cie->aug[i] && cpos < rec_end; i++) {
								if (cie->aug[i] == 'R') {
									cie->fde_enc = eh[cpos++];
								} else if (cie->aug[i] == 'L') {
									cie->lsda_enc = eh[cpos++];
								} else if (cie->aug[i] == 'P') {
									ut8 penc = eh[cpos++];
									ut64 pval = 0;
									if (!read_eh_pointer(eh, rec_end, &cpos, penc, eh_va, eh_va, ptr_sz, be, &pval)) {
										break;
									}
								}
							}
						}
						if (!ht_up_update(cies, pos, cie)) {
							free(cie);
						}
					}
				}
			}
		} else if (cie_id <= rec_start) {
			ut64 cie_pos = rec_start - cie_id;
			const ItaniumCie *cie = ht_up_find(cies, cie_pos, NULL);
			if (cie && cie->lsda_enc != DW_EH_PE_omit) {
				size_t fpos = rec_start + 4;
				ut64 fn_start = 0, fn_len = 0;
				if (read_eh_pointer(eh, rec_end, &fpos, cie->fde_enc, eh_va, eh_va, ptr_sz, be, &fn_start) &&
					read_eh_pointer(eh, rec_end, &fpos, cie->fde_enc & 0x0fU, eh_va, eh_va, ptr_sz, be, &fn_len)) {
					ut64 alen = 0;
					ut64 lsda_va = 0;
					if (cie->aug[0] == 'z' && read_uleb128(eh, rec_end, &fpos, &alen) && alen > 0 &&
						read_eh_pointer(eh, rec_end, &fpos, cie->lsda_enc, eh_va, eh_va, ptr_sz, be, &lsda_va) &&
						lsda_va >= lsda_sec_va && (lsda_va - lsda_sec_va) < (ut64)lsda_nr) {
						size_t loff = (size_t)(lsda_va - lsda_sec_va);
						parse_itanium_lsda_internal(core, obj, name_map, lsda_buf + loff, (size_t)lsda_nr - loff, lsda_va, fn_start, ptr_sz, be, out);
					}
				}
			}
		}

		pos = rec_end;
	}

	ht_up_free(cies);
	free(lsda_buf);
	free(eh);
}

static char *read_msvc_type_descriptor_name(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 td_va, ut32 ptr_sz) {
	if (!td_va || UT64_ADD_OVFCHK(td_va, (ut64)ptr_sz * 2)) {
		return NULL;
	}
	ut64 name_va = td_va + (ut64)ptr_sz * 2;
	char buf[256] = { 0 };
	int nr = eh_nread_va(core, obj, name_va, (ut8 *)buf, sizeof(buf) - 1);
	if (nr <= 0 || !buf[0]) {
		return NULL;
	}
	buf[nr] = '\0';
	for (size_t i = 0; buf[i]; i++) {
		if (!IS_PRINTABLE(buf[i])) {
			return NULL;
		}
	}
	return rz_str_dup(buf);
}

static bool read_fh4_uint(const ut8 *buf, size_t len, size_t *pos, ut32 *out) {
	if (*pos >= len) {
		return false;
	}
	ut8 b0 = buf[*pos];
	if ((b0 & 1U) == 0) {
		*out = b0 >> 1;
		*pos += 1;
		return true;
	}
	if ((b0 & 3U) == 1) {
		if (*pos + 2 > len) {
			return false;
		}
		*out = rz_read_le16(buf + *pos) >> 2;
		*pos += 2;
		return true;
	}
	if ((b0 & 7U) == 3) {
		if (*pos + 3 > len) {
			return false;
		}
		ut32 v = (ut32)buf[*pos] | ((ut32)buf[*pos + 1] << 8) | ((ut32)buf[*pos + 2] << 16);
		*out = v >> 3;
		*pos += 3;
		return true;
	}
	if ((b0 & 0x0fU) == 7) {
		if (*pos + 4 > len) {
			return false;
		}
		*out = rz_read_le32(buf + *pos) >> 4;
		*pos += 4;
		return true;
	}
	if ((b0 & 0x0fU) == 0x0fU) {
		if (*pos + 5 > len) {
			return false;
		}
		*out = rz_read_le32(buf + *pos + 1);
		*pos += 5;
		return true;
	}
	return false;
}

static RZ_OWN ut8 *eh_read_fh4_table(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 table_va,
	ut32 max_entries, ut32 max_entry_bytes, RZ_OUT ut32 *count_out, RZ_OUT size_t *len_out, RZ_OUT size_t *pos_out) {
	ut8 hdr[5] = { 0 };
	int hnr = eh_nread_va(core, obj, table_va, hdr, sizeof(hdr));
	if (hnr < 1) {
		return NULL;
	}
	size_t hdr_pos = 0;
	ut32 count = 0;
	if (!read_fh4_uint(hdr, (size_t)hnr, &hdr_pos, &count) || count == 0 || count > max_entries) {
		return NULL;
	}
	size_t want = hdr_pos + (size_t)count * (size_t)max_entry_bytes;
	if (want > EH_FH4_MAX_TABLE_BYTES) {
		want = EH_FH4_MAX_TABLE_BYTES;
	}
	ut8 *buf = calloc(1, want);
	if (!buf) {
		return NULL;
	}
	int nr = eh_nread_va(core, obj, table_va, buf, want);
	if (nr < (int)hdr_pos) {
		free(buf);
		return NULL;
	}
	*count_out = count;
	*len_out = RZ_MIN((size_t)nr, want);
	*pos_out = hdr_pos;
	return buf;
}

/**
 * \brief Parses an MSVC x64 `__CxxFrameHandler4` (FH4) compressed FuncInfo record into RzCoreEhHandler entries.
 */
RZ_API void rz_core_eh_parse_msvc_fh4(RZ_NONNULL RzCore *core, ut64 img_base, ut64 fcn_begin, ut64 fcn_end,
	ut64 fi_va, RZ_NONNULL RzPVector /*<RzCoreEhHandler *>*/ *out) {
	rz_return_if_fail(core && core->io && out);
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	ut8 fbuf[64] = { 0 };
	int nr = eh_nread_va(core, obj, fi_va, fbuf, sizeof(fbuf));
	if (nr < 4) {
		return;
	}
	size_t pos = 0;
	ut8 bflags = fbuf[pos++];
	if (!(bflags & 0x10U)) { // TryBlockMap bit (bit 4)
		return;
	}
	ut32 dummy = 0;
	if ((bflags & 0x04U) && !read_fh4_uint(fbuf, (size_t)nr, &pos, &dummy)) { // BBT
		return;
	}
	if ((bflags & 0x08U) && pos + 4 <= (size_t)nr) { // UnwindMap RVA
		pos += 4;
	}
	if (pos + 4 > (size_t)nr) {
		return;
	}
	ut32 try_map_rva = rz_read_le32(fbuf + pos);
	if (!try_map_rva || UT64_ADD_OVFCHK(img_base, (ut64)try_map_rva)) {
		return;
	}
	ut32 n_try = 0;
	size_t tlen = 0;
	size_t tpos = 0;
	ut8 *tbuf = eh_read_fh4_table(core, obj, img_base + try_map_rva, EH_MAX_TRY_BLOCKS,
		EH_FH4_MAX_TRY_ENTRY_BYTES, &n_try, &tlen, &tpos);
	if (!tbuf) {
		return;
	}
	const ut64 out_fcn = eh_map_out_addr(core, obj, fcn_begin);
	const ut64 out_fcn_end = (core->io->va || !obj) ? fcn_end
							: ((fcn_end >= fcn_begin && !UT64_ADD_OVFCHK(out_fcn, fcn_end - fcn_begin)) ? out_fcn + (fcn_end - fcn_begin) : fcn_end);
	const ut64 out_lsda = eh_map_out_addr(core, obj, fi_va);

	for (ut32 t = 0; t < n_try && rz_pvector_len(out) < EH_MAX_HANDLERS; t++) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut32 tlow = 0, thigh = 0, chigh = 0;
		if (!read_fh4_uint(tbuf, tlen, &tpos, &tlow) ||
			!read_fh4_uint(tbuf, tlen, &tpos, &thigh) ||
			!read_fh4_uint(tbuf, tlen, &tpos, &chigh) ||
			tpos + 4 > tlen) {
			break;
		}
		ut32 hand_rva = rz_read_le32(tbuf + tpos);
		tpos += 4;
		if (!hand_rva || UT64_ADD_OVFCHK(img_base, (ut64)hand_rva)) {
			continue;
		}
		ut32 n_catches = 0;
		size_t hlen = 0;
		size_t hpos = 0;
		ut8 *hbuf = eh_read_fh4_table(core, obj, img_base + hand_rva, EH_MAX_CATCHES,
			EH_FH4_MAX_HANDLER_ENTRY_BYTES, &n_catches, &hlen, &hpos);
		if (!hbuf) {
			continue;
		}
		for (ut32 c = 0; c < n_catches && hpos < hlen && rz_pvector_len(out) < EH_MAX_HANDLERS; c++) {
			ut8 hflags = hbuf[hpos++];
			ut32 adorn = 0, disp_type = 0, disp_obj = 0, disp_handler = 0;
			if ((hflags & 0x01U) && !read_fh4_uint(hbuf, hlen, &hpos, &adorn)) {
				break;
			}
			if (hflags & 0x02U) {
				if (hpos + 4 > hlen) {
					break;
				}
				disp_type = rz_read_le32(hbuf + hpos);
				hpos += 4;
			}
			if ((hflags & 0x04U) && !read_fh4_uint(hbuf, hlen, &hpos, &disp_obj)) {
				break;
			}
			if (hpos + 4 > hlen) {
				break;
			}
			disp_handler = rz_read_le32(hbuf + hpos);
			hpos += 4;
			// Skip optional contAddress entries (bits 4..5)
			ut8 cont_kind = (hflags >> 4) & 3U;
			if (cont_kind == 1 || cont_kind == 2) {
				ut32 cnt = cont_kind;
				bool cont_ok = true;
				for (ut32 k = 0; k < cnt && hpos < hlen; k++) {
					if (hflags & 0x08U) {
						if (hpos + 4 > hlen) {
							cont_ok = false;
							break;
						}
						hpos += 4;
					} else if (!read_fh4_uint(hbuf, hlen, &hpos, &dummy)) {
						cont_ok = false;
						break;
					}
				}
				if (!cont_ok) {
					break;
				}
			}
			if (!disp_handler || UT64_ADD_OVFCHK(img_base, (ut64)disp_handler)) {
				continue;
			}
			RzCoreEhHandler *h = RZ_NEW0(RzCoreEhHandler);
			if (!h) {
				break;
			}
			h->kind = RZ_CORE_EH_MSVC_FH4;
			h->fcn_addr = out_fcn;
			h->try_start = out_fcn;
			h->try_end = out_fcn_end;
			h->handler_addr = eh_map_out_addr(core, obj, img_base + disp_handler);
			h->lsda_addr = out_lsda;
			h->action_id = adorn;
			if (disp_type && !UT64_ADD_OVFCHK(img_base, (ut64)disp_type)) {
				h->catch_type = read_msvc_type_descriptor_name(core, obj, img_base + disp_type, 8);
			} else if (!disp_type) {
				h->is_catch_all = true;
				h->catch_type = rz_str_dup("...");
			}
			if (!rz_pvector_push(out, h)) {
				rz_core_eh_handler_free(h);
			}
		}
		free(hbuf);
	}
	free(tbuf);
}

static void resolve_msvc_try_range(RzCore *core, RZ_NULLABLE RzBinObject *obj, ut64 img_base, ut32 n_ip, ut32 p_ip_rva,
	st32 try_low, st32 try_high, ut64 fcn_begin, ut64 fcn_end, ut64 *try_s_out, ut64 *try_e_out) {
	*try_s_out = fcn_begin;
	*try_e_out = fcn_end;
	if (!n_ip || !p_ip_rva || n_ip > EH_MAX_IP_MAP || UT64_ADD_OVFCHK(img_base, (ut64)p_ip_rva)) {
		return;
	}
	size_t sz = (size_t)n_ip * 8;
	ut8 *ibuf = calloc(1, sz);
	if (!ibuf) {
		return;
	}
	int nr = eh_nread_va(core, obj, img_base + p_ip_rva, ibuf, sz);
	ut32 actual = nr > 0 ? (ut32)nr / 8 : 0;
	bool found = false;
	ut64 lo = UT64_MAX;
	ut64 hi = 0;
	for (ut32 i = 0; i < actual; i++) {
		ut32 ip_rva = rz_read_le32(ibuf + i * 8);
		st32 state = (st32)rz_read_le32(ibuf + i * 8 + 4);
		if (state >= try_low && state <= try_high) {
			ut64 ip = img_base + ip_rva;
			ut64 next_ip = (i + 1 < actual) ? (img_base + rz_read_le32(ibuf + (i + 1) * 8)) : fcn_end;
			if (ip < lo) {
				lo = ip;
			}
			if (next_ip > hi) {
				hi = next_ip;
			}
			found = true;
		}
	}
	free(ibuf);
	if (found && lo < hi) {
		*try_s_out = lo;
		*try_e_out = hi;
	}
}

static void parse_msvc_pdata(RzCore *core, RzBinObject *obj, HtUP *name_map,
	const RzBinSection *pdata_sec, ut64 img_base, RzPVector /*<RzCoreEhHandler *>*/ *out) {
	if (!pdata_sec || !pdata_sec->size || pdata_sec->size > EH_MAX_SECTION_BYTES) {
		return;
	}
	const bool va = core->io->va;
	const ut64 pdata_va = rz_bin_object_addr_with_base(obj, pdata_sec->vaddr);
	const ut64 pdata_io = va ? pdata_va : pdata_sec->paddr;
	if (pdata_io == UT64_MAX) {
		return;
	}
	ut8 *pbuf = calloc(1, (size_t)pdata_sec->size);
	HtUP *seen_fi = ht_up_new(NULL, NULL);
	if (!pbuf || !seen_fi) {
		free(pbuf);
		ht_up_free(seen_fi);
		return;
	}
	int nr = rz_io_nread_at(core->io, pdata_io, pbuf, (size_t)pdata_sec->size);
	if (nr < 12) {
		free(pbuf);
		ht_up_free(seen_fi);
		return;
	}

	for (int off = 0; off + 12 <= nr && rz_pvector_len(out) < EH_MAX_HANDLERS; off += 12) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		ut32 begin_rva = rz_read_le32(pbuf + off);
		ut32 end_rva = rz_read_le32(pbuf + off + 4);
		ut32 uinfo_rva = rz_read_le32(pbuf + off + 8);
		if (!begin_rva || end_rva <= begin_rva || !uinfo_rva || (uinfo_rva & 1U)) {
			continue;
		}
		if (UT64_ADD_OVFCHK(img_base, (ut64)uinfo_rva)) {
			continue;
		}
		ut8 uhead[4] = { 0 };
		if (eh_nread_va(core, obj, img_base + uinfo_rva, uhead, 4) != 4) {
			continue;
		}
		ut8 flags = uhead[0] >> 3;
		if (!(flags & 3U)) { // UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER
			continue;
		}
		ut32 cnt_codes = uhead[2];
		ut32 aligned = (cnt_codes + 1U) & ~1U;
		ut64 hdata_off = (ut64)uinfo_rva + 4 + (ut64)aligned * 2;
		if (UT64_ADD_OVFCHK(img_base, hdata_off)) {
			continue;
		}
		ut64 hdata_va = img_base + hdata_off;
		ut8 hwords[12] = { 0 };
		int hnr = eh_nread_va(core, obj, hdata_va, hwords, sizeof(hwords));
		if (hnr < 8) {
			continue;
		}
		ut32 handler_rva = rz_read_le32(hwords);
		ut32 cand_rvas[2] = { rz_read_le32(hwords + 4), hnr >= 12 ? rz_read_le32(hwords + 8) : 0 };
		ut64 fcn_begin = img_base + begin_rva;
		ut64 fcn_end = img_base + end_rva;
		ut64 out_fcn = eh_map_out_addr(core, obj, fcn_begin);
		ut64 out_fcn_end = va ? fcn_end : (UT64_ADD_OVFCHK(out_fcn, fcn_end - fcn_begin) ? UT64_MAX : out_fcn + (fcn_end - fcn_begin));

		bool matched_fh3 = false;
		for (size_t ci = 0; ci < 2; ci++) {
			ut32 fi_rva = cand_rvas[ci];
			if (!fi_rva || UT64_ADD_OVFCHK(img_base, (ut64)fi_rva)) {
				continue;
			}
			ut8 fbuf[40] = { 0 };
			if (eh_nread_va(core, obj, img_base + fi_rva, fbuf, 36) != 36) {
				continue;
			}
			ut32 magic = rz_read_le32(fbuf) & MSVC_EH3_MAGIC_MASK;
			if (magic < MSVC_EH3_MAGIC_MIN || magic > MSVC_EH3_MAGIC_MAX) {
				continue;
			}
			matched_fh3 = true;
			bool already = false;
			ht_up_find(seen_fi, fi_rva, &already);
			if (already) {
				break;
			}
			ht_up_insert(seen_fi, fi_rva, (void *)1);

			st32 max_state = (st32)rz_read_le32(fbuf + 4);
			ut32 p_unwind = rz_read_le32(fbuf + 8);
			st32 n_try = (st32)rz_read_le32(fbuf + 12);
			ut32 p_try = rz_read_le32(fbuf + 16);
			ut32 n_ip = rz_read_le32(fbuf + 20);
			ut32 p_ip = rz_read_le32(fbuf + 24);
			ut64 fi_va = img_base + fi_rva;
			ut64 out_lsda = eh_map_out_addr(core, obj, fi_va);

			if (n_try > 0 && n_try <= (st32)EH_MAX_TRY_BLOCKS && p_try) {
				for (st32 t = 0; t < n_try && rz_pvector_len(out) < EH_MAX_HANDLERS; t++) {
					ut64 try_ent_off = (ut64)p_try + (ut64)t * 20;
					if (UT64_ADD_OVFCHK(img_base, try_ent_off)) {
						break;
					}
					ut8 tbuf[20] = { 0 };
					if (eh_nread_va(core, obj, img_base + try_ent_off, tbuf, 20) != 20) {
						break;
					}
					st32 tlow = (st32)rz_read_le32(tbuf);
					st32 thigh = (st32)rz_read_le32(tbuf + 4);
					st32 n_catches = (st32)rz_read_le32(tbuf + 12);
					ut32 p_hand = rz_read_le32(tbuf + 16);
					if (n_catches <= 0 || n_catches > (st32)EH_MAX_CATCHES || !p_hand) {
						continue;
					}
					ut64 try_s = fcn_begin, try_e = fcn_end;
					resolve_msvc_try_range(core, obj, img_base, n_ip, p_ip, tlow, thigh, fcn_begin, fcn_end, &try_s, &try_e);
					ut64 out_try_s = eh_map_out_addr(core, obj, try_s);
					ut64 out_try_e = va ? try_e : ((try_e >= try_s && !UT64_ADD_OVFCHK(out_try_s, try_e - try_s)) ? out_try_s + (try_e - try_s) : try_e);
					for (st32 c = 0; c < n_catches && rz_pvector_len(out) < EH_MAX_HANDLERS; c++) {
						ut64 hand_ent_off = (ut64)p_hand + (ut64)c * 20;
						if (UT64_ADD_OVFCHK(img_base, hand_ent_off)) {
							break;
						}
						ut8 cbuf[20] = { 0 };
						if (eh_nread_va(core, obj, img_base + hand_ent_off, cbuf, 20) != 20) {
							break;
						}
						ut32 adorn = rz_read_le32(cbuf);
						ut32 ptype = rz_read_le32(cbuf + 4);
						ut32 disp_handler = rz_read_le32(cbuf + 12);
						if (!disp_handler || UT64_ADD_OVFCHK(img_base, (ut64)disp_handler)) {
							continue;
						}
						RzCoreEhHandler *h = RZ_NEW0(RzCoreEhHandler);
						if (!h) {
							break;
						}
						h->kind = RZ_CORE_EH_MSVC_FH3;
						h->fcn_addr = out_fcn;
						h->try_start = out_try_s;
						h->try_end = out_try_e;
						h->handler_addr = eh_map_out_addr(core, obj, img_base + disp_handler);
						h->lsda_addr = out_lsda;
						h->action_id = adorn;
						if (ptype && !UT64_ADD_OVFCHK(img_base, (ut64)ptype)) {
							h->catch_type = read_msvc_type_descriptor_name(core, obj, img_base + ptype, 8);
						} else if (!ptype) {
							h->is_catch_all = true;
							h->catch_type = rz_str_dup("...");
						}
						if (!rz_pvector_push(out, h)) {
							rz_core_eh_handler_free(h);
						}
					}
				}
			} else if (max_state > 0 && max_state <= (st32)EH_MAX_TRY_BLOCKS && p_unwind) {
				// Record unwind cleanup funclets when no catch blocks exist
				for (st32 s = 0; s < max_state && rz_pvector_len(out) < EH_MAX_HANDLERS; s++) {
					ut64 unw_off = (ut64)p_unwind + (ut64)s * 8;
					if (UT64_ADD_OVFCHK(img_base, unw_off)) {
						break;
					}
					ut8 uent[8] = { 0 };
					if (eh_nread_va(core, obj, img_base + unw_off, uent, 8) != 8) {
						break;
					}
					ut32 action_rva = rz_read_le32(uent + 4);
					if (!action_rva || UT64_ADD_OVFCHK(img_base, (ut64)action_rva)) {
						continue;
					}
					RzCoreEhHandler *h = RZ_NEW0(RzCoreEhHandler);
					if (!h) {
						break;
					}
					h->kind = RZ_CORE_EH_MSVC_FH3;
					h->fcn_addr = out_fcn;
					h->try_start = out_fcn;
					h->try_end = out_fcn_end;
					h->handler_addr = eh_map_out_addr(core, obj, img_base + action_rva);
					h->lsda_addr = out_lsda;
					h->is_cleanup = true;
					h->catch_type = rz_str_dup("cleanup");
					if (!rz_pvector_push(out, h)) {
						rz_core_eh_handler_free(h);
					}
				}
			}
			break;
		}

		if (!matched_fh3 && handler_rva && cand_rvas[0] &&
			!UT64_ADD_OVFCHK(img_base, (ut64)handler_rva) &&
			!UT64_ADD_OVFCHK(img_base, (ut64)cand_rvas[0])) {
			char *hname = resolve_name_at(core, obj, name_map, img_base + handler_rva);
			if (hname && strstr(hname, "CxxFrameHandler4")) {
				bool already = false;
				ht_up_find(seen_fi, cand_rvas[0], &already);
				if (!already) {
					ht_up_insert(seen_fi, cand_rvas[0], (void *)1);
					rz_core_eh_parse_msvc_fh4(core, img_base, fcn_begin, fcn_end, img_base + cand_rvas[0], out);
				}
			}
			free(hname);
		}
	}

	ht_up_free(seen_fi);
	free(pbuf);
}

/**
 * \brief Parses C++ exception handling tables (Itanium `.eh_frame`/`.gcc_except_table` LSDA and PE32+ MSVC `.pdata`/`FuncInfo`).
 * \param core RzCore instance
 * \return Owned RzPVector of RzCoreEhHandler entries (empty if none found)
 */
RZ_API RZ_OWN RzPVector /*<RzCoreEhHandler *>*/ *rz_core_analysis_parse_eh_lsda(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core && core->io, NULL);
	RzPVector *handlers = rz_pvector_new((RzPVectorFree)rz_core_eh_handler_free);
	if (!handlers) {
		return NULL;
	}
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	const RzPVector *secs = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	if (!secs || rz_pvector_empty(secs)) {
		return handlers;
	}

	const RzBinSection *eh_frame = NULL;
	const RzBinSection *gcc_except = NULL;
	const RzBinSection *pdata = NULL;
	void **it;
	rz_pvector_foreach (secs, it) {
		const RzBinSection *sec = *it;
		if (!sec || !sec->name || sec->is_segment) {
			continue;
		}
		if (RZ_STR_EQ(sec->name, ".eh_frame") || strstr(sec->name, "__eh_frame")) {
			eh_frame = sec;
		} else if (RZ_STR_EQ(sec->name, ".gcc_except_table") || strstr(sec->name, "__gcc_except_tab")) {
			gcc_except = sec;
		} else if (RZ_STR_EQ(sec->name, ".pdata")) {
			pdata = sec;
		}
	}

	HtUP *name_map = eh_build_name_map(core, obj);
	ut32 ptr_sz = rz_analysis_get_bits(core->analysis) == 32 ? 4 : 8;
	bool be = rz_asm_is_big_endian_set(core->rasm);
	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (eh_frame && gcc_except && !rz_interrupt_is_breaked(core->intr)) {
		parse_itanium_eh_frame(core, obj, name_map, eh_frame, gcc_except, ptr_sz, be, handlers);
	}
	const RzBinInfo *info = rz_bin_object_get_info(obj);
	if (pdata && info && RZ_STR_EQ(info->rclass, "pe") && RZ_STR_EQ(info->arch, "x86") && info->bits == 64 &&
		!rz_interrupt_is_breaked(core->intr)) {
		ut64 baddr = rz_bin_get_baddr(core->bin);
		if (baddr != UT64_MAX) {
			parse_msvc_pdata(core, obj, name_map, pdata, baddr, handlers);
		}
	}
	rz_interrupt_break_pop(core->intr);
	ht_up_free(name_map);

	return handlers;
}

/**
 * \brief Recovers and annotates C++ EH/LSDA try/catch and cleanup landing pads (`aaE`/`aaEj`).
 * \param core RzCore instance
 * \param state Optional command output state (standard or JSON)
 * \return true on success
 */
RZ_API bool rz_core_analysis_recover_eh_lsda(RZ_NONNULL RzCore *core, RZ_NULLABLE RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->analysis, false);

	RzPVector *handlers = rz_core_analysis_parse_eh_lsda(core);
	if (!handlers) {
		return false;
	}

	size_t idx = 0;
	void **it;
	rz_interrupt_break_push(core->intr, NULL, NULL);
	rz_pvector_foreach (handlers, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzCoreEhHandler *h = *it;
		if (!h || !h->handler_addr) {
			continue;
		}
		if (h->try_start) {
			rz_analysis_xrefs_set(core->analysis, h->try_start, h->handler_addr, RZ_ANALYSIS_XREF_TYPE_CODE);
		}
		const char *ctype = RZ_STR_ISNOTEMPTY(h->catch_type) ? h->catch_type : (h->is_catch_all ? "..." : "unknown");
		char *cmt = h->is_cleanup
			? rz_str_dup("EH cleanup")
			: rz_str_newf("EH catch(%s)", ctype);
		if (cmt) {
			rz_core_meta_comment_add(core, cmt, h->handler_addr);
			free(cmt);
		}
		if (core->flags) {
			char fname[64];
			rz_strf(fname, h->is_cleanup ? "eh.cleanup.%" PFMTSZu : "eh.catch.%" PFMTSZu, idx);
			rz_flag_set(core->flags, fname, h->handler_addr, 1);
		}
		idx++;
	}
	rz_interrupt_break_pop(core->intr);

	if (state && state->mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = state->d.pj;
		pj_a(pj);
		rz_pvector_foreach (handlers, it) {
			const RzCoreEhHandler *h = *it;
			pj_o(pj);
			pj_ks(pj, "kind", eh_kind_to_str(h->kind));
			pj_kn(pj, "fcn_addr", h->fcn_addr);
			pj_kn(pj, "try_start", h->try_start);
			pj_kn(pj, "try_end", h->try_end);
			pj_kn(pj, "handler_addr", h->handler_addr);
			pj_kn(pj, "lsda_addr", h->lsda_addr);
			pj_kN(pj, "action_id", h->action_id);
			pj_kb(pj, "is_cleanup", h->is_cleanup);
			pj_kb(pj, "is_catch_all", h->is_catch_all);
			pj_ks(pj, "catch_type", RZ_STR_ISNOTEMPTY(h->catch_type) ? h->catch_type : "");
			pj_end(pj);
		}
		pj_end(pj);
	} else if (!state || state->mode == RZ_OUTPUT_MODE_STANDARD) {
		rz_pvector_foreach (handlers, it) {
			const RzCoreEhHandler *h = *it;
			const char *ctype = RZ_STR_ISNOTEMPTY(h->catch_type)
				? h->catch_type
				: (h->is_cleanup ? "cleanup" : (h->is_catch_all ? "..." : "unknown"));
			rz_cons_printf(core->cons, "0x%" PFMT64x " [%s] try=0x%" PFMT64x "..0x%" PFMT64x " -> handler=0x%" PFMT64x " (%s)\n",
				h->fcn_addr, eh_kind_to_str(h->kind), h->try_start, h->try_end, h->handler_addr, ctype);
		}
	}

	rz_pvector_free(handlers);
	return true;
}
