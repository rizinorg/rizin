// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <ctype.h>
#include <rz_core.h>
#include <rz_util/rz_set.h>
#include <rz_util/rz_uleb128.h>
#include "core_private.h"

#define GO_RTTI_VER_1_2  12
#define GO_RTTI_VER_1_16 116
#define GO_RTTI_VER_1_18 118
#define GO_RTTI_VER_1_20 120

#define GO_RTTI_MAX_TYPES         65536U
#define GO_RTTI_MAX_ITABS         32768U
#define GO_RTTI_MAX_STRUCT_FIELDS 512U
#define GO_RTTI_MAX_METHODS       4096U
#define GO_RTTI_MAX_ARRAY_LEN     65536U
#define GO_RTTI_MAX_EMBED_SIZE    65536U
#define GO_RTTI_MAX_NAME_LEN      256U
#define GO_RTTI_MAX_TYPE_DEPTH    4U
#define GO_RTTI_MAX_SCAN_SECTION  (16U * 1024U * 1024U)
#define GO_RTTI_MAX_SCAN_TOTAL    (32U * 1024U * 1024U)
#define GO_RTTI_SCAN_CHUNK        65536U
#define GO_RTTI_MD_WORDS          52U

#define GO_KIND_MASK           0x1fU
#define GO_KIND_BOOL           1U
#define GO_KIND_INT            2U
#define GO_KIND_INT8           3U
#define GO_KIND_INT16          4U
#define GO_KIND_INT32          5U
#define GO_KIND_INT64          6U
#define GO_KIND_UINT           7U
#define GO_KIND_UINT8          8U
#define GO_KIND_UINT16         9U
#define GO_KIND_UINT32         10U
#define GO_KIND_UINT64         11U
#define GO_KIND_UINTPTR        12U
#define GO_KIND_FLOAT32        13U
#define GO_KIND_FLOAT64        14U
#define GO_KIND_COMPLEX64      15U
#define GO_KIND_COMPLEX128     16U
#define GO_KIND_ARRAY          17U
#define GO_KIND_CHAN           18U
#define GO_KIND_FUNC           19U
#define GO_KIND_INTERFACE      20U
#define GO_KIND_MAP            21U
#define GO_KIND_POINTER        22U
#define GO_KIND_SLICE          23U
#define GO_KIND_STRING         24U
#define GO_KIND_STRUCT         25U
#define GO_KIND_UNSAFE_POINTER 26U

#define GO_TFLAG_UNCOMMON   0x01U
#define GO_TFLAG_EXTRA_STAR 0x02U
#define GO_TFLAG_NAMED      0x04U

#define GO_UNCOMMON_SIZE 16U
#define GO_METHOD_SIZE   16U
#define GO_IMETHOD_SIZE  8U

typedef struct go_rtti_moduledata_t {
	ut64 types; ///< Raw file VA of runtime.types
	ut64 etypes; ///< Raw file VA of runtime.etypes
	ut64 text_raw; ///< Raw file VA of runtime.text (0 if absent)
	ut64 etext_raw; ///< Raw file VA of runtime.etext (0 if absent)
	bool is_seq; ///< True for Go 1.27+ sequential descriptors/itabs
	bool is_go118_layout; ///< True when Go 1.18-1.19 moduledata layout matched
	bool has_epclntab; ///< True for Go 1.25-1.26 moduledata layout
	ut64 typedesclen; ///< Go 1.27+: length of sequential type descriptor block
	ut64 itaboffset; ///< Go 1.27+: offset from types to sequential itabs
	ut64 itabsize; ///< Go 1.27+: byte size of sequential itab block
	ut64 typelinks_ptr; ///< Go < 1.27: raw file VA of []int32 typelinks
	ut64 typelinks_len; ///< Go < 1.27: count of typelinks entries
	ut64 itablinks_ptr; ///< Go < 1.27: raw file VA of []*itab itablinks
	ut64 itablinks_len; ///< Go < 1.27: count of itablinks entries
} GoRttiModuleData;

typedef struct go_rtti_type_hdr_t {
	ut64 size;
	ut8 tflag;
	ut8 kind;
	st32 str_off;
} GoRttiTypeHdr;

typedef struct go_rtti_ctx_t {
	RzCore *core;
	RzBinObject *obj;
	ut64 baddr_shift;
	ut64 pclntab_raw;
	ut64 funcnametab_raw;
	ut64 functab_raw;
	ut64 text_start_raw;
	ut64 text_size;
	ut64 map_type_size;
	ut32 nfunctab;
	ut32 ptrsize;
	ut16 version;
	bool big_endian;
	bool varint_names;
	bool field_offset_shifted;
	GoRttiModuleData md;
	const RzSetU *visited_types;
	ut32 n_types_flagged;
	ut32 n_structs_saved;
	ut32 n_itabs_flagged;
	ut32 n_classes_created;
	ut32 n_methods_saved;
	ut32 n_vtables_saved;
	ut32 n_xrefs_saved;
} GoRttiCtx;

static inline ut64 go_align_up(ut64 val, ut64 align) {
	if (align <= 1 || (val % align) == 0) {
		return val;
	}
	ut64 pad = align - (val % align);
	if (UT64_ADD_OVFCHK(val, pad)) {
		return UT64_MAX;
	}
	return val + pad;
}

static inline ut64 go_rtti_read_word_buf(const GoRttiCtx *ctx, const ut8 *buf) {
	return ctx->ptrsize == 4
		? (ut64)rz_read_ble32(buf, ctx->big_endian)
		: rz_read_ble64(buf, ctx->big_endian);
}

static inline bool go_rtti_to_io(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT ut64 *out_io) {
	if (!raw_va || raw_va == UT64_MAX) {
		return false;
	}
	ut64 mapped = raw_va + ctx->baddr_shift;
	if (!rz_io_is_valid_offset(ctx->core->io, mapped, 0)) {
		return false;
	}
	*out_io = mapped;
	return true;
}

static bool go_rtti_read_exact(const GoRttiCtx *ctx, ut64 io_va, RZ_OUT ut8 *buf, size_t len) {
	if (!len || len > (size_t)INT_MAX) {
		return false;
	}
	st64 nread = rz_io_nread_at(ctx->core->io, io_va, buf, (int)len);
	return nread == (st64)len;
}

static bool go_rtti_read_raw_exact(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT ut8 *buf, size_t len) {
	ut64 io_va = 0;
	if (!go_rtti_to_io(ctx, raw_va, &io_va)) {
		return false;
	}
	return go_rtti_read_exact(ctx, io_va, buf, len);
}

static bool go_rtti_read_raw_word(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT ut64 *out) {
	ut8 buf[8] = { 0 };
	if (!go_rtti_read_raw_exact(ctx, raw_va, buf, ctx->ptrsize)) {
		return false;
	}
	*out = go_rtti_read_word_buf(ctx, buf);
	return true;
}

static bool go_rtti_read_raw_u16(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT ut16 *out) {
	ut8 buf[2] = { 0 };
	if (!go_rtti_read_raw_exact(ctx, raw_va, buf, sizeof(buf))) {
		return false;
	}
	*out = rz_read_ble16(buf, ctx->big_endian);
	return true;
}

static bool go_rtti_read_raw_i32(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT st32 *out) {
	ut8 buf[4] = { 0 };
	if (!go_rtti_read_raw_exact(ctx, raw_va, buf, sizeof(buf))) {
		return false;
	}
	*out = (st32)rz_read_ble32(buf, ctx->big_endian);
	return true;
}

static bool go_rtti_raw_range_mapped(const GoRttiCtx *ctx, ut64 raw_start, ut64 byte_len) {
	if (!raw_start || !byte_len || UT64_ADD_OVFCHK(raw_start, byte_len - 1)) {
		return false;
	}
	ut64 io_start = 0;
	ut64 io_end = 0;
	return go_rtti_to_io(ctx, raw_start, &io_start) &&
		go_rtti_to_io(ctx, raw_start + byte_len - 1, &io_end);
}

static bool go_rtti_in_types_range(const GoRttiCtx *ctx, ut64 raw_va, ut64 min_len) {
	if (raw_va < ctx->md.types || raw_va >= ctx->md.etypes) {
		return false;
	}
	return min_len <= ctx->md.etypes - raw_va;
}

static inline ut64 go_rtti_abi_type_size(const GoRttiCtx *ctx) {
	return ctx->ptrsize == 8 ? 48 : 32;
}

static bool go_rtti_read_type_hdr(const GoRttiCtx *ctx, ut64 td_raw, RZ_OUT GoRttiTypeHdr *hdr) {
	ut8 raw[48] = { 0 };
	ut64 sz = go_rtti_abi_type_size(ctx);
	if (!go_rtti_in_types_range(ctx, td_raw, sz) ||
		!go_rtti_read_raw_exact(ctx, td_raw, raw, sz)) {
		return false;
	}
	if (ctx->ptrsize == 8) {
		hdr->size = rz_read_ble64(raw, ctx->big_endian);
		hdr->tflag = raw[20];
		hdr->kind = raw[23] & GO_KIND_MASK;
		hdr->str_off = (st32)rz_read_ble32(raw + 40, ctx->big_endian);
	} else {
		hdr->size = rz_read_ble32(raw, ctx->big_endian);
		hdr->tflag = raw[12];
		hdr->kind = raw[15] & GO_KIND_MASK;
		hdr->str_off = (st32)rz_read_ble32(raw + 24, ctx->big_endian);
	}
	return hdr->kind >= GO_KIND_BOOL && hdr->kind <= GO_KIND_UNSAFE_POINTER;
}

static bool go_rtti_slice_valid(const GoRttiCtx *ctx, ut64 ptr, ut64 len, ut64 cap,
	ut64 elem_size, ut64 max_len, bool allow_empty) {
	if (len > cap || len > max_len) {
		return false;
	}
	if (len == 0) {
		return allow_empty;
	}
	if (len > UT64_MAX / elem_size) {
		return false;
	}
	return go_rtti_raw_range_mapped(ctx, ptr, len * elem_size);
}

static bool go_rtti_try_seq_layout(const GoRttiCtx *ctx, const ut64 *w, RZ_OUT GoRttiModuleData *md) {
	// Go 1.27+: w[37]=types, w[38]=typedesclen, w[39]=etypes, w[40]=itaboffset, w[41]=itabsize
	ut64 types = w[37];
	ut64 typedesclen = w[38];
	ut64 etypes = w[39];
	ut64 itaboffset = w[40];
	ut64 itabsize = w[41];
	if (!types || etypes <= types) {
		return false;
	}
	ut64 types_span = etypes - types;
	if (typedesclen <= ctx->ptrsize || typedesclen > types_span) {
		return false;
	}
	if (itabsize > 0) {
		if (itaboffset < typedesclen || itaboffset > types_span ||
			itabsize > types_span - itaboffset || itaboffset + itabsize != types_span) {
			return false;
		}
	} else if (itaboffset > types_span) {
		return false;
	}
	if (!go_rtti_raw_range_mapped(ctx, types, types_span)) {
		return false;
	}
	// textsectmap sits at w[45..47] when rodata/gofunc/epclntab precede it; verify slice sanity if non-zero.
	if (w[46] > w[47] || w[46] > 64) {
		return false;
	}
	memset(md, 0, sizeof(*md));
	md->types = types;
	md->etypes = etypes;
	md->is_seq = true;
	md->typedesclen = typedesclen;
	md->itaboffset = itaboffset;
	md->itabsize = itabsize;
	return true;
}

static bool go_rtti_try_link_layout(const GoRttiCtx *ctx, const ut64 *w, ut32 types_idx,
	ut32 textsect_idx, ut32 typelinks_idx, ut32 itablinks_idx, RZ_OUT GoRttiModuleData *md) {
	ut64 types = w[types_idx];
	ut64 etypes = w[types_idx + 1];
	if (!types || etypes <= types) {
		return false;
	}
	ut64 types_span = etypes - types;
	if (types_span < go_rtti_abi_type_size(ctx) || !go_rtti_raw_range_mapped(ctx, types, types_span)) {
		return false;
	}
	// textsectmap slice: len == cap and 1 <= len <= 64 (or 0 in minimal synthetic images).
	ut64 ts_len = w[textsect_idx + 1];
	ut64 ts_cap = w[textsect_idx + 2];
	if (ts_len != ts_cap || ts_len > 64) {
		return false;
	}
	ut64 tl_ptr = w[typelinks_idx];
	ut64 tl_len = w[typelinks_idx + 1];
	ut64 tl_cap = w[typelinks_idx + 2];
	if (tl_len != tl_cap || !go_rtti_slice_valid(ctx, tl_ptr, tl_len, tl_cap, 4, GO_RTTI_MAX_TYPES, false)) {
		return false;
	}
	ut64 il_ptr = w[itablinks_idx];
	ut64 il_len = w[itablinks_idx + 1];
	ut64 il_cap = w[itablinks_idx + 2];
	if (il_len != il_cap || !go_rtti_slice_valid(ctx, il_ptr, il_len, il_cap, ctx->ptrsize, GO_RTTI_MAX_ITABS, true)) {
		return false;
	}
	memset(md, 0, sizeof(*md));
	md->types = types;
	md->etypes = etypes;
	md->is_seq = false;
	md->typelinks_ptr = tl_ptr;
	md->typelinks_len = tl_len;
	md->itablinks_ptr = il_ptr;
	md->itablinks_len = il_len;
	return true;
}

static bool go_rtti_parse_moduledata(const GoRttiCtx *ctx, ut64 md_io_va, RZ_OUT GoRttiModuleData *md) {
	ut8 raw[GO_RTTI_MD_WORDS * 8] = { 0 };
	size_t need_bytes = (size_t)GO_RTTI_MD_WORDS * ctx->ptrsize;
	if (!go_rtti_read_exact(ctx, md_io_va, raw, need_bytes)) {
		return false;
	}
	ut64 w[GO_RTTI_MD_WORDS];
	for (ut32 i = 0; i < GO_RTTI_MD_WORDS; i++) {
		w[i] = go_rtti_read_word_buf(ctx, raw + (size_t)i * ctx->ptrsize);
	}
	if (w[0] != ctx->pclntab_raw) {
		return false;
	}
	if (ctx->version == GO_RTTI_VER_1_2) {
		if (w[3] != ctx->functab_raw || w[4] != (ut64)ctx->nfunctab + 1 || w[4] != w[5]) {
			return false;
		}
		if (!go_rtti_try_link_layout(ctx, w, 25, 27, 30, 33, md)) {
			return false;
		}
		if (w[12] && w[13] > w[12]) {
			md->text_raw = w[12];
			md->etext_raw = w[13];
		}
		return true;
	}
	// Go 1.16+: w[0]=pcHeader, w[1]=funcnametab.ptr, w[16]=ftab.ptr, w[17]=ftab.len==nfunc+1
	if (ctx->funcnametab_raw && w[1] != ctx->funcnametab_raw) {
		return false;
	}
	if (w[16] != ctx->functab_raw || w[17] != (ut64)ctx->nfunctab + 1 || w[17] != w[18]) {
		return false;
	}
	bool ok = false;
	if (ctx->version == GO_RTTI_VER_1_16) {
		ok = go_rtti_try_link_layout(ctx, w, 35, 37, 40, 43, md);
	} else if (ctx->version == GO_RTTI_VER_1_18) {
		ok = go_rtti_try_link_layout(ctx, w, 35, 39, 42, 45, md);
		if (ok) {
			md->is_go118_layout = true;
		}
	} else if (go_rtti_try_seq_layout(ctx, w, md)) {
		// Go 1.27+ sequential descriptors/itabs
		ok = true;
	} else if (go_rtti_try_link_layout(ctx, w, 37, 42, 45, 48, md)) {
		// Go 1.25-1.26 (epclntab at w[41])
		md->has_epclntab = true;
		ok = true;
	} else if (go_rtti_try_link_layout(ctx, w, 37, 41, 44, 47, md)) {
		// Go 1.20-1.24
		ok = true;
	} else if (go_rtti_try_link_layout(ctx, w, 35, 39, 42, 45, md)) {
		// Fallback for obfuscated Go 1.18-1.19 binaries classified as GO_1_20
		md->is_go118_layout = true;
		ok = true;
	}
	if (ok && w[22] && w[23] > w[22]) {
		md->text_raw = w[22];
		md->etext_raw = w[23];
	}
	return ok;
}

static bool go_rtti_skip_scan_section(const RzBinSection *sec) {
	if (!sec || !sec->size || !(sec->perm & RZ_PERM_W) || (sec->perm & RZ_PERM_X)) {
		return true;
	}
	if (RZ_STR_ISNOTEMPTY(sec->name)) {
		if (!strcmp(sec->name, ".idata") || !strcmp(sec->name, ".edata") ||
			!strcmp(sec->name, ".pdata") || !strcmp(sec->name, ".xdata") ||
			!strcmp(sec->name, ".rsrc") || !strcmp(sec->name, ".reloc")) {
			return true;
		}
	}
	return false;
}

static bool go_rtti_find_moduledata(GoRttiCtx *ctx) {
	const RzPVector *symbols = ctx->obj ? rz_bin_object_get_symbols(ctx->obj) : NULL;
	if (symbols) {
		void **iter;
		rz_pvector_foreach (symbols, iter) {
			const RzBinSymbol *sym = *iter;
			if (!sym || !sym->name) {
				continue;
			}
			if (!strcmp(sym->name, "runtime.firstmoduledata") ||
				!strcmp(sym->name, "_runtime.firstmoduledata")) {
				ut64 io_va = 0;
				if (go_rtti_to_io(ctx, sym->vaddr, &io_va) &&
					go_rtti_parse_moduledata(ctx, io_va, &ctx->md)) {
					return true;
				}
			}
		}
	}

	const RzPVector *sections = ctx->obj ? rz_bin_object_get_sections_all(ctx->obj) : NULL;
	if (!sections) {
		return false;
	}
	ut8 *chunk = malloc(GO_RTTI_SCAN_CHUNK);
	if (!chunk) {
		return false;
	}
	ut64 total_scanned = 0;
	bool found = false;
	ut64 min_md_bytes = (ut64)GO_RTTI_MD_WORDS * ctx->ptrsize;
	void **iter;
	rz_pvector_foreach (sections, iter) {
		if (found || total_scanned >= GO_RTTI_MAX_SCAN_TOTAL ||
			rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		const RzBinSection *sec = *iter;
		if (go_rtti_skip_scan_section(sec)) {
			continue;
		}
		ut64 sec_len = RZ_MIN(sec->size, (ut64)GO_RTTI_MAX_SCAN_SECTION);
		sec_len = RZ_MIN(sec_len, (ut64)GO_RTTI_MAX_SCAN_TOTAL - total_scanned);
		if (sec_len < min_md_bytes) {
			continue;
		}
		ut64 sec_io = 0;
		if (!go_rtti_to_io(ctx, sec->vaddr, &sec_io)) {
			continue;
		}
		ut64 off = 0;
		while (off + min_md_bytes <= sec_len && !found) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			ut64 remain = sec_len - off;
			size_t to_read = (size_t)RZ_MIN(remain, (ut64)GO_RTTI_SCAN_CHUNK);
			if (UT64_ADD_OVFCHK(sec_io, off)) {
				break;
			}
			st64 got = rz_io_nread_at(ctx->core->io, sec_io + off, chunk, (int)to_read);
			if (got < (st64)ctx->ptrsize) {
				break;
			}
			size_t scan_lim = (size_t)got;
			for (size_t pos = 0; pos + ctx->ptrsize <= scan_lim; pos += ctx->ptrsize) {
				if (go_rtti_read_word_buf(ctx, chunk + pos) == ctx->pclntab_raw) {
					ut64 cand_io = sec_io + off + pos;
					if (go_rtti_parse_moduledata(ctx, cand_io, &ctx->md)) {
						found = true;
						break;
					}
				}
			}
			ut64 step = (ut64)got;
			if (step < ctx->ptrsize || UT64_ADD_OVFCHK(off, step)) {
				break;
			}
			off += step;
			total_scanned += step;
		}
	}
	free(chunk);
	return found;
}

static bool go_rtti_read_name_at(const GoRttiCtx *ctx, ut64 name_raw, bool strip_star,
	RZ_OUT char *out, size_t out_cap) {
	if (!out || out_cap < 2) {
		return false;
	}
	ut64 io_va = 0;
	if (!go_rtti_to_io(ctx, name_raw, &io_va)) {
		return false;
	}
	ut8 buf[GO_RTTI_MAX_NAME_LEN + 16] = { 0 };
	st64 got = rz_io_nread_at(ctx->core->io, io_va, buf, sizeof(buf));
	if (got < 3) {
		return false;
	}
	size_t hdr_len = 0;
	ut32 name_len = 0;
	if (ctx->varint_names) {
		ut32 vlen = 0;
		size_t used = read_u32_leb128(buf + 1, buf + got, &vlen);
		if (!used) {
			return false;
		}
		hdr_len = 1 + used;
		name_len = vlen;
	} else {
		hdr_len = 3;
		name_len = rz_read_be16(buf + 1);
	}
	if (!name_len || name_len > GO_RTTI_MAX_NAME_LEN || hdr_len + name_len > (size_t)got) {
		return false;
	}
	const ut8 *p = buf + hdr_len;
	if (strip_star && name_len > 1 && p[0] == '*') {
		p++;
		name_len--;
	}
	if (name_len >= out_cap) {
		name_len = (ut32)(out_cap - 1);
	}
	for (ut32 i = 0; i < name_len; i++) {
		if (p[i] < 0x20 || p[i] == 0x7f) {
			return false;
		}
	}
	memcpy(out, p, name_len);
	out[name_len] = '\0';
	return true;
}

static bool go_rtti_read_type_name(const GoRttiCtx *ctx, const GoRttiTypeHdr *hdr,
	RZ_OUT char *out, size_t out_cap) {
	if (hdr->str_off <= 0 || (ut64)hdr->str_off >= ctx->md.etypes - ctx->md.types) {
		return false;
	}
	bool strip_star = (hdr->tflag & GO_TFLAG_EXTRA_STAR) != 0;
	return go_rtti_read_name_at(ctx, ctx->md.types + (ut64)hdr->str_off, strip_star, out, out_cap);
}

static bool go_rtti_probe_varint_names(const GoRttiCtx *ctx) {
	if (ctx->version <= GO_RTTI_VER_1_2) {
		return false;
	}
	if (ctx->version >= GO_RTTI_VER_1_18 || ctx->md.is_seq) {
		return true;
	}
	// GO_1_16 covers both Go 1.16 (BE u16 length) and Go 1.17 (ULEB128 length).
	ut64 n_probe = RZ_MIN(ctx->md.typelinks_len, (ut64)16);
	ut32 be16_votes = 0;
	ut32 varint_votes = 0;
	for (ut64 i = 0; i < n_probe; i++) {
		st32 rel = 0;
		if (!go_rtti_read_raw_i32(ctx, ctx->md.typelinks_ptr + i * 4, &rel) || rel < 0 ||
			(ut64)rel >= ctx->md.etypes - ctx->md.types) {
			continue;
		}
		ut64 td = ctx->md.types + (ut64)rel;
		GoRttiTypeHdr hdr = { 0 };
		if (!go_rtti_read_type_hdr(ctx, td, &hdr) || hdr.str_off <= 0 ||
			(ut64)hdr.str_off >= ctx->md.etypes - ctx->md.types) {
			continue;
		}
		ut8 nbuf[4] = { 0 };
		if (!go_rtti_read_raw_exact(ctx, ctx->md.types + (ut64)hdr.str_off, nbuf, sizeof(nbuf))) {
			continue;
		}
		if (nbuf[1] == 0 && nbuf[2] > 0) {
			be16_votes++;
		} else if (nbuf[1] > 0 && nbuf[1] < 0x80 && nbuf[2] >= 0x20 && nbuf[2] < 0x7f) {
			varint_votes++;
		}
	}
	return varint_votes > be16_votes;
}

static bool go_rtti_detect_field_offset_shifted(const GoRttiCtx *ctx,
	const RzVector /*<ut64>*/ *types_vec) {
	if (ctx->version <= GO_RTTI_VER_1_16) {
		return true;
	}
	if (ctx->md.is_seq || (ctx->version >= GO_RTTI_VER_1_20 && !ctx->md.is_go118_layout)) {
		return false;
	}
	// GO_1_18 covers Go 1.18 (offsetAnon = offset << 1 | embedded) and Go 1.19 (raw byte offset).
	if (ctx->obj && ctx->obj->info && RZ_STR_ISNOTEMPTY(ctx->obj->info->compiler)) {
		const char *p = strstr(ctx->obj->info->compiler, "go1.");
		if (p) {
			ut64 minor = strtoull(p + 4, NULL, 10);
			if (minor >= 19) {
				return false;
			}
			if (minor > 0 && minor <= 18) {
				return true;
			}
		}
	}
	// Structural fallback: in Go <= 1.18, the last non-zero field in a >= 2-field struct has
	// (offset << 1) >= struct_size whenever offset >= struct_size / 2.
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	ut32 shifted_votes = 0;
	ut32 unshifted_votes = 0;
	ut64 *td_ptr;
	rz_vector_foreach (types_vec, td_ptr) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		GoRttiTypeHdr hdr = { 0 };
		if (!go_rtti_read_type_hdr(ctx, *td_ptr, &hdr) ||
			hdr.kind != GO_KIND_STRUCT || hdr.size < ctx->ptrsize * 2) {
			continue;
		}
		ut64 fields_ptr = 0;
		ut64 fields_len = 0;
		ut64 field_stride = 3 * ctx->ptrsize;
		if (!go_rtti_read_raw_word(ctx, *td_ptr + abi_sz + ctx->ptrsize, &fields_ptr) ||
			!go_rtti_read_raw_word(ctx, *td_ptr + abi_sz + 2 * ctx->ptrsize, &fields_len) ||
			fields_len < 2 || fields_len > GO_RTTI_MAX_STRUCT_FIELDS ||
			!go_rtti_raw_range_mapped(ctx, fields_ptr, fields_len * field_stride)) {
			continue;
		}
		ut64 last_off_addr = fields_ptr + (fields_len - 1) * (3 * ctx->ptrsize) + 2 * ctx->ptrsize;
		ut64 last_typ_addr = fields_ptr + (fields_len - 1) * (3 * ctx->ptrsize) + ctx->ptrsize;
		ut64 raw_off = 0;
		ut64 ftyp_raw = 0;
		GoRttiTypeHdr fhdr = { 0 };
		if (!go_rtti_read_raw_word(ctx, last_off_addr, &raw_off) ||
			!go_rtti_read_raw_word(ctx, last_typ_addr, &ftyp_raw) ||
			!go_rtti_read_type_hdr(ctx, ftyp_raw, &fhdr) || fhdr.size == 0) {
			continue;
		}
		if (raw_off >= hdr.size && (raw_off >> 1) + fhdr.size <= hdr.size) {
			shifted_votes++;
		} else if (raw_off + fhdr.size == hdr.size) {
			unshifted_votes++;
		}
		if (shifted_votes + unshifted_votes >= 16) {
			break;
		}
	}
	return shifted_votes > unshifted_votes;
}

static ut64 go_rtti_detect_map_type_size(const GoRttiCtx *ctx) {
	if (ctx->md.is_seq) {
		// Go 1.27+ mapsplitgroup abi.MapType
		return ctx->ptrsize == 8 ? 136 : 76;
	}
	if (ctx->md.has_epclntab) {
		// Go 1.25-1.26 SwissMap abi.MapType
		return ctx->ptrsize == 8 ? 112 : 64;
	}
	if (ctx->obj && ctx->obj->info && RZ_STR_ISNOTEMPTY(ctx->obj->info->compiler)) {
		const char *p = strstr(ctx->obj->info->compiler, "go1.");
		if (p && strtoull(p + 4, NULL, 10) >= 24) {
			return ctx->ptrsize == 8 ? 112 : 64;
		}
	}
	// Go 1.12-1.23 legacy abi.MapType
	return ctx->ptrsize == 8 ? 88 : 56;
}

static ut64 go_rtti_uncommon_offset(const GoRttiCtx *ctx, ut8 kind) {
	switch (kind) {
	case GO_KIND_ARRAY:
		return ctx->ptrsize == 8 ? 72 : 44;
	case GO_KIND_CHAN:
		return ctx->ptrsize == 8 ? 64 : 40;
	case GO_KIND_FUNC:
		return ctx->ptrsize == 8 ? 56 : 36;
	case GO_KIND_INTERFACE:
	case GO_KIND_STRUCT:
		return ctx->ptrsize == 8 ? 80 : 48;
	case GO_KIND_MAP:
		return ctx->map_type_size;
	case GO_KIND_POINTER:
	case GO_KIND_SLICE:
		return ctx->ptrsize == 8 ? 56 : 36;
	default:
		return go_rtti_abi_type_size(ctx);
	}
}

static bool go_rtti_seq_descriptor_size(const GoRttiCtx *ctx, ut64 td_raw,
	const GoRttiTypeHdr *hdr, ut64 end_raw, RZ_OUT ut64 *out_size) {
	ut64 base = go_rtti_uncommon_offset(ctx, hdr->kind);
	ut64 add = 0;
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	switch (hdr->kind) {
	case GO_KIND_FUNC: {
		ut16 in_cnt = 0;
		ut16 out_cnt = 0;
		if (!go_rtti_read_raw_u16(ctx, td_raw + abi_sz, &in_cnt) ||
			!go_rtti_read_raw_u16(ctx, td_raw + abi_sz + 2, &out_cnt)) {
			return false;
		}
		ut64 total_params = (ut64)in_cnt + (ut64)(out_cnt & 0x7fffU);
		if (total_params > GO_RTTI_MAX_STRUCT_FIELDS) {
			return false;
		}
		add = total_params * ctx->ptrsize;
		break;
	}
	case GO_KIND_INTERFACE: {
		ut64 mlen = 0;
		if (!go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &mlen) ||
			mlen > GO_RTTI_MAX_METHODS) {
			return false;
		}
		add = mlen * GO_IMETHOD_SIZE;
		break;
	}
	case GO_KIND_STRUCT: {
		ut64 flen = 0;
		if (!go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &flen) ||
			flen > GO_RTTI_MAX_STRUCT_FIELDS) {
			return false;
		}
		add = flen * (3 * ctx->ptrsize);
		break;
	}
	default:
		break;
	}

	ut64 total = base;
	if (hdr->tflag & GO_TFLAG_UNCOMMON) {
		if (UT64_ADD_OVFCHK(td_raw, base + 4) || td_raw + base + 6 > end_raw) {
			return false;
		}
		ut16 mcount = 0;
		if (!go_rtti_read_raw_u16(ctx, td_raw + base + 4, &mcount) ||
			mcount > GO_RTTI_MAX_METHODS) {
			return false;
		}
		ut64 uncommon_extra = (ut64)GO_UNCOMMON_SIZE + (ut64)mcount * GO_METHOD_SIZE;
		if (UT64_ADD_OVFCHK(total, uncommon_extra)) {
			return false;
		}
		total += uncommon_extra;
	}
	if (UT64_ADD_OVFCHK(total, add)) {
		return false;
	}
	total += add;
	if (total < base || total > end_raw - td_raw) {
		return false;
	}
	*out_size = total;
	return true;
}

static void go_rtti_enqueue_type(const GoRttiCtx *ctx, RzSetU *visited,
	RzVector /*<ut64>*/ *queue, ut64 td_raw) {
	if (!go_rtti_in_types_range(ctx, td_raw, go_rtti_abi_type_size(ctx))) {
		return;
	}
	if (rz_vector_len(queue) >= GO_RTTI_MAX_TYPES || rz_set_u_contains(visited, td_raw)) {
		return;
	}
	rz_set_u_add(visited, td_raw);
	rz_vector_push(queue, &td_raw);
}

static void go_rtti_collect_types(GoRttiCtx *ctx, RzSetU *visited, RzVector /*<ut64>*/ *queue) {
	if (ctx->md.is_seq) {
		if (UT64_ADD_OVFCHK(ctx->md.types, ctx->md.typedesclen)) {
			return;
		}
		ut64 end = ctx->md.types + ctx->md.typedesclen;
		ut64 td = ctx->md.types + ctx->ptrsize;
		while (td < end && rz_vector_len(queue) < GO_RTTI_MAX_TYPES) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			td = go_align_up(td, ctx->ptrsize);
			if (td >= end || end - td < go_rtti_abi_type_size(ctx)) {
				break;
			}
			GoRttiTypeHdr hdr = { 0 };
			ut64 dsz = 0;
			if (!go_rtti_read_type_hdr(ctx, td, &hdr) ||
				!go_rtti_seq_descriptor_size(ctx, td, &hdr, end, &dsz)) {
				break;
			}
			go_rtti_enqueue_type(ctx, visited, queue, td);
			if (UT64_ADD_OVFCHK(td, dsz)) {
				break;
			}
			td += dsz;
		}
	} else {
		ut64 n = RZ_MIN(ctx->md.typelinks_len, (ut64)GO_RTTI_MAX_TYPES);
		for (ut64 i = 0; i < n; i++) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			st32 rel = 0;
			if (!go_rtti_read_raw_i32(ctx, ctx->md.typelinks_ptr + i * 4, &rel) || rel < 0) {
				continue;
			}
			go_rtti_enqueue_type(ctx, visited, queue, ctx->md.types + (ut64)rel);
		}
	}

	// Transitively enqueue referenced Elem/Key/StructField types (discovers structs reached via pointers/slices).
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	for (size_t idx = 0; idx < rz_vector_len(queue); idx++) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 td = *(ut64 *)rz_vector_index_ptr(queue, idx);
		GoRttiTypeHdr hdr = { 0 };
		if (!go_rtti_read_type_hdr(ctx, td, &hdr)) {
			continue;
		}
		switch (hdr.kind) {
		case GO_KIND_POINTER:
		case GO_KIND_SLICE:
		case GO_KIND_CHAN: {
			ut64 elem = 0;
			if (go_rtti_read_raw_word(ctx, td + abi_sz, &elem)) {
				go_rtti_enqueue_type(ctx, visited, queue, elem);
			}
			break;
		}
		case GO_KIND_ARRAY:
		case GO_KIND_MAP: {
			ut64 first = 0;
			ut64 second = 0;
			if (go_rtti_read_raw_word(ctx, td + abi_sz, &first)) {
				go_rtti_enqueue_type(ctx, visited, queue, first);
			}
			if (go_rtti_read_raw_word(ctx, td + abi_sz + ctx->ptrsize, &second)) {
				go_rtti_enqueue_type(ctx, visited, queue, second);
			}
			break;
		}
		case GO_KIND_STRUCT: {
			ut64 fields_ptr = 0;
			ut64 fields_len = 0;
			ut64 field_stride = 3 * ctx->ptrsize;
			if (!go_rtti_read_raw_word(ctx, td + abi_sz + ctx->ptrsize, &fields_ptr) ||
				!go_rtti_read_raw_word(ctx, td + abi_sz + 2 * ctx->ptrsize, &fields_len) ||
				!fields_len || fields_len > GO_RTTI_MAX_STRUCT_FIELDS ||
				!go_rtti_raw_range_mapped(ctx, fields_ptr, fields_len * field_stride)) {
				break;
			}
			for (ut64 fi = 0; fi < fields_len; fi++) {
				ut64 ftyp = 0;
				if (go_rtti_read_raw_word(ctx, fields_ptr + fi * field_stride + ctx->ptrsize, &ftyp)) {
					go_rtti_enqueue_type(ctx, visited, queue, ftyp);
				}
			}
			break;
		}
		default:
			break;
		}
	}
}

static bool go_rtti_has_flag_prefix_at(RzFlag *flags, ut64 addr, const char *prefix) {
	const RzList /*<RzFlagItem *>*/ *list = rz_flag_get_list(flags, addr);
	RzListIter *it;
	RzFlagItem *item;
	rz_list_foreach (list, it, item) {
		if (item->name && rz_str_startswith(item->name, prefix)) {
			return true;
		}
	}
	return false;
}

static void go_rtti_set_type_flag(GoRttiCtx *ctx, ut64 td_raw, const char *name) {
	ut64 io_va = 0;
	if (!go_rtti_to_io(ctx, td_raw, &io_va)) {
		return;
	}
	if (go_rtti_has_flag_prefix_at(ctx->core->flags, io_va, "go.type.")) {
		return;
	}
	char filtered[GO_RTTI_MAX_NAME_LEN];
	rz_str_ncpy(filtered, name, sizeof(filtered));
	rz_name_filter(filtered, 0, true);
	if (!filtered[0]) {
		return;
	}
	char flag_name[GO_RTTI_MAX_NAME_LEN + 16];
	rz_strf(flag_name, "go.type.%s", filtered);
	if (rz_flag_get(ctx->core->flags, flag_name)) {
		return;
	}
	ut64 type_sz = go_rtti_abi_type_size(ctx);
	rz_flag_set(ctx->core->flags, flag_name, io_va, type_sz);
	rz_meta_set(ctx->core->analysis, RZ_META_TYPE_DATA, io_va, type_sz, NULL);
	ctx->n_types_flagged++;
}

static bool go_rtti_is_qual_ident_char(unsigned char c) {
	return isalnum(c) || c == '_' || c == '.' || c == '/' || c == '-';
}

static bool go_rtti_sanitize_struct_name(const char *raw, RZ_OUT char *out, size_t out_cap) {
	if (RZ_STR_ISEMPTY(raw) || out_cap < 2) {
		return false;
	}
	if (rz_str_startswith(raw, "struct ") || rz_str_startswith(raw, "interface ") ||
		rz_str_startswith(raw, "func(") || rz_str_startswith(raw, "map[") ||
		rz_str_startswith(raw, "chan ") || rz_str_startswith(raw, "<-chan ") ||
		raw[0] == '[' || raw[0] == '*') {
		return false;
	}
	size_t len = strlen(raw);
	if (len >= out_cap) {
		return false;
	}
	bool base_has_dot = false;
	bool base_has_alpha = false;
	bool in_generic = false;
	bool generic_closed = false;
	bool generic_has_alpha = false;
	int bracket_depth = 0;
	size_t base_end = 0;
	size_t generic_start = 0;

	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20 || c >= 0x7f) {
			return false;
		}
		if (!in_generic) {
			if (c == '[') {
				if (i == 0 || !base_has_dot || !base_has_alpha) {
					return false;
				}
				// Ensure base identifier does not end with '.', '/', or '-'.
				char prev = out[i - 1];
				if (prev == '.' || prev == '/' || prev == '-') {
					out[i - 1] = '_';
				}
				in_generic = true;
				bracket_depth = 1;
				generic_start = i;
				out[i] = '[';
				continue;
			}
			if (c == ']') {
				return false;
			}
			if (!go_rtti_is_qual_ident_char(c)) {
				out[i] = '_';
				base_has_alpha = true;
			} else if (c == '.' || c == '/') {
				if (i == 0 || out[i - 1] == '.' || out[i - 1] == '/' || out[i - 1] == '-') {
					out[i] = '_';
					base_has_alpha = true;
				} else {
					out[i] = (char)c;
					if (c == '.') {
						base_has_dot = true;
					}
				}
			} else if (c == '-') {
				if (i == 0 || out[i - 1] == '.' || out[i - 1] == '/') {
					out[i] = '_';
					base_has_alpha = true;
				} else {
					out[i] = '-';
				}
			} else {
				out[i] = (char)c;
				if (isalpha(c) || c == '_') {
					base_has_alpha = true;
				}
			}
			base_end = i + 1;
		} else {
			if (generic_closed) {
				// Reject trailing characters after the generic `[...]` suffix.
				return false;
			}
			if (c == '[') {
				bracket_depth++;
				if (bracket_depth > 8) {
					return false;
				}
				out[i] = '[';
			} else if (c == ']') {
				bracket_depth--;
				out[i] = ']';
				if (bracket_depth == 0) {
					generic_closed = true;
				}
			} else if (go_rtti_is_qual_ident_char(c) || c == '*') {
				out[i] = (char)c;
				if (isalpha(c) || c == '_') {
					generic_has_alpha = true;
				}
			} else {
				out[i] = '_';
				generic_has_alpha = true;
			}
		}
	}
	out[len] = '\0';
	if (!base_end || !base_has_alpha) {
		return false;
	}
	if (in_generic) {
		if (bracket_depth != 0 || !generic_closed || len - generic_start <= 2 || !generic_has_alpha) {
			return false;
		}
	} else {
		char last = out[base_end - 1];
		if (last == '.' || last == '/' || last == '-') {
			out[base_end - 1] = '_';
		}
		if (!base_has_dot) {
			// Dotless names go through the C parser; sanitize '/' and '-' to '_'.
			for (size_t i = 0; i < base_end; i++) {
				if (out[i] == '/' || out[i] == '-') {
					out[i] = '_';
				}
			}
		}
	}
	return out[0] != '\0';
}

static void go_rtti_sanitize_field_name(const char *raw, ut64 idx, RZ_OUT char *out, size_t out_cap) {
	if (RZ_STR_ISEMPTY(raw) || !strcmp(raw, "_")) {
		snprintf(out, out_cap, "field_%" PFMT64u, idx);
		return;
	}
	size_t len = strlen(raw);
	if (len >= out_cap) {
		len = out_cap - 1;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c == ',' || c == '=' || c == ';' || c == ' ' || c == '\t' || c < 0x20 || c >= 0x7f) {
			out[i] = '_';
		} else {
			out[i] = (char)c;
		}
	}
	out[len] = '\0';
}

static RZ_OWN RzType *go_rtti_make_ident(const RzTypeDB *typedb, const char *name,
	RzTypeIdentifierKind fallback_kind) {
	RzType *t = rz_type_identifier_of_base_type_str(typedb, name);
	if (t) {
		return t;
	}
	t = RZ_NEW0(RzType);
	if (!t) {
		return NULL;
	}
	t->kind = RZ_TYPE_KIND_IDENTIFIER;
	t->identifier.kind = fallback_kind;
	t->identifier.name = rz_str_dup(name);
	if (!t->identifier.name) {
		free(t);
		return NULL;
	}
	return t;
}

static RZ_OWN RzType *go_rtti_make_ptr(const RzTypeDB *typedb, RZ_OWN RzType *inner) {
	if (!inner) {
		return NULL;
	}
	RzType *ptr = rz_type_pointer_of_type(typedb, inner, false);
	if (!ptr) {
		rz_type_free(inner);
		return NULL;
	}
	return ptr;
}

static RZ_OWN RzType *go_rtti_make_array(const RzTypeDB *typedb, RZ_OWN RzType *inner, size_t count) {
	if (!inner || !count) {
		rz_type_free(inner);
		return NULL;
	}
	RzType *arr = rz_type_array_of_type(typedb, inner, count);
	if (!arr) {
		rz_type_free(inner);
		return NULL;
	}
	return arr;
}

static RZ_OWN RzType *go_rtti_make_void_ptr(const RzTypeDB *typedb) {
	return go_rtti_make_ptr(typedb,
		go_rtti_make_ident(typedb, "void", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED));
}

static RZ_OWN RzType *go_rtti_make_struct_or_words(const RzTypeDB *typedb,
	const char *struct_name, size_t fallback_words) {
	RzBaseType *bt = rz_type_db_get_base_type(typedb, struct_name);
	if (bt) {
		return rz_type_identifier_of_base_type(typedb, bt, false);
	}
	return go_rtti_make_array(typedb,
		go_rtti_make_ident(typedb, "uintptr_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED),
		fallback_words);
}

static bool go_rtti_named_struct_resolvable(const GoRttiCtx *ctx, const RzTypeDB *typedb,
	ut64 td_raw, const GoRttiTypeHdr *hdr, const char *sname) {
	if (rz_type_db_get_base_type(typedb, sname)) {
		return true;
	}
	if (!ctx->visited_types || !rz_set_u_contains(ctx->visited_types, td_raw)) {
		return false;
	}
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	ut64 fields_ptr = 0;
	ut64 fields_len = 0;
	if (!go_rtti_read_raw_word(ctx, td_raw + abi_sz + ctx->ptrsize, &fields_ptr) ||
		!go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &fields_len) ||
		fields_len > GO_RTTI_MAX_STRUCT_FIELDS) {
		return false;
	}
	if (fields_len == 0) {
		return hdr->size == 0;
	}
	return go_rtti_raw_range_mapped(ctx, fields_ptr, fields_len * (3 * ctx->ptrsize));
}

static RZ_OWN RzType *go_rtti_build_rz_type(const GoRttiCtx *ctx, const RzTypeDB *typedb,
	ut64 td_raw, ut32 depth) {
	if (depth > GO_RTTI_MAX_TYPE_DEPTH) {
		return go_rtti_make_void_ptr(typedb);
	}
	GoRttiTypeHdr hdr = { 0 };
	if (!go_rtti_read_type_hdr(ctx, td_raw, &hdr)) {
		return go_rtti_make_void_ptr(typedb);
	}
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	switch (hdr.kind) {
	case GO_KIND_BOOL:
		return go_rtti_make_ident(typedb, "bool", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_INT:
		return go_rtti_make_ident(typedb, ctx->ptrsize == 8 ? "int64_t" : "int32_t",
			RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_INT8:
		return go_rtti_make_ident(typedb, "int8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_INT16:
		return go_rtti_make_ident(typedb, "int16_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_INT32:
		return go_rtti_make_ident(typedb, "int32_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_INT64:
		return go_rtti_make_ident(typedb, "int64_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINT:
		return go_rtti_make_ident(typedb, ctx->ptrsize == 8 ? "uint64_t" : "uint32_t",
			RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINT8:
		return go_rtti_make_ident(typedb, "uint8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINT16:
		return go_rtti_make_ident(typedb, "uint16_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINT32:
		return go_rtti_make_ident(typedb, "uint32_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINT64:
		return go_rtti_make_ident(typedb, "uint64_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_UINTPTR:
		return go_rtti_make_ident(typedb, "uintptr_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_FLOAT32:
		return go_rtti_make_ident(typedb, "float", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_FLOAT64:
		return go_rtti_make_ident(typedb, "double", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	case GO_KIND_COMPLEX64:
		return go_rtti_make_array(typedb,
			go_rtti_make_ident(typedb, "float", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED), 2);
	case GO_KIND_COMPLEX128:
		return go_rtti_make_array(typedb,
			go_rtti_make_ident(typedb, "double", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED), 2);
	case GO_KIND_STRING:
		return go_rtti_make_struct_or_words(typedb, "stringStruct", 2);
	case GO_KIND_SLICE:
		return go_rtti_make_struct_or_words(typedb, "slice", 3);
	case GO_KIND_INTERFACE: {
		ut64 mlen = 0;
		bool nonempty = go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &mlen) &&
			mlen > 0;
		return go_rtti_make_struct_or_words(typedb, nonempty ? "iface" : "eface", 2);
	}
	case GO_KIND_POINTER: {
		ut64 elem_raw = 0;
		GoRttiTypeHdr ehdr = { 0 };
		if (depth < GO_RTTI_MAX_TYPE_DEPTH &&
			go_rtti_read_raw_word(ctx, td_raw + abi_sz, &elem_raw) &&
			go_rtti_read_type_hdr(ctx, elem_raw, &ehdr)) {
			if (ehdr.kind == GO_KIND_STRUCT) {
				if (ehdr.tflag & GO_TFLAG_NAMED) {
					char raw_sname[GO_RTTI_MAX_NAME_LEN] = { 0 };
					char sname[GO_RTTI_MAX_NAME_LEN] = { 0 };
					if (go_rtti_read_type_name(ctx, &ehdr, raw_sname, sizeof(raw_sname)) &&
						go_rtti_sanitize_struct_name(raw_sname, sname, sizeof(sname)) &&
						go_rtti_named_struct_resolvable(ctx, typedb, elem_raw, &ehdr, sname)) {
						return go_rtti_make_ptr(typedb,
							go_rtti_make_ident(typedb, sname, RZ_TYPE_IDENTIFIER_KIND_STRUCT));
					}
				}
				return go_rtti_make_void_ptr(typedb);
			}
			if (ehdr.kind != GO_KIND_ARRAY) {
				return go_rtti_make_ptr(typedb,
					go_rtti_build_rz_type(ctx, typedb, elem_raw, depth + 1));
			}
		}
		return go_rtti_make_void_ptr(typedb);
	}
	case GO_KIND_ARRAY: {
		ut64 elem_raw = 0;
		ut64 arr_len = 0;
		if (depth < GO_RTTI_MAX_TYPE_DEPTH &&
			go_rtti_read_raw_word(ctx, td_raw + abi_sz, &elem_raw) &&
			go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &arr_len) &&
			arr_len > 0 && arr_len <= GO_RTTI_MAX_ARRAY_LEN) {
			return go_rtti_make_array(typedb,
				go_rtti_build_rz_type(ctx, typedb, elem_raw, depth + 1), (size_t)arr_len);
		}
		if (hdr.size > 0 && hdr.size <= GO_RTTI_MAX_EMBED_SIZE) {
			return go_rtti_make_array(typedb,
				go_rtti_make_ident(typedb, "uint8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED),
				(size_t)hdr.size);
		}
		return go_rtti_make_ident(typedb, "uint8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	}
	case GO_KIND_STRUCT: {
		if (hdr.tflag & GO_TFLAG_NAMED) {
			char raw_sname[GO_RTTI_MAX_NAME_LEN] = { 0 };
			char sname[GO_RTTI_MAX_NAME_LEN] = { 0 };
			if (go_rtti_read_type_name(ctx, &hdr, raw_sname, sizeof(raw_sname)) &&
				go_rtti_sanitize_struct_name(raw_sname, sname, sizeof(sname)) &&
				go_rtti_named_struct_resolvable(ctx, typedb, td_raw, &hdr, sname)) {
				return go_rtti_make_ident(typedb, sname, RZ_TYPE_IDENTIFIER_KIND_STRUCT);
			}
		}
		if (hdr.size > 0 && hdr.size <= GO_RTTI_MAX_EMBED_SIZE) {
			return go_rtti_make_array(typedb,
				go_rtti_make_ident(typedb, "uint8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED),
				(size_t)hdr.size);
		}
		return go_rtti_make_ident(typedb, "uint8_t", RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED);
	}
	case GO_KIND_CHAN:
	case GO_KIND_FUNC:
	case GO_KIND_MAP:
	case GO_KIND_UNSAFE_POINTER:
	default:
		return go_rtti_make_void_ptr(typedb);
	}
}

static void go_rtti_register_struct(GoRttiCtx *ctx, RzTypeDB *typedb, ut64 td_raw,
	const GoRttiTypeHdr *hdr, const char *raw_name) {
	char struct_name[GO_RTTI_MAX_NAME_LEN];
	if (!go_rtti_sanitize_struct_name(raw_name, struct_name, sizeof(struct_name))) {
		return;
	}
	if (rz_type_db_get_base_type(typedb, struct_name)) {
		return;
	}
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	ut64 fields_ptr = 0;
	ut64 fields_len = 0;
	if (!go_rtti_read_raw_word(ctx, td_raw + abi_sz + ctx->ptrsize, &fields_ptr) ||
		!go_rtti_read_raw_word(ctx, td_raw + abi_sz + 2 * ctx->ptrsize, &fields_len) ||
		fields_len > GO_RTTI_MAX_STRUCT_FIELDS) {
		return;
	}
	if (fields_len == 0 && hdr->size != 0) {
		return;
	}
	ut64 field_stride = 3 * ctx->ptrsize;
	if (fields_len > 0 && !go_rtti_raw_range_mapped(ctx, fields_ptr, fields_len * field_stride)) {
		return;
	}

	RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!bt) {
		return;
	}
	bt->name = rz_str_dup(struct_name);
	if (!bt->name) {
		rz_type_base_type_free(bt);
		return;
	}
	bt->size = (hdr->size <= UT64_MAX / 8) ? (hdr->size * 8) : 0;

	if (fields_len > 0) {
		RzSetS *seen_fields = rz_set_s_new(HT_STR_DUP);
		if (!seen_fields) {
			rz_type_base_type_free(bt);
			return;
		}
		for (ut64 fi = 0; fi < fields_len; fi++) {
			ut64 fbase = fields_ptr + fi * field_stride;
			ut64 fname_raw = 0;
			ut64 ftyp_raw = 0;
			ut64 foff_raw = 0;
			if (!go_rtti_read_raw_word(ctx, fbase, &fname_raw) ||
				!go_rtti_read_raw_word(ctx, fbase + ctx->ptrsize, &ftyp_raw) ||
				!go_rtti_read_raw_word(ctx, fbase + 2 * ctx->ptrsize, &foff_raw)) {
				break;
			}
			ut64 foff = ctx->field_offset_shifted ? (foff_raw >> 1) : foff_raw;
			if (foff > hdr->size) {
				continue;
			}
			char raw_fname[GO_RTTI_MAX_NAME_LEN] = { 0 };
			(void)go_rtti_read_name_at(ctx, fname_raw, false, raw_fname, sizeof(raw_fname));
			char clean_fname[GO_RTTI_MAX_NAME_LEN] = { 0 };
			go_rtti_sanitize_field_name(raw_fname, fi, clean_fname, sizeof(clean_fname));
			if (rz_set_s_contains(seen_fields, clean_fname)) {
				snprintf(clean_fname, sizeof(clean_fname), "field_%" PFMT64u, fi);
			}
			if (rz_set_s_contains(seen_fields, clean_fname)) {
				continue;
			}
			RzType *mtype = go_rtti_build_rz_type(ctx, typedb, ftyp_raw, 0);
			if (!mtype) {
				continue;
			}
			RzTypeStructMember memb = {
				.name = rz_str_dup(clean_fname),
				.type = mtype,
				.offset = (size_t)foff,
				.size = 0,
			};
			if (!memb.name || !rz_vector_push(&bt->struct_data.members, &memb)) {
				free(memb.name);
				rz_type_free(memb.type);
				continue;
			}
			rz_set_s_add(seen_fields, clean_fname);
		}
		rz_set_s_free(seen_fields);

		if (rz_vector_empty(&bt->struct_data.members)) {
			rz_type_base_type_free(bt);
			return;
		}
	}
	// rz_type_db_save_base_type frees bt on failure.
	if (rz_type_db_save_base_type(typedb, bt)) {
		ctx->n_structs_saved++;
	}
}

static bool go_rtti_resolve_text_off(const GoRttiCtx *ctx, st32 text_off, RZ_OUT ut64 *out_io) {
	if (text_off == -1 || text_off == 0 || !ctx->text_start_raw || !ctx->text_size) {
		return false;
	}
	ut64 rel = (ut64)(ut32)text_off;
	if (rel >= ctx->text_size || UT64_ADD_OVFCHK(ctx->text_start_raw, rel)) {
		return false;
	}
	return go_rtti_to_io(ctx, ctx->text_start_raw + rel, out_io);
}

static bool go_rtti_is_valid_code_addr(const GoRttiCtx *ctx, ut64 raw_va, RZ_OUT ut64 *out_io) {
	ut64 io_va = 0;
	if (!go_rtti_to_io(ctx, raw_va, &io_va)) {
		return false;
	}
	if (ctx->text_start_raw && ctx->text_size &&
		!UT64_ADD_OVFCHK(ctx->text_start_raw, ctx->text_size) &&
		raw_va >= ctx->text_start_raw && raw_va < ctx->text_start_raw + ctx->text_size) {
		*out_io = io_va;
		return true;
	}
	if (ctx->obj) {
		const RzBinSection *sec = rz_bin_get_section_at(ctx->obj, io_va, true);
		if (sec && (sec->perm & RZ_PERM_X)) {
			*out_io = io_va;
			return true;
		}
	}
	return false;
}

static bool go_rtti_sanitize_class_name(const char *raw, bool strip_ptr,
	RZ_OUT char *out, size_t out_cap) {
	if (RZ_STR_ISEMPTY(raw) || out_cap < 2) {
		return false;
	}
	if (strip_ptr && raw[0] == '*') {
		raw++;
	}
	return go_rtti_sanitize_struct_name(raw, out, out_cap);
}

static bool go_rtti_sanitize_method_name(const char *raw, RZ_OUT char *out, size_t out_cap) {
	if (RZ_STR_ISEMPTY(raw) || out_cap < 2) {
		return false;
	}
	size_t len = strlen(raw);
	if (len >= out_cap) {
		len = out_cap - 1;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)raw[i];
		if (c < 0x20 || c >= 0x7f) {
			return false;
		}
		if (c == ',' || c == '=' || c == ';' || c == ' ' || c == '\t') {
			out[i] = '_';
		} else {
			out[i] = (char)c;
		}
	}
	out[len] = '\0';
	return out[0] != '\0';
}

static void go_rtti_ensure_class(GoRttiCtx *ctx, const char *class_name) {
	RzAnalysis *analysis = ctx->core->analysis;
	if (!rz_analysis_class_exists(analysis, class_name)) {
		if (rz_analysis_class_create(analysis, class_name) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			ctx->n_classes_created++;
		}
	}
}

static bool go_rtti_add_class_method(GoRttiCtx *ctx, const char *class_name,
	const char *raw_mname, ut64 addr, st64 vtable_offset) {
	char clean_mname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	if (!go_rtti_sanitize_method_name(raw_mname, clean_mname, sizeof(clean_mname))) {
		return false;
	}
	char *key_name = rz_str_sanitize_sdb_key(clean_mname);
	if (!key_name) {
		return false;
	}
	go_rtti_ensure_class(ctx, class_name);

	RzAnalysis *analysis = ctx->core->analysis;
	RzAnalysisMethod existing = { 0 };
	bool existed = rz_analysis_class_method_get(analysis, class_name, key_name, &existing) == RZ_ANALYSIS_CLASS_ERR_SUCCESS;
	if (existed) {
		bool keep_existing = (vtable_offset < 0) || (existing.vtable_offset >= 0);
		rz_analysis_class_method_fini(&existing);
		if (keep_existing) {
			free(key_name);
			return false;
		}
	}

	char *real_name = rz_str_dup(clean_mname);
	if (!real_name) {
		free(key_name);
		return false;
	}
	RzAnalysisMethod meth = {
		.name = key_name,
		.real_name = real_name,
		.addr = addr,
		.vtable_offset = vtable_offset,
		.method_type = vtable_offset >= 0
			? RZ_ANALYSIS_CLASS_METHOD_VIRTUAL
			: RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
	};
	RzAnalysisClassErr err = rz_analysis_class_method_set(analysis, class_name, &meth);
	rz_analysis_class_method_fini(&meth);
	if (err == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		if (!existed) {
			ctx->n_methods_saved++;
		}
		return true;
	}
	return false;
}

static void go_rtti_recover_uncommon_methods(GoRttiCtx *ctx, ut64 td_raw,
	const GoRttiTypeHdr *hdr, const char *raw_name) {
	if (!(hdr->tflag & GO_TFLAG_UNCOMMON) || hdr->kind == GO_KIND_INTERFACE) {
		return;
	}
	bool is_ptr = hdr->kind == GO_KIND_POINTER;
	if (!is_ptr && !(hdr->tflag & GO_TFLAG_NAMED)) {
		return;
	}
	char cname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	if (!go_rtti_sanitize_class_name(raw_name, is_ptr, cname, sizeof(cname))) {
		return;
	}
	ut64 udelta = go_rtti_uncommon_offset(ctx, hdr->kind);
	if (UT64_ADD_OVFCHK(td_raw, udelta)) {
		return;
	}
	ut64 uoff = td_raw + udelta;
	ut8 ubuf[GO_UNCOMMON_SIZE] = { 0 };
	if (!go_rtti_in_types_range(ctx, uoff, GO_UNCOMMON_SIZE) ||
		!go_rtti_read_raw_exact(ctx, uoff, ubuf, sizeof(ubuf))) {
		return;
	}
	ut16 mcount = rz_read_ble16(ubuf + 4, ctx->big_endian);
	ut16 xcount = rz_read_ble16(ubuf + 6, ctx->big_endian);
	ut32 moff = rz_read_ble32(ubuf + 8, ctx->big_endian);
	if (!mcount || mcount > GO_RTTI_MAX_METHODS || xcount > mcount ||
		moff < GO_UNCOMMON_SIZE || UT64_ADD_OVFCHK(uoff, moff)) {
		return;
	}
	ut64 methods_base = uoff + moff;
	ut64 methods_bytes = (ut64)mcount * GO_METHOD_SIZE;
	if (!go_rtti_in_types_range(ctx, methods_base, methods_bytes)) {
		return;
	}

	ut64 types_span = ctx->md.etypes - ctx->md.types;
	for (ut16 i = 0; i < mcount; i++) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut8 mbuf[GO_METHOD_SIZE] = { 0 };
		if (!go_rtti_read_raw_exact(ctx, methods_base + (ut64)i * GO_METHOD_SIZE,
			    mbuf, sizeof(mbuf))) {
			break;
		}
		st32 name_off = (st32)rz_read_ble32(mbuf + 0, ctx->big_endian);
		st32 ifn = (st32)rz_read_ble32(mbuf + 8, ctx->big_endian);
		st32 tfn = (st32)rz_read_ble32(mbuf + 12, ctx->big_endian);
		st32 fn_off = (tfn != -1 && tfn != 0) ? tfn : ifn;
		ut64 meth_io = 0;
		if (!go_rtti_resolve_text_off(ctx, fn_off, &meth_io)) {
			continue;
		}
		if (name_off <= 0 || (ut64)name_off >= types_span) {
			continue;
		}
		char mname[GO_RTTI_MAX_NAME_LEN] = { 0 };
		if (!go_rtti_read_name_at(ctx, ctx->md.types + (ut64)name_off, false,
			    mname, sizeof(mname))) {
			continue;
		}
		go_rtti_add_class_method(ctx, cname, mname, meth_io, -1);
	}
}

static void go_rtti_recover_itab_class(GoRttiCtx *ctx, ut64 itab_raw, ut64 itab_io,
	ut64 inter_raw, const GoRttiTypeHdr *chdr, const char *raw_iname, const char *raw_cname,
	ut64 fun0_off) {
	char iname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	char cname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	if (!go_rtti_sanitize_class_name(raw_iname, false, iname, sizeof(iname)) ||
		!go_rtti_sanitize_class_name(raw_cname, chdr->kind == GO_KIND_POINTER, cname, sizeof(cname)) ||
		!strcmp(iname, cname)) {
		return;
	}

	RzAnalysis *analysis = ctx->core->analysis;
	go_rtti_ensure_class(ctx, iname);
	go_rtti_ensure_class(ctx, cname);

	char *sanitized_base = rz_str_sanitize_sdb_key(iname);
	char *sanitized_class = rz_str_sanitize_sdb_key(cname);
	if (sanitized_base && sanitized_class && strcmp(sanitized_base, sanitized_class)) {
		RzAnalysisBaseClass base = {
			.id = NULL,
			.offset = 0,
			.class_name = sanitized_base,
		};
		rz_analysis_class_base_set(analysis, cname, &base);
		rz_analysis_class_base_fini(&base);
	} else {
		free(sanitized_base);
	}
	free(sanitized_class);

	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	ut64 imeth_ptr = 0;
	ut64 n_methods = 0;
	if (!go_rtti_read_raw_word(ctx, inter_raw + abi_sz + ctx->ptrsize, &imeth_ptr) ||
		!go_rtti_read_raw_word(ctx, inter_raw + abi_sz + 2 * ctx->ptrsize, &n_methods) ||
		!n_methods || n_methods > GO_RTTI_MAX_METHODS) {
		return;
	}
	ut64 vtable_size = n_methods * ctx->ptrsize;
	if (UT64_ADD_OVFCHK(itab_raw, fun0_off) || UT64_ADD_OVFCHK(itab_io, fun0_off) ||
		!go_rtti_raw_range_mapped(ctx, itab_raw + fun0_off, vtable_size)) {
		return;
	}
	bool has_imeths = imeth_ptr &&
		go_rtti_raw_range_mapped(ctx, imeth_ptr, n_methods * GO_IMETHOD_SIZE);
	ut64 types_span = ctx->md.etypes - ctx->md.types;
	bool vtable_registered = false;

	for (ut64 k = 0; k < n_methods; k++) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 slot_off = k * ctx->ptrsize;
		ut64 fun_raw = 0;
		ut64 fun_io = 0;
		if (!go_rtti_read_raw_word(ctx, itab_raw + fun0_off + slot_off, &fun_raw) ||
			!go_rtti_is_valid_code_addr(ctx, fun_raw, &fun_io)) {
			continue;
		}
		if (!vtable_registered) {
			RzAnalysisVTable vt = {
				.id = NULL,
				.offset = 0,
				.addr = itab_io + fun0_off,
				.size = vtable_size,
			};
			if (rz_analysis_class_vtable_set(analysis, cname, &vt) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
				ctx->n_vtables_saved++;
			}
			rz_analysis_class_vtable_fini(&vt);
			vtable_registered = true;
		}
		ut64 slot_io = itab_io + fun0_off + slot_off;
		if (rz_analysis_xrefs_set(analysis, slot_io, fun_io, RZ_ANALYSIS_XREF_TYPE_DATA)) {
			ctx->n_xrefs_saved++;
		}
		char mname[GO_RTTI_MAX_NAME_LEN] = { 0 };
		bool got_name = false;
		if (has_imeths) {
			st32 im_name_off = 0;
			if (go_rtti_read_raw_i32(ctx, imeth_ptr + k * GO_IMETHOD_SIZE, &im_name_off) &&
				im_name_off > 0 && (ut64)im_name_off < types_span) {
				got_name = go_rtti_read_name_at(ctx, ctx->md.types + (ut64)im_name_off,
					false, mname, sizeof(mname));
			}
		}
		if (!got_name) {
			snprintf(mname, sizeof(mname), "itab_method_%" PFMT64u, k);
		}
		go_rtti_add_class_method(ctx, cname, mname, fun_io, (st64)slot_off);
	}
}

static void go_rtti_flag_itab(GoRttiCtx *ctx, ut64 io_va, const char *raw_iname,
	const char *raw_cname, ut64 itab_sz) {
	if (go_rtti_has_flag_prefix_at(ctx->core->flags, io_va, "go.itab.")) {
		return;
	}
	char iname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	char cname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	rz_str_ncpy(iname, raw_iname, sizeof(iname));
	rz_str_ncpy(cname, raw_cname, sizeof(cname));
	rz_name_filter(iname, 0, true);
	rz_name_filter(cname, 0, true);
	if (!iname[0] || !cname[0]) {
		return;
	}
	char flag_name[GO_RTTI_MAX_NAME_LEN * 2 + 16];
	rz_strf(flag_name, "go.itab.%s.%s", cname, iname);
	if (rz_flag_get(ctx->core->flags, flag_name)) {
		return;
	}
	ut64 sz = itab_sz ? itab_sz : (ctx->ptrsize * 3);
	rz_flag_set(ctx->core->flags, flag_name, io_va, sz);
	rz_meta_set(ctx->core->analysis, RZ_META_TYPE_DATA, io_va, sz, NULL);
	ctx->n_itabs_flagged++;
}

static void go_rtti_process_itab(GoRttiCtx *ctx, ut64 itab_raw, ut64 inter_raw,
	ut64 concrete_raw, ut64 itab_sz, ut64 fun0_off) {
	ut64 itab_io = 0;
	if (!go_rtti_to_io(ctx, itab_raw, &itab_io)) {
		return;
	}
	GoRttiTypeHdr ihdr = { 0 };
	GoRttiTypeHdr chdr = { 0 };
	char raw_iname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	char raw_cname[GO_RTTI_MAX_NAME_LEN] = { 0 };
	if (!go_rtti_read_type_hdr(ctx, inter_raw, &ihdr) ||
		!go_rtti_read_type_hdr(ctx, concrete_raw, &chdr) ||
		!go_rtti_read_type_name(ctx, &ihdr, raw_iname, sizeof(raw_iname)) ||
		!go_rtti_read_type_name(ctx, &chdr, raw_cname, sizeof(raw_cname))) {
		return;
	}
	go_rtti_flag_itab(ctx, itab_io, raw_iname, raw_cname, itab_sz);
	if (ihdr.kind == GO_KIND_INTERFACE) {
		go_rtti_recover_itab_class(ctx, itab_raw, itab_io, inter_raw, &chdr,
			raw_iname, raw_cname, fun0_off);
	}
}

static void go_rtti_recover_itabs(GoRttiCtx *ctx) {
	ut64 abi_sz = go_rtti_abi_type_size(ctx);
	if (ctx->md.is_seq) {
		if (!ctx->md.itabsize || UT64_ADD_OVFCHK(ctx->md.types, ctx->md.itaboffset)) {
			return;
		}
		ut64 cur = ctx->md.types + ctx->md.itaboffset;
		if (UT64_ADD_OVFCHK(cur, ctx->md.itabsize)) {
			return;
		}
		ut64 end = cur + ctx->md.itabsize;
		// Go 1.27+ abi.ITab: Inter(0), Type(p), Hash(2p), Fun[1](24 on 64-bit, 12 on 32-bit).
		ut64 fun0_off = ctx->ptrsize == 8 ? 24 : 12;
		ut64 base_sz = ctx->ptrsize == 8 ? 32 : 16;
		ut32 count = 0;
		while (cur < end && count < GO_RTTI_MAX_ITABS) {
			if (rz_interrupt_is_breaked(ctx->core->intr)) {
				break;
			}
			cur = go_align_up(cur, ctx->ptrsize);
			if (cur >= end || end - cur < base_sz) {
				break;
			}
			ut64 inter_raw = 0;
			ut64 concrete_raw = 0;
			ut64 fun0 = 0;
			if (!go_rtti_read_raw_word(ctx, cur, &inter_raw) ||
				!go_rtti_read_raw_word(ctx, cur + ctx->ptrsize, &concrete_raw) ||
				!go_rtti_read_raw_word(ctx, cur + fun0_off, &fun0)) {
				break;
			}
			ut64 step = base_sz;
			if (fun0 != 0) {
				ut64 n_methods = 0;
				if (!go_rtti_read_raw_word(ctx, inter_raw + abi_sz + 2 * ctx->ptrsize, &n_methods) ||
					n_methods > GO_RTTI_MAX_METHODS) {
					break;
				}
				if (n_methods > 1) {
					ut64 extra = (n_methods - 1) * ctx->ptrsize;
					if (UT64_ADD_OVFCHK(step, extra)) {
						break;
					}
					step += extra;
				}
				go_rtti_process_itab(ctx, cur, inter_raw, concrete_raw, step, fun0_off);
			}
			if (step > end - cur) {
				break;
			}
			cur += step;
			count++;
		}
		return;
	}

	// Go < 1.27 abi.ITab: Inter(0), Type(p), Hash(2p), _[4](2p+4), Fun[1](24 on 64-bit, 16 on 32-bit).
	ut64 fun0_off = ctx->ptrsize == 8 ? 24 : 16;
	ut64 n = RZ_MIN(ctx->md.itablinks_len, (ut64)GO_RTTI_MAX_ITABS);
	for (ut64 i = 0; i < n; i++) {
		if (rz_interrupt_is_breaked(ctx->core->intr)) {
			break;
		}
		ut64 itab_raw = 0;
		ut64 inter_raw = 0;
		ut64 concrete_raw = 0;
		if (!go_rtti_read_raw_word(ctx, ctx->md.itablinks_ptr + i * ctx->ptrsize, &itab_raw) ||
			!go_rtti_read_raw_word(ctx, itab_raw, &inter_raw) ||
			!go_rtti_read_raw_word(ctx, itab_raw + ctx->ptrsize, &concrete_raw)) {
			continue;
		}
		ut64 itab_sz = fun0_off;
		ut64 n_methods = 0;
		if (go_rtti_read_raw_word(ctx, inter_raw + abi_sz + 2 * ctx->ptrsize, &n_methods) &&
			n_methods > 0 && n_methods <= GO_RTTI_MAX_METHODS) {
			ut64 fun_bytes = n_methods * ctx->ptrsize;
			if (!UT64_ADD_OVFCHK(fun0_off, fun_bytes)) {
				itab_sz = fun0_off + fun_bytes;
			}
		}
		go_rtti_process_itab(ctx, itab_raw, inter_raw, concrete_raw, itab_sz, fun0_off);
	}
}

/**
 * \brief Recovers Golang RTTI type descriptors, named structs, classes, methods, and itabs.
 *
 * Locates `runtime.firstmoduledata` (by symbol or writable data section scan),
 * walks Go 1.12-1.26 `typelinks`/`itablinks` or Go 1.27+ sequential
 * `typedesclen`/`itaboffset` tables, flags discovered types (`go.type.*`) and
 * interface dispatch tables (`go.itab.*`), registers named Go structs (with
 * typed nested and pointer-to-struct members) into `RzTypeDB` without
 * overwriting existing DWARF or runtime base types, and recovers Go classes,
 * interfaces, methods (`UncommonType` and `itab`), vtables, and xrefs.
 *
 * \param core RzCore instance
 * \param hint Verified pclntab metadata from the active Go binary
 * \return Total number of recovered RTTI items
 */
RZ_IPI ut32 rz_core_analysis_recover_golang_rtti(RZ_NONNULL RzCore *core,
	RZ_NONNULL const GoRttiHint *hint) {
	rz_return_val_if_fail(core && core->io && core->flags && core->analysis && hint, 0);
	if (!hint->pclntab_vaddr || (hint->ptrsize != 4 && hint->ptrsize != 8) || !hint->nfunctab) {
		return 0;
	}

	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	ut64 baddr_shift = obj ? obj->baddr_shift : 0;

	GoRttiCtx ctx = {
		.core = core,
		.obj = obj,
		.baddr_shift = baddr_shift,
		.pclntab_raw = hint->pclntab_vaddr - baddr_shift,
		.funcnametab_raw = hint->funcnametab ? (hint->funcnametab - baddr_shift) : 0,
		.functab_raw = hint->functab ? (hint->functab - baddr_shift) : 0,
		.text_start_raw = hint->text_start ? (hint->text_start - baddr_shift) : 0,
		.text_size = hint->text_size,
		.nfunctab = hint->nfunctab,
		.ptrsize = hint->ptrsize,
		.version = hint->version,
		.big_endian = hint->big_endian,
	};

	if (!go_rtti_find_moduledata(&ctx)) {
		return 0;
	}
	if (ctx.md.text_raw && ctx.md.etext_raw > ctx.md.text_raw) {
		ctx.text_start_raw = ctx.md.text_raw;
		ctx.text_size = ctx.md.etext_raw - ctx.md.text_raw;
	}
	ctx.map_type_size = go_rtti_detect_map_type_size(&ctx);
	ctx.varint_names = go_rtti_probe_varint_names(&ctx);

	RzSetU *visited = rz_set_u_new();
	if (!visited) {
		return 0;
	}
	RzVector types_vec;
	rz_vector_init(&types_vec, sizeof(ut64), NULL, NULL);

	go_rtti_collect_types(&ctx, visited, &types_vec);

	if (rz_vector_empty(&types_vec)) {
		rz_set_u_free(visited);
		rz_vector_fini(&types_vec);
		return 0;
	}

	ctx.visited_types = visited;
	ctx.field_offset_shifted = go_rtti_detect_field_offset_shifted(&ctx, &types_vec);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	rz_flag_space_push(core->flags, RZ_FLAGS_FS_SYMBOLS);

	ut64 *td_ptr;
	rz_vector_foreach (&types_vec, td_ptr) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		GoRttiTypeHdr hdr = { 0 };
		char name[GO_RTTI_MAX_NAME_LEN] = { 0 };
		if (!go_rtti_read_type_hdr(&ctx, *td_ptr, &hdr) ||
			!go_rtti_read_type_name(&ctx, &hdr, name, sizeof(name))) {
			continue;
		}
		if (hdr.tflag & GO_TFLAG_NAMED) {
			go_rtti_set_type_flag(&ctx, *td_ptr, name);
			if (typedb && hdr.kind == GO_KIND_STRUCT) {
				go_rtti_register_struct(&ctx, typedb, *td_ptr, &hdr, name);
			}
		}
		if (hdr.tflag & GO_TFLAG_UNCOMMON) {
			go_rtti_recover_uncommon_methods(&ctx, *td_ptr, &hdr, name);
		}
	}

	go_rtti_recover_itabs(&ctx);
	rz_flag_space_pop(core->flags);
	ctx.visited_types = NULL;
	rz_set_u_free(visited);
	rz_vector_fini(&types_vec);

	RZ_LOG_INFO("golang rtti: recovered %u type flags, %u structs, %u itabs, %u classes, %u methods, %u vtables, %u xrefs\n",
		ctx.n_types_flagged, ctx.n_structs_saved, ctx.n_itabs_flagged,
		ctx.n_classes_created, ctx.n_methods_saved, ctx.n_vtables_saved, ctx.n_xrefs_saved);
	return ctx.n_types_flagged + ctx.n_structs_saved + ctx.n_itabs_flagged +
		ctx.n_classes_created + ctx.n_methods_saved + ctx.n_vtables_saved;
}
