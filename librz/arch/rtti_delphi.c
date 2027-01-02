// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_endian.h>

#define DELPHI_VMT_SLOT_SELF_PTR      0
#define DELPHI_VMT_SLOT_TYPE_INFO     4
#define DELPHI_VMT_SLOT_METHOD_TABLE  6
#define DELPHI_VMT_SLOT_CLASS_NAME    8
#define DELPHI_VMT_SLOT_INST_SIZE     9
#define DELPHI_VMT_SLOT_PARENT        10
#define DELPHI_VMT_D2_HEADER_SLOTS    19
#define DELPHI_VMT_D2009_HEADER_SLOTS 22
#define DELPHI_VMT_XE64_HEADER_SLOTS  25
#define DELPHI_TK_CLASS               7
#define DELPHI_MAX_NAME_LEN           128
#define DELPHI_MAX_INSTANCE_SIZE      0x1000000
#define DELPHI_MAX_PUBLISHED_METHODS  4096
#define DELPHI_MAX_VTABLE_METHODS     256
#define DELPHI_MAX_CLASSES            8192
#define DELPHI_MAX_DFM_BYTES          (2 * 1024 * 1024)
#define DELPHI_MAX_DFM_DEPTH          32
#define DELPHI_MAX_DFM_SUMMARY_ITEMS  16
#define DELPHI_SCAN_CHUNK_SIZE        (64 * 1024)

typedef struct delphi_class_info_t {
	ut64 self_ptr_addr;
	ut64 vmt_addr;
	ut64 method_table_addr;
	ut64 parent_ptr_addr;
	ut64 instance_size;
	ut8 header_slots;
	char *name;
} DelphiClassInfo;

static void delphi_class_info_free(void *ptr) {
	if (!ptr) {
		return;
	}
	DelphiClassInfo *info = ptr;
	free(info->name);
	free(info);
}

static bool delphi_addr_has_perm(RzAnalysis *analysis, ut64 addr, int perm) {
	RzBinSection *section = analysis->binb.get_vsect_at(analysis->binb.bin, addr);
	if (section) {
		return (section->perm & perm) == perm;
	}
	return analysis->iob.is_valid_offset(analysis->iob.io, addr, 0);
}

static bool delphi_section_scannable(const RzBinSection *section) {
	if (!section || section->is_segment || !(section->perm & RZ_PERM_R) || !RZ_MIN(section->vsize, section->size)) {
		return false;
	}
	if (RZ_STR_ISNOTEMPTY(section->name) &&
		(RZ_STR_EQ(section->name, ".rsrc") || RZ_STR_EQ(section->name, ".reloc") ||
			RZ_STR_EQ(section->name, ".idata") || RZ_STR_EQ(section->name, ".pdata") ||
			RZ_STR_EQ(section->name, ".tls") || RZ_STR_EQ(section->name, ".eh_frame") ||
			rz_str_startswith(section->name, ".debug"))) {
		return false;
	}
	return true;
}

static bool delphi_is_valid_ident_char(ut8 c, bool first) {
	if (first) {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
	}
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '_' || c == '.' || c == '$' || c == '<' || c == '>' || c == ',';
}

static RZ_OWN char *delphi_read_short_string(RzAnalysis *analysis, ut64 addr) {
	if (!addr || addr == UT64_MAX || !delphi_addr_has_perm(analysis, addr, RZ_PERM_R)) {
		return NULL;
	}
	ut8 buf[DELPHI_MAX_NAME_LEN + 1] = { 0 };
	if (!analysis->iob.read_at(analysis->iob.io, addr, buf, 1)) {
		return NULL;
	}
	const ut8 len = buf[0];
	if (len < 1 || len > DELPHI_MAX_NAME_LEN) {
		return NULL;
	}
	if (!analysis->iob.read_at(analysis->iob.io, addr + 1, buf, len)) {
		return NULL;
	}
	for (ut8 i = 0; i < len; i++) {
		if (!delphi_is_valid_ident_char(buf[i], i == 0)) {
			return NULL;
		}
	}
	return rz_str_ndup((const char *)buf, len);
}

static bool delphi_read_slot(RVTableContext *context, ut64 base, ut32 slot, ut64 *out) {
	ut64 offset = (ut64)slot * context->word_size;
	if (UT64_ADD_OVFCHK(base, offset)) {
		return false;
	}
	return context->read_addr(context->analysis, base + offset, out);
}

static bool delphi_is_vmt_header_delta(ut64 delta, ut8 word_size) {
	if (!word_size || (delta % word_size) != 0) {
		return false;
	}
	const ut64 slots = delta / word_size;
	return slots == DELPHI_VMT_D2_HEADER_SLOTS ||
		slots == DELPHI_VMT_D2009_HEADER_SLOTS ||
		slots == DELPHI_VMT_XE64_HEADER_SLOTS;
}

static RZ_OWN DelphiClassInfo *delphi_parse_vmt(RVTableContext *context, ut64 self_ptr_addr, ut64 self_ptr) {
	if (self_ptr <= self_ptr_addr || !delphi_is_vmt_header_delta(self_ptr - self_ptr_addr, context->word_size)) {
		return NULL;
	}

	ut64 type_info = 0;
	ut64 method_table = 0;
	ut64 class_name_ptr = 0;
	ut64 inst_size = 0;
	ut64 parent_ptr = 0;
	if (!delphi_read_slot(context, self_ptr_addr, DELPHI_VMT_SLOT_TYPE_INFO, &type_info) ||
		!delphi_read_slot(context, self_ptr_addr, DELPHI_VMT_SLOT_METHOD_TABLE, &method_table) ||
		!delphi_read_slot(context, self_ptr_addr, DELPHI_VMT_SLOT_CLASS_NAME, &class_name_ptr) ||
		!delphi_read_slot(context, self_ptr_addr, DELPHI_VMT_SLOT_INST_SIZE, &inst_size) ||
		!delphi_read_slot(context, self_ptr_addr, DELPHI_VMT_SLOT_PARENT, &parent_ptr)) {
		return NULL;
	}

	if (inst_size < context->word_size || inst_size > DELPHI_MAX_INSTANCE_SIZE) {
		return NULL;
	}

	char *class_name = delphi_read_short_string(context->analysis, class_name_ptr);
	if (!class_name) {
		return NULL;
	}

	if (type_info) {
		ut8 kind = 0;
		if (!delphi_addr_has_perm(context->analysis, type_info, RZ_PERM_R) ||
			!context->analysis->iob.read_at(context->analysis->iob.io, type_info, &kind, 1) ||
			kind != DELPHI_TK_CLASS) {
			free(class_name);
			return NULL;
		}
		char *ti_name = delphi_read_short_string(context->analysis, type_info + 1);
		if (!ti_name || RZ_STR_NE(ti_name, class_name)) {
			free(ti_name);
			free(class_name);
			return NULL;
		}
		free(ti_name);
	} else {
		// Without TTypeInfo, require vmtDestroy (slot immediately preceding vmt_addr) to be executable
		ut64 destroy_addr = 0;
		if (!context->read_addr(context->analysis, self_ptr - context->word_size, &destroy_addr) ||
			!destroy_addr || !delphi_addr_has_perm(context->analysis, destroy_addr, RZ_PERM_X)) {
			free(class_name);
			return NULL;
		}
	}

	DelphiClassInfo *info = RZ_NEW0(DelphiClassInfo);
	if (!info) {
		free(class_name);
		return NULL;
	}
	info->self_ptr_addr = self_ptr_addr;
	info->vmt_addr = self_ptr;
	info->method_table_addr = method_table;
	info->parent_ptr_addr = parent_ptr;
	info->instance_size = inst_size;
	info->header_slots = (ut8)((self_ptr - self_ptr_addr) / context->word_size);
	info->name = class_name;
	return info;
}

static RzAnalysisClassErr delphi_class_method_set(RZ_NONNULL RzAnalysis *analysis,
	RZ_NONNULL const char *class_name, RZ_NONNULL RzAnalysisMethod *meth) {
	char *saved = meth->real_name;
	char *escaped = NULL;
	if (saved && strchr(saved, ',')) {
		char *dup = rz_str_dup(saved);
		escaped = dup ? rz_str_replace(dup, ",", "#_#", 1) : NULL;
		if (!escaped) {
			return RZ_ANALYSIS_CLASS_ERR_OTHER;
		}
		meth->real_name = escaped;
	}
	RzAnalysisClassErr err = rz_analysis_class_method_set(analysis, class_name, meth);
	free(escaped);
	meth->real_name = saved;
	return err;
}

static void delphi_register_published_methods(RVTableContext *context, const DelphiClassInfo *info) {
	if (!info->method_table_addr || !delphi_addr_has_perm(context->analysis, info->method_table_addr, RZ_PERM_R)) {
		return;
	}
	ut8 hdr[sizeof(ut16)] = { 0 };
	if (!context->analysis->iob.read_at(context->analysis->iob.io, info->method_table_addr, hdr, sizeof(hdr))) {
		return;
	}
	const bool be = context->analysis->big_endian;
	ut16 count = be ? rz_read_be16(hdr) : rz_read_le16(hdr);
	if (count > DELPHI_MAX_PUBLISHED_METHODS) {
		count = DELPHI_MAX_PUBLISHED_METHODS;
	}

	ut64 cur = info->method_table_addr + sizeof(ut16);
	const ut32 fixed_hdr = (ut32)sizeof(ut16) + context->word_size;
	for (ut16 i = 0; i < count; i++) {
		ut8 entry_sz_buf[sizeof(ut16)] = { 0 };
		if (!context->analysis->iob.read_at(context->analysis->iob.io, cur, entry_sz_buf, sizeof(entry_sz_buf))) {
			break;
		}
		ut16 entry_size = be ? rz_read_be16(entry_sz_buf) : rz_read_le16(entry_sz_buf);
		if (entry_size < fixed_hdr + 1) {
			break;
		}
		ut64 code_addr = 0;
		if (!context->read_addr(context->analysis, cur + sizeof(ut16), &code_addr)) {
			break;
		}
		char *mname = delphi_read_short_string(context->analysis, cur + fixed_hdr);
		if (mname && code_addr && delphi_addr_has_perm(context->analysis, code_addr, RZ_PERM_X) &&
			!rz_analysis_class_method_exists_by_addr(context->analysis, info->name, code_addr)) {
			RzAnalysisMethod method = {
				.name = mname,
				.real_name = rz_str_dup(mname),
				.addr = code_addr,
				.vtable_offset = -1,
				.method_type = RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
			};
			delphi_class_method_set(context->analysis, info->name, &method);
			rz_analysis_class_method_fini(&method);
		} else {
			free(mname);
		}
		if (UT64_ADD_OVFCHK(cur, entry_size)) {
			break;
		}
		cur += entry_size;
	}
}

static void delphi_register_tobject_methods(RVTableContext *context, const DelphiClassInfo *info, RZ_NULLABLE const DelphiClassInfo *parent) {
	// Standard TObject virtual slots start at slot 11 right after vmtParent (slot 10):
	// - Delphi 2-2007 (19 header slots): slots 11..18 = SafeCallException..Destroy
	// - Delphi 2009+/XE2+/64-bit (22 or 25 header slots): slots 11..21 = Equals..Destroy
	//   (25-slot 64-bit VMTs append 3 trailing slots after Destroy at slots 22..24).
	static const char *const tobject_slots_d2009[] = {
		"Equals",
		"GetHashCode",
		"ToString",
		"SafeCallException",
		"AfterConstruction",
		"BeforeDestruction",
		"Dispatch",
		"DefaultHandler",
		"NewInstance",
		"FreeInstance",
		"Destroy",
	};
	const bool has_d2009_slots = info->header_slots >= DELPHI_VMT_D2009_HEADER_SLOTS;
	const size_t start_name_idx = has_d2009_slots ? 0 : 3;
	const size_t slot_count = RZ_ARRAY_SIZE(tobject_slots_d2009) - start_name_idx;
	const ut8 w = context->word_size;

	for (size_t k = slot_count; k > 0; k--) {
		const size_t i = k - 1;
		const size_t slot_idx = DELPHI_VMT_SLOT_PARENT + 1 + i;
		if (slot_idx >= info->header_slots) {
			continue;
		}
		ut64 target = 0;
		if (!delphi_read_slot(context, info->self_ptr_addr, (ut32)slot_idx, &target) || !target ||
			!delphi_addr_has_perm(context->analysis, target, RZ_PERM_X)) {
			continue;
		}
		// On subclasses, only register slots that override the parent's implementation
		if (parent && slot_idx < parent->header_slots) {
			ut64 parent_target = 0;
			if (delphi_read_slot(context, parent->self_ptr_addr, (ut32)slot_idx, &parent_target) &&
				parent_target == target) {
				continue;
			}
		}
		if (rz_analysis_class_method_exists_by_addr(context->analysis, info->name, target)) {
			continue;
		}
		const char *mname = tobject_slots_d2009[start_name_idx + i];
		const bool is_destroy = (k == slot_count);
		const st64 vtoff = -((st64)(info->header_slots - slot_idx) * (st64)w);
		RzAnalysisMethod method = {
			.name = rz_str_dup(mname),
			.real_name = rz_str_dup(mname),
			.addr = target,
			.vtable_offset = vtoff,
			.method_type = is_destroy ? RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR : RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
		};
		delphi_class_method_set(context->analysis, info->name, &method);
		rz_analysis_class_method_fini(&method);
	}
}

static void delphi_register_vtable(RVTableContext *context, const DelphiClassInfo *info) {
	ut32 vcount = 0;
	ut64 cur = info->vmt_addr;
	while (vcount < DELPHI_MAX_VTABLE_METHODS) {
		ut64 target = 0;
		if (!context->read_addr(context->analysis, cur, &target) || !target ||
			!delphi_addr_has_perm(context->analysis, target, RZ_PERM_X)) {
			break;
		}
		if (!rz_analysis_class_method_exists_by_addr(context->analysis, info->name, target)) {
			char *mname = rz_str_newf("vmethod_%" PFMT32u, vcount);
			if (mname) {
				RzAnalysisMethod method = {
					.name = mname,
					.real_name = rz_str_dup(mname),
					.addr = target,
					.vtable_offset = (st64)vcount * context->word_size,
					.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
				};
				delphi_class_method_set(context->analysis, info->name, &method);
				rz_analysis_class_method_fini(&method);
			}
		}
		vcount++;
		if (UT64_ADD_OVFCHK(cur, context->word_size)) {
			break;
		}
		cur += context->word_size;
	}

	RzAnalysisVTable vtable = {
		.addr = info->vmt_addr,
		.offset = 0,
		.size = (ut64)vcount * context->word_size,
	};
	rz_analysis_class_vtable_set(context->analysis, info->name, &vtable);
	rz_analysis_class_vtable_fini(&vtable);
}

static void delphi_scan_range(RVTableContext *context, ut64 start, ut64 end, RzPVector /*<DelphiClassInfo *>*/ *classes, HtUP /*<DelphiClassInfo *>*/ *by_vmt) {
	const ut8 w = context->word_size;
	if ((w != 4 && w != 8) || start >= end || end - start < w) {
		return;
	}
	ut64 cur = start;
	const ut64 rem_align = start % w;
	if (rem_align) {
		const ut64 pad = w - rem_align;
		if (UT64_ADD_OVFCHK(start, pad)) {
			return;
		}
		cur = start + pad;
	}
	if (cur >= end || end - cur < w) {
		return;
	}
	const bool be = context->analysis->big_endian;
	ut8 *chunk = malloc(DELPHI_SCAN_CHUNK_SIZE);
	if (!chunk) {
		return;
	}

	while (cur < end && end - cur >= w && rz_pvector_len(classes) < DELPHI_MAX_CLASSES) {
		if (rz_interrupt_is_breaked(context->analysis->intr)) {
			break;
		}
		const ut64 remaining = end - cur;
		const size_t to_read = (size_t)RZ_MIN(remaining, (ut64)DELPHI_SCAN_CHUNK_SIZE);
		if (!context->analysis->iob.read_at(context->analysis->iob.io, cur, chunk, to_read)) {
			break;
		}
		for (size_t off = 0; off + w <= to_read && rz_pvector_len(classes) < DELPHI_MAX_CLASSES; off += w) {
			const ut64 slot_addr = cur + off;
			const ut64 word = w == 8
				? (be ? rz_read_at_be64(chunk, off) : rz_read_at_le64(chunk, off))
				: (be ? (ut64)rz_read_at_be32(chunk, off) : (ut64)rz_read_at_le32(chunk, off));
			if (word <= slot_addr || !delphi_is_vmt_header_delta(word - slot_addr, w)) {
				continue;
			}
			if (ht_up_find(by_vmt, word, NULL)) {
				continue;
			}
			DelphiClassInfo *info = delphi_parse_vmt(context, slot_addr, word);
			if (!info) {
				continue;
			}
			if (!rz_pvector_push(classes, info)) {
				delphi_class_info_free(info);
				break;
			}
			if (!ht_up_insert(by_vmt, info->vmt_addr, info)) {
				rz_pvector_pop(classes);
				delphi_class_info_free(info);
				break;
			}
		}
		if (UT64_ADD_OVFCHK(cur, to_read)) {
			break;
		}
		cur += to_read;
	}
	free(chunk);
}

typedef struct delphi_dfm_ctx_t {
	RzAnalysis *analysis;
	const ut8 *buf;
	size_t len;
	size_t pos;
	const char *root_class;
	ut32 object_count;
	ut32 event_count;
	RzStrBuf summary;
	ut32 summary_items;
} DelphiDfmCtx;

static bool dfm_read_u8(DelphiDfmCtx *ctx, ut8 *out) {
	if (ctx->pos >= ctx->len) {
		return false;
	}
	*out = ctx->buf[ctx->pos++];
	return true;
}

static bool dfm_skip(DelphiDfmCtx *ctx, size_t n) {
	if (n > ctx->len - ctx->pos) {
		return false;
	}
	ctx->pos += n;
	return true;
}

static RZ_OWN char *dfm_read_short_str(DelphiDfmCtx *ctx) {
	ut8 slen = 0;
	if (!dfm_read_u8(ctx, &slen) || slen > ctx->len - ctx->pos) {
		return NULL;
	}
	char *s = rz_str_ndup((const char *)(ctx->buf + ctx->pos), slen);
	ctx->pos += slen;
	return s;
}

static bool dfm_read_val(DelphiDfmCtx *ctx, RZ_NULLABLE char **out_ident_or_str, ut32 depth);

static bool dfm_skip_props(DelphiDfmCtx *ctx, ut32 depth) {
	if (depth >= DELPHI_MAX_DFM_DEPTH) {
		return false;
	}
	while (ctx->pos < ctx->len) {
		ut8 nlen = ctx->buf[ctx->pos];
		if (!nlen) {
			ctx->pos++;
			return true;
		}
		char *pname = dfm_read_short_str(ctx);
		free(pname);
		if (!dfm_read_val(ctx, NULL, depth + 1)) {
			return false;
		}
	}
	return false;
}

static bool dfm_read_val(DelphiDfmCtx *ctx, RZ_NULLABLE char **out_ident_or_str, ut32 depth) {
	if (depth >= DELPHI_MAX_DFM_DEPTH) {
		return false;
	}
	ut8 tag = 0;
	if (!dfm_read_u8(ctx, &tag)) {
		return false;
	}
	switch (tag) {
	case 0: // vaNull
	case 8: // vaFalse
	case 9: // vaTrue
	case 13: // vaNil
		return true;
	case 1: // vaList
		while (ctx->pos < ctx->len && ctx->buf[ctx->pos] != 0) {
			if (!dfm_read_val(ctx, NULL, depth + 1)) {
				return false;
			}
		}
		return dfm_skip(ctx, 1);
	case 2: // vaInt8
		return dfm_skip(ctx, 1);
	case 3: // vaInt16
		return dfm_skip(ctx, 2);
	case 4: // vaInt32
	case 15: // vaSingle
		return dfm_skip(ctx, 4);
	case 5: // vaExtended
		return dfm_skip(ctx, 10);
	case 6: // vaString
	case 7: // vaIdent
	{
		char *s = dfm_read_short_str(ctx);
		if (!s) {
			return false;
		}
		if (out_ident_or_str && tag == 7) {
			*out_ident_or_str = s;
		} else if (out_ident_or_str && tag == 6) {
			*out_ident_or_str = s;
		} else {
			free(s);
		}
		return true;
	}
	case 10: // vaBinary
	case 12: // vaLString
	case 20: // vaUTF8String
	{
		if (ctx->len - ctx->pos < sizeof(ut32)) {
			return false;
		}
		ut32 blen = rz_read_le32(ctx->buf + ctx->pos);
		ctx->pos += sizeof(ut32);
		if (blen > ctx->len - ctx->pos) {
			return false;
		}
		if (out_ident_or_str && tag != 10 && blen > 0 && blen <= 128) {
			*out_ident_or_str = rz_str_ndup((const char *)(ctx->buf + ctx->pos), blen);
		}
		ctx->pos += blen;
		return true;
	}
	case 11: // vaSet
		while (ctx->pos < ctx->len) {
			ut8 elen = ctx->buf[ctx->pos++];
			if (!elen) {
				return true;
			}
			if (!dfm_skip(ctx, elen)) {
				return false;
			}
		}
		return false;
	case 14: // vaCollection
		while (ctx->pos < ctx->len) {
			ut8 next = ctx->buf[ctx->pos];
			if (!next) {
				ctx->pos++;
				return true;
			}
			if (next == 2 || next == 3 || next == 4) {
				if (!dfm_read_val(ctx, NULL, depth + 1)) {
					return false;
				}
			}
			if (ctx->pos >= ctx->len || ctx->buf[ctx->pos] != 1) {
				return false;
			}
			ctx->pos++;
			if (!dfm_skip_props(ctx, depth + 1)) {
				return false;
			}
		}
		return false;
	case 16: // vaCurrency
	case 17: // vaDate
	case 19: // vaInt64
		return dfm_skip(ctx, 8);
	case 18: // vaWString (UTF-16LE character count)
	{
		if (ctx->len - ctx->pos < sizeof(ut32)) {
			return false;
		}
		ut32 wlen = rz_read_le32(ctx->buf + ctx->pos);
		ctx->pos += sizeof(ut32);
		if (wlen > (ctx->len - ctx->pos) / 2) {
			return false;
		}
		if (out_ident_or_str && wlen > 0 && wlen <= 128) {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			for (ut32 i = 0; i < wlen; i++) {
				ut16 ch = rz_read_le16(ctx->buf + ctx->pos + (size_t)i * 2);
				if (ch >= 0x20 && ch < 0x7f) {
					char c = (char)ch;
					rz_strbuf_append_n(&sb, &c, 1);
				}
			}
			if (!rz_strbuf_is_empty(&sb)) {
				*out_ident_or_str = rz_strbuf_drain_nofree(&sb);
			}
			rz_strbuf_fini(&sb);
		}
		ctx->pos += (size_t)wlen * 2;
		return true;
	}
	default:
		return false;
	}
}

static bool dfm_parse_object(DelphiDfmCtx *ctx, ut32 depth) {
	if (depth >= DELPHI_MAX_DFM_DEPTH || ctx->pos >= ctx->len) {
		return false;
	}
	// Optional filer prefix byte (0xf0..0xff)
	if ((ctx->buf[ctx->pos] & 0xf0) == 0xf0) {
		ut8 prefix = ctx->buf[ctx->pos++];
		if ((prefix & 0x04) && !dfm_read_val(ctx, NULL, depth + 1)) {
			return false;
		}
	}
	char *cls_name = dfm_read_short_str(ctx);
	char *obj_name = dfm_read_short_str(ctx);
	if (!cls_name || !obj_name) {
		free(cls_name);
		free(obj_name);
		return false;
	}
	if (!ctx->root_class) {
		ctx->root_class = cls_name;
	}
	ctx->object_count++;

	// Properties list terminated by 0-length ShortString
	bool ok = true;
	while (ctx->pos < ctx->len) {
		if (!ctx->buf[ctx->pos]) {
			ctx->pos++;
			break;
		}
		char *pname = dfm_read_short_str(ctx);
		if (!pname) {
			ok = false;
			break;
		}
		const bool is_event = rz_str_startswith(pname, "On") && pname[2] >= 'A' && pname[2] <= 'Z';
		const bool is_caption = RZ_STR_EQ(pname, "Caption") || RZ_STR_EQ(pname, "Text");
		char *val_str = NULL;
		const ut8 val_tag = ctx->pos < ctx->len ? ctx->buf[ctx->pos] : 0;
		if (!dfm_read_val(ctx, (is_event || is_caption) ? &val_str : NULL, depth + 1)) {
			free(pname);
			free(val_str);
			ok = false;
			break;
		}
		if (is_event && val_tag == 7 && RZ_STR_ISNOTEMPTY(val_str)) {
			ctx->event_count++;
			if (ctx->summary_items < DELPHI_MAX_DFM_SUMMARY_ITEMS) {
				if (ctx->summary_items > 0) {
					rz_strbuf_append(&ctx->summary, ", ");
				}
				rz_strbuf_appendf(&ctx->summary, "%s.%s=%s", obj_name, pname, val_str);
				ctx->summary_items++;
			}
			RzAnalysisMethod method;
			if (ctx->root_class &&
				rz_analysis_class_method_get(ctx->analysis, ctx->root_class, val_str, &method) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
				if (method.addr && !rz_meta_get_string(ctx->analysis, RZ_META_TYPE_COMMENT, method.addr)) {
					char *cmt = rz_str_newf("Delphi DFM event: %s.%s.%s = %s", ctx->root_class, obj_name, pname, val_str);
					if (cmt) {
						rz_meta_set_string(ctx->analysis, RZ_META_TYPE_COMMENT, method.addr, cmt);
						free(cmt);
					}
				}
				rz_analysis_class_method_fini(&method);
			}
		} else if (is_caption && depth == 0 && RZ_STR_ISNOTEMPTY(val_str) &&
			ctx->summary_items < DELPHI_MAX_DFM_SUMMARY_ITEMS) {
			if (ctx->summary_items > 0) {
				rz_strbuf_append(&ctx->summary, ", ");
			}
			rz_strbuf_appendf(&ctx->summary, "%s=\"%s\"", pname, val_str);
			ctx->summary_items++;
		}
		free(pname);
		free(val_str);
	}

	// Child objects list terminated by 0 byte
	while (ok && ctx->pos < ctx->len) {
		if (!ctx->buf[ctx->pos]) {
			ctx->pos++;
			break;
		}
		if (!dfm_parse_object(ctx, depth + 1)) {
			ok = false;
			break;
		}
	}

	if (ctx->root_class != cls_name) {
		free(cls_name);
	}
	free(obj_name);
	return ok;
}

static void delphi_parse_dfm_resources(RzAnalysis *analysis, RzBinObject *obj) {
	if (!obj->resources) {
		return;
	}
	void **it;
	rz_pvector_foreach (obj->resources, it) {
		const RzBinResource *res = *it;
		if (!res || res->size < 8 || res->size > DELPHI_MAX_DFM_BYTES || !res->vaddr ||
			!delphi_addr_has_perm(analysis, res->vaddr, RZ_PERM_R)) {
			continue;
		}
		ut8 magic[4] = { 0 };
		if (!analysis->iob.read_at(analysis->iob.io, res->vaddr, magic, sizeof(magic)) ||
			memcmp(magic, "TPF0", 4) != 0) {
			continue;
		}
		ut8 *buf = malloc(res->size);
		if (!buf) {
			continue;
		}
		if (!analysis->iob.read_at(analysis->iob.io, res->vaddr, buf, (int)res->size)) {
			free(buf);
			continue;
		}
		DelphiDfmCtx ctx = {
			.analysis = analysis,
			.buf = buf,
			.len = res->size,
			.pos = 4,
		};
		rz_strbuf_init(&ctx.summary);
		dfm_parse_object(&ctx, 0);
		if (ctx.root_class && !rz_meta_get_string(analysis, RZ_META_TYPE_COMMENT, res->vaddr)) {
			char *cmt = !rz_strbuf_is_empty(&ctx.summary)
				? rz_str_newf("Delphi DFM %s (%u objects, %u events): %s",
					  ctx.root_class, ctx.object_count, ctx.event_count, rz_strbuf_get(&ctx.summary))
				: rz_str_newf("Delphi DFM %s (%u objects, %u events)",
					  ctx.root_class, ctx.object_count, ctx.event_count);
			if (cmt) {
				rz_meta_set_string(analysis, RZ_META_TYPE_COMMENT, res->vaddr, cmt);
				free(cmt);
			}
		}
		free((char *)ctx.root_class);
		rz_strbuf_fini(&ctx.summary);
		free(buf);
	}
}

/**
 * \brief Recover Delphi / Borland VMT classes and report whether any were found.
 *
 * \param analysis The RzAnalysis instance.
 * \return true if at least one Delphi class was recovered.
 */
RZ_IPI bool rz_analysis_rtti_delphi_recover(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, false);

	RVTableContext context;
	if (!rz_analysis_vtable_begin(analysis, &context)) {
		return false;
	}

	RzBinObject *obj = analysis->binb.bin ? rz_bin_cur_object(analysis->binb.bin) : NULL;
	const RzPVector /*<RzBinSection *>*/ *sections = obj ? analysis->binb.get_sections(obj) : NULL;
	if (!sections) {
		return false;
	}

	RzPVector /*<DelphiClassInfo *>*/ *classes = rz_pvector_new(delphi_class_info_free);
	HtUP /*<DelphiClassInfo *>*/ *by_vmt = ht_up_new(NULL, NULL);
	if (!classes || !by_vmt) {
		rz_pvector_free(classes);
		ht_up_free(by_vmt);
		return false;
	}

	rz_interrupt_break_push(analysis->intr, NULL, NULL);

	void **iter;
	rz_pvector_foreach (sections, iter) {
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}
		RzBinSection *section = *iter;
		if (!delphi_section_scannable(section)) {
			continue;
		}
		const ut64 min_vmt = (ut64)DELPHI_VMT_D2_HEADER_SLOTS * context.word_size;
		const ut64 scan_size = RZ_MIN(section->vsize, section->size);
		const ut64 vaddr = rz_bin_object_addr_with_base(obj, section->vaddr);
		if (scan_size < min_vmt || UT64_ADD_OVFCHK(vaddr, scan_size)) {
			continue;
		}
		delphi_scan_range(&context, vaddr, vaddr + scan_size, classes, by_vmt);
	}

	const bool recovered = !rz_pvector_empty(classes);

	rz_pvector_foreach (classes, iter) {
		DelphiClassInfo *info = *iter;
		rz_analysis_class_create(analysis, info->name);
		delphi_register_vtable(&context, info);
		delphi_register_published_methods(&context, info);
	}

	rz_pvector_foreach (classes, iter) {
		DelphiClassInfo *info = *iter;
		DelphiClassInfo *parent = NULL;
		if (info->parent_ptr_addr && delphi_addr_has_perm(analysis, info->parent_ptr_addr, RZ_PERM_R)) {
			ut64 parent_vmt = 0;
			if (context.read_addr(analysis, info->parent_ptr_addr, &parent_vmt)) {
				DelphiClassInfo *cand = ht_up_find(by_vmt, parent_vmt, NULL);
				if (cand && RZ_STR_NE(cand->name, info->name)) {
					parent = cand;
				}
			}
		}
		if (parent) {
			RzAnalysisBaseClass base = {
				.class_name = rz_str_dup(parent->name),
				.offset = 0,
			};
			rz_analysis_class_base_set(analysis, info->name, &base);
			rz_analysis_class_base_fini(&base);
		}
		delphi_register_tobject_methods(&context, info, parent);
	}

	delphi_parse_dfm_resources(analysis, obj);

	rz_interrupt_break_pop(analysis->intr);
	ht_up_free(by_vmt);
	rz_pvector_free(classes);
	return recovered;
}

/**
 * \brief Recover Delphi / Borland VMT classes, inheritance links, and published methods.
 *
 * Scans readable binary sections for Delphi VMT self-pointer headers (supporting
 * 32-bit Delphi 2-2007, 32-bit Delphi 2009+, and 64-bit Delphi XE2+ layouts) and
 * registers discovered classes, parent links, vtables, and published methods in
 * RzAnalysis.
 *
 * \param analysis The RzAnalysis instance.
 */
RZ_API void rz_analysis_rtti_delphi(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_if_fail(analysis);
	(void)rz_analysis_rtti_delphi_recover(analysis);
}
