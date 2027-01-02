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
#define DELPHI_MAX_PKG_UNITS          4096
#define DELPHI_MAX_PKG_BYTES          (256 * 1024)
#define DELPHI_MAX_INIT_UNITS         4096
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

static void delphi_parse_packageinfo(RzAnalysis *analysis, RzBinObject *obj) {
	if (!obj->resources) {
		return;
	}
	void **it;
	rz_pvector_foreach (obj->resources, it) {
		const RzBinResource *res = *it;
		if (!res || RZ_STR_ISEMPTY(res->name) || !RZ_STR_EQ(res->name, "PACKAGEINFO") ||
			res->size < 12 || res->size > DELPHI_MAX_PKG_BYTES || !res->vaddr ||
			!delphi_addr_has_perm(analysis, res->vaddr, RZ_PERM_R)) {
			continue;
		}
		ut8 *buf = malloc(res->size);
		if (!buf) {
			return;
		}
		if (!analysis->iob.read_at(analysis->iob.io, res->vaddr, buf, (int)res->size)) {
			free(buf);
			return;
		}
		const size_t sz = res->size;
		const ut32 req_cnt = rz_read_le32(buf + 4);
		size_t pos = 8;
		bool ok = req_cnt <= DELPHI_MAX_PKG_UNITS;
		for (ut32 i = 0; ok && i < req_cnt; i++) {
			const ut8 *nul = pos < sz ? memchr(buf + pos, 0, sz - pos) : NULL;
			if (!nul) {
				ok = false;
				break;
			}
			pos = (size_t)(nul - buf) + 1;
		}
		if (!ok || pos + sizeof(ut32) > sz) {
			free(buf);
			return;
		}
		ut32 unit_cnt = rz_read_le32(buf + pos);
		pos += sizeof(ut32);
		if (!unit_cnt || unit_cnt > DELPHI_MAX_PKG_UNITS) {
			free(buf);
			return;
		}
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		const char *main_unit = NULL;
		ut32 parsed = 0;
		for (ut32 i = 0; i < unit_cnt && pos + 2 < sz; i++) {
			const ut8 uflags = buf[pos];
			pos += 2; // unit flags + hash code
			const ut8 *nul = memchr(buf + pos, 0, sz - pos);
			if (!nul) {
				break;
			}
			const char *uname = (const char *)(buf + pos);
			if (RZ_STR_ISNOTEMPTY(uname)) {
				if ((uflags & 0x01) && !main_unit) {
					main_unit = uname;
				}
				if (parsed > 0) {
					rz_strbuf_append(&sb, ", ");
				}
				rz_strbuf_append(&sb, uname);
				parsed++;
			}
			pos = (size_t)(nul - buf) + 1;
		}
		if (parsed > 0 && !rz_meta_get_string(analysis, RZ_META_TYPE_COMMENT, res->vaddr)) {
			char *cmt = main_unit
				? rz_str_newf("Delphi PACKAGEINFO (project %s, %u units): %s", main_unit, parsed, rz_strbuf_get(&sb))
				: rz_str_newf("Delphi PACKAGEINFO (%u units): %s", parsed, rz_strbuf_get(&sb));
			if (cmt) {
				rz_meta_set_string(analysis, RZ_META_TYPE_COMMENT, res->vaddr, cmt);
				free(cmt);
			}
		}
		rz_strbuf_fini(&sb);
		free(buf);
		break;
	}
}

static ut64 delphi_find_init_table_at_entry(RVTableContext *context, ut64 entry_va) {
	if (!entry_va || !delphi_addr_has_perm(context->analysis, entry_va, RZ_PERM_X)) {
		return 0;
	}
	ut8 code[64] = { 0 };
	if (!context->analysis->iob.read_at(context->analysis->iob.io, entry_va, code, sizeof(code))) {
		return 0;
	}
	const ut8 w = context->word_size;
	if (w == 4) {
		// 32-bit Delphi entry0: mov eax, <InitTable> (b8 <imm32>); call @InitExe (e8 <rel32>)
		for (size_t i = 0; i + 10 <= sizeof(code); i++) {
			if (code[i] == 0xb8 && code[i + 5] == 0xe8) {
				ut64 cand = rz_read_le32(code + i + 1);
				if (cand && delphi_addr_has_perm(context->analysis, cand, RZ_PERM_R)) {
					return cand;
				}
			}
		}
	} else if (w == 8) {
		// 64-bit Delphi entry0: lea rcx, [rip + disp32] (48 8d 0d <disp32>); call @InitExe (e8 <rel32>)
		for (size_t i = 0; i + 12 <= sizeof(code); i++) {
			if (code[i] == 0x48 && code[i + 1] == 0x8d && code[i + 2] == 0x0d && code[i + 7] == 0xe8) {
				st32 disp = (st32)rz_read_le32(code + i + 3);
				ut64 next_rip = entry_va + i + 7;
				ut64 cand = (ut64)((st64)next_rip + disp);
				if (cand && delphi_addr_has_perm(context->analysis, cand, RZ_PERM_R)) {
					return cand;
				}
			}
		}
	}
	return 0;
}

static void delphi_recover_init_table(RVTableContext *context, RzBinObject *obj) {
	if (!obj->entries || rz_pvector_empty(obj->entries)) {
		return;
	}
	const RzBinAddr *entry = rz_pvector_at(obj->entries, 0);
	if (!entry) {
		return;
	}
	const ut64 init_table_va = delphi_find_init_table_at_entry(context, entry->vaddr);
	if (!init_table_va) {
		return;
	}
	const ut8 w = context->word_size;
	ut64 unit_count = 0;
	ut64 unit_info_ptr = 0;
	if (!context->read_addr(context->analysis, init_table_va, &unit_count) ||
		!context->read_addr(context->analysis, init_table_va + w, &unit_info_ptr) ||
		!unit_count || unit_count > DELPHI_MAX_INIT_UNITS ||
		!unit_info_ptr || !delphi_addr_has_perm(context->analysis, unit_info_ptr, RZ_PERM_R)) {
		return;
	}

	ut64 valid_funcs = 0;
	ut64 cur = unit_info_ptr;
	for (ut64 i = 0; i < unit_count; i++) {
		ut64 init_fn = 0;
		ut64 fini_fn = 0;
		if (UT64_ADD_OVFCHK(cur, (ut64)2 * w) ||
			!context->read_addr(context->analysis, cur, &init_fn) ||
			!context->read_addr(context->analysis, cur + w, &fini_fn)) {
			break;
		}
		if (init_fn && delphi_addr_has_perm(context->analysis, init_fn, RZ_PERM_X)) {
			valid_funcs++;
			if (context->analysis->flb.set && context->analysis->flb.f) {
				char *fname = rz_str_newf("delphi.init.%" PFMT64u, i);
				if (fname) {
					context->analysis->flb.set(context->analysis->flb.f, fname, init_fn, 0);
					free(fname);
				}
			}
		}
		if (fini_fn && delphi_addr_has_perm(context->analysis, fini_fn, RZ_PERM_X)) {
			valid_funcs++;
			if (context->analysis->flb.set && context->analysis->flb.f) {
				char *fname = rz_str_newf("delphi.fini.%" PFMT64u, i);
				if (fname) {
					context->analysis->flb.set(context->analysis->flb.f, fname, fini_fn, 0);
					free(fname);
				}
			}
		}
		cur += (ut64)2 * w;
	}

	if (valid_funcs > 0 && !rz_meta_get_string(context->analysis, RZ_META_TYPE_COMMENT, init_table_va)) {
		char *cmt = rz_str_newf("Delphi InitTable (%" PFMT64u " units, %" PFMT64u " init/fini handlers)", unit_count, valid_funcs);
		if (cmt) {
			rz_meta_set_string(context->analysis, RZ_META_TYPE_COMMENT, init_table_va, cmt);
			free(cmt);
		}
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

	delphi_parse_packageinfo(analysis, obj);
	delphi_recover_init_table(&context, obj);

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
