// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#define SWIFT5_DESC_KIND_MASK      0x1fU
#define SWIFT5_DESC_KIND_MODULE    0U
#define SWIFT5_DESC_KIND_EXTENSION 1U
#define SWIFT5_DESC_KIND_ANONYMOUS 2U
#define SWIFT5_DESC_KIND_PROTOCOL  3U
#define SWIFT5_DESC_KIND_OPAQUE    4U
#define SWIFT5_DESC_KIND_CLASS     16U
#define SWIFT5_DESC_KIND_STRUCT    17U
#define SWIFT5_DESC_KIND_ENUM      18U

#define SWIFT5_DESC_FLAG_GENERIC    (1U << 7)
#define SWIFT5_TYPE_INIT_SHIFT      16U
#define SWIFT5_TYPE_INIT_MASK       0x3U
#define SWIFT5_TYPE_INIT_SINGLETON  1U
#define SWIFT5_TYPE_INIT_FOREIGN    2U
#define SWIFT5_CLASS_FLAG_RESILIENT (1U << 29)
#define SWIFT5_CLASS_FLAG_OVERRIDE  (1U << 30)
#define SWIFT5_CLASS_FLAG_VTABLE    (1U << 31)

#define SWIFT5_CLASS_BASE_SIZE      44U
#define SWIFT5_GENERIC_HDR_SIZE     8U
#define SWIFT5_GENERIC_REQ_SIZE     12U
#define SWIFT5_SINGLETON_INIT_SIZE  12U
#define SWIFT5_FOREIGN_INIT_SIZE    4U
#define SWIFT5_RESILIENT_SUPER_SIZE 4U
#define SWIFT5_METHOD_DESC_SIZE     8U
#define SWIFT5_OVERRIDE_DESC_SIZE   12U
#define SWIFT5_FIELD_DESC_HDR_SIZE  16U
#define SWIFT5_FIELD_REC_FLAG_INDIR 0x1U
#define SWIFT5_FIELD_REC_FLAG_VAR   0x2U

#define SWIFT5_METHOD_KIND_MASK  0xfU
#define SWIFT5_METHOD_FLAG_ASYNC (1U << 6)

#define SWIFT5_CONF_TYPEREF_SHIFT    3U
#define SWIFT5_CONF_TYPEREF_MASK     0x7U
#define SWIFT5_CONF_TYPEREF_DIRECT   0U
#define SWIFT5_CONF_TYPEREF_INDIRECT 1U

#define SWIFT5_MAX_ENTRIES      4096U
#define SWIFT5_MAX_FIELDS       512U
#define SWIFT5_MAX_METHODS      512U
#define SWIFT5_MAX_PARENT_DEPTH 8U
#define SWIFT5_MAX_STR_LEN      256U

static void swift_field_free(RzAnalysisSwiftField *f) {
	if (!f) {
		return;
	}
	free(f->name);
	free(f->type_ref);
	free(f);
}

static void swift_method_free(RzAnalysisSwiftMethod *m) {
	free(m);
}

static void swift_type_free(RzAnalysisSwiftType *t) {
	if (!t) {
		return;
	}
	free(t->name);
	free(t->full_name);
	free(t->superclass_name);
	rz_pvector_free(t->fields);
	rz_pvector_free(t->methods);
	free(t);
}

static void swift_conformance_free(RzAnalysisSwiftConformance *c) {
	if (!c) {
		return;
	}
	free(c->protocol_name);
	free(c->type_name);
	free(c);
}

/**
 * \brief Frees an \ref RzAnalysisSwiftMetadata structure and all owned entries.
 * \param meta Metadata structure to free (NULL-safe)
 */
RZ_API void rz_analysis_swift_metadata_free(RZ_NULLABLE RzAnalysisSwiftMetadata *meta) {
	if (!meta) {
		return;
	}
	rz_pvector_free(meta->types);
	rz_pvector_free(meta->protocols);
	rz_pvector_free(meta->conformances);
	free(meta);
}

static const char *swift_method_kind_to_str(ut32 flags) {
	switch (flags & SWIFT5_METHOD_KIND_MASK) {
	case 0: return "method";
	case 1: return "init";
	case 2: return "getter";
	case 3: return "setter";
	case 4: return "modify";
	case 5: return "read";
	default: return "method";
	}
}

static bool swift_read_u32(RzAnalysis *analysis, ut64 va, ut32 *out) {
	ut8 buf[4];
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, sizeof(buf))) {
		return false;
	}
	*out = rz_read_ble32(buf, analysis->big_endian);
	return true;
}

static bool swift_read_u16(RzAnalysis *analysis, ut64 va, ut16 *out) {
	ut8 buf[2];
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, sizeof(buf))) {
		return false;
	}
	*out = rz_read_ble16(buf, analysis->big_endian);
	return true;
}

static bool swift_read_ptr(RzAnalysis *analysis, ut64 va, ut64 *out) {
	const int bits = analysis->bits == 32 ? 32 : 64;
	ut8 buf[8] = { 0 };
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, bits / 8)) {
		return false;
	}
	*out = rz_read_ble(buf, analysis->big_endian, bits);
	return true;
}

static bool swift_read_rel32(RzAnalysis *analysis, ut64 field_va, ut64 *target_out) {
	ut32 raw = 0;
	if (!swift_read_u32(analysis, field_va, &raw)) {
		return false;
	}
	if (raw == 0) {
		*target_out = 0;
		return true;
	}
	*target_out = field_va + (st64)(st32)raw;
	return true;
}

static bool swift_read_rel32_indirectable(RzAnalysis *analysis, ut64 field_va, ut64 *target_out) {
	ut32 raw = 0;
	if (!swift_read_u32(analysis, field_va, &raw)) {
		return false;
	}
	if (raw == 0) {
		*target_out = 0;
		return true;
	}
	bool indirect = (raw & 1U) != 0;
	st32 rel = (st32)(raw & ~1U);
	ut64 target = field_va + (st64)rel;
	if (!indirect) {
		*target_out = target;
		return true;
	}
	ut64 ptr_val = 0;
	if (!swift_read_ptr(analysis, target, &ptr_val)) {
		*target_out = 0;
		return false;
	}
	*target_out = ptr_val;
	return true;
}

static RZ_OWN char *swift_read_cstr(RzAnalysis *analysis, ut64 va) {
	if (!va || va == UT64_MAX) {
		return NULL;
	}
	ut8 buf[SWIFT5_MAX_STR_LEN + 1];
	memset(buf, 0, sizeof(buf));
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, SWIFT5_MAX_STR_LEN)) {
		return NULL;
	}
	size_t len = 0;
	while (len < SWIFT5_MAX_STR_LEN && buf[len] != '\0') {
		ut8 c = buf[len];
		if (c < 0x20 || c >= 0x7f) {
			break;
		}
		len++;
	}
	if (len == 0 || buf[len] != '\0') {
		return NULL;
	}
	return rz_str_ndup((const char *)buf, len);
}

static RZ_OWN char *swift_read_cstr(RzAnalysis *analysis, ut64 va);
static RZ_OWN char *swift_resolve_full_name(RzAnalysis *analysis, ut64 desc_va, const char *leaf_name);

static RZ_OWN char *swift_read_typeref_str(RzAnalysis *analysis, ut64 va) {
	if (!va || va == UT64_MAX) {
		return NULL;
	}
	ut8 buf[SWIFT5_MAX_STR_LEN + 1];
	memset(buf, 0, sizeof(buf));
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, SWIFT5_MAX_STR_LEN)) {
		return NULL;
	}
	// Swift 5+ symbolic reference: 0x01 <rel32> (direct) or 0x02 <rel32> (indirect) -> ContextDescriptor
	if (buf[0] == 0x01 || buf[0] == 0x02) {
		ut64 target_va = 0;
		if (!swift_read_rel32(analysis, va + 1, &target_va) || !target_va || target_va == UT64_MAX) {
			return NULL;
		}
		if (buf[0] == 0x02) {
			ut64 deref = 0;
			if (!swift_read_ptr(analysis, target_va, &deref) || !deref || deref == UT64_MAX) {
				return NULL;
			}
			target_va = deref;
		}
		ut32 flags = 0;
		ut64 name_va = 0;
		if (swift_read_u32(analysis, target_va, &flags) &&
			swift_read_rel32(analysis, target_va + 8, &name_va) && name_va) {
			ut32 kind = flags & SWIFT5_DESC_KIND_MASK;
			if (kind == SWIFT5_DESC_KIND_CLASS || kind == SWIFT5_DESC_KIND_STRUCT ||
				kind == SWIFT5_DESC_KIND_ENUM || kind == SWIFT5_DESC_KIND_PROTOCOL) {
				char *leaf = swift_read_cstr(analysis, name_va);
				if (leaf) {
					char *full = swift_resolve_full_name(analysis, target_va, leaf);
					free(leaf);
					return full;
				}
			}
		}
		return NULL;
	}
	size_t len = 0;
	while (len < SWIFT5_MAX_STR_LEN && buf[len] != '\0') {
		ut8 c = buf[len];
		if (c < 0x20 || c >= 0x7f) {
			return NULL;
		}
		len++;
	}
	if (len == 0) {
		return NULL;
	}
	return rz_str_ndup((const char *)buf, len);
}

static RZ_OWN char *swift_resolve_full_name(RzAnalysis *analysis, ut64 desc_va, const char *leaf_name) {
	if (RZ_STR_ISEMPTY(leaf_name)) {
		return NULL;
	}
	RzPVector *parts = rz_pvector_new(free);
	if (!parts) {
		return rz_str_dup(leaf_name);
	}
	char *leaf_dup = rz_str_dup(leaf_name);
	if (!leaf_dup || !rz_pvector_push(parts, leaf_dup)) {
		free(leaf_dup);
		rz_pvector_free(parts);
		return NULL;
	}

	RzSetU *visited = rz_set_u_new();
	if (visited) {
		rz_set_u_add(visited, desc_va);
	}
	ut64 cur = desc_va;
	for (ut32 depth = 0; depth < SWIFT5_MAX_PARENT_DEPTH; depth++) {
		ut64 parent_va = 0;
		if (!swift_read_rel32_indirectable(analysis, cur + 4, &parent_va) ||
			!parent_va || parent_va == UT64_MAX) {
			break;
		}
		if (visited && rz_set_u_contains(visited, parent_va)) {
			break;
		}
		if (visited) {
			rz_set_u_add(visited, parent_va);
		}
		ut32 pflags = 0;
		if (!swift_read_u32(analysis, parent_va, &pflags)) {
			break;
		}
		ut32 pkind = pflags & SWIFT5_DESC_KIND_MASK;
		if (pkind == SWIFT5_DESC_KIND_MODULE || pkind == SWIFT5_DESC_KIND_CLASS ||
			pkind == SWIFT5_DESC_KIND_STRUCT || pkind == SWIFT5_DESC_KIND_ENUM ||
			pkind == SWIFT5_DESC_KIND_PROTOCOL) {
			ut64 pname_va = 0;
			if (swift_read_rel32(analysis, parent_va + 8, &pname_va) && pname_va) {
				char *pname = swift_read_cstr(analysis, pname_va);
				if (pname && !rz_pvector_push(parts, pname)) {
					free(pname);
					break;
				}
			}
			if (pkind == SWIFT5_DESC_KIND_MODULE) {
				break;
			}
		}
		cur = parent_va;
	}
	rz_set_u_free(visited);

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	size_t n = rz_pvector_len(parts);
	for (size_t i = n; i > 0; i--) {
		const char *part = rz_pvector_at(parts, i - 1);
		if (i < n) {
			rz_strbuf_append(&sb, ".");
		}
		rz_strbuf_append(&sb, part);
	}
	rz_pvector_free(parts);
	return rz_strbuf_drain_nofree(&sb);
}

static void swift_parse_field_descriptor(RzAnalysis *analysis, ut64 field_desc_va, RzPVector /*<RzAnalysisSwiftField *>*/ *fields) {
	if (!field_desc_va || field_desc_va == UT64_MAX) {
		return;
	}
	ut16 field_rec_sz = 0;
	ut32 num_fields = 0;
	if (!swift_read_u16(analysis, field_desc_va + 10, &field_rec_sz) ||
		!swift_read_u32(analysis, field_desc_va + 12, &num_fields)) {
		return;
	}
	if (field_rec_sz < 12 || field_rec_sz > 64 || num_fields == 0) {
		return;
	}
	if (num_fields > SWIFT5_MAX_FIELDS) {
		num_fields = SWIFT5_MAX_FIELDS;
	}
	for (ut32 i = 0; i < num_fields; i++) {
		ut64 rec_va = field_desc_va + SWIFT5_FIELD_DESC_HDR_SIZE + (ut64)i * field_rec_sz;
		ut32 rec_flags = 0;
		ut64 tref_va = 0;
		ut64 fname_va = 0;
		if (!swift_read_u32(analysis, rec_va, &rec_flags) ||
			!swift_read_rel32(analysis, rec_va + 4, &tref_va) ||
			!swift_read_rel32(analysis, rec_va + 8, &fname_va)) {
			break;
		}
		char *fname = fname_va ? swift_read_cstr(analysis, fname_va) : NULL;
		if (RZ_STR_ISEMPTY(fname)) {
			free(fname);
			continue;
		}
		RzAnalysisSwiftField *fld = RZ_NEW0(RzAnalysisSwiftField);
		if (!fld) {
			free(fname);
			break;
		}
		fld->name = fname;
		fld->type_ref = tref_va ? swift_read_typeref_str(analysis, tref_va) : NULL;
		fld->is_indirect_case = (rec_flags & SWIFT5_FIELD_REC_FLAG_INDIR) != 0;
		fld->is_var = (rec_flags & SWIFT5_FIELD_REC_FLAG_VAR) != 0;
		if (!rz_pvector_push(fields, fld)) {
			swift_field_free(fld);
			break;
		}
	}
}

static void swift_parse_class_trailing(RzAnalysis *analysis, ut64 desc_va, ut32 flags, RzAnalysisSwiftType *type) {
	const ut64 word_size = analysis->bits == 32 ? 4 : 8;
	ut64 cur = desc_va + SWIFT5_CLASS_BASE_SIZE;

	if (flags & SWIFT5_DESC_FLAG_GENERIC) {
		ut16 num_params = 0, num_reqs = 0;
		if (!swift_read_u16(analysis, cur + 8, &num_params) ||
			!swift_read_u16(analysis, cur + 10, &num_reqs)) {
			return;
		}
		if (num_params > 256 || num_reqs > 256) {
			return;
		}
		// TypeGenericContextDescriptorHeader adds 16 bytes (InstantiationCache, DefaultInstantiationPattern, Base)
		cur += 8 + SWIFT5_GENERIC_HDR_SIZE + (((ut64)num_params + 3ULL) & ~3ULL) + (ut64)num_reqs * SWIFT5_GENERIC_REQ_SIZE;
	}
	if (flags & SWIFT5_CLASS_FLAG_RESILIENT) {
		cur += SWIFT5_RESILIENT_SUPER_SIZE;
	}
	ut32 init_kind = (flags >> SWIFT5_TYPE_INIT_SHIFT) & SWIFT5_TYPE_INIT_MASK;
	if (init_kind == SWIFT5_TYPE_INIT_SINGLETON) {
		cur += SWIFT5_SINGLETON_INIT_SIZE;
	} else if (init_kind == SWIFT5_TYPE_INIT_FOREIGN) {
		cur += SWIFT5_FOREIGN_INIT_SIZE;
	}

	if (flags & SWIFT5_CLASS_FLAG_VTABLE) {
		ut32 vt_off = 0, vt_sz = 0;
		if (!swift_read_u32(analysis, cur, &vt_off) ||
			!swift_read_u32(analysis, cur + 4, &vt_sz)) {
			return;
		}
		if (vt_sz > SWIFT5_MAX_METHODS) {
			return;
		}
		type->vtable_desc_addr = cur;
		type->vtable_offset = vt_off;
		for (ut32 i = 0; i < vt_sz; i++) {
			ut64 mdesc_va = cur + 8 + (ut64)i * SWIFT5_METHOD_DESC_SIZE;
			ut32 mflags = 0;
			ut64 impl_va = 0;
			if (!swift_read_u32(analysis, mdesc_va, &mflags) ||
				!swift_read_rel32(analysis, mdesc_va + 4, &impl_va)) {
				break;
			}
			RzAnalysisSwiftMethod *m = RZ_NEW0(RzAnalysisSwiftMethod);
			if (!m) {
				break;
			}
			m->slot_index = i;
			m->vtable_offset = ((ut64)vt_off + (ut64)i) * word_size;
			m->flags = mflags;
			m->kind = swift_method_kind_to_str(mflags);
			m->is_async = (mflags & SWIFT5_METHOD_FLAG_ASYNC) != 0;
			m->is_override = false;
			m->desc_addr = mdesc_va;
			m->impl_addr = impl_va;
			if (!rz_pvector_push(type->methods, m)) {
				swift_method_free(m);
				break;
			}
		}
		cur += 8 + (ut64)vt_sz * SWIFT5_METHOD_DESC_SIZE;
	}

	if (flags & SWIFT5_CLASS_FLAG_OVERRIDE) {
		ut32 num_ov = 0;
		if (!swift_read_u32(analysis, cur, &num_ov) || num_ov > SWIFT5_MAX_METHODS) {
			return;
		}
		for (ut32 i = 0; i < num_ov; i++) {
			ut64 ov_va = cur + 4 + (ut64)i * SWIFT5_OVERRIDE_DESC_SIZE;
			ut64 base_cls_va = 0;
			ut64 base_meth_va = 0;
			ut64 impl_va = 0;
			if (!swift_read_rel32_indirectable(analysis, ov_va, &base_cls_va) ||
				!swift_read_rel32_indirectable(analysis, ov_va + 4, &base_meth_va) ||
				!swift_read_rel32(analysis, ov_va + 8, &impl_va)) {
				break;
			}
			RzAnalysisSwiftMethod *m = RZ_NEW0(RzAnalysisSwiftMethod);
			if (!m) {
				break;
			}
			m->slot_index = i;
			m->vtable_offset = UT64_MAX;
			m->kind = "override";
			m->is_override = true;
			m->desc_addr = base_meth_va;
			m->impl_addr = impl_va;
			m->base_class_addr = base_cls_va;
			if (!rz_pvector_push(type->methods, m)) {
				swift_method_free(m);
				break;
			}
		}
	}
}

static bool swift_section_matches(const char *sec_name, const char *macho_suffix, const char *elf_name, const char *pe_name) {
	if (RZ_STR_ISEMPTY(sec_name)) {
		return false;
	}
	return rz_str_endswith(sec_name, macho_suffix) ||
		RZ_STR_EQ(sec_name, elf_name) ||
		RZ_STR_EQ(sec_name, pe_name);
}

static const RzBinSection *swift_find_section(const RzPVector /*<RzBinSection *>*/ *sections, const char *macho_suffix,
	const char *elf_name, const char *pe_name) {
	if (!sections) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (sections, it) {
		const RzBinSection *sec = *it;
		if (!sec || sec->is_segment || sec->vsize == 0) {
			continue;
		}
		if (swift_section_matches(sec->name, macho_suffix, elf_name, pe_name)) {
			return sec;
		}
	}
	return NULL;
}

static RZ_OWN RzAnalysisSwiftType *swift_parse_type_descriptor(RzAnalysis *analysis, ut64 desc_va) {
	ut32 flags = 0;
	if (!swift_read_u32(analysis, desc_va, &flags)) {
		return NULL;
	}
	ut32 kind = flags & SWIFT5_DESC_KIND_MASK;
	if (kind != SWIFT5_DESC_KIND_CLASS && kind != SWIFT5_DESC_KIND_STRUCT && kind != SWIFT5_DESC_KIND_ENUM) {
		return NULL;
	}
	ut64 name_va = 0, acc_va = 0, fld_va = 0;
	if (!swift_read_rel32(analysis, desc_va + 8, &name_va) ||
		!swift_read_rel32(analysis, desc_va + 12, &acc_va) ||
		!swift_read_rel32(analysis, desc_va + 16, &fld_va)) {
		return NULL;
	}
	char *name = name_va ? swift_read_cstr(analysis, name_va) : NULL;
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return NULL;
	}
	RzAnalysisSwiftType *t = RZ_NEW0(RzAnalysisSwiftType);
	if (!t) {
		free(name);
		return NULL;
	}
	t->addr = desc_va;
	t->kind = (RzAnalysisSwiftKind)kind;
	t->flags = flags;
	t->name = name;
	t->full_name = swift_resolve_full_name(analysis, desc_va, name);
	if (!t->full_name) {
		t->full_name = rz_str_dup(name);
	}
	t->access_fn = acc_va;
	t->field_desc_addr = fld_va;
	t->fields = rz_pvector_new((RzPVectorFree)swift_field_free);
	t->methods = rz_pvector_new((RzPVectorFree)swift_method_free);
	if (!t->full_name || !t->fields || !t->methods) {
		swift_type_free(t);
		return NULL;
	}
	if (fld_va) {
		swift_parse_field_descriptor(analysis, fld_va, t->fields);
	}
	if (kind == SWIFT5_DESC_KIND_CLASS) {
		ut64 super_va = 0;
		if (swift_read_rel32(analysis, desc_va + 20, &super_va) && super_va) {
			t->superclass_name = swift_read_typeref_str(analysis, super_va);
		}
		swift_parse_class_trailing(analysis, desc_va, flags, t);
	}
	return t;
}

static RZ_OWN RzAnalysisSwiftType *swift_parse_protocol_descriptor(RzAnalysis *analysis, ut64 desc_va) {
	ut32 flags = 0;
	if (!swift_read_u32(analysis, desc_va, &flags)) {
		return NULL;
	}
	if ((flags & SWIFT5_DESC_KIND_MASK) != SWIFT5_DESC_KIND_PROTOCOL) {
		return NULL;
	}
	ut64 name_va = 0;
	ut32 num_reqs_sig = 0, num_reqs = 0;
	if (!swift_read_rel32(analysis, desc_va + 8, &name_va) ||
		!swift_read_u32(analysis, desc_va + 12, &num_reqs_sig) ||
		!swift_read_u32(analysis, desc_va + 16, &num_reqs)) {
		return NULL;
	}
	(void)num_reqs_sig;
	char *name = name_va ? swift_read_cstr(analysis, name_va) : NULL;
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return NULL;
	}
	RzAnalysisSwiftType *p = RZ_NEW0(RzAnalysisSwiftType);
	if (!p) {
		free(name);
		return NULL;
	}
	p->addr = desc_va;
	p->kind = RZ_ANALYSIS_SWIFT_KIND_PROTOCOL;
	p->flags = flags;
	p->name = name;
	p->full_name = swift_resolve_full_name(analysis, desc_va, name);
	if (!p->full_name) {
		p->full_name = rz_str_dup(name);
	}
	p->num_requirements = num_reqs;
	p->fields = rz_pvector_new((RzPVectorFree)swift_field_free);
	p->methods = rz_pvector_new((RzPVectorFree)swift_method_free);
	if (!p->full_name || !p->fields || !p->methods) {
		swift_type_free(p);
		return NULL;
	}
	return p;
}

/**
 * \brief Parses Swift 5+ relative-pointer reflection metadata (`__swift5_types`, `__swift5_protos`,
 *        `__swift5_proto`, `__swift5_fieldmd`, `__swift5_entry`) across Mach-O, ELF, and PE binaries.
 * \param analysis The RzAnalysis context
 * \return Owned \ref RzAnalysisSwiftMetadata structure, or NULL on error
 */
RZ_API RZ_OWN RzAnalysisSwiftMetadata *rz_analysis_swift_parse_metadata(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	if (!analysis->binb.bin || !analysis->iob.io || !analysis->iob.read_at) {
		return NULL;
	}
	RzBinObject *bin_obj = rz_bin_cur_object(analysis->binb.bin);
	if (!bin_obj) {
		return NULL;
	}
	const RzPVector *sections = rz_bin_object_get_sections_all(bin_obj);
	if (!sections) {
		return NULL;
	}

	RzAnalysisSwiftMetadata *meta = RZ_NEW0(RzAnalysisSwiftMetadata);
	if (!meta) {
		return NULL;
	}
	meta->entry_addr = UT64_MAX;
	meta->types = rz_pvector_new((RzPVectorFree)swift_type_free);
	meta->protocols = rz_pvector_new((RzPVectorFree)swift_type_free);
	meta->conformances = rz_pvector_new((RzPVectorFree)swift_conformance_free);
	if (!meta->types || !meta->protocols || !meta->conformances) {
		rz_analysis_swift_metadata_free(meta);
		return NULL;
	}

	HtUP *desc_name_by_addr = ht_up_new(NULL, NULL);

	// 1. __swift5_entry (@main entry point)
	const RzBinSection *sec_entry = swift_find_section(sections, "__swift5_entry", "swift5_entry", ".sw5entr");
	if (sec_entry && sec_entry->vsize >= 4) {
		ut64 sec_entry_va = rz_bin_object_addr_with_base(bin_obj, sec_entry->vaddr);
		ut64 entry_va = 0;
		if (swift_read_rel32(analysis, sec_entry_va, &entry_va) && entry_va && entry_va != sec_entry_va) {
			meta->entry_addr = entry_va;
		}
	}

	// 2. __swift5_types (classes, structs, enums + fields + vtables + overrides)
	const RzBinSection *sec_types = swift_find_section(sections, "__swift5_types", "swift5_types", ".sw5tymd");
	if (sec_types && sec_types->vsize >= 4) {
		ut64 sec_types_va = rz_bin_object_addr_with_base(bin_obj, sec_types->vaddr);
		ut64 count = RZ_MIN(sec_types->vsize / 4, (ut64)SWIFT5_MAX_ENTRIES);
		for (ut64 i = 0; i < count; i++) {
			ut64 desc_va = 0;
			if (!swift_read_rel32(analysis, sec_types_va + i * 4, &desc_va) || !desc_va) {
				continue;
			}
			RzAnalysisSwiftType *t = swift_parse_type_descriptor(analysis, desc_va);
			if (!t) {
				continue;
			}
			if (rz_pvector_push(meta->types, t)) {
				if (desc_name_by_addr && t->full_name) {
					ht_up_insert(desc_name_by_addr, desc_va, t->full_name);
				}
			} else {
				swift_type_free(t);
			}
		}
	}

	// 3. __swift5_protos (protocol descriptors)
	const RzBinSection *sec_protos = swift_find_section(sections, "__swift5_protos", "swift5_protos", ".sw5prtc");
	if (sec_protos && sec_protos->vsize >= 4) {
		ut64 sec_protos_va = rz_bin_object_addr_with_base(bin_obj, sec_protos->vaddr);
		ut64 count = RZ_MIN(sec_protos->vsize / 4, (ut64)SWIFT5_MAX_ENTRIES);
		for (ut64 i = 0; i < count; i++) {
			ut64 desc_va = 0;
			if (!swift_read_rel32(analysis, sec_protos_va + i * 4, &desc_va) || !desc_va) {
				continue;
			}
			RzAnalysisSwiftType *p = swift_parse_protocol_descriptor(analysis, desc_va);
			if (!p) {
				continue;
			}
			if (rz_pvector_push(meta->protocols, p)) {
				if (desc_name_by_addr && p->full_name) {
					ht_up_insert(desc_name_by_addr, desc_va, p->full_name);
				}
			} else {
				swift_type_free(p);
			}
		}
	}

	// 4. __swift5_proto (protocol conformances)
	const RzBinSection *sec_conf = swift_find_section(sections, "__swift5_proto", "swift5_proto", ".sw5cfty");
	if (sec_conf && sec_conf->vsize >= 4) {
		ut64 sec_conf_va = rz_bin_object_addr_with_base(bin_obj, sec_conf->vaddr);
		ut64 count = RZ_MIN(sec_conf->vsize / 4, (ut64)SWIFT5_MAX_ENTRIES);
		for (ut64 i = 0; i < count; i++) {
			ut64 conf_va = 0;
			if (!swift_read_rel32(analysis, sec_conf_va + i * 4, &conf_va) || !conf_va) {
				continue;
			}
			ut64 proto_va = 0, type_va = 0, wt_va = 0;
			ut32 cflags = 0;
			if (!swift_read_rel32_indirectable(analysis, conf_va, &proto_va) ||
				!swift_read_rel32(analysis, conf_va + 8, &wt_va) ||
				!swift_read_u32(analysis, conf_va + 12, &cflags)) {
				continue;
			}
			ut32 tref_kind = (cflags >> SWIFT5_CONF_TYPEREF_SHIFT) & SWIFT5_CONF_TYPEREF_MASK;
			if (tref_kind == SWIFT5_CONF_TYPEREF_DIRECT) {
				swift_read_rel32(analysis, conf_va + 4, &type_va);
			} else if (tref_kind == SWIFT5_CONF_TYPEREF_INDIRECT) {
				ut64 ind_va = 0;
				if (swift_read_rel32(analysis, conf_va + 4, &ind_va) && ind_va) {
					swift_read_ptr(analysis, ind_va, &type_va);
				}
			}
			RzAnalysisSwiftConformance *conf = RZ_NEW0(RzAnalysisSwiftConformance);
			if (!conf) {
				break;
			}
			conf->addr = conf_va;
			conf->protocol_addr = proto_va;
			conf->type_addr = type_va;
			conf->witness_table_addr = wt_va;
			if (desc_name_by_addr && proto_va) {
				const char *pn = ht_up_find(desc_name_by_addr, proto_va, NULL);
				if (pn) {
					conf->protocol_name = rz_str_dup(pn);
				}
			}
			if (desc_name_by_addr && type_va) {
				const char *tn = ht_up_find(desc_name_by_addr, type_va, NULL);
				if (tn) {
					conf->type_name = rz_str_dup(tn);
				}
			}
			if (!rz_pvector_push(meta->conformances, conf)) {
				swift_conformance_free(conf);
				break;
			}
		}
	}

	ht_up_free(desc_name_by_addr);
	return meta;
}

static ut64 swift_field_vaddr(RzAnalysis *analysis, RzBinObject *bin_obj, ut64 vaddr) {
	if (vaddr == UT64_MAX) {
		return UT64_MAX;
	}
	ut64 baddr = analysis->binb.bin ? rz_bin_get_baddr(analysis->binb.bin) : UT64_MAX;
	if (baddr != UT64_MAX) {
		ut64 file_baddr = bin_obj ? baddr - (ut64)bin_obj->baddr_shift : baddr;
		if (vaddr < file_baddr) {
			return baddr + vaddr;
		}
	}
	return rz_bin_object_addr_with_base(bin_obj, vaddr);
}

static void add_metaclass_info(RzAnalysis *analysis, RzBinObject *bin_obj, HtUP *swift_metaclass_info, RzList /*<RzBinClassField *>*/ *fields, char *class_name) {
	RzListIter *iter;
	RzBinClassField *field;
	rz_list_foreach (fields, iter, field) {
		if (!field || !field->name || field->vaddr == UT64_MAX) {
			continue;
		}
		if (strstr(field->name, "type metadata for ")) {
			ut64 vaddr = swift_field_vaddr(analysis, bin_obj, field->vaddr);
			ht_up_insert(swift_metaclass_info, vaddr, class_name);
		}
	}
}

static void add_class_base(RzAnalysis *analysis, const char *class_name, const char *super_class_name) {
	RzAnalysisBaseClass base = { .class_name = (char *)super_class_name, .offset = 0 };
	rz_analysis_class_base_set(analysis, class_name, &base);
	free(base.id);
}

static void rz_add_swift_base_classes(RzAnalysis *analysis, RzBinObject *bin_obj, RzBinClass *bin_class, HtUP *swift_metaclass_info) {
	if (!bin_class || !bin_class->fields) {
		return;
	}
	RzList *fields = bin_class->fields;
	RzListIter *iter;
	RzBinClassField *field;
	ut64 vaddr = UT64_MAX;
	rz_list_foreach (fields, iter, field) {
		if (!field || !field->name || field->vaddr == UT64_MAX) {
			continue;
		}
		if (strstr(field->name, "type metadata for ")) {
			vaddr = swift_field_vaddr(analysis, bin_obj, field->vaddr);
			break;
		}
	}
	if (vaddr == UT64_MAX) {
		return;
	}

	const ut64 word_size = analysis->bits == 32 ? 4 : 8;
	vaddr += word_size;
	// Pointer at type_metadata + word_size points to superclass type metadata.
	ut64 super_vaddr = 0;
	if (!swift_read_ptr(analysis, vaddr, &super_vaddr)) {
		return;
	}
	bool found = false;
	char *super_class_name = ht_up_find(swift_metaclass_info, super_vaddr, &found);
	if (found && super_class_name) {
		add_class_base(analysis, bin_class->name, super_class_name);
	}
}

static void identify_constructor_destructor(RzAnalysis *analysis) {
	RzPVector *vect = rz_analysis_class_get_all(analysis, false);
	if (!vect) {
		return;
	}
	void **iter;
	rz_pvector_foreach (vect, iter) {
		SdbKv *kv = *iter;
		const char *class_name = sdbkv_key(kv);
		RzVector *methods = rz_analysis_class_method_get_all(analysis, class_name);
		if (!methods) {
			continue;
		}
		RzAnalysisMethod *method;
		rz_vector_foreach (methods, method) {
			if (!method || !method->name) {
				continue;
			}
			if (strstr(method->name, "_init") != NULL && strstr(method->name, "_allocating_init") == NULL) {
				method->method_type = RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR;
				rz_analysis_class_method_set(analysis, class_name, method);
			} else if (strstr(method->name, "_deinit") != NULL && strstr(method->name, "_deallocating_deinit") == NULL) {
				method->method_type = RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR;
				rz_analysis_class_method_set(analysis, class_name, method);
			}
		}
		rz_vector_free(methods);
	}
	rz_pvector_free(vect);
}

static void apply_swift5_metadata_to_classes(RzAnalysis *analysis, const RzAnalysisSwiftMetadata *meta) {
	if (!meta) {
		return;
	}
	HtUP *type_by_addr = ht_up_new(NULL, NULL);
	void **it;
	rz_pvector_foreach (meta->types, it) {
		RzAnalysisSwiftType *t = *it;
		if (!t) {
			continue;
		}
		if (type_by_addr) {
			ht_up_insert(type_by_addr, t->addr, t);
		}
		if (RZ_STR_ISNOTEMPTY(t->full_name) && !rz_analysis_class_exists(analysis, t->full_name)) {
			rz_analysis_class_create(analysis, t->full_name);
		}
	}

	rz_pvector_foreach (meta->types, it) {
		RzAnalysisSwiftType *t = *it;
		if (!t || RZ_STR_ISEMPTY(t->full_name)) {
			continue;
		}
		// Register Swift 5+ vtable descriptor address if present
		if (t->vtable_desc_addr) {
			ut64 vtable_count = 0;
			void **vit;
			rz_pvector_foreach (t->methods, vit) {
				const RzAnalysisSwiftMethod *m = *vit;
				if (m && !m->is_override) {
					vtable_count++;
				}
			}
			RzAnalysisVTable vt = {
				.id = NULL,
				.offset = 0,
				.addr = t->vtable_desc_addr,
				.size = 8 + vtable_count * SWIFT5_METHOD_DESC_SIZE,
			};
			rz_analysis_class_vtable_set(analysis, t->full_name, &vt);
			rz_analysis_class_vtable_fini(&vt);
		}
		// Register immediate superclass from Swift 5+ SuperclassType symbolic ref if no base class yet
		if (RZ_STR_ISNOTEMPTY(t->superclass_name) && !RZ_STR_EQ(t->superclass_name, t->full_name)) {
			RzVector *bases = rz_analysis_class_base_get_all(analysis, t->full_name);
			bool has_base = bases && !rz_vector_empty(bases);
			rz_vector_free(bases);
			if (!has_base && rz_analysis_class_exists(analysis, t->superclass_name)) {
				add_class_base(analysis, t->full_name, t->superclass_name);
			}
		}

		// Populate methods only when the class had no symbol-derived methods (e.g. stripped binaries),
		// and fall back to override base class if SuperclassType was absent.
		RzVector *existing_methods = rz_analysis_class_method_get_all(analysis, t->full_name);
		bool populate_methods = !existing_methods || rz_vector_empty(existing_methods);
		rz_vector_free(existing_methods);

		void **mit;
		rz_pvector_foreach (t->methods, mit) {
			const RzAnalysisSwiftMethod *m = *mit;
			if (!m) {
				continue;
			}
			if (RZ_STR_ISEMPTY(t->superclass_name) && m->is_override && m->base_class_addr && type_by_addr) {
				RzAnalysisSwiftType *base_t = ht_up_find(type_by_addr, m->base_class_addr, NULL);
				if (base_t && RZ_STR_ISNOTEMPTY(base_t->full_name) &&
					!RZ_STR_EQ(base_t->full_name, t->full_name)) {
					RzVector *bases = rz_analysis_class_base_get_all(analysis, t->full_name);
					bool has_base = bases && !rz_vector_empty(bases);
					rz_vector_free(bases);
					if (!has_base) {
						add_class_base(analysis, t->full_name, base_t->full_name);
					}
				}
			}
			if (populate_methods && m->impl_addr) {
				char mname[64];
				rz_strf(mname, "swift_%s_%u", m->kind ? m->kind : "method", m->slot_index);
				RzAnalysisMethod meth = {
					.name = mname,
					.real_name = mname,
					.addr = m->impl_addr,
					.vtable_offset = m->vtable_offset != UT64_MAX ? (st64)m->vtable_offset : -1,
					.method_type = RZ_STR_EQ(m->kind, "init")
						? RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR
						: RZ_ANALYSIS_CLASS_METHOD_VIRTUAL,
				};
				rz_analysis_class_method_set(analysis, t->full_name, &meth);
			}
		}
	}

	ht_up_free(type_by_addr);
}

/**
 * \brief Process Swift RTTI information using already-parsed Swift 5+ metadata.
 * \param analysis The RzAnalysis context to use for processing.
 * \param meta Optional pre-parsed Swift 5+ reflection metadata (skipped if NULL).
 */
RZ_API void rz_analysis_rtti_swift_with_metadata(RZ_NONNULL RzAnalysis *analysis,
	RZ_NULLABLE const RzAnalysisSwiftMetadata *meta) {
	rz_return_if_fail(analysis);
	if (!analysis->binb.bin || !analysis->iob.io || !analysis->iob.read_at) {
		return;
	}
	RzBinObject *bin_obj = rz_bin_cur_object(analysis->binb.bin);
	if (!bin_obj) {
		return;
	}

	const RzPVector *classes = rz_bin_object_get_classes(bin_obj);
	if (classes) {
		HtUP *swift_metaclass_info = ht_up_new(NULL, NULL);
		if (swift_metaclass_info) {
			void **iter_class;
			RzBinClass *class;
			rz_pvector_foreach (classes, iter_class) {
				class = *iter_class;
				if (!class || !class->fields) {
					continue;
				}
				add_metaclass_info(analysis, bin_obj, swift_metaclass_info, class->fields, class->name);
			}

			rz_pvector_foreach (classes, iter_class) {
				class = *iter_class;
				if (!class) {
					continue;
				}
				rz_add_swift_base_classes(analysis, bin_obj, class, swift_metaclass_info);
			}
			ht_up_free(swift_metaclass_info);
		}
	}

	apply_swift5_metadata_to_classes(analysis, meta);
	identify_constructor_destructor(analysis);
}

/**
 * \brief Process Swift RTTI information.
 * This function processes Swift RTTI information from the given RzBinObject,
 * including both symbol-based type metadata inheritance and Swift 5+ relative-pointer
 * reflection descriptors (`__swift5_types`, `__swift5_fieldmd`, vtables, and overrides).
 * \param analysis The RzAnalysis context to use for processing.
 */
RZ_API void rz_analysis_rtti_swift(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_if_fail(analysis);
	if (!analysis->binb.bin || !analysis->iob.io || !analysis->iob.read_at) {
		return;
	}
	RzAnalysisSwiftMetadata *meta = rz_analysis_swift_parse_metadata(analysis);
	rz_analysis_rtti_swift_with_metadata(analysis, meta);
	rz_analysis_swift_metadata_free(meta);
}
