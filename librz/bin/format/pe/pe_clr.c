// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_utf16.h>

static ut64 pe_clr_rva_to_paddr(void *ctx, ut32 rva) {
	RzBinPEObj *bin = (RzBinPEObj *)ctx;
	return PE_(bin_pe_rva_to_paddr)(bin, rva);
}

static ut64 pe_clr_method_flags_to_bin(ut16 flags, ut16 impl_flags, const char *name) {
	ut64 out = 0;
	switch (flags & DOTNET_METHOD_ATTR_MEMBER_ACCESS_MASK) {
	case DOTNET_METHOD_ATTR_PUBLIC:
		out |= RZ_BIN_METH_PUBLIC;
		break;
	case DOTNET_METHOD_ATTR_PRIVATE:
		out |= RZ_BIN_METH_PRIVATE;
		break;
	case DOTNET_METHOD_ATTR_FAMILY:
	case DOTNET_METHOD_ATTR_FAM_OR_ASSEM:
		out |= RZ_BIN_METH_PROTECTED;
		break;
	case DOTNET_METHOD_ATTR_ASSEM:
	case DOTNET_METHOD_ATTR_FAM_AND_ASSEM:
		out |= RZ_BIN_METH_INTERNAL;
		break;
	default:
		break;
	}
	if (flags & DOTNET_METHOD_ATTR_STATIC) {
		out |= RZ_BIN_METH_STATIC;
	}
	if (flags & DOTNET_METHOD_ATTR_FINAL) {
		out |= RZ_BIN_METH_FINAL;
	}
	if (flags & DOTNET_METHOD_ATTR_VIRTUAL) {
		out |= RZ_BIN_METH_VIRTUAL;
	}
	if (flags & DOTNET_METHOD_ATTR_ABSTRACT) {
		out |= RZ_BIN_METH_ABSTRACT;
	}
	if ((flags & DOTNET_METHOD_ATTR_PINVOKE_IMPL) ||
		(impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) == DOTNET_METHOD_IMPL_NATIVE) {
		out |= RZ_BIN_METH_NATIVE;
	}
	if ((flags & DOTNET_METHOD_ATTR_SPECIAL_NAME) && name &&
		(RZ_STR_EQ(name, ".ctor") || RZ_STR_EQ(name, ".cctor"))) {
		out |= RZ_BIN_METH_CONSTRUCTOR;
	}
	return out;
}

static ut64 pe_clr_field_flags_to_bin(ut16 flags) {
	ut64 out = 0;
	switch (flags & DOTNET_FIELD_ATTR_ACCESS_MASK) {
	case DOTNET_FIELD_ATTR_PUBLIC:
		out |= RZ_BIN_METH_PUBLIC;
		break;
	case DOTNET_FIELD_ATTR_PRIVATE:
		out |= RZ_BIN_METH_PRIVATE;
		break;
	case DOTNET_FIELD_ATTR_FAMILY:
	case DOTNET_FIELD_ATTR_FAM_OR_ASSEM:
		out |= RZ_BIN_METH_PROTECTED;
		break;
	case DOTNET_FIELD_ATTR_ASSEMBLY:
	case DOTNET_FIELD_ATTR_FAM_AND_ASSEM:
		out |= RZ_BIN_METH_INTERNAL;
		break;
	default:
		break;
	}
	if (flags & DOTNET_FIELD_ATTR_STATIC) {
		out |= RZ_BIN_METH_STATIC;
	}
	if (flags & (DOTNET_FIELD_ATTR_INIT_ONLY | DOTNET_FIELD_ATTR_LITERAL)) {
		out |= RZ_BIN_METH_FINAL;
	}
	return out;
}

static char *pe_clr_type_visibility_str(ut32 flags) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	switch (flags & DOTNET_TYPE_ATTR_VISIBILITY_MASK) {
	case DOTNET_TYPE_ATTR_PUBLIC:
		rz_strbuf_append(&sb, "public");
		break;
	case DOTNET_TYPE_ATTR_NESTED_PUBLIC:
		rz_strbuf_append(&sb, "nested public");
		break;
	case DOTNET_TYPE_ATTR_NESTED_PRIVATE:
		rz_strbuf_append(&sb, "nested private");
		break;
	case DOTNET_TYPE_ATTR_NESTED_FAMILY:
		rz_strbuf_append(&sb, "nested protected");
		break;
	case DOTNET_TYPE_ATTR_NESTED_ASSEMBLY:
	case DOTNET_TYPE_ATTR_NESTED_FAM_AND_ASSEM:
	case DOTNET_TYPE_ATTR_NESTED_FAM_OR_ASSEM:
		rz_strbuf_append(&sb, "nested internal");
		break;
	default:
		rz_strbuf_append(&sb, "private");
		break;
	}
	if (flags & DOTNET_TYPE_ATTR_INTERFACE) {
		rz_strbuf_append(&sb, " interface");
	} else {
		if (flags & DOTNET_TYPE_ATTR_ABSTRACT) {
			rz_strbuf_append(&sb, " abstract");
		}
		if (flags & DOTNET_TYPE_ATTR_SEALED) {
			rz_strbuf_append(&sb, " sealed");
		}
	}
	return rz_strbuf_drain_nofree(&sb);
}

static bool pe_clr_resolve_method_body(RzBinPEObj *bin, const RzBinDotnetMethodDefRow *md, ut64 *vaddr_out, ut64 *paddr_out, ut32 *size_out) {
	ut64 vaddr = PE_(bin_pe_rva_to_va)(bin, md->rva);
	ut64 paddr = PE_(bin_pe_rva_to_paddr)(bin, md->rva);
	ut32 size = 0;

	if (md->rva && (md->impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) == DOTNET_METHOD_IMPL_IL) {
		RzBinDotnetMethodHeader hdr;
		if (!paddr || !rz_bin_dotnet_read_method_header(bin->b, paddr, &hdr)) {
			return false;
		}
		vaddr += hdr.header_size;
		paddr += hdr.header_size;
		size = hdr.code_size;
	}

	if (vaddr_out) {
		*vaddr_out = vaddr;
	}
	if (paddr_out) {
		*paddr_out = paddr;
	}
	if (size_out) {
		*size_out = size;
	}
	return true;
}

static ut32 *pe_clr_build_method_owner_map(const RzBinDotnetObj *clr, ut32 method_count) {
	ut32 *owners = RZ_NEWS0(ut32, method_count);
	if (!owners) {
		return NULL;
	}
	ut32 td_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_TYPE_DEF);
	ut32 next_unassigned = 1;
	for (ut32 t = 1; t <= td_count; t++) {
		RzBinDotnetTypeDefRow td;
		if (!rz_bin_dotnet_read_typedef(clr, t, &td)) {
			break;
		}
		ut32 start = td.method_list;
		ut32 end = method_count + 1;
		if (t < td_count) {
			RzBinDotnetTypeDefRow next_td;
			if (rz_bin_dotnet_read_typedef(clr, t + 1, &next_td)) {
				end = next_td.method_list;
			}
		}
		if (start < next_unassigned) {
			start = next_unassigned;
		}
		if (start == 0 || start > method_count || end <= start) {
			continue;
		}
		if (end > method_count + 1) {
			end = method_count + 1;
		}
		for (ut32 m = start; m < end; m++) {
			ut32 rid = rz_bin_dotnet_resolve_method_rid(clr, m);
			if (rid >= 1 && rid <= method_count && !owners[rid - 1]) {
				owners[rid - 1] = t;
			}
		}
		next_unassigned = end;
	}
	return owners;
}

/**
 * \brief Return RzBinSymbol entries for all .NET CLR `MethodDef` rows.
 */
RZ_OWN RzList /*<RzBinSymbol *>*/ *PE_(rz_bin_pe_get_clr_symbols)(RzBinPEObj *bin) {
	if (!bin || !bin->clr || !bin->clr->has_tables) {
		return NULL;
	}
	ut32 method_count = rz_bin_dotnet_table_row_count(bin->clr, DOTNET_TABLE_METHOD_DEF);
	if (method_count == 0) {
		return NULL;
	}

	RzList /*<RzBinSymbol *>*/ *methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
	if (!methods) {
		return NULL;
	}

	ut32 *owners = pe_clr_build_method_owner_map(bin->clr, method_count);
	if (!owners) {
		rz_list_free(methods);
		return NULL;
	}

	ut32 cached_owner = 0;
	char *cached_type_name = NULL;

	for (ut32 rid = 1; rid <= method_count; rid++) {
		RzBinDotnetMethodDefRow md;
		if (!rz_bin_dotnet_read_methoddef(bin->clr, rid, &md)) {
			break;
		}
		ut64 vaddr = 0;
		ut64 paddr = 0;
		ut32 size = 0;
		if (!pe_clr_resolve_method_body(bin, &md, &vaddr, &paddr, &size)) {
			continue;
		}

		ut32 owner = owners[rid - 1];
		if (owner != cached_owner) {
			free(cached_type_name);
			cached_type_name = owner ? rz_bin_dotnet_get_typedef_fullname(bin->clr, owner) : NULL;
			cached_owner = owner;
		}

		RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
		if (!sym) {
			break;
		}
		char *mname = rz_bin_dotnet_get_string(bin->clr, md.name);
		sym->method_flags = pe_clr_method_flags_to_bin(md.flags, md.impl_flags, mname);
		if (RZ_STR_ISNOTEMPTY(cached_type_name)) {
			sym->name = rz_str_newf("%s::%s", cached_type_name, rz_str_get(mname));
		} else {
			sym->name = rz_str_dup(rz_str_get(mname));
		}
		free(mname);
		if (!sym->name) {
			free(sym);
			break;
		}

		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->vaddr = vaddr;
		sym->paddr = paddr;
		sym->size = size;
		sym->ordinal = rid;
		rz_list_append(methods, sym);
	}

	free(cached_type_name);
	free(owners);
	return methods;
}

/**
 * \brief Build RzBinClass entries from .NET CLR `TypeDef`, `MethodDef`, `Field`, and `FieldRVA` tables.
 */
RZ_OWN RzPVector /*<RzBinClass *>*/ *PE_(rz_bin_pe_get_clr_classes)(RzBinPEObj *bin) {
	if (!bin || !bin->clr || !bin->clr->has_tables) {
		return NULL;
	}
	const RzBinDotnetObj *clr = bin->clr;
	ut32 td_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_TYPE_DEF);
	if (td_count == 0) {
		return NULL;
	}

	RzPVector /*<RzBinClass *>*/ *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	if (!classes) {
		return NULL;
	}

	ut32 field_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_FIELD);
	ut32 method_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_METHOD_DEF);

	// Map Field RID -> RVA from FieldRVA table (0x1D) for static initialized data fields.
	HtUU *field_rva_map = NULL;
	ut32 frva_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_FIELD_RVA);
	if (frva_count > 0) {
		field_rva_map = ht_uu_new();
		if (field_rva_map) {
			for (ut32 i = 1; i <= frva_count; i++) {
				RzBinDotnetFieldRvaRow fr;
				if (rz_bin_dotnet_read_field_rva(clr, i, &fr) && fr.field > 0 && fr.rva > 0) {
					ht_uu_update(field_rva_map, fr.field, fr.rva);
				}
			}
		}
	}

	ut32 next_method = 1;
	ut32 next_field = 1;
	for (ut32 t = 1; t <= td_count; t++) {
		RzBinDotnetTypeDefRow td;
		if (!rz_bin_dotnet_read_typedef(clr, t, &td)) {
			break;
		}
		char *cname = rz_bin_dotnet_get_typedef_fullname(clr, t);
		if (RZ_STR_ISEMPTY(cname)) {
			free(cname);
			continue;
		}

		RzBinClass *cls = RZ_NEW0(RzBinClass);
		if (!cls) {
			free(cname);
			break;
		}
		cls->name = cname;
		cls->super = td.extends ? rz_bin_dotnet_get_typedef_or_ref_name(clr, td.extends) : NULL;
		cls->visibility = (int)td.flags;
		cls->visibility_str = pe_clr_type_visibility_str(td.flags);
		cls->methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
		cls->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
		if (!cls->methods || !cls->fields) {
			rz_bin_class_free(cls);
			break;
		}

		RzBinDotnetTypeDefRow next_td = { 0 };
		bool has_next = (t < td_count) && rz_bin_dotnet_read_typedef(clr, t + 1, &next_td);

		// Methods owned by this TypeDef
		ut32 m_start = td.method_list;
		ut32 m_end = has_next ? next_td.method_list : (method_count + 1);
		if (m_start < next_method) {
			m_start = next_method;
		}
		if (m_end > method_count + 1) {
			m_end = method_count + 1;
		}
		if (m_start >= 1 && m_start <= method_count && m_end > m_start) {
			for (ut32 m = m_start; m < m_end; m++) {
				ut32 mrid = rz_bin_dotnet_resolve_method_rid(clr, m);
				RzBinDotnetMethodDefRow md;
				if (!mrid || !rz_bin_dotnet_read_methoddef(clr, mrid, &md)) {
					continue;
				}
				ut64 vaddr = 0;
				ut64 paddr = 0;
				ut32 size = 0;
				if (!pe_clr_resolve_method_body(bin, &md, &vaddr, &paddr, &size)) {
					continue;
				}
				char *mname = rz_bin_dotnet_get_string(clr, md.name);
				if (!mname) {
					continue;
				}
				RzBinSymbol *sym = RZ_NEW0(RzBinSymbol);
				if (!sym) {
					free(mname);
					break;
				}
				sym->name = mname;
				sym->dname = rz_bin_dotnet_decode_method_sig(clr, md.signature, mname);
				sym->classname = rz_str_dup(cls->name);
				sym->type = RZ_BIN_TYPE_METH_STR;
				sym->vaddr = vaddr;
				sym->paddr = paddr;
				sym->size = size;
				sym->ordinal = mrid;
				sym->visibility = md.flags;
				sym->method_flags = pe_clr_method_flags_to_bin(md.flags, md.impl_flags, mname);
				if (!cls->addr && md.rva) {
					cls->addr = vaddr;
				}
				rz_list_append(cls->methods, sym);
			}
			next_method = m_end;
		}

		// Fields owned by this TypeDef
		ut32 f_start = td.field_list;
		ut32 f_end = has_next ? next_td.field_list : (field_count + 1);
		if (f_start < next_field) {
			f_start = next_field;
		}
		if (f_end > field_count + 1) {
			f_end = field_count + 1;
		}
		if (f_start >= 1 && f_start <= field_count && f_end > f_start) {
			for (ut32 f = f_start; f < f_end; f++) {
				ut32 frid = rz_bin_dotnet_resolve_field_rid(clr, f);
				RzBinDotnetFieldRow fld;
				if (!frid || !rz_bin_dotnet_read_field(clr, frid, &fld)) {
					continue;
				}
				char *fname = rz_bin_dotnet_get_string(clr, fld.name);
				if (!fname) {
					continue;
				}
				RzBinClassField *cf = RZ_NEW0(RzBinClassField);
				if (!cf) {
					free(fname);
					break;
				}
				cf->name = fname;
				cf->classname = rz_str_dup(cls->name);
				cf->type = rz_bin_dotnet_decode_field_sig(clr, fld.signature);
				cf->visibility = fld.flags;
				cf->flags = pe_clr_field_flags_to_bin(fld.flags);
				bool found_rva = false;
				ut64 frva = field_rva_map ? ht_uu_find(field_rva_map, frid, &found_rva) : 0;
				if (found_rva && frva) {
					cf->vaddr = PE_(bin_pe_rva_to_va)(bin, (PE_DWord)frva);
					cf->paddr = PE_(bin_pe_rva_to_paddr)(bin, (PE_DWord)frva);
				} else {
					cf->vaddr = UT64_MAX;
					cf->paddr = UT64_MAX;
				}
				rz_list_append(cls->fields, cf);
			}
			next_field = f_end;
		}

		rz_pvector_push(classes, cls);
	}

	ht_uu_free(field_rva_map);
	return classes;
}

/**
 * \brief Append .NET CLR Fat method exception-handling clauses to \p out.
 */
void PE_(rz_bin_pe_get_clr_trycatch)(RzBinPEObj *bin, RzPVector /*<RzBinTrycatch *>*/ *out) {
	if (!bin || !bin->clr || !bin->clr->has_tables || !out) {
		return;
	}
	ut32 method_count = rz_bin_dotnet_table_row_count(bin->clr, DOTNET_TABLE_METHOD_DEF);
	if (method_count == 0) {
		return;
	}

	RzVector /*<RzBinDotnetEhClause>*/ clauses;
	rz_vector_init(&clauses, sizeof(RzBinDotnetEhClause), NULL, NULL);
	RzSetU *seen_bodies = rz_set_u_new();

	for (ut32 rid = 1; rid <= method_count; rid++) {
		RzBinDotnetMethodDefRow md;
		if (!rz_bin_dotnet_read_methoddef(bin->clr, rid, &md)) {
			break;
		}
		if (!md.rva || (md.impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) != DOTNET_METHOD_IMPL_IL) {
			continue;
		}
		ut64 method_paddr = PE_(bin_pe_rva_to_paddr)(bin, md.rva);
		if (!method_paddr || (seen_bodies && rz_set_u_contains(seen_bodies, method_paddr))) {
			continue;
		}
		if (seen_bodies) {
			rz_set_u_add(seen_bodies, method_paddr);
		}
		RzBinDotnetMethodHeader hdr;
		if (!rz_bin_dotnet_read_method_header(bin->b, method_paddr, &hdr) || !hdr.has_more_sects) {
			continue;
		}
		rz_vector_clear(&clauses);
		if (!rz_bin_dotnet_read_method_eh(bin->b, method_paddr, &hdr, &clauses)) {
			continue;
		}
		ut64 body_vaddr = PE_(bin_pe_rva_to_va)(bin, md.rva) + hdr.header_size;
		RzBinDotnetEhClause *cl;
		rz_vector_foreach (&clauses, cl) {
			ut64 from = body_vaddr + cl->try_offset;
			ut64 to = from + cl->try_length;
			ut64 handler = body_vaddr + cl->handler_offset;
			ut64 filter = (cl->flags == DOTNET_EH_CLAUSE_FILTER) ? (body_vaddr + cl->class_token_or_filter) : 0;
			RzBinTrycatch *tc = rz_bin_trycatch_new(body_vaddr, from, to, handler, filter);
			if (tc) {
				rz_pvector_push(out, tc);
			}
		}
	}
	rz_set_u_free(seen_bodies);
	rz_vector_fini(&clauses);
}

/**
 * \brief Resolve the managed CLR `EntryPointToken` (when not a native entrypoint) to its body address.
 */
RZ_OWN struct rz_bin_pe_addr_t *PE_(rz_bin_pe_get_clr_entrypoint)(RzBinPEObj *bin) {
	if (!bin || !bin->clr || !bin->clr->has_tables) {
		return NULL;
	}
	if (bin->clr->header.flags & DOTNET_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT) {
		return NULL;
	}
	ut32 tok = bin->clr->header.entry_point_token;
	if (DOTNET_TOKEN_TABLE(tok) != DOTNET_TABLE_METHOD_DEF) {
		return NULL;
	}
	ut32 rid = DOTNET_TOKEN_RID(tok);
	if (rid == 0) {
		return NULL;
	}
	RzBinDotnetMethodDefRow md;
	if (!rz_bin_dotnet_read_methoddef(bin->clr, rid, &md) || !md.rva) {
		return NULL;
	}
	ut64 vaddr = 0;
	ut64 paddr = 0;
	if (!pe_clr_resolve_method_body(bin, &md, &vaddr, &paddr, NULL)) {
		return NULL;
	}
	struct rz_bin_pe_addr_t *addr = RZ_NEW0(struct rz_bin_pe_addr_t);
	if (!addr) {
		return NULL;
	}
	addr->vaddr = vaddr;
	addr->paddr = paddr;
	return addr;
}

/**
 * \brief Resolve a 1-based `MethodDef` RID to its CIL body virtual address.
 */
ut64 PE_(rz_bin_pe_get_clr_methoddef_offset)(RzBinPEObj *bin, ut32 method_rid) {
	if (!bin || !bin->clr || !bin->clr->has_tables || method_rid == 0) {
		return UT64_MAX;
	}
	RzBinDotnetMethodDefRow md;
	if (!rz_bin_dotnet_read_methoddef(bin->clr, method_rid, &md)) {
		return UT64_MAX;
	}
	ut64 vaddr = UT64_MAX;
	if (!pe_clr_resolve_method_body(bin, &md, &vaddr, NULL, NULL)) {
		return UT64_MAX;
	}
	return vaddr;
}

/**
 * \brief Initialize .NET CLR metadata on \p bin when a COM descriptor directory is present.
 */
int PE_(bin_pe_init_clr)(RzBinPEObj *bin) {
	if (!bin || !bin->optional_header || !bin->data_directory) {
		return -1;
	}
	PE_(image_data_directory) *clr_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
	if (!clr_dir->VirtualAddress) {
		return -1;
	}
	ut64 clr_hdr_paddr = PE_(bin_pe_rva_to_paddr)(bin, clr_dir->VirtualAddress);
	if (!clr_hdr_paddr || clr_hdr_paddr >= bin->size) {
		return -1;
	}

	bin->clr = rz_bin_dotnet_new(bin->b, clr_hdr_paddr, pe_clr_rva_to_paddr, bin);
	return bin->clr ? 0 : -1;
}

/**
 * \brief Append embedded .NET CLR `ManifestResource` entries to \p out.
 */
void PE_(rz_bin_pe_get_clr_resources)(RzBinPEObj *bin, RzPVector /*<RzBinResource *>*/ *out, size_t *index) {
	if (!bin->clr || !bin->clr->has_tables || !bin->clr->strings_buf) {
		return;
	}
	ut32 rsrc_rva = bin->clr->header.resources_rva;
	ut32 rsrc_size = bin->clr->header.resources_size;
	if (!rsrc_rva || rsrc_size < DOTNET_RESOURCE_LEN_SIZE) {
		return;
	}
	ut32 mr_count = rz_bin_dotnet_table_row_count(bin->clr, DOTNET_TABLE_MANIFEST_RESOURCE);
	if (mr_count == 0) {
		return;
	}

	ut64 image_base = PE_(rz_bin_pe_get_image_base)(bin);
	for (ut32 rid = 1; rid <= mr_count; rid++) {
		RzBinDotnetManifestResourceRow mr;
		if (!rz_bin_dotnet_read_manifest_resource(bin->clr, rid, &mr)) {
			break;
		}
		if (mr.implementation != 0 || mr.offset > rsrc_size || rsrc_size - mr.offset < DOTNET_RESOURCE_LEN_SIZE || UT32_ADD_OVFCHK(rsrc_rva, mr.offset)) {
			continue;
		}
		ut32 entry_rva = rsrc_rva + mr.offset;
		ut64 entry_paddr = PE_(bin_pe_rva_to_paddr)(bin, entry_rva);
		if (!entry_paddr) {
			continue;
		}
		ut32 res_len = 0;
		if (!rz_buf_read_le32_at(bin->b, entry_paddr, &res_len) || res_len > rsrc_size - mr.offset - DOTNET_RESOURCE_LEN_SIZE) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(bin->clr, mr.name);
		if (!name) {
			continue;
		}
		RzBinResource *br = RZ_NEW0(RzBinResource);
		if (!br) {
			free(name);
			return;
		}
		br->index = (*index)++;
		br->name = name;
		br->time = rz_str_dup("");
		br->type = rz_str_dup("CLR_MANIFEST");
		br->language = rz_str_dup((mr.flags & DOTNET_MANIFEST_RESOURCE_VISIBILITY_MASK) == DOTNET_MANIFEST_RESOURCE_PUBLIC ? "PUBLIC" : "PRIVATE");
		br->paddr = entry_paddr + DOTNET_RESOURCE_LEN_SIZE;
		br->vaddr = image_base + (ut64)entry_rva + DOTNET_RESOURCE_LEN_SIZE;
		br->size = res_len;
		if (!br->time || !br->type || !br->language) {
			rz_bin_resource_free(br);
			return;
		}
		rz_pvector_push(out, br);
	}
}

/**
 * \brief Append decoded UTF-16LE entries from the .NET CLR `#US` user-string heap to \p out.
 */
void PE_(rz_bin_pe_get_clr_user_strings)(RzBinPEObj *bin, RzPVector /*<RzBinString *>*/ *out) {
	if (!bin->clr || !bin->clr->us_buf || !bin->clr->us_stream) {
		return;
	}
	ut64 us_size = rz_buf_size(bin->clr->us_buf);
	if (us_size <= DOTNET_US_HEAP_START_OFFSET) {
		return;
	}
	ut64 us_paddr_base = bin->clr->metadata_paddr + bin->clr->us_stream->offset;
	ut64 us_vaddr_base = PE_(rz_bin_pe_get_image_base)(bin) +
		(ut64)bin->clr->header.metadata_rva + bin->clr->us_stream->offset;

	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		RzBinString *existing = *it;
		rz_set_u_add(seen, existing->paddr);
	}

	ut64 off = DOTNET_US_HEAP_START_OFFSET;
	while (off < us_size) {
		ut32 blob_len = 0;
		ut64 data_off = off;
		if (!rz_bin_dotnet_read_compressed_u32(bin->clr->us_buf, &data_off, &blob_len) ||
			blob_len > us_size - data_off) {
			break;
		}
		ut32 str_bytes = blob_len & ~(DOTNET_UTF16_CHAR_SIZE - 1u);
		ut64 str_paddr = us_paddr_base + data_off;
		if (str_bytes >= DOTNET_UTF16_CHAR_SIZE && !rz_set_u_contains(seen, str_paddr)) {
			ut8 *raw = malloc(str_bytes);
			if (!raw) {
				break;
			}
			if (rz_buf_read_at(bin->clr->us_buf, data_off, raw, str_bytes) == (st64)str_bytes) {
				ut8 *utf8 = rz_str_utf16_to_utf8(raw, str_bytes, false);
				if (RZ_STR_ISNOTEMPTY(utf8)) {
					RzBinString *bs = RZ_NEW0(RzBinString);
					if (bs) {
						bs->string = (char *)utf8;
						bs->paddr = str_paddr;
						bs->vaddr = us_vaddr_base + data_off;
						bs->size = str_bytes;
						bs->length = str_bytes / DOTNET_UTF16_CHAR_SIZE;
						bs->type = RZ_STRING_ENC_UTF16LE;
						rz_pvector_push(out, bs);
						rz_set_u_add(seen, str_paddr);
					} else {
						free(utf8);
					}
				} else {
					free(utf8);
				}
			}
			free(raw);
		}
		off = data_off + blob_len;
	}
	rz_set_u_free(seen);
}
