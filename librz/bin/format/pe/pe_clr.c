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
		}

		// Fields owned by this TypeDef
		ut32 f_start = td.field_list;
		ut32 f_end = has_next ? next_td.field_list : (field_count + 1);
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

	for (ut32 rid = 1; rid <= method_count; rid++) {
		RzBinDotnetMethodDefRow md;
		if (!rz_bin_dotnet_read_methoddef(bin->clr, rid, &md)) {
			break;
		}
		if (!md.rva || (md.impl_flags & DOTNET_METHOD_IMPL_CODE_TYPE_MASK) != DOTNET_METHOD_IMPL_IL) {
			continue;
		}
		ut64 method_paddr = PE_(bin_pe_rva_to_paddr)(bin, md.rva);
		RzBinDotnetMethodHeader hdr;
		if (!method_paddr || !rz_bin_dotnet_read_method_header(bin->b, method_paddr, &hdr) || !hdr.has_more_sects) {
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
 * \brief Append .NET CLR P/Invoke (`ImplMap`) native imports to \p out.
 */
void PE_(rz_bin_pe_get_clr_imports)(RzBinPEObj *bin, RzPVector /*<RzBinImport *>*/ *out) {
	if (!bin || !bin->clr || !bin->clr->has_tables || !out) {
		return;
	}
	const RzBinDotnetObj *clr = bin->clr;
	ut32 count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_IMPL_MAP);
	if (count == 0) {
		return;
	}

	ut32 ord_base = (ut32)rz_pvector_len(out);
	for (ut32 rid = 1; rid <= count; rid++) {
		RzBinDotnetImplMapRow im;
		if (!rz_bin_dotnet_read_implmap(clr, rid, &im)) {
			break;
		}
		ut32 mod_name_idx = 0;
		char *libname = NULL;
		if (im.import_scope && rz_bin_dotnet_read_module_ref(clr, im.import_scope, &mod_name_idx)) {
			libname = rz_bin_dotnet_get_string(clr, mod_name_idx);
		}
		char *imp_name = rz_bin_dotnet_get_string(clr, im.import_name);
		if (RZ_STR_ISEMPTY(imp_name)) {
			free(imp_name);
			free(libname);
			continue;
		}

		RzBinImport *imp = RZ_NEW0(RzBinImport);
		if (!imp) {
			free(imp_name);
			free(libname);
			break;
		}
		imp->name = imp_name;
		imp->libname = libname ? libname : rz_str_dup("");
		imp->bind = "NONE";
		imp->type = "FUNC";
		imp->ordinal = ++ord_base;

		RzBinDotnetTableId ftbl = DOTNET_TABLE_COUNT;
		ut32 frid = 0;
		if (rz_bin_dotnet_decode_coded_index(DOTNET_CODED_MEMBER_FORWARDED, im.member_forwarded, &ftbl, &frid) &&
			ftbl == DOTNET_TABLE_METHOD_DEF) {
			char *full = rz_bin_dotnet_resolve_token(clr, ((ut32)DOTNET_TABLE_METHOD_DEF << 24) | frid);
			if (full) {
				char *sep = strrchr(full, ':');
				if (sep && sep > full && sep[-1] == ':') {
					imp->classname = rz_str_ndup(full, (size_t)(sep - 1 - full));
				}
				free(full);
			}
		}
		rz_pvector_push(out, imp);
	}
}

/**
 * \brief Append deduplicated .NET `ModuleRef` (P/Invoke DLL) and `AssemblyRef` library names to \p out.
 */
void PE_(rz_bin_pe_get_clr_libs)(RzBinPEObj *bin, RzPVector /*<char *>*/ *out) {
	if (!bin || !bin->clr || !bin->clr->has_tables || !out) {
		return;
	}
	const RzBinDotnetObj *clr = bin->clr;
	ut32 mref_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_MODULE_REF);
	ut32 aref_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_ASSEMBLY_REF);
	if (mref_count == 0 && aref_count == 0) {
		return;
	}

	RzSetS *seen = rz_set_s_new(HT_STR_DUP);
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		const char *existing = *it;
		if (RZ_STR_ISNOTEMPTY(existing)) {
			rz_set_s_add(seen, existing);
		}
	}

	for (ut32 rid = 1; rid <= mref_count; rid++) {
		ut32 name_idx = 0;
		if (!rz_bin_dotnet_read_module_ref(clr, rid, &name_idx)) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(clr, name_idx);
		if (RZ_STR_ISNOTEMPTY(name) && !rz_set_s_contains(seen, name)) {
			rz_set_s_add(seen, name);
			rz_pvector_push(out, name);
		} else {
			free(name);
		}
	}

	for (ut32 rid = 1; rid <= aref_count; rid++) {
		RzBinDotnetAssemblyRefRow ar;
		if (!rz_bin_dotnet_read_assembly_ref(clr, rid, &ar)) {
			continue;
		}
		char *name = rz_bin_dotnet_get_string(clr, ar.name);
		if (RZ_STR_ISNOTEMPTY(name) && !rz_set_s_contains(seen, name)) {
			rz_set_s_add(seen, name);
			rz_pvector_push(out, name);
		} else {
			free(name);
		}
	}

	rz_set_s_free(seen);
}

static bool pe_clr_is_token_mnemonic(const char *mnem, size_t len, bool *is_call_or_jmp) {
	static const char *const cil_token_ops[] = {
		"ldstr",
		"callvirt",
		"newobj",
		"ldfld",
		"ldflda",
		"stfld",
		"ldsfld",
		"ldsflda",
		"stsfld",
		"ldobj",
		"stobj",
		"cpobj",
		"initobj",
		"newarr",
		"castclass",
		"isinst",
		"box",
		"unbox",
		"unbox.any",
		"ldelema",
		"ldelem",
		"stelem",
		"refanyval",
		"mkrefany",
		"sizeof",
		"constrained.",
		"ldtoken",
		"ldftn",
		"ldvirtftn",
	};
	*is_call_or_jmp = false;
	if ((len == 4 && !strncmp(mnem, "call", 4)) || (len == 3 && !strncmp(mnem, "jmp", 3))) {
		*is_call_or_jmp = true;
		return true;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cil_token_ops); i++) {
		if (strlen(cil_token_ops[i]) == len && !strncmp(mnem, cil_token_ops[i], len)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Replace CIL metadata token operands (`0x0A000001`, `0x70000001`, ...) with resolved names.
 */
RZ_OWN char *PE_(rz_bin_pe_enrich_clr_asm)(RzBinPEObj *bin, const char *asm_str, int asm_len) {
	if (!bin || !bin->clr || !asm_str || asm_len <= 4) {
		return NULL;
	}

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	bool changed = false;
	int pos = 0;
	int last_mnem_start = -1;
	int last_mnem_len = 0;

	while (pos < asm_len) {
		if (asm_str[pos] == ' ') {
			rz_strbuf_append_n(&sb, " ", 1);
			pos++;
			continue;
		}
		int tok_start = pos;
		while (pos < asm_len && asm_str[pos] != ' ') {
			pos++;
		}
		int tok_len = pos - tok_start;
		bool replaced = false;

		if (last_mnem_start >= 0 && tok_len > 2 &&
			asm_str[tok_start] == '0' && asm_str[tok_start + 1] == 'x') {
			bool is_call_or_jmp = false;
			if (pe_clr_is_token_mnemonic(asm_str + last_mnem_start, (size_t)last_mnem_len, &is_call_or_jmp)) {
				// Parse 32-bit CIL metadata token with no trailing punctuation.
				bool all_hex = (tok_len <= 10);
				ut32 token = 0;
				for (int k = 2; all_hex && k < tok_len; k++) {
					char ch = asm_str[tok_start + k];
					ut32 nib = 0;
					if (ch >= '0' && ch <= '9') {
						nib = (ut32)(ch - '0');
					} else if (ch >= 'a' && ch <= 'f') {
						nib = (ut32)(ch - 'a' + 10);
					} else if (ch >= 'A' && ch <= 'F') {
						nib = (ut32)(ch - 'A' + 10);
					} else {
						all_hex = false;
						break;
					}
					token = (token << 4) | nib;
				}
				int tail = pos;
				while (tail < asm_len && asm_str[tail] == ' ') {
					tail++;
				}
				ut32 tbl = DOTNET_TOKEN_TABLE(token);
				bool allowed = all_hex && token >= 0x01000000u &&
					(!is_call_or_jmp || (tail == asm_len && (tbl == DOTNET_TABLE_METHOD_DEF || tbl == DOTNET_TABLE_MEMBER_REF || tbl == DOTNET_TABLE_METHOD_SPEC)));
				if (allowed) {
					char *resolved = rz_bin_dotnet_resolve_token(bin->clr, token);
					if (RZ_STR_ISNOTEMPTY(resolved)) {
						rz_strbuf_append(&sb, resolved);
						free(resolved);
						replaced = true;
						changed = true;
					} else {
						free(resolved);
					}
				}
			}
		}

		if (!replaced) {
			rz_strbuf_append_n(&sb, asm_str + tok_start, tok_len);
			last_mnem_start = tok_start;
			last_mnem_len = tok_len;
		} else {
			last_mnem_start = -1;
			last_mnem_len = 0;
		}
	}

	if (!changed) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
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
 * \brief Resolve a `#US` user-string heap offset to its string data virtual address.
 */
ut64 PE_(rz_bin_pe_get_clr_us_offset)(RzBinPEObj *bin, ut32 us_offset) {
	if (!bin || !bin->clr || !bin->clr->us_buf || !bin->clr->us_stream || us_offset == 0) {
		return UT64_MAX;
	}
	ut64 us_size = rz_buf_size(bin->clr->us_buf);
	if (us_offset >= us_size) {
		return UT64_MAX;
	}
	ut64 data_off = us_offset;
	ut32 blob_len = 0;
	if (!rz_bin_dotnet_read_compressed_u32(bin->clr->us_buf, &data_off, &blob_len) ||
		blob_len > us_size - data_off) {
		return UT64_MAX;
	}
	return PE_(rz_bin_pe_get_image_base)(bin) +
		(ut64)bin->clr->header.metadata_rva + bin->clr->us_stream->offset + data_off;
}

/**
 * \brief Initialize .NET CLR metadata on \p bin when a COM descriptor directory is present.
 */
int PE_(bin_pe_init_clr)(RzBinPEObj *bin) {
	if (!bin || !bin->optional_header || !bin->data_directory) {
		return -1;
	}
	if (bin->optional_header->NumberOfRvaAndSizes <= PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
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
	if (!rsrc_rva || rsrc_size < 4) {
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
		if (mr.implementation != 0 || mr.offset > rsrc_size || rsrc_size - mr.offset < 4 || UT32_ADD_OVFCHK(rsrc_rva, mr.offset)) {
			continue;
		}
		ut32 entry_rva = rsrc_rva + mr.offset;
		ut64 entry_paddr = PE_(bin_pe_rva_to_paddr)(bin, entry_rva);
		ut32 res_len = 0;
		if (!rz_buf_read_le32_at(bin->b, entry_paddr, &res_len) || res_len > rsrc_size - mr.offset - 4) {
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
		br->paddr = entry_paddr + 4;
		br->vaddr = image_base + (ut64)entry_rva + 4;
		br->size = res_len;
		if (!br->time || !br->type || !br->language) {
			rz_bin_resource_free(br);
			return;
		}
		rz_pvector_push(out, br);
	}
}

static void pe_clr_push_utf16le_string(RzBuffer *heap_buf, ut64 data_off, ut32 str_bytes,
	ut64 paddr_base, ut64 vaddr_base, RzPVector /*<RzBinString *>*/ *out, RzSetU *seen) {
	ut64 str_paddr = paddr_base + data_off;
	if (str_bytes < 2 || rz_set_u_contains(seen, str_paddr)) {
		return;
	}
	ut8 *raw = malloc(str_bytes);
	if (!raw) {
		return;
	}
	if (rz_buf_read_at(heap_buf, data_off, raw, str_bytes) == (st64)str_bytes) {
		ut8 *utf8 = rz_str_utf16_to_utf8(raw, str_bytes, false);
		if (RZ_STR_ISNOTEMPTY(utf8)) {
			RzBinString *bs = RZ_NEW0(RzBinString);
			if (bs) {
				bs->string = (char *)utf8;
				bs->paddr = str_paddr;
				bs->vaddr = vaddr_base + data_off;
				bs->size = str_bytes;
				bs->length = str_bytes / 2;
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

/**
 * \brief Append decoded UTF-16LE entries from `#US` and `Constant` (`ELEMENT_TYPE_STRING`) `#Blob` rows to \p out.
 */
void PE_(rz_bin_pe_get_clr_user_strings)(RzBinPEObj *bin, RzPVector /*<RzBinString *>*/ *out) {
	if (!bin || !bin->clr || !out) {
		return;
	}
	const RzBinDotnetObj *clr = bin->clr;
	bool has_us = clr->us_buf && clr->us_stream && rz_buf_size(clr->us_buf) > 1;
	bool has_const = clr->has_tables && clr->blob_buf && clr->blob_stream &&
		rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_CONSTANT) > 0;
	if (!has_us && !has_const) {
		return;
	}

	RzSetU *seen = rz_set_u_new();
	if (!seen) {
		return;
	}
	void **it;
	rz_pvector_foreach (out, it) {
		RzBinString *existing = *it;
		rz_set_u_add(seen, existing->paddr);
	}

	ut64 image_base = PE_(rz_bin_pe_get_image_base)(bin);
	if (has_us) {
		ut64 us_size = rz_buf_size(clr->us_buf);
		ut64 us_paddr_base = clr->metadata_paddr + clr->us_stream->offset;
		ut64 us_vaddr_base = image_base + (ut64)clr->header.metadata_rva + clr->us_stream->offset;
		ut64 off = 1;
		while (off < us_size) {
			ut32 blob_len = 0;
			ut64 data_off = off;
			if (!rz_bin_dotnet_read_compressed_u32(clr->us_buf, &data_off, &blob_len) ||
				blob_len > us_size - data_off) {
				break;
			}
			pe_clr_push_utf16le_string(clr->us_buf, data_off, blob_len & ~1u,
				us_paddr_base, us_vaddr_base, out, seen);
			off = data_off + blob_len;
		}
	}

	if (has_const) {
		ut64 blob_size = rz_buf_size(clr->blob_buf);
		ut64 blob_paddr_base = clr->metadata_paddr + clr->blob_stream->offset;
		ut64 blob_vaddr_base = image_base + (ut64)clr->header.metadata_rva + clr->blob_stream->offset;
		ut32 const_count = rz_bin_dotnet_table_row_count(clr, DOTNET_TABLE_CONSTANT);
		for (ut32 rid = 1; rid <= const_count; rid++) {
			RzBinDotnetConstantRow cr;
			if (!rz_bin_dotnet_read_constant(clr, rid, &cr)) {
				break;
			}
			if (cr.type != DOTNET_ELEMENT_TYPE_STRING || cr.value == 0 || cr.value >= blob_size) {
				continue;
			}
			ut64 data_off = cr.value;
			ut32 blob_len = 0;
			if (!rz_bin_dotnet_read_compressed_u32(clr->blob_buf, &data_off, &blob_len) ||
				blob_len > blob_size - data_off) {
				continue;
			}
			pe_clr_push_utf16le_string(clr->blob_buf, data_off, blob_len & ~1u,
				blob_paddr_base, blob_vaddr_base, out, seen);
		}
	}

	rz_set_u_free(seen);
}
