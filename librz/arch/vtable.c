// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#define VTABLE_BUFF_SIZE 10

#define VTABLE_READ_ADDR_FUNC(fname, read_fname, sz) \
	static bool fname(RzAnalysis *analysis, ut64 addr, ut64 *buf) { \
		ut8 tmp[sz]; \
		if (!analysis->iob.read_at(analysis->iob.io, addr, tmp, sz)) { \
			return false; \
		} \
		*buf = read_fname(tmp); \
		return true; \
	}
VTABLE_READ_ADDR_FUNC(vtable_read_addr_le8, rz_read_le8, 1)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_le16, rz_read_le16, 2)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_le32, rz_read_le32, 4)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_le64, rz_read_le64, 8)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_be8, rz_read_be8, 1)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_be16, rz_read_be16, 2)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_be32, rz_read_be32, 4)
VTABLE_READ_ADDR_FUNC(vtable_read_addr_be64, rz_read_be64, 8)

RZ_API void rz_analysis_vtable_info_free(RVTableInfo *vtable) {
	if (!vtable) {
		return;
	}
	rz_vector_clear(&vtable->methods);
	free(vtable);
}

RZ_API ut64 rz_analysis_vtable_info_get_size(RVTableContext *context, RVTableInfo *vtable) {
	ut64 entry_size = vtable->is_relative ? sizeof(ut32) : context->word_size;
	if (rz_vector_empty(&vtable->methods)) {
		return 0;
	}
	RVTableMethodInfo *last = rz_vector_index_ptr(&vtable->methods, rz_vector_len(&vtable->methods) - 1);
	if (UT64_ADD_OVFCHK(last->vtable_offset, entry_size)) {
		return UT64_MAX;
	}
	return last->vtable_offset + entry_size;
}

RZ_API bool rz_analysis_vtable_begin(RzAnalysis *analysis, RVTableContext *context) {
	context->analysis = analysis;
	context->abi = analysis->cpp_abi;
	context->word_size = (ut8)(analysis->bits / 8);
	const bool is_arm = analysis->cur->arch && rz_str_startswith(analysis->cur->arch, "arm");
	if (is_arm && context->word_size < 4) {
		context->word_size = 4;
	}
	switch (context->word_size) {
	case 1:
		context->read_addr = analysis->big_endian ? vtable_read_addr_be8 : vtable_read_addr_le8;
		break;
	case 2:
		context->read_addr = analysis->big_endian ? vtable_read_addr_be16 : vtable_read_addr_le16;
		break;
	case 4:
		context->read_addr = analysis->big_endian ? vtable_read_addr_be32 : vtable_read_addr_le32;
		break;
	case 8:
		context->read_addr = analysis->big_endian ? vtable_read_addr_be64 : vtable_read_addr_le64;
		break;
	default:
		return false;
	}
	return true;
}

static bool vtable_addr_in_text_section(RVTableContext *context, ut64 curAddress) {
	// section of the curAddress
	RzBinSection *value = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, curAddress);
	if (!value || !(value->perm & RZ_PERM_X)) {
		return false;
	}
	// If the pointed value lies in .text (or executable PLT/stub thunks such as __cxa_pure_virtual)
	return strstr(value->name, "text") != NULL ||
		strstr(value->name, "plt") != NULL ||
		strstr(value->name, "stub") != NULL ||
		!strcmp(value->name, ".code") ||
		!strcmp(value->name, "CODE");
}

static bool vtable_is_value_in_text_section(RVTableContext *context, ut64 curAddress, ut64 *value) {
	// value at the current address
	ut64 curAddressValue;
	if (!context->read_addr(context->analysis, curAddress, &curAddressValue)) {
		return false;
	}
	// if the value is in text section
	bool ret = vtable_addr_in_text_section(context, curAddressValue);
	if (value) {
		*value = curAddressValue;
	}
	return ret;
}

static bool vtable_read_s32(RVTableContext *context, ut64 addr, st32 *out) {
	ut8 tmp[4];
	if (!context->analysis->iob.read_at(context->analysis->iob.io, addr, tmp, sizeof(tmp))) {
		return false;
	}
	*out = (st32)(context->analysis->big_endian ? rz_read_be32(tmp) : rz_read_le32(tmp));
	return true;
}

static bool vtable_section_can_contain_vtables(RzBinSection *section) {
	if (section->is_segment) {
		return false;
	}
	return !strcmp(section->name, ".rodata") ||
		!strcmp(section->name, ".rdata") ||
		!strcmp(section->name, ".data.rel.ro") ||
		!strcmp(section->name, ".data.rel.ro.local") ||
		rz_str_endswith(section->name, "__const");
}

static bool section_can_contain_rtti(RzBinSection *section) {
	if (!section) {
		return false;
	}
	if (section->is_data) {
		return true;
	}
	return !strcmp(section->name, ".data.rel.ro") ||
		!strcmp(section->name, ".data.rel.ro.local") ||
		rz_str_endswith(section->name, "__const");
}

static bool section_can_contain_rtti_proxy(RzBinSection *section) {
	if (!section) {
		return false;
	}
	if (section_can_contain_rtti(section)) {
		return true;
	}
	return !strcmp(section->name, ".got") ||
		!strcmp(section->name, ".got.plt") ||
		!strcmp(section->name, ".rodata") ||
		!strcmp(section->name, ".rdata");
}

static bool vtable_resolve_rel_rtti(RVTableContext *context, ut64 vtable_addr, st32 rtti_rel, ut64 *out_rtti) {
	if (!rtti_rel) {
		return false;
	}
	ut64 proxy = vtable_addr + (st64)rtti_rel;
	RzBinSection *sec = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, proxy);
	if (!section_can_contain_rtti_proxy(sec)) {
		return false;
	}
	ut64 candidate = proxy;
	if (!strcmp(sec->name, ".got") || !strcmp(sec->name, ".got.plt")) {
		if (!context->read_addr(context->analysis, proxy, &candidate)) {
			return false;
		}
		RzBinSection *target_sec = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, candidate);
		if (!section_can_contain_rtti(target_sec)) {
			return false;
		}
	}
	// Verify candidate typeinfo has a readable printable type_name pointer at +word_size
	ut64 name_ptr = 0;
	if (!context->read_addr(context->analysis, candidate + context->word_size, &name_ptr)) {
		return false;
	}
	ut64 unique_mask = 1ULL << (context->word_size * 8 - 1);
	name_ptr &= ~unique_mask;
	ut8 name_buf[8] = { 0 };
	if (!name_ptr || !context->analysis->iob.read_at(context->analysis->iob.io, name_ptr, name_buf, sizeof(name_buf))) {
		return false;
	}
	if (!IS_DIGIT(name_buf[0]) && name_buf[0] != 'N' && name_buf[0] != 'S' && name_buf[0] != 'Z') {
		return false;
	}
	if (out_rtti) {
		*out_rtti = candidate;
	}
	return true;
}

static bool vtable_is_addr_rel_vtable_start_itanium(RVTableContext *context, ut64 curAddress) {
	if (!curAddress || curAddress == UT64_MAX || curAddress < 8 || (curAddress & 3) != 0) {
		return false;
	}
	st32 off_to_top = 0;
	st32 rtti_rel = 0;
	st32 slot0 = 0;
	if (!vtable_read_s32(context, curAddress - 8, &off_to_top) ||
		!vtable_read_s32(context, curAddress - 4, &rtti_rel) ||
		!vtable_read_s32(context, curAddress, &slot0)) {
		return false;
	}
	if (off_to_top > 0 || off_to_top < -0x100000 || (off_to_top & 3) != 0) {
		return false;
	}
	if (!slot0) {
		return false;
	}
	ut64 func0 = curAddress + (st64)slot0;
	if (func0 == curAddress || !vtable_addr_in_text_section(context, func0)) {
		return false;
	}
	return vtable_resolve_rel_rtti(context, curAddress, rtti_rel, NULL);
}

static RVTableInfo *vtable_parse_rel_at(RVTableContext *context, ut64 addr) {
	if (addr < 8) {
		return NULL;
	}
	st32 off_to_top = 0;
	if (!vtable_read_s32(context, addr - 8, &off_to_top)) {
		return NULL;
	}
	RVTableInfo *vtable = RZ_NEW0(RVTableInfo);
	if (!vtable) {
		return NULL;
	}
	vtable->saddr = addr;
	vtable->offset_to_top = (ut64)(st64)off_to_top;
	vtable->is_relative = true;
	rz_vector_init(&vtable->methods, sizeof(RVTableMethodInfo), NULL, NULL);

	ut64 cur = addr;
	while (true) {
		st32 rel = 0;
		if (!vtable_read_s32(context, cur, &rel)) {
			break;
		}
		if (rel == 0) {
			// Pure-virtual placeholder slot in relative vtables: continue only if next slot is a valid function
			// and does not start an xref target or adjacent relative vtable
			if (UT64_ADD_OVFCHK(cur, sizeof(ut32))) {
				break;
			}
			ut64 next_addr = cur + sizeof(ut32);
			st32 next_rel = 0;
			if (!vtable_read_s32(context, next_addr, &next_rel) || next_rel == 0 ||
				!vtable_addr_in_text_section(context, addr + (st64)next_rel)) {
				break;
			}
			RzList *ll = rz_analysis_xrefs_get_to(context->analysis, next_addr);
			bool has_xref = !rz_list_empty(ll);
			rz_list_free(ll);
			if (has_xref || vtable_is_addr_rel_vtable_start_itanium(context, next_addr) ||
				(!UT64_ADD_OVFCHK(next_addr, 8) && vtable_is_addr_rel_vtable_start_itanium(context, next_addr + 8))) {
				break;
			}
			cur = next_addr;
			continue;
		}
		ut64 target = addr + (st64)rel;
		if (!vtable_addr_in_text_section(context, target)) {
			break;
		}
		RVTableMethodInfo meth = {
			.addr = target,
			.vtable_offset = cur - vtable->saddr,
		};
		if (!rz_vector_push(&vtable->methods, &meth)) {
			break;
		}
		if (UT64_ADD_OVFCHK(cur, sizeof(ut32))) {
			break;
		}
		cur += sizeof(ut32);
		// Stop before an adjacent secondary relative vtable header or xref
		RzList *ll = rz_analysis_xrefs_get_to(context->analysis, cur);
		if (!rz_list_empty(ll)) {
			rz_list_free(ll);
			break;
		}
		rz_list_free(ll);
		if (!UT64_ADD_OVFCHK(cur, 8) && vtable_is_addr_rel_vtable_start_itanium(context, cur + 8)) {
			break;
		}
	}
	if (rz_vector_empty(&vtable->methods)) {
		rz_analysis_vtable_info_free(vtable);
		return NULL;
	}
	return vtable;
}

static bool vtable_is_addr_vtable_start_itanium(RVTableContext *context, RzBinSection *section, ut64 curAddress) {
	ut64 value;
	if (!curAddress || curAddress == UT64_MAX) {
		return false;
	}
	if (curAddress && !vtable_is_value_in_text_section(context, curAddress, NULL)) { // Vtable beginning referenced from the code
		return false;
	}
	if (!context->read_addr(context->analysis, curAddress - context->word_size, &value)) { // get the RTTI pointer
		return false;
	}
	RzBinSection *rtti_section = context->analysis->binb.get_vsect_at(context->analysis->binb.bin, value);
	if (value && !section_can_contain_rtti(rtti_section)) { // RTTI ptr must point somewhere in the data section
		return false;
	}
	if (!context->read_addr(context->analysis, curAddress - 2 * context->word_size, &value)) { // Offset to top
		return false;
	}
	if ((st32)value > 0) { // Offset to top has to be negative
		return false;
	}
	return true;
}

static bool vtable_is_addr_vtable_start_msvc(RVTableContext *context, ut64 curAddress) {
	RzAnalysisXRef *xref;
	RzListIter *xrefIter;

	if (!curAddress || curAddress == UT64_MAX) {
		return false;
	}
	if (curAddress && !vtable_is_value_in_text_section(context, curAddress, NULL)) {
		return false;
	}
	// total xref's to curAddress
	RzList *xrefs = rz_analysis_xrefs_get_to(context->analysis, curAddress);
	if (rz_list_empty(xrefs)) {
		rz_list_free(xrefs);
		return false;
	}
	rz_list_foreach (xrefs, xrefIter, xref) {
		// section in which currenct xref lies
		if (vtable_addr_in_text_section(context, xref->from)) {
			ut8 buf[VTABLE_BUFF_SIZE];
			context->analysis->iob.read_at(context->analysis->iob.io, xref->from, buf, sizeof(buf));

			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			rz_analysis_op(context->analysis, &aop, xref->from, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_BASIC);

			if (aop.type == RZ_ANALYSIS_OP_TYPE_MOV || aop.type == RZ_ANALYSIS_OP_TYPE_LEA) {
				rz_list_free(xrefs);
				rz_analysis_op_fini(&aop);
				return true;
			}

			rz_analysis_op_fini(&aop);
		}
	}
	rz_list_free(xrefs);
	return false;
}

static bool vtable_is_addr_vtable_start(RVTableContext *context, RzBinSection *section, ut64 curAddress) {
	if (context->abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
		return vtable_is_addr_vtable_start_msvc(context, curAddress);
	}
	if (context->abi == RZ_ANALYSIS_CPP_ABI_ITANIUM) {
		return vtable_is_addr_vtable_start_itanium(context, section, curAddress);
	}
	rz_return_val_if_reached(false);
}

RZ_API RVTableInfo *rz_analysis_vtable_parse_at(RVTableContext *context, ut64 addr) {
	ut64 offset_to_top;
	if (!context->read_addr(context->analysis, addr - 2 * context->word_size, &offset_to_top)) {
		return NULL;
	}

	RVTableInfo *vtable = calloc(1, sizeof(RVTableInfo));
	if (!vtable) {
		return NULL;
	}

	vtable->saddr = addr;
	if (context->word_size == 4) {
		vtable->offset_to_top = (ut64)(st64)(st32)offset_to_top;
	} else {
		vtable->offset_to_top = offset_to_top;
	}
	vtable->is_relative = false;

	rz_vector_init(&vtable->methods, sizeof(RVTableMethodInfo), NULL, NULL);

	RVTableMethodInfo meth;
	while (true) {
		ut64 val = UT64_MAX;
		if (!vtable_is_value_in_text_section(context, addr, &val)) {
			// Skip NULL pure-virtual slot only if followed immediately by a valid vtable entry without an xref boundary
			if (val == 0 && !UT64_ADD_OVFCHK(addr, context->word_size)) {
				ut64 next_addr = addr + context->word_size;
				if (vtable_is_value_in_text_section(context, next_addr, NULL)) {
					RzList *ll = rz_analysis_xrefs_get_to(context->analysis, next_addr);
					bool has_xref = !rz_list_empty(ll);
					rz_list_free(ll);
					if (!has_xref) {
						addr = next_addr;
						continue;
					}
				}
			}
			break;
		}
		meth.addr = val;
		meth.vtable_offset = addr - vtable->saddr;
		if (!rz_vector_push(&vtable->methods, &meth)) {
			break;
		}

		if (UT64_ADD_OVFCHK(addr, context->word_size)) {
			break;
		}
		addr += context->word_size;

		// a ref means the vtable has ended
		RzList *ll = rz_analysis_xrefs_get_to(context->analysis, addr);
		if (!rz_list_empty(ll)) {
			rz_list_free(ll);
			break;
		}
		rz_list_free(ll);
	}
	return vtable;
}

static bool vtable_list_covers_addr(RVTableContext *context, const RzList /*<RVTableInfo *>*/ *vtables, ut64 addr) {
	RzListIter *it;
	RVTableInfo *vt;
	rz_list_foreach (vtables, it, vt) {
		ut64 sz = rz_analysis_vtable_info_get_size(context, vt);
		if (addr >= vt->saddr && addr - vt->saddr < sz) {
			return true;
		}
	}
	return false;
}

RZ_API RzList /*<RVTableInfo *>*/ *rz_analysis_vtable_search(RVTableContext *context) {
	RzAnalysis *analysis = context->analysis;
	if (!analysis) {
		return NULL;
	}

	RzList *vtables = rz_list_newf((RzListFree)rz_analysis_vtable_info_free);
	if (!vtables) {
		return NULL;
	}

	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	const RzPVector *sections = obj ? analysis->binb.get_sections(obj) : NULL;
	if (!sections) {
		rz_list_free(vtables);
		return NULL;
	}

	rz_interrupt_break_push(analysis->intr, NULL, NULL);

	void **iter;
	RzBinSection *section;
	rz_pvector_foreach (sections, iter) {
		section = *iter;
		if (rz_interrupt_is_breaked(analysis->intr)) {
			break;
		}

		if (!vtable_section_can_contain_vtables(section)) {
			continue;
		}

		ut64 startAddress = section->vaddr;
		ut64 endAddress = startAddress + (section->vsize) - context->word_size;
		ut64 ss = endAddress - startAddress;
		if (ss > ST32_MAX) {
			break;
		}
		while (startAddress <= endAddress) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			if (!analysis->iob.is_valid_offset(analysis->iob.io, startAddress, 0)) {
				break;
			}

			if (vtable_is_addr_vtable_start(context, section, startAddress)) {
				RVTableInfo *vtable = rz_analysis_vtable_parse_at(context, startAddress);
				if (vtable) {
					rz_list_append(vtables, vtable);
					ut64 size = rz_analysis_vtable_info_get_size(context, vtable);
					if (size > 0) {
						startAddress += size;
						continue;
					}
				}
			}
			startAddress += context->word_size;
		}
	}

	// Fallback scan for Clang/LLVM relative C++ ABI vtables (32-bit self-relative slots in .rodata / __const)
	if (context->abi == RZ_ANALYSIS_CPP_ABI_ITANIUM && context->word_size >= 4) {
		rz_pvector_foreach (sections, iter) {
			section = *iter;
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			if (!vtable_section_can_contain_vtables(section) || section->vsize < 12) {
				continue;
			}
			ut64 last_off = section->vsize - sizeof(ut32);
			if (UT64_ADD_OVFCHK(section->vaddr, 8) || UT64_ADD_OVFCHK(section->vaddr, last_off)) {
				continue;
			}
			ut64 startAddress = section->vaddr + 8;
			ut64 endAddress = section->vaddr + last_off;
			if (endAddress < startAddress || (endAddress - startAddress) > ST32_MAX) {
				continue;
			}
			while (startAddress <= endAddress) {
				if (rz_interrupt_is_breaked(analysis->intr)) {
					break;
				}
				if (!analysis->iob.is_valid_offset(analysis->iob.io, startAddress, 0)) {
					break;
				}
				if (vtable_is_addr_rel_vtable_start_itanium(context, startAddress) &&
					!vtable_list_covers_addr(context, vtables, startAddress)) {
					RVTableInfo *vtable = vtable_parse_rel_at(context, startAddress);
					if (vtable) {
						rz_list_append(vtables, vtable);
						ut64 size = rz_analysis_vtable_info_get_size(context, vtable);
						if (size > 0) {
							if (UT64_ADD_OVFCHK(startAddress, size)) {
								break;
							}
							startAddress += size;
							continue;
						}
					}
				}
				if (UT64_ADD_OVFCHK(startAddress, sizeof(ut32))) {
					break;
				}
				startAddress += sizeof(ut32);
			}
		}
	}

	rz_interrupt_break_pop(analysis->intr);

	if (rz_list_empty(vtables)) {
		// stripped binary?
		rz_list_free(vtables);
		return NULL;
	}
	return vtables;
}

RZ_API void rz_analysis_list_vtables(RzAnalysis *analysis, RzOutputMode mode, RZ_NONNULL RZ_BORROW RzCons *cons) {
	RVTableContext context;
	rz_analysis_vtable_begin(analysis, &context);

	const char *noMethodName = "No Name found";
	RVTableMethodInfo *curMethod;
	RzListIter *vtableIter;
	RVTableInfo *table;

	RzList *vtables = rz_analysis_vtable_search(&context);

	if (mode == RZ_OUTPUT_MODE_JSON) {
		PJ *pj = pj_new();
		if (!pj) {
			rz_list_free(vtables);
			return;
		}
		pj_a(pj);
		rz_list_foreach (vtables, vtableIter, table) {
			pj_o(pj);
			pj_kN(pj, "offset", table->saddr);
			pj_ka(pj, "methods");
			rz_vector_foreach (&table->methods, curMethod) {
				RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(analysis, curMethod->addr, 0);
				const char *const name = fcn ? fcn->name : NULL;
				pj_o(pj);
				pj_kN(pj, "offset", curMethod->addr);
				pj_ks(pj, "name", name ? name : noMethodName);
				pj_end(pj);
			}
			pj_end(pj);
			pj_end(pj);
		}
		pj_end(pj);
		rz_cons_print(cons, pj_string(pj));
		rz_cons_print(cons, "\n");
		pj_free(pj);
	} else {
		rz_list_foreach (vtables, vtableIter, table) {
			ut64 vtableStartAddress = table->saddr;
			ut64 stride = table->is_relative ? sizeof(ut32) : context.word_size;
			rz_cons_printf(cons, "\nVtable Found at 0x%08" PFMT64x "\n", vtableStartAddress);
			rz_vector_foreach (&table->methods, curMethod) {
				RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(analysis, curMethod->addr, 0);
				const char *const name = fcn ? fcn->name : NULL;
				rz_cons_printf(cons, "0x%08" PFMT64x " : %s\n", vtableStartAddress + curMethod->vtable_offset, name ? name : noMethodName);
			}
			(void)stride;
			rz_cons_printf(cons, "\n");
		}
	}
	rz_list_free(vtables);
}
