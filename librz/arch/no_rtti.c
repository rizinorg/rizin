// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_core.h>

/**
 * \file no_rtti.c
 * This file does the analysis which does not require RTTI information.
 *
 * Virtual Table Detection :
 *
 * Generally with RTTI, enough information is available and hence we can easily pair
 * virtual table(s) with corresponding class(es).
 * Without RTTI, we use references to vtable base addresses to figure out corresponding classes.
 * The constructors have data xrefs to virtual table base addresses. Hence for each virtual table,
 * we can find the constructor(s) that use it.
 */

static void get_method_class_map(RzCore *core, RZ_OUT HtSS *method_class_map) {
	RzAnalysis *analysis = core->analysis;
	RzPVector *classes = rz_analysis_class_get_all(analysis, false);

	char *name = NULL;

	void **iter;
	rz_pvector_foreach (classes, iter) {
		SdbKv *kv = *iter;
		const char *class_name = sdbkv_key(kv);

		RzVector *methods = rz_analysis_class_method_get_all(analysis, class_name);
		RzAnalysisMethod *meth;
		rz_vector_foreach (methods, meth) {
			ut64 addr = meth->addr;
			RzAnalysisFunction *function = rz_analysis_get_fcn_in(analysis, addr, RZ_ANALYSIS_FCN_TYPE_ROOT);
			if (!function) {
				function = rz_analysis_get_fcn_in(analysis, addr, RZ_ANALYSIS_FCN_TYPE_NULL);
			}
			if (!function) {
				continue;
			}
			bool found = false;
			ht_ss_find(method_class_map, function->name, &found);
			if (found) {
				continue;
			}
			ht_ss_insert(method_class_map, function->name, (char *)class_name);
		}
		rz_vector_free(methods);
		if (name != NULL) {
			break;
		}
	}
	rz_pvector_free(classes);
}

static const char *class_name_from_method(HtSS *method_class_map, RzAnalysisFunction *method) {
	bool found = false;
	const char *class_name = ht_ss_find(method_class_map, method->name, &found);
	if (!found) {
		return NULL;
	}
	return class_name;
}

static RzAnalysisMethod get_class_method(RzAnalysis *analysis, RVTableMethodInfo *vmethod, const char *class_name) {
	RzAnalysisMethod method = { 0 };
	if (!rz_analysis_class_method_exists_by_addr(analysis, class_name, vmethod->addr)) {
		method.addr = vmethod->addr;
		method.vtable_offset = vmethod->vtable_offset;
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, vmethod->addr);
		method.name = fcn ? rz_str_dup(fcn->name) : rz_str_newf("virtual_%" PFMT64d, method.vtable_offset);
		// Temporarily set as attr name
		method.real_name = fcn ? rz_str_dup(fcn->name) : rz_str_newf("virtual_%" PFMT64d, method.vtable_offset);
		method.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL;
	} else {
		RzAnalysisMethod exist_meth = { 0 };
		if (rz_analysis_class_method_get_by_addr(analysis, class_name, vmethod->addr, &exist_meth) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			method.addr = vmethod->addr;
			method.name = rz_str_dup(exist_meth.name);
			method.real_name = rz_str_dup(exist_meth.real_name);
			method.vtable_offset = vmethod->vtable_offset;
			method.method_type = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL;
			rz_analysis_class_method_fini(&exist_meth);
		} else {
			rz_warn_if_reached();
		}
	}
	return method;
}

/**
 * \param analysis Rizin analysis object
 * \param vtable_info Information about current virtual table
 * \param addr_vect Vector of addresses to calculate xrefs to. For first call, this should have a single address pointing to vtable saadr
 * \param method_class_map Map between methods and their class
 * \param depth Recursion depth, for first call, it should be 0
 * \brief Recursively calculates xrefs to virtual tables. Stops analysis when the first class method (in a branch) is discovered which uses the vtable.
 */
static void xrefs_to_vtables_recursive(RzAnalysis *analysis, RVTableInfo *vtable_info, RzVector /*<ut64>*/ *addr_vect, HtSS *method_class_map, ut16 depth) {
	// Limiting the depth because class virtual table analysis is generally done in first few depths.
	// This prevents redundant recursive analysis of vtables containing debug functions / non-virtual method vtables
	if (rz_vector_len(addr_vect) == 0 || depth == 5) {
		return;
	}
	RzVector *new_addr_vect = rz_vector_new(sizeof(ut64), NULL, NULL);
	ut64 *it;

	bool found = false;
	rz_vector_foreach (addr_vect, it) {
		ut64 addr = *it;
		RzList *xref_list = rz_analysis_xrefs_get_to(analysis, addr);
		if (!xref_list) {
			continue;
		}
		RzListIter *itt;
		RzAnalysisXRef *xref;
		rz_list_foreach (xref_list, itt, xref) {
			RzAnalysisFunction *func = rz_analysis_get_fcn_in(analysis, xref->from, 0);
			if (!func) {
				continue;
			}
			rz_vector_push(new_addr_vect, &func->addr);
			const char *class_name = class_name_from_method(method_class_map, func);
			if (!class_name) {
				continue;
			}
			found = true;
			RzAnalysisVTable vtable = { 0 };
			vtable.addr = vtable_info->saddr;
			RVTableMethodInfo *vmethod;
			rz_vector_foreach (&vtable_info->methods, vmethod) {
				RzAnalysisMethod method = get_class_method(analysis, vmethod, class_name);
				rz_analysis_class_method_set(analysis, class_name, &method);
				rz_analysis_class_method_fini(&method);
			}
			rz_analysis_class_vtable_set(analysis, class_name, &vtable);
			rz_analysis_class_vtable_fini(&vtable);
		}
		rz_list_free(xref_list);
	}
	if (!found) {
		xrefs_to_vtables_recursive(analysis, vtable_info, new_addr_vect, method_class_map, depth + 1);
	}
	rz_vector_free(new_addr_vect);
}

static bool func_calls_delete_or_free(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	if (!analysis || !fcn) {
		return false;
	}
	RzList *xrefs = rz_analysis_function_get_xrefs_from(fcn);
	if (!xrefs) {
		return false;
	}
	bool is_del = false;
	RzListIter *it;
	RzAnalysisXRef *xref;
	rz_list_foreach (xrefs, it, xref) {
		if (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL) {
			continue;
		}
		RzAnalysisFunction *callee = rz_analysis_get_function_at(analysis, xref->to);
		const char *cname = callee ? callee->name : NULL;
		if (!cname && analysis->flb.get_at) {
			RzFlagItem *fi = analysis->flb.get_at(analysis->flb.f, xref->to, false);
			cname = fi ? fi->name : NULL;
		}
		if (cname && (strstr(cname, "operator_delete") || strstr(cname, "operator delete") || strstr(cname, "_Zdl") || strstr(cname, "_Zda") || strstr(cname, "??3@") || strstr(cname, "??_V@") || rz_str_endswith(cname, ".free") || RZ_STR_EQ(cname, "free"))) {
			is_del = true;
			break;
		}
	}
	rz_list_free(xrefs);
	return is_del;
}

static bool vtable_contains_addr(const RVTableInfo *vtable_info, ut64 addr) {
	RVTableMethodInfo *vm;
	rz_vector_foreach (&vtable_info->methods, vm) {
		if (vm->addr == addr) {
			return true;
		}
	}
	return false;
}

static bool vtable_entries_inside_fcn(const RVTableInfo *vtable_info, RzAnalysisFunction *fcn) {
	RVTableMethodInfo *vm;
	rz_vector_foreach (&vtable_info->methods, vm) {
		if (vm->addr != fcn->addr && rz_analysis_function_contains(fcn, vm->addr)) {
			return true;
		}
	}
	return false;
}

static bool op_is_indirect_jmp(ut32 op_type) {
	ut32 base = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_UJMP || base == RZ_ANALYSIS_OP_TYPE_MJMP;
}

static bool op_is_ctrl_flow_end(ut32 op_type) {
	ut32 base = op_type & RZ_ANALYSIS_OP_TYPE_MASK;
	return base == RZ_ANALYSIS_OP_TYPE_JMP || base == RZ_ANALYSIS_OP_TYPE_CJMP ||
		base == RZ_ANALYSIS_OP_TYPE_CALL || base == RZ_ANALYSIS_OP_TYPE_UCALL ||
		base == RZ_ANALYSIS_OP_TYPE_RET || base == RZ_ANALYSIS_OP_TYPE_TRAP ||
		base == RZ_ANALYSIS_OP_TYPE_ILL || base == RZ_ANALYSIS_OP_TYPE_UNK;
}

/**
 * \brief Check whether a data xref at \p from stores the address \p saddr into an object slot
 *        (distinguishing vtable pointer writes from jump tables and global pointer loads/compares).
 */
static bool xref_stores_vtable_ptr(RzAnalysis *analysis, ut64 from, ut64 saddr) {
	if (!analysis->iob.read_at || from == UT64_MAX) {
		return false;
	}
	ut8 buf[16];
	if (!analysis->iob.read_at(analysis->iob.io, from, buf, sizeof(buf))) {
		return false;
	}
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	int len = rz_analysis_op(analysis, &op, from, buf, sizeof(buf),
		RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
	if (len <= 0) {
		rz_analysis_op_fini(&op);
		return false;
	}
	ut32 base = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
	bool direct_imm = (base == RZ_ANALYSIS_OP_TYPE_MOV || base == RZ_ANALYSIS_OP_TYPE_STORE) &&
		op.val == saddr && op.disp != saddr;
	if (direct_imm && (base == RZ_ANALYSIS_OP_TYPE_STORE || (op.dst && op.dst->type == RZ_ANALYSIS_VAL_MEM && op.dst->reg))) {
		rz_analysis_op_fini(&op);
		return true;
	}
	bool addr_load = direct_imm || base == RZ_ANALYSIS_OP_TYPE_LEA || base == RZ_ANALYSIS_OP_TYPE_ADD;
	char *target_reg = NULL;
	if (addr_load && op.dst && op.dst->type == RZ_ANALYSIS_VAL_REG && op.dst->reg && op.dst->reg->name) {
		target_reg = rz_str_dup(op.dst->reg->name);
	}
	rz_analysis_op_fini(&op);
	if (!addr_load) {
		return false;
	}

	// Scan a short straight-line window for a store of the computed vtable address.
	ut64 cur = from + (ut64)len;
	bool stored = false;
	for (int i = 0; i < 8; i++) {
		if (UT64_ADD_OVFCHK(cur, sizeof(buf)) ||
			!analysis->iob.read_at(analysis->iob.io, cur, buf, sizeof(buf))) {
			break;
		}
		rz_analysis_op_init(&op);
		int nlen = rz_analysis_op(analysis, &op, cur, buf, sizeof(buf),
			RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL);
		if (nlen <= 0) {
			rz_analysis_op_fini(&op);
			break;
		}
		ut32 nbase = op.type & RZ_ANALYSIS_OP_TYPE_MASK;
		if (op_is_indirect_jmp(op.type)) {
			rz_analysis_op_fini(&op);
			free(target_reg);
			return false;
		}
		if (op_is_ctrl_flow_end(op.type)) {
			rz_analysis_op_fini(&op);
			break;
		}
		bool writes_mem = (nbase == RZ_ANALYSIS_OP_TYPE_STORE) ||
			(nbase == RZ_ANALYSIS_OP_TYPE_MOV && op.dst &&
				op.dst->type == RZ_ANALYSIS_VAL_MEM && op.dst->reg);
		if (writes_mem && (!target_reg || (op.src[0] && op.src[0]->type == RZ_ANALYSIS_VAL_REG && op.src[0]->reg && op.src[0]->reg->name && RZ_STR_EQ(op.src[0]->reg->name, target_reg)))) {
			stored = true;
			rz_analysis_op_fini(&op);
			break;
		}
		if (target_reg && op.dst && op.dst->type == RZ_ANALYSIS_VAL_REG &&
			op.dst->reg && op.dst->reg->name && RZ_STR_EQ(op.dst->reg->name, target_reg) &&
			nbase != RZ_ANALYSIS_OP_TYPE_ADD) {
			rz_analysis_op_fini(&op);
			break;
		}
		cur += (ut64)nlen;
		rz_analysis_op_fini(&op);
	}
	free(target_reg);
	return stored;
}

/**
 * \brief Synthesize anonymous classes (class_0x<vtable>), constructors, destructors,
 *        and constructor-chained base class links for stripped / -fno-rtti binaries.
 */
static void no_rtti_synthesize_stripped_classes(RVTableContext *context, RzList /*<RVTableInfo *>*/ *vtables) {
	RzAnalysis *analysis = context->analysis;
	HtUP *ctor_to_class = ht_up_new(NULL, free);
	RzList /*<RzAnalysisFunction *>*/ *ctor_fcns = rz_list_new();
	if (!ctor_to_class || !ctor_fcns) {
		ht_up_free(ctor_to_class);
		rz_list_free(ctor_fcns);
		return;
	}

	RzListIter *it;
	RVTableInfo *vtable_info;
	rz_list_foreach (vtables, it, vtable_info) {
		if (rz_vector_empty(&vtable_info->methods)) {
			continue;
		}
		RzList *xrefs = rz_analysis_xrefs_get_to(analysis, vtable_info->saddr);
		if (!xrefs || rz_list_empty(xrefs)) {
			rz_list_free(xrefs);
			continue;
		}
		RzList /*<RzAnalysisFunction *>*/ *valid_fcns = rz_list_new();
		if (!valid_fcns) {
			rz_list_free(xrefs);
			continue;
		}
		bool is_jmptbl = false;
		RzListIter *xit;
		RzAnalysisXRef *xref;
		rz_list_foreach (xrefs, xit, xref) {
			if (xref->type != RZ_ANALYSIS_XREF_TYPE_DATA) {
				continue;
			}
			RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(analysis, xref->from, 0);
			if (!fcn) {
				continue;
			}
			if (vtable_entries_inside_fcn(vtable_info, fcn)) {
				is_jmptbl = true;
				break;
			}
			if (xref_stores_vtable_ptr(analysis, xref->from, vtable_info->saddr)) {
				rz_list_append(valid_fcns, fcn);
			}
		}
		rz_list_free(xrefs);
		if (is_jmptbl || rz_list_empty(valid_fcns)) {
			rz_list_free(valid_fcns);
			continue;
		}

		char *cls_name = rz_str_newf("class_0x%" PFMT64x, vtable_info->saddr);
		if (!cls_name) {
			rz_list_free(valid_fcns);
			continue;
		}
		rz_analysis_class_create(analysis, cls_name);

		RzAnalysisVTable vt = {
			.id = NULL,
			.offset = 0,
			.addr = vtable_info->saddr,
			.size = rz_analysis_vtable_info_get_size(context, vtable_info),
		};
		rz_analysis_class_vtable_set(analysis, cls_name, &vt);
		rz_analysis_class_vtable_fini(&vt);

		RVTableMethodInfo *vmeth;
		rz_vector_foreach (&vtable_info->methods, vmeth) {
			RzAnalysisMethod m = get_class_method(analysis, vmeth, cls_name);
			analysis_class_method_set_escaped(analysis, cls_name, &m);
			rz_analysis_class_method_fini(&m);
		}

		RzAnalysisFunction *fcn;
		rz_list_foreach (valid_fcns, xit, fcn) {
			bool in_vt = vtable_contains_addr(vtable_info, fcn->addr);
			bool calls_del = func_calls_delete_or_free(analysis, fcn);
			RzAnalysisMethodType mtype = RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR;
			if (in_vt && calls_del) {
				mtype = RZ_ANALYSIS_CLASS_METHOD_VIRTUAL_DESTRUCTOR;
			} else if (calls_del) {
				mtype = RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR;
			} else if (in_vt) {
				continue;
			}

			RzAnalysisMethod existing = { 0 };
			if (rz_analysis_class_method_get_by_addr(analysis, cls_name, fcn->addr, &existing) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
				existing.method_type = mtype;
				analysis_class_method_set_escaped(analysis, cls_name, &existing);
				rz_analysis_class_method_fini(&existing);
			} else {
				RzAnalysisMethod m = {
					.name = rz_str_dup(fcn->name),
					.real_name = rz_str_dup(fcn->name),
					.addr = fcn->addr,
					.vtable_offset = -1,
					.method_type = mtype,
				};
				if (m.name && m.real_name) {
					analysis_class_method_set_escaped(analysis, cls_name, &m);
				}
				rz_analysis_class_method_fini(&m);
			}
			if (mtype == RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR) {
				bool found = false;
				ht_up_find(ctor_to_class, fcn->addr, &found);
				if (!found) {
					char *ctor_cls = rz_str_dup(cls_name);
					if (ctor_cls && ht_up_insert(ctor_to_class, fcn->addr, ctor_cls)) {
						rz_list_append(ctor_fcns, fcn);
					} else {
						free(ctor_cls);
					}
				}
			}
		}
		free(cls_name);
		rz_list_free(valid_fcns);
	}

	// Infer base-class links when a derived constructor calls a base constructor
	RzAnalysisFunction *ctor;
	rz_list_foreach (ctor_fcns, it, ctor) {
		const char *derived_cls = ht_up_find(ctor_to_class, ctor->addr, NULL);
		if (!derived_cls) {
			continue;
		}
		RzList *out_xrefs = rz_analysis_function_get_xrefs_from(ctor);
		if (!out_xrefs) {
			continue;
		}
		RzListIter *xit;
		RzAnalysisXRef *xref;
		rz_list_foreach (out_xrefs, xit, xref) {
			if (xref->type != RZ_ANALYSIS_XREF_TYPE_CALL) {
				continue;
			}
			const char *base_cls = ht_up_find(ctor_to_class, xref->to, NULL);
			if (base_cls && !RZ_STR_EQ(base_cls, derived_cls)) {
				RzAnalysisBaseClass base = {
					.id = NULL,
					.offset = 0,
					.class_name = rz_str_dup(base_cls),
				};
				rz_analysis_class_base_set(analysis, derived_cls, &base);
				rz_analysis_class_base_fini(&base);
			}
		}
		rz_list_free(out_xrefs);
	}

	rz_list_free(ctor_fcns);
	ht_up_free(ctor_to_class);
}

/**
 * \brief Runs non-rtti required analysis on binaries : connecting vtables to classes using recursive data xrefs
 * \param context Vtble context object
 * \param vtables List of virtual tables
 */
RZ_API void rz_analysis_no_rtti_analysis(RZ_NONNULL RVTableContext *context, RZ_NONNULL RzList /*<RVTableInfo *>*/ *vtables) {
	RzAnalysis *analysis = context->analysis;
	RzCore *core = analysis->core;

	RzPVector *existing_classes = rz_analysis_class_get_all(analysis, false);
	bool had_classes = existing_classes && !rz_pvector_empty(existing_classes);
	rz_pvector_free(existing_classes);

	if (!had_classes) {
		RzBinObject *bin_obj = analysis->binb.bin ? rz_bin_cur_object(analysis->binb.bin) : NULL;
		RzBinLanguage lang = bin_obj ? RZ_BIN_LANGUAGE_MASK(bin_obj->lang) : RZ_BIN_LANGUAGE_UNKNOWN;
		if (lang == RZ_BIN_LANGUAGE_CXX || lang == RZ_BIN_LANGUAGE_MSVC ||
			lang == RZ_BIN_LANGUAGE_C || lang == RZ_BIN_LANGUAGE_UNKNOWN) {
			no_rtti_synthesize_stripped_classes(context, vtables);
		}
		return;
	}

	HtSS *method_class_map = ht_ss_new(HT_STR_DUP, HT_STR_DUP);
	get_method_class_map(core, method_class_map);

	RzListIter *it;
	RVTableInfo *vtable_info;
	rz_list_foreach (vtables, it, vtable_info) {
		RzVector *addr_vect = rz_vector_new(sizeof(ut64), NULL, NULL);
		rz_vector_push(addr_vect, &vtable_info->saddr);
		xrefs_to_vtables_recursive(analysis, vtable_info, addr_vect, method_class_map, 0);
		rz_vector_free(addr_vect);
	}
	ht_ss_free(method_class_map);
}