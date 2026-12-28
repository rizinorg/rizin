// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_util/ht_sp.h>

typedef enum {
	CTOR_DTOR_NONE = 0,
	CTOR_DTOR_CTOR,
	CTOR_DTOR_DTOR,
} CtorDtorKind;

static const char *itanium_skip_source_name(const char *p, const char *end) {
	if (p >= end || !IS_DIGIT(*p) || *p == '0') {
		return NULL;
	}
	size_t len = 0;
	while (p < end && IS_DIGIT(*p)) {
		size_t d = (size_t)(*p - '0');
		if (len > (size_t)(end - p) / 10) {
			return NULL;
		}
		len = len * 10 + d;
		p++;
	}
	if (len == 0 || len > (size_t)(end - p)) {
		return NULL;
	}
	return p + len;
}

static const char *itanium_skip_abi_tags(const char *p, const char *end) {
	while (p < end && *p == 'B') {
		const char *next = itanium_skip_source_name(p + 1, end);
		if (!next) {
			return NULL;
		}
		p = next;
	}
	return p;
}

static const char *itanium_skip_seq_id(const char *p, const char *end) {
	while (p < end && (IS_DIGIT(*p) || (*p >= 'A' && *p <= 'Z'))) {
		p++;
	}
	if (p >= end || *p != '_') {
		return NULL;
	}
	return p + 1;
}

static const char *itanium_skip_balanced(const char *p, const char *end, int depth) {
	if (depth > 64) {
		return NULL;
	}
	while (p < end) {
		char c = *p;
		if (c == 'E') {
			return p + 1;
		}
		if (IS_DIGIT(c)) {
			p = itanium_skip_source_name(p, end);
			if (!p) {
				return NULL;
			}
		} else if (c == 'I' || c == 'N' || c == 'L' || c == 'X' || c == 'J' || c == 'F') {
			p = itanium_skip_balanced(p + 1, end, depth + 1);
			if (!p) {
				return NULL;
			}
		} else if (c == 'D' && p + 1 < end && (p[1] == 't' || p[1] == 'T')) {
			p = itanium_skip_balanced(p + 2, end, depth + 1);
			if (!p) {
				return NULL;
			}
		} else if (c == 'U' && p + 1 < end && (p[1] == 'l' || p[1] == 't')) {
			p = itanium_skip_balanced(p + 2, end, depth + 1);
			if (!p) {
				return NULL;
			}
		} else if (c == 'S') {
			p++;
			if (p >= end) {
				return NULL;
			}
			if (*p == '_' || *p == 't' || *p == 'a' || *p == 'b' ||
				*p == 's' || *p == 'i' || *p == 'o' || *p == 'd') {
				p++;
			} else {
				p = itanium_skip_seq_id(p, end);
				if (!p) {
					return NULL;
				}
			}
		} else if (c == 'T') {
			p = itanium_skip_seq_id(p + 1, end);
			if (!p) {
				return NULL;
			}
		} else {
			p++;
		}
	}
	return NULL;
}

static CtorDtorKind classify_mangled_ctor_dtor(const char *mangled, RzAnalysisCPPABI abi) {
	if (RZ_STR_ISEMPTY(mangled)) {
		return CTOR_DTOR_NONE;
	}
	if (abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
		if (rz_str_startswith(mangled, "??1") ||
			rz_str_startswith(mangled, "??_G") ||
			rz_str_startswith(mangled, "??_E")) {
			return CTOR_DTOR_DTOR;
		}
		if (rz_str_startswith(mangled, "??0")) {
			return CTOR_DTOR_CTOR;
		}
		return CTOR_DTOR_NONE;
	}
	// Itanium ABI constructors/destructors are nested names starting with _ZN (or __ZN on Mach-O).
	const char *p = NULL;
	if (rz_str_startswith(mangled, "__ZN")) {
		p = mangled + 4;
	} else if (rz_str_startswith(mangled, "_ZN")) {
		p = mangled + 3;
	} else {
		return CTOR_DTOR_NONE;
	}
	const char *end = p + strlen(p);
	while (p < end && (*p == 'r' || *p == 'V' || *p == 'K')) {
		p++;
	}
	if (p < end && (*p == 'R' || *p == 'O')) {
		p++;
	}
	CtorDtorKind last_kind = CTOR_DTOR_NONE;
	while (p < end) {
		char c = *p;
		if (c == 'E') {
			// A valid constructor/destructor nested name is followed by <bare-function-type>.
			return (p + 1 < end) ? last_kind : CTOR_DTOR_NONE;
		}
		if (IS_DIGIT(c)) {
			p = itanium_skip_source_name(p, end);
			p = p ? itanium_skip_abi_tags(p, end) : NULL;
			if (!p) {
				return CTOR_DTOR_NONE;
			}
			last_kind = CTOR_DTOR_NONE;
		} else if ((c == 'C' && p + 1 < end && (p[1] == '1' || p[1] == '2' || p[1] == '3' || p[1] == '5')) ||
			(c == 'D' && p + 1 < end && (p[1] == '0' || p[1] == '1' || p[1] == '2' || p[1] == '5'))) {
			p = itanium_skip_abi_tags(p + 2, end);
			if (!p) {
				return CTOR_DTOR_NONE;
			}
			last_kind = (c == 'C') ? CTOR_DTOR_CTOR : CTOR_DTOR_DTOR;
		} else if (c == 'I') {
			// Keep last_kind when template-args directly qualify a templated ctor/dtor.
			p = itanium_skip_balanced(p + 1, end, 1);
			if (!p) {
				return CTOR_DTOR_NONE;
			}
		} else if (c == 'S') {
			p++;
			if (p >= end) {
				return CTOR_DTOR_NONE;
			}
			if (*p == '_' || *p == 't' || *p == 'a' || *p == 'b' ||
				*p == 's' || *p == 'i' || *p == 'o' || *p == 'd') {
				p++;
			} else {
				p = itanium_skip_seq_id(p, end);
				if (!p) {
					return CTOR_DTOR_NONE;
				}
			}
			last_kind = CTOR_DTOR_NONE;
		} else if (c == 'T') {
			p = itanium_skip_seq_id(p + 1, end);
			if (!p) {
				return CTOR_DTOR_NONE;
			}
			last_kind = CTOR_DTOR_NONE;
		} else if (c == 'D' && p + 1 < end && (p[1] == 't' || p[1] == 'T')) {
			p = itanium_skip_balanced(p + 2, end, 1);
			if (!p) {
				return CTOR_DTOR_NONE;
			}
			last_kind = CTOR_DTOR_NONE;
		} else if (c == 'U' && p + 1 < end && (p[1] == 'l' || p[1] == 't')) {
			p = itanium_skip_balanced(p + 2, end, 1);
			p = p ? itanium_skip_seq_id(p, end) : NULL;
			if (!p) {
				return CTOR_DTOR_NONE;
			}
			last_kind = CTOR_DTOR_NONE;
		} else {
			return CTOR_DTOR_NONE;
		}
	}
	return CTOR_DTOR_NONE;
}

static bool is_ident_char(char c) {
	return IS_ALPHANUM((unsigned char)c) || c == '_';
}

static size_t skip_cpp_operator_token(const char *q) {
	static const char *const ops3[] = { "<=>", "<<=", ">>=", "->*" };
	static const char *const ops2[] = {
		"()", "[]", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=",
		"&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", ".*"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ops3); i++) {
		if (!strncmp(q, ops3[i], 3)) {
			return 3;
		}
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(ops2); i++) {
		if (!strncmp(q, ops2[i], 2)) {
			return 2;
		}
	}
	if (*q && strchr("+-*/%^&|~!=<>,", *q)) {
		return 1;
	}
	return 0;
}

static bool split_demangled_class_method(const char *demangled, char **out_class, char **out_method) {
	if (RZ_STR_ISEMPTY(demangled) || strstr(demangled, "{lambda(") || strstr(demangled, "<lambda_")) {
		return false;
	}
	const char *anon_ns = "(anonymous namespace)";
	size_t anon_ns_len = strlen(anon_ns);
	// Find the outermost parameter-list '(' outside template angle brackets, skipping operators and (anonymous namespace).
	int angle = 0;
	const char *paren = NULL;
	const char *op_pos = NULL;
	for (const char *p = demangled; *p; p++) {
		if (angle == 0 && *p == '(' && !strncmp(p, anon_ns, anon_ns_len)) {
			p += anon_ns_len - 1;
			continue;
		}
		if (angle == 0 && !op_pos && rz_str_startswith(p, "operator") &&
			(p == demangled || !is_ident_char(p[-1])) && !is_ident_char(p[8])) {
			op_pos = p;
			const char *q = p + 8;
			size_t tok_len = skip_cpp_operator_token(q);
			p = q + tok_len - 1;
			continue;
		}
		if (*p == '<') {
			angle++;
		} else if (*p == '>' && angle > 0) {
			angle--;
		} else if (*p == '(' && angle == 0) {
			// Reject local entities inside a function (e.g. Foo::bar()::Local::baz()).
			int depth = 1;
			const char *q = p + 1;
			while (*q && depth > 0) {
				if (*q == '(') {
					depth++;
				} else if (*q == ')') {
					depth--;
				}
				q++;
			}
			if (depth == 0 && q[0] == ':' && q[1] == ':') {
				return false;
			}
			paren = p;
			break;
		}
	}
	const char *end = paren ? paren : demangled + strlen(demangled);
	while (end > demangled && end[-1] == ' ') {
		end--;
	}
	const char *sep_limit = (op_pos && op_pos < end) ? op_pos : end;
	// Find last "::" before sep_limit outside '<...>' and '(...)'.
	angle = 0;
	int pdepth = 0;
	const char *last_sep = NULL;
	for (const char *p = demangled; p + 1 < sep_limit; p++) {
		if (*p == '<') {
			angle++;
		} else if (*p == '>' && angle > 0) {
			angle--;
		} else if (*p == '(') {
			pdepth++;
		} else if (*p == ')' && pdepth > 0) {
			pdepth--;
		} else if (angle == 0 && pdepth == 0 && p[0] == ':' && p[1] == ':') {
			last_sep = p;
			p++;
		}
	}
	if (!last_sep) {
		return false;
	}
	// Strip leading return type / visibility / calling convention up to last space outside '<...>' and '(...)' before last_sep.
	angle = 0;
	pdepth = 0;
	const char *cls_start = demangled;
	for (const char *p = demangled; p < last_sep; p++) {
		if (*p == '<') {
			angle++;
		} else if (*p == '>' && angle > 0) {
			angle--;
		} else if (*p == '(') {
			pdepth++;
		} else if (*p == ')' && pdepth > 0) {
			pdepth--;
		} else if (angle == 0 && pdepth == 0 && (*p == ' ' || *p == '*' || *p == '&')) {
			cls_start = p + 1;
		}
	}
	if (cls_start >= last_sep) {
		return false;
	}
	const char *meth_start = last_sep + 2;
	if (meth_start >= end) {
		return false;
	}
	*out_class = rz_str_ndup(cls_start, (size_t)(last_sep - cls_start));
	*out_method = rz_str_ndup(meth_start, (size_t)(end - meth_start));
	if (!*out_class || !*out_method) {
		RZ_FREE(*out_class);
		RZ_FREE(*out_method);
		return false;
	}
	return true;
}

/**
 * \brief Link demangled C++ symbol methods (including non-virtuals) to recovered RTTI classes
 *        and classify constructors, destructors, and virtual destructors.
 */
RZ_IPI void rz_analysis_rtti_link_symbols_and_ctors(RZ_NONNULL RzAnalysis *analysis, RzAnalysisCPPABI abi) {
	rz_return_if_fail(analysis);
	if (!analysis->binb.bin) {
		return;
	}
	RzBinObject *obj = rz_bin_cur_object(analysis->binb.bin);
	if (!obj) {
		return;
	}
	const RzPVector *symbols = rz_bin_object_get_symbols(obj);
	if (!symbols) {
		return;
	}
	RzPVector *all_classes = rz_analysis_class_get_all(analysis, false);
	if (!all_classes || rz_pvector_empty(all_classes)) {
		rz_pvector_free(all_classes);
		return;
	}
	rz_pvector_free(all_classes);

	// Cache polymorphic RTTI class lookups (raw class name -> 1=no, 2=yes) so
	// SDB sanitization stays exact while avoiding repeated SDB/vtable queries per symbol.
	HtSP *poly_cache = ht_sp_new(HT_STR_DUP, NULL, NULL);
	if (!poly_cache) {
		return;
	}

	const char *demangler = (abi == RZ_ANALYSIS_CPP_ABI_MSVC) ? "msvc" : "cxx";
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *sym = *it;
		if (!sym || !sym->vaddr || sym->vaddr == UT64_MAX || RZ_STR_ISEMPTY(sym->name)) {
			continue;
		}
		if (sym->is_imported) {
			continue;
		}
		const ut64 sym_vaddr = rz_bin_object_addr_with_base(obj, sym->vaddr);
		// Only link executable function symbols (skip data objects like std::cout / std::__ioinit)
		RzBinSection *sec = analysis->binb.get_vsect_at ? analysis->binb.get_vsect_at(analysis->binb.bin, sym_vaddr) : NULL;
		if (!sec || !(sec->perm & RZ_PERM_X)) {
			continue;
		}
		if (sym->type && !RZ_STR_EQ(sym->type, RZ_BIN_TYPE_FUNC_STR) && !RZ_STR_EQ(sym->type, RZ_BIN_TYPE_METH_STR) && !RZ_STR_EQ(sym->type, RZ_BIN_TYPE_NOTYPE_STR)) {
			continue;
		}
		char *demangled_owned = NULL;
		const char *demangled = sym->dname;
		if (RZ_STR_ISEMPTY(demangled) && analysis->binb.demangle) {
			demangled_owned = analysis->binb.demangle(analysis->binb.bin, demangler, sym->name);
			demangled = demangled_owned;
		}
		if (RZ_STR_ISEMPTY(demangled)) {
			free(demangled_owned);
			continue;
		}
		char *cls = NULL;
		char *meth = NULL;
		if (!split_demangled_class_method(demangled, &cls, &meth)) {
			free(demangled_owned);
			continue;
		}
		// Only link onto polymorphic RTTI classes (skip non-vtable namespace buckets like std::__1)
		bool cached = false;
		void *cached_val = ht_sp_find(poly_cache, cls, &cached);
		bool has_vt = false;
		if (cached) {
			has_vt = (cached_val == (void *)2);
		} else {
			if (rz_analysis_class_exists(analysis, cls)) {
				RzVector *vts = rz_analysis_class_vtable_get_all(analysis, cls);
				has_vt = vts && !rz_vector_empty(vts);
				rz_vector_free(vts);
			}
			ht_sp_insert(poly_cache, cls, has_vt ? (void *)2 : (void *)1);
		}
		if (!has_vt) {
			free(cls);
			free(meth);
			free(demangled_owned);
			continue;
		}

		const char *short_cls = analysis_cpp_unqualified_tail(cls);
		size_t short_cls_len = strcspn(short_cls, "<");
		CtorDtorKind mkind = classify_mangled_ctor_dtor(sym->name, abi);
		bool is_dtor = mkind == CTOR_DTOR_DTOR ||
			(short_cls_len > 0 && meth[0] == '~' &&
				strcspn(meth + 1, "<") == short_cls_len &&
				!strncmp(meth + 1, short_cls, short_cls_len)) ||
			strstr(demangled, "deleting destructor") != NULL;
		bool is_ctor = !is_dtor && (mkind == CTOR_DTOR_CTOR || (short_cls_len > 0 && strcspn(meth, "<") == short_cls_len && !strncmp(meth, short_cls, short_cls_len)));

		RzAnalysisMethod existing = { 0 };
		if (rz_analysis_class_method_get_by_addr(analysis, cls, sym_vaddr, &existing) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			bool updated = false;
			if (is_dtor) {
				RzAnalysisMethodType want = (existing.vtable_offset >= 0 || existing.method_type == RZ_ANALYSIS_CLASS_METHOD_VIRTUAL)
					? RZ_ANALYSIS_CLASS_METHOD_VIRTUAL_DESTRUCTOR
					: RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR;
				if (existing.method_type != want) {
					existing.method_type = want;
					updated = true;
				}
			} else if (is_ctor && existing.method_type == RZ_ANALYSIS_CLASS_METHOD_DEFAULT) {
				existing.method_type = RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR;
				updated = true;
			}
			if (updated) {
				analysis_class_method_set_escaped(analysis, cls, &existing);
			}
			rz_analysis_class_method_fini(&existing);
		} else {
			RzAnalysisMethod m = { 0 };
			m.addr = sym_vaddr;
			m.vtable_offset = -1;
			RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, sym_vaddr);
			const char *base_name = fcn ? fcn->name : sym->name;
			m.name = rz_str_dup(base_name);
			RzAnalysisMethod clash = { 0 };
			if (m.name && rz_analysis_class_method_get(analysis, cls, m.name, &clash) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
				rz_analysis_class_method_fini(&clash);
				free(m.name);
				m.name = rz_str_newf("%s_%" PFMT64x, base_name, sym_vaddr);
			}
			m.real_name = rz_str_dup(meth);
			if (is_dtor) {
				m.method_type = RZ_ANALYSIS_CLASS_METHOD_DESTRUCTOR;
			} else if (is_ctor) {
				m.method_type = RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR;
			} else {
				m.method_type = RZ_ANALYSIS_CLASS_METHOD_DEFAULT;
			}
			if (m.name && m.real_name) {
				analysis_class_method_set_escaped(analysis, cls, &m);
			}
			rz_analysis_class_method_fini(&m);
		}
		free(cls);
		free(meth);
		free(demangled_owned);
	}
	ht_sp_free(poly_cache);
}

RZ_API char *rz_analysis_rtti_demangle_class_name(RzAnalysis *analysis, const char *name) {
	RVTableContext context;
	rz_analysis_vtable_begin(analysis, &context);
	if (context.abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
		return rz_analysis_rtti_msvc_demangle_class_name(&context, name);
	}
	return rz_analysis_rtti_itanium_demangle_class_name(&context, name);
}

RZ_API void rz_analysis_rtti_print_at_vtable(RzAnalysis *analysis, ut64 addr, RzOutputMode mode, RZ_NONNULL RZ_BORROW RzCons *cons) {
	bool use_json = mode == RZ_OUTPUT_MODE_JSON;
	if (use_json) {
		rz_cons_print(cons, "[");
	}

	RVTableContext context;
	rz_analysis_vtable_begin(analysis, &context);
	if (context.abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
		rz_analysis_rtti_msvc_print_at_vtable(&context, addr, mode, false, cons);
	} else {
		rz_analysis_rtti_itanium_print_at_vtable(&context, addr, mode, cons);
	}

	if (use_json) {
		rz_cons_print(cons, "]\n");
	}
}

RZ_API void rz_analysis_rtti_print_all(RzAnalysis *analysis, RzOutputMode mode, RZ_NONNULL RZ_BORROW RzCons *cons) {
	RVTableContext context;
	rz_analysis_vtable_begin(analysis, &context);

	bool use_json = mode == RZ_OUTPUT_MODE_JSON;
	if (use_json) {
		rz_cons_print(cons, "[");
	}

	rz_interrupt_break_push(analysis->intr, NULL, NULL);
	RzList *vtables = rz_analysis_vtable_search(&context);
	RzListIter *vtableIter;
	RVTableInfo *table;

	if (vtables) {
		bool comma = false;
		bool success = false;
		rz_list_foreach (vtables, vtableIter, table) {
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			if (use_json && success) {
				rz_cons_print(cons, ",");
				comma = true;
			}
			if (context.abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
				success = rz_analysis_rtti_msvc_print_at_vtable(&context, table->saddr, mode, true, cons);
			} else {
				success = rz_analysis_rtti_itanium_print_at_vtable(&context, table->saddr, mode, cons);
			}
			if (success) {
				comma = false;
				if (!use_json) {
					rz_cons_print(cons, "\n");
				}
			}
		}
		if (use_json && !success && comma) {
			// drop last comma if necessary
			rz_cons_drop(cons, 1);
		}
	}
	rz_list_free(vtables);

	if (use_json) {
		rz_cons_print(cons, "]\n");
	}

	rz_interrupt_break_pop(analysis->intr);
}

RZ_API void rz_analysis_rtti_recover_all(RzAnalysis *analysis) {
	RzBinObject *bin_obj = rz_bin_cur_object(analysis->binb.bin);
	if (!bin_obj) {
		return;
	}
	switch (bin_obj->lang) {
	case RZ_BIN_LANGUAGE_DLANG:
		rz_analysis_rtti_dlang(analysis);
		break;
	case RZ_BIN_LANGUAGE_RUST:
		rz_analysis_rtti_rust(analysis);
		break;
	case RZ_BIN_LANGUAGE_SWIFT:
		rz_analysis_rtti_swift(analysis);
		break;
	case RZ_BIN_LANGUAGE_OBJC:
		rz_analysis_rtti_objc(analysis);
		// fallthrough
	default: {
		RVTableContext context;
		rz_analysis_vtable_begin(analysis, &context);

		rz_interrupt_break_push(analysis->intr, NULL, NULL);
		RzList *vtables = rz_analysis_vtable_search(&context);
		if (vtables) {
			if (context.abi == RZ_ANALYSIS_CPP_ABI_MSVC) {
				rz_analysis_rtti_msvc_recover_all(&context, vtables);
			} else {
				rz_analysis_rtti_itanium_recover_all(&context, vtables);
			}
			rz_analysis_no_rtti_analysis(&context, vtables);
		}
		rz_list_free(vtables);
		rz_interrupt_break_pop(analysis->intr);
	}
	}
}
