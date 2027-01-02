// SPDX-FileCopyrightText: 2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"
#include <rz_util/rz_graph_drawable.h>

static void rz_analysis_class_base_delete_class(RzAnalysis *analysis, const char *class_name);
static void rz_analysis_class_method_delete_class(RzAnalysis *analysis, const char *class_name);
static void rz_analysis_class_vtable_delete_class(RzAnalysis *analysis, const char *class_name);
static void rz_analysis_class_base_rename_class(RzAnalysis *analysis, const char *class_name_old, const char *class_name_new);
static void rz_analysis_class_method_rename_class(RzAnalysis *analysis, const char *old_class_name, const char *new_class_name);
static void rz_analysis_class_vtable_rename_class(RzAnalysis *analysis, const char *old_class_name, const char *new_class_name);

static const char *key_class(const char *name) {
	return name;
}

static char *key_attr_types(const char *name) {
	return rz_str_newf("attrtypes.%s", name);
}

static char *key_attr_type_attrs(const char *class_name, const char *attr_type) {
	return rz_str_newf("attr.%s.%s", class_name, attr_type);
}

static char *key_attr_content(const char *class_name, const char *attr_type, const char *attr_id) {
	return rz_str_newf("attr.%s.%s.%s", class_name, attr_type, attr_id);
}

static char *key_attr_content_specific(const char *class_name, const char *attr_type, const char *attr_id) {
	return rz_str_newf("attr.%s.%s.%s.specific", class_name, attr_type, attr_id);
}

typedef enum {
	RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD,
	RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE,
	RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE
} RzAnalysisClassAttrType;

static const char *attr_type_id(RzAnalysisClassAttrType attr_type) {
	switch (attr_type) {
	case RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD:
		return "method";
	case RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE:
		return "vtable";
	case RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE:
		return "base";
	default:
		return NULL;
	}
}

RZ_API void rz_analysis_class_recover_from_rzbin(RzAnalysis *analysis) {
	rz_interrupt_break_push(analysis->intr, NULL, NULL);
	RzBinObject *bin_obj = rz_bin_cur_object(analysis->binb.bin);
	if (!bin_obj) {
		rz_interrupt_break_pop(analysis->intr);
		return;
	}
	const RzPVector *classes = rz_bin_object_get_classes(bin_obj);
	if (classes) {
		void **iter_class;
		RzBinClass *class;
		rz_pvector_foreach (classes, iter_class) {
			class = *iter_class;
			if (rz_interrupt_is_breaked(analysis->intr)) {
				break;
			}
			if (!rz_analysis_class_exists(analysis, class->name)) {
				rz_analysis_class_create(analysis, class->name);
				RzList *methods = class->methods;
				if (methods) {
					rz_analysis_class_method_recover(analysis, class, methods);
				}
			}
		}
	}
	rz_interrupt_break_pop(analysis->intr);
}

RZ_API RzAnalysisClassErr rz_analysis_class_create(RzAnalysis *analysis, const char *name) {
	char *name_sanitized = rz_str_sanitize_sdb_key(name);
	if (!name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err = RZ_ANALYSIS_CLASS_ERR_SUCCESS;
	const char *key = key_class(name_sanitized);
	if (!sdb_exists(analysis->sdb_classes, key)) {
		sdb_set(analysis->sdb_classes, key, "c");
		RzEventClass event = { .name = name_sanitized };
		if (analysis->ev) {
			rz_event_send(analysis->ev, RZ_EVENT_CLASS_NEW, &event);
		}
	} else {
		err = RZ_ANALYSIS_CLASS_ERR_CLASH;
	}

	free(name_sanitized);
	return err;
}

RZ_API void rz_analysis_class_delete(RzAnalysis *analysis, const char *name) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(name);
	if (!class_name_sanitized) {
		return;
	}

	rz_analysis_class_base_delete_class(analysis, class_name_sanitized);
	rz_analysis_class_method_delete_class(analysis, class_name_sanitized);
	rz_analysis_class_vtable_delete_class(analysis, class_name_sanitized);

	if (!sdb_remove(analysis->sdb_classes, key_class(class_name_sanitized))) {
		free(class_name_sanitized);
		return;
	}

	char *key = key_attr_types(class_name_sanitized);
	if (!key) {
		free(class_name_sanitized);
		return;
	}
	char *attr_type_array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);

	char *attr_type;
	sdb_aforeach(attr_type, attr_type_array) {
		key = key_attr_type_attrs(class_name_sanitized, attr_type);
		if (!key) {
			continue;
		}
		char *attr_id_array = sdb_get(analysis->sdb_classes_attrs, key);
		sdb_remove(analysis->sdb_classes_attrs, key);
		free(key);
		if (attr_id_array) {
			char *attr_id;
			sdb_aforeach(attr_id, attr_id_array) {
				key = key_attr_content(class_name_sanitized, attr_type, attr_id);
				if (key) {
					sdb_remove(analysis->sdb_classes_attrs, key);
					free(key);
				}
				key = key_attr_content_specific(class_name_sanitized, attr_type, attr_id);
				if (key) {
					sdb_remove(analysis->sdb_classes_attrs, key);
					free(key);
				}
				sdb_aforeach_next(attr_id);
			}
			free(attr_id_array);
		}
		sdb_aforeach_next(attr_type);
	}
	free(attr_type_array);

	key = key_attr_types(class_name_sanitized);
	if (key) {
		sdb_remove(analysis->sdb_classes_attrs, key);
		free(key);
	}

	RzEventClass event = { .name = class_name_sanitized };
	if (analysis->ev) {
		rz_event_send(analysis->ev, RZ_EVENT_CLASS_DEL, &event);
	}

	free(class_name_sanitized);
}

static bool rz_analysis_class_exists_raw(RzAnalysis *analysis, const char *name) {
	return sdb_exists(analysis->sdb_classes, key_class(name));
}

RZ_API bool rz_analysis_class_exists(RzAnalysis *analysis, const char *name) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(name);
	if (!class_name_sanitized) {
		return false;
	}
	bool r = rz_analysis_class_exists_raw(analysis, class_name_sanitized);
	free(class_name_sanitized);
	return r;
}

RZ_API RZ_OWN RzPVector /*<SdbKv *>*/ *rz_analysis_class_get_all(RzAnalysis *analysis, bool sorted) {
	return sdb_get_items(analysis->sdb_classes, sorted);
}

RZ_API void rz_analysis_class_foreach(RzAnalysis *analysis, SdbForeachCallback cb, void *user) {
	sdb_foreach(analysis->sdb_classes, cb, user);
}

static bool rename_key(Sdb *sdb, const char *key_old, const char *key_new) {
	char *content = sdb_get(sdb, key_old);
	if (!content) {
		return false;
	}
	sdb_remove(sdb, key_old);
	sdb_set(sdb, key_new, content);
	free(content);
	return true;
}

RZ_API RzAnalysisClassErr rz_analysis_class_rename(RzAnalysis *analysis, const char *old_name, const char *new_name) {
	if (rz_analysis_class_exists(analysis, new_name)) {
		return RZ_ANALYSIS_CLASS_ERR_CLASH;
	}

	char *old_name_sanitized = rz_str_sanitize_sdb_key(old_name);
	if (!old_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	char *new_name_sanitized = rz_str_sanitize_sdb_key(new_name);
	if (!new_name_sanitized) {
		free(old_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	RzAnalysisClassErr err = RZ_ANALYSIS_CLASS_ERR_SUCCESS;

	rz_analysis_class_base_rename_class(analysis, old_name, new_name);
	rz_analysis_class_method_rename_class(analysis, old_name, new_name);
	rz_analysis_class_vtable_rename_class(analysis, old_name, new_name);

	if (!rename_key(analysis->sdb_classes, key_class(old_name_sanitized), key_class(new_name_sanitized))) {
		err = RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_CLASS;
		goto beach;
	}

	char *key = key_attr_types(old_name_sanitized);
	if (key) {
		char *attr_types = sdb_get(analysis->sdb_classes_attrs, key);
		free(key);
		char *attr_type_cur;
		sdb_aforeach(attr_type_cur, attr_types) {
			char *key = key_attr_type_attrs(old_name, attr_type_cur);
			if (!key) {
				continue;
			}
			char *attr_ids = sdb_get(analysis->sdb_classes_attrs, key);
			free(key);
			char *attr_id_cur;
			sdb_aforeach(attr_id_cur, attr_ids) {
				key = key_attr_content(old_name, attr_type_cur, attr_id_cur);
				char *new_key = key_attr_content(new_name, attr_type_cur, attr_id_cur);
				if (key && new_key) {
					rename_key(analysis->sdb_classes_attrs, key, new_key);
				}
				free(key);
				free(new_key);
				sdb_aforeach_next(attr_id_cur);
			}
			free(attr_ids);
			key = key_attr_type_attrs(old_name, attr_type_cur);
			char *new_key = key_attr_type_attrs(new_name, attr_type_cur);
			if (key && new_key) {
				rename_key(analysis->sdb_classes_attrs, key, new_key);
			}
			sdb_aforeach_next(attr_type_cur);
		}
		free(attr_types);
	}

	key = key_attr_types(old_name_sanitized);
	char *new_key = key_attr_types(new_name_sanitized);
	if (key && new_key) {
		rename_key(analysis->sdb_classes_attrs, key, new_key);
	}
	free(key);
	free(new_key);

	RzEventClassRename event = {
		.name_old = old_name_sanitized,
		.name_new = new_name_sanitized
	};
	if (analysis->ev) {
		rz_event_send(analysis->ev, RZ_EVENT_CLASS_RENAME, &event);
	}

beach:
	free(old_name_sanitized);
	free(new_name_sanitized);
	return err;
}

// all ids must be sanitized
static char *rz_analysis_class_get_attr_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id, bool specific) {
	const char *attr_type_str = attr_type_id(attr_type);
	char *key = specific
		? key_attr_content_specific(class_name, attr_type_str, attr_id)
		: key_attr_content(class_name, attr_type_str, attr_id);
	if (!key) {
		return NULL;
	}
	char *ret = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	return ret;
}

// ids will be sanitized automatically
static char *rz_analysis_class_get_attr(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id, bool specific) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return false;
	}
	char *attr_id_sanitized = rz_str_sanitize_sdb_key(attr_id);
	if (!attr_id_sanitized) {
		free(class_name_sanitized);
		return false;
	}

	char *ret = rz_analysis_class_get_attr_raw(analysis, class_name_sanitized, attr_type, attr_id_sanitized, specific);

	free(class_name_sanitized);
	free(attr_id_sanitized);

	return ret;
}

// all ids must be sanitized
static RzAnalysisClassErr rz_analysis_class_set_attr_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id, const char *content) {
	const char *attr_type_str = attr_type_id(attr_type);

	if (!rz_analysis_class_exists_raw(analysis, class_name)) {
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_CLASS;
	}

	char *key = key_attr_types(class_name);
	if (key) {
		sdb_array_add(analysis->sdb_classes_attrs, key, attr_type_str);
		free(key);
	}
	key = key_attr_type_attrs(class_name, attr_type_str);
	if (key) {
		sdb_array_add(analysis->sdb_classes_attrs, key, attr_id);
		free(key);
	}
	key = key_attr_content(class_name, attr_type_str, attr_id);
	if (key) {
		sdb_set(analysis->sdb_classes_attrs, key, content);
		free(key);
	}

	RzEventClassAttrSet event = {
		.attr = {
			.class_name = class_name,
			.attr_type = attr_type,
			.attr_id = attr_id },
		.content = content
	};
	if (analysis->ev) {
		rz_event_send(analysis->ev, RZ_EVENT_CLASS_ATTR_SET, &event);
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

// ids will be sanitized automatically
static RzAnalysisClassErr rz_analysis_class_set_attr(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id, const char *content) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	char *attr_id_sanitized = rz_str_sanitize_sdb_key(attr_id);
	if (!attr_id_sanitized) {
		free(class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	RzAnalysisClassErr err = rz_analysis_class_set_attr_raw(analysis, class_name_sanitized, attr_type, attr_id_sanitized, content);

	free(class_name_sanitized);
	free(attr_id_sanitized);

	return err;
}

static RzAnalysisClassErr rz_analysis_class_delete_attr_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id) {
	const char *attr_type_str = attr_type_id(attr_type);

	char *key = key_attr_content(class_name, attr_type_str, attr_id);
	if (key) {
		sdb_remove(analysis->sdb_classes_attrs, key);
		free(key);
	}
	key = key_attr_content_specific(class_name, attr_type_str, attr_id);
	if (key) {
		sdb_remove(analysis->sdb_classes_attrs, key);
		free(key);
	}

	key = key_attr_type_attrs(class_name, attr_type_str);
	if (key) {
		sdb_array_remove(analysis->sdb_classes_attrs, key, attr_id);
		if (!sdb_exists(analysis->sdb_classes_attrs, key)) {
			sdb_array_remove(analysis->sdb_classes_attrs, key_attr_types(class_name), attr_type_str);
		}
		free(key);
	}

	RzEventClassAttr event = {
		.class_name = class_name,
		.attr_type = attr_type,
		.attr_id = attr_id
	};
	if (analysis->ev) {
		rz_event_send(analysis->ev, RZ_EVENT_CLASS_ATTR_DEL, &event);
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static RzAnalysisClassErr rz_analysis_class_delete_attr(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	char *attr_id_sanitized = rz_str_sanitize_sdb_key(attr_id);
	if (!attr_id_sanitized) {
		free(class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	RzAnalysisClassErr err = rz_analysis_class_delete_attr_raw(analysis, class_name_sanitized, attr_type, attr_id_sanitized);

	free(class_name_sanitized);
	free(attr_id_sanitized);
	return err;
}

static RzAnalysisClassErr rz_analysis_class_rename_attr_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id_old, const char *attr_id_new) {
	const char *attr_type_str = attr_type_id(attr_type);
	char *key = key_attr_type_attrs(class_name, attr_type_str);
	if (!key) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	if (sdb_array_contains(analysis->sdb_classes_attrs, key, attr_id_new)) {
		free(key);
		return RZ_ANALYSIS_CLASS_ERR_CLASH;
	}

	if (!sdb_array_remove(analysis->sdb_classes_attrs, key, attr_id_old)) {
		free(key);
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_ATTR;
	}

	sdb_array_add(analysis->sdb_classes_attrs, key, attr_id_new);
	free(key);

	key = key_attr_content(class_name, attr_type_str, attr_id_old);
	if (key) {
		char *content = sdb_get(analysis->sdb_classes_attrs, key);
		if (content) {
			sdb_remove(analysis->sdb_classes_attrs, key);
			key = key_attr_content(class_name, attr_type_str, attr_id_new);
			sdb_set(analysis->sdb_classes_attrs, key, content);
			free(content);
		}
		free(key);
	}

	key = key_attr_content_specific(class_name, attr_type_str, attr_id_old);
	if (key) {
		char *content = sdb_get(analysis->sdb_classes_attrs, key);
		if (content) {
			sdb_remove(analysis->sdb_classes_attrs, key);
			key = key_attr_content_specific(class_name, attr_type_str, attr_id_new);
			sdb_set(analysis->sdb_classes_attrs, key, content);
			free(content);
		}
		free(key);
	}

	RzEventClassAttrRename event = {
		.attr = {
			.class_name = class_name,
			.attr_type = attr_type,
			.attr_id = attr_id_old },
		.attr_id_new = attr_id_new
	};
	if (analysis->ev) {
		rz_event_send(analysis->ev, RZ_EVENT_CLASS_ATTR_RENAME, &event);
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static RzAnalysisClassErr rz_analysis_class_rename_attr(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *attr_id_old, const char *attr_id_new) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	char *attr_id_old_sanitized = rz_str_sanitize_sdb_key(attr_id_old);
	if (!attr_id_old_sanitized) {
		free(class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	char *attr_id_new_sanitized = rz_str_sanitize_sdb_key(attr_id_new);
	if (!attr_id_new_sanitized) {
		free(class_name_sanitized);
		free(attr_id_old_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr ret = rz_analysis_class_rename_attr_raw(analysis, class_name_sanitized, attr_type, attr_id_old_sanitized, attr_id_new_sanitized);
	free(class_name_sanitized);
	free(attr_id_old_sanitized);
	free(attr_id_new_sanitized);
	return ret;
}

static void rz_analysis_class_unique_attr_id_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, char *out, size_t out_size) {
	ut64 id = 0;
	char *key = key_attr_type_attrs(class_name, attr_type_id(attr_type));
	if (!key) {
		return;
	}
	do {
		snprintf(out, out_size, "%" PFMT64u, id);
		id++;
	} while (sdb_array_contains(analysis->sdb_classes_attrs, key, out));
	free(key);
}

static char *flagname_attr(const char *attr_type, const char *class_name, const char *attr_id) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return NULL;
	}
	char *attr_id_sanitized = rz_str_sanitize_sdb_key(attr_id);
	if (!attr_id_sanitized) {
		free(class_name_sanitized);
		return NULL;
	}
	char *r = rz_str_newf("%s.%s.%s", attr_type, class_name, attr_id);
	free(class_name_sanitized);
	free(attr_id_sanitized);
	return r;
}

static void rz_analysis_class_set_flag(RzAnalysis *analysis, const char *name, ut64 addr, ut32 size) {
	if (!name || !analysis->cb.flg_class_set) {
		return;
	}
	analysis->cb.flg_class_set(analysis->flb.f, name, addr, size);
}

static void rz_analysis_class_unset_flag(RzAnalysis *analysis, const char *name) {
	if (!name || !analysis->flb.unset_name || !analysis->cb.flg_class_get) {
		return;
	}
	if (analysis->cb.flg_class_get(analysis->flb.f, name)) {
		analysis->flb.unset_name(analysis->flb.f, name);
	}
}

static void rz_analysis_class_rename_flag(RzAnalysis *analysis, const char *old_name, const char *new_name) {
	if (!old_name || !new_name || !analysis->flb.unset || !analysis->cb.flg_class_get || !analysis->cb.flg_class_set) {
		return;
	}
	RzFlagItem *flag = analysis->cb.flg_class_get(analysis->flb.f, old_name);
	if (!flag) {
		return;
	}
	ut64 addr = flag->offset;
	analysis->flb.unset(analysis->flb.f, flag);
	analysis->cb.flg_class_set(analysis->flb.f, new_name, addr, 0);
}

static RzAnalysisClassErr rz_analysis_class_add_attr_unique_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *content, char *attr_id_out, size_t attr_id_out_size) {
	char attr_id[16];
	rz_analysis_class_unique_attr_id_raw(analysis, class_name, attr_type, attr_id, sizeof(attr_id));

	RzAnalysisClassErr err = rz_analysis_class_set_attr(analysis, class_name, attr_type, attr_id, content);
	if (err != RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		return err;
	}

	if (attr_id_out) {
		rz_str_ncpy(attr_id_out, attr_id, attr_id_out_size);
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static RzAnalysisClassErr rz_analysis_class_add_attr_unique(RzAnalysis *analysis, const char *class_name, RzAnalysisClassAttrType attr_type, const char *content, char *attr_id_out, size_t attr_id_out_size) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	RzAnalysisClassErr err = rz_analysis_class_add_attr_unique_raw(analysis, class_name_sanitized, attr_type, content, attr_id_out, attr_id_out_size);

	free(class_name_sanitized);
	return err;
}

// ---- METHODS ----
// Format: addr,vtable_offset

static char *flagname_method(const char *class_name, const char *meth_name) {
	if (rz_str_startswith(meth_name, "method.")) {
		return rz_str_dup(meth_name);
	}
	return flagname_attr("method", class_name, meth_name);
}

RZ_API void rz_analysis_class_method_fini(RZ_NULLABLE RzAnalysisMethod *meth) {
	if (!meth) {
		return;
	}
	free(meth->name);
	free(meth->real_name);
}

RZ_API void rz_analysis_class_method_recover(RzAnalysis *analysis, RzBinClass *cls, RzList /*<RzBinSymbol *>*/ *methods) {
	RzListIter *iter_method;
	RzBinSymbol *sym;
	rz_list_foreach (methods, iter_method, sym) {
		if (!rz_analysis_class_method_exists(analysis, cls->name, sym->name)) {
			// detect constructor or destructor but not implemented
			// Temporarily set to default
			RzAnalysisMethod method = { 0 };
			method.addr = sym->vaddr;
			method.vtable_offset = -1;
			RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, sym->vaddr);
			char *method_name = rz_str_dup(sym->name);
			if (method_name) {
				rz_str_split(method_name, '(');
			}
			method.name = fcn ? rz_str_dup(fcn->name) : rz_str_dup(method_name);
			// this replace is required due SDB using commas to split the stored data.
			// some c++ function names might have templates like foo<char, int>()
			// which breaks the decoding from the SDB data
			method.real_name = method_name ? rz_str_replace(method_name, ",", "#_#", 1) : method_name;
			method.method_type = RZ_ANALYSIS_CLASS_METHOD_DEFAULT;
			rz_analysis_class_method_set(analysis, cls->name, &method);
			rz_analysis_class_method_fini(&method);
		}
	}
}

RZ_API bool rz_analysis_class_method_exists(RzAnalysis *analysis, const char *class_name, const char *meth_name) {
	char *content = rz_analysis_class_get_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD, meth_name, false);
	if (!content) {
		return false;
	}

	return true;
}

RZ_API bool rz_analysis_class_method_exists_by_addr(RzAnalysis *analysis, const char *class_name, ut64 addr) {
	RzVector *vec = rz_analysis_class_method_get_all(analysis, class_name);
	if (!vec) {
		return false;
	}
	RzAnalysisMethod *meth;
	rz_vector_foreach (vec, meth) {
		if (meth->addr == addr) {
			rz_vector_free(vec);
			return true;
		}
	}
	rz_vector_free(vec);
	return false;
}

RZ_API RzAnalysisClassErr rz_analysis_class_method_get_by_addr(RzAnalysis *analysis, const char *class_name, ut64 addr, RzAnalysisMethod *method) {
	RzVector *vec = rz_analysis_class_method_get_all(analysis, class_name);
	if (!vec) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisMethod *meth;
	rz_vector_foreach (vec, meth) {
		if (meth->addr == addr) {
			method->name = rz_str_dup(meth->name);
			method->addr = meth->addr;
			method->method_type = meth->method_type;
			method->vtable_offset = meth->vtable_offset;
			method->real_name = rz_str_dup(meth->real_name);
			rz_vector_free(vec);
			return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
		}
	}
	rz_vector_free(vec);
	return RZ_ANALYSIS_CLASS_ERR_OTHER;
}

// if the method exists: store it in *meth and return RZ_ANALYSIS_CLASS_ERR_SUCCESS
// else return the error, contents of *meth are undefined
RZ_API RzAnalysisClassErr rz_analysis_class_method_get(RzAnalysis *analysis, const char *class_name, const char *meth_name, RzAnalysisMethod *meth) {
	char *content = rz_analysis_class_get_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD, meth_name, false);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_ATTR;
	}

	char *cur = content;
	char *next;
	sdb_anext(cur, &next);

	meth->addr = rz_num_math(NULL, cur);
	cur = next;

	if (!cur) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	sdb_anext(cur, &next);
	meth->vtable_offset = atoll(cur);
	cur = next;

	if (!cur) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	sdb_anext(cur, &next);
	meth->method_type = rz_num_math(NULL, cur);
	cur = next;

	if (!cur) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	sdb_anext(cur, NULL);

	meth->real_name = rz_str_dup(cur);
	// this replace is required due SDB using commas to split the stored data.
	// some c++ function names might have templates like foo<char, int>()
	// which breaks the decoding from the SDB data
	meth->real_name = rz_str_replace(meth->real_name, "#_#", ",", 1);

	free(content);

	meth->name = rz_str_sanitize_sdb_key(meth_name);
	if (!meth->name) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static void rz_analysis_class_method_fini_proxy(void *e, void *user) {
	(void)user;
	RzAnalysisMethod *meth = e;
	rz_analysis_class_method_fini(meth);
}

RZ_API RzVector /*<RzAnalysisMethod>*/ *rz_analysis_class_method_get_all(RzAnalysis *analysis, const char *class_name) {
	RzVector *vec = rz_vector_new(sizeof(RzAnalysisMethod), rz_analysis_class_method_fini_proxy, NULL);
	if (!vec) {
		return NULL;
	}

	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		rz_vector_free(vec);
		return NULL;
	}
	char *key = key_attr_type_attrs(class_name_sanitized, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD));
	if (!key) {
		rz_vector_free(vec);
		free(class_name_sanitized);
		return NULL;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	free(class_name_sanitized);

	rz_vector_reserve(vec, (size_t)sdb_alen(array));
	char *cur;
	sdb_aforeach(cur, array) {
		RzAnalysisMethod meth;
		if (rz_analysis_class_method_get(analysis, class_name, cur, &meth) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			rz_vector_push(vec, &meth);
		}
		sdb_aforeach_next(cur);
	}
	free(array);

	return vec;
}

RZ_API RzAnalysisClassErr rz_analysis_class_method_set(RzAnalysis *analysis, const char *class_name, RzAnalysisMethod *meth) {
	char *content = rz_str_newf("%" PFMT64u "%c%" PFMT64d "%c%" PFMT32u "%c%s", meth->addr, SDB_RS, meth->vtable_offset, SDB_RS, meth->method_type, SDB_RS, meth->real_name);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err = rz_analysis_class_set_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD, meth->name, content);
	free(content);
	if (err != RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		return err;
	}
	char *fn = flagname_method(class_name, meth->name);
	if (fn) {
		rz_analysis_class_set_flag(analysis, fn, meth->addr, 0);
		free(fn);
	}
	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

RZ_API RzAnalysisClassErr rz_analysis_class_method_rename(RzAnalysis *analysis, const char *class_name, const char *old_meth_name, const char *new_meth_name) {
	RzAnalysisMethod meth;
	if (rz_analysis_class_method_get(analysis, class_name, old_meth_name, &meth) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		meth.real_name = rz_str_dup(new_meth_name);
		rz_analysis_class_method_set(analysis, class_name, &meth);
		rz_analysis_class_method_fini(&meth);
	}

	RzAnalysisClassErr err = rz_analysis_class_rename_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD, old_meth_name, new_meth_name);
	if (err != RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		return err;
	}
	char *old_fn = flagname_method(class_name, old_meth_name);
	char *new_fn = flagname_method(class_name, new_meth_name);
	if (old_fn && new_fn) {
		rz_analysis_class_rename_flag(analysis, old_fn, new_fn);
	}
	free(old_fn);
	free(new_fn);
	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static void rz_analysis_class_method_rename_class(RzAnalysis *analysis, const char *old_class_name, const char *new_class_name) {
	char *key = key_attr_type_attrs(old_class_name, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD));
	if (!key) {
		return;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	if (!array) {
		return;
	}
	char *cur;
	sdb_aforeach(cur, array) {
		char *old_fn = flagname_method(old_class_name, cur);
		char *new_fn = flagname_method(new_class_name, cur);
		if (old_fn && new_fn) {
			rz_analysis_class_rename_flag(analysis, old_fn, new_fn);
		}
		free(old_fn);
		free(new_fn);
		sdb_aforeach_next(cur);
	}
	free(array);
}

static void rz_analysis_class_method_delete_class(RzAnalysis *analysis, const char *class_name) {
	char *key = key_attr_type_attrs(class_name, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD));
	if (!key) {
		return;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	if (!array) {
		return;
	}
	char *cur;
	sdb_aforeach(cur, array) {
		char *fn = flagname_method(class_name, cur);
		if (fn) {
			rz_analysis_class_unset_flag(analysis, fn);
		}
		free(fn);
		sdb_aforeach_next(cur);
	}
	free(array);
}

RZ_API RzAnalysisClassErr rz_analysis_class_method_delete(RzAnalysis *analysis, const char *class_name, const char *meth_name) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	char *meth_name_sanitized = rz_str_sanitize_sdb_key(meth_name);
	if (!meth_name_sanitized) {
		free(class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err = rz_analysis_class_delete_attr_raw(analysis, class_name_sanitized, RZ_ANALYSIS_CLASS_ATTR_TYPE_METHOD, meth_name_sanitized);
	if (err == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		char *fn = flagname_method(class_name_sanitized, meth_name_sanitized);
		if (fn) {
			rz_analysis_class_unset_flag(analysis, fn);
		}
		free(fn);
	}
	free(class_name_sanitized);
	free(meth_name_sanitized);
	return err;
}

// ---- BASE ----

RZ_API void rz_analysis_class_base_fini(RzAnalysisBaseClass *base) {
	free(base->id);
	free(base->class_name);
}

RZ_API RzAnalysisClassErr rz_analysis_class_base_get(RzAnalysis *analysis, const char *class_name, const char *base_id, RzAnalysisBaseClass *base) {
	char *content = rz_analysis_class_get_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE, base_id, false);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_ATTR;
	}

	char *cur = content;
	char *next;
	sdb_anext(cur, &next);

	base->class_name = rz_str_dup(cur);
	if (!base->class_name) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	cur = next;
	if (!cur) {
		free(content);
		free(base->class_name);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	sdb_anext(cur, NULL);

	base->offset = rz_num_math(NULL, cur);

	free(content);

	base->id = rz_str_sanitize_sdb_key(base_id);
	if (!base->id) {
		free(base->class_name);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static void rz_analysis_class_base_fini_proxy(void *e, void *user) {
	(void)user;
	RzAnalysisBaseClass *base = e;
	rz_analysis_class_base_fini(base);
}

RZ_API RzVector /*<RzAnalysisBaseClass>*/ *rz_analysis_class_base_get_all(RzAnalysis *analysis, const char *class_name) {
	RzVector *vec = rz_vector_new(sizeof(RzAnalysisBaseClass), rz_analysis_class_base_fini_proxy, NULL);
	if (!vec) {
		return NULL;
	}

	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		rz_vector_free(vec);
		return NULL;
	}
	char *key = key_attr_type_attrs(class_name_sanitized, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE));
	if (!key) {
		rz_vector_free(vec);
		free(class_name_sanitized);
		return NULL;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	free(class_name_sanitized);

	rz_vector_reserve(vec, (size_t)sdb_alen(array));
	char *cur;
	sdb_aforeach(cur, array) {
		RzAnalysisBaseClass base;
		if (rz_analysis_class_base_get(analysis, class_name, cur, &base) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			rz_vector_push(vec, &base);
		}
		sdb_aforeach_next(cur);
	}
	free(array);

	return vec;
}

static RzAnalysisClassErr rz_analysis_class_base_set_raw(RzAnalysis *analysis, const char *class_name, RzAnalysisBaseClass *base, const char *base_class_name_sanitized) {
	char *content = rz_str_newf("%s" SDB_SS "%" PFMT64u, base_class_name_sanitized, base->offset);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err;
	if (base->id) {
		err = rz_analysis_class_set_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE, base->id, content);
	} else {
		base->id = malloc(16);
		if (base->id) {
			err = rz_analysis_class_add_attr_unique(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE, content, base->id, 16);
		} else {
			err = RZ_ANALYSIS_CLASS_ERR_OTHER;
		}
	}
	free(content);
	return err;
}

RZ_API RzAnalysisClassErr rz_analysis_class_base_set(RzAnalysis *analysis, const char *class_name, RzAnalysisBaseClass *base) {
	char *base_class_name_sanitized = rz_str_sanitize_sdb_key(base->class_name);
	if (!base_class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	if (!rz_analysis_class_exists_raw(analysis, base_class_name_sanitized)) {
		free(base_class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_CLASS;
	}
	RzVector /*<RzAnalysisBaseClass>*/ *bases = rz_analysis_class_base_get_all(analysis, class_name);
	if (bases) {
		RzAnalysisBaseClass *existing_base;
		rz_vector_foreach (bases, existing_base) {
			if (!strcmp(existing_base->class_name, base->class_name)) {
				free(base_class_name_sanitized);
				rz_vector_free(bases);
				return RZ_ANALYSIS_CLASS_ERR_OTHER;
			}
		}
	}
	RzAnalysisClassErr err = rz_analysis_class_base_set_raw(analysis, class_name, base, base_class_name_sanitized);
	free(base_class_name_sanitized);
	rz_vector_free(bases);
	return err;
}

RZ_API RzAnalysisClassErr rz_analysis_class_base_delete(RzAnalysis *analysis, const char *class_name, const char *base_id) {
	return rz_analysis_class_delete_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_BASE, base_id);
}

typedef struct {
	RzAnalysis *analysis;
	const char *class_name;
} DeleteClassCtx;

static bool rz_analysis_class_base_delete_class_cb(void *user, const SdbKv *kv) {
	DeleteClassCtx *ctx = user;
	RzVector *bases = rz_analysis_class_base_get_all(ctx->analysis, sdbkv_key(kv));
	RzAnalysisBaseClass *base;
	rz_vector_foreach (bases, base) {
		if (base->class_name && strcmp(base->class_name, ctx->class_name) == 0) {
			rz_analysis_class_base_delete(ctx->analysis, sdbkv_key(kv), base->id);
		}
	}
	rz_vector_free(bases);
	return true;
}

static void rz_analysis_class_base_delete_class(RzAnalysis *analysis, const char *class_name) {
	DeleteClassCtx ctx = { analysis, class_name };
	rz_analysis_class_foreach(analysis, rz_analysis_class_base_delete_class_cb, &ctx);
}

typedef struct {
	RzAnalysis *analysis;
	const char *class_name_old;
	const char *class_name_new;
} RenameClassCtx;

static bool rz_analysis_class_base_rename_class_cb(void *user, const SdbKv *kv) {
	RenameClassCtx *ctx = user;
	RzVector *bases = rz_analysis_class_base_get_all(ctx->analysis, sdbkv_key(kv));
	RzAnalysisBaseClass *base;
	rz_vector_foreach (bases, base) {
		if (base->class_name && strcmp(base->class_name, ctx->class_name_old) == 0) {
			rz_analysis_class_base_set_raw(ctx->analysis, sdbkv_key(kv), base, ctx->class_name_new);
		}
	}
	rz_vector_free(bases);
	return true;
}

static void rz_analysis_class_base_rename_class(RzAnalysis *analysis, const char *class_name_old, const char *class_name_new) {
	RenameClassCtx ctx = { analysis, class_name_old, class_name_new };
	rz_analysis_class_foreach(analysis, rz_analysis_class_base_rename_class_cb, &ctx);
}

// ---- VTABLE ----

static char *flagname_vtable(const char *class_name, const char *vtable_id) {
	return flagname_attr("vtable", class_name, vtable_id);
}

RZ_API void rz_analysis_class_vtable_fini(RzAnalysisVTable *vtable) {
	free(vtable->id);
}

RZ_API RzAnalysisClassErr rz_analysis_class_vtable_get(RzAnalysis *analysis, const char *class_name, const char *vtable_id, RzAnalysisVTable *vtable) {
	char *content = rz_analysis_class_get_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE, vtable_id, false);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_NONEXISTENT_ATTR;
	}

	char *cur = content;
	char *next;
	sdb_anext(cur, &next);

	vtable->addr = rz_num_math(NULL, cur);

	cur = next;
	if (!cur) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	sdb_anext(cur, &next);

	vtable->offset = rz_num_math(NULL, cur);

	if (next) {
		cur = next;
		sdb_anext(cur, NULL);
		vtable->size = rz_num_get(NULL, cur);
	} else {
		vtable->size = 0;
	}

	free(content);

	vtable->id = rz_str_sanitize_sdb_key(vtable_id);
	if (!vtable->id) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static void rz_analysis_class_vtable_fini_proxy(void *e, void *user) {
	(void)user;
	RzAnalysisVTable *vtable = e;
	rz_analysis_class_vtable_fini(vtable);
}

RZ_API RzVector /*<RzAnalysisVTable>*/ *rz_analysis_class_vtable_get_all(RzAnalysis *analysis, const char *class_name) {
	RzVector *vec = rz_vector_new(sizeof(RzAnalysisVTable), rz_analysis_class_vtable_fini_proxy, NULL);
	if (!vec) {
		return NULL;
	}

	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		rz_vector_free(vec);
		return NULL;
	}
	char *key = key_attr_type_attrs(class_name_sanitized, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE));
	if (!key) {
		rz_vector_free(vec);
		free(class_name_sanitized);
		return NULL;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	free(class_name_sanitized);

	rz_vector_reserve(vec, (size_t)sdb_alen(array));
	char *cur;
	sdb_aforeach(cur, array) {
		RzAnalysisVTable vtable;
		if (rz_analysis_class_vtable_get(analysis, class_name, cur, &vtable) == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
			rz_vector_push(vec, &vtable);
		}
		sdb_aforeach_next(cur);
	}
	free(array);

	return vec;
}

RZ_API RzAnalysisClassErr rz_analysis_class_vtable_set(RzAnalysis *analysis, const char *class_name, RzAnalysisVTable *vtable) {
	/* Check if vtable exists before setting it */
	RzVector /*<RzAnalysisVTable>*/ *vtables = rz_analysis_class_vtable_get_all(analysis, class_name);
	if (vtables) {
		RzAnalysisVTable *existing_vtable;
		rz_vector_foreach (vtables, existing_vtable) {
			if (vtable->addr == existing_vtable->addr) {
				rz_vector_free(vtables);
				return RZ_ANALYSIS_CLASS_ERR_OTHER;
			}
		}
	}
	rz_vector_free(vtables);

	char *content = rz_str_newf("0x%" PFMT64x SDB_SS "%" PFMT64u SDB_SS "%" PFMT64u, vtable->addr, vtable->offset, vtable->size);
	if (!content) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	if (vtable->id) {
		RzAnalysisClassErr r = rz_analysis_class_set_attr(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE, vtable->id, content);
		free(content);
		return r;
	}

	vtable->id = malloc(16);
	if (!vtable->id) {
		free(content);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err = rz_analysis_class_add_attr_unique(analysis, class_name, RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE, content, vtable->id, 16);
	free(content);
	if (err != RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		return err;
	}

	char *flagname = flagname_vtable(class_name, vtable->id);
	rz_analysis_class_set_flag(analysis, flagname, vtable->addr, vtable->size);
	free(flagname);

	return RZ_ANALYSIS_CLASS_ERR_SUCCESS;
}

static void rz_analysis_class_vtable_rename_class(RzAnalysis *analysis, const char *old_class_name, const char *new_class_name) {
	char *key = key_attr_type_attrs(old_class_name, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE));
	if (!key) {
		return;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	if (!array) {
		return;
	}
	char *cur;
	sdb_aforeach(cur, array) {
		char *old_fn = flagname_vtable(old_class_name, cur);
		char *new_fn = flagname_vtable(new_class_name, cur);
		if (old_fn && new_fn) {
			rz_analysis_class_rename_flag(analysis, old_fn, new_fn);
		}
		free(old_fn);
		free(new_fn);
		sdb_aforeach_next(cur);
	}
	free(array);
}

static void rz_analysis_class_vtable_delete_class(RzAnalysis *analysis, const char *class_name) {
	char *key = key_attr_type_attrs(class_name, attr_type_id(RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE));
	if (!key) {
		return;
	}
	char *array = sdb_get(analysis->sdb_classes_attrs, key);
	free(key);
	if (!array) {
		return;
	}
	char *cur;
	sdb_aforeach(cur, array) {
		rz_analysis_class_unset_flag(analysis, flagname_vtable(class_name, cur));
		sdb_aforeach_next(cur);
	}
	free(array);
}

RZ_API RzAnalysisClassErr rz_analysis_class_vtable_delete(RzAnalysis *analysis, const char *class_name, const char *vtable_id) {
	char *class_name_sanitized = rz_str_sanitize_sdb_key(class_name);
	if (!class_name_sanitized) {
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	char *vtable_id_sanitized = rz_str_sanitize_sdb_key(vtable_id);
	if (!vtable_id_sanitized) {
		free(class_name_sanitized);
		return RZ_ANALYSIS_CLASS_ERR_OTHER;
	}
	RzAnalysisClassErr err = rz_analysis_class_delete_attr_raw(analysis, class_name_sanitized, RZ_ANALYSIS_CLASS_ATTR_TYPE_VTABLE, vtable_id_sanitized);
	if (err == RZ_ANALYSIS_CLASS_ERR_SUCCESS) {
		rz_analysis_class_unset_flag(analysis, flagname_vtable(class_name_sanitized, vtable_id_sanitized));
	}
	free(class_name_sanitized);
	free(vtable_id_sanitized);
	return err;
}

/**
 * \brief Creates RzGraph from class inheritance information where
 *        each node has RzGraphNodeInfo as generic data
 *
 * \param analysis
 * \return RzGraph* NULL if failure
 */
RZ_API RzGraph /*<RzGraphNodeInfo *, None *>*/ *rz_analysis_class_get_inheritance_graph(RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzGraph *class_graph = rz_graph_new(RZ_GRAPH_IMPL_LIST, NULL, rz_graph_free_node_info, NULL);
	if (!class_graph) {
		return NULL;
	}
	RzPVector *classes = rz_analysis_class_get_all(analysis, true);
	if (!classes) {
		rz_graph_free(class_graph);
		return NULL;
	}
	HtSP /*<char *name, RzGraphNode *node>*/ *hashmap = ht_sp_new(HT_STR_DUP, NULL, NULL);
	if (!hashmap) {
		goto failure;
	}
	void **iter;
	// Traverse each class and create a node and edges
	rz_pvector_foreach (classes, iter) {
		SdbKv *kv = *iter;
		const char *name = sdbkv_key(kv);
		// create nodes
		RzGraphNode *curr_node = ht_sp_find(hashmap, name, NULL);
		if (!curr_node) {
			curr_node = rz_graph_add_node_info(class_graph, name, NULL, 0);
			if (!curr_node) {
				goto failure;
			}
			ht_sp_insert(hashmap, name, curr_node);
		}
		// create edges between node and it's parents
		RzVector *bases = rz_analysis_class_base_get_all(analysis, name);
		RzAnalysisBaseClass *base;
		rz_vector_foreach (bases, base) {
			bool base_found = false;
			RzGraphNode *base_node = ht_sp_find(hashmap, base->class_name, &base_found);
			// If base isn't processed, do it now
			if (!base_found) {
				base_node = rz_graph_add_node_info(class_graph, base->class_name, NULL, 0);
				if (!base_node) {
					goto failure;
				}
				ht_sp_insert(hashmap, base->class_name, base_node);
			}
			rz_graph_add_edge(class_graph, base_node, curr_node, NULL);
		}
		rz_vector_free(bases);
	}
	rz_pvector_free(classes);
	ht_sp_free(hashmap);
	return class_graph;

failure:
	rz_pvector_free(classes);
	ht_sp_free(hashmap);
	rz_graph_free(class_graph);
	return NULL;
}

static void mark_graph_node_cb(RzGraphNode *node, RzGraphVisitor *vis) {
	HtUP *keep = vis->visitor_data;
	ht_up_update(keep, rz_graph_node_get_id(node), (void *)1);
}

static RzGraphNode *find_class_node(
	const RzGraph /*<RzGraphNodeInfo *, None *>*/ *graph, const char *name) {
	RzIterator iter = { 0 };
	RzGraphNode *found = NULL;
	if (rz_graph_get_nodes(graph, &iter)) {
		RzGraphNode *node;
		rz_iterator_foreach(&iter, node) {
			const RzGraphNodeInfo *info = rz_graph_node_get_data(node);
			if (RZ_STR_EQ(info->def.title, name)) {
				found = node;
				break;
			}
		}
		rz_iterator_fini(&iter);
	}
	return found;
}

/**
 * \brief Creates RzGraph containing \p class_name, its transitive ancestors, and its transitive
 *        derived subclasses, where each node has RzGraphNodeInfo as generic data
 *
 * \param analysis Analysis instance containing class database
 * \param class_name Target class name to center the inheritance subgraph around
 * \return RzGraph* Filtered inheritance graph, or NULL if \p class_name does not exist or on error
 */
RZ_API RZ_OWN RzGraph /*<RzGraphNodeInfo *, None *>*/ *
rz_analysis_class_get_inheritance_graph_by_name(
	RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const char *class_name) {
	rz_return_val_if_fail(analysis && class_name, NULL);
	char *target = rz_str_sanitize_sdb_key(class_name);
	if (!target) {
		return NULL;
	}
	RzGraph *graph = rz_analysis_class_get_inheritance_graph(analysis);
	RzGraphNode *target_node = graph ? find_class_node(graph, target) : NULL;
	free(target);
	HtUP *keep = target_node ? ht_up_new(NULL, NULL) : NULL;
	RzPVector *drop = keep ? rz_pvector_new(NULL) : NULL;
	if (!drop) {
		ht_up_free(keep);
		rz_graph_free(graph);
		return NULL;
	}
	RzGraphVisitor vis = {
		.discover_node = mark_graph_node_cb,
		.visitor_data = keep,
	};
	rz_graph_dfs_from_node(graph, target_node, &vis);
	rz_graph_dfs_reverse_from_node(graph, target_node, &vis);
	RzIterator iter = { 0 };
	if (rz_graph_get_nodes(graph, &iter)) {
		RzGraphNode *node;
		rz_iterator_foreach(&iter, node) {
			if (!ht_up_find(keep, rz_graph_node_get_id(node), NULL)) {
				rz_pvector_push(drop, node);
			}
		}
		rz_iterator_fini(&iter);
	}
	for (size_t i = 0; i < rz_pvector_len(drop); i++) {
		rz_graph_del_node(graph, rz_pvector_at(drop, i));
	}
	rz_pvector_free(drop);
	ht_up_free(keep);
	return graph;
}

static RZ_OWN char *class_sanitize_c_ident(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return rz_str_dup("_anon");
	}
	RzStrBuf *sb = rz_strbuf_new(NULL);
	if (!sb) {
		return NULL;
	}
	if (IS_DIGIT(name[0])) {
		rz_strbuf_append(sb, "_");
	}
	for (const char *p = name; *p; p++) {
		char c = *p;
		if (IS_ALPHANUM(c) || c == '_') {
			rz_strbuf_append_n(sb, &c, 1);
		} else {
			rz_strbuf_append(sb, "_");
		}
	}
	return rz_strbuf_drain(sb);
}

static RZ_OWN RzType *class_make_void_ptr_type(void) {
	RzType *void_t = RZ_NEW0(RzType);
	if (!void_t) {
		return NULL;
	}
	void_t->kind = RZ_TYPE_KIND_IDENTIFIER;
	void_t->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED;
	void_t->identifier.name = rz_str_dup("void");
	RzType *ptr_t = RZ_NEW0(RzType);
	if (!ptr_t) {
		rz_type_free(void_t);
		return NULL;
	}
	ptr_t->kind = RZ_TYPE_KIND_POINTER;
	ptr_t->pointer.type = void_t;
	return ptr_t;
}

static int struct_member_offset_cmp(const void *a, const void *b) {
	const RzTypeStructMember *ma = a;
	const RzTypeStructMember *mb = b;
	if (ma->offset < mb->offset) {
		return -1;
	}
	if (ma->offset > mb->offset) {
		return 1;
	}
	return 0;
}

static void class_save_or_replace_struct(RzTypeDB *typedb, RZ_OWN RzBaseType *bt) {
	rz_type_db_update_base_type(typedb, bt);
}

#define CLASS_VTABLE_MAX_SLOTS 4096

static ut64 class_saturating_add(ut64 a, ut64 b) {
	return UT64_ADD_OVFCHK(a, b) ? UT64_MAX : a + b;
}

static ut64 class_bytes_to_bits(ut64 bytes) {
	return UT64_MUL_OVFCHK(bytes, 8) ? UT64_MAX : bytes * 8;
}

static RZ_OWN char *class_build_vtable_struct(RzAnalysis *analysis, const char *class_name, const char *cls_ident, const RzAnalysisVTable *vt, RzVector /*<RzAnalysisMethod>*/ *methods) {
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	if (!typedb) {
		return NULL;
	}
	ut64 ptr_sz = analysis->bits > 0 ? (ut64)(analysis->bits / 8) : 8;
	char *vt_name = vt->offset > 0
		? rz_str_newf("%s_vtable_0x%" PFMT64x, cls_ident, vt->offset)
		: rz_str_newf("%s_vtable", cls_ident);
	if (!vt_name) {
		return NULL;
	}

	RzBaseType *vbt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!vbt) {
		free(vt_name);
		return NULL;
	}
	vbt->name = rz_str_dup(vt_name);
	if (!vbt->name) {
		rz_type_base_type_free(vbt);
		free(vt_name);
		return NULL;
	}

	RzSetU *used_offsets = rz_set_u_new();
	RzSetS *used_names = rz_set_s_new(HT_STR_DUP);
	ut64 max_end = vt->size;

	if (vt->offset == 0 && methods) {
		RzAnalysisMethod *m;
		rz_vector_foreach (methods, m) {
			if (m->vtable_offset < 0) {
				continue;
			}
			ut64 off = (ut64)m->vtable_offset;
			if ((ut64)(size_t)off != off) {
				continue;
			}
			if (used_offsets && rz_set_u_contains(used_offsets, off)) {
				continue;
			}
			if (used_offsets) {
				rz_set_u_add(used_offsets, off);
			}
			char *raw_m = class_sanitize_c_ident(RZ_STR_ISNOTEMPTY(m->real_name) ? m->real_name : m->name);
			char *mname = raw_m;
			if (used_names && mname && rz_set_s_contains(used_names, mname)) {
				mname = rz_str_newf("%s_0x%" PFMT64x, raw_m, off);
				free(raw_m);
			}
			if (used_names && mname) {
				rz_set_s_add(used_names, mname);
			}
			RzTypeStructMember memb = {
				.name = mname,
				.type = class_make_void_ptr_type(),
				.offset = (size_t)off,
				.size = 0,
			};
			if (memb.name && memb.type) {
				rz_vector_push(&vbt->struct_data.members, &memb);
			} else {
				free(memb.name);
				rz_type_free(memb.type);
			}
			ut64 end = class_saturating_add(off, ptr_sz);
			if (end > max_end) {
				max_end = end;
			}
		}
	}

	// Fill any remaining vtable slots by byte stride so empty/secondary vtables still expose typed slots
	if (vt->size > 0 && ptr_sz > 0) {
		ut64 max_slots = vt->size / ptr_sz;
		if (vt->size % ptr_sz != 0 && max_slots < CLASS_VTABLE_MAX_SLOTS) {
			max_slots++;
		}
		if (max_slots > CLASS_VTABLE_MAX_SLOTS) {
			max_slots = CLASS_VTABLE_MAX_SLOTS;
		}
		for (ut64 slot = 0; slot < max_slots; slot++) {
			ut64 off = slot * ptr_sz;
			if (used_offsets && rz_set_u_contains(used_offsets, off)) {
				continue;
			}
			RzTypeStructMember memb = {
				.name = rz_str_newf("slot_0x%" PFMT64x, off),
				.type = class_make_void_ptr_type(),
				.offset = (size_t)off,
				.size = 0,
			};
			if (memb.name && memb.type) {
				rz_vector_push(&vbt->struct_data.members, &memb);
			} else {
				free(memb.name);
				rz_type_free(memb.type);
			}
		}
	}

	rz_set_u_free(used_offsets);
	rz_set_s_free(used_names);
	if (rz_vector_len(&vbt->struct_data.members) > 1) {
		qsort(vbt->struct_data.members.a, rz_vector_len(&vbt->struct_data.members),
			sizeof(RzTypeStructMember), struct_member_offset_cmp);
	}
	vbt->size = class_bytes_to_bits(max_end > 0 ? max_end : ptr_sz);
	class_save_or_replace_struct(typedb, vbt);
	(void)class_name;
	return vt_name;
}

static bool class_to_type_recursive(RzAnalysis *analysis, const char *class_name, RzSetS *visited, RzSetS *in_stack) {
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	if (!typedb || !rz_analysis_class_exists(analysis, class_name)) {
		return false;
	}
	if (rz_set_s_contains(visited, class_name)) {
		return true;
	}
	rz_set_s_add(visited, class_name);
	rz_set_s_add(in_stack, class_name);

	char *cls_ident = class_sanitize_c_ident(class_name);
	if (!cls_ident) {
		rz_set_s_delete(in_stack, class_name);
		return false;
	}
	ut64 ptr_sz = analysis->bits > 0 ? (ut64)(analysis->bits / 8) : 8;

	// 1. Materialize direct base classes first so nested base structs exist
	RzVector *bases = rz_analysis_class_base_get_all(analysis, class_name);
	if (bases) {
		RzAnalysisBaseClass *b;
		rz_vector_foreach (bases, b) {
			if (RZ_STR_ISNOTEMPTY(b->class_name) && !rz_set_s_contains(in_stack, b->class_name)) {
				class_to_type_recursive(analysis, b->class_name, visited, in_stack);
			}
		}
	}

	// 2. Materialize vtable structs for this class
	RzVector *vtables = rz_analysis_class_vtable_get_all(analysis, class_name);
	RzVector *methods = rz_analysis_class_method_get_all(analysis, class_name);

	RzBaseType *bt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!bt) {
		free(cls_ident);
		rz_vector_free(bases);
		rz_vector_free(vtables);
		rz_vector_free(methods);
		rz_set_s_delete(in_stack, class_name);
		return false;
	}
	bt->name = rz_str_dup(cls_ident);
	if (!bt->name) {
		rz_type_base_type_free(bt);
		free(cls_ident);
		rz_vector_free(bases);
		rz_vector_free(vtables);
		rz_vector_free(methods);
		rz_set_s_delete(in_stack, class_name);
		return false;
	}

	RzSetU *used_offsets = rz_set_u_new();
	ut64 max_end = 0;

	// Embed direct base class structs at their offsets
	if (bases) {
		RzAnalysisBaseClass *b;
		rz_vector_foreach (bases, b) {
			if (RZ_STR_ISEMPTY(b->class_name) || rz_set_s_contains(in_stack, b->class_name)) {
				continue;
			}
			if ((ut64)(size_t)b->offset != b->offset) {
				continue;
			}
			char *base_ident = class_sanitize_c_ident(b->class_name);
			if (!base_ident) {
				continue;
			}
			if (RZ_STR_EQ(base_ident, cls_ident)) {
				free(base_ident);
				continue;
			}
			RzBaseType *base_bt = rz_type_db_get_struct(typedb, base_ident);
			if (base_bt && (!used_offsets || !rz_set_u_contains(used_offsets, b->offset))) {
				if (used_offsets) {
					rz_set_u_add(used_offsets, b->offset);
				}
				RzType *btype = rz_type_identifier_of_base_type(typedb, base_bt, false);
				RzTypeStructMember memb = {
					.name = rz_str_newf("base_%s", base_ident),
					.type = btype,
					.offset = (size_t)b->offset,
					.size = 0,
				};
				if (memb.name && memb.type) {
					rz_vector_push(&bt->struct_data.members, &memb);
					ut64 bsz = base_bt->size >= 8 ? (base_bt->size / 8) : ptr_sz;
					ut64 end = class_saturating_add(b->offset, bsz);
					if (end > max_end) {
						max_end = end;
					}
				} else {
					free(memb.name);
					rz_type_free(memb.type);
				}
			}
			free(base_ident);
		}
	}

	// Build vtable structs and add vptr fields at offsets not already covered by an embedded base
	if (vtables) {
		RzAnalysisVTable *vt;
		rz_vector_foreach (vtables, vt) {
			char *vt_name = class_build_vtable_struct(analysis, class_name, cls_ident, vt, methods);
			if (!vt_name) {
				continue;
			}
			if ((ut64)(size_t)vt->offset == vt->offset && (!used_offsets || !rz_set_u_contains(used_offsets, vt->offset))) {
				if (used_offsets) {
					rz_set_u_add(used_offsets, vt->offset);
				}
				RzBaseType *vbt = rz_type_db_get_struct(typedb, vt_name);
				RzType *vptr_t = vbt ? rz_type_pointer_of_base_type(typedb, vbt, false) : class_make_void_ptr_type();
				RzTypeStructMember memb = {
					.name = vt->offset > 0 ? rz_str_newf("vptr_0x%" PFMT64x, vt->offset) : rz_str_dup("vptr"),
					.type = vptr_t,
					.offset = (size_t)vt->offset,
					.size = 0,
				};
				if (memb.name && memb.type) {
					rz_vector_push(&bt->struct_data.members, &memb);
					ut64 end = class_saturating_add(vt->offset, ptr_sz);
					if (end > max_end) {
						max_end = end;
					}
				} else {
					free(memb.name);
					rz_type_free(memb.type);
				}
			}
			free(vt_name);
		}
	}

	if (rz_vector_len(&bt->struct_data.members) > 1) {
		qsort(bt->struct_data.members.a, rz_vector_len(&bt->struct_data.members),
			sizeof(RzTypeStructMember), struct_member_offset_cmp);
	}
	bt->size = class_bytes_to_bits(max_end > 0 ? max_end : ptr_sz);
	class_save_or_replace_struct(typedb, bt);

	rz_set_u_free(used_offsets);
	rz_vector_free(bases);
	rz_vector_free(vtables);
	rz_vector_free(methods);
	free(cls_ident);
	rz_set_s_delete(in_stack, class_name);
	return true;
}

/**
 * \brief Synthesize C struct types for \p class_name (and its vtables and direct base classes)
 *        into RzTypeDB so disasm, type commands, and decompilers can inspect class layouts.
 */
RZ_API bool rz_analysis_class_to_type(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const char *class_name) {
	rz_return_val_if_fail(analysis && class_name, false);
	RzSetS *visited = rz_set_s_new(HT_STR_DUP);
	RzSetS *in_stack = rz_set_s_new(HT_STR_DUP);
	if (!visited || !in_stack) {
		rz_set_s_free(visited);
		rz_set_s_free(in_stack);
		return false;
	}
	bool ok = class_to_type_recursive(analysis, class_name, visited, in_stack);
	rz_set_s_free(visited);
	rz_set_s_free(in_stack);
	return ok;
}

static RZ_BORROW RzAnalysisVar *class_function_find_arg0(RzAnalysis *analysis, RzAnalysisFunction *fcn) {
	const char *arg0_loc = fcn->cc ? rz_analysis_cc_arg(analysis, fcn->cc, 0) : NULL;
	const bool expect_reg = RZ_STR_ISNOTEMPTY(arg0_loc) && !rz_str_startswith(arg0_loc, "stack");
	RzAnalysisVar *first_other = NULL;
	void **it;
	rz_pvector_foreach (&fcn->vars, it) {
		RzAnalysisVar *var = *it;
		if (var->storage.type == RZ_ANALYSIS_VAR_STORAGE_REG) {
			// Match cc arg0 register directly as well so conventions missing cc.<name>.maxargs
			// (such as x86-32 cdecl-thiscall-ms) still locate their existing register arg0.
			if ((expect_reg && RZ_STR_EQ(var->storage.reg, arg0_loc)) ||
				(rz_analysis_var_is_arg(var) && rz_analysis_var_get_argnum(var) == 0)) {
				return var;
			}
		} else if (!expect_reg && !first_other && rz_analysis_var_is_arg(var)) {
			first_other = var;
		}
	}
	return first_other;
}

/**
 * \brief Synthesize class/vtable structs for \p class_name and type the `this`/`self` argument
 *        (arg0) of all recovered member functions, constructors, and destructors.
 * \return Number of functions whose `this`/`self` argument was typed.
 */
RZ_API ut64 rz_analysis_class_apply_method_types(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const char *class_name) {
	rz_return_val_if_fail(analysis && class_name, 0);
	if (!rz_analysis_class_to_type(analysis, class_name)) {
		return 0;
	}
	RzTypeDB *typedb = rz_analysis_get_type_db(analysis);
	char *cls_ident = class_sanitize_c_ident(class_name);
	if (!typedb || !cls_ident) {
		free(cls_ident);
		return 0;
	}
	RzBaseType *cls_bt = rz_type_db_get_struct(typedb, cls_ident);
	free(cls_ident);
	if (!cls_bt) {
		return 0;
	}

	RzBinObject *bin_obj = analysis->binb.bin ? rz_bin_cur_object(analysis->binb.bin) : NULL;
	const bool use_self = bin_obj && (bin_obj->lang == RZ_BIN_LANGUAGE_OBJC || bin_obj->lang == RZ_BIN_LANGUAGE_SWIFT);
	const char *this_name = use_self ? "self" : "this";

	RzVector *methods = rz_analysis_class_method_get_all(analysis, class_name);
	if (!methods) {
		return 0;
	}
	ut64 typed = 0;
	RzAnalysisMethod *meth;
	rz_vector_foreach (methods, meth) {
		if (!meth->addr || meth->addr == UT64_MAX) {
			continue;
		}
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, meth->addr);
		if (!fcn) {
			continue;
		}
		if (analysis->bits == 32 && analysis->cpp_abi == RZ_ANALYSIS_CPP_ABI_MSVC &&
			(!fcn->cc || RZ_STR_EQ(fcn->cc, "cdecl")) &&
			rz_analysis_cc_exist(analysis, "cdecl-thiscall-ms")) {
			fcn->cc = rz_str_constpool_get(&analysis->constpool, "cdecl-thiscall-ms");
		}
		RzAnalysisVar *arg0 = class_function_find_arg0(analysis, fcn);
		if (!arg0 && fcn->cc) {
			const char *reg_name = rz_analysis_cc_arg(analysis, fcn->cc, 0);
			if (RZ_STR_ISNOTEMPTY(reg_name) && !rz_str_startswith(reg_name, "stack") &&
				analysis->reg && rz_reg_get(analysis->reg, reg_name, -1)) {
				RzAnalysisVarStorage sto = {
					.type = RZ_ANALYSIS_VAR_STORAGE_REG,
					.reg = reg_name,
				};
				RzType *this_t = rz_type_pointer_of_base_type(typedb, cls_bt, false);
				if (this_t) {
					arg0 = rz_analysis_function_set_var(fcn, &sto, this_t, 0, this_name);
					rz_type_free(this_t);
					if (arg0) {
						arg0->kind = RZ_ANALYSIS_VAR_KIND_FORMAL_PARAMETER;
						typed++;
					}
				}
				continue;
			}
		}
		if (!arg0) {
			continue;
		}
		RzType *this_t = rz_type_pointer_of_base_type(typedb, cls_bt, false);
		if (this_t) {
			rz_analysis_var_set_type(arg0, this_t, true);
			if (arg0->name && rz_str_startswith(arg0->name, "arg")) {
				rz_analysis_var_rename(arg0, this_name, false);
			}
			typed++;
		}
	}
	rz_vector_free(methods);
	return typed;
}

RZ_API void rz_analysis_class_recover_all(RzAnalysis *analysis) {
	rz_analysis_class_recover_from_rzbin(analysis);
	rz_analysis_rtti_recover_all(analysis);
}
