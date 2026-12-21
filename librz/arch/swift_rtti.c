// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

static bool swift_read_ptr(RzAnalysis *analysis, ut64 va, ut64 *out) {
	const int bits = analysis->bits == 32 ? 32 : 64;
	ut8 buf[8] = { 0 };
	if (!analysis->iob.read_at(analysis->iob.io, va, buf, bits / 8)) {
		return false;
	}
	*out = rz_read_ble(buf, analysis->big_endian, bits);
	return true;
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

/**
 * \brief Process Swift RTTI information.
 * This function processes Swift RTTI information from the given RzBinObject.
 * It extracts class, metaclass and method information, and adds it to the analysis.
 * \param analysis The RzAnalysis context to use for processing.
 */
RZ_API void rz_analysis_rtti_swift(RZ_NONNULL RzAnalysis *analysis) {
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

	identify_constructor_destructor(analysis);
}
