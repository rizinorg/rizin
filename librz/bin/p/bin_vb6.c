// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "rz_bin_plugins.h"
#include "pe/vb6.h"

// The VB6 view shares the maps, sections, imports and metadata of PE32. Its
// entry point and function symbols describe only P-code, without the native
// runtime stubs.

static RZ_BORROW Vb6Project *vb6_project(RZ_NONNULL RzBinFile *bf) {
	PeObj *pe = bf->o->bin_obj;
	return pe->vb6;
}

static bool vb6_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	rz_return_val_if_fail(bf && obj && buf, false);
	PeObj *pe = PE_(bin_pe_new_buf)(buf, bf->rbin->verbose);
	if (!pe) {
		return false;
	}
	// Also with -F vb6, reject images without a P-code project.
	pe->vb6 = vb6_new(pe, buf);
	if (!pe->vb6) {
		PE_(bin_pe_free)(pe);
		return false;
	}
	sdb_ns_set(sdb, "info", pe->kv);
	obj->bin_obj = pe;
	return true;
}

static void vb6_destroy(RzBinFile *bf) {
	PE_(bin_pe_free)(bf->o->bin_obj);
}

static Sdb *vb6_get_sdb(RzBinFile *bf) {
	return rz_bin_plugin_pe.get_sdb(bf);
}

static ut64 vb6_baddr(RzBinFile *bf) {
	return rz_bin_plugin_pe.baddr(bf);
}

static RzPVector /*<RzBinMap *>*/ *vb6_maps(RzBinFile *bf) {
	return rz_bin_plugin_pe.maps(bf);
}

static RzPVector /*<RzBinSection *>*/ *vb6_sections(RzBinFile *bf) {
	return rz_bin_plugin_pe.sections(bf);
}

static RzList /*<char *>*/ *vb6_section_flag_to_rzlist(ut64 flag) {
	return rz_bin_plugin_pe.section_flag_to_rzlist(flag);
}

static char *vb6_signature(RzBinFile *bf, bool json) {
	return rz_bin_plugin_pe.signature(bf, json);
}

static RzPVector /*<RzBinImport *>*/ *vb6_imports(RzBinFile *bf) {
	RzPVector *imports = rz_bin_plugin_pe.imports(bf);
	if (!imports) {
		return NULL;
	}
	vb6_append_imports(vb6_project(bf), imports);
	return imports;
}

static RzPVector /*<RzBinField *>*/ *vb6_fields(RzBinFile *bf) {
	return rz_bin_plugin_pe.fields(bf);
}

static RzPVector /*<char *>*/ *vb6_libs(RzBinFile *bf) {
	return rz_bin_plugin_pe.libs(bf);
}

static RzPVector /*<RzBinReloc *>*/ *vb6_relocs(RzBinFile *bf) {
	return rz_bin_plugin_pe.relocs(bf);
}

static ut64 vb6_get_vaddr(RzBinFile *bf, ut64 baddr, ut64 paddr, ut64 vaddr) {
	return rz_bin_plugin_pe.get_vaddr(bf, baddr, paddr, vaddr);
}

static RzPVector /*<RzBinFileHash *>*/ *vb6_hashes(RzBinFile *bf) {
	return rz_bin_plugin_pe.hashes(bf);
}

static RzPVector /*<RzBinResource *>*/ *vb6_resources(RzBinFile *bf) {
	return rz_bin_plugin_pe.resources(bf);
}

static RzBinInfo *vb6_info(RzBinFile *bf) {
	RzBinInfo *info = rz_bin_plugin_pe.info(bf);
	if (!info) {
		return NULL;
	}
	free(info->arch);
	info->arch = rz_str_dup("vb6");
	RZ_FREE(info->cpu);
	free(info->machine);
	info->machine = rz_str_dup("Visual Basic 6 P-code");
	free(info->default_cc);
	info->default_cc = rz_str_dup("vb6");
	return info;
}

static RzStructuredData *vb6_structure(RzBinFile *bf) {
	RzStructuredData *root = rz_bin_plugin_pe.bin_structure(bf);
	if (!root) {
		return NULL;
	}
	RzStructuredData *map = rz_structured_data_map_add_map(root, "VB6");
	if (!map) {
		rz_structured_data_free(root);
		return NULL;
	}
	Vb6Project *vb = vb6_project(bf);
	if (vb->name) {
		rz_structured_data_map_add_string(map, "ProjectName", vb->name);
	}
	rz_structured_data_map_add_unsigned(map, "RuntimeBuild", vb->build, false);
	rz_structured_data_map_add_unsigned(map, "VBHeader", vb->header, true);
	rz_structured_data_map_add_unsigned(map, "ProjectInfo", vb->project, true);
	rz_structured_data_map_add_unsigned(map, "ObjectTable", vb->table, true);
	rz_structured_data_map_add_unsigned(map, "Objects", vb->objects, false);
	rz_structured_data_map_add_unsigned(map, "Procedures", rz_vector_len(&vb->procedures), false);
	if (vb->declare_count) {
		rz_structured_data_map_add_unsigned(map, "Declares", vb->declare_count, false);
	}
	if (vb->control_count) {
		rz_structured_data_map_add_unsigned(map, "Controls", vb->control_count, false);
	}
	if (vb->event_count) {
		rz_structured_data_map_add_unsigned(map, "Events", vb->event_count, false);
	}
	return root;
}

static const Vb6Procedure *find_proc_by_desc(RZ_NONNULL const Vb6Project *vb, ut32 desc) {
	if (!desc) {
		return NULL;
	}
	const Vb6Procedure *candidate = vb6_find_procedure(vb, desc - 1);
	return candidate && candidate->vaddr + candidate->size == desc ? candidate : NULL;
}

static RzBinAddr *vb6_binsym(RzBinFile *bf, RzBinSpecialSymbol type) {
	Vb6Project *vb = vb6_project(bf);
	if (type != RZ_BIN_SPECIAL_SYMBOL_MAIN && type != RZ_BIN_SPECIAL_SYMBOL_ENTRY) {
		return NULL;
	}
	const Vb6Procedure *proc = find_proc_by_desc(vb, vb->main_desc);
	if (!proc) {
		// A form can start through an event. Give it a useful initial seek
		// location without inventing a Sub Main symbol.
		if (type == RZ_BIN_SPECIAL_SYMBOL_MAIN) {
			return NULL;
		}
		proc = find_proc_by_desc(vb, vb->form_load_desc);
		if (!proc) {
			proc = rz_vector_index_ptr(&vb->procedures, 0);
		}
	}
	RzBinAddr *addr = RZ_NEW0(RzBinAddr);
	if (!addr) {
		return NULL;
	}
	addr->vaddr = proc->vaddr;
	addr->paddr = proc->paddr;
	addr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;
	return addr;
}

static RzPVector /*<RzBinAddr *>*/ *vb6_entries(RzBinFile *bf) {
	RzPVector *entries = rz_pvector_new(free);
	if (!entries) {
		return NULL;
	}
	RzBinAddr *addr = vb6_binsym(bf, RZ_BIN_SPECIAL_SYMBOL_ENTRY);
	if (addr && !rz_pvector_push(entries, addr)) {
		free(addr);
	}
	return entries;
}

static RzPVector /*<RzBinSymbol *>*/ *vb6_symbols(RzBinFile *bf) {
	RzPVector *symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!symbols) {
		return NULL;
	}
	Vb6Project *vb = vb6_project(bf);
	Vb6Procedure *proc;
	rz_vector_foreach (&vb->procedures, proc) {
		RzBinSymbol *sym = rz_bin_symbol_new(proc->name, proc->paddr, proc->vaddr);
		if (!sym || !sym->name || !rz_pvector_push(symbols, sym)) {
			rz_bin_symbol_free(sym);
			rz_pvector_free(symbols);
			return NULL;
		}
		sym->bind = RZ_BIN_BIND_LOCAL_STR;
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->size = proc->size;
		sym->bits = 32;
	}
	Vb6ExternalApi *ext;
	rz_vector_foreach (&vb->externals, ext) {
		if (!ext->vaddr) {
			continue;
		}
		RzBinSymbol *sym = rz_bin_symbol_new(ext->name, ext->paddr, ext->vaddr);
		if (!sym || !sym->name) {
			rz_bin_symbol_free(sym);
			rz_pvector_free(symbols);
			return NULL;
		}
		sym->libname = rz_str_dup(ext->dll);
		if (!sym->libname || !rz_pvector_push(symbols, sym)) {
			rz_bin_symbol_free(sym);
			rz_pvector_free(symbols);
			return NULL;
		}
		sym->is_imported = true;
		sym->bind = "NONE";
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->size = ext->stub_size;
		sym->ordinal = ext->ordinal;
		sym->bits = 32;
	}
	return symbols;
}

/** \brief Group class and form procedures by their descriptor, independent of code order. */
static RzPVector /*<RzBinClass *>*/ *vb6_classes(RzBinFile *bf) {
	RzPVector *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	HtUP *by_addr = ht_up_new(NULL, NULL);
	if (!classes || !by_addr) {
		goto fail;
	}
	Vb6Procedure *proc;
	rz_vector_foreach (&vb6_project(bf)->procedures, proc) {
		if (!proc->class_va) {
			continue;
		}
		// Both identifiers were validated before building the qualified name.
		const char *dot = strchr(proc->name, '.');
		if (!dot) {
			continue;
		}
		RzBinClass *klass = ht_up_find(by_addr, proc->class_va, NULL);
		if (!klass) {
			klass = RZ_NEW0(RzBinClass);
			if (!klass || !rz_pvector_push(classes, klass)) {
				rz_bin_class_free(klass);
				goto fail;
			}
			klass->addr = proc->class_va;
			klass->name = rz_str_ndup(proc->name, dot - proc->name);
			klass->methods = rz_list_newf((RzListFree)rz_bin_symbol_free);
			klass->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
			if (!klass->name || !klass->methods || !klass->fields ||
				!ht_up_insert(by_addr, klass->addr, klass)) {
				goto fail;
			}
		}
		RzBinSymbol *method = rz_bin_symbol_new(dot + 1, proc->paddr, proc->vaddr);
		if (!method || !method->name || !rz_list_append(klass->methods, method)) {
			rz_bin_symbol_free(method);
			goto fail;
		}
		method->classname = rz_str_dup(klass->name);
		if (!method->classname) {
			goto fail;
		}
		method->type = RZ_BIN_TYPE_METH_STR;
		method->size = proc->size;
		method->bits = 32;
	}
	ht_up_free(by_addr);
	return classes;
fail:
	ht_up_free(by_addr);
	rz_pvector_free(classes);
	return NULL;
}

static RzPVector /*<RzBinString *>*/ *vb6_strings(RzBinFile *bf) {
	return vb6_pool_strings(bf->o->bin_obj, bf->buf);
}

RzBinPlugin rz_bin_plugin_vb6 = {
	.name = "vb6",
	.desc = "Visual Basic 6 P-code in PE32",
	.license = "LGPL3",
	.author = "xvilka",
	.get_sdb = &vb6_get_sdb,
	.load_buffer = &vb6_load_buffer,
	.destroy = &vb6_destroy,
	.check_buffer = &vb6_check_buffer,
	.baddr = &vb6_baddr,
	.binsym = &vb6_binsym,
	.entries = &vb6_entries,
	.maps = &vb6_maps,
	.sections = &vb6_sections,
	.signature = &vb6_signature,
	.symbols = &vb6_symbols,
	.classes = &vb6_classes,
	.imports = &vb6_imports,
	.info = &vb6_info,
	.bin_structure = &vb6_structure,
	.fields = &vb6_fields,
	.libs = &vb6_libs,
	.relocs = &vb6_relocs,
	.get_vaddr = &vb6_get_vaddr,
	.hashes = &vb6_hashes,
	.resources = &vb6_resources,
	.section_flag_to_rzlist = &vb6_section_flag_to_rzlist,
	.strings = &vb6_strings,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_vb6,
	.version = RZ_VERSION
};
#endif
