// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \brief Reuse the loaded PE32 image for VB6 recognition.
 *
 * Two independent buffer probes would compete for every VB6 executable.
 * Keep the original plugin when the caller requests the native view with -F pe.
 */
static bool pe_select_vb6(RzBinFile *bf, RzBinObject *obj, RzBinPEObj *pe) {
	bool requested = RZ_STR_EQ(obj->plugin->name, "vb6");
	if (!requested && obj->opts.plugin_forced) {
		return true;
	}
	pe->vb6 = rz_bin_vb6_new(pe);
	if (!pe->vb6) {
		return !requested;
	}
	RzBinPlugin *vb6 = rz_bin_get_binplugin_by_name(bf->rbin, "vb6");
	if (vb6 && vb6->load_buffer == pe_load_buffer) {
		obj->plugin = vb6;
	} else {
		rz_bin_vb6_free(pe->vb6);
		pe->vb6 = NULL;
	}
	return true;
}

// The VB6 view shares PE32's maps, imports and metadata. Its executable ranges
// and function symbols describe only P-code, omitting the native runtime stubs.
static RzBinVB6 *vb6_project(RzBinFile *bf) {
	RzBinPEObj *pe = bf->o->bin_obj;
	return pe->vb6;
}

static void vb6_destroy(RzBinFile *bf) {
	rz_bin_vb6_free(vb6_project(bf));
	pe_destroy(bf);
}

static RzBinInfo *vb6_info(RzBinFile *bf) {
	RzBinInfo *info = pe_info(bf);
	if (info) {
		free(info->arch);
		info->arch = rz_str_dup("vb6");
		RZ_FREE(info->cpu);
		free(info->machine);
		info->machine = rz_str_dup("Visual Basic 6 P-code");
		free(info->default_cc);
		info->default_cc = rz_str_dup("vb6");
	}
	return info;
}

static RzStructuredData *vb6_structure(RzBinFile *bf) {
	RzStructuredData *root = pe_structure(bf);
	if (!root) {
		return NULL;
	}
	RzStructuredData *map = rz_structured_data_map_add_map(root, "VB6");
	if (!map) {
		rz_structured_data_free(root);
		return NULL;
	}
	RzBinVB6 *vb = vb6_project(bf);
	if (vb->name) {
		rz_structured_data_map_add_string(map, "ProjectName", vb->name);
	}
	rz_structured_data_map_add_unsigned(map, "RuntimeBuild", vb->build, false);
	rz_structured_data_map_add_unsigned(map, "VBHeader", vb->header, true);
	rz_structured_data_map_add_unsigned(map, "ProjectInfo", vb->project, true);
	rz_structured_data_map_add_unsigned(map, "ObjectTable", vb->table, true);
	rz_structured_data_map_add_unsigned(map, "Objects", vb->objects, false);
	rz_structured_data_map_add_unsigned(map, "Procedures", rz_vector_len(&vb->procedures), false);
	return root;
}

static RzBinAddr *vb6_binsym(RzBinFile *bf, RzBinSpecialSymbol type) {
	RzBinVB6 *vb = vb6_project(bf);
	if (type != RZ_BIN_SPECIAL_SYMBOL_MAIN && type != RZ_BIN_SPECIAL_SYMBOL_ENTRY) {
		return NULL;
	}
	Vb6Procedure *proc = NULL;
	Vb6Procedure *candidate;
	rz_vector_foreach (&vb->procedures, candidate) {
		if (candidate->vaddr + candidate->size == vb->main_desc) {
			proc = candidate;
			break;
		}
	}
	if (!proc) {
		// A form can start through an event. Give it a useful initial seek
		// location without inventing a Sub Main symbol.
		if (type == RZ_BIN_SPECIAL_SYMBOL_MAIN) {
			return NULL;
		}
		proc = rz_vector_index_ptr(&vb->procedures, 0);
	}
	RzBinAddr *addr = RZ_NEW0(RzBinAddr);
	if (addr) {
		addr->vaddr = proc->vaddr;
		addr->paddr = proc->paddr;
		addr->type = RZ_BIN_ENTRY_TYPE_PROGRAM;
	}
	return addr;
}

static RzPVector /*<RzBinAddr *>*/ *vb6_entries(RzBinFile *bf) {
	RzPVector *entries = rz_pvector_new(free);
	if (entries) {
		RzBinAddr *addr = vb6_binsym(bf, RZ_BIN_SPECIAL_SYMBOL_ENTRY);
		if (addr && !rz_pvector_push(entries, addr)) {
			free(addr);
		}
	}
	return entries;
}

static RzPVector /*<RzBinSymbol *>*/ *vb6_symbols(RzBinFile *bf) {
	RzPVector *symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	if (!symbols) {
		return NULL;
	}
	Vb6Procedure *proc;
	rz_vector_foreach (&vb6_project(bf)->procedures, proc) {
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

static RzPVector /*<RzBinSection *>*/ *vb6_sections(RzBinFile *bf) {
	RzPVector *sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!sections) {
		return NULL;
	}
	Vb6Procedure *proc;
	rz_vector_foreach (&vb6_project(bf)->procedures, proc) {
		RzBinSection *sec = rz_bin_section_new(proc->name);
		if (!sec || !sec->name || !rz_pvector_push(sections, sec)) {
			rz_bin_section_free(sec);
			rz_pvector_free(sections);
			return NULL;
		}
		sec->paddr = proc->paddr;
		sec->vaddr = proc->vaddr;
		sec->size = sec->vsize = proc->size;
		sec->perm = RZ_PERM_RX;
	}
	return sections;
}

static RzPVector /*<RzBinString *>*/ *vb6_strings(RzBinFile *bf) {
	return rz_bin_vb6_strings(bf->o->bin_obj);
}

RzBinPlugin rz_bin_plugin_vb6 = {
	.name = "vb6",
	.desc = "Visual Basic 6 P-code in PE32",
	.license = "LGPL3",
	.get_sdb = pe_get_sdb,
	.load_buffer = pe_load_buffer,
	.destroy = vb6_destroy,
	.baddr = pe_baddr,
	.binsym = vb6_binsym,
	.entries = vb6_entries,
	.maps = pe_maps,
	.sections = vb6_sections,
	.signature = pe_signature,
	.symbols = vb6_symbols,
	.classes = vb6_classes,
	.imports = pe_imports,
	.info = vb6_info,
	.bin_structure = vb6_structure,
	.fields = pe_fields,
	.libs = pe_libs,
	.relocs = pe_relocs,
	.get_vaddr = pe_get_vaddr,
	.hashes = pe_compute_hashes,
	.resources = pe_resources,
	.strings = vb6_strings,
};
