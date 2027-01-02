// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_analysis.h>
#include <rz_core.h>
#include "core_private.h"

#define SWIFT_DEVIRT_MAX_STACK_SLOTS 64
#define SWIFT_DEVIRT_MAX_INSNS       4096
#define SWIFT_DEVIRT_META_SCAN_START 0x50U
#define SWIFT_DEVIRT_META_SCAN_END   0x240U

typedef struct {
	ut64 vtable_offset;
	ut64 impl_addr;
	char *name;
} SwiftDevirtMethod;

typedef struct {
	ut32 id;
	ut64 desc_addr;
	char *name;
	char *super_name;
	ut64 meta_addr;
	ut64 access_fn;
	RzPVector /*<SwiftDevirtMethod *>*/ *methods;
} SwiftDevirtClass;

typedef struct rz_core_swift_devirt_index_t {
	RzPVector /*<SwiftDevirtClass *>*/ *classes;
	HtSP /*<SwiftDevirtClass *>*/ *by_name;
	HtUP /*<SwiftDevirtClass *>*/ *by_desc;
	HtUP /*<SwiftDevirtClass *>*/ *by_access_fn;
	HtUP /*<SwiftDevirtClass *>*/ *by_alloc_init;
	HtUU *vtable_off_by_mdesc;
	const RzBinObject *bin_obj;
	ut64 baddr_shift;
	ut32 word_size;
	bool big_endian;
	bool use_va;
} SwiftDevirtIndex;

typedef enum {
	SV_NONE = 0,
	SV_ADDR,
	SV_META,
	SV_OBJ,
	SV_FUNC,
} SwiftValKind;

typedef struct {
	SwiftValKind kind;
	ut64 addr; ///< SV_ADDR base address
	ut32 cls_id; ///< SV_META, SV_OBJ, SV_FUNC class ID
	ut64 vt_off; ///< SV_FUNC vtable byte offset
} SwiftVal;

typedef struct {
	bool valid;
	bool is_fp;
	st64 disp;
	SwiftVal val;
} SwiftStackEntry;

static void swift_devirt_method_free(SwiftDevirtMethod *m) {
	if (!m) {
		return;
	}
	free(m->name);
	free(m);
}

static void swift_devirt_class_free(SwiftDevirtClass *c) {
	if (!c) {
		return;
	}
	free(c->name);
	free(c->super_name);
	rz_pvector_free(c->methods);
	free(c);
}

static void swift_devirt_index_free(SwiftDevirtIndex *idx) {
	if (!idx) {
		return;
	}
	ht_sp_free(idx->by_name);
	ht_up_free(idx->by_desc);
	ht_up_free(idx->by_access_fn);
	ht_up_free(idx->by_alloc_init);
	ht_uu_free(idx->vtable_off_by_mdesc);
	rz_pvector_free(idx->classes);
	free(idx);
}

static SwiftDevirtClass *index_get_or_create_class(SwiftDevirtIndex *idx, const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return NULL;
	}
	SwiftDevirtClass *cls = ht_sp_find(idx->by_name, name, NULL);
	if (cls) {
		return cls;
	}
	cls = RZ_NEW0(SwiftDevirtClass);
	if (!cls) {
		return NULL;
	}
	cls->id = (ut32)rz_pvector_len(idx->classes);
	cls->name = rz_str_dup(name);
	cls->methods = rz_pvector_new((RzPVectorFree)swift_devirt_method_free);
	if (!cls->name || !cls->methods || !rz_pvector_push(idx->classes, cls)) {
		swift_devirt_class_free(cls);
		return NULL;
	}
	ht_sp_insert(idx->by_name, cls->name, cls);
	return cls;
}

static void class_set_method(SwiftDevirtClass *cls, ut64 vt_off, ut64 impl_addr, const char *name) {
	if (!cls || !impl_addr || impl_addr == UT64_MAX) {
		return;
	}
	void **it;
	rz_pvector_foreach (cls->methods, it) {
		SwiftDevirtMethod *m = *it;
		if (m->vtable_offset == vt_off) {
			m->impl_addr = impl_addr;
			if (RZ_STR_ISNOTEMPTY(name)) {
				char *dup = rz_str_dup(name);
				if (dup) {
					free(m->name);
					m->name = dup;
				}
			}
			return;
		}
	}
	SwiftDevirtMethod *m = RZ_NEW0(SwiftDevirtMethod);
	if (!m) {
		return;
	}
	m->vtable_offset = vt_off;
	m->impl_addr = impl_addr;
	m->name = rz_str_dup(RZ_STR_ISNOTEMPTY(name) ? name : "swift_method");
	if (!m->name || !rz_pvector_push(cls->methods, m)) {
		swift_devirt_method_free(m);
	}
}

static const SwiftDevirtMethod *class_find_method(const SwiftDevirtClass *cls, ut64 vt_off) {
	if (!cls) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (cls->methods, it) {
		const SwiftDevirtMethod *m = *it;
		if (m->vtable_offset == vt_off) {
			return m;
		}
	}
	return NULL;
}

static const char *lookup_symbol_name_at(RzCore *core, ut64 addr) {
	if (!addr || addr == UT64_MAX) {
		return NULL;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, addr);
	if (fcn && RZ_STR_ISNOTEMPTY(fcn->name)) {
		return fcn->name;
	}
	RzFlagItem *fi = rz_flag_get_i(core->flags, addr);
	return fi ? fi->name : NULL;
}

static bool addr_is_executable(RzCore *core, ut64 addr) {
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	if (!obj || !addr || addr == UT64_MAX) {
		return false;
	}
	RzBinSection *sec = rz_bin_get_section_at(obj, addr, true);
	return sec && (sec->perm & RZ_PERM_X);
}

static ut64 swift_sym_vaddr(RzBinObject *obj, const RzBinSymbol *sym) {
	if (!obj || !sym || !sym->vaddr || sym->vaddr == UT64_MAX) {
		return UT64_MAX;
	}
	return rz_bin_object_get_vaddr(obj, sym->paddr, sym->vaddr);
}

static void inherit_superclass_methods(SwiftDevirtIndex *idx, SwiftDevirtClass *cls, RzSetU *visiting) {
	if (!cls || RZ_STR_ISEMPTY(cls->super_name) || rz_set_u_contains(visiting, cls->id)) {
		return;
	}
	SwiftDevirtClass *super_cls = ht_sp_find(idx->by_name, cls->super_name, NULL);
	if (!super_cls || super_cls == cls) {
		return;
	}
	rz_set_u_add(visiting, cls->id);
	inherit_superclass_methods(idx, super_cls, visiting);
	void **it;
	rz_pvector_foreach (super_cls->methods, it) {
		const SwiftDevirtMethod *sm = *it;
		if (!class_find_method(cls, sm->vtable_offset)) {
			class_set_method(cls, sm->vtable_offset, sm->impl_addr, sm->name);
		}
	}
}

static RZ_OWN SwiftDevirtIndex *swift_devirt_index_new(RzCore *core) {
	SwiftDevirtIndex *idx = RZ_NEW0(SwiftDevirtIndex);
	if (!idx) {
		return NULL;
	}
	idx->word_size = rz_analysis_get_bits(core->analysis) == 32 ? 4 : 8;
	idx->classes = rz_pvector_new((RzPVectorFree)swift_devirt_class_free);
	idx->by_name = ht_sp_new(HT_STR_CONST, NULL, NULL);
	idx->by_desc = ht_up_new(NULL, NULL);
	idx->by_access_fn = ht_up_new(NULL, NULL);
	idx->by_alloc_init = ht_up_new(NULL, NULL);
	idx->vtable_off_by_mdesc = ht_uu_new();
	if (!idx->classes || !idx->by_name || !idx->by_desc || !idx->by_access_fn ||
		!idx->by_alloc_init || !idx->vtable_off_by_mdesc) {
		swift_devirt_index_free(idx);
		return NULL;
	}

	// 1. Populate from Swift 5+ reflection metadata (works on stripped & unstripped binaries)
	RzAnalysisSwiftMetadata *meta = rz_analysis_swift_parse_metadata(core->analysis);
	if (meta) {
		void **it;
		// Pass 1: register classes, own vtable slots, and method-descriptor -> vtable_offset map
		rz_pvector_foreach (meta->types, it) {
			const RzAnalysisSwiftType *t = *it;
			if (!t || t->kind != RZ_ANALYSIS_SWIFT_KIND_CLASS || RZ_STR_ISEMPTY(t->full_name)) {
				continue;
			}
			SwiftDevirtClass *cls = index_get_or_create_class(idx, t->full_name);
			if (!cls) {
				continue;
			}
			cls->desc_addr = t->addr;
			ht_up_insert(idx->by_desc, t->addr, cls);
			if (RZ_STR_ISNOTEMPTY(t->superclass_name) && !cls->super_name) {
				cls->super_name = rz_str_dup(t->superclass_name);
			}
			if (t->access_fn) {
				cls->access_fn = t->access_fn;
				ht_up_insert(idx->by_access_fn, t->access_fn, cls);
			}
			void **mit;
			rz_pvector_foreach (t->methods, mit) {
				const RzAnalysisSwiftMethod *m = *mit;
				if (!m || m->is_override) {
					continue;
				}
				if (m->desc_addr && m->vtable_offset != UT64_MAX) {
					ht_uu_insert(idx->vtable_off_by_mdesc, m->desc_addr, m->vtable_offset);
				}
				if (m->impl_addr && m->vtable_offset != UT64_MAX) {
					const char *sym_name = lookup_symbol_name_at(core, m->impl_addr);
					char fallback[128];
					if (RZ_STR_ISEMPTY(sym_name)) {
						rz_strf(fallback, "%s.%s_%u", cls->name, m->kind ? m->kind : "method", m->slot_index);
						sym_name = fallback;
					}
					class_set_method(cls, m->vtable_offset, m->impl_addr, sym_name);
				}
			}
		}

		// Pass 2: resolve overrides using base method descriptor -> vtable_offset
		rz_pvector_foreach (meta->types, it) {
			const RzAnalysisSwiftType *t = *it;
			if (!t || t->kind != RZ_ANALYSIS_SWIFT_KIND_CLASS || RZ_STR_ISEMPTY(t->full_name)) {
				continue;
			}
			SwiftDevirtClass *cls = ht_sp_find(idx->by_name, t->full_name, NULL);
			if (!cls) {
				continue;
			}
			void **mit;
			rz_pvector_foreach (t->methods, mit) {
				const RzAnalysisSwiftMethod *m = *mit;
				if (!m || !m->is_override || !m->impl_addr || !m->desc_addr) {
					continue;
				}
				bool found = false;
				ut64 vt_off = ht_uu_find(idx->vtable_off_by_mdesc, m->desc_addr, &found);
				if (!found) {
					continue;
				}
				const char *sym_name = lookup_symbol_name_at(core, m->impl_addr);
				char fallback[128];
				if (RZ_STR_ISEMPTY(sym_name)) {
					rz_strf(fallback, "%s.override_%u", cls->name, m->slot_index);
					sym_name = fallback;
				}
				class_set_method(cls, vt_off, m->impl_addr, sym_name);
			}
		}
		rz_analysis_swift_metadata_free(meta);
	}

	// 2. Populate/augment from binary symbols (Swift 4 type metadata tables, accessors, __allocating_init)
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	const RzPVector *syms = obj ? rz_bin_object_get_symbols(obj) : NULL;
	if (syms) {
		void **it;
		rz_pvector_foreach (syms, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				swift_devirt_index_free(idx);
				return NULL;
			}
			const RzBinSymbol *sym = *it;
			if (!sym || !sym->vaddr || sym->vaddr == UT64_MAX) {
				continue;
			}
			const char *dn = RZ_STR_ISNOTEMPTY(sym->dname) ? sym->dname : sym->name;
			if (RZ_STR_ISEMPTY(dn)) {
				continue;
			}
			ut64 va = swift_sym_vaddr(obj, sym);
			if (!va || va == UT64_MAX) {
				continue;
			}
			if (rz_str_startswith(dn, "type metadata accessor for ")) {
				const char *cname = dn + strlen("type metadata accessor for ");
				SwiftDevirtClass *cls = index_get_or_create_class(idx, cname);
				if (cls) {
					cls->access_fn = va;
					ht_up_insert(idx->by_access_fn, va, cls);
				}
			} else if (rz_str_startswith(dn, "type metadata for ") && !rz_str_startswith(dn, "full type metadata for ")) {
				const char *cname = dn + strlen("type metadata for ");
				SwiftDevirtClass *cls = index_get_or_create_class(idx, cname);
				if (cls) {
					cls->meta_addr = va;
				}
			} else {
				const char *alloc = strstr(dn, ".__allocating_init");
				if (alloc && alloc > dn) {
					char *cname = rz_str_ndup(dn, (size_t)(alloc - dn));
					if (cname && !strchr(cname, ' ')) {
						SwiftDevirtClass *cls = index_get_or_create_class(idx, cname);
						if (cls) {
							ht_up_insert(idx->by_alloc_init, va, cls);
						}
					}
					free(cname);
				}
			}
		}
	}

	// 3. For classes with runtime type metadata table (e.g. Swift 4), scan executable vtable slots
	void **cit;
	rz_pvector_foreach (idx->classes, cit) {
		if (rz_interrupt_is_breaked(core->intr)) {
			swift_devirt_index_free(idx);
			return NULL;
		}
		SwiftDevirtClass *cls = *cit;
		if (!cls || !cls->meta_addr || !rz_pvector_empty(cls->methods)) {
			continue;
		}
		ut64 scan_end = SWIFT_DEVIRT_META_SCAN_END;
		bool be = rz_asm_is_big_endian_set(core->rasm);
		if (idx->word_size == 8) {
			ut8 sz_buf[8] = { 0 };
			if (!UT64_ADD_OVFCHK(cls->meta_addr, 0x38 + sizeof(sz_buf)) &&
				rz_io_read_at_mapped(core->io, cls->meta_addr + 0x38, sz_buf, sizeof(sz_buf))) {
				ut32 cls_sz = rz_read_ble32(sz_buf, be);
				ut32 cls_addr_pt = rz_read_ble32(sz_buf + 4, be);
				if (cls_sz < cls_addr_pt) {
					continue;
				}
				ut32 avail = cls_sz - cls_addr_pt;
				if (avail >= SWIFT_DEVIRT_META_SCAN_START && avail < scan_end) {
					scan_end = avail;
				} else if (cls_sz > 0 && avail < SWIFT_DEVIRT_META_SCAN_START) {
					continue;
				}
			}
		}
		for (ut64 off = SWIFT_DEVIRT_META_SCAN_START; off < scan_end; off += idx->word_size) {
			if (UT64_ADD_OVFCHK(cls->meta_addr, off + idx->word_size - 1)) {
				break;
			}
			ut8 buf[8] = { 0 };
			if (!rz_io_read_at_mapped(core->io, cls->meta_addr + off, buf, idx->word_size)) {
				break;
			}
			ut64 ptr = rz_read_ble(buf, be, (int)(idx->word_size * 8));
			if (!addr_is_executable(core, ptr)) {
				continue;
			}
			const char *mname = lookup_symbol_name_at(core, ptr);
			if (RZ_STR_ISNOTEMPTY(mname)) {
				class_set_method(cls, off, ptr, mname);
			}
		}
	}

	// 4. Propagate inherited superclass vtable slots
	rz_pvector_foreach (idx->classes, cit) {
		SwiftDevirtClass *cls = *cit;
		RzSetU *visiting = rz_set_u_new();
		if (visiting) {
			inherit_superclass_methods(idx, cls, visiting);
			rz_set_u_free(visiting);
		}
	}

	return idx;
}

static const char *normalize_reg_name(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return NULL;
	}
	// Map 32-bit x86-64 / ARM64 sub-registers to their 64-bit canonical parent
	if (name[0] == 'w' && name[1] >= '0' && name[1] <= '9') {
		static const char *const xregs[] = {
			"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
			"x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
			"x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
			"x24", "x25", "x26", "x27", "x28", "fp", "x30"
		};
		char *end = NULL;
		long n = strtol(name + 1, &end, 10);
		if (end && *end == '\0' && n >= 0 && n <= 30) {
			return xregs[n];
		}
	}
	if (RZ_STR_EQ(name, "x29")) {
		return "fp";
	}
	static const struct {
		const char *sub;
		const char *full;
	} x64_map[] = {
		{ "eax", "rax" },
		{ "ecx", "rcx" },
		{ "edx", "rdx" },
		{ "ebx", "rbx" },
		{ "esi", "rsi" },
		{ "edi", "rdi" },
		{ "ebp", "rbp" },
		{ "esp", "rsp" },
		{ "r8d", "r8" },
		{ "r9d", "r9" },
		{ "r10d", "r10" },
		{ "r11d", "r11" },
		{ "r12d", "r12" },
		{ "r13d", "r13" },
		{ "r14d", "r14" },
		{ "r15d", "r15" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(x64_map); i++) {
		if (RZ_STR_EQ(name, x64_map[i].sub)) {
			return x64_map[i].full;
		}
	}
	return name;
}

static bool is_stack_base_reg(const char *reg, bool *is_fp_out) {
	if (RZ_STR_EQ(reg, "rsp") || RZ_STR_EQ(reg, "esp") || RZ_STR_EQ(reg, "sp")) {
		*is_fp_out = false;
		return true;
	}
	if (RZ_STR_EQ(reg, "rbp") || RZ_STR_EQ(reg, "ebp") || RZ_STR_EQ(reg, "fp") || RZ_STR_EQ(reg, "x29")) {
		*is_fp_out = true;
		return true;
	}
	return false;
}

static void reg_state_set(HtSP *regs, const char *reg, SwiftVal val) {
	const char *norm = normalize_reg_name(reg);
	if (RZ_STR_ISEMPTY(norm)) {
		return;
	}
	if (val.kind == SV_NONE) {
		ht_sp_delete(regs, norm);
		return;
	}
	SwiftVal *copy = RZ_NEW0(SwiftVal);
	if (!copy) {
		return;
	}
	*copy = val;
	if (!ht_sp_update(regs, norm, copy)) {
		free(copy);
	}
}

static SwiftVal reg_state_get(HtSP *regs, const char *reg) {
	const char *norm = normalize_reg_name(reg);
	if (RZ_STR_ISEMPTY(norm)) {
		return (SwiftVal){ 0 };
	}
	SwiftVal *v = ht_sp_find(regs, norm, NULL);
	return v ? *v : (SwiftVal){ 0 };
}

static void stack_state_set(SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS], bool is_fp, st64 disp, SwiftVal val) {
	for (size_t i = 0; i < SWIFT_DEVIRT_MAX_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_fp == is_fp && slots[i].disp == disp) {
			if (val.kind == SV_NONE) {
				slots[i].valid = false;
			} else {
				slots[i].val = val;
			}
			return;
		}
	}
	if (val.kind == SV_NONE) {
		return;
	}
	for (size_t i = 0; i < SWIFT_DEVIRT_MAX_STACK_SLOTS; i++) {
		if (!slots[i].valid) {
			slots[i] = (SwiftStackEntry){ .valid = true, .is_fp = is_fp, .disp = disp, .val = val };
			return;
		}
	}
}

static SwiftVal stack_state_get(const SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS], bool is_fp, st64 disp) {
	for (size_t i = 0; i < SWIFT_DEVIRT_MAX_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_fp == is_fp && slots[i].disp == disp) {
			return slots[i].val;
		}
	}
	return (SwiftVal){ 0 };
}

static void stack_state_invalidate_base(SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS], bool is_fp) {
	for (size_t i = 0; i < SWIFT_DEVIRT_MAX_STACK_SLOTS; i++) {
		if (slots[i].valid && slots[i].is_fp == is_fp) {
			slots[i].valid = false;
		}
	}
}

static void devirt_state_clear(HtSP *regs, HtUP *globals, SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS]) {
	ht_sp_clear(regs);
	ht_up_clear(globals);
	memset(slots, 0, sizeof(SwiftStackEntry) * SWIFT_DEVIRT_MAX_STACK_SLOTS);
}

static void global_state_set(HtUP *globals, ut64 addr, SwiftVal val) {
	if (!addr || addr == UT64_MAX) {
		return;
	}
	if (val.kind == SV_NONE) {
		ht_up_delete(globals, addr);
		return;
	}
	SwiftVal *copy = RZ_NEW0(SwiftVal);
	if (!copy) {
		return;
	}
	*copy = val;
	if (!ht_up_update(globals, addr, copy)) {
		free(copy);
	}
}

static SwiftVal global_state_get(HtUP *globals, ut64 addr) {
	SwiftVal *v = ht_up_find(globals, addr, NULL);
	return v ? *v : (SwiftVal){ 0 };
}

static void add_swift_virtual_xref(RzAnalysis *analysis, const char *name, ut64 call_addr) {
	if (!analysis || RZ_STR_ISEMPTY(name)) {
		return;
	}
	HtSP *vxrefs = rz_analysis_get_virtual_xrefs(analysis);
	if (!vxrefs) {
		return;
	}
	bool found = false;
	RzSetU *set = ht_sp_find(vxrefs, name, &found);
	if (!found || !set) {
		set = rz_set_u_new();
		if (!set || !ht_sp_insert(vxrefs, name, set)) {
			rz_set_u_free(set);
			return;
		}
	}
	rz_set_u_add(set, call_addr);
}

static void record_swift_devirt_hit(RzCore *core, ut64 call_addr, const SwiftDevirtClass *cls,
	const SwiftDevirtMethod *meth) {
	if (!core || !cls || !meth || !meth->impl_addr) {
		return;
	}
	const char *live_name = lookup_symbol_name_at(core, meth->impl_addr);
	const char *mname = RZ_STR_ISNOTEMPTY(live_name) ? live_name : meth->name;
	rz_analysis_xrefs_set(core->analysis, call_addr, meth->impl_addr, RZ_ANALYSIS_XREF_TYPE_CALL);
	add_swift_virtual_xref(core->analysis, mname, call_addr);
	const RzList *flags = rz_flag_get_list(core->flags, meth->impl_addr);
	if (flags) {
		RzListIter *it;
		RzFlagItem *flag;
		rz_list_foreach (flags, it, flag) {
			if (flag && RZ_STR_ISNOTEMPTY(flag->name)) {
				add_swift_virtual_xref(core->analysis, flag->name, call_addr);
			}
		}
	}
	if (RZ_STR_ISNOTEMPTY(mname)) {
		char *cmt = rz_str_newf("Virtual call: %s", mname);
		if (cmt) {
			rz_core_meta_comment_add(core, cmt, call_addr);
			free(cmt);
		}
	}
}

typedef enum {
	SOP_NONE = 0,
	SOP_REG,
	SOP_MEM,
	SOP_IMM,
} SwiftOpKind;

typedef struct {
	SwiftOpKind kind;
	char reg[16];
	st64 disp;
	bool is_complex_mem;
} SwiftOpOperand;

typedef struct {
	SwiftOpOperand ops[4];
	size_t count;
	int depth;
	int operands_depth;
	int cur_idx;
	const char *cur_key;
} SwiftOpexParser;

static void opex_new_struct(void *user, RzStructuredDataBlock block, RZ_UNUSED size_t n_elems) {
	SwiftOpexParser *p = user;
	p->depth++;
	if (p->operands_depth == 0 && block == RZ_STRUCTURED_DATA_BLOCK_ARRAY && p->cur_key && RZ_STR_EQ(p->cur_key, "operands")) {
		p->operands_depth = p->depth;
	} else if (p->operands_depth > 0 && p->depth == p->operands_depth + 1 && block == RZ_STRUCTURED_DATA_BLOCK_MAP) {
		if (p->count < RZ_ARRAY_SIZE(p->ops)) {
			p->cur_idx = (int)p->count;
			p->count++;
		} else {
			p->cur_idx = -1;
		}
	}
	p->cur_key = NULL;
}

static void opex_end_struct(void *user) {
	SwiftOpexParser *p = user;
	if (p->operands_depth > 0 && p->depth == p->operands_depth + 1) {
		p->cur_idx = -1;
	} else if (p->operands_depth > 0 && p->depth == p->operands_depth) {
		p->operands_depth = 0;
	}
	p->depth--;
	p->cur_key = NULL;
}

static void opex_key(void *user, const char *key) {
	SwiftOpexParser *p = user;
	p->cur_key = key;
}

static void opex_val_str(void *user, const char *v) {
	SwiftOpexParser *p = user;
	if (p->operands_depth == 0 || p->depth != p->operands_depth + 1 || p->cur_idx < 0 || !p->cur_key) {
		return;
	}
	SwiftOpOperand *op = &p->ops[p->cur_idx];
	if (RZ_STR_EQ(p->cur_key, "type")) {
		if (RZ_STR_EQ(v, "reg")) {
			op->kind = SOP_REG;
		} else if (RZ_STR_EQ(v, "mem")) {
			op->kind = SOP_MEM;
		} else if (RZ_STR_EQ(v, "imm")) {
			op->kind = SOP_IMM;
		}
	} else if (RZ_STR_EQ(p->cur_key, "value") || RZ_STR_EQ(p->cur_key, "base")) {
		rz_str_ncpy(op->reg, v, sizeof(op->reg));
	} else if (RZ_STR_EQ(p->cur_key, "index")) {
		if (RZ_STR_ISNOTEMPTY(v)) {
			op->is_complex_mem = true;
		}
	} else if (RZ_STR_EQ(p->cur_key, "segment")) {
		if (RZ_STR_ISNOTEMPTY(v) && !RZ_STR_EQ(v, "ds") && !RZ_STR_EQ(v, "ss")) {
			op->is_complex_mem = true;
		}
	}
}

static void opex_val_u64(void *user, ut64 n, RZ_UNUSED bool hex) {
	SwiftOpexParser *p = user;
	if (p->operands_depth == 0 || p->depth != p->operands_depth + 1 || p->cur_idx < 0 || !p->cur_key) {
		return;
	}
	if (RZ_STR_EQ(p->cur_key, "disp") || RZ_STR_EQ(p->cur_key, "value")) {
		p->ops[p->cur_idx].disp = (st64)n;
	} else if (RZ_STR_EQ(p->cur_key, "scale") && n != 0) {
		p->ops[p->cur_idx].is_complex_mem = true;
	}
}

static void opex_val_s64(void *user, st64 n) {
	SwiftOpexParser *p = user;
	if (p->operands_depth == 0 || p->depth != p->operands_depth + 1 || p->cur_idx < 0 || !p->cur_key) {
		return;
	}
	if (RZ_STR_EQ(p->cur_key, "disp") || RZ_STR_EQ(p->cur_key, "value")) {
		p->ops[p->cur_idx].disp = n;
	} else if (RZ_STR_EQ(p->cur_key, "scale") && n != 0) {
		p->ops[p->cur_idx].is_complex_mem = true;
	}
}

static void opex_val_double(RZ_UNUSED void *user, RZ_UNUSED double d) {
}

static void opex_val_bool(RZ_UNUSED void *user, RZ_UNUSED bool b) {
}

static void opex_val_null(RZ_UNUSED void *user) {
}

static void parse_opex_operands(const RzStructuredData *opex, SwiftOpexParser *out) {
	memset(out, 0, sizeof(*out));
	out->cur_idx = -1;
	if (!opex) {
		return;
	}
	static const RzStructuredDataIterator iter = {
		.new_struct = opex_new_struct,
		.end_struct = opex_end_struct,
		.key = opex_key,
		.val_string = opex_val_str,
		.val_unsigned = opex_val_u64,
		.val_signed = opex_val_s64,
		.val_double = opex_val_double,
		.val_bool = opex_val_bool,
		.val_null = opex_val_null,
	};
	rz_structured_data_iterate(opex, &iter, out);
}

static int bb_addr_cmp(const void *a, const void *b, RZ_UNUSED void *user) {
	const RzAnalysisBlock *ba = a;
	const RzAnalysisBlock *bb = b;
	if (ba->addr < bb->addr) {
		return -1;
	}
	return ba->addr > bb->addr ? 1 : 0;
}

static bool is_zero_reg(const char *reg) {
	return reg && (RZ_STR_EQ(reg, "xzr") || RZ_STR_EQ(reg, "wzr"));
}

static bool is_arm64_wreg(const char *reg) {
	return reg && reg[0] == 'w';
}

static void store_mem_val(HtSP *regs, HtUP *globals, SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS],
	const SwiftOpOperand *mem, st64 extra_disp, SwiftVal sv) {
	if (!mem || mem->kind != SOP_MEM || mem->is_complex_mem) {
		return;
	}
	if (extra_disp > 0 && mem->disp > ST64_MAX - extra_disp) {
		return;
	}
	st64 disp = mem->disp + extra_disp;
	bool is_fp = false;
	if (is_stack_base_reg(mem->reg, &is_fp)) {
		stack_state_set(slots, is_fp, disp, sv);
	} else {
		SwiftVal base = reg_state_get(regs, mem->reg);
		if (base.kind == SV_ADDR) {
			global_state_set(globals, base.addr + (ut64)disp, sv);
		}
	}
}

static SwiftVal load_mem_val(HtSP *regs, HtUP *globals, const SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS],
	const SwiftOpOperand *mem, st64 extra_disp) {
	if (!mem || mem->kind != SOP_MEM || mem->is_complex_mem) {
		return (SwiftVal){ 0 };
	}
	if (extra_disp > 0 && mem->disp > ST64_MAX - extra_disp) {
		return (SwiftVal){ 0 };
	}
	st64 disp = mem->disp + extra_disp;
	bool is_fp = false;
	if (is_stack_base_reg(mem->reg, &is_fp)) {
		return stack_state_get(slots, is_fp, disp);
	}
	SwiftVal base = reg_state_get(regs, mem->reg);
	if (base.kind == SV_ADDR) {
		return global_state_get(globals, base.addr + (ut64)disp);
	}
	if (base.kind == SV_OBJ && disp == 0) {
		return (SwiftVal){ .kind = SV_META, .cls_id = base.cls_id };
	}
	if (base.kind == SV_META && disp >= 0) {
		return (SwiftVal){ .kind = SV_FUNC, .cls_id = base.cls_id, .vt_off = (ut64)disp };
	}
	return (SwiftVal){ 0 };
}

static void clear_caller_saved_regs(HtSP *regs, bool is_arm) {
	if (is_arm) {
		static const char *const cs[] = {
			"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
			"x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"
		};
		for (size_t i = 0; i < RZ_ARRAY_SIZE(cs); i++) {
			ht_sp_delete(regs, cs[i]);
		}
	} else {
		static const char *const cs[] = {
			"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"
		};
		for (size_t i = 0; i < RZ_ARRAY_SIZE(cs); i++) {
			ht_sp_delete(regs, cs[i]);
		}
	}
}

static void devirtualize_swift_function(RzCore *core, RzAnalysisFunction *fcn, SwiftDevirtIndex *idx) {
	if (!fcn || !fcn->bbs || rz_pvector_empty(fcn->bbs)) {
		return;
	}
	const char *arch = rz_config_get_string(core->config, "asm.arch");
	const int bits = rz_analysis_get_bits(core->analysis);
	const bool is_arm = RZ_STR_EQ(arch, "arm") && bits == 64;
	const bool is_x86 = RZ_STR_EQ(arch, "x86") && bits == 64;
	if (!is_arm && !is_x86) {
		return;
	}
	const char *ret_reg = is_arm ? "x0" : "rax";

	HtSP *regs = ht_sp_new(HT_STR_DUP, NULL, free);
	HtUP *globals = ht_up_new(NULL, free);
	SwiftStackEntry slots[SWIFT_DEVIRT_MAX_STACK_SLOTS] = { 0 };
	if (!regs || !globals) {
		ht_sp_free(regs);
		ht_up_free(globals);
		return;
	}

	// Sort basic blocks by address for deterministic forward abstract execution
	RzPVector *bbs = rz_pvector_clone(fcn->bbs);
	if (!bbs) {
		ht_sp_free(regs);
		ht_up_free(globals);
		return;
	}
	rz_pvector_sort(bbs, bb_addr_cmp, NULL);

	ut32 total_insns = 0;
	RzAnalysisBlock *prev_bb = NULL;
	void **bit;
	rz_pvector_foreach (bbs, bit) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzAnalysisBlock *bb = *bit;
		if (!bb || bb->size == 0 || bb->size > 1024 * 1024 || total_insns >= SWIFT_DEVIRT_MAX_INSNS) {
			devirt_state_clear(regs, globals, slots);
			prev_bb = NULL;
			continue;
		}
		if (prev_bb && prev_bb->jump != bb->addr && prev_bb->fail != bb->addr) {
			devirt_state_clear(regs, globals, slots);
		}
		ut8 *buf = malloc(bb->size);
		if (!buf) {
			break;
		}
		st64 nr = rz_io_nread_at(core->io, bb->addr, buf, bb->size);
		for (st64 off = 0; off < nr && total_insns < SWIFT_DEVIRT_MAX_INSNS;) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ut64 pc = bb->addr + (ut64)off;
			RzAnalysisOp aop = { 0 };
			rz_analysis_op_init(&aop);
			int sz = rz_analysis_op(core->analysis, &aop, pc, buf + off, (ut64)(nr - off),
				RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_OPEX | RZ_ANALYSIS_OP_MASK_DISASM);
			if (sz <= 0) {
				rz_analysis_op_fini(&aop);
				off++;
				continue;
			}
			total_insns++;
			ut32 bt = aop.type & RZ_ANALYSIS_OP_TYPE_MASK;
			SwiftOpexParser opex;
			parse_opex_operands(aop.opex, &opex);

			if (bt == RZ_ANALYSIS_OP_TYPE_CALL) {
				ut64 target = aop.jump;
				SwiftDevirtClass *acc_cls = ht_up_find(idx->by_access_fn, target, NULL);
				SwiftDevirtClass *init_cls = ht_up_find(idx->by_alloc_init, target, NULL);
				SwiftVal alloc_meta = is_arm ? reg_state_get(regs, "x0") : reg_state_get(regs, "rdi");
				SwiftVal self_meta = is_arm ? reg_state_get(regs, "x20") : reg_state_get(regs, "r13");
				clear_caller_saved_regs(regs, is_arm);
				if (acc_cls) {
					reg_state_set(regs, ret_reg, (SwiftVal){ .kind = SV_META, .cls_id = acc_cls->id });
				} else if (init_cls) {
					reg_state_set(regs, ret_reg, (SwiftVal){ .kind = SV_OBJ, .cls_id = init_cls->id });
				} else {
					const char *tname = lookup_symbol_name_at(core, target);
					if (tname) {
						if (strstr(tname, "swift_allocObject") && alloc_meta.kind == SV_META) {
							reg_state_set(regs, ret_reg, (SwiftVal){ .kind = SV_OBJ, .cls_id = alloc_meta.cls_id });
						} else if (strstr(tname, "__allocating_init") && self_meta.kind == SV_META) {
							reg_state_set(regs, ret_reg, (SwiftVal){ .kind = SV_OBJ, .cls_id = self_meta.cls_id });
						}
					}
				}
			} else if (bt == RZ_ANALYSIS_OP_TYPE_UCALL || bt == RZ_ANALYSIS_OP_TYPE_ICALL ||
				bt == RZ_ANALYSIS_OP_TYPE_RCALL || bt == RZ_ANALYSIS_OP_TYPE_IRCALL) {
				SwiftVal resolved = { 0 };
				if (opex.count >= 1 && opex.ops[0].kind == SOP_REG) {
					SwiftVal rv = reg_state_get(regs, opex.ops[0].reg);
					if (rv.kind == SV_FUNC) {
						resolved = rv;
					}
				} else if (opex.count >= 1 && opex.ops[0].kind == SOP_MEM) {
					if (!opex.ops[0].is_complex_mem) {
						SwiftVal base = reg_state_get(regs, opex.ops[0].reg);
						if (base.kind == SV_META && opex.ops[0].disp >= 0) {
							resolved = (SwiftVal){ .kind = SV_FUNC, .cls_id = base.cls_id, .vt_off = (ut64)opex.ops[0].disp };
						}
					}
				} else if (RZ_STR_ISNOTEMPTY(aop.reg)) {
					SwiftVal rv = reg_state_get(regs, aop.reg);
					if (rv.kind == SV_FUNC) {
						resolved = rv;
					} else if (rv.kind == SV_META && aop.disp != UT64_MAX) {
						resolved = (SwiftVal){ .kind = SV_FUNC, .cls_id = rv.cls_id, .vt_off = aop.disp };
					}
				}
				if (resolved.kind == SV_FUNC && resolved.cls_id < rz_pvector_len(idx->classes)) {
					const SwiftDevirtClass *cls = rz_pvector_at(idx->classes, resolved.cls_id);
					const SwiftDevirtMethod *meth = class_find_method(cls, resolved.vt_off);
					if (meth) {
						record_swift_devirt_hit(core, pc, cls, meth);
					}
				}
				clear_caller_saved_regs(regs, is_arm);
			} else if (bt == RZ_ANALYSIS_OP_TYPE_LEA && opex.count >= 1 && opex.ops[0].kind == SOP_REG) {
				ut64 addr = aop.ptr;
				if ((addr == UT64_MAX || addr == 0) && opex.count >= 2 && opex.ops[1].kind == SOP_IMM) {
					addr = (ut64)opex.ops[1].disp;
				}
				if (addr != UT64_MAX && addr != 0) {
					reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ .kind = SV_ADDR, .addr = addr });
				} else {
					reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
				}
			} else if (bt == RZ_ANALYSIS_OP_TYPE_OR && is_arm && opex.count == 3 &&
				opex.ops[0].kind == SOP_REG && opex.ops[1].kind == SOP_REG && opex.ops[2].kind == SOP_REG &&
				(is_zero_reg(opex.ops[1].reg) || is_zero_reg(opex.ops[2].reg))) {
				// ARM64 `mov xd, xs` is encoded as `orr xd, xzr, xs`
				const char *src_reg = is_zero_reg(opex.ops[1].reg) ? opex.ops[2].reg : opex.ops[1].reg;
				reg_state_set(regs, opex.ops[0].reg, reg_state_get(regs, src_reg));
			} else if (is_arm && bt == RZ_ANALYSIS_OP_TYPE_STORE) {
				if (opex.count >= 2 && opex.ops[0].kind == SOP_REG && opex.ops[1].kind == SOP_MEM) {
					// ARM64 `str/stur xt, [base, disp]`
					SwiftVal sv = is_arm64_wreg(opex.ops[0].reg) ? (SwiftVal){ 0 } : reg_state_get(regs, opex.ops[0].reg);
					store_mem_val(regs, globals, slots, &opex.ops[1], 0, sv);
				} else if (opex.count >= 3 && opex.ops[0].kind == SOP_REG &&
					opex.ops[1].kind == SOP_REG && opex.ops[2].kind == SOP_MEM) {
					bool is_pair = aop.mnemonic &&
						(rz_str_startswith(aop.mnemonic, "stp") || rz_str_startswith(aop.mnemonic, "stnp"));
					if (is_pair) {
						// ARM64 `stp/stnp xt1, xt2, [base, disp]`
						SwiftVal v0 = is_arm64_wreg(opex.ops[0].reg) ? (SwiftVal){ 0 } : reg_state_get(regs, opex.ops[0].reg);
						SwiftVal v1 = is_arm64_wreg(opex.ops[1].reg) ? (SwiftVal){ 0 } : reg_state_get(regs, opex.ops[1].reg);
						store_mem_val(regs, globals, slots, &opex.ops[2], 0, v0);
						store_mem_val(regs, globals, slots, &opex.ops[2], (st64)idx->word_size, v1);
					} else {
						// ARM64 `stxr/stlxr ws, xt, [base]` writes status to ops[0]
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
						store_mem_val(regs, globals, slots, &opex.ops[2], 0, (SwiftVal){ 0 });
					}
				} else if (opex.count >= 4 && opex.ops[0].kind == SOP_REG && opex.ops[3].kind == SOP_MEM) {
					// ARM64 `stxp/stlxp ws, xt1, xt2, [base]`
					reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
					store_mem_val(regs, globals, slots, &opex.ops[3], 0, (SwiftVal){ 0 });
					store_mem_val(regs, globals, slots, &opex.ops[3], (st64)idx->word_size, (SwiftVal){ 0 });
				}
			} else if (bt == RZ_ANALYSIS_OP_TYPE_LOAD) {
				if (is_arm && opex.count >= 3 && opex.ops[0].kind == SOP_REG &&
					opex.ops[1].kind == SOP_REG && opex.ops[2].kind == SOP_MEM) {
					// ARM64 `ldp/ldnp/ldpsw xt1, xt2, [base, disp]`
					bool is_pair = aop.mnemonic &&
						(rz_str_startswith(aop.mnemonic, "ldp") || rz_str_startswith(aop.mnemonic, "ldnp")) &&
						!rz_str_startswith(aop.mnemonic, "ldpsw");
					if (is_pair && !is_arm64_wreg(opex.ops[0].reg) && !is_arm64_wreg(opex.ops[1].reg)) {
						SwiftVal v0 = load_mem_val(regs, globals, slots, &opex.ops[2], 0);
						SwiftVal v1 = load_mem_val(regs, globals, slots, &opex.ops[2], (st64)idx->word_size);
						reg_state_set(regs, opex.ops[0].reg, v0);
						reg_state_set(regs, opex.ops[1].reg, v1);
					} else {
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
						reg_state_set(regs, opex.ops[1].reg, (SwiftVal){ 0 });
					}
				} else if (opex.count >= 2 && opex.ops[0].kind == SOP_REG && opex.ops[1].kind == SOP_MEM) {
					SwiftVal v = (is_arm && is_arm64_wreg(opex.ops[0].reg))
						? (SwiftVal){ 0 }
						: load_mem_val(regs, globals, slots, &opex.ops[1], 0);
					reg_state_set(regs, opex.ops[0].reg, v);
				} else if (opex.count >= 1 && opex.ops[0].kind == SOP_REG) {
					if (aop.ptr != UT64_MAX && aop.ptr != 0 && is_arm) {
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ .kind = SV_ADDR, .addr = aop.ptr });
					} else {
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
					}
					if (is_arm && opex.count >= 2 && opex.ops[1].kind == SOP_REG) {
						reg_state_set(regs, opex.ops[1].reg, (SwiftVal){ 0 });
					}
				}
			} else if (bt == RZ_ANALYSIS_OP_TYPE_MOV || bt == RZ_ANALYSIS_OP_TYPE_STORE) {
				if (bt == RZ_ANALYSIS_OP_TYPE_MOV && opex.count >= 2 && opex.ops[0].kind == SOP_REG) {
					const char *dname = opex.ops[0].reg;
					if (opex.ops[1].kind == SOP_REG) {
						reg_state_set(regs, dname, reg_state_get(regs, opex.ops[1].reg));
					} else if (opex.ops[1].kind == SOP_MEM) {
						reg_state_set(regs, dname, load_mem_val(regs, globals, slots, &opex.ops[1], 0));
					} else if (aop.ptr != UT64_MAX && aop.ptr != 0 && is_arm) {
						reg_state_set(regs, dname, (SwiftVal){ .kind = SV_ADDR, .addr = aop.ptr });
					} else {
						reg_state_set(regs, dname, (SwiftVal){ 0 });
					}
				} else if (opex.count >= 2 && opex.ops[0].kind == SOP_MEM) {
					// x86-64 `mov [base+disp], reg/imm`
					SwiftVal sv = opex.ops[1].kind == SOP_REG ? reg_state_get(regs, opex.ops[1].reg) : (SwiftVal){ 0 };
					store_mem_val(regs, globals, slots, &opex.ops[0], 0, sv);
				}
			} else if (!is_arm && opex.count >= 1 && opex.ops[0].kind == SOP_MEM &&
				bt != RZ_ANALYSIS_OP_TYPE_CMP && bt != RZ_ANALYSIS_OP_TYPE_CJMP &&
				bt != RZ_ANALYSIS_OP_TYPE_JMP && bt != RZ_ANALYSIS_OP_TYPE_RET &&
				bt != RZ_ANALYSIS_OP_TYPE_PUSH) {
				store_mem_val(regs, globals, slots, &opex.ops[0], 0, (SwiftVal){ 0 });
			} else if (opex.count >= 1 && opex.ops[0].kind == SOP_REG &&
				bt != RZ_ANALYSIS_OP_TYPE_CMP && bt != RZ_ANALYSIS_OP_TYPE_CJMP &&
				bt != RZ_ANALYSIS_OP_TYPE_JMP && bt != RZ_ANALYSIS_OP_TYPE_RET &&
				bt != RZ_ANALYSIS_OP_TYPE_PUSH) {
				if (is_arm && bt == RZ_ANALYSIS_OP_TYPE_ADD && opex.count >= 3 &&
					opex.ops[1].kind == SOP_REG && opex.ops[2].kind == SOP_IMM) {
					SwiftVal base = reg_state_get(regs, opex.ops[1].reg);
					if (base.kind == SV_ADDR) {
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ .kind = SV_ADDR, .addr = base.addr + (ut64)opex.ops[2].disp });
					} else {
						reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
					}
				} else {
					reg_state_set(regs, opex.ops[0].reg, (SwiftVal){ 0 });
				}
			}

			bool sp_changed = bt == RZ_ANALYSIS_OP_TYPE_PUSH || bt == RZ_ANALYSIS_OP_TYPE_POP ||
				bt == RZ_ANALYSIS_OP_TYPE_UPUSH || bt == RZ_ANALYSIS_OP_TYPE_RPUSH ||
				bt == RZ_ANALYSIS_OP_TYPE_LEAVE ||
				aop.stackop == RZ_ANALYSIS_STACK_INC || aop.stackop == RZ_ANALYSIS_STACK_DEC ||
				aop.stackop == RZ_ANALYSIS_STACK_RESET || aop.stackop == RZ_ANALYSIS_STACK_ALIGN;
			bool fp_changed = bt == RZ_ANALYSIS_OP_TYPE_LEAVE;
			bool writes_op0 = opex.count >= 1 && opex.ops[0].kind == SOP_REG &&
				bt != RZ_ANALYSIS_OP_TYPE_CMP && bt != RZ_ANALYSIS_OP_TYPE_CJMP &&
				bt != RZ_ANALYSIS_OP_TYPE_JMP && bt != RZ_ANALYSIS_OP_TYPE_RET &&
				bt != RZ_ANALYSIS_OP_TYPE_PUSH && !(is_arm && bt == RZ_ANALYSIS_OP_TYPE_STORE);
			if (writes_op0) {
				bool is_fp = false;
				if (is_stack_base_reg(opex.ops[0].reg, &is_fp)) {
					if (is_fp) {
						fp_changed = true;
					} else {
						sp_changed = true;
					}
				}
			}
			if (is_arm && bt == RZ_ANALYSIS_OP_TYPE_LOAD && opex.count >= 3 &&
				opex.ops[1].kind == SOP_REG && opex.ops[2].kind == SOP_MEM) {
				bool is_fp = false;
				if (is_stack_base_reg(opex.ops[1].reg, &is_fp)) {
					if (is_fp) {
						fp_changed = true;
					} else {
						sp_changed = true;
					}
				}
			}
			if (sp_changed) {
				stack_state_invalidate_base(slots, false);
			}
			if (fp_changed) {
				stack_state_invalidate_base(slots, true);
			}

			rz_analysis_op_fini(&aop);
			off += sz;
		}
		free(buf);
		prev_bb = bb;
	}

	rz_pvector_free(bbs);
	ht_sp_free(regs);
	ht_up_free(globals);
}

/**
 * \brief Frees and clears any cached Swift devirtualization index on \p core.
 * \param core RzCore instance
 */
RZ_IPI void rz_core_swift_devirt_cache_invalidate(RZ_NULLABLE RzCore *core) {
	if (!core || !core->swift_devirt_cache) {
		return;
	}
	swift_devirt_index_free(core->swift_devirt_cache);
	core->swift_devirt_cache = NULL;
}

static SwiftDevirtIndex *swift_devirt_index_get(RzCore *core) {
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	ut64 baddr_shift = obj ? obj->baddr_shift : 0;
	ut32 word_size = rz_analysis_get_bits(core->analysis) == 32 ? 4 : 8;
	bool big_endian = rz_asm_is_big_endian_set(core->rasm);
	bool use_va = core->config ? rz_config_get_b(core->config, "io.va") : true;
	SwiftDevirtIndex *idx = core->swift_devirt_cache;
	if (idx && idx->bin_obj == obj && idx->baddr_shift == baddr_shift &&
		idx->word_size == word_size && idx->big_endian == big_endian &&
		idx->use_va == use_va) {
		return idx;
	}
	rz_core_swift_devirt_cache_invalidate(core);
	idx = swift_devirt_index_new(core);
	if (!idx) {
		return NULL;
	}
	idx->bin_obj = obj;
	idx->baddr_shift = baddr_shift;
	idx->big_endian = big_endian;
	idx->use_va = use_va;
	core->swift_devirt_cache = idx;
	return idx;
}

/**
 * \brief Devirtualizes Swift virtual method calls in the function at the current seek offset,
 *        using Swift 5+ reflection vtables/overrides and Swift 4 type metadata tables.
 * \param core RzCore instance
 */
RZ_IPI void rz_core_analysis_devirtualize_swift_methods(RZ_NULLABLE RzCore *core) {
	if (!core || !core->analysis || !core->io || !core->bin) {
		return;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, core->offset, 0);
	if (!fcn) {
		RZ_LOG_ERROR("No function at 0x%" PFMT64x "\n", core->offset);
		return;
	}
	SwiftDevirtIndex *idx = swift_devirt_index_get(core);
	if (idx && !rz_pvector_empty(idx->classes)) {
		devirtualize_swift_function(core, fcn, idx);
	}
}
