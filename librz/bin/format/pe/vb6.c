// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_utf8.h>

#define VB6_X86_PUSH_EAX   0x50
#define VB6_X86_POP_EAX    0x58
#define VB6_X86_POP_EDX    0x5a
#define VB6_X86_PUSH_IMM32 0x68
#define VB6_X86_CALL_REL32 0xe8
#define VB6_X86_JMP_REL32  0xe9

#define VB6_DOS_MAGIC   "MZ"
#define VB6_NT_MAGIC    "PE\0\0"
#define VB6_MAGIC       "VB5!"
#define VB6_RUNTIME_DLL "msvbvm60.dll"
/// The Windows loader accepts at most 96 PE sections.
#define VB6_PE_MAX_SECTIONS 96
#define VB6_LANG_DLL_SIZE   14
#define VB6_UUID_SIZE       16
/// Bytes read for an identifier, its terminator included.
#define VB6_NAME_SIZE 256
/// Classes, forms and UserControls have a COM interface, standard modules do not.
#define VB6_OBJECT_HAS_INTERFACE (1 << 1)

/// VBHeader up to the project name offset
typedef struct {
	ut8 magic[sizeof(VB6_MAGIC) - 1];
	ut16 runtime_build;
	ut8 lang_dll[VB6_LANG_DLL_SIZE];
	ut8 sec_lang_dll[VB6_LANG_DLL_SIZE];
	ut16 runtime_revision;
	ut32 lcid;
	ut32 sec_lcid;
	ut32 sub_main; ///< Thunk of Sub Main, 0 if the project starts with a form
	ut32 project_info;
	ut32 mdl_int_ctls;
	ut32 mdl_int_ctls2;
	ut32 thread_flags;
	ut32 thread_count;
	ut16 form_count;
	ut16 external_count;
	ut32 thunk_count;
	ut32 gui_table;
	ut32 external_table;
	ut32 com_register_data;
	ut32 project_description;
	ut32 project_exe_name;
	ut32 project_help_file;
	ut32 project_name;
} Vb6Header;

/// ProjectInfo up to the native code pointer
typedef struct {
	ut32 version;
	ut32 object_table;
	ut32 null;
	ut32 code_start;
	ut32 code_end;
	ut32 data_size;
	ut32 thread_space;
	ut32 vba_seh;
	ut32 native_code; ///< 0 when the project is compiled to P-code
} Vb6ProjectInfo;

typedef struct {
	ut32 heap_link;
	ut32 exec_project;
	ut32 project_info2;
	ut32 reserved;
	ut32 null;
	ut32 project_object;
	ut8 uuid[VB6_UUID_SIZE];
	ut16 compile_state;
	ut16 total_objects;
	ut16 compiled_objects;
	ut16 objects_in_use;
	ut32 object_array;
	ut32 ide_flag;
	ut32 ide_data;
	ut32 ide_data2;
	ut32 project_name;
	ut32 lcid;
	ut32 lcid2;
	ut32 ide_data3;
	ut32 identifier;
} Vb6ObjectTable;

/// PublicObjectDescriptor
typedef struct {
	ut32 object_info;
	ut32 reserved;
	ut32 public_bytes;
	ut32 static_bytes;
	ut32 module_public;
	ut32 module_static;
	ut32 name;
	ut32 method_count;
	ut32 method_names; ///< Not an address in a standard module
	ut32 static_vars;
	ut32 type;
	ut32 null;
} Vb6PublicObject;

typedef struct {
	ut16 ref_count;
	ut16 index;
	ut32 object_table;
	ut32 ide_data;
	ut32 private_object;
	ut32 reserved;
	ut32 null;
	ut32 public_object;
	ut32 object_data;
	ut16 method_count;
	ut16 method_count_ide;
	ut32 methods; ///< ProcDscInfo addresses, holes for Declare statements
	ut16 constants;
	ut16 max_constants;
	ut32 null2;
	ut32 unknown;
	ut32 constant_pool;
} Vb6ObjectInfo;

/// ProcDscInfo header, which follows the P-code of a procedure
typedef struct {
	ut32 object_info;
	ut16 arg_size;
	ut16 frame_size;
	ut16 pcode_size;
	ut16 total_size;
	ut16 options;
	ut16 line_table;
	ut16 resume_fixups;
	ut16 unknown;
	ut16 reserved[2];
} Vb6ProcDscInfo;

/// Reading a structure field by field must not leave the section it starts in.
static bool in_section(RzBinPEObj *pe, ut64 va, ut64 start, ut64 end) {
	return start != UT64_MAX && end > start && vb6_paddr(pe, va, end - start) == start;
}

static bool read_header(RzBinPEObj *pe, ut32 va, Vb6Header *h) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_offset(pe->b, &offset, h->magic, sizeof(h->magic)) &&
		rz_buf_read_le16_offset(pe->b, &offset, &h->runtime_build) &&
		rz_buf_read_offset(pe->b, &offset, h->lang_dll, sizeof(h->lang_dll)) &&
		rz_buf_read_offset(pe->b, &offset, h->sec_lang_dll, sizeof(h->sec_lang_dll)) &&
		rz_buf_read_le16_offset(pe->b, &offset, &h->runtime_revision) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->lcid) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->sec_lcid) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->sub_main) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->project_info) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->mdl_int_ctls) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->mdl_int_ctls2) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->thread_flags) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->thread_count) &&
		rz_buf_read_le16_offset(pe->b, &offset, &h->form_count) &&
		rz_buf_read_le16_offset(pe->b, &offset, &h->external_count) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->thunk_count) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->gui_table) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->external_table) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->com_register_data) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->project_description) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->project_exe_name) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->project_help_file) &&
		rz_buf_read_le32_offset(pe->b, &offset, &h->project_name) &&
		in_section(pe, va, start, offset) &&
		!memcmp(h->magic, VB6_MAGIC, sizeof(h->magic));
}

static bool read_project_info(RzBinPEObj *pe, ut32 va, Vb6ProjectInfo *p) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->version) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->object_table) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->null) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->code_start) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->code_end) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->data_size) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->thread_space) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->vba_seh) &&
		rz_buf_read_le32_offset(pe->b, &offset, &p->native_code) &&
		in_section(pe, va, start, offset);
}

static bool read_object_table(RzBinPEObj *pe, ut32 va, Vb6ObjectTable *t) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->heap_link) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->exec_project) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->project_info2) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->reserved) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->null) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->project_object) &&
		rz_buf_read_offset(pe->b, &offset, t->uuid, sizeof(t->uuid)) &&
		rz_buf_read_le16_offset(pe->b, &offset, &t->compile_state) &&
		rz_buf_read_le16_offset(pe->b, &offset, &t->total_objects) &&
		rz_buf_read_le16_offset(pe->b, &offset, &t->compiled_objects) &&
		rz_buf_read_le16_offset(pe->b, &offset, &t->objects_in_use) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->object_array) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->ide_flag) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->ide_data) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->ide_data2) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->project_name) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->lcid) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->lcid2) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->ide_data3) &&
		rz_buf_read_le32_offset(pe->b, &offset, &t->identifier) &&
		in_section(pe, va, start, offset);
}

/// Descriptors are consecutive, so the next one starts at \p offset afterwards.
static bool read_public_object(RzBuffer *b, ut64 *offset, Vb6PublicObject *o) {
	return rz_buf_read_le32_offset(b, offset, &o->object_info) &&
		rz_buf_read_le32_offset(b, offset, &o->reserved) &&
		rz_buf_read_le32_offset(b, offset, &o->public_bytes) &&
		rz_buf_read_le32_offset(b, offset, &o->static_bytes) &&
		rz_buf_read_le32_offset(b, offset, &o->module_public) &&
		rz_buf_read_le32_offset(b, offset, &o->module_static) &&
		rz_buf_read_le32_offset(b, offset, &o->name) &&
		rz_buf_read_le32_offset(b, offset, &o->method_count) &&
		rz_buf_read_le32_offset(b, offset, &o->method_names) &&
		rz_buf_read_le32_offset(b, offset, &o->static_vars) &&
		rz_buf_read_le32_offset(b, offset, &o->type) &&
		rz_buf_read_le32_offset(b, offset, &o->null);
}

static bool read_object_info(RzBinPEObj *pe, ut32 va, Vb6ObjectInfo *i) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->ref_count) &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->index) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->object_table) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->ide_data) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->private_object) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->reserved) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->null) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->public_object) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->object_data) &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->method_count) &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->method_count_ide) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->methods) &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->constants) &&
		rz_buf_read_le16_offset(pe->b, &offset, &i->max_constants) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->null2) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->unknown) &&
		rz_buf_read_le32_offset(pe->b, &offset, &i->constant_pool) &&
		in_section(pe, va, start, offset);
}

static bool read_proc_dsc_info(RzBinPEObj *pe, ut32 va, Vb6ProcDscInfo *d) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(pe->b, &offset, &d->object_info) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->arg_size) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->frame_size) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->pcode_size) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->total_size) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->options) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->line_table) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->resume_fixups) &&
		rz_buf_read_le16_offset(pe->b, &offset, &d->unknown) &&
		rz_buf_read_le16_array_offset(pe->b, &offset, d->reserved, RZ_ARRAY_SIZE(d->reserved)) &&
		in_section(pe, va, start, offset);
}

/// \brief Read a table of \p count addresses that must stay inside one section.
static RZ_OWN ut32 *read_address_table(RzBinPEObj *pe, ut64 va, ut32 count) {
	ut64 offset = vb6_paddr(pe, va, (ut64)count * sizeof(ut32));
	ut32 *table = offset != UT64_MAX ? RZ_NEWS(ut32, count) : NULL;
	if (table && !rz_buf_read_le32_array_offset(pe->b, &offset, table, count)) {
		RZ_FREE(table);
	}
	return table;
}

/** \brief Only use bounded, terminated identifiers as symbol names. */
static RZ_OWN char *vb6_name(RzBinPEObj *pe, ut32 va) {
	ut64 offset = vb6_paddr(pe, va, 1);
	if (offset == UT64_MAX) {
		return NULL;
	}
	ut8 name[VB6_NAME_SIZE];
	st64 n = rz_buf_read_at(pe->b, offset, name, sizeof(name));
	// Stale table entries can point into arbitrary bytes. A VB identifier starts with a letter.
	if (n < 1 || !IS_ALPHA(name[0])) {
		return NULL;
	}
	for (st64 i = 0; i < n; i++) {
		if (!name[i]) {
			return vb6_paddr(pe, va, i + 1) == offset ? rz_str_ndup((const char *)name, i) : NULL;
		}
		if (!IS_ALPHANUM(name[i]) && name[i] != '_') {
			return NULL;
		}
	}
	return NULL;
}

/// `push <VBHeader>; call ThunRTMain`
static bool exe_entry_stub(RzBinPEObj *pe, ut64 va, ut32 *header) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	ut8 push, call;
	ut32 rel;
	return start != UT64_MAX &&
		rz_buf_read8_offset(pe->b, &offset, &push) && push == VB6_X86_PUSH_IMM32 &&
		rz_buf_read_le32_offset(pe->b, &offset, header) &&
		rz_buf_read8_offset(pe->b, &offset, &call) && call == VB6_X86_CALL_REL32 &&
		rz_buf_read_le32_offset(pe->b, &offset, &rel) &&
		in_section(pe, va, start, offset);
}

/// `pop edx; push <imm32>; push <imm32>` of DllMain
static bool dll_entry_stub(RzBinPEObj *pe, ut64 va) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	ut8 pop, push[2];
	ut32 values[RZ_ARRAY_SIZE(push)];
	return start != UT64_MAX &&
		rz_buf_read8_offset(pe->b, &offset, &pop) && pop == VB6_X86_POP_EDX &&
		rz_buf_read8_offset(pe->b, &offset, &push[0]) && push[0] == VB6_X86_PUSH_IMM32 &&
		rz_buf_read_le32_offset(pe->b, &offset, &values[0]) &&
		rz_buf_read8_offset(pe->b, &offset, &push[1]) && push[1] == VB6_X86_PUSH_IMM32 &&
		rz_buf_read_le32_offset(pe->b, &offset, &values[1]) &&
		in_section(pe, va, start, offset);
}

/// DllCanUnloadNow and the other COM exports: `pop eax; push <VBHeader>; push eax; jmp <runtime>`
static bool export_stub(RzBinPEObj *pe, ut64 va, ut32 *header) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	ut8 pop, push, push_eax, jmp;
	return start != UT64_MAX &&
		rz_buf_read8_offset(pe->b, &offset, &pop) && pop == VB6_X86_POP_EAX &&
		rz_buf_read8_offset(pe->b, &offset, &push) && push == VB6_X86_PUSH_IMM32 &&
		rz_buf_read_le32_offset(pe->b, &offset, header) &&
		rz_buf_read8_offset(pe->b, &offset, &push_eax) && push_eax == VB6_X86_PUSH_EAX &&
		rz_buf_read8_offset(pe->b, &offset, &jmp) && jmp == VB6_X86_JMP_REL32 &&
		in_section(pe, va, start, offset);
}

/** \brief DLLs and OCXs pass the VBHeader through their COM export stubs. */
static ut32 dll_header(RzBinPEObj *pe, Vb6Header *h) {
	PE_(image_export_directory) *exports = pe->export_directory;
	if (!exports || !exports->NumberOfFunctions || exports->NumberOfFunctions > UT16_MAX) {
		return 0;
	}
	ut64 base = pe->optional_header->ImageBase;
	ut32 *functions = read_address_table(pe, base + exports->AddressOfFunctions, exports->NumberOfFunctions);
	ut32 header = 0;
	for (ut32 i = 0; functions && i < exports->NumberOfFunctions; i++) {
		// An unrelated export can start with the same instructions.
		if (export_stub(pe, base + functions[i], &header) && read_header(pe, header, h)) {
			break;
		}
		header = 0;
	}
	free(functions);
	return header;
}

static bool imports_runtime(RzBinPEObj *pe) {
	RzPVector *libs = PE_(rz_bin_pe_get_libs)(pe);
	if (!libs) {
		return false;
	}
	bool found = false;
	void **it;
	rz_pvector_foreach (libs, it) {
		if (RZ_STR_EQ((const char *)*it, VB6_RUNTIME_DLL)) {
			found = true;
			break;
		}
	}
	rz_pvector_free(libs);
	return found;
}

/** \brief Check the startup stub before touching imports or walking the VB object table. */
static bool read_project(RzBinPEObj *pe, RzBinVB6 *vb) {
	ut64 entry = (ut64)pe->optional_header->ImageBase + pe->optional_header->AddressOfEntryPoint;
	Vb6Header header;
	if (exe_entry_stub(pe, entry, &vb->header)) {
		if (!read_header(pe, vb->header, &header)) {
			return false;
		}
	} else if ((pe->nt_headers->file_header.Characteristics & PE_IMAGE_FILE_DLL) && dll_entry_stub(pe, entry)) {
		vb->header = dll_header(pe, &header);
	} else {
		return false;
	}
	Vb6ProjectInfo project;
	// Native VB6 programs use the same signature and runtime but have a
	// native code pointer in ProjectInfo. Keep those programs in x86 mode.
	if (!vb->header || !imports_runtime(pe) ||
		!read_project_info(pe, header.project_info, &project) || project.native_code) {
		return false;
	}
	vb->build = header.runtime_build;
	vb->project = header.project_info;
	vb->table = project.object_table;
	ut8 thunk[VB6_THUNK_SIZE];
	if (header.sub_main && vb6_read(pe, header.sub_main, thunk, sizeof(thunk))) {
		vb->main_desc = vb6_thunk_descriptor(thunk);
	}
	return true;
}

static void free_procedure(void *elem, void *user) {
	Vb6Procedure *proc = elem;
	free(proc->name);
}

static int compare_procedure(const void *a, const void *b, void *user) {
	const Vb6Procedure *left = a;
	const Vb6Procedure *right = b;
	return RZ_NUM_CMP(left->vaddr, right->vaddr);
}

static RZ_OWN char *procedure_name(RzBinPEObj *pe, const char *object, const ut32 *names, ut32 index, bool is_main) {
	if (is_main) {
		return rz_str_newf("%s.Main", object);
	}
	// Private and Friend procedures have 0 or UT32_MAX instead of a name.
	char *name = names ? vb6_name(pe, names[index]) : NULL;
	char *full = name ? rz_str_newf("%s.%s", object, name) : rz_str_newf("%s.proc_%u", object, index);
	free(name);
	return full;
}

/**
 * \brief A method table points just past each byte stream, at its ProcDscInfo.
 *
 * Module tables can have holes for Declare statements. Require a matching
 * ObjectInfo back-pointer before interpreting a slot as a code descriptor.
 */
static bool read_methods(RzBinPEObj *pe, RzBinVB6 *vb, const Vb6PublicObject *object, ut32 object_va,
	const Vb6ObjectInfo *info, const char *name) {
	ut32 count = info->method_count;
	ut32 *methods = read_address_table(pe, info->methods, count);
	if (!methods) {
		return false;
	}
	// Both counts are the same in compiled projects, but each bounds its own table.
	ut32 named = RZ_MIN(count, object->method_count);
	ut32 *names = named ? read_address_table(pe, object->method_names, named) : NULL;
	ut64 pool = vb6_paddr(pe, info->constant_pool, (ut64)info->constants * sizeof(ut32));
	bool ok = true;
	for (ut32 i = 0; i < count; i++) {
		Vb6ProcDscInfo desc;
		if (!read_proc_dsc_info(pe, methods[i], &desc) || desc.object_info != object->object_info ||
			!desc.pcode_size || desc.pcode_size > methods[i]) {
			continue;
		}
		Vb6Procedure proc = { 0 };
		proc.vaddr = methods[i] - desc.pcode_size;
		proc.size = desc.pcode_size;
		proc.paddr = vb6_paddr(pe, proc.vaddr, proc.size);
		if (proc.paddr == UT64_MAX) {
			continue;
		}
		// Only objects with a COM interface have methods. Standard modules
		// contribute free procedures to the symbol table.
		if (object->type & VB6_OBJECT_HAS_INTERFACE) {
			proc.class_va = object_va;
		}
		proc.constants = pool == UT64_MAX ? 0 : info->constants;
		proc.pool = pool;
		proc.name = procedure_name(pe, name, i < named ? names : NULL, i, methods[i] == vb->main_desc);
		if (!proc.name || !rz_vector_push(&vb->procedures, &proc)) {
			free(proc.name);
			ok = false;
			break;
		}
	}
	free(names);
	free(methods);
	return ok;
}

static bool read_objects(RzBinPEObj *pe, RzBinVB6 *vb) {
	Vb6ObjectTable table;
	if (!read_object_table(pe, vb->table, &table)) {
		return false;
	}
	vb->objects = table.total_objects;
	vb->name = vb6_name(pe, table.project_name);
	ut64 start = vb6_paddr(pe, table.object_array, 1);
	ut64 offset = start;
	// Bound total work even if many objects reference the same method array.
	ut64 budget = RZ_MIN(pe->size / sizeof(ut32), UT16_MAX);
	for (ut32 i = 0; i < vb->objects; i++) {
		ut32 va = table.object_array + (offset - start);
		Vb6PublicObject object;
		Vb6ObjectInfo info;
		if (start == UT64_MAX || !read_public_object(pe->b, &offset, &object) ||
			!in_section(pe, table.object_array, start, offset) ||
			!read_object_info(pe, object.object_info, &info) ||
			info.object_table != vb->table || info.public_object != va) {
			return false;
		}
		if (!info.method_count) {
			continue;
		}
		if (info.method_count > budget) {
			return false;
		}
		budget -= info.method_count;
		char *name = vb6_name(pe, object.name);
		if (!name) {
			name = rz_str_newf("object_%u", i);
		}
		bool ok = name && read_methods(pe, vb, &object, va, &info, name);
		free(name);
		if (!ok) {
			return false;
		}
	}
	if (rz_vector_empty(&vb->procedures)) {
		return false;
	}
	// Descriptor order is not code order. Both the disassembler and analysis
	// need a unique containing procedure for an arbitrary address.
	rz_vector_sort(&vb->procedures, compare_procedure, false, NULL);
	ut64 end = 0;
	Vb6Procedure *proc;
	rz_vector_foreach (&vb->procedures, proc) {
		if (proc->vaddr < end) {
			return false;
		}
		end = proc->vaddr + proc->size;
	}
	return true;
}

/**
 * \brief Recognize only PE32 programs with at least one verified P-code procedure.
 * \param pe PE32 image with its headers, sections, imports and exports
 * \return The project, or NULL if it is not a VB6 P-code program
 */
RZ_IPI RZ_OWN RzBinVB6 *rz_bin_vb6_new(RZ_NONNULL RzBinPEObj *pe) {
	rz_return_val_if_fail(pe, NULL);
	if (!pe->sections || !pe->optional_header || pe->num_sections > VB6_PE_MAX_SECTIONS ||
		pe->optional_header->Magic != PE_IMAGE_FILE_TYPE_PE32 ||
		pe->nt_headers->file_header.Machine != PE_IMAGE_FILE_MACHINE_I386) {
		return NULL;
	}
	RzBinVB6 project = { 0 };
	if (!read_project(pe, &project)) {
		return NULL;
	}
	RzBinVB6 *vb = RZ_NEW(RzBinVB6);
	if (!vb) {
		return NULL;
	}
	*vb = project;
	rz_vector_init(&vb->procedures, sizeof(Vb6Procedure), free_procedure, NULL);
	if (!read_objects(pe, vb)) {
		rz_bin_vb6_free(vb);
		return NULL;
	}
	return vb;
}

/// The headers vb6_paddr() maps through, read without the PE parser
typedef struct {
	Pe32_image_nt_headers nt;
	ut64 sections;
	ut64 size;
} Vb6RawImage;

/**
 * \brief Map \p va like vb6_paddr(), but from the raw section headers.
 *
 * The sizes and offsets are normalized as by PE_(rz_bin_pe_get_sections)().
 */
static ut64 raw_paddr(RzBuffer *b, const Vb6RawImage *img, ut64 va, ut64 size) {
	const PE_(image_optional_header) *opt = &img->nt.optional_header;
	if (va < opt->ImageBase || va > UT32_MAX || !size || size - 1 > UT32_MAX - va) {
		return UT64_MAX;
	}
	ut64 rva = va - opt->ImageBase;
	Pe32_image_section_header s;
	ut64 header = img->sections;
	for (ut16 i = 0; i < img->nt.file_header.NumberOfSections; i++, header += sizeof(s)) {
		if (!PE_(read_image_section_header)(b, header, &s)) {
			break;
		}
		ut64 vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
		if (opt->SectionAlignment && vsize % opt->SectionAlignment) {
			vsize += opt->SectionAlignment - vsize % opt->SectionAlignment;
		}
		ut64 misalign = opt->FileAlignment ? s.PointerToRawData % opt->FileAlignment : 0;
		ut64 paddr = s.PointerToRawData - misalign;
		ut64 span = RZ_MIN(vsize, (ut64)s.SizeOfRawData + misalign);
		if (rva < s.VirtualAddress || size > span || rva - s.VirtualAddress > span - size) {
			continue;
		}
		ut64 offset = paddr + (rva - s.VirtualAddress);
		if (offset <= img->size && size <= img->size - offset) {
			return offset;
		}
	}
	return UT64_MAX;
}

/**
 * \brief Tell whether the entry point of an i386 PE32 image is a VB6 startup stub.
 *
 * The PE parser reports any problem with the headers. This check reads them
 * quietly, so that probing an image for P-code does not repeat the reports.
 */
static bool raw_startup_stub(RzBuffer *b) {
	Vb6RawImage img = { .size = rz_buf_size(b) };
	ut8 dos[sizeof(VB6_DOS_MAGIC) - 1];
	ut32 lfanew;
	ut64 offset = 0;
	if (!rz_buf_read_offset(b, &offset, dos, sizeof(dos)) || memcmp(dos, VB6_DOS_MAGIC, sizeof(dos))) {
		return false;
	}
	offset = rz_offsetof(PE_(image_dos_header), e_lfanew);
	if (!rz_buf_read_le32_offset(b, &offset, &lfanew) || !PE_(read_nt_headers)(b, lfanew, &img.nt) ||
		img.nt.Signature != rz_read_le32((const ut8 *)VB6_NT_MAGIC) ||
		img.nt.file_header.Machine != PE_IMAGE_FILE_MACHINE_I386 ||
		img.nt.optional_header.Magic != PE_IMAGE_FILE_TYPE_PE32) {
		return false;
	}
	img.sections = (ut64)lfanew + sizeof(img.nt.Signature) + sizeof(img.nt.file_header) +
		img.nt.file_header.SizeOfOptionalHeader;
	offset = raw_paddr(b, &img, img.nt.optional_header.ImageBase + img.nt.optional_header.AddressOfEntryPoint, 1);
	ut8 op;
	ut32 header;
	ut8 magic[sizeof(VB6_MAGIC) - 1];
	if (offset == UT64_MAX || !rz_buf_read8_offset(b, &offset, &op)) {
		return false;
	}
	if (op == VB6_X86_POP_EDX) {
		// A DLL passes the VBHeader through its exports.
		return img.nt.file_header.Characteristics & PE_IMAGE_FILE_DLL;
	}
	offset = op == VB6_X86_PUSH_IMM32 && rz_buf_read_le32_offset(b, &offset, &header)
		? raw_paddr(b, &img, header, sizeof(magic))
		: UT64_MAX;
	return offset != UT64_MAX && rz_buf_read_offset(b, &offset, magic, sizeof(magic)) &&
		!memcmp(magic, VB6_MAGIC, sizeof(magic));
}

/**
 * \brief Tell whether \p b holds a PE32 image of a VB6 P-code project.
 *
 * The PE plugin rejects exactly the images this accepts, so a VB6 program
 * has a single format. The project is read the same way as at load time,
 * from the parts of the image it depends on.
 */
RZ_IPI bool rz_bin_vb6_check_buffer(RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(b, false);
	if (!raw_startup_stub(b)) {
		return false;
	}
	RzBinPEObj *pe = PE_(rz_bin_pe_new_buf_headers)(b);
	RzBinVB6 *vb = pe ? rz_bin_vb6_new(pe) : NULL;
	bool found = vb;
	rz_bin_vb6_free(vb);
	PE_(rz_bin_pe_free)(pe);
	return found;
}

/** \brief Release the symbol names and procedure index owned by this project. */
RZ_IPI void rz_bin_vb6_free(RZ_NULLABLE RzBinVB6 *vb) {
	if (vb) {
		rz_vector_fini(&vb->procedures);
		free(vb->name);
		free(vb);
	}
}

/// String literals have no control characters, and the whole literal must decode.
static bool is_literal(const ut8 *raw, ut32 bytes) {
	for (ut32 i = 0; i < bytes;) {
		RzCodePoint ch;
		size_t n = rz_utf16le_decode(raw + i, bytes - i, &ch, true);
		if (!n || (!rz_unicode_code_point_is_printable(ch) && ch != '\t')) {
			return false;
		}
		i += n;
	}
	return true;
}

/** \brief A BSTR points past its byte count and has a separate UTF-16 terminator. */
static RzBinString *read_bstr(RzBinPEObj *pe, ut32 va, ut64 *budget) {
	ut32 bytes;
	ut16 terminator;
	ut64 offset = va >= sizeof(bytes) ? vb6_paddr(pe, va - sizeof(bytes), 1) : UT64_MAX;
	ut64 start = offset;
	if (offset == UT64_MAX || !rz_buf_read_le32_offset(pe->b, &offset, &bytes) ||
		!bytes || bytes % RZ_UTF16_CODE_POINT_WIDTH || bytes > *budget || bytes > RZ_UTF16_CODE_POINT_WIDTH * UT16_MAX) {
		return NULL;
	}
	ut64 text = offset;
	offset += bytes;
	if (!rz_buf_read_le16_offset(pe->b, &offset, &terminator) || terminator ||
		!in_section(pe, va - sizeof(bytes), start, offset) || vb6_find_procedure(pe->vb6, va)) {
		return NULL;
	}
	*budget -= bytes;
	ut8 *raw = malloc(bytes);
	offset = text;
	ut8 *utf8 = raw && rz_buf_read_offset(pe->b, &offset, raw, bytes) && is_literal(raw, bytes)
		? rz_str_utf16_to_utf8(raw, bytes, false)
		: NULL;
	free(raw);
	if (RZ_STR_ISEMPTY(utf8)) {
		free(utf8);
		return NULL;
	}
	RzBinString *str = RZ_NEW0(RzBinString);
	if (!str) {
		free(utf8);
		return NULL;
	}
	str->string = (char *)utf8;
	str->paddr = text;
	str->vaddr = va;
	str->size = bytes + sizeof(terminator);
	str->length = rz_utf8_strlen(utf8);
	str->type = RZ_STRING_ENC_UTF16LE;
	return str;
}

/**
 * \brief Only look for strings in the shared constant pools.
 *
 * The compiler puts strings and P-code in the same PE section. Scanning
 * that section for printable bytes can split instructions with string flags.
 * \return The strings, or NULL on allocation failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_vb6_strings(RZ_NONNULL RzBinPEObj *pe) {
	rz_return_val_if_fail(pe && pe->vb6, NULL);
	RzPVector *out = rz_pvector_new(rz_bin_string_free);
	RzSetU *pools = rz_set_u_new();
	RzSetU *seen = rz_set_u_new();
	if (!out || !pools || !seen) {
		goto fail;
	}
	// Overlapping pools and BSTRs must not multiply the work beyond the image size.
	ut64 cells = pe->size / sizeof(ut32);
	ut64 bytes = pe->size;
	Vb6Procedure *proc;
	rz_vector_foreach (&pe->vb6->procedures, proc) {
		if (!proc->constants || rz_set_u_contains(pools, proc->pool)) {
			continue;
		}
		rz_set_u_add(pools, proc->pool);
		ut64 offset = proc->pool;
		for (ut32 i = 0; i < proc->constants && cells && bytes; i++, cells--) {
			ut32 va;
			if (!rz_buf_read_le32_offset(pe->b, &offset, &va)) {
				break;
			}
			if (!va || rz_set_u_contains(seen, va)) {
				continue;
			}
			rz_set_u_add(seen, va);
			RzBinString *str = read_bstr(pe, va, &bytes);
			if (str && !rz_pvector_push(out, str)) {
				rz_bin_string_free(str);
				goto fail;
			}
		}
	}
	rz_set_u_free(pools);
	rz_set_u_free(seen);
	return out;
fail:
	rz_pvector_free(out);
	rz_set_u_free(pools);
	rz_set_u_free(seen);
	return NULL;
}
