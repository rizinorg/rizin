// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_unicode.h>
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_utf8.h>

#define VB6_X86_PUSH_EAX        0x50
#define VB6_X86_POP_EAX         0x58
#define VB6_X86_PUSH_IMM32      0x68
#define VB6_X86_MOV_EAX_MOFFS32 0xa1
#define VB6_X86_MOV_EAX_IMM32   0xb8
#define VB6_X86_RET             0xc3
#define VB6_X86_CALL_REL32      0xe8
#define VB6_X86_JMP_REL32       0xe9

#define VB6_NT_MAGIC    "PE\0\0"
#define VB6_MAGIC       "VB5!"
#define VB5_RUNTIME_DLL "msvbvm50.dll"
#define VB6_RUNTIME_DLL "msvbvm60.dll"
/// The Windows loader accepts at most 96 PE sections.
#define VB6_PE_MAX_SECTIONS 96
#define VB6_LANG_DLL_SIZE   14
#define VB6_UUID_SIZE       16
/// Bytes read for an identifier, its terminator included.
#define VB6_NAME_SIZE 256
/// Classes, forms and UserControls have a COM interface, standard modules do not.
#define VB6_OBJECT_HAS_INTERFACE (1 << 1)
/// Forms, UserControls and classes with OptionalObjectInfo after ObjectInfo.
#define VB6_OBJECT_HAS_OPTIONAL (1 << 7)

#define VB6_OBJECT_INFO_SIZE          0x38
#define VB6_OPT_OBJECT_INFO_SIZE      0x40
#define VB6_OPT_CTRL_COUNT_OFFSET     0x20
#define VB6_OPT_CTRLS_OFFSET          0x24
#define VB6_OPT_METHOD_LINK_COUNT_OFF 0x28
#define VB6_OPT_VTABLE_BASE_SLOTS_OFF 0x2a
#define VB6_OPT_METHOD_LINK_TBL_OFF   0x30
#define VB6_PRIV_OBJ_INFO_OFF         0x04
#define VB6_PRIV_OBJ_FUNC_TYPES_OFF   0x18
#define VB6_PRIV_OBJ_MIN_SIZE         0x1c
#define VB6_COM_VTABLE_BASE           0x1c
#define VB6_EXPORT_MAX_EXTRA_PUSH     3
#define VB6_MAX_IMPORT_DESCS          256
#define VB6_CONTROL_INFO_SIZE         0x28
#define VB6_EVENT_TABLE_HEADER_SIZE   0x18
#define VB6_PCODE_EVENT_THUNK_SIZE    20
#define VB6_PCODE_EVENT_THUNK_SHORT   13
#define VB6_PROC_DSC_INFO_SIZE        24
#define VB6_MAX_PROC_ARG_SIZE         4096
#define VB6_MAX_SCANNED_PROCS         4096
#define VB6_NATIVE_EVENT_THUNK_LONG   13
#define VB6_NATIVE_EVENT_THUNK_SHORT  10
#define VB6_NATIVE_JMP_SIZE           5
#define VB6_MAX_CONTROL_EVENTS        256
#define VB6_MAX_CONTROLS              4096
#define VB6_MAX_METHOD_LINKS          4096
#define VB6_NATIVE_SCAN_CHUNK         65536
#define VB6_NATIVE_SCAN_MAX           (8 * 1024 * 1024)
#define VB6_PROJECT_EXTERNAL_OFFSET   0x234
#define VB6_EXT_TYPE_DECLARE          7
#define VB6_CALLAPI_MIN_SIZE          8
#define VB6_CALLAPI_FULL_SIZE         16
#define VB6_CALLAPI_BY_ORDINAL        0x0002
#define VB6_DLLFUNC_UNCACHED_SIZE     12
#define VB6_FORM_EVENT_LOAD           6
#define VB6_FORM_EVENT_INITIALIZE     23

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
static bool in_section(RZ_NONNULL const PeObj *pe, ut64 va, ut64 start, ut64 end) {
	return start != UT64_MAX && end > start && vb6_paddr(pe, va, end - start) == start;
}

static bool read_header(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_OUT Vb6Header *h) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_offset(b, &offset, h->magic, sizeof(h->magic)) &&
		rz_buf_read_le16_offset(b, &offset, &h->runtime_build) &&
		rz_buf_read_offset(b, &offset, h->lang_dll, sizeof(h->lang_dll)) &&
		rz_buf_read_offset(b, &offset, h->sec_lang_dll, sizeof(h->sec_lang_dll)) &&
		rz_buf_read_le16_offset(b, &offset, &h->runtime_revision) &&
		rz_buf_read_le32_offset(b, &offset, &h->lcid) &&
		rz_buf_read_le32_offset(b, &offset, &h->sec_lcid) &&
		rz_buf_read_le32_offset(b, &offset, &h->sub_main) &&
		rz_buf_read_le32_offset(b, &offset, &h->project_info) &&
		rz_buf_read_le32_offset(b, &offset, &h->mdl_int_ctls) &&
		rz_buf_read_le32_offset(b, &offset, &h->mdl_int_ctls2) &&
		rz_buf_read_le32_offset(b, &offset, &h->thread_flags) &&
		rz_buf_read_le32_offset(b, &offset, &h->thread_count) &&
		rz_buf_read_le16_offset(b, &offset, &h->form_count) &&
		rz_buf_read_le16_offset(b, &offset, &h->external_count) &&
		rz_buf_read_le32_offset(b, &offset, &h->thunk_count) &&
		rz_buf_read_le32_offset(b, &offset, &h->gui_table) &&
		rz_buf_read_le32_offset(b, &offset, &h->external_table) &&
		rz_buf_read_le32_offset(b, &offset, &h->com_register_data) &&
		rz_buf_read_le32_offset(b, &offset, &h->project_description) &&
		rz_buf_read_le32_offset(b, &offset, &h->project_exe_name) &&
		rz_buf_read_le32_offset(b, &offset, &h->project_help_file) &&
		rz_buf_read_le32_offset(b, &offset, &h->project_name) &&
		in_section(pe, va, start, offset) &&
		!memcmp(h->magic, VB6_MAGIC, sizeof(h->magic));
}

static bool read_project_info(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_OUT Vb6ProjectInfo *p) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(b, &offset, &p->version) &&
		rz_buf_read_le32_offset(b, &offset, &p->object_table) &&
		rz_buf_read_le32_offset(b, &offset, &p->null) &&
		rz_buf_read_le32_offset(b, &offset, &p->code_start) &&
		rz_buf_read_le32_offset(b, &offset, &p->code_end) &&
		rz_buf_read_le32_offset(b, &offset, &p->data_size) &&
		rz_buf_read_le32_offset(b, &offset, &p->thread_space) &&
		rz_buf_read_le32_offset(b, &offset, &p->vba_seh) &&
		rz_buf_read_le32_offset(b, &offset, &p->native_code) &&
		in_section(pe, va, start, offset);
}

static bool read_object_table(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_OUT Vb6ObjectTable *t) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(b, &offset, &t->heap_link) &&
		rz_buf_read_le32_offset(b, &offset, &t->exec_project) &&
		rz_buf_read_le32_offset(b, &offset, &t->project_info2) &&
		rz_buf_read_le32_offset(b, &offset, &t->reserved) &&
		rz_buf_read_le32_offset(b, &offset, &t->null) &&
		rz_buf_read_le32_offset(b, &offset, &t->project_object) &&
		rz_buf_read_offset(b, &offset, t->uuid, sizeof(t->uuid)) &&
		rz_buf_read_le16_offset(b, &offset, &t->compile_state) &&
		rz_buf_read_le16_offset(b, &offset, &t->total_objects) &&
		rz_buf_read_le16_offset(b, &offset, &t->compiled_objects) &&
		rz_buf_read_le16_offset(b, &offset, &t->objects_in_use) &&
		rz_buf_read_le32_offset(b, &offset, &t->object_array) &&
		rz_buf_read_le32_offset(b, &offset, &t->ide_flag) &&
		rz_buf_read_le32_offset(b, &offset, &t->ide_data) &&
		rz_buf_read_le32_offset(b, &offset, &t->ide_data2) &&
		rz_buf_read_le32_offset(b, &offset, &t->project_name) &&
		rz_buf_read_le32_offset(b, &offset, &t->lcid) &&
		rz_buf_read_le32_offset(b, &offset, &t->lcid2) &&
		rz_buf_read_le32_offset(b, &offset, &t->ide_data3) &&
		rz_buf_read_le32_offset(b, &offset, &t->identifier) &&
		in_section(pe, va, start, offset);
}

/// Descriptors are consecutive, so the next one starts at \p offset afterwards.
static bool read_public_object(RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT Vb6PublicObject *o) {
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

static bool read_object_info(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_OUT Vb6ObjectInfo *i) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le16_offset(b, &offset, &i->ref_count) &&
		rz_buf_read_le16_offset(b, &offset, &i->index) &&
		rz_buf_read_le32_offset(b, &offset, &i->object_table) &&
		rz_buf_read_le32_offset(b, &offset, &i->ide_data) &&
		rz_buf_read_le32_offset(b, &offset, &i->private_object) &&
		rz_buf_read_le32_offset(b, &offset, &i->reserved) &&
		rz_buf_read_le32_offset(b, &offset, &i->null) &&
		rz_buf_read_le32_offset(b, &offset, &i->public_object) &&
		rz_buf_read_le32_offset(b, &offset, &i->object_data) &&
		rz_buf_read_le16_offset(b, &offset, &i->method_count) &&
		rz_buf_read_le16_offset(b, &offset, &i->method_count_ide) &&
		rz_buf_read_le32_offset(b, &offset, &i->methods) &&
		rz_buf_read_le16_offset(b, &offset, &i->constants) &&
		rz_buf_read_le16_offset(b, &offset, &i->max_constants) &&
		rz_buf_read_le32_offset(b, &offset, &i->null2) &&
		rz_buf_read_le32_offset(b, &offset, &i->unknown) &&
		rz_buf_read_le32_offset(b, &offset, &i->constant_pool) &&
		in_section(pe, va, start, offset);
}

static bool read_proc_dsc_info(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_OUT Vb6ProcDscInfo *d) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	return start != UT64_MAX &&
		rz_buf_read_le32_offset(b, &offset, &d->object_info) &&
		rz_buf_read_le16_offset(b, &offset, &d->arg_size) &&
		rz_buf_read_le16_offset(b, &offset, &d->frame_size) &&
		rz_buf_read_le16_offset(b, &offset, &d->pcode_size) &&
		rz_buf_read_le16_offset(b, &offset, &d->total_size) &&
		rz_buf_read_le16_offset(b, &offset, &d->options) &&
		rz_buf_read_le16_offset(b, &offset, &d->line_table) &&
		rz_buf_read_le16_offset(b, &offset, &d->resume_fixups) &&
		rz_buf_read_le16_offset(b, &offset, &d->unknown) &&
		rz_buf_read_le16_array_offset(b, &offset, d->reserved, RZ_ARRAY_SIZE(d->reserved)) &&
		in_section(pe, va, start, offset);
}

/// \brief Read a table of \p count addresses that must stay inside one section.
static RZ_OWN ut32 *read_address_table(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut64 va, ut32 count) {
	ut64 offset = vb6_paddr(pe, va, (ut64)count * sizeof(ut32));
	ut32 *table = offset != UT64_MAX ? RZ_NEWS(ut32, count) : NULL;
	if (table && !rz_buf_read_le32_array_offset(b, &offset, table, count)) {
		RZ_FREE(table);
	}
	return table;
}

/** \brief Only use bounded, terminated identifiers as symbol names. */
static RZ_OWN char *vb6_name(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va) {
	ut64 offset = vb6_paddr(pe, va, 1);
	if (offset == UT64_MAX) {
		return NULL;
	}
	ut8 name[VB6_NAME_SIZE];
	st64 n = rz_buf_read_at(b, offset, name, sizeof(name));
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

/** \brief Bounded printable ASCII string for DLL and imported API names. */
static RZ_OWN char *vb6_ascii_name(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va) {
	ut64 offset = vb6_paddr(pe, va, 1);
	if (offset == UT64_MAX) {
		return NULL;
	}
	ut8 name[VB6_NAME_SIZE];
	st64 n = rz_buf_read_at(b, offset, name, sizeof(name));
	if (n < 1) {
		return NULL;
	}
	for (st64 i = 0; i < n; i++) {
		if (!name[i]) {
			return i > 0 && vb6_paddr(pe, va, i + 1) == offset
				? rz_str_ndup((const char *)name, i)
				: NULL;
		}
		if (name[i] <= 0x20 || name[i] >= 0x7f) {
			return NULL;
		}
	}
	return NULL;
}

typedef struct {
	ut32 base_data1; ///< Masked Data1 (data1 & ~3u) in VB6.OLB
	bool is_form;
	const char *const *events;
	size_t count;
} Vb6ControlDesc;

/// Common 12-byte tail of VB6.OLB intrinsic control IIDs/CLSIDs: -6699-11CF-B70C-00AA0060D393
static const ut8 vb6_olb_guid_tail[12] = {
	0x99, 0x66, 0xcf, 0x11, 0xb7, 0x0c, 0x00, 0xaa, 0x00, 0x60, 0xd3, 0x93
};

/// IClassModuleEvt IID in MSVBVM60.DLL: {FCFB3D21-A0FA-1068-A738-08002B3371B5}
static const ut8 vb6_class_evt_guid[16] = {
	0x21, 0x3d, 0xfb, 0xfc, 0xfa, 0xa0, 0x68, 0x10,
	0xa7, 0x38, 0x08, 0x00, 0x2b, 0x33, 0x71, 0xb5
};

static const char *const vb6_form_events[] = {
	"DragDrop", "DragOver", "LinkClose", "LinkError", "LinkExecute", "LinkOpen",
	"Load", "Resize", "Unload", "QueryUnload", "Activate", "Deactivate",
	"Click", "DblClick", "GotFocus", "KeyDown", "KeyPress", "KeyUp",
	"LostFocus", "MouseDown", "MouseMove", "MouseUp", "Paint", "Initialize",
	"Terminate", "OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag"
};
static const char *const vb6_textbox_events[] = {
	"Change", "DragDrop", "DragOver", "GotFocus", "KeyDown", "KeyPress",
	"KeyUp", "LinkClose", "LinkError", "LinkOpen", "LostFocus", "LinkNotify",
	"MouseDown", "MouseMove", "MouseUp", "Click", "DblClick", "OLEDragOver",
	"OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag", "OLESetData",
	"OLECompleteDrag", "Validate"
};
static const char *const vb6_label_events[] = {
	"Change", "Click", "DblClick", "DragDrop", "DragOver", "LinkClose",
	"LinkError", "LinkOpen", "MouseDown", "MouseMove", "MouseUp", "LinkNotify",
	"OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag"
};
static const char *const vb6_picturebox_events[] = {
	"Change", "Click", "DblClick", "DragDrop", "DragOver", "GotFocus",
	"KeyDown", "KeyPress", "KeyUp", "LinkClose", "LinkError", "LinkOpen",
	"LostFocus", "MouseDown", "MouseMove", "MouseUp", "Paint", "LinkNotify",
	"Resize", "OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag", "Validate"
};
static const char *const vb6_button_events[] = {
	"Click", "DragDrop", "DragOver", "GotFocus", "KeyDown", "KeyPress",
	"KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp", "OLEDragOver",
	"OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag", "OLESetData",
	"OLECompleteDrag", "Validate"
};
static const char *const vb6_option_events[] = {
	"Click", "DblClick", "DragDrop", "DragOver", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag", "Validate"
};
static const char *const vb6_combo_events[] = {
	"Change", "Click", "DblClick", "DragDrop", "DragOver", "DropDown",
	"GotFocus", "KeyDown", "KeyPress", "KeyUp", "LostFocus", "OLEDragOver",
	"OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag", "OLESetData",
	"OLECompleteDrag", "Scroll", "Validate"
};
static const char *const vb6_listbox_events[] = {
	"Click", "DblClick", "DragDrop", "DragOver", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag", "Scroll", "ItemCheck", "Validate"
};
static const char *const vb6_scroll_events[] = {
	"Change", "DragDrop", "DragOver", "GotFocus", "KeyDown", "KeyPress",
	"KeyUp", "LostFocus", "Scroll", "Validate"
};
static const char *const vb6_timer_events[] = { "Timer" };
static const char *const vb6_menu_events[] = { "Click" };
static const char *const vb6_class_events[] = { "Initialize", "Terminate" };
static const char *const vb6_frame_events[] = {
	"DragDrop", "DragOver", "MouseDown", "MouseMove", "MouseUp", "Click",
	"DblClick", "OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag"
};
static const char *const vb6_image_events[] = {
	"Click", "DblClick", "DragDrop", "DragOver", "MouseDown", "MouseMove",
	"MouseUp", "OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag"
};
static const char *const vb6_dirlist_events[] = {
	"Change", "Click", "DragDrop", "DragOver", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"OLEDragOver", "OLEDragDrop", "OLEGiveFeedback", "OLEStartDrag",
	"OLESetData", "OLECompleteDrag", "Scroll", "Validate"
};
static const char *const vb6_filelist_events[] = {
	"Click", "DblClick", "DragDrop", "DragOver", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"PathChange", "PatternChange", "OLEDragOver", "OLEDragDrop",
	"OLEGiveFeedback", "OLEStartDrag", "OLESetData", "OLECompleteDrag",
	"Scroll", "Validate"
};
static const char *const vb6_drivelist_events[] = {
	"Change", "DragDrop", "DragOver", "GotFocus", "KeyDown", "KeyPress",
	"KeyUp", "LostFocus", "OLEDragOver", "OLEDragDrop", "OLEGiveFeedback",
	"OLEStartDrag", "OLESetData", "OLECompleteDrag", "Scroll", "Validate"
};
static const char *const vb6_data_events[] = {
	"Error", "Reposition", "Validate", "DragDrop", "DragOver", "MouseDown",
	"MouseMove", "MouseUp", "Resize", "OLEDragOver", "OLEDragDrop",
	"OLEGiveFeedback", "OLEStartDrag", "OLESetData", "OLECompleteDrag"
};
static const char *const vb6_ole_events[] = {
	"Click", "DblClick", "DragDrop", "DragOver", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"Resize", "Updated", "ObjectMove", "Validate"
};
static const char *const vb6_userctrl_events[] = {
	"DragDrop", "DragOver", NULL, NULL, NULL, NULL, NULL, "Resize",
	NULL, NULL, NULL, NULL, "Click", "DblClick", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"Paint", "Initialize", "Terminate", "OLEDragOver", "OLEDragDrop",
	"OLEGiveFeedback", "OLEStartDrag", "OLESetData", "OLECompleteDrag",
	"WriteProperties", "ReadProperties", "InitProperties", "AsyncReadComplete",
	"EnterFocus", "ExitFocus", "Show", "Hide", "AmbientChanged",
	"AccessKeyPress", "AsyncReadProgress", "GetDataMember", "HitTest"
};
static const char *const vb6_proppage_events[] = {
	"DragDrop", "DragOver", NULL, NULL, NULL, NULL, NULL, NULL,
	NULL, NULL, NULL, NULL, "Click", "DblClick", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"Paint", "Initialize", "Terminate", "OLEDragOver", "OLEDragDrop",
	"OLEGiveFeedback", "OLEStartDrag", "OLESetData", "OLECompleteDrag",
	"ApplyChanges", "SelectionChanged", "EditProperty"
};
static const char *const vb6_userdoc_events[] = {
	"DragDrop", "DragOver", NULL, NULL, NULL, NULL, NULL, "Resize",
	NULL, NULL, NULL, NULL, "Click", "DblClick", "GotFocus", "KeyDown",
	"KeyPress", "KeyUp", "LostFocus", "MouseDown", "MouseMove", "MouseUp",
	"Paint", "Initialize", "Terminate", "OLEDragOver", "OLEDragDrop",
	"OLEGiveFeedback", "OLEStartDrag", "OLESetData", "OLECompleteDrag",
	"WriteProperties", "ReadProperties", "InitProperties", "AsyncReadComplete",
	"EnterFocus", "ExitFocus", "Show", "Hide", "Scroll",
	NULL, "AsyncReadProgress"
};

static const Vb6ControlDesc vb6_class_ctrl_desc = {
	0, false, vb6_class_events, RZ_ARRAY_SIZE(vb6_class_events)
};

static const Vb6ControlDesc vb6_olb_ctrl_descs[] = {
	{ 0x33ad4ed0, false, vb6_picturebox_events, RZ_ARRAY_SIZE(vb6_picturebox_events) },
	{ 0x33ad4ed8, false, vb6_label_events, RZ_ARRAY_SIZE(vb6_label_events) },
	{ 0x33ad4ee0, false, vb6_textbox_events, RZ_ARRAY_SIZE(vb6_textbox_events) },
	{ 0x33ad4ee8, false, vb6_frame_events, RZ_ARRAY_SIZE(vb6_frame_events) },
	{ 0x33ad4ef0, false, vb6_button_events, RZ_ARRAY_SIZE(vb6_button_events) - 1 },
	{ 0x33ad4ef8, false, vb6_button_events, RZ_ARRAY_SIZE(vb6_button_events) },
	{ 0x33ad4f00, false, vb6_option_events, RZ_ARRAY_SIZE(vb6_option_events) },
	{ 0x33ad4f08, false, vb6_combo_events, RZ_ARRAY_SIZE(vb6_combo_events) },
	{ 0x33ad4f10, false, vb6_listbox_events, RZ_ARRAY_SIZE(vb6_listbox_events) },
	{ 0x33ad4f18, false, vb6_scroll_events, RZ_ARRAY_SIZE(vb6_scroll_events) },
	{ 0x33ad4f20, false, vb6_scroll_events, RZ_ARRAY_SIZE(vb6_scroll_events) },
	{ 0x33ad4f28, false, vb6_timer_events, RZ_ARRAY_SIZE(vb6_timer_events) },
	{ 0x33ad4f38, true, vb6_form_events, RZ_ARRAY_SIZE(vb6_form_events) },
	{ 0x33ad4f50, false, vb6_drivelist_events, RZ_ARRAY_SIZE(vb6_drivelist_events) },
	{ 0x33ad4f58, false, vb6_dirlist_events, RZ_ARRAY_SIZE(vb6_dirlist_events) },
	{ 0x33ad4f60, false, vb6_filelist_events, RZ_ARRAY_SIZE(vb6_filelist_events) },
	{ 0x33ad4f68, false, vb6_menu_events, RZ_ARRAY_SIZE(vb6_menu_events) },
	{ 0x33ad4f70, true, vb6_form_events, RZ_ARRAY_SIZE(vb6_form_events) },
	{ 0x33ad4f90, false, vb6_image_events, RZ_ARRAY_SIZE(vb6_image_events) },
	{ 0x33ad4ff8, false, vb6_data_events, RZ_ARRAY_SIZE(vb6_data_events) },
	{ 0x33ad5000, false, vb6_ole_events, RZ_ARRAY_SIZE(vb6_ole_events) },
	{ 0x33ad5010, false, vb6_userctrl_events, RZ_ARRAY_SIZE(vb6_userctrl_events) },
	{ 0x33ad5018, false, vb6_proppage_events, RZ_ARRAY_SIZE(vb6_proppage_events) },
	{ 0x33ad5020, false, vb6_userdoc_events, RZ_ARRAY_SIZE(vb6_userdoc_events) },
};

static const Vb6ControlDesc *vb6_control_desc_from_guid(RZ_NONNULL const ut8 guid[VB6_UUID_SIZE]) {
	if (!memcmp(guid, vb6_class_evt_guid, sizeof(vb6_class_evt_guid))) {
		return &vb6_class_ctrl_desc;
	}
	if (memcmp(guid + 4, vb6_olb_guid_tail, sizeof(vb6_olb_guid_tail))) {
		return NULL;
	}
	// VB6.OLB assigns coclass (base+0), events IID (base+2), and control-array IID (base+3).
	ut32 base = rz_read_le32(guid) & ~3u;
	size_t lo = 0;
	size_t hi = RZ_ARRAY_SIZE(vb6_olb_ctrl_descs);
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		ut32 cur = vb6_olb_ctrl_descs[mid].base_data1;
		if (cur == base) {
			return &vb6_olb_ctrl_descs[mid];
		}
		if (cur < base) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return NULL;
}

static const char *vb6_event_name(RZ_NULLABLE const Vb6ControlDesc *desc, ut16 slot) {
	return desc && slot < desc->count ? desc->events[slot] : NULL;
}

/// `push <VBHeader>; call ThunRTMain`
static bool exe_entry_stub(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut64 va, RZ_NONNULL RZ_OUT ut32 *header) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	ut8 push, call;
	ut32 rel;
	return start != UT64_MAX &&
		rz_buf_read8_offset(b, &offset, &push) && push == VB6_X86_PUSH_IMM32 &&
		rz_buf_read_le32_offset(b, &offset, header) &&
		rz_buf_read8_offset(b, &offset, &call) && call == VB6_X86_CALL_REL32 &&
		rz_buf_read_le32_offset(b, &offset, &rel) &&
		in_section(pe, va, start, offset);
}

/// DllCanUnloadNow and COM exports: `pop eax; push <VBHeader>; [push imm32]{0..3}; push eax; jmp <runtime>`
static bool export_stub(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut64 va, RZ_NONNULL RZ_OUT ut32 *header) {
	ut64 start = vb6_paddr(pe, va, 1);
	ut64 offset = start;
	ut8 op = 0;
	if (start == UT64_MAX ||
		!rz_buf_read8_offset(b, &offset, &op) || op != VB6_X86_POP_EAX ||
		!rz_buf_read8_offset(b, &offset, &op) || op != VB6_X86_PUSH_IMM32 ||
		!rz_buf_read_le32_offset(b, &offset, header)) {
		return false;
	}
	for (ut32 extra = 0; extra <= VB6_EXPORT_MAX_EXTRA_PUSH; extra++) {
		if (!rz_buf_read8_offset(b, &offset, &op)) {
			return false;
		}
		if (op == VB6_X86_PUSH_EAX) {
			ut8 jmp = 0;
			return rz_buf_read8_offset(b, &offset, &jmp) && jmp == VB6_X86_JMP_REL32 &&
				in_section(pe, va, start, offset);
		}
		ut32 imm = 0;
		if (extra == VB6_EXPORT_MAX_EXTRA_PUSH || op != VB6_X86_PUSH_IMM32 ||
			!rz_buf_read_le32_offset(b, &offset, &imm)) {
			return false;
		}
	}
	return false;
}

/** \brief DLLs and OCXs pass the VBHeader through their COM export stubs. */
static ut32 dll_header(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_OUT Vb6Header *h) {
	const PE_(image_export_directory) *exports = pe->export_directory;
	if (!exports || !exports->NumberOfFunctions || exports->NumberOfFunctions > UT16_MAX) {
		return 0;
	}
	ut64 base = pe->optional_header->ImageBase;
	ut32 *functions = read_address_table(pe, b, base + exports->AddressOfFunctions, exports->NumberOfFunctions);
	ut32 header = 0;
	for (ut32 i = 0; functions && i < exports->NumberOfFunctions; i++) {
		// An unrelated export can start with the same instructions.
		if (export_stub(pe, b, base + functions[i], &header) && read_header(pe, b, header, h)) {
			break;
		}
		header = 0;
	}
	free(functions);
	return header;
}

static bool match_runtime_dll(RZ_NONNULL const char *lib, RZ_NONNULL RZ_INOUT bool *has_vb5) {
	if (!rz_str_casecmp(lib, VB6_RUNTIME_DLL)) {
		return true;
	}
	if (!rz_str_casecmp(lib, VB5_RUNTIME_DLL)) {
		*has_vb5 = true;
	}
	return false;
}

static bool imports_runtime(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NULLABLE RZ_OUT bool *is_vb5) {
	bool has_vb5 = false;
	const RzPVector *libs = PE_(bin_pe_get_libs)(pe);
	if (libs && !rz_pvector_empty(libs)) {
		void **it;
		rz_pvector_foreach (libs, it) {
			if (match_runtime_dll((const char *)*it, &has_vb5)) {
				if (is_vb5) {
					*is_vb5 = false;
				}
				return true;
			}
		}
		if (has_vb5) {
			if (is_vb5) {
				*is_vb5 = true;
			}
			return true;
		}
		return false;
	}
	// Fallback when PE import parsing failed (e.g. an oversized section VirtualSize overlapping .idata).
	ut32 imp_rva = pe->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	if (!imp_rva) {
		return false;
	}
	ut64 base = pe->optional_header->ImageBase;
	for (ut32 i = 0; i < VB6_MAX_IMPORT_DESCS; i++) {
		ut64 desc_va = base + (ut64)imp_rva + (ut64)i * 20;
		ut8 raw[20];
		if (!vb6_read(pe, b, desc_va, raw, sizeof(raw))) {
			break;
		}
		ut32 ilt = rz_read_le32(raw);
		ut32 name_rva = rz_read_le32(raw + 12);
		ut32 iat = rz_read_le32(raw + 16);
		if (!ilt && !name_rva && !iat) {
			break;
		}
		if (!name_rva || base + name_rva > UT32_MAX) {
			continue;
		}
		char *dll = vb6_ascii_name(pe, b, (ut32)(base + name_rva));
		bool match_vb6 = dll && match_runtime_dll(dll, &has_vb5);
		free(dll);
		if (match_vb6) {
			if (is_vb5) {
				*is_vb5 = false;
			}
			return true;
		}
	}
	if (has_vb5) {
		if (is_vb5) {
			*is_vb5 = true;
		}
		return true;
	}
	return false;
}

/** \brief Check the runtime import before walking a DLL's export table. */
static bool read_project(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_OUT Vb6Project *vb, bool want_native) {
	bool is_vb5 = false;
	if (!imports_runtime(pe, b, &is_vb5)) {
		return false;
	}
	Vb6Header header;
	vb->header = PE_(bin_pe_is_dll)(pe) ? dll_header(pe, b, &header) : 0;
	if (!vb->header) {
		ut64 entry = (ut64)pe->optional_header->ImageBase + pe->optional_header->AddressOfEntryPoint;
		if (!exe_entry_stub(pe, b, entry, &vb->header) || !vb->header ||
			!read_header(pe, b, vb->header, &header)) {
			return false;
		}
	}
	Vb6ProjectInfo project;
	if (!read_project_info(pe, b, header.project_info, &project)) {
		return false;
	}
	// P-code projects have native_code == 0; native-compiled VB5/VB6 binaries have native_code != 0.
	if (want_native ? !project.native_code : project.native_code != 0) {
		return false;
	}
	vb->is_native = want_native;
	vb->is_vb5 = is_vb5;
	vb->build = header.runtime_build;
	vb->project = header.project_info;
	vb->table = project.object_table;
	if (project.code_start && project.code_start < project.code_end &&
		vb6_paddr(pe, project.code_start, 1) != UT64_MAX &&
		vb6_paddr(pe, project.code_end - 1, 1) != UT64_MAX) {
		vb->code_start = project.code_start;
		vb->code_end = project.code_end;
	}
	vb->gui_table = header.gui_table;
	vb->gui_form_count = header.form_count;
	if (want_native) {
		if (header.sub_main && vb6_paddr(pe, header.sub_main, 1) != UT64_MAX) {
			vb->main_desc = header.sub_main;
		}
	} else {
		ut8 thunk[VB6_THUNK_SIZE];
		if (header.sub_main && vb6_read(pe, b, header.sub_main, thunk, sizeof(thunk))) {
			vb->main_desc = vb6_thunk_descriptor(thunk);
		}
	}
	return true;
}

static void free_procedure(void *elem, void *user) {
	Vb6Procedure *proc = elem;
	free(proc->name);
}

static void free_external(void *elem, void *user) {
	Vb6ExternalApi *ext = elem;
	free(ext->dll);
	free(ext->name);
}

static int compare_procedure(const void *a, const void *b, void *user) {
	const Vb6Procedure *left = a;
	const Vb6Procedure *right = b;
	return RZ_NUM_CMP(left->vaddr, right->vaddr);
}

static int compare_external(const void *a, const void *b, void *user) {
	const Vb6ExternalApi *left = a;
	const Vb6ExternalApi *right = b;
	return RZ_NUM_CMP(left->vaddr, right->vaddr);
}

static RZ_OWN char *procedure_name(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL const char *object, RZ_NULLABLE const ut32 *names, ut32 index, bool is_main, RZ_NONNULL RZ_OUT bool *is_fallback) {
	*is_fallback = false;
	if (is_main) {
		return rz_str_newf("%s.Main", object);
	}
	// Private and Friend procedures have 0 or UT32_MAX instead of a name.
	char *name = names ? vb6_name(pe, b, names[index]) : NULL;
	if (name) {
		char *full = rz_str_newf("%s.%s", object, name);
		free(name);
		return full;
	}
	*is_fallback = true;
	return rz_str_newf("%s.proc_%u", object, index);
}

/// 20-byte VB6 (`mov eax, adj; cmp ax, 0xc033; mov edx, desc; push mce; ret`)
/// or 13-byte VB5 (`xor eax, eax; mov edx, desc; push mce; ret`) P-code thunk.
static ut32 parse_pcode_event_thunk(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk_va) {
	ut8 stub[VB6_PCODE_EVENT_THUNK_SIZE];
	bool has_full = vb6_read(pe, b, thunk_va, stub, sizeof(stub));
	if (has_full &&
		stub[0] == VB6_X86_MOV_EAX_IMM32 && stub[5] == 0x66 && stub[6] == 0x3d &&
		stub[7] == 0x33 && stub[8] == 0xc0 && stub[9] == VB6_X86_MOV_EDX_IMM32 &&
		stub[14] == VB6_X86_PUSH_IMM32 && stub[19] == VB6_X86_RET) {
		return rz_read_le32(stub + 10);
	}
	if ((has_full || vb6_read(pe, b, thunk_va, stub, VB6_PCODE_EVENT_THUNK_SHORT)) &&
		stub[0] == 0x33 && stub[1] == 0xc0 && stub[2] == VB6_X86_MOV_EDX_IMM32 &&
		stub[7] == VB6_X86_PUSH_IMM32 && stub[12] == VB6_X86_RET) {
		return rz_read_le32(stub + 3);
	}
	return 0;
}

/// Extract ProcDscInfo VA from a 20-byte/13-byte MethCallEngine or 12-byte ProcCallEngine thunk.
static ut32 parse_pcode_method_thunk(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk_va) {
	ut32 desc = parse_pcode_event_thunk(pe, b, thunk_va);
	if (desc) {
		return desc;
	}
	ut8 stub[VB6_THUNK_SIZE];
	return vb6_read(pe, b, thunk_va, stub, sizeof(stub)) ? vb6_thunk_descriptor(stub) : 0;
}

/**
 * \brief Check whether OptionalObjectInfo immediately follows ObjectInfo.
 *
 * ActiveX UserControls and COM classes can omit VB6_OBJECT_HAS_OPTIONAL (0x80)
 * in PublicObject.type while still placing constant_pool right past OptionalObjectInfo.
 */
static bool has_optional_object_info(RZ_NONNULL const Vb6PublicObject *object, RZ_NONNULL const Vb6ObjectInfo *info) {
	if (object->object_info > UT32_MAX - (VB6_OBJECT_INFO_SIZE + VB6_OPT_OBJECT_INFO_SIZE)) {
		return false;
	}
	return (object->type & VB6_OBJECT_HAS_OPTIONAL) ||
		info->constant_pool == object->object_info + VB6_OBJECT_INFO_SIZE + VB6_OPT_OBJECT_INFO_SIZE;
}

/**
 * \brief Walk OptionalObjectInfo -> ControlInfo -> EventTable to name form/control event handlers.
 */
static void read_object_controls(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL const Vb6PublicObject *object, RZ_NONNULL const Vb6ObjectInfo *info, RZ_NONNULL const char *obj_name, size_t proc_start, size_t proc_end, RZ_NONNULL RZ_INOUT ut64 *ctrl_budget, RZ_NONNULL RZ_INOUT ut32 *form_init_desc) {
	if (!has_optional_object_info(object, info)) {
		return;
	}
	ut32 opt_va = object->object_info + VB6_OBJECT_INFO_SIZE;
	ut64 opt_off = vb6_paddr(pe, opt_va, VB6_OPT_OBJECT_INFO_SIZE);
	if (opt_off == UT64_MAX) {
		return;
	}
	ut32 ctrl_count = 0;
	ut32 ctrls_va = 0;
	ut64 off = opt_off + VB6_OPT_CTRL_COUNT_OFFSET;
	if (!rz_buf_read_le32_offset(b, &off, &ctrl_count) ||
		!rz_buf_read_le32_offset(b, &off, &ctrls_va) ||
		!ctrl_count || !ctrls_va || ctrl_count > *ctrl_budget) {
		return;
	}
	ut64 ctrls_size = (ut64)ctrl_count * VB6_CONTROL_INFO_SIZE;
	ut64 ctrls_off = vb6_paddr(pe, ctrls_va, ctrls_size);
	if (ctrls_off == UT64_MAX) {
		return;
	}
	*ctrl_budget -= ctrl_count;
	HtUP *proc_by_desc = NULL;
	if (proc_start < proc_end) {
		proc_by_desc = ht_up_new_size((ut32)(proc_end - proc_start), NULL, NULL);
		for (size_t pi = proc_start; proc_by_desc && pi < proc_end; pi++) {
			const Vb6Procedure *proc = rz_vector_index_ptr(&vb->procedures, pi);
			ht_up_insert(proc_by_desc, (ut64)proc->vaddr + proc->size, (void *)(uintptr_t)(pi + 1));
		}
	}
	for (ut32 c = 0; c < ctrl_count; c++) {
		ut32 ctrl_va = ctrls_va + c * VB6_CONTROL_INFO_SIZE;
		ut64 coff = ctrls_off + (ut64)c * VB6_CONTROL_INFO_SIZE;
		ut8 raw_ctrl[VB6_CONTROL_INFO_SIZE];
		if (!rz_buf_read_offset(b, &coff, raw_ctrl, sizeof(raw_ctrl))) {
			break;
		}
		ut16 ev_count = rz_read_le16(raw_ctrl + 2);
		ut32 guid_va = rz_read_le32(raw_ctrl + 8);
		ut32 ev_tbl_va = rz_read_le32(raw_ctrl + 24);
		ut32 name_va = rz_read_le32(raw_ctrl + 32);
		vb->control_count++;
		if (!ev_count || ev_count > VB6_MAX_CONTROL_EVENTS || !ev_tbl_va || !proc_by_desc) {
			continue;
		}
		ut64 tbl_size = VB6_EVENT_TABLE_HEADER_SIZE + (ut64)ev_count * sizeof(ut32);
		ut64 ev_off = vb6_paddr(pe, ev_tbl_va, tbl_size);
		if (ev_off == UT64_MAX) {
			continue;
		}
		ut8 ev_hdr[12];
		ut64 hoff = ev_off;
		if (!rz_buf_read_offset(b, &hoff, ev_hdr, sizeof(ev_hdr)) ||
			rz_read_le32(ev_hdr + 4) != ctrl_va ||
			rz_read_le32(ev_hdr + 8) != object->object_info) {
			continue;
		}
		ut32 slots[VB6_MAX_CONTROL_EVENTS];
		ut64 slots_off = ev_off + VB6_EVENT_TABLE_HEADER_SIZE;
		if (!rz_buf_read_le32_array_offset(b, &slots_off, slots, ev_count)) {
			continue;
		}
		ut8 guid[VB6_UUID_SIZE];
		const Vb6ControlDesc *desc = guid_va && vb6_read(pe, b, guid_va, guid, sizeof(guid))
			? vb6_control_desc_from_guid(guid)
			: NULL;
		char *ctrl_name = vb6_name(pe, b, name_va);
		for (ut16 slot = 0; slot < ev_count; slot++) {
			ut32 thunk_va = slots[slot];
			if (!thunk_va) {
				continue;
			}
			ut32 proc_dsc = parse_pcode_event_thunk(pe, b, thunk_va);
			if (!proc_dsc) {
				continue;
			}
			bool found = false;
			uintptr_t idx1 = (uintptr_t)ht_up_find(proc_by_desc, proc_dsc, &found);
			if (!found || !idx1) {
				continue;
			}
			Vb6Procedure *proc = rz_vector_index_ptr(&vb->procedures, idx1 - 1);
			if (desc && desc->is_form) {
				if (slot == VB6_FORM_EVENT_LOAD && !vb->form_load_desc) {
					vb->form_load_desc = proc_dsc;
				} else if (slot == VB6_FORM_EVENT_INITIALIZE && !*form_init_desc) {
					*form_init_desc = proc_dsc;
				}
			}
			if (proc->is_fallback) {
				const char *cname = ctrl_name ? ctrl_name : "Control";
				const char *ename = vb6_event_name(desc, slot);
				char *renamed = ename
					? rz_str_newf("%s.%s_%s", obj_name, cname, ename)
					: rz_str_newf("%s.%s_Event%u", obj_name, cname, slot);
				if (renamed) {
					free(proc->name);
					proc->name = renamed;
					proc->is_fallback = false;
					vb->event_count++;
				}
			}
		}
		free(ctrl_name);
	}
	ht_up_free(proc_by_desc);
}

/** \brief Parse a DllFunctionCall descriptor (CallApiStub) at \p desc_va. */
static bool parse_call_api_stub(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 desc_va, RZ_NONNULL RZ_OUT Vb6ExternalApi *out) {
	ut64 start = vb6_paddr(pe, desc_va, VB6_CALLAPI_MIN_SIZE);
	if (start == UT64_MAX) {
		return false;
	}
	ut64 off = start;
	ut32 dll_va = 0, func_va = 0;
	if (!rz_buf_read_le32_offset(b, &off, &dll_va) ||
		!rz_buf_read_le32_offset(b, &off, &func_va)) {
		return false;
	}
	ut16 ordinal = 0, flags = 0;
	bool has_flags = vb6_paddr(pe, desc_va, 12) == start &&
		rz_buf_read_le16_offset(b, &off, &ordinal) &&
		rz_buf_read_le16_offset(b, &off, &flags);
	char *dll = vb6_ascii_name(pe, b, dll_va);
	if (!dll) {
		return false;
	}
	char *name = NULL;
	ut16 ord = 0;
	if (has_flags && (flags & VB6_CALLAPI_BY_ORDINAL)) {
		ord = ordinal;
		name = rz_str_newf("Ordinal_%u", ord);
	} else {
		name = vb6_ascii_name(pe, b, func_va);
	}
	if (!name) {
		free(dll);
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->paddr = UT64_MAX;
	out->desc_va = desc_va;
	out->ordinal = ord;
	out->dll = dll;
	out->name = name;
	return true;
}

/**
 * \brief Recognize a DllFunctionCall stub (cached 25B or uncached 12B) and extract CallApiStub VA.
 */
static ut32 parse_dllfunc_thunk(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk_va, RZ_NONNULL RZ_OUT ut8 *stub_size) {
	static const ut8 cached_mid[6] = { 0x0b, 0xc0, 0x74, 0x02, 0xff, 0xe0 };
	static const ut8 call_tail[4] = { 0xff, 0xd0, 0xff, 0xe0 };
	ut8 stub[VB6_DLLFUNC_THUNK_SIZE];
	bool has_full = vb6_read(pe, b, thunk_va, stub, sizeof(stub));
	if (has_full &&
		stub[0] == VB6_X86_MOV_EAX_MOFFS32 &&
		stub[11] == VB6_X86_PUSH_IMM32 &&
		stub[16] == VB6_X86_MOV_EAX_IMM32 &&
		!memcmp(stub + 5, cached_mid, sizeof(cached_mid)) &&
		!memcmp(stub + 21, call_tail, sizeof(call_tail))) {
		*stub_size = VB6_DLLFUNC_THUNK_SIZE;
		return rz_read_le32(stub + 12);
	}
	if ((has_full || vb6_read(pe, b, thunk_va, stub, VB6_DLLFUNC_UNCACHED_SIZE)) &&
		stub[0] == VB6_X86_PUSH_IMM32 &&
		stub[5] == VB6_X86_MOV_EAX_IMM32 &&
		!memcmp(stub + 10, call_tail, 2)) {
		*stub_size = VB6_DLLFUNC_UNCACHED_SIZE;
		return rz_read_le32(stub + 1);
	}
	return 0;
}

/// 6-byte indirect IAT jump stub: `jmp dword ptr [iat_va]` (`FF 25 <iat_va>`)
static ut32 parse_iat_jmp_thunk(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk_va) {
	ut8 stub[VB6_IAT_JMP_SIZE];
	if (!vb6_read(pe, b, thunk_va, stub, sizeof(stub)) || stub[0] != 0xff || stub[1] != 0x25) {
		return 0;
	}
	return rz_read_le32(stub + 2);
}

/** \brief Parse ProjectInfo +0x234 ExternalTable Declare entries into \p vb->externals. */
static void read_external_table(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL HtUP *by_desc) {
	if (vb->project > UT32_MAX - (VB6_PROJECT_EXTERNAL_OFFSET + 8)) {
		return;
	}
	ut64 ext_hdr_off = vb6_paddr(pe, vb->project + VB6_PROJECT_EXTERNAL_OFFSET, 8);
	ut32 ext_va = 0, ext_cnt = 0;
	if (ext_hdr_off == UT64_MAX ||
		!rz_buf_read_le32_offset(b, &ext_hdr_off, &ext_va) ||
		!rz_buf_read_le32_offset(b, &ext_hdr_off, &ext_cnt) ||
		!ext_va || !ext_cnt) {
		return;
	}
	ut32 max_ext = (ut32)RZ_MIN(pe->size / 8, UT16_MAX);
	ut64 tbl_off = ext_cnt <= max_ext ? vb6_paddr(pe, ext_va, (ut64)ext_cnt * 8) : UT64_MAX;
	for (ut32 i = 0; tbl_off != UT64_MAX && i < ext_cnt; i++) {
		ut32 etype = 0, entry_va = 0;
		if (!rz_buf_read_le32_offset(b, &tbl_off, &etype) ||
			!rz_buf_read_le32_offset(b, &tbl_off, &entry_va)) {
			break;
		}
		if (etype != VB6_EXT_TYPE_DECLARE || !entry_va || ht_up_find(by_desc, entry_va, NULL)) {
			continue;
		}
		Vb6ExternalApi ext;
		if (!parse_call_api_stub(pe, b, entry_va, &ext)) {
			continue;
		}
		size_t idx = rz_vector_len(&vb->externals);
		if (!rz_vector_push(&vb->externals, &ext)) {
			free_external(&ext, NULL);
			break;
		}
		ht_up_insert(by_desc, entry_va, (void *)(uintptr_t)(idx + 1));
		vb->declare_count++;
	}
}

static void bind_dllfunc_thunk(RZ_NONNULL Vb6Project *vb, RZ_NONNULL HtUP *by_desc, ut32 va, ut64 thunk_paddr, ut8 stub_size, ut32 desc_va, bool *matched_out) {
	bool found = false;
	uintptr_t slot = (uintptr_t)ht_up_find(by_desc, desc_va, &found);
	if (matched_out) {
		*matched_out = found && slot > 0;
	}
	if (!found || !slot) {
		return;
	}
	Vb6ExternalApi *existing = rz_vector_index_ptr(&vb->externals, slot - 1);
	if (!existing->vaddr) {
		existing->vaddr = va;
		existing->paddr = thunk_paddr;
		existing->stub_size = stub_size;
		return;
	}
	Vb6ExternalApi dup = {
		.vaddr = va,
		.paddr = thunk_paddr,
		.desc_va = desc_va,
		.ordinal = existing->ordinal,
		.stub_size = stub_size,
		.is_iat = false,
		.is_dup_import = true,
		.dll = rz_str_dup(existing->dll),
		.name = rz_str_dup(existing->name),
	};
	if (!dup.dll || !dup.name || !rz_vector_push(&vb->externals, &dup)) {
		free_external(&dup, NULL);
	}
}

/**
 * \brief Parse ProjectInfo.ExternalTable (Declare APIs) and constant-pool call thunks.
 */
static void read_externals(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb) {
	HtUP *by_desc = ht_up_new(NULL, NULL);
	HtUP *pe_iat = ht_up_new(NULL, NULL);
	RzSetU *pools = rz_set_u_new();
	RzSetU *seen_va = rz_set_u_new();
	if (!by_desc || !pe_iat || !pools || !seen_va) {
		goto cleanup;
	}
	read_external_table(pe, b, vb, by_desc);
	// 2. Index PE IAT slots so constant-pool `jmp [iat]` stubs resolve to msvbvm60.dll imports.
	const struct pe_import_t *imports = PE_(bin_pe_get_imports)(pe);
	for (size_t i = 0; imports && !imports[i].last; i++) {
		if (imports[i].vaddr && imports[i].vaddr <= UT32_MAX) {
			ht_up_insert(pe_iat, imports[i].vaddr, (void *)&imports[i]);
		}
	}
	// 3. Walk unique constant pools with the same bounded cell budget as vb6_pool_strings().
	ut64 cells = pe->size / sizeof(ut32);
	Vb6Procedure *proc;
	rz_vector_foreach (&vb->procedures, proc) {
		if (!proc->constants || rz_set_u_contains(pools, proc->pool)) {
			continue;
		}
		rz_set_u_add(pools, proc->pool);
		ut64 offset = proc->pool;
		for (ut32 i = 0; i < proc->constants && cells; i++, cells--) {
			ut32 va = 0;
			if (!rz_buf_read_le32_offset(b, &offset, &va)) {
				break;
			}
			if (!va || rz_set_u_contains(seen_va, va)) {
				continue;
			}
			rz_set_u_add(seen_va, va);
			ut8 stub_size = 0;
			ut32 desc_va = parse_dllfunc_thunk(pe, b, va, &stub_size);
			if (desc_va) {
				ut64 thunk_paddr = vb6_paddr(pe, va, stub_size);
				bool matched = false;
				bind_dllfunc_thunk(vb, by_desc, va, thunk_paddr, stub_size, desc_va, &matched);
				if (matched) {
					continue;
				}
				Vb6ExternalApi ext;
				if (parse_call_api_stub(pe, b, desc_va, &ext)) {
					ext.vaddr = va;
					ext.paddr = thunk_paddr;
					ext.stub_size = stub_size;
					size_t idx = rz_vector_len(&vb->externals);
					if (rz_vector_push(&vb->externals, &ext)) {
						ht_up_insert(by_desc, desc_va, (void *)(uintptr_t)(idx + 1));
						vb->declare_count++;
					} else {
						free_external(&ext, NULL);
					}
				}
				continue;
			}
			ut32 iat_va = parse_iat_jmp_thunk(pe, b, va);
			const struct pe_import_t *imp = iat_va ? ht_up_find(pe_iat, iat_va, NULL) : NULL;
			if (imp) {
				Vb6ExternalApi ext = {
					.vaddr = va,
					.paddr = vb6_paddr(pe, va, VB6_IAT_JMP_SIZE),
					.ordinal = (ut16)imp->ordinal,
					.stub_size = VB6_IAT_JMP_SIZE,
					.is_iat = true,
					.dll = rz_str_dup((const char *)imp->libname),
					.name = rz_str_dup((const char *)imp->name),
				};
				if (!ext.dll || !ext.name || !rz_vector_push(&vb->externals, &ext)) {
					free_external(&ext, NULL);
				}
			}
		}
	}
	rz_vector_sort(&vb->externals, compare_external, false, NULL);
cleanup:
	ht_up_free(by_desc);
	ht_up_free(pe_iat);
	rz_set_u_free(pools);
	rz_set_u_free(seen_va);
}

/**
 * \brief Locate 25-byte cached DllFunctionCall thunks in native VB6 executable sections.
 *
 * Only matches thunks whose pushed CallApiStub VA is already verified in ProjectInfo.ExternalTable.
 */
static void read_native_externals(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb) {
	static const ut8 cached_mid[6] = { 0x0b, 0xc0, 0x74, 0x02, 0xff, 0xe0 };
	static const ut8 call_tail[4] = { 0xff, 0xd0, 0xff, 0xe0 };
	HtUP *by_desc = ht_up_new(NULL, NULL);
	RzSetU *seen_va = rz_set_u_new();
	ut8 *chunk = NULL;
	if (!by_desc || !seen_va) {
		goto cleanup;
	}
	read_external_table(pe, b, vb, by_desc);
	if (!vb->declare_count) {
		goto cleanup;
	}
	chunk = malloc(VB6_NATIVE_SCAN_CHUNK);
	if (!chunk) {
		goto cleanup;
	}
	ut64 remaining_budget = VB6_NATIVE_SCAN_MAX;
	ut64 base = pe->optional_header->ImageBase;
	for (const struct pe_section_t *s = pe->sections; !s->last && remaining_budget; s++) {
		if ((!(s->perm & PE_IMAGE_SCN_MEM_EXECUTE) && !(s->flags & IMAGE_SCN_CNT_CODE)) || s->paddr >= pe->size) {
			continue;
		}
		ut64 span = RZ_MIN(RZ_MIN(s->vsize, s->size), pe->size - s->paddr);
		if (span < VB6_DLLFUNC_THUNK_SIZE) {
			continue;
		}
		ut64 to_scan = RZ_MIN(span, remaining_budget);
		remaining_budget -= to_scan;
		ut64 pos = 0;
		while (pos + VB6_DLLFUNC_THUNK_SIZE <= to_scan) {
			size_t want = (size_t)RZ_MIN((ut64)VB6_NATIVE_SCAN_CHUNK, to_scan - pos);
			st64 got = rz_buf_read_at(b, s->paddr + pos, chunk, want);
			if (got < VB6_DLLFUNC_THUNK_SIZE) {
				break;
			}
			size_t limit = (size_t)got - VB6_DLLFUNC_THUNK_SIZE;
			const ut8 *scan = chunk;
			const ut8 *scan_end = chunk + limit + 1;
			while (scan < scan_end) {
				const ut8 *hit = memchr(scan, VB6_X86_MOV_EAX_MOFFS32, (size_t)(scan_end - scan));
				if (!hit) {
					break;
				}
				size_t i = (size_t)(hit - chunk);
				if (chunk[i + 11] != VB6_X86_PUSH_IMM32 ||
					chunk[i + 16] != VB6_X86_MOV_EAX_IMM32 ||
					memcmp(chunk + i + 5, cached_mid, sizeof(cached_mid)) ||
					memcmp(chunk + i + 21, call_tail, sizeof(call_tail))) {
					scan = hit + 1;
					continue;
				}
				ut32 desc_va = rz_read_le32(chunk + i + 12);
				if (!ht_up_find(by_desc, desc_va, NULL)) {
					scan = hit + 1;
					continue;
				}
				ut64 va64 = base + s->vaddr + pos + i;
				if (va64 <= UT32_MAX && !rz_set_u_contains(seen_va, va64)) {
					rz_set_u_add(seen_va, va64);
					bind_dllfunc_thunk(vb, by_desc, (ut32)va64, s->paddr + pos + i, VB6_DLLFUNC_THUNK_SIZE, desc_va, NULL);
				}
				scan = hit + VB6_DLLFUNC_THUNK_SIZE;
			}
			if (pos + (ut64)got >= to_scan) {
				break;
			}
			pos += (ut64)got - (VB6_DLLFUNC_THUNK_SIZE - 1);
		}
	}
	rz_vector_sort(&vb->externals, compare_external, false, NULL);
cleanup:
	free(chunk);
	ht_up_free(by_desc);
	rz_set_u_free(seen_va);
}

/// 13-byte (`81 6C 24 04 <u32> E9 <rel32>`) or 10-byte (`83 6C 24 04 <u8> E9 <rel32>`) native event thunk.
static ut32 parse_native_event_thunk(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 thunk_va) {
	ut8 stub[VB6_NATIVE_EVENT_THUNK_LONG];
	ut32 target = 0;
	bool has_long = vb6_read(pe, b, thunk_va, stub, sizeof(stub));
	if (has_long &&
		stub[0] == 0x81 && stub[1] == 0x6c && stub[2] == 0x24 && stub[3] == 0x04 &&
		stub[8] == VB6_X86_JMP_REL32) {
		ut32 rel = rz_read_le32(stub + 9);
		target = thunk_va + VB6_NATIVE_EVENT_THUNK_LONG + rel;
	} else if ((has_long || vb6_read(pe, b, thunk_va, stub, VB6_NATIVE_EVENT_THUNK_SHORT)) &&
		stub[0] == 0x83 && stub[1] == 0x6c && stub[2] == 0x24 && stub[3] == 0x04 &&
		stub[5] == VB6_X86_JMP_REL32) {
		ut32 rel = rz_read_le32(stub + 6);
		target = thunk_va + VB6_NATIVE_EVENT_THUNK_SHORT + rel;
	}
	return target && vb6_paddr(pe, target, 1) != UT64_MAX ? target : 0;
}

static bool add_native_proc(RZ_NONNULL const PeObj *pe, RZ_NONNULL Vb6Project *vb, RZ_NONNULL RzSetU *seen_procs, ut32 vaddr, ut32 class_va, RZ_OWN RZ_NULLABLE char *name) {
	if (!name || !vaddr || rz_set_u_contains(seen_procs, vaddr)) {
		free(name);
		return false;
	}
	ut64 paddr = vb6_paddr(pe, vaddr, 1);
	if (paddr == UT64_MAX) {
		free(name);
		return false;
	}
	Vb6Procedure proc = {
		.vaddr = vaddr,
		.class_va = class_va,
		.paddr = paddr,
		.name = name,
	};
	if (!rz_vector_push(&vb->procedures, &proc)) {
		free(name);
		return false;
	}
	rz_set_u_add(seen_procs, vaddr);
	return true;
}

/**
 * \brief Map OptionalObjectInfo method-link slots to PublicObject.method_names VAs.
 *
 * When PrivateObjectDescriptor (+0x18 FuncTypeTable) is present, each non-NULL
 * MethodDescriptor's aligned vtable offset (+0x02 & ~3) maps directly to the
 * custom vtable slot `(voff - (0x1c + base_vtable_slots * 4)) / 4`.
 * Otherwise falls back to direct index order against PublicObject.method_names.
 */
static RZ_OWN ut32 *resolve_method_link_names(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL const Vb6PublicObject *object, RZ_NONNULL const Vb6ObjectInfo *info, ut16 link_cnt, ut16 base_vtable_slots) {
	if (!object->method_count || object->method_count > VB6_MAX_METHOD_LINKS || !object->method_names) {
		return NULL;
	}
	ut32 *mnames = read_address_table(pe, b, object->method_names, object->method_count);
	if (!mnames) {
		return NULL;
	}
	ut32 *slot_names = RZ_NEWS0(ut32, link_cnt);
	if (!slot_names) {
		free(mnames);
		return NULL;
	}
	bool mapped = false;
	ut8 priv_hdr[VB6_PRIV_OBJ_MIN_SIZE];
	if (info->private_object && info->private_object != UT32_MAX &&
		vb6_read(pe, b, info->private_object, priv_hdr, sizeof(priv_hdr)) &&
		rz_read_le32(priv_hdr + VB6_PRIV_OBJ_INFO_OFF) == object->object_info) {
		ut32 ftbl_va = rz_read_le32(priv_hdr + VB6_PRIV_OBJ_FUNC_TYPES_OFF);
		ut32 *ftbl = ftbl_va ? read_address_table(pe, b, ftbl_va, object->method_count) : NULL;
		if (ftbl) {
			ut32 base_off = VB6_COM_VTABLE_BASE + (ut32)base_vtable_slots * sizeof(ut32);
			for (ut32 m = 0; m < object->method_count; m++) {
				if (!ftbl[m] || !mnames[m]) {
					continue;
				}
				ut8 mdesc[4];
				if (!vb6_read(pe, b, ftbl[m], mdesc, sizeof(mdesc))) {
					continue;
				}
				ut32 voff = (ut32)rz_read_le16(mdesc + 2) & ~3u;
				if (voff < base_off || ((voff - base_off) % sizeof(ut32))) {
					continue;
				}
				ut32 slot = (voff - base_off) / sizeof(ut32);
				if (slot < link_cnt && !slot_names[slot]) {
					slot_names[slot] = mnames[m];
					mapped = true;
				}
			}
			free(ftbl);
		}
	}
	if (!mapped) {
		ut32 n = RZ_MIN((ut32)link_cnt, object->method_count);
		memcpy(slot_names, mnames, (size_t)n * sizeof(ut32));
	}
	free(mnames);
	return slot_names;
}

/** \brief Parse native VB6 form/control event handlers and method-link jumps. */
static void read_native_object_optional(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL const Vb6PublicObject *object, ut32 object_va, RZ_NONNULL const Vb6ObjectInfo *info, RZ_NONNULL const char *obj_name, RZ_NONNULL RzSetU *seen_procs, RZ_NONNULL RZ_INOUT ut64 *ctrl_budget, RZ_NONNULL RZ_INOUT ut32 *form_init_va) {
	if (!has_optional_object_info(object, info)) {
		return;
	}
	ut32 opt_va = object->object_info + VB6_OBJECT_INFO_SIZE;
	ut64 opt_off = vb6_paddr(pe, opt_va, VB6_OPT_OBJECT_INFO_SIZE);
	if (opt_off == UT64_MAX) {
		return;
	}
	ut32 class_va = (object->type & VB6_OBJECT_HAS_INTERFACE) ? object_va : 0;
	ut32 ctrl_count = 0, ctrls_va = 0;
	ut64 off = opt_off + VB6_OPT_CTRL_COUNT_OFFSET;
	if (rz_buf_read_le32_offset(b, &off, &ctrl_count) &&
		rz_buf_read_le32_offset(b, &off, &ctrls_va) &&
		ctrl_count && ctrls_va && ctrl_count <= *ctrl_budget) {
		ut64 ctrls_off = vb6_paddr(pe, ctrls_va, (ut64)ctrl_count * VB6_CONTROL_INFO_SIZE);
		if (ctrls_off != UT64_MAX) {
			*ctrl_budget -= ctrl_count;
			for (ut32 c = 0; c < ctrl_count; c++) {
				ut32 ctrl_va = ctrls_va + c * VB6_CONTROL_INFO_SIZE;
				ut64 coff = ctrls_off + (ut64)c * VB6_CONTROL_INFO_SIZE;
				ut8 raw_ctrl[VB6_CONTROL_INFO_SIZE];
				if (!rz_buf_read_offset(b, &coff, raw_ctrl, sizeof(raw_ctrl))) {
					break;
				}
				ut16 ev_count = rz_read_le16(raw_ctrl + 2);
				ut32 guid_va = rz_read_le32(raw_ctrl + 8);
				ut32 ev_tbl_va = rz_read_le32(raw_ctrl + 24);
				ut32 name_va = rz_read_le32(raw_ctrl + 32);
				vb->control_count++;
				if (!ev_count || ev_count > VB6_MAX_CONTROL_EVENTS || !ev_tbl_va) {
					continue;
				}
				ut64 ev_off = vb6_paddr(pe, ev_tbl_va, VB6_EVENT_TABLE_HEADER_SIZE + (ut64)ev_count * sizeof(ut32));
				if (ev_off == UT64_MAX) {
					continue;
				}
				ut8 ev_hdr[12];
				ut64 hoff = ev_off;
				if (!rz_buf_read_offset(b, &hoff, ev_hdr, sizeof(ev_hdr)) ||
					rz_read_le32(ev_hdr + 4) != ctrl_va ||
					rz_read_le32(ev_hdr + 8) != object->object_info) {
					continue;
				}
				ut32 slots[VB6_MAX_CONTROL_EVENTS];
				ut64 slots_off = ev_off + VB6_EVENT_TABLE_HEADER_SIZE;
				if (!rz_buf_read_le32_array_offset(b, &slots_off, slots, ev_count)) {
					continue;
				}
				ut8 guid[VB6_UUID_SIZE];
				const Vb6ControlDesc *desc = guid_va && vb6_read(pe, b, guid_va, guid, sizeof(guid))
					? vb6_control_desc_from_guid(guid)
					: NULL;
				char *ctrl_name = vb6_name(pe, b, name_va);
				for (ut16 slot = 0; slot < ev_count; slot++) {
					ut32 thunk_va = slots[slot];
					if (!thunk_va) {
						continue;
					}
					ut32 handler_va = parse_native_event_thunk(pe, b, thunk_va);
					if (!handler_va) {
						continue;
					}
					if (desc && desc->is_form) {
						if (slot == VB6_FORM_EVENT_LOAD && !vb->form_load_desc) {
							vb->form_load_desc = handler_va;
						} else if (slot == VB6_FORM_EVENT_INITIALIZE && !*form_init_va) {
							*form_init_va = handler_va;
						}
					}
					const char *cname = ctrl_name ? ctrl_name : "Control";
					const char *ename = vb6_event_name(desc, slot);
					char *full = ename
						? rz_str_newf("%s.%s_%s", obj_name, cname, ename)
						: rz_str_newf("%s.%s_Event%u", obj_name, cname, slot);
					if (add_native_proc(pe, vb, seen_procs, handler_va, class_va, full)) {
						vb->event_count++;
					}
				}
				free(ctrl_name);
			}
		}
	}
	// Walk OptionalObjectInfo method link table (+0x28 count, +0x2a base vtable slots, +0x30 VA) for native E9 rel32 stubs.
	ut16 link_cnt = 0;
	ut16 base_vtable_slots = 0;
	ut32 link_tbl_va = 0;
	off = opt_off + VB6_OPT_METHOD_LINK_COUNT_OFF;
	if (!rz_buf_read_le16_offset(b, &off, &link_cnt) || !link_cnt || link_cnt > VB6_MAX_METHOD_LINKS ||
		!rz_buf_read_le16_offset(b, &off, &base_vtable_slots)) {
		return;
	}
	off = opt_off + VB6_OPT_METHOD_LINK_TBL_OFF;
	if (!rz_buf_read_le32_offset(b, &off, &link_tbl_va) || !link_tbl_va) {
		return;
	}
	ut32 *links = read_address_table(pe, b, link_tbl_va, link_cnt);
	if (!links) {
		return;
	}
	ut32 *slot_names = resolve_method_link_names(pe, b, object, info, link_cnt, base_vtable_slots);
	for (ut16 k = 0; k < link_cnt; k++) {
		if (!links[k]) {
			continue;
		}
		ut8 jmp[VB6_NATIVE_JMP_SIZE];
		if (!vb6_read(pe, b, links[k], jmp, sizeof(jmp)) || jmp[0] != VB6_X86_JMP_REL32) {
			continue;
		}
		ut32 target = links[k] + VB6_NATIVE_JMP_SIZE + rz_read_le32(jmp + 1);
		char *mname = (slot_names && slot_names[k]) ? vb6_name(pe, b, slot_names[k]) : NULL;
		char *full = mname ? rz_str_newf("%s.%s", obj_name, mname) : rz_str_newf("%s.method_%u", obj_name, k);
		free(mname);
		add_native_proc(pe, vb, seen_procs, target, class_va, full);
	}
	free(slot_names);
	free(links);
}

static bool read_native_objects(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb) {
	Vb6ObjectTable table;
	if (!read_object_table(pe, b, vb->table, &table)) {
		return false;
	}
	vb->objects = table.total_objects;
	vb->name = vb6_name(pe, b, table.project_name);
	RzSetU *seen_procs = rz_set_u_new();
	if (!seen_procs) {
		return false;
	}
	if (vb->main_desc) {
		const char *prefix = vb->name ? vb->name : "VB6";
		add_native_proc(pe, vb, seen_procs, vb->main_desc, 0, rz_str_newf("%s.Main", prefix));
	}
	ut64 start = vb6_paddr(pe, table.object_array, 1);
	ut64 offset = start;
	ut64 ctrl_budget = RZ_MIN(pe->size / VB6_CONTROL_INFO_SIZE, VB6_MAX_CONTROLS);
	ut32 form_init_va = 0;
	ut32 valid_objects = 0;
	bool ok = true;
	for (ut32 i = 0; i < vb->objects; i++) {
		ut32 va = table.object_array + (offset - start);
		Vb6PublicObject object;
		Vb6ObjectInfo info;
		if (start == UT64_MAX || !read_public_object(b, &offset, &object) ||
			!in_section(pe, table.object_array, start, offset)) {
			ok = false;
			break;
		}
		if (!read_object_info(pe, b, object.object_info, &info) ||
			info.object_table != vb->table || info.public_object != va) {
			if (vb->is_vb5) {
				continue;
			}
			ok = false;
			break;
		}
		valid_objects++;
		char *name = vb6_name(pe, b, object.name);
		if (!name) {
			name = rz_str_newf("object_%u", i);
		}
		if (!name) {
			ok = false;
			break;
		}
		read_native_object_optional(pe, b, vb, &object, va, &info, name, seen_procs, &ctrl_budget, &form_init_va);
		free(name);
	}
	rz_set_u_free(seen_procs);
	if (!ok || (vb->objects && !valid_objects)) {
		return false;
	}
	if (!vb->form_load_desc) {
		vb->form_load_desc = form_init_va;
	}
	rz_vector_sort(&vb->procedures, compare_procedure, false, NULL);
	return true;
}

typedef struct {
	Vb6PublicObject object;
	Vb6ObjectInfo info;
	ut32 object_va;
	ut64 pool;
	ut32 proc_idx;
	char *name;
} Vb6UnmappedObject;

typedef struct {
	ut32 vaddr;
	ut32 desc_va;
	ut64 paddr;
	ut16 size;
	size_t obj_idx;
} Vb6ScannedProc;

static void free_unmapped_object(void *elem, void *user) {
	Vb6UnmappedObject *uo = elem;
	free(uo->name);
}

static int compare_scanned_proc(const void *a, const void *b, void *user) {
	const Vb6ScannedProc *left = a;
	const Vb6ScannedProc *right = b;
	int cmp = RZ_NUM_CMP(left->vaddr, right->vaddr);
	return cmp ? cmp : RZ_NUM_CMP(left->size, right->size);
}

/** \brief Append a validated P-code procedure descriptor, optionally deduplicating by descriptor VA. */
static bool add_pcode_proc(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL RzSetU *seen_desc, RZ_NONNULL const Vb6PublicObject *object, ut32 object_va, RZ_NONNULL const Vb6ObjectInfo *info, ut64 pool, RZ_NONNULL const char *obj_name, RZ_NULLABLE const ut32 *names, ut32 index, ut32 desc_va, bool dedup_seen, RZ_NULLABLE RZ_OUT bool *added_out) {
	if (added_out) {
		*added_out = false;
	}
	if (!desc_va || (dedup_seen && rz_set_u_contains(seen_desc, desc_va))) {
		return true;
	}
	Vb6ProcDscInfo desc;
	if (!read_proc_dsc_info(pe, b, desc_va, &desc) || desc.object_info != object->object_info ||
		!desc.pcode_size || desc.pcode_size > desc_va) {
		return true;
	}
	Vb6Procedure proc = { 0 };
	proc.vaddr = desc_va - desc.pcode_size;
	proc.size = desc.pcode_size;
	proc.paddr = vb6_paddr(pe, proc.vaddr, proc.size);
	if (proc.paddr == UT64_MAX) {
		return true;
	}
	// Only objects with a COM interface have methods. Standard modules
	// contribute free procedures to the symbol table.
	if (object->type & VB6_OBJECT_HAS_INTERFACE) {
		proc.class_va = object_va;
	}
	proc.constants = pool == UT64_MAX ? 0 : info->constants;
	proc.pool = pool;
	proc.name = procedure_name(pe, b, obj_name, names, index, desc_va == vb->main_desc, &proc.is_fallback);
	if (!proc.name || !rz_vector_push(&vb->procedures, &proc)) {
		free(proc.name);
		return false;
	}
	rz_set_u_add(seen_desc, desc_va);
	if (added_out) {
		*added_out = true;
	}
	return true;
}

/**
 * \brief Recover P-code procedures from OptionalObjectInfo.lpMethodLinkTable when ObjectInfo.methods is unmapped.
 */
static bool read_methods_from_links(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL RzSetU *seen_desc, RZ_NONNULL const Vb6PublicObject *object, ut32 object_va, RZ_NONNULL const Vb6ObjectInfo *info, ut64 pool, RZ_NONNULL const char *obj_name, RZ_NONNULL RZ_OUT ut32 *added_count) {
	*added_count = 0;
	if (!has_optional_object_info(object, info)) {
		return true;
	}
	ut32 opt_va = object->object_info + VB6_OBJECT_INFO_SIZE;
	ut64 opt_off = vb6_paddr(pe, opt_va, VB6_OPT_OBJECT_INFO_SIZE);
	if (opt_off == UT64_MAX) {
		return true;
	}
	ut16 link_cnt = 0;
	ut16 base_vtable_slots = 0;
	ut32 link_tbl_va = 0;
	ut64 off = opt_off + VB6_OPT_METHOD_LINK_COUNT_OFF;
	if (!rz_buf_read_le16_offset(b, &off, &link_cnt) || !link_cnt || link_cnt > VB6_MAX_METHOD_LINKS ||
		!rz_buf_read_le16_offset(b, &off, &base_vtable_slots)) {
		return true;
	}
	off = opt_off + VB6_OPT_METHOD_LINK_TBL_OFF;
	if (!rz_buf_read_le32_offset(b, &off, &link_tbl_va) || !link_tbl_va) {
		return true;
	}
	ut32 *links = read_address_table(pe, b, link_tbl_va, link_cnt);
	if (!links) {
		return true;
	}
	ut32 *slot_names = resolve_method_link_names(pe, b, object, info, link_cnt, base_vtable_slots);
	bool ok = true;
	for (ut16 k = 0; k < link_cnt; k++) {
		if (!links[k]) {
			continue;
		}
		ut32 desc_va = parse_pcode_method_thunk(pe, b, links[k]);
		if (!desc_va) {
			continue;
		}
		bool added = false;
		if (!add_pcode_proc(pe, b, vb, seen_desc, object, object_va, info, pool, obj_name, slot_names, k, desc_va, true, &added)) {
			ok = false;
			break;
		}
		if (added) {
			(*added_count)++;
		}
	}
	free(slot_names);
	free(links);
	return ok;
}

static bool overlaps_existing_proc(RZ_NONNULL const RzVector /*<Vb6Procedure>*/ *procs, ut32 vaddr, ut16 size) {
	if (rz_vector_empty(procs)) {
		return false;
	}
	size_t idx = 0;
	rz_vector_upper_bound(procs, (ut64)vaddr, idx, vb6_compare_address);
	if (idx > 0) {
		const Vb6Procedure *prev = rz_vector_index_ptr(procs, idx - 1);
		if ((ut64)prev->vaddr + prev->size > vaddr) {
			return true;
		}
	}
	if (idx < rz_vector_len(procs)) {
		const Vb6Procedure *next = rz_vector_index_ptr(procs, idx);
		if ((ut64)vaddr + size > next->vaddr) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Bounded single-pass recovery of 4-byte-aligned ProcDscInfo records for VB5 objects with stale unmapped ObjectInfo.methods.
 */
static bool scan_unmapped_pcode_procs(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL RzSetU *seen_desc, RZ_NONNULL RzVector /*<Vb6UnmappedObject>*/ *unmapped_objs, RZ_NONNULL HtUP *unmapped_by_oi) {
	ut8 *chunk = malloc(VB6_NATIVE_SCAN_CHUNK);
	if (!chunk) {
		return false;
	}
	RzVector candidates;
	rz_vector_init(&candidates, sizeof(Vb6ScannedProc), NULL, NULL);
	ut64 remaining_budget = VB6_NATIVE_SCAN_MAX;
	ut64 base = pe->optional_header->ImageBase;
	for (const struct pe_section_t *s = pe->sections; !s->last && remaining_budget && rz_vector_len(&candidates) < VB6_MAX_SCANNED_PROCS; s++) {
		if ((!(s->perm & PE_IMAGE_SCN_MEM_EXECUTE) && !(s->flags & IMAGE_SCN_CNT_CODE)) || s->paddr >= pe->size) {
			continue;
		}
		ut64 span = RZ_MIN(RZ_MIN(s->vsize, s->size), pe->size - s->paddr);
		if (span < VB6_PROC_DSC_INFO_SIZE) {
			continue;
		}
		ut64 to_scan = RZ_MIN(span, remaining_budget);
		remaining_budget -= to_scan;
		ut64 pos = 0;
		while (pos + VB6_PROC_DSC_INFO_SIZE <= to_scan && rz_vector_len(&candidates) < VB6_MAX_SCANNED_PROCS) {
			size_t want = (size_t)RZ_MIN((ut64)VB6_NATIVE_SCAN_CHUNK, to_scan - pos);
			st64 got = rz_buf_read_at(b, s->paddr + pos, chunk, want);
			if (got < VB6_PROC_DSC_INFO_SIZE) {
				break;
			}
			size_t limit = (size_t)got - VB6_PROC_DSC_INFO_SIZE;
			ut64 chunk_va = base + s->vaddr + pos;
			size_t start_i = (size_t)((4 - (chunk_va & 3)) & 3);
			for (size_t i = start_i; i <= limit && rz_vector_len(&candidates) < VB6_MAX_SCANNED_PROCS; i += 4) {
				ut32 oi = rz_read_le32(chunk + i);
				uintptr_t slot = (uintptr_t)ht_up_find(unmapped_by_oi, oi, NULL);
				if (!slot) {
					continue;
				}
				ut64 desc_va64 = chunk_va + i;
				if (desc_va64 > UT32_MAX || rz_set_u_contains(seen_desc, desc_va64)) {
					continue;
				}
				ut16 arg_size = rz_read_le16(chunk + i + 4);
				ut16 pcode_size = rz_read_le16(chunk + i + 8);
				ut16 total_size = rz_read_le16(chunk + i + 10);
				if (!pcode_size || pcode_size > desc_va64 ||
					total_size < VB6_PROC_DSC_INFO_SIZE || arg_size > VB6_MAX_PROC_ARG_SIZE) {
					continue;
				}
				ut32 vaddr = (ut32)desc_va64 - pcode_size;
				ut64 paddr = vb6_paddr(pe, vaddr, pcode_size);
				if (paddr == UT64_MAX) {
					continue;
				}
				Vb6ScannedProc cand = {
					.vaddr = vaddr,
					.desc_va = (ut32)desc_va64,
					.paddr = paddr,
					.size = pcode_size,
					.obj_idx = slot - 1,
				};
				if (!rz_vector_push(&candidates, &cand)) {
					break;
				}
			}
			if (pos + (ut64)got >= to_scan) {
				break;
			}
			ut64 advance = ((ut64)got - VB6_PROC_DSC_INFO_SIZE) & ~3ULL;
			if (!advance) {
				break;
			}
			pos += advance;
		}
	}
	free(chunk);

	// Sort existing procedures and candidates so overlapping/corrupt descriptors are cleanly skipped.
	rz_vector_sort(&vb->procedures, compare_procedure, false, NULL);
	rz_vector_sort(&candidates, compare_scanned_proc, false, NULL);
	size_t existing_len = rz_vector_len(&vb->procedures);
	RzVector existing_view;
	rz_vector_init(&existing_view, sizeof(Vb6Procedure), NULL, NULL);
	bool ok = true;
	if (existing_len) {
		if (!rz_vector_reserve(&existing_view, existing_len)) {
			ok = false;
		} else {
			for (size_t i = 0; i < existing_len; i++) {
				rz_vector_push(&existing_view, rz_vector_index_ptr(&vb->procedures, i));
			}
		}
	}
	ut64 last_end = 0;
	const Vb6ScannedProc *cand;
	rz_vector_foreach (&candidates, cand) {
		if (!ok) {
			break;
		}
		if (cand->vaddr < last_end || rz_set_u_contains(seen_desc, cand->desc_va) ||
			overlaps_existing_proc(&existing_view, cand->vaddr, cand->size)) {
			continue;
		}
		Vb6UnmappedObject *uo = rz_vector_index_ptr(unmapped_objs, cand->obj_idx);
		Vb6Procedure proc = { 0 };
		proc.vaddr = cand->vaddr;
		proc.size = cand->size;
		proc.paddr = cand->paddr;
		if (uo->object.type & VB6_OBJECT_HAS_INTERFACE) {
			proc.class_va = uo->object_va;
		}
		proc.constants = uo->pool == UT64_MAX ? 0 : uo->info.constants;
		proc.pool = uo->pool;
		proc.name = procedure_name(pe, b, uo->name, NULL, uo->proc_idx++, cand->desc_va == vb->main_desc, &proc.is_fallback);
		if (!proc.name || !rz_vector_push(&vb->procedures, &proc)) {
			free(proc.name);
			ok = false;
			break;
		}
		rz_set_u_add(seen_desc, cand->desc_va);
		last_end = (ut64)cand->vaddr + cand->size;
	}
	rz_vector_fini(&existing_view);
	rz_vector_fini(&candidates);
	return ok;
}

/**
 * \brief A method table points just past each byte stream, at its ProcDscInfo.
 *
 * Module tables can have holes for Declare statements. Require a matching
 * ObjectInfo back-pointer before interpreting a slot as a code descriptor.
 */
static bool read_methods(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, RZ_NONNULL RzSetU *seen_desc, RZ_NONNULL const Vb6PublicObject *object, ut32 object_va, RZ_NONNULL const Vb6ObjectInfo *info, ut64 pool, RZ_NONNULL const char *name, RZ_NONNULL RZ_OUT bool *methods_mapped) {
	ut32 count = info->method_count;
	ut32 *methods = read_address_table(pe, b, info->methods, count);
	if (!methods) {
		*methods_mapped = false;
		return false;
	}
	*methods_mapped = true;
	// Both counts are the same in compiled projects, but each bounds its own table.
	ut32 named = RZ_MIN(count, object->method_count);
	ut32 *names = named ? read_address_table(pe, b, object->method_names, named) : NULL;
	bool ok = true;
	for (ut32 i = 0; i < count; i++) {
		if (!add_pcode_proc(pe, b, vb, seen_desc, object, object_va, info, pool, name, i < named ? names : NULL, i, methods[i], false, NULL)) {
			ok = false;
			break;
		}
	}
	free(names);
	free(methods);
	return ok;
}

static bool read_objects(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb, bool full) {
	Vb6ObjectTable table;
	if (!read_object_table(pe, b, vb->table, &table)) {
		return false;
	}
	vb->objects = table.total_objects;
	vb->name = vb6_name(pe, b, table.project_name);
	RzSetU *seen_desc = rz_set_u_new();
	HtUP *unmapped_by_oi = ht_up_new(NULL, NULL);
	if (!seen_desc || !unmapped_by_oi) {
		rz_set_u_free(seen_desc);
		ht_up_free(unmapped_by_oi);
		return false;
	}
	RzVector unmapped_objs;
	rz_vector_init(&unmapped_objs, sizeof(Vb6UnmappedObject), free_unmapped_object, NULL);
	ut64 start = vb6_paddr(pe, table.object_array, 1);
	ut64 offset = start;
	// Bound total work even if many objects reference the same method array.
	ut64 budget = RZ_MIN(pe->size / sizeof(ut32), UT16_MAX);
	ut64 ctrl_budget = RZ_MIN(pe->size / VB6_CONTROL_INFO_SIZE, VB6_MAX_CONTROLS);
	ut32 form_init_desc = 0;
	ut32 valid_objects = 0;
	bool ok = true;
	for (ut32 i = 0; i < vb->objects; i++) {
		ut32 va = table.object_array + (offset - start);
		Vb6PublicObject object;
		Vb6ObjectInfo info;
		if (start == UT64_MAX || !read_public_object(b, &offset, &object) ||
			!in_section(pe, table.object_array, start, offset)) {
			ok = false;
			break;
		}
		if (!read_object_info(pe, b, object.object_info, &info) ||
			info.object_table != vb->table || info.public_object != va) {
			if (vb->is_vb5) {
				continue;
			}
			ok = false;
			break;
		}
		valid_objects++;
		if (info.method_count > budget) {
			ok = false;
			break;
		}
		budget -= info.method_count;
		char *name = vb6_name(pe, b, object.name);
		if (!name) {
			name = rz_str_newf("object_%u", i);
		}
		if (!name) {
			ok = false;
			break;
		}
		ut64 pool = vb6_paddr(pe, info.constant_pool, (ut64)info.constants * sizeof(ut32));
		size_t proc_start = rz_vector_len(&vb->procedures);
		bool methods_mapped = true;
		if (info.method_count) {
			ok = read_methods(pe, b, vb, seen_desc, &object, va, &info, pool, name, &methods_mapped);
			if (!ok && !methods_mapped && vb->is_vb5) {
				ut32 link_added = 0;
				ok = read_methods_from_links(pe, b, vb, seen_desc, &object, va, &info, pool, name, &link_added);
				// Seed Sub Main early when it belongs to this unmapped object so it wins over corrupt overlaps.
				if (ok && vb->main_desc) {
					bool main_added = false;
					ok = add_pcode_proc(pe, b, vb, seen_desc, &object, va, &info, pool, name, NULL, link_added, vb->main_desc, true, &main_added);
					if (main_added) {
						link_added++;
					}
				}
				if (ok && link_added < info.method_count && !ht_up_find(unmapped_by_oi, object.object_info, NULL)) {
					Vb6UnmappedObject uo = {
						.object = object,
						.info = info,
						.object_va = va,
						.pool = pool,
						.proc_idx = link_added,
						.name = rz_str_dup(name),
					};
					size_t uidx = rz_vector_len(&unmapped_objs);
					if (!uo.name || !rz_vector_push(&unmapped_objs, &uo)) {
						free(uo.name);
						ok = false;
					} else {
						ht_up_insert(unmapped_by_oi, object.object_info, (void *)(uintptr_t)(uidx + 1));
					}
				}
			}
		}
		size_t proc_end = rz_vector_len(&vb->procedures);
		if (ok && full) {
			read_object_controls(pe, b, vb, &object, &info, name, proc_start, proc_end, &ctrl_budget, &form_init_desc);
		}
		free(name);
		if (!ok) {
			break;
		}
	}
	if (ok && !rz_vector_empty(&unmapped_objs) && (full || rz_vector_empty(&vb->procedures))) {
		ok = scan_unmapped_pcode_procs(pe, b, vb, seen_desc, &unmapped_objs, unmapped_by_oi);
	}
	rz_vector_fini(&unmapped_objs);
	ht_up_free(unmapped_by_oi);
	rz_set_u_free(seen_desc);
	if (!ok || !valid_objects) {
		return false;
	}
	if (!vb->form_load_desc) {
		vb->form_load_desc = form_init_desc;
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

static RZ_OWN Vb6Project *vb6_new_ex(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, bool full) {
	rz_return_val_if_fail(pe && b, NULL);
	if (!pe->sections || !pe->optional_header || pe->num_sections > VB6_PE_MAX_SECTIONS ||
		pe->optional_header->Magic != PE_IMAGE_FILE_TYPE_PE32 ||
		pe->nt_headers->file_header.Machine != PE_IMAGE_FILE_MACHINE_I386) {
		return NULL;
	}
	Vb6Project project = { 0 };
	if (!read_project(pe, b, &project, false)) {
		return NULL;
	}
	Vb6Project *vb = RZ_NEW(Vb6Project);
	if (!vb) {
		return NULL;
	}
	*vb = project;
	rz_vector_init(&vb->procedures, sizeof(Vb6Procedure), free_procedure, NULL);
	rz_vector_init(&vb->externals, sizeof(Vb6ExternalApi), free_external, NULL);
	rz_vector_init(&vb->forms, sizeof(Vb6Form), vb6_form_fini, NULL);
	if (!read_objects(pe, b, vb, full)) {
		vb6_free(vb);
		return NULL;
	}
	if (full) {
		read_externals(pe, b, vb);
		vb6_read_gui_table(pe, b, vb);
	}
	return vb;
}

/**
 * \brief Recognize only PE32 programs with at least one verified P-code procedure.
 * \param pe PE32 image, decoded at least by PE_(bin_pe_new_buf_headers)()
 * \param b The buffer \p pe was decoded from
 * \return The project, or NULL if it is not a VB6 P-code program
 */
RZ_IPI RZ_OWN Vb6Project *vb6_new(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b) {
	return vb6_new_ex(pe, b, true);
}

/**
 * \brief Parse metadata of a native-compiled VB6 PE32 binary (ProjectInfo.native_code != 0).
 * \param pe PE32 image
 * \param b The buffer \p pe was decoded from
 * \return The native VB6 project metadata, or NULL if not a native VB6 binary
 */
RZ_IPI RZ_OWN Vb6Project *vb6_new_native(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(pe && b, NULL);
	if (!pe->sections || !pe->optional_header || pe->num_sections > VB6_PE_MAX_SECTIONS ||
		pe->optional_header->Magic != PE_IMAGE_FILE_TYPE_PE32 ||
		pe->nt_headers->file_header.Machine != PE_IMAGE_FILE_MACHINE_I386) {
		return NULL;
	}
	Vb6Project project = { 0 };
	if (!read_project(pe, b, &project, true)) {
		return NULL;
	}
	Vb6Project *vb = RZ_NEW(Vb6Project);
	if (!vb) {
		return NULL;
	}
	*vb = project;
	rz_vector_init(&vb->procedures, sizeof(Vb6Procedure), free_procedure, NULL);
	rz_vector_init(&vb->externals, sizeof(Vb6ExternalApi), free_external, NULL);
	rz_vector_init(&vb->forms, sizeof(Vb6Form), vb6_form_fini, NULL);
	if (!read_native_objects(pe, b, vb)) {
		vb6_free(vb);
		return NULL;
	}
	read_native_externals(pe, b, vb);
	vb6_read_gui_table(pe, b, vb);
	return vb;
}

/** \brief Populate structured VB6 header fields into \p map (shared by bin_vb6 and bin_pe). */
RZ_IPI void vb6_structure_populate(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzStructuredData *map) {
	rz_return_if_fail(vb && map);
	if (vb->name) {
		rz_structured_data_map_add_string(map, "ProjectName", vb->name);
	}
	if (vb->is_vb5) {
		rz_structured_data_map_add_string(map, "Runtime", "VB5");
	}
	if (vb->is_native) {
		rz_structured_data_map_add_string(map, "Mode", "native");
	}
	rz_structured_data_map_add_unsigned(map, "RuntimeBuild", vb->build, false);
	rz_structured_data_map_add_unsigned(map, "VBHeader", vb->header, true);
	rz_structured_data_map_add_unsigned(map, "ProjectInfo", vb->project, true);
	rz_structured_data_map_add_unsigned(map, "ObjectTable", vb->table, true);
	if (vb->code_start && vb->code_start < vb->code_end) {
		rz_structured_data_map_add_unsigned(map, "CodeStart", vb->code_start, true);
		rz_structured_data_map_add_unsigned(map, "CodeEnd", vb->code_end, true);
	}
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
	vb6_gui_structure_populate(vb, map);
}

/** \brief Append VB6 procedures and resolved external API thunk symbols to \p symbols. */
RZ_IPI bool vb6_append_symbols(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinSymbol *>*/ *symbols) {
	rz_return_val_if_fail(vb && symbols, false);
	const Vb6Procedure *proc;
	rz_vector_foreach (&vb->procedures, proc) {
		RzBinSymbol *sym = rz_bin_symbol_new(proc->name, proc->paddr, proc->vaddr);
		if (!sym || !sym->name || !rz_pvector_push(symbols, sym)) {
			rz_bin_symbol_free(sym);
			return false;
		}
		sym->bind = RZ_BIN_BIND_LOCAL_STR;
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->size = proc->size;
		sym->bits = 32;
	}
	const Vb6ExternalApi *ext;
	rz_vector_foreach (&vb->externals, ext) {
		if (!ext->vaddr) {
			continue;
		}
		RzBinSymbol *sym = rz_bin_symbol_new(ext->name, ext->paddr, ext->vaddr);
		if (!sym || !sym->name) {
			rz_bin_symbol_free(sym);
			return false;
		}
		sym->libname = rz_str_dup(ext->dll);
		if (!sym->libname || !rz_pvector_push(symbols, sym)) {
			rz_bin_symbol_free(sym);
			return false;
		}
		sym->is_imported = true;
		sym->bind = "NONE";
		sym->type = RZ_BIN_TYPE_FUNC_STR;
		sym->size = ext->stub_size;
		sym->ordinal = ext->ordinal;
		sym->bits = 32;
	}
	return true;
}

/** \brief Group VB6 class and form procedures by their PublicObjectDescriptor. */
RZ_IPI RZ_OWN RzPVector /*<RzBinClass *>*/ *vb6_build_classes(RZ_NONNULL const Vb6Project *vb) {
	rz_return_val_if_fail(vb, NULL);
	RzPVector *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	HtUP *by_addr = ht_up_new(NULL, NULL);
	if (!classes || !by_addr) {
		goto fail;
	}
	const Vb6Procedure *proc;
	rz_vector_foreach (&vb->procedures, proc) {
		if (!proc->class_va) {
			continue;
		}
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

/** \brief Resolve native Sub Main or startup Form_Load/Initialize address for `main`. */
RZ_IPI bool vb6_native_main_addr(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RZ_OUT ut64 *vaddr, RZ_NONNULL RZ_OUT ut64 *paddr) {
	rz_return_val_if_fail(vb && vaddr && paddr, false);
	ut32 target = vb->main_desc ? vb->main_desc : vb->form_load_desc;
	if (!target || rz_vector_empty(&vb->procedures)) {
		return false;
	}
	size_t idx = 0;
	rz_vector_lower_bound(&vb->procedures, (ut64)target, idx, vb6_compare_address);
	if (idx >= rz_vector_len(&vb->procedures)) {
		return false;
	}
	const Vb6Procedure *proc = rz_vector_index_ptr(&vb->procedures, idx);
	if (proc->vaddr != target) {
		return false;
	}
	*vaddr = proc->vaddr;
	*paddr = proc->paddr;
	return true;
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
 * The sizes and offsets are normalized as by PE_(bin_pe_parse_sections)().
 */
static ut64 raw_paddr(RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL const Vb6RawImage *img, ut64 va, ut64 size) {
	const PE_(image_optional_header) *opt = &img->nt.optional_header;
	if (va < opt->ImageBase || va > UT32_MAX || !size || size - 1 > UT32_MAX - va) {
		return UT64_MAX;
	}
	ut64 rva = va - opt->ImageBase;
	Pe32_image_section_header s;
	ut64 header = img->sections;
	for (ut16 i = 0; i < img->nt.file_header.NumberOfSections; i++) {
		if (!PE_(read_image_section_header)(b, &header, &s)) {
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
 * \brief Check for a possible VB6 startup stub or COM exports in an i386 PE32 image.
 *
 * The PE parser reports any problem with the headers. This check reads them
 * quietly, so that probing an image for P-code does not repeat the reports.
 */
static bool is_vb6_candidate(RZ_BORROW RZ_NONNULL RzBuffer *b) {
	Vb6RawImage img = { .size = rz_buf_size(b) };
	ut8 dos[PE_SIGNATURE_SIZE];
	ut32 lfanew;
	ut64 offset = 0;
	if (!rz_buf_read_offset(b, &offset, dos, sizeof(dos)) || memcmp(dos, PE_DOS_SIGNATURE, sizeof(dos))) {
		return false;
	}
	offset = PE_DOS_HEADER_LFANEW_OFFSET;
	if (!rz_buf_read_le32_offset(b, &offset, &lfanew)) {
		return false;
	}
	offset = lfanew;
	if (!PE_(read_nt_headers)(b, &offset, &img.nt) ||
		img.nt.Signature != rz_read_le32((const ut8 *)VB6_NT_MAGIC) ||
		img.nt.file_header.Machine != PE_IMAGE_FILE_MACHINE_I386 ||
		img.nt.file_header.NumberOfSections > VB6_PE_MAX_SECTIONS ||
		img.nt.optional_header.Magic != PE_IMAGE_FILE_TYPE_PE32) {
		return false;
	}
	// A DLL can replace DllMain without changing the COM stubs that pass the VBHeader.
	const PE_(image_data_directory) *dirs = img.nt.optional_header.DataDirectory;
	if ((img.nt.file_header.Characteristics & PE_IMAGE_FILE_DLL) &&
		dirs[PE_IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress &&
		(dirs[PE_IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress ||
			dirs[PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress)) {
		return true;
	}
	img.sections = (ut64)lfanew + PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER +
		img.nt.file_header.SizeOfOptionalHeader;
	offset = raw_paddr(b, &img, img.nt.optional_header.ImageBase + img.nt.optional_header.AddressOfEntryPoint, 1);
	ut8 op;
	ut32 header;
	ut8 magic[sizeof(VB6_MAGIC) - 1];
	if (offset == UT64_MAX || !rz_buf_read8_offset(b, &offset, &op)) {
		return false;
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
RZ_IPI bool vb6_check_buffer(RZ_BORROW RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(b, false);
	if (!is_vb6_candidate(b)) {
		return false;
	}
	PeObj *pe = PE_(bin_pe_new_buf_headers)(b);
	if (!pe) {
		return false;
	}
	Vb6Project *vb = vb6_new_ex(pe, b, false);
	bool found = vb;
	vb6_free(vb);
	PE_(bin_pe_free)(pe);
	return found;
}

/** \brief Release the symbol names and procedure index owned by this project. */
RZ_IPI void vb6_free(RZ_NULLABLE RZ_OWN Vb6Project *vb) {
	if (!vb) {
		return;
	}
	rz_vector_fini(&vb->procedures);
	rz_vector_fini(&vb->externals);
	rz_vector_fini(&vb->forms);
	free(vb->name);
	free(vb);
}

static RZ_OWN char *import_dedup_key(RZ_NULLABLE const char *lib, RZ_NULLABLE const char *name) {
	if (!name) {
		return NULL;
	}
	char *lower = lib ? rz_str_dup(lib) : rz_str_dup("");
	if (!lower) {
		return NULL;
	}
	rz_str_case(lower, false);
	size_t len = strlen(lower);
	if (len > 4 && RZ_STR_EQ(lower + len - 4, ".dll")) {
		lower[len - 4] = '\0';
	}
	char *key = rz_str_newf("%s:%s", lower, name);
	free(lower);
	return key;
}

/** \brief Append unique Declare Function external APIs to \p imports, skipping existing IAT/Declare duplicates. */
RZ_IPI void vb6_append_imports(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinImport *>*/ *imports) {
	rz_return_if_fail(vb && imports);
	RzSetS *seen = rz_set_s_new(HT_STR_DUP);
	if (seen) {
		void **it;
		rz_pvector_foreach (imports, it) {
			const RzBinImport *existing = *it;
			char *key = import_dedup_key(existing->libname, existing->name);
			if (key) {
				rz_set_s_add(seen, key);
				free(key);
			}
		}
	}
	const Vb6ExternalApi *ext;
	rz_vector_foreach (&vb->externals, ext) {
		if (ext->is_iat || ext->is_dup_import) {
			continue;
		}
		char *key = seen ? import_dedup_key(ext->dll, ext->name) : NULL;
		if (seen && key && rz_set_s_contains(seen, key)) {
			free(key);
			continue;
		}
		RzBinImport *imp = RZ_NEW0(RzBinImport);
		if (!imp) {
			free(key);
			break;
		}
		imp->libname = rz_str_dup(ext->dll);
		imp->name = rz_str_dup(ext->name);
		imp->bind = "NONE";
		imp->type = RZ_BIN_TYPE_FUNC_STR;
		imp->ordinal = ext->ordinal;
		if (!imp->libname || !imp->name || !rz_pvector_push(imports, imp)) {
			rz_bin_import_free(imp);
			free(key);
			break;
		}
		if (seen && key) {
			rz_set_s_add(seen, key);
		}
		free(key);
	}
	rz_set_s_free(seen);
}

/// Pool entries can also be pointers to binary data. Only allow text, tabs and line breaks.
static bool is_literal(RZ_NONNULL const ut8 *raw, ut32 bytes) {
	for (ut32 i = 0; i < bytes;) {
		RzCodePoint ch;
		size_t n = rz_utf16le_decode(raw + i, bytes - i, &ch, true);
		if (!n || (!rz_unicode_code_point_is_printable(ch) && !IS_WHITECHAR(ch))) {
			return false;
		}
		i += n;
	}
	return true;
}

/** \brief A BSTR points past its byte count and has a separate UTF-16 terminator. */
static RZ_OWN RzBinString *read_bstr(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut32 va, RZ_NONNULL RZ_INOUT ut64 *budget) {
	ut32 bytes;
	ut16 terminator;
	ut64 offset = va >= sizeof(bytes) ? vb6_paddr(pe, va - sizeof(bytes), 1) : UT64_MAX;
	ut64 start = offset;
	if (offset == UT64_MAX || !rz_buf_read_le32_offset(b, &offset, &bytes) ||
		!bytes || bytes % RZ_UTF16_CODE_POINT_WIDTH || bytes > *budget || bytes > RZ_UTF16_CODE_POINT_WIDTH * UT16_MAX) {
		return NULL;
	}
	ut64 text = offset;
	offset += bytes;
	if (!rz_buf_read_le16_offset(b, &offset, &terminator) || terminator ||
		!in_section(pe, va - sizeof(bytes), start, offset) || vb6_find_procedure(pe->vb6, va)) {
		return NULL;
	}
	*budget -= bytes;
	ut8 *raw = malloc(bytes);
	offset = text;
	ut8 *utf8 = raw && rz_buf_read_offset(b, &offset, raw, bytes) && is_literal(raw, bytes)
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
 * \param pe The PE object with its project
 * \param b The buffer \p pe was decoded from
 * \return The strings, or NULL on allocation failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *vb6_pool_strings(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(pe && pe->vb6 && b, NULL);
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
			if (!rz_buf_read_le32_offset(b, &offset, &va)) {
				break;
			}
			if (!va || rz_set_u_contains(seen, va)) {
				continue;
			}
			rz_set_u_add(seen, va);
			RzBinString *str = read_bstr(pe, b, va, &bytes);
			if (str && !rz_pvector_push(out, str)) {
				rz_bin_string_free(str);
				goto fail;
			}
		}
	}
	rz_set_u_free(pools);
	rz_set_u_free(seen);
	vb6_append_form_strings(pe->vb6, out);
	return out;
fail:
	rz_pvector_free(out);
	rz_set_u_free(pools);
	rz_set_u_free(seen);
	return NULL;
}
