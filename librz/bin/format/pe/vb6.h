// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_VB6_H
#define RZ_BIN_VB6_H

#include "pe.h"

#define VB6_X86_MOV_EDX_IMM32 0xba
#define VB6_X86_MOV_ECX_IMM32 0xb9
#define VB6_X86_JMP_ECX       "\xff\xe1"

/// `mov edx, <ProcDscInfo>; mov ecx, <ProcCallEngine>; jmp ecx`
#define VB6_THUNK_SIZE 12
/// `mov eax, [cache]; or eax, eax; jz +2; jmp eax; push <desc>; mov eax, <fn>; call eax; jmp eax`
#define VB6_DLLFUNC_THUNK_SIZE 25
/// `jmp dword ptr [iat]`
#define VB6_IAT_JMP_SIZE 6

typedef struct {
	ut32 vaddr; ///< First byte of the P-code
	ut32 class_va; ///< Public object descriptor of a class or form, 0 for a standard module
	ut16 size; ///< P-code bytes up to the ProcDscInfo
	ut16 constants; ///< Entries in the constant pool
	ut64 paddr;
	ut64 pool; ///< File offset of the constant pool
	bool is_fallback; ///< true if name is synthesized (`<object>.proc_<N>`)
	char *name;
} Vb6Procedure;

typedef struct {
	ut32 vaddr; ///< Thunk VA (DllFunctionCall or IAT jmp stub), 0 if declare-only
	ut64 paddr; ///< File offset of thunk, UT64_MAX if declare-only
	ut32 desc_va; ///< CallApiStub VA, 0 for IAT jump stubs
	ut16 ordinal; ///< Non-zero for ordinal imports
	ut8 stub_size; ///< Byte length of the thunk stub
	bool is_iat; ///< true for PE IAT jmp stub, false for Declare DllFunctionCall
	bool is_dup_import; ///< true if another entry already exported the same Declare import
	char *dll; ///< Library name
	char *name; ///< Function name (or `Ordinal_<N>`)
} Vb6ExternalApi;

typedef struct {
	char *name;
	char *value;
	ut32 vaddr; ///< VA of string property payload (0 for scalars)
	ut64 paddr; ///< File offset of string property payload (UT64_MAX for scalars)
	ut32 size; ///< Serialized byte length
	bool is_string; ///< true if string property suitable for `iz`
	bool is_utf16; ///< true for UTF-16LE Tag/Connect strings
} Vb6FormProp;

typedef struct {
	char *name;
	const char *type_name; ///< Intrinsic control class name or `ActiveX`
	char *prog_id; ///< Hosted ActiveX/UserControl ProgID (`cType == 0xFF`), NULL otherwise
	ut32 prog_id_va;
	ut64 prog_id_paddr;
	ut32 prog_id_size;
	ut8 ctype; ///< Authoritative `cType` byte
	ut8 cid; ///< Control ID
	ut16 depth; ///< Nesting depth in form hierarchy
	st32 array_index; ///< Control array index, or -1 if not an array member
	RzVector /*<Vb6FormProp>*/ props;
} Vb6FormControl;

typedef struct {
	char *name;
	const char *type_name; ///< `Form`, `MDIForm`, `UserControl`, `PropertyPage`, `UserDocument`
	ut8 ctype;
	ut32 data_va; ///< FormData blob VA
	ut32 data_size; ///< FormData blob size
	ut32 object_type; ///< GUITableInfo.dwObjectType
	RzVector /*<Vb6FormProp>*/ props;
	RzVector /*<Vb6FormControl>*/ controls;
} Vb6Form;

typedef struct vb6_project_t {
	RzVector /*<Vb6Procedure>*/ procedures; ///< Sorted by address, without overlaps
	RzVector /*<Vb6ExternalApi>*/ externals; ///< Sorted by vaddr (0 = declare-only)
	RzVector /*<Vb6Form>*/ forms; ///< GUITable FormData descriptors and controls
	ut32 header; ///< VBHeader
	ut32 project; ///< ProjectInfo
	ut32 table; ///< ObjectTable
	ut32 code_start; ///< ProjectInfo.code_start (mapped user code range start, 0 if absent)
	ut32 code_end; ///< ProjectInfo.code_end (mapped user code range end, 0 if absent)
	ut32 gui_table; ///< VBHeader.gui_table VA
	ut16 gui_form_count; ///< VBHeader.form_count
	ut16 objects;
	ut16 build; ///< Runtime build
	ut32 main_desc; ///< ProcDscInfo (P-code) or code VA (native) of Sub Main, 0 if none
	ut32 form_load_desc; ///< ProcDscInfo (P-code) or code VA (native) of startup Form_Load/Initialize
	ut32 declare_count; ///< Unique Declare Function APIs discovered
	ut32 control_count; ///< Form/UserControl child controls parsed
	ut32 event_count; ///< Control event handlers resolved
	bool is_native; ///< true for native-compiled VB6 PE32 (ProjectInfo.native_code != 0)
	bool is_vb5; ///< true when the binary imports msvbvm50.dll (Visual Basic 5)
	char *name;
} Vb6Project;

/**
 * \brief Map a range of an absolute, unrelocated PE32 VA to its file offset.
 *
 * Pointers in the VB runtime structures are absolute VAs. Only file-backed
 * ranges inside one section are accepted: the generic PE converter also
 * takes unmapped RVAs as file offsets, which would make bad pointers valid.
 */
static inline ut64 vb6_paddr(RZ_NONNULL const PeObj *pe, ut64 va, ut64 size) {
	ut64 base = pe->optional_header->ImageBase;
	if (va < base || va > UT32_MAX || !size || size - 1 > UT32_MAX - va) {
		return UT64_MAX;
	}
	ut64 rva = va - base;
	for (const struct pe_section_t *s = pe->sections; !s->last; s++) {
		ut64 span = RZ_MIN(s->vsize, s->size);
		if (rva < s->vaddr || size > span || rva - s->vaddr > span - size) {
			continue;
		}
		ut64 offset = s->paddr + (rva - s->vaddr);
		if (offset <= pe->size && size <= pe->size - offset) {
			return offset;
		}
	}
	return UT64_MAX;
}

/// The PE object does not keep its buffer, so the one it was decoded from is passed as \p b.
static inline bool vb6_read(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, ut64 va, RZ_NONNULL RZ_OUT ut8 *out, size_t size) {
	ut64 offset = vb6_paddr(pe, va, size);
	return offset != UT64_MAX && rz_buf_read_offset(b, &offset, out, size);
}

/**
 * \brief The ProcDscInfo a procedure thunk passes to ProcCallEngine, 0 for other code.
 * \param stub VB6_THUNK_SIZE bytes of code
 */
static inline ut32 vb6_thunk_descriptor(RZ_NONNULL const ut8 *stub) {
	if (*stub++ != VB6_X86_MOV_EDX_IMM32) {
		return 0;
	}
	ut32 desc = rz_read_le32(stub);
	stub += sizeof(desc);
	if (*stub++ != VB6_X86_MOV_ECX_IMM32) {
		return 0;
	}
	stub += sizeof(ut32);
	return memcmp(stub, VB6_X86_JMP_ECX, sizeof(VB6_X86_JMP_ECX) - 1) ? 0 : desc;
}

static inline int vb6_compare_address(ut64 address, const void *elem) {
	const Vb6Procedure *proc = elem;
	return RZ_NUM_CMP(address, proc->vaddr);
}

/** \brief Procedures are sorted at load time so seeks do not depend on prior instructions. */
static inline const Vb6Procedure *vb6_find_procedure(RZ_NONNULL const Vb6Project *vb, ut64 va) {
	size_t i;
	rz_vector_upper_bound(&vb->procedures, va, i, vb6_compare_address);
	if (!i) {
		return NULL;
	}
	const Vb6Procedure *proc = rz_vector_index_ptr(&vb->procedures, i - 1);
	return va - proc->vaddr < proc->size ? proc : NULL;
}

static inline int vb6_compare_external_address(ut64 address, const void *elem) {
	const Vb6ExternalApi *ext = elem;
	return RZ_NUM_CMP(address, ext->vaddr);
}

/** \brief Look up a resolved external API or IAT jump stub by its thunk VA. */
static inline const Vb6ExternalApi *vb6_find_external(RZ_NONNULL const Vb6Project *vb, ut64 va) {
	if (!va || rz_vector_empty(&vb->externals)) {
		return NULL;
	}
	size_t i;
	rz_vector_lower_bound(&vb->externals, va, i, vb6_compare_external_address);
	if (i >= rz_vector_len(&vb->externals)) {
		return NULL;
	}
	const Vb6ExternalApi *ext = rz_vector_index_ptr(&vb->externals, i);
	return ext->vaddr == va ? ext : NULL;
}

RZ_IPI bool vb6_check_buffer(RZ_BORROW RZ_NONNULL RzBuffer *b);
RZ_IPI RZ_OWN Vb6Project *vb6_new(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b);
RZ_IPI RZ_OWN Vb6Project *vb6_new_native(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b);
RZ_IPI void vb6_free(RZ_NULLABLE RZ_OWN Vb6Project *vb);
RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *vb6_pool_strings(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b);
RZ_IPI void vb6_structure_populate(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzStructuredData *map);
RZ_IPI void vb6_append_imports(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinImport *>*/ *imports);
RZ_IPI bool vb6_append_symbols(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinSymbol *>*/ *symbols);
RZ_IPI RZ_OWN RzPVector /*<RzBinClass *>*/ *vb6_build_classes(RZ_NONNULL const Vb6Project *vb);
RZ_IPI bool vb6_native_main_addr(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RZ_OUT ut64 *vaddr, RZ_NONNULL RZ_OUT ut64 *paddr);
RZ_IPI void vb6_form_fini(void *elem, void *user);
RZ_IPI void vb6_read_gui_table(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL Vb6Project *vb);
RZ_IPI void vb6_gui_structure_populate(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzStructuredData *map);
RZ_IPI void vb6_append_form_strings(RZ_NONNULL const Vb6Project *vb, RZ_NONNULL RzPVector /*<RzBinString *>*/ *out);

#endif
