// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "vb6.h"
#include <rz_util/rz_set.h>
#include <rz_util/rz_utf16.h>
#include <rz_util/rz_utf8.h>

// Pointers in the VB runtime structures are absolute, unrelocated PE32 VAs.
// Only accept file-backed ranges. The generic PE converter also accepts
// unmapped RVAs as file offsets, which would make bad pointers look valid.
static ut64 vb6_paddr(RzBinPEObj *pe, ut64 va, ut64 size) {
	ut64 base = pe->optional_header->ImageBase;
	if (va < base || va > UT32_MAX || !size || size - 1 > UT32_MAX - va) {
		return UT64_MAX;
	}
	ut64 rva = va - base;
	const struct rz_bin_pe_section_t *s;
	for (s = pe->sections; !s->last; s++) {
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

static bool vb6_read(RzBinPEObj *pe, ut64 va, ut8 *out, size_t size) {
	ut64 offset = vb6_paddr(pe, va, size);
	return offset != UT64_MAX && rz_buf_read_at(pe->b, offset, out, size) == (st64)size;
}

/** \brief Only use bounded, terminated identifiers as symbol names. */
static RZ_OWN char *vb6_name(RzBinPEObj *pe, ut32 va) {
	ut64 offset = vb6_paddr(pe, va, 1);
	if (offset == UT64_MAX) {
		return NULL;
	}
	ut8 name[256];
	st64 n = rz_buf_read_at(pe->b, offset, name, sizeof(name));
	for (st64 i = 0; i < n; i++) {
		if (!name[i]) {
			return i && vb6_paddr(pe, va, i + 1) == offset
				? rz_str_ndup((const char *)name, i)
				: NULL;
		}
		if (!IS_ALPHANUM(name[i]) && name[i] != '_') {
			return NULL;
		}
	}
	return NULL;
}

/** \brief DLLs and OCXs pass the VB header through their COM export stubs. */
static ut32 dll_header(RzBinPEObj *pe) {
	PE_(image_export_directory) *exports = pe->export_directory;
	if (!exports || !exports->NumberOfFunctions || exports->NumberOfFunctions > UT16_MAX) {
		return 0;
	}
	ut64 va = (ut64)pe->optional_header->ImageBase + exports->AddressOfFunctions;
	ut64 funcs = vb6_paddr(pe, va, (ut64)exports->NumberOfFunctions * 4);
	if (funcs == UT64_MAX) {
		return 0;
	}
	for (ut32 i = 0; i < exports->NumberOfFunctions; i++) {
		ut32 rva;
		ut8 stub[8];
		if (!rz_buf_read_le32_at(pe->b, funcs + 4 * i, &rva) ||
			!vb6_read(pe, (ut64)pe->optional_header->ImageBase + rva, stub, sizeof(stub))) {
			continue;
		}
		// DllCanUnloadNow: pop eax, push VBHeader, push eax, jmp runtime.
		if (stub[0] == 0x58 && stub[1] == 0x68 && stub[6] == 0x50 && stub[7] == 0xe9) {
			return rz_read_at_le32(stub, 2);
		}
	}
	return 0;
}

static bool imports_vb6(RzBinPEObj *pe) {
	RzPVector *libs = PE_(rz_bin_pe_get_libs)(pe);
	if (!libs) {
		return false;
	}
	bool found = false;
	void **it;
	rz_pvector_foreach (libs, it) {
		if (RZ_STR_EQ((const char *)*it, "msvbvm60.dll")) {
			found = true;
			break;
		}
	}
	rz_pvector_free(libs);
	return found;
}

/** \brief Check the startup stub before touching imports or walking the VB object table. */
static bool read_project(RzBinPEObj *pe, RzBinVB6 *vb) {
	ut64 base = pe->optional_header->ImageBase;
	ut8 stub[12];
	if (!vb6_read(pe, base + pe->optional_header->AddressOfEntryPoint, stub, sizeof(stub))) {
		return false;
	}
	if (stub[0] == 0x68 && stub[5] == 0xe8) {
		vb->header = rz_read_at_le32(stub, 1);
	} else if (stub[0] == 0x5a && stub[1] == 0x68 && stub[6] == 0x68 &&
		(pe->nt_headers->file_header.Characteristics & PE_IMAGE_FILE_DLL)) {
		vb->header = dll_header(pe);
	} else {
		return false;
	}
	ut8 header[0x68];
	if (!vb->header || !vb6_read(pe, vb->header, header, sizeof(header)) ||
		memcmp(header, "VB5!", 4) || !imports_vb6(pe)) {
		return false;
	}
	vb->build = rz_read_at_le16(header, 4);
	vb->project = rz_read_at_le32(header, 0x30);
	ut8 project[0x24];
	// Native VB6 programs use the same signature and runtime but have a
	// native code pointer in ProjectInfo. Keep those programs in x86 mode.
	if (!vb6_read(pe, vb->project, project, sizeof(project)) || rz_read_at_le32(project, 0x20)) {
		return false;
	}
	vb->table = rz_read_at_le32(project, 4);
	ut32 main_va = rz_read_at_le32(header, 0x2c);
	if (main_va && vb6_read(pe, main_va, stub, sizeof(stub))) {
		vb->main_desc = vb6_thunk_descriptor(stub);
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

static RZ_OWN char *procedure_name(RzBinPEObj *pe, const char *object, ut64 names,
	ut32 index, bool is_main) {
	ut32 va;
	if (is_main) {
		return rz_str_newf("%s.Main", object);
	}
	if (names != UT64_MAX && rz_buf_read_le32_at(pe->b, names + 4 * index, &va)) {
		char *name = vb6_name(pe, va);
		if (name) {
			char *full = rz_str_newf("%s.%s", object, name);
			free(name);
			return full;
		}
	}
	return rz_str_newf("%s.proc_%u", object, index);
}

/**
 * \brief A method table points just past each byte stream, at its ProcDscInfo.
 *
 * Module tables can have holes for Declare statements. Require a matching
 * ObjectInfo back-pointer before interpreting a slot as a code descriptor.
 */
static bool read_methods(RzBinPEObj *pe, RzBinVB6 *vb, const ut8 *object,
	const ut8 *info, const char *name, ut32 count) {
	ut64 methods = vb6_paddr(pe, rz_read_at_le32(info, 0x24), count * 4);
	if (methods == UT64_MAX) {
		return false;
	}
	ut64 names = UT64_MAX;
	if (count == rz_read_at_le32(object, 0x1c)) {
		names = vb6_paddr(pe, rz_read_at_le32(object, 0x20), count * 4);
	}
	ut16 constants = rz_read_at_le16(info, 0x28);
	ut64 pool = vb6_paddr(pe, rz_read_at_le32(info, 0x34), constants * 4);
	for (ut32 i = 0; i < count; i++) {
		ut32 desc;
		ut8 proc_info[0x18];
		if (!rz_buf_read_le32_at(pe->b, methods + 4 * i, &desc) ||
			!vb6_read(pe, desc, proc_info, sizeof(proc_info)) ||
			rz_read_le32(proc_info) != rz_read_le32(object)) {
			continue;
		}
		ut16 size = rz_read_at_le16(proc_info, 8);
		if (!size || size > desc) {
			continue;
		}
		Vb6Procedure proc = { 0 };
		proc.vaddr = desc - size;
		// Only objects with a COM interface have methods. Standard modules
		// contribute free procedures to the symbol table.
		if (object[0x28] & 2) {
			proc.class_va = rz_read_at_le32(info, 0x18);
		}
		proc.size = size;
		proc.paddr = vb6_paddr(pe, proc.vaddr, size);
		if (proc.paddr == UT64_MAX) {
			continue;
		}
		proc.constants = pool == UT64_MAX ? 0 : constants;
		proc.pool = pool;
		proc.name = procedure_name(pe, name, names, i, desc == vb->main_desc);
		if (!proc.name || !rz_vector_push(&vb->procedures, &proc)) {
			free(proc.name);
			return false;
		}
	}
	return true;
}

static bool read_objects(RzBinPEObj *pe, RzBinVB6 *vb) {
	ut8 table[0x54];
	if (!vb6_read(pe, vb->table, table, sizeof(table))) {
		return false;
	}
	vb->objects = rz_read_at_le16(table, 0x2a);
	ut32 objects = rz_read_at_le32(table, 0x30);
	ut8 object[0x30];
	if (vb6_paddr(pe, objects, vb->objects * sizeof(object)) == UT64_MAX) {
		return false;
	}
	vb->name = vb6_name(pe, rz_read_at_le32(table, 0x40));
	// Bound total work even if many objects reference the same method array.
	ut64 budget = RZ_MIN(pe->size / 4, UT16_MAX);
	for (ut32 i = 0; i < vb->objects; i++) {
		ut64 va = objects + i * sizeof(object);
		ut8 info[0x38];
		if (!vb6_read(pe, va, object, sizeof(object)) ||
			!vb6_read(pe, rz_read_le32(object), info, sizeof(info)) ||
			rz_read_at_le32(info, 4) != vb->table || rz_read_at_le32(info, 0x18) != va) {
			return false;
		}
		ut16 count = rz_read_at_le16(info, 0x20);
		if (!count) {
			continue;
		}
		if (count > budget) {
			return false;
		}
		budget -= count;
		char *name = vb6_name(pe, rz_read_at_le32(object, 0x18));
		if (!name) {
			name = rz_str_newf("object_%u", i);
		}
		bool ok = name && read_methods(pe, vb, object, info, name, count);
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

/** \brief Recognize only PE32 programs with at least one verified P-code procedure. */
RZ_IPI RZ_OWN RzBinVB6 *rz_bin_vb6_new(RZ_NONNULL RzBinPEObj *pe) {
	rz_return_val_if_fail(pe, NULL);
	// The Windows loader accepts at most 96 PE sections.
	if (!pe->sections || !pe->optional_header || pe->num_sections > 96 ||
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

/** \brief Release the symbol names and procedure index owned by this project. */
RZ_IPI void rz_bin_vb6_free(RZ_NULLABLE RzBinVB6 *vb) {
	if (vb) {
		rz_vector_fini(&vb->procedures);
		free(vb->name);
		free(vb);
	}
}

/** \brief A BSTR points past its byte count and has a separate UTF-16 terminator. */
static RzBinString *read_bstr(RzBinPEObj *pe, ut32 va, ut64 *budget) {
	ut8 prefix[4];
	if (va < 4 || !vb6_read(pe, va - 4, prefix, sizeof(prefix))) {
		return NULL;
	}
	ut32 bytes = rz_read_le32(prefix);
	if (!bytes || (bytes & 1) || bytes > 2 * UT16_MAX || bytes > *budget) {
		return NULL;
	}
	ut64 offset = vb6_paddr(pe, va - 4, bytes + 6);
	ut16 terminator;
	if (offset == UT64_MAX || !rz_buf_read_le16_at(pe->b, offset + 4 + bytes, &terminator) ||
		terminator || vb6_find_procedure(pe->vb6, va)) {
		return NULL;
	}
	*budget -= bytes;
	ut8 *raw = malloc(bytes);
	if (!raw) {
		return NULL;
	}
	ut8 *utf8 = rz_buf_read_at(pe->b, offset + 4, raw, bytes) == bytes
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
	str->paddr = offset + 4;
	str->vaddr = va;
	str->size = bytes + 2;
	str->length = rz_utf8_strlen(utf8);
	str->type = RZ_STRING_ENC_UTF16LE;
	return str;
}

/**
 * \brief Only look for strings in the shared constant pools.
 *
 * The compiler puts strings and P-code in the same PE section. Scanning
 * that section for printable bytes can split instructions with string flags.
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_vb6_strings(RZ_NONNULL RzBinPEObj *pe) {
	rz_return_val_if_fail(pe && pe->vb6, NULL);
	RzPVector *out = rz_pvector_new(rz_bin_string_free);
	RzSetU *pools = rz_set_u_new();
	RzSetU *seen = rz_set_u_new();
	if (!out || !pools || !seen) {
		goto done;
	}
	// Overlapping pools and BSTRs must not multiply the work beyond the image size.
	ut64 cells = pe->size / 4;
	ut64 bytes = pe->size;
	Vb6Procedure *proc;
	rz_vector_foreach (&pe->vb6->procedures, proc) {
		if (!proc->constants || rz_set_u_contains(pools, proc->pool)) {
			continue;
		}
		rz_set_u_add(pools, proc->pool);
		for (ut32 i = 0; i < proc->constants && cells && bytes; i++, cells--) {
			ut32 va;
			if (!rz_buf_read_le32_at(pe->b, proc->pool + 4 * i, &va) ||
				!va || rz_set_u_contains(seen, va)) {
				continue;
			}
			rz_set_u_add(seen, va);
			RzBinString *str = read_bstr(pe, va, &bytes);
			if (str && !rz_pvector_push(out, str)) {
				rz_bin_string_free(str);
				goto done;
			}
		}
	}
done:
	rz_set_u_free(pools);
	rz_set_u_free(seen);
	return out;
}
