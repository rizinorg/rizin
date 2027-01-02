// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pe64_exceptions.c
 * Decoder of the x64 exception data of PE32+ files: the RUNTIME_FUNCTION entries of the
 * exception directory, their UNWIND_INFO and the scope tables of __C_specific_handler.
 */

#define RZ_BIN_PE64                       1
#define PE64_ARM64_PDATA_ENTRY_SIZE       (2 * sizeof(ut32))
#define PE64_ARM64_PDATA_FLAG_MASK        0x3u
#define PE64_ARM64_PDATA_FLAG_XDATA       0u
#define PE64_ARM64_PDATA_FLAG_PACKED      1u
#define PE64_ARM64_PDATA_PACKED_LEN_SHIFT 2
#define PE64_ARM64_PDATA_PACKED_LEN_MASK  0x7ffu
#define PE64_ARM64_INSN_SIZE              4u
#define PE64_ARM64_XDATA_HEADER_SIZE      sizeof(ut32)
#define PE64_ARM64_XDATA_LEN_MASK         0x3ffffu
#define PE64_ARM64_XDATA_VERS_SHIFT       18
#define PE64_ARM64_XDATA_VERS_MASK        0x3u
#define PE64_RUNTIME_FUNCTION_INDIRECT    0x1u
#include <rz_util/ht_uu.h>
#include "pe.h"

#define PE64_MAX_UNWIND_CHAIN 32 ///< most chained or indirect entries followed, against loops

// equivalent of PE64_UNWIND_INFO but endian-free
typedef struct windows_x64_unwind_info_t {
	ut8 Version; // : 3;
	ut8 Flags; // : 5;
	ut8 SizeOfProlog;
	ut8 CountOfCodes;
	ut8 FrameRegister; // : 4;
	ut8 FrameOffset; // : 4;
} WinUnwindInfo;

/**
 * \brief Reads the header of an UNWIND_INFO, the fields before its unwind codes
 * \param info The header to fill
 * \param b The buffer
 * \param offset The offset of the UNWIND_INFO, moved to its unwind codes
 * \return true on success, false when the buffer ends before the header
 *
 * The bit fields are split by hand, since their order in C bit fields depends on the compiler.
 */
static bool windows_unwind_info_read(RZ_NONNULL RZ_OUT WinUnwindInfo *info, RZ_BORROW RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset) {
	ut8 version_flags = 0;
	ut8 frame = 0;
	if (!rz_buf_read8_offset(b, offset, &version_flags) ||
		!rz_buf_read8_offset(b, offset, &info->SizeOfProlog) ||
		!rz_buf_read8_offset(b, offset, &info->CountOfCodes) ||
		!rz_buf_read8_offset(b, offset, &frame)) {
		return false;
	}
	info->Version = version_flags & 0x07;
	info->Flags = version_flags >> 3;
	info->FrameRegister = frame & 0x0F;
	info->FrameOffset = frame >> 4;
	return true;
}

/**
 * \brief Returns the offset of the data after the unwind codes of an UNWIND_INFO
 * \param codes_offset The offset of the unwind codes
 * \param info The header of the UNWIND_INFO
 *
 * The number of unwind codes is rounded up to an even number, to align the data to 4 bytes.
 */
static ut64 windows_unwind_info_data_offset(ut64 codes_offset, RZ_NONNULL const WinUnwindInfo *info) {
	ut32 count = info->CountOfCodes % 2 ? info->CountOfCodes + 1 : info->CountOfCodes;
	return codes_offset + (ut64)count * PE64_SIZEOF_UNWIND_CODE;
}

static inline int find_section(RZ_NONNULL const PeObj *bin, PE_DWord rva) {
	PE_DWord section_base;
	int i, section_size;
	for (i = 0; i < bin->num_sections; i++) {
		section_base = bin->sections[i].vaddr;
		section_size = bin->sections[i].vsize;
		if (rva >= section_base && rva < section_base + section_size) {
			return i;
		}
	}
	return -1;
}

static inline ut64 rva_to_paddr(const struct pe_section_t *section, ut64 rva) {
	return section->paddr + (rva - section->vaddr);
}

static inline const struct pe_section_t *get_section(RZ_NONNULL const PeObj *bin, const struct pe_section_t *unwind_data_section, PE_DWord rva) {
	if (!unwind_data_section || rva < unwind_data_section->vaddr ||
		UT64_ADD_OVFCHK(unwind_data_section->vaddr, unwind_data_section->vsize) ||
		rva >= unwind_data_section->vaddr + unwind_data_section->vsize) {
		const int section_idx = find_section(bin, rva);
		if (section_idx == -1) {
			return NULL;
		}
		if (bin->sections[section_idx].paddr > bin->size) {
			return NULL;
		}
		return &bin->sections[section_idx];
	}
	return unwind_data_section;
}

/**
 * \brief Reads a RUNTIME_FUNCTION entry of the exception directory
 * \param buf The buffer
 * \param offset The offset of the entry, moved past it
 * \param rfcn The entry to fill
 * \param big_endian Whether the entry is big endian
 * \return true on success, false when the buffer ends before the entry
 */
static bool read_pe64_runtime_function(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE64_RUNTIME_FUNCTION *rfcn, bool big_endian) {
	return rz_buf_read_ble32_offset(buf, offset, &rfcn->BeginAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, offset, &rfcn->EndAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, offset, &rfcn->UnwindInfoAddress, big_endian);
}

/**
 * \brief Reads a runtime function at an offset, without moving a cursor
 * \param buf The buffer
 * \param offset The offset of the entry
 * \param rfcn The entry to fill
 * \param big_endian Whether the entry is big endian
 * \return true on success, false when the buffer ends before the entry
 */
static bool read_pe64_runtime_function_at(RZ_NONNULL RzBuffer *buf, ut64 offset, RZ_NONNULL RZ_OUT PE64_RUNTIME_FUNCTION *rfcn, bool big_endian) {
	return read_pe64_runtime_function(buf, &offset, rfcn, big_endian);
}

/**
 * \brief Reads a record of a C scope table, the exception data of __C_specific_handler
 * \param buf The buffer
 * \param offset The offset of the record, moved past it
 * \param record The record to fill
 * \param big_endian Whether the record is big endian
 * \return true on success, false when the buffer ends before the record
 */
static bool read_pe64_scope_record(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE64_SCOPE_RECORD *record, bool big_endian) {
	return rz_buf_read_ble32_offset(buf, offset, &record->BeginAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, offset, &record->EndAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, offset, &record->HandlerAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, offset, &record->JumpTarget, big_endian);
}

/**
 * \brief Returns the offset of the end of a section in the file
 * \param section The section
 * \param buf The buffer, which can end before the section
 */
static ut64 section_end(RZ_NONNULL const struct pe_section_t *section, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	const ut64 size = rz_buf_size(buf);
	return UT64_ADD_OVFCHK(section->paddr, section->size) ? size : RZ_MIN(size, section->paddr + section->size);
}

/**
 * \brief Reads the header of the UNWIND_INFO of a runtime function
 * \param bin The PE object
 * \param buf The buffer
 * \param section The section to look in first, or NULL
 * \param rfcn The runtime function; when its UnwindData points to another runtime function,
 *   it is replaced with that one
 * \param info The header to fill
 * \param data_offset The offset of the data after the unwind codes
 * \return The section of the UNWIND_INFO, or NULL when it cannot be read
 */
static RZ_BORROW const struct pe_section_t *read_unwind_info(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_NULLABLE const struct pe_section_t *section, RZ_NONNULL RZ_INOUT PE64_RUNTIME_FUNCTION *rfcn,
	RZ_NONNULL RZ_OUT WinUnwindInfo *info, RZ_NONNULL RZ_OUT ut64 *data_offset) {
	// an odd UnwindData points to another RUNTIME_FUNCTION
	for (size_t depth = 0; rfcn->UnwindData & 1; depth++) {
		const ut32 rva = rfcn->UnwindData & ~1u;
		section = get_section(bin, section, rva);
		if (depth >= PE64_MAX_UNWIND_CHAIN || !section ||
			!read_pe64_runtime_function_at(buf, rva_to_paddr(section, rva), rfcn, bin->big_endian)) {
			return NULL;
		}
	}
	section = get_section(bin, section, rfcn->UnwindData);
	if (!section) {
		return NULL;
	}
	ut64 offset = rva_to_paddr(section, rfcn->UnwindData);
	if (offset >= section_end(section, buf) ||
		!windows_unwind_info_read(info, buf, &offset) || info->Version != 1) {
		return NULL;
	}
	*data_offset = windows_unwind_info_data_offset(offset, info);
	return section;
}

/**
 * \brief Reads the scopes of the __C_specific_handler of the functions of the exception directory
 * \param bin The PE object
 * \param buf The buffer
 * \return The scopes, or NULL when the file has no exception directory
 *
 * Each RUNTIME_FUNCTION points to an UNWIND_INFO, which can be chained to the one of another
 * function; with an exception handler, the scope table follows its unwind codes.
 */
static RZ_OWN RzVector /*<PeException>*/ *read_exceptions(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin->nt_headers || bin->nt_headers->file_header.Machine != PE_IMAGE_FILE_MACHINE_AMD64) {
		return NULL;
	}
	if (bin->optional_header->NumberOfRvaAndSizes <= PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
		return NULL;
	}
	if (bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress == 0) {
		return NULL;
	}
	const PE_(image_data_directory) *expdir = &bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (!expdir->Size) {
		return NULL;
	}
	const struct pe_section_t *pdata = get_section(bin, NULL, expdir->VirtualAddress);
	if (!pdata) {
		return NULL;
	}
	const ut64 paddr = rva_to_paddr(pdata, expdir->VirtualAddress);
	if (paddr > rz_buf_size(buf)) {
		return NULL;
	}

	RzVector *exceptions = rz_vector_new(sizeof(PeException), NULL, NULL);
	if (!exceptions) {
		return NULL;
	}
	// the section of the last UNWIND_INFO: the next one is often in the same
	const struct pe_section_t *last_section = NULL;

	const ut64 end = section_end(pdata, buf);

	for (ut64 offset = paddr; offset < end; offset += PE64_SIZEOF_RUNTIME_FUNCTION) {
		PE64_RUNTIME_FUNCTION rfcn = { 0 };
		if (!read_pe64_runtime_function_at(buf, offset, &rfcn, bin->big_endian) || !rfcn.BeginAddress) {
			break;
		}
		// the scopes are the ones of this function, also when its unwind info is of another one
		const ut32 begin = rfcn.BeginAddress;
		const ut32 func_end = rfcn.EndAddress;
		WinUnwindInfo info;
		ut64 data_offset = 0;
		const struct pe_section_t *section = read_unwind_info(bin, buf, last_section, &rfcn, &info, &data_offset);
		for (size_t depth = 0; section && info.Flags & PE64_UNW_FLAG_CHAININFO; depth++) {
			// the chained RUNTIME_FUNCTION follows the unwind codes
			if (depth >= PE64_MAX_UNWIND_CHAIN ||
				!read_pe64_runtime_function_at(buf, data_offset, &rfcn, bin->big_endian)) {
				section = NULL;
				break;
			}
			section = read_unwind_info(bin, buf, section, &rfcn, &info, &data_offset);
		}
		if (!section) {
			continue;
		}
		last_section = section;
		if (!(info.Flags & PE64_UNW_FLAG_EHANDLER)) {
			continue;
		}

		// the exception handler, then the scope table of __C_specific_handler
		ut32 handler = 0;
		PE64_SCOPE_TABLE tbl;
		if (!rz_buf_read_ble32_offset(buf, &data_offset, &handler, bin->big_endian) ||
			!rz_buf_read_ble32_offset(buf, &data_offset, &tbl.Count, bin->big_endian)) {
			continue;
		}
		const ut64 scopes_end = section_end(section, buf);
		if (scopes_end < PE64_SIZEOF_SCOPE_RECORD) {
			continue;
		}
		const ut64 last_scope_addr = scopes_end - PE64_SIZEOF_SCOPE_RECORD;
		PE64_SCOPE_RECORD scope;
		ut64 scopeRecOff = data_offset;
		for (ut32 i = 0; i < tbl.Count && scopeRecOff <= last_scope_addr; i++) {
			if (!read_pe64_scope_record(buf, &scopeRecOff, &scope, bin->big_endian)) {
				break;
			}
			if (scope.BeginAddress > scope.EndAddress || scope.BeginAddress == UT32_MAX || scope.EndAddress == UT32_MAX || !scope.BeginAddress || !scope.EndAddress) {
				break;
			}
			if (!(scope.BeginAddress >= begin - 1 && scope.BeginAddress < func_end && scope.EndAddress <= (ut64)func_end + 1 && scope.EndAddress > begin)) {
				continue;
			}
			if (!scope.JumpTarget) {
				// scope.HandlerAddress == __finally block
				scope.JumpTarget = scope.HandlerAddress;
				scope.HandlerAddress = 1;
			}
			PeException exception = {
				.source = begin,
				.from = scope.BeginAddress,
				.to = scope.EndAddress,
				.handler = scope.JumpTarget,
				.filter = scope.HandlerAddress,
				.has_filter = scope.HandlerAddress != 1,
			};
			if (!rz_vector_push(exceptions, &exception)) {
				return exceptions;
			}
		}
	}
	return exceptions;
}

/**
 * \brief Decodes the try/catch scopes of the exception data into the object
 * \param bin The PE object, with its final sections
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_exceptions)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->exceptions = read_exceptions(bin, buf);
}

typedef struct {
	ut32 root_rva;
	ut32 begin_rva;
	ut32 end_rva;
} Pe64ChainedRange;

static int cmp_pe64_chained_range(const void *a, const void *b, void *user) {
	(void)user;
	const Pe64ChainedRange *ca = a;
	const Pe64ChainedRange *cb = b;
	if (ca->root_rva != cb->root_rva) {
		return RZ_NUM_CMP(ca->root_rva, cb->root_rva);
	}
	return RZ_NUM_CMP(ca->begin_rva, cb->begin_rva);
}

static bool pe64_read_unwind_info_v12(
	RZ_NONNULL const PeObj *bin,
	RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_INOUT const struct pe_section_t **sec_cache,
	ut32 unwind_rva,
	RZ_OUT WinUnwindInfo *info,
	RZ_OUT ut64 *out_codes_offset,
	RZ_OUT ut64 *out_sec_end) {
	const struct pe_section_t *sec = get_section(bin, *sec_cache, unwind_rva);
	if (!sec) {
		return false;
	}
	*sec_cache = sec;
	ut64 paddr = rva_to_paddr(sec, unwind_rva);
	ut64 sec_end = section_end(sec, buf);
	if (UT64_ADD_OVFCHK(paddr, PE64_SIZEOF_UNWIND_INFO_HEADER) ||
		paddr + PE64_SIZEOF_UNWIND_INFO_HEADER > sec_end ||
		!windows_unwind_info_read(info, buf, &paddr) ||
		(info->Version != 1 && info->Version != 2)) {
		return false;
	}
	*out_codes_offset = paddr;
	*out_sec_end = sec_end;
	return true;
}

static bool pe64_read_runtime_function_at_rva(
	RZ_NONNULL const PeObj *bin,
	RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_INOUT const struct pe_section_t **sec_cache,
	ut32 target_rva,
	RZ_OUT PE64_RUNTIME_FUNCTION *out) {
	const struct pe_section_t *sec = get_section(bin, *sec_cache, target_rva);
	if (!sec) {
		return false;
	}
	*sec_cache = sec;
	ut64 paddr = rva_to_paddr(sec, target_rva);
	ut64 sec_end = section_end(sec, buf);
	if (UT64_ADD_OVFCHK(paddr, PE64_SIZEOF_RUNTIME_FUNCTION) ||
		paddr + PE64_SIZEOF_RUNTIME_FUNCTION > sec_end) {
		return false;
	}
	return read_pe64_runtime_function_at(buf, paddr, out, bin->big_endian);
}

static ut32 pe64_chained_root_rva(
	RZ_NONNULL const PeObj *bin,
	RZ_BORROW RZ_NONNULL RzBuffer *buf,
	RZ_INOUT const struct pe_section_t **sec_cache,
	RZ_NONNULL const PE64_RUNTIME_FUNCTION *start_rfcn) {
	PE64_RUNTIME_FUNCTION cur = *start_rfcn;
	for (ut32 depth = 0; depth < PE64_MAX_UNWIND_CHAIN; depth++) {
		if (cur.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT) {
			ut32 target_rva = cur.UnwindData & ~PE64_RUNTIME_FUNCTION_INDIRECT;
			PE64_RUNTIME_FUNCTION parent = { 0 };
			if (!target_rva ||
				!pe64_read_runtime_function_at_rva(bin, buf, sec_cache, target_rva, &parent) ||
				!parent.BeginAddress) {
				return 0;
			}
			cur = parent;
			if (!(cur.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT)) {
				WinUnwindInfo info;
				ut64 codes_off = 0, unwind_sec_end = 0;
				if (!pe64_read_unwind_info_v12(bin, buf, sec_cache, cur.UnwindData, &info, &codes_off, &unwind_sec_end)) {
					return 0;
				}
				if (!(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
					return cur.BeginAddress;
				}
			}
			continue;
		}
		WinUnwindInfo info;
		ut64 codes_off = 0, unwind_sec_end = 0;
		if (!pe64_read_unwind_info_v12(bin, buf, sec_cache, cur.UnwindData, &info, &codes_off, &unwind_sec_end)) {
			return 0;
		}
		if (!(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
			return cur.BeginAddress;
		}
		ut64 chain_off = windows_unwind_info_data_offset(codes_off, &info);
		PE64_RUNTIME_FUNCTION parent = { 0 };
		if (chain_off > unwind_sec_end || unwind_sec_end - chain_off < PE64_SIZEOF_RUNTIME_FUNCTION ||
			!read_pe64_runtime_function_at(buf, chain_off, &parent, bin->big_endian) ||
			!parent.BeginAddress) {
			return 0;
		}
		cur = parent;
	}
	return 0;
}

static RzVector /*<RzInterval>*/ *pe64_arm64_function_ranges(
	RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf,
	ut64 paddr, ut64 end, ut64 base_addr,
	RZ_OWN RzVector /*<RzInterval>*/ *res) {
	const struct pe_section_t *unwind_data_section = NULL;
	const struct pe_section_t *code_section = NULL;

	for (ut64 offset = paddr; offset <= end && end - offset >= PE64_ARM64_PDATA_ENTRY_SIZE; offset += PE64_ARM64_PDATA_ENTRY_SIZE) {
		ut32 begin_rva = 0, unwind_data = 0;
		ut64 pos = offset;
		if (!rz_buf_read_ble32_offset(buf, &pos, &begin_rva, bin->big_endian) ||
			!rz_buf_read_ble32_offset(buf, &pos, &unwind_data, bin->big_endian)) {
			break;
		}
		if (!begin_rva) {
			break;
		}
		ut32 flag = unwind_data & PE64_ARM64_PDATA_FLAG_MASK;
		ut64 func_len = 0;
		switch (flag) {
		case PE64_ARM64_PDATA_FLAG_PACKED:
			func_len = (ut64)((unwind_data >> PE64_ARM64_PDATA_PACKED_LEN_SHIFT) & PE64_ARM64_PDATA_PACKED_LEN_MASK) * PE64_ARM64_INSN_SIZE;
			break;
		case PE64_ARM64_PDATA_FLAG_XDATA: {
			ut32 xdata_rva = unwind_data & ~PE64_ARM64_PDATA_FLAG_MASK;
			if (!xdata_rva) {
				rz_warn_if_reached();
				continue;
			}
			unwind_data_section = get_section(bin, unwind_data_section, xdata_rva);
			if (!unwind_data_section) {
				rz_warn_if_reached();
				continue;
			}
			ut64 xdata_paddr = rva_to_paddr(unwind_data_section, xdata_rva);
			ut64 xdata_sec_end = section_end(unwind_data_section, buf);
			if (UT64_ADD_OVFCHK(xdata_paddr, PE64_ARM64_XDATA_HEADER_SIZE)) {
				goto error;
			}
			if (xdata_paddr + PE64_ARM64_XDATA_HEADER_SIZE > xdata_sec_end) {
				rz_warn_if_reached();
				continue;
			}
			ut32 hdr = 0;
			if (!rz_buf_read_ble32_offset(buf, &xdata_paddr, &hdr, bin->big_endian)) {
				rz_warn_if_reached();
				continue;
			}
			ut32 xdata_vers = (hdr >> PE64_ARM64_XDATA_VERS_SHIFT) & PE64_ARM64_XDATA_VERS_MASK;
			if (xdata_vers != 0) {
				continue;
			}
			func_len = (ut64)(hdr & PE64_ARM64_XDATA_LEN_MASK) * PE64_ARM64_INSN_SIZE;
			break;
		}
		default:
			break;
		}
		if (!func_len) {
			continue;
		}
		if (UT64_ADD_OVFCHK(begin_rva, func_len)) {
			goto error;
		}
		ut64 end_rva = begin_rva + func_len;
		code_section = get_section(bin, code_section, begin_rva);
		if (!code_section || !(code_section->perm & PE_IMAGE_SCN_MEM_EXECUTE)) {
			continue;
		}
		if (UT64_ADD_OVFCHK(code_section->vaddr, code_section->vsize)) {
			goto error;
		}
		if (end_rva > (ut64)code_section->vaddr + code_section->vsize) {
			continue;
		}
		if (UT64_ADD_OVFCHK(base_addr, begin_rva) ||
			UT64_ADD_OVFCHK(base_addr, end_rva)) {
			goto error;
		}
		RzInterval fr = { .addr = base_addr + begin_rva, .size = func_len };
		if (!rz_vector_push(res, &fr)) {
			rz_vector_free(res);
			return NULL;
		}
	}
	return res;
error:
	rz_warn_if_reached();
	rz_vector_free(res);
	return NULL;
}

/**
 * \brief Recovers function address ranges from the PE32+ .pdata exception directory
 * \param bin The PE object
 * \param buf The buffer
 * \param base_addr Base virtual address to relocate RVAs against
 * \return Vector of RzInterval entries, or NULL when unavailable or unsupported
 */
RZ_IPI RZ_OWN RzVector /*<RzInterval>*/ *PE_(bin_pe_get_function_ranges)(
	RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 base_addr) {
	rz_return_val_if_fail(bin && buf, NULL);
	if (!bin->nt_headers || !bin->optional_header) {
		rz_warn_if_reached();
		return NULL;
	}
	const ut16 machine = bin->nt_headers->file_header.Machine;
	if (machine != PE_IMAGE_FILE_MACHINE_AMD64 && machine != PE_IMAGE_FILE_MACHINE_ARM64) {
		RZ_LOG_WARN("pe64: unsupported machine 0x%" PFMT32x " for .pdata function ranges\n", (ut32)machine);
		return NULL;
	}
	if (bin->optional_header->NumberOfRvaAndSizes <= PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
		return NULL;
	}
	const PE_(image_data_directory) *expdir = &bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (!expdir->VirtualAddress || !expdir->Size) {
		return NULL;
	}
	if (!bin->sections || bin->num_sections < 1) {
		rz_warn_if_reached();
		return NULL;
	}

	const struct pe_section_t *pdata = get_section(bin, NULL, expdir->VirtualAddress);
	if (!pdata) {
		rz_warn_if_reached();
		return NULL;
	}
	const ut64 paddr = rva_to_paddr(pdata, expdir->VirtualAddress);
	const ut64 buf_size = rz_buf_size(buf);
	if (buf_size == UT64_MAX || paddr >= buf_size) {
		rz_warn_if_reached();
		return NULL;
	}

	RzVector /*<RzInterval>*/ *res = rz_vector_new(sizeof(RzInterval), NULL, NULL);
	if (!res) {
		return NULL;
	}

	HtUU *primary_by_rva = NULL;
	RzVector /*<Pe64ChainedRange>*/ chained;
	rz_vector_init(&chained, sizeof(Pe64ChainedRange), NULL, NULL);

	if (UT64_ADD_OVFCHK(paddr, expdir->Size)) {
		goto error;
	}
	const ut64 dir_end = paddr + expdir->Size;
	const ut64 sec_end = section_end(pdata, buf);
	const ut64 end = RZ_MIN(buf_size, RZ_MIN(dir_end, sec_end));

	if (machine == PE_IMAGE_FILE_MACHINE_ARM64) {
		rz_vector_fini(&chained);
		return pe64_arm64_function_ranges(bin, buf, paddr, end, base_addr, res);
	}

	const struct pe_section_t *code_section = NULL;
	const struct pe_section_t *unwind_data_section = NULL;
	primary_by_rva = ht_uu_new();

	for (ut64 offset = paddr; offset <= end && end - offset >= PE64_SIZEOF_RUNTIME_FUNCTION; offset += PE64_SIZEOF_RUNTIME_FUNCTION) {
		PE64_RUNTIME_FUNCTION rfcn = { 0 };
		if (!read_pe64_runtime_function_at(buf, offset, &rfcn, bin->big_endian)) {
			break;
		}
		if (!rfcn.BeginAddress) {
			break;
		}
		if (rfcn.EndAddress <= rfcn.BeginAddress) {
			continue;
		}
		code_section = get_section(bin, code_section, rfcn.BeginAddress);
		if (!code_section || !(code_section->perm & PE_IMAGE_SCN_MEM_EXECUTE)) {
			continue;
		}
		if (UT64_ADD_OVFCHK(code_section->vaddr, code_section->vsize)) {
			goto error;
		}
		if (rfcn.EndAddress > (ut64)code_section->vaddr + code_section->vsize) {
			continue;
		}
		if (UT64_ADD_OVFCHK(base_addr, rfcn.BeginAddress) ||
			UT64_ADD_OVFCHK(base_addr, rfcn.EndAddress)) {
			goto error;
		}
		bool is_chained = (rfcn.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT) != 0;
		if (!is_chained) {
			WinUnwindInfo info;
			ut64 codes_off = 0, unwind_sec_end = 0;
			if (pe64_read_unwind_info_v12(bin, buf, &unwind_data_section, rfcn.UnwindData, &info, &codes_off, &unwind_sec_end) &&
				(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
				is_chained = true;
			}
		}
		if (is_chained) {
			ut32 root_rva = pe64_chained_root_rva(bin, buf, &unwind_data_section, &rfcn);
			if (root_rva) {
				Pe64ChainedRange ch = {
					.root_rva = root_rva,
					.begin_rva = rfcn.BeginAddress,
					.end_rva = rfcn.EndAddress,
				};
				rz_vector_push(&chained, &ch);
			}
			continue;
		}
		RzInterval fr = {
			.addr = base_addr + rfcn.BeginAddress,
			.size = (ut64)(rfcn.EndAddress - rfcn.BeginAddress),
		};
		ut64 idx = rz_vector_len(res);
		if (!rz_vector_push(res, &fr)) {
			rz_vector_fini(&chained);
			ht_uu_free(primary_by_rva);
			rz_vector_free(res);
			return NULL;
		}
		if (primary_by_rva) {
			ht_uu_insert(primary_by_rva, rfcn.BeginAddress, idx);
		}
	}

	if (primary_by_rva && !rz_vector_empty(&chained)) {
		rz_vector_sort(&chained, cmp_pe64_chained_range, false, NULL);
		Pe64ChainedRange *ch;
		rz_vector_foreach (&chained, ch) {
			bool found = false;
			ut64 idx = ht_uu_find(primary_by_rva, ch->root_rva, &found);
			if (!found || idx >= rz_vector_len(res)) {
				continue;
			}
			RzInterval *fr = rz_vector_index_ptr(res, idx);
			if (!fr || !fr->size) {
				continue;
			}
			ut64 fr_end = fr->addr + fr->size;
			ut64 c_start = base_addr + ch->begin_rva;
			ut64 c_end = base_addr + ch->end_rva;
			if (c_start >= fr->addr && c_start <= fr_end) {
				if (c_end > fr_end) {
					fr->size = c_end - fr->addr;
				}
			} else {
				/* Non-contiguous hot/cold split: leave upper bound open */
				fr->size = 0;
			}
		}
	}
	rz_vector_fini(&chained);
	ht_uu_free(primary_by_rva);
	return res;
error:
	rz_warn_if_reached();
	rz_vector_fini(&chained);
	ht_uu_free(primary_by_rva);
	rz_vector_free(res);
	return NULL;
}
