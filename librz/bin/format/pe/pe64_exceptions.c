// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pe64_exceptions.c
 * Decoder of the x64 exception data of PE32+ files: the RUNTIME_FUNCTION entries of the
 * exception directory, their UNWIND_INFO and the scope tables of __C_specific_handler.
 */

#define RZ_BIN_PE64 1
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
	if (!unwind_data_section || (rva < unwind_data_section->vaddr || rva > unwind_data_section->vaddr + unwind_data_section->vsize)) {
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
 * \brief Reads the scopes of the __C_specific_handler of the functions of the exception directory
 * \param bin The PE object
 * \param buf The buffer
 * \return The scopes, or NULL when the file has no exception directory
 *
 * Each RUNTIME_FUNCTION points to an UNWIND_INFO, which can be chained to the one of another
 * function; with an exception handler, the scope table follows its unwind codes.
 */
static RZ_OWN RzVector /*<PeException>*/ *read_exceptions(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (bin->optional_header->NumberOfRvaAndSizes < PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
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
	const struct pe_section_t *unwind_data_section = NULL;

	const ut64 end = RZ_MIN(rz_buf_size(buf), pdata->paddr + pdata->size);

	for (ut64 offset = paddr; offset < end; offset += PE64_SIZEOF_RUNTIME_FUNCTION) {
		PE64_RUNTIME_FUNCTION rfcn = { 0 };
		bool suc = read_pe64_runtime_function_at(buf, offset, &rfcn, bin->big_endian);
		if (!rfcn.BeginAddress) {
			break;
		}
		ut32 savedBeginOff = rfcn.BeginAddress;
		ut32 savedEndOff = rfcn.EndAddress;
		// an odd UnwindData points to another RUNTIME_FUNCTION
		for (size_t depth = 0; suc && rfcn.UnwindData & 1; depth++) {
			if (depth >= PE64_MAX_UNWIND_CHAIN) {
				suc = false;
				break;
			}
			ut64 paddr = rva_to_paddr(pdata, rfcn.UnwindData & ~1);
			suc = read_pe64_runtime_function_at(buf, paddr, &rfcn, bin->big_endian);
		}
		rfcn.BeginAddress = savedBeginOff;
		rfcn.EndAddress = savedEndOff;
		if (!suc) {
			continue;
		}
		unwind_data_section = get_section(bin, unwind_data_section, rfcn.UnwindData);
		if (!unwind_data_section) {
			continue;
		}
		ut64 unwind_data_paddr = rva_to_paddr(unwind_data_section, rfcn.UnwindData);
		if (unwind_data_paddr > unwind_data_section->paddr + unwind_data_section->size) {
			continue;
		}
		WinUnwindInfo info;
		ut64 codes_offset = unwind_data_paddr;
		suc = windows_unwind_info_read(&info, buf, &codes_offset);
		if (!suc || info.Version != 1 || (!(info.Flags & PE64_UNW_FLAG_EHANDLER) && !(info.Flags & PE64_UNW_FLAG_CHAININFO))) {
			continue;
		}
		ut64 exceptionDataOff = windows_unwind_info_data_offset(codes_offset, &info);

		if (info.Flags & PE64_UNW_FLAG_CHAININFO) {
			savedBeginOff = rfcn.BeginAddress;
			savedEndOff = rfcn.EndAddress;
			size_t chain_depth = 0;
			do {
				if (++chain_depth > PE64_MAX_UNWIND_CHAIN ||
					!read_pe64_runtime_function_at(buf, exceptionDataOff, &rfcn, bin->big_endian)) {
					break;
				}
				unwind_data_section = get_section(bin, unwind_data_section, rfcn.UnwindData);
				if (!unwind_data_section) {
					break;
				}
				unwind_data_paddr = rva_to_paddr(unwind_data_section, rfcn.UnwindData);
				codes_offset = unwind_data_paddr;
				suc = windows_unwind_info_read(&info, buf, &codes_offset);
				if (!suc || info.Version != 1) {
					break;
				}
				for (size_t depth = 0; suc && (unwind_data_paddr & 1); depth++) {
					if (depth >= PE64_MAX_UNWIND_CHAIN) {
						suc = false;
						break;
					}
					suc = read_pe64_runtime_function_at(buf, unwind_data_paddr & ~1, &rfcn, bin->big_endian);
					unwind_data_paddr = rva_to_paddr(unwind_data_section, rfcn.UnwindData);
				}
				if (!suc || info.Version != 1) {
					break;
				}
				exceptionDataOff = windows_unwind_info_data_offset(unwind_data_paddr + PE64_SIZEOF_UNWIND_INFO_HEADER, &info);
			} while (info.Flags & PE64_UNW_FLAG_CHAININFO);
			// the chain can end without the section of its last unwind info
			if (!unwind_data_section || !(info.Flags & PE64_UNW_FLAG_EHANDLER)) {
				continue;
			}
			rfcn.BeginAddress = savedBeginOff;
			rfcn.EndAddress = savedEndOff;
		}

		// the exception handler, then the scope table of __C_specific_handler
		ut32 handler = 0;
		PE64_SCOPE_TABLE tbl;
		if (!rz_buf_read_ble32_offset(buf, &exceptionDataOff, &handler, bin->big_endian) ||
			!rz_buf_read_ble32_offset(buf, &exceptionDataOff, &tbl.Count, bin->big_endian)) {
			continue;
		}
		const ut64 last_scope_addr = RZ_MIN(rz_buf_size(buf), unwind_data_section->paddr + unwind_data_section->size) - PE64_SIZEOF_SCOPE_RECORD;
		PE64_SCOPE_RECORD scope;
		ut64 scopeRecOff = exceptionDataOff;
		for (ut32 i = 0; i < tbl.Count && scopeRecOff <= last_scope_addr; i++) {
			if (!read_pe64_scope_record(buf, &scopeRecOff, &scope, bin->big_endian)) {
				break;
			}
			if (scope.BeginAddress > scope.EndAddress || scope.BeginAddress == UT32_MAX || scope.EndAddress == UT32_MAX || !scope.BeginAddress || !scope.EndAddress) {
				break;
			}
			if (!(scope.BeginAddress >= rfcn.BeginAddress - 1 && scope.BeginAddress < rfcn.EndAddress && scope.EndAddress <= rfcn.EndAddress + 1 && scope.EndAddress > rfcn.BeginAddress)) {
				continue;
			}
			if (!scope.JumpTarget) {
				// scope.HandlerAddress == __finally block
				scope.JumpTarget = scope.HandlerAddress;
				scope.HandlerAddress = 1;
			}
			PeException exception = {
				.source = rfcn.BeginAddress,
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
