// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pe_structs.c
 * Writers of the PE/COFF structures of pe_specs.h, with the RzBuffer offset API: each
 * writer writes the fields at the offset and moves past them.
 *
 * The DOS header, the file header, the data directories and the section headers are
 * the same in PE32 and PE32+; the optional header and the NT headers have a pe32_ and a
 * pe64_ writer.
 */

#include "pe_structs.h"

/**
 * \brief Writes Pe32_image_dos_header: MS-DOS header at the start of the file, also Pe64_image_dos_header
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_image_dos_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_dos_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble16_offset(b, offset, s->e_magic, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_cblp, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_cp, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_crlc, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_cparhdr, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_minalloc, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_maxalloc, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_ss, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_sp, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_csum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_ip, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_cs, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_lfarlc, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_ovno, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res[0], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res[1], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res[2], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res[3], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_oemid, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_oeminfo, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[0], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[1], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[2], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[3], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[4], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[5], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[6], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[7], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[8], big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_res2[9], big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_lfanew, big_endian);
}

/**
 * \brief Writes Pe32_image_file_header: COFF file header, also Pe64_image_file_header
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_image_file_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_file_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble16_offset(b, offset, s->Machine, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->NumberOfSections, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->TimeDateStamp, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->PointerToSymbolTable, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->NumberOfSymbols, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->SizeOfOptionalHeader, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->Characteristics, big_endian);
}

/**
 * \brief Writes Pe32_image_data_directory: data directory of the optional header, also Pe64_image_data_directory
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_image_data_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_data_directory *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->VirtualAddress, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->Size, big_endian);
}

/**
 * \brief Writes Pe32_image_optional_header: optional header of PE32 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_pe32_image_optional_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_optional_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble16_offset(b, offset, s->Magic, big_endian) &&
		rz_buf_write8_offset(b, offset, s->MajorLinkerVersion) &&
		rz_buf_write8_offset(b, offset, s->MinorLinkerVersion) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfCode, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfInitializedData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfUninitializedData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->AddressOfEntryPoint, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->BaseOfCode, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->BaseOfData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->ImageBase, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SectionAlignment, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->FileAlignment, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorOperatingSystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorOperatingSystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorImageVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorImageVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorSubsystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorSubsystemVersion, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->Win32VersionValue, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfImage, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfHeaders, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->CheckSum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->Subsystem, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->DllCharacteristics, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfStackReserve, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfStackCommit, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfHeapReserve, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfHeapCommit, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->LoaderFlags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->NumberOfRvaAndSizes, big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[0], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[1], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[2], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[3], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[4], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[5], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[6], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[7], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[8], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[9], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[10], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[11], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[12], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[13], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[14], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[15], big_endian);
}

/**
 * \brief Writes Pe64_image_optional_header: optional header of PE32+ files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_pe64_image_optional_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe64_image_optional_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble16_offset(b, offset, s->Magic, big_endian) &&
		rz_buf_write8_offset(b, offset, s->MajorLinkerVersion) &&
		rz_buf_write8_offset(b, offset, s->MinorLinkerVersion) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfCode, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfInitializedData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfUninitializedData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->AddressOfEntryPoint, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->BaseOfCode, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->ImageBase, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SectionAlignment, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->FileAlignment, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorOperatingSystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorOperatingSystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorImageVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorImageVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MajorSubsystemVersion, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->MinorSubsystemVersion, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->Win32VersionValue, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfImage, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfHeaders, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->CheckSum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->Subsystem, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->DllCharacteristics, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->SizeOfStackReserve, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->SizeOfStackCommit, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->SizeOfHeapReserve, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->SizeOfHeapCommit, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->LoaderFlags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->NumberOfRvaAndSizes, big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[0], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[1], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[2], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[3], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[4], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[5], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[6], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[7], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[8], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[9], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[10], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[11], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[12], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[13], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[14], big_endian) &&
		pe_write_image_data_directory(b, offset, &s->DataDirectory[15], big_endian);
}

/**
 * \brief Writes Pe32_image_nt_headers: PE signature, file header and optional header of PE32 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_pe32_image_nt_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_nt_headers *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->Signature, big_endian) &&
		pe_write_image_file_header(b, offset, &s->file_header, big_endian) &&
		pe_write_pe32_image_optional_header(b, offset, &s->optional_header, big_endian);
}

/**
 * \brief Writes Pe64_image_nt_headers: PE signature, file header and optional header of PE32+ files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_pe64_image_nt_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe64_image_nt_headers *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->Signature, big_endian) &&
		pe_write_image_file_header(b, offset, &s->file_header, big_endian) &&
		pe_write_pe64_image_optional_header(b, offset, &s->optional_header, big_endian);
}

/**
 * \brief Writes Pe32_image_section_header: section header, also Pe64_image_section_header
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool pe_write_image_section_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_section_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_offset(b, offset, (ut8 *)s->Name, sizeof(s->Name)) &&
		rz_buf_write_ble32_offset(b, offset, s->Misc.VirtualSize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->VirtualAddress, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->SizeOfRawData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->PointerToRawData, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->PointerToRelocations, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->PointerToLinenumbers, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->NumberOfRelocations, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->NumberOfLinenumbers, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->Characteristics, big_endian);
}
