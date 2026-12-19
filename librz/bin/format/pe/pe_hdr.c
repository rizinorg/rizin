// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

/**
 * \brief Reads the MS-DOS header
 * \param buf The buffer
 * \param offset The offset of the header, moved past it
 * \param header The header to fill
 * \return true on success, false when the buffer ends before the header
 */
RZ_IPI bool PE_(read_dos_header)(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_dos_header) * header) {
	rz_return_val_if_fail(buf && offset && header, false);
	return rz_buf_read_le16_offset(buf, offset, &header->e_magic) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_cblp) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_cp) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_crlc) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_cparhdr) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_minalloc) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_maxalloc) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_ss) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_sp) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_csum) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_ip) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_cs) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_lfarlc) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_ovno) &&
		rz_buf_read_le16_array_offset(buf, offset, header->e_res, RZ_ARRAY_SIZE(header->e_res)) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_oemid) &&
		rz_buf_read_le16_offset(buf, offset, &header->e_oeminfo) &&
		rz_buf_read_le16_array_offset(buf, offset, header->e_res2, RZ_ARRAY_SIZE(header->e_res2)) &&
		rz_buf_read_le32_offset(buf, offset, &header->e_lfanew);
}

/**
 * \brief Reads a data directory of the optional header
 */
static bool read_data_directory(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_data_directory) * dir) {
	return rz_buf_read_le32_offset(buf, offset, &dir->VirtualAddress) &&
		rz_buf_read_le32_offset(buf, offset, &dir->Size);
}

/**
 * \brief Reads the NT headers up to the data directories
 */
static bool read_nt_headers_aux(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_nt_headers) * headers) {
	return rz_buf_read_le32_offset(buf, offset, &headers->Signature) &&
		rz_buf_read_le16_offset(buf, offset, &headers->file_header.Machine) &&
		rz_buf_read_le16_offset(buf, offset, &headers->file_header.NumberOfSections) &&
		rz_buf_read_le32_offset(buf, offset, &headers->file_header.TimeDateStamp) &&
		rz_buf_read_le32_offset(buf, offset, &headers->file_header.PointerToSymbolTable) &&
		rz_buf_read_le32_offset(buf, offset, &headers->file_header.NumberOfSymbols) &&
		rz_buf_read_le16_offset(buf, offset, &headers->file_header.SizeOfOptionalHeader) &&
		rz_buf_read_le16_offset(buf, offset, &headers->file_header.Characteristics) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.Magic) &&
		rz_buf_read8_offset(buf, offset, &headers->optional_header.MajorLinkerVersion) &&
		rz_buf_read8_offset(buf, offset, &headers->optional_header.MinorLinkerVersion) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfCode) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfInitializedData) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfUninitializedData) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.AddressOfEntryPoint) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.BaseOfCode) &&
#ifdef RZ_BIN_PE64
		rz_buf_read_le64_offset(buf, offset, &headers->optional_header.ImageBase) &&
#else
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.BaseOfData) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.ImageBase) &&
#endif
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SectionAlignment) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.FileAlignment) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MajorOperatingSystemVersion) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MinorOperatingSystemVersion) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MajorImageVersion) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MinorImageVersion) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MajorSubsystemVersion) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.MinorSubsystemVersion) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.Win32VersionValue) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfImage) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfHeaders) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.CheckSum) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.Subsystem) &&
		rz_buf_read_le16_offset(buf, offset, &headers->optional_header.DllCharacteristics) &&
#ifdef RZ_BIN_PE64
		rz_buf_read_le64_offset(buf, offset, &headers->optional_header.SizeOfStackReserve) &&
		rz_buf_read_le64_offset(buf, offset, &headers->optional_header.SizeOfStackCommit) &&
		rz_buf_read_le64_offset(buf, offset, &headers->optional_header.SizeOfHeapReserve) &&
		rz_buf_read_le64_offset(buf, offset, &headers->optional_header.SizeOfHeapCommit) &&
#else
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfStackReserve) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfStackCommit) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfHeapReserve) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.SizeOfHeapCommit) &&
#endif
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.LoaderFlags) &&
		rz_buf_read_le32_offset(buf, offset, &headers->optional_header.NumberOfRvaAndSizes);
}

/**
 * \brief Reads the NT headers: the signature, the file header and the optional header
 * \param buf The buffer
 * \param offset The offset of the headers, moved past them
 * \param headers The headers to fill
 * \return true on success, false when the buffer ends before the headers
 */
RZ_IPI bool PE_(read_nt_headers)(RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_nt_headers) * headers) {
	rz_return_val_if_fail(buf && offset && headers, false);
	if (!read_nt_headers_aux(buf, offset, headers)) {
		return false;
	}
	for (size_t i = 0; i < PE_IMAGE_DIRECTORY_ENTRIES; i++) {
		if (!read_data_directory(buf, offset, &headers->optional_header.DataDirectory[i])) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Clears the data directories that the file does not have
 * \param headers The NT headers
 *
 * The 16 entries are always read, so the ones after the table are whatever follows it in the
 * file, often the section headers. An entry is in the table when one of these covers it:
 * - NumberOfRvaAndSizes: "The number of data-directory entries in the remainder of the
 *   optional header. Each describes a location and size." (PE format documentation of
 *   Microsoft). Tiny files have their directories here, with a SizeOfOptionalHeader of 0.
 * - SizeOfOptionalHeader: the section headers start after it, so the entry is not one of
 *   them. The .NET loader reads the CLR directory even when NumberOfRvaAndSizes does not
 *   count it, which is used to hide that a file is a .NET one (bins/pe/tinynet.exe).
 */
static void clear_missing_data_directories(RZ_NONNULL RZ_INOUT PE_(image_nt_headers) * headers) {
	PE_(image_optional_header) *optional_header = &headers->optional_header;
	// the directories are the last field of the optional header
	const size_t table_offset = sizeof(*optional_header) - sizeof(optional_header->DataDirectory);
	const size_t header_size = headers->file_header.SizeOfOptionalHeader;
	const size_t fitting = header_size > table_offset ? (header_size - table_offset) / sizeof(PE_(image_data_directory)) : 0;
	for (size_t i = RZ_MAX(fitting, optional_header->NumberOfRvaAndSizes); i < PE_IMAGE_DIRECTORY_ENTRIES; i++) {
		optional_header->DataDirectory[i].VirtualAddress = 0;
		optional_header->DataDirectory[i].Size = 0;
	}
}

/**
 * \brief Returns whether a COFF machine value is a recognized PE machine type
 */
static bool is_valid_pe_machine(ut16 machine) {
	static const ut16 valid_machines[] = {
		PE_IMAGE_FILE_MACHINE_I386,
		PE_IMAGE_FILE_MACHINE_AMD64,
		PE_IMAGE_FILE_MACHINE_ARM,
		PE_IMAGE_FILE_MACHINE_ARMNT,
		PE_IMAGE_FILE_MACHINE_ARM64,
		PE_IMAGE_FILE_MACHINE_IA64,
		PE_IMAGE_FILE_MACHINE_THUMB,
		PE_IMAGE_FILE_MACHINE_ALPHA,
		PE_IMAGE_FILE_MACHINE_ALPHA64,
		PE_IMAGE_FILE_MACHINE_AM33,
		PE_IMAGE_FILE_MACHINE_CEE,
		PE_IMAGE_FILE_MACHINE_CEF,
		PE_IMAGE_FILE_MACHINE_EBC,
		PE_IMAGE_FILE_MACHINE_LOONGARCH32,
		PE_IMAGE_FILE_MACHINE_LOONGARCH64,
		PE_IMAGE_FILE_MACHINE_M32R,
		PE_IMAGE_FILE_MACHINE_M68K,
		PE_IMAGE_FILE_MACHINE_MIPS16,
		PE_IMAGE_FILE_MACHINE_MIPSFPU,
		PE_IMAGE_FILE_MACHINE_MIPSFPU16,
		PE_IMAGE_FILE_MACHINE_POWERPC,
		PE_IMAGE_FILE_MACHINE_POWERPCFP,
		PE_IMAGE_FILE_MACHINE_POWERPCBE,
		PE_IMAGE_FILE_MACHINE_R10000,
		PE_IMAGE_FILE_MACHINE_R3000,
		PE_IMAGE_FILE_MACHINE_R4000,
		PE_IMAGE_FILE_MACHINE_SH3,
		PE_IMAGE_FILE_MACHINE_SH3DSP,
		PE_IMAGE_FILE_MACHINE_SH3E,
		PE_IMAGE_FILE_MACHINE_SH4,
		PE_IMAGE_FILE_MACHINE_SH5,
		PE_IMAGE_FILE_MACHINE_TRICORE,
		PE_IMAGE_FILE_MACHINE_WCEMIPSV2,
		PE_IMAGE_FILE_MACHINE_RISCV32,
		PE_IMAGE_FILE_MACHINE_RISCV64,
		PE_IMAGE_FILE_MACHINE_RISCV128,
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(valid_machines); i++) {
		if (machine == valid_machines[i]) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Returns whether a 32-bit integer is a non-zero power of two
 */
static inline bool is_power_of_two_u32(ut32 v) {
	return v != 0 && (v & (v - 1)) == 0;
}

/**
 * \brief Checks whether an intact embedded MZ header precedes nt_offset at a non-zero offset
 * \param buf The buffer
 * \param nt_offset Candidate NT header offset
 * \return true when an embedded PE with an intact MZ header points to nt_offset
 */
static bool has_embedded_dos_header(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 nt_offset) {
	ut64 scan_end = RZ_MIN(nt_offset, (ut64)PE_WIPED_NT_MAX_OFFSET);
	ut8 prefix[PE_WIPED_NT_MAX_OFFSET];
	st64 n = rz_buf_read_at(buf, 0, prefix, scan_end);
	for (st64 k = 1; k + PE_DOS_HEADER_SIZE <= n; k++) {
		if (rz_read_le16(prefix + k) == PE_DOS_MAGIC_LE) {
			ut32 nested_lfanew = rz_read_le32(prefix + k + PE_DOS_HEADER_LFANEW_OFFSET);
			if ((ut64)k + nested_lfanew == nt_offset) {
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief Strictly validates a candidate NT header for wiped-DOS-header PE recovery
 * \param buf The buffer
 * \param buf_size Total size of buf
 * \param nt_off Candidate offset of the NT header
 * \return true when nt_off holds a consistent PE/PE+ header with valid sections
 */
static bool validate_wiped_nt_header(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 buf_size, ut64 nt_off) {
	if (nt_off < PE_WIPED_NT_MIN_OFFSET || nt_off >= buf_size) {
		return false;
	}
	PE_(image_nt_headers)
	hdr = { 0 };
	ut64 cursor = nt_off;
	if (!PE_(read_nt_headers)(buf, &cursor, &hdr)) {
		return false;
	}
	if (hdr.Signature != PE_NT_SIGNATURE_LE ||
		!is_valid_pe_machine(hdr.file_header.Machine) ||
		hdr.file_header.NumberOfSections < 1 ||
		hdr.file_header.NumberOfSections > PE_WIPED_MAX_SECTIONS ||
		hdr.file_header.SizeOfOptionalHeader < PE_IMAGE_OPTIONAL_HEADER_DIRECTORIES_OFFSET ||
		hdr.file_header.SizeOfOptionalHeader > PE_WIPED_MAX_OPT_HEADER_SIZE ||
		hdr.optional_header.Magic != PE_EXPECTED_OPTIONAL_MAGIC) {
		return false;
	}
	ut32 sa = hdr.optional_header.SectionAlignment;
	ut32 fa = hdr.optional_header.FileAlignment;
	if (!is_power_of_two_u32(sa) || !is_power_of_two_u32(fa) || sa < fa) {
		return false;
	}
	ut64 sect_off = nt_off + PE_OPT_HEADER_MAGIC_OFFSET + hdr.file_header.SizeOfOptionalHeader;
	ut64 sect_end = sect_off + (ut64)hdr.file_header.NumberOfSections * PE_IMAGE_SIZEOF_SECTION_HEADER;
	if (sect_end > buf_size ||
		hdr.optional_header.SizeOfImage == 0 ||
		hdr.optional_header.SizeOfImage < hdr.optional_header.SizeOfHeaders ||
		hdr.optional_header.SizeOfHeaders < sect_end) {
		return false;
	}
	bool has_valid_section = false;
	for (ut16 i = 0; i < hdr.file_header.NumberOfSections; i++) {
		PE_(image_section_header)
		sh = { 0 };
		ut64 sh_off = sect_off + (ut64)i * PE_IMAGE_SIZEOF_SECTION_HEADER;
		if (PE_(read_image_section_header)(buf, &sh_off, &sh) &&
			sh.VirtualAddress > 0 && (sh.Misc.VirtualSize > 0 || sh.SizeOfRawData > 0)) {
			has_valid_section = true;
			break;
		}
	}
	return has_valid_section && !has_embedded_dos_header(buf, nt_off);
}

/**
 * \brief Recovers the NT header offset when the MS-DOS header was wiped or overwritten
 * \param buf The buffer (caller already verified offset 0 does not hold MZ)
 * \param nt_offset Receives the recovered NT header offset on success
 * \return true when a valid PE/PE+ NT header was recovered without an intact MZ magic
 */
RZ_IPI bool PE_(bin_pe_find_wiped_nt_header)(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_OUT ut64 *nt_offset) {
	rz_return_val_if_fail(buf && nt_offset, false);
	ut64 buf_size = rz_buf_size(buf);
	if (buf_size < PE_WIPED_NT_MIN_OFFSET + PE_OPT_HEADER_MAGIC_OFFSET + sizeof(ut16)) {
		return false;
	}
	// Fast path: MZ magic wiped while e_lfanew remains intact
	ut32 e_lfanew = 0;
	ut64 offset = PE_DOS_HEADER_LFANEW_OFFSET;
	if (rz_buf_read_le32_offset(buf, &offset, &e_lfanew) &&
		validate_wiped_nt_header(buf, buf_size, e_lfanew)) {
		*nt_offset = e_lfanew;
		return true;
	}
	// Scan standard aligned offsets [0x40, 0x400) for PE\0\0
	ut64 max_off = RZ_MIN((ut64)PE_WIPED_NT_MAX_OFFSET, buf_size);
	size_t scan_len = max_off - PE_WIPED_NT_MIN_OFFSET;
	ut8 scan_buf[PE_WIPED_NT_MAX_OFFSET];
	st64 n = rz_buf_read_at(buf, PE_WIPED_NT_MIN_OFFSET, scan_buf, scan_len);
	for (st64 pos = 0; pos + PE_NT_SIGNATURE_FIELD_SIZE <= n; pos += PE_NT_HEADER_ALIGNMENT) {
		if (rz_read_le32(scan_buf + pos) == PE_NT_SIGNATURE_LE) {
			ut64 cand = PE_WIPED_NT_MIN_OFFSET + (ut64)pos;
			if (validate_wiped_nt_header(buf, buf_size, cand)) {
				*nt_offset = cand;
				return true;
			}
		}
	}
	return false;
}

RZ_IPI bool PE_(bin_pe_init_hdr)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!(bin->dos_header = malloc(sizeof(PE_(image_dos_header))))) {
		rz_sys_perror("malloc (dos header)");
		return false;
	}
	ut64 offset = 0;
	if (!PE_(read_dos_header)(buf, &offset, bin->dos_header)) {
		RZ_LOG_INFO("read (dos header)\n");
		return false;
	}
	sdb_num_set(bin->kv, "pe_dos_header.offset", 0);
	sdb_set(bin->kv, "pe_dos_header.format", "[2]zx2x2x2x2x2x2x2x2x2x2x2x2x2[4]x2x2x2[10]x2x"
						 " e_magic e_cblp e_cp e_crlc e_cparhdr e_minalloc e_maxalloc"
						 " e_ss e_sp e_csum e_ip e_cs e_lfarlc e_ovno e_res e_oemid"
						 " e_oeminfo e_res2 e_lfanew");
	ut64 nt_offset = bin->dos_header->e_lfanew;
	if (bin->dos_header->e_magic != PE_DOS_MAGIC_LE) {
		if (!PE_(bin_pe_find_wiped_nt_header)(buf, &nt_offset)) {
			return false;
		}
		bin->wiped_dos_header = true;
		RZ_LOG_INFO("pe: recovered NT header at 0x%" PFMT64x " with wiped DOS header\n", nt_offset);
	} else if (nt_offset > bin->size) {
		RZ_LOG_INFO("Invalid e_lfanew field\n");
		return false;
	}
	if (!(bin->nt_headers = malloc(sizeof(PE_(image_nt_headers))))) {
		rz_sys_perror("malloc (nt header)");
		return false;
	}
	bin->nt_header_offset = nt_offset;
	offset = nt_offset;
	if (!PE_(read_nt_headers)(buf, &offset, bin->nt_headers)) {
		RZ_LOG_INFO("read (nt header)\n");
		return false;
	}
	clear_missing_data_directories(bin->nt_headers);
	sdb_set(bin->kv, "pe_magic.cparse", "enum pe_magic { IMAGE_NT_OPTIONAL_HDR32_MAGIC=0x10b, IMAGE_NT_OPTIONAL_HDR64_MAGIC=0x20b, IMAGE_ROM_OPTIONAL_HDR_MAGIC=0x107 };");
	sdb_set(bin->kv, "pe_subsystem.cparse", "enum pe_subsystem { IMAGE_SUBSYSTEM_UNKNOWN=0, IMAGE_SUBSYSTEM_NATIVE=1, IMAGE_SUBSYSTEM_WINDOWS_GUI=2, "
						" IMAGE_SUBSYSTEM_WINDOWS_CUI=3, IMAGE_SUBSYSTEM_OS2_CUI=5, IMAGE_SUBSYSTEM_POSIX_CUI=7, IMAGE_SUBSYSTEM_WINDOWS_CE_GUI=9, "
						" IMAGE_SUBSYSTEM_EFI_APPLICATION=10, IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER=11, IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER=12, "
						" IMAGE_SUBSYSTEM_EFI_ROM=13, IMAGE_SUBSYSTEM_XBOX=14, IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION=16 };");
	sdb_set(bin->kv, "pe_dllcharacteristics.cparse", "enum pe_dllcharacteristics { IMAGE_LIBRARY_PROCESS_INIT=0x0001, IMAGE_LIBRARY_PROCESS_TERM=0x0002, "
							 " IMAGE_LIBRARY_THREAD_INIT=0x0004, IMAGE_LIBRARY_THREAD_TERM=0x0008, IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA=0x0020, "
							 " IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE=0x0040, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY=0x0080, "
							 " IMAGE_DLLCHARACTERISTICS_NX_COMPAT=0x0100, IMAGE_DLLCHARACTERISTICS_NO_ISOLATION=0x0200,IMAGE_DLLCHARACTERISTICS_NO_SEH=0x0400, "
							 " IMAGE_DLLCHARACTERISTICS_NO_BIND=0x0800, IMAGE_DLLCHARACTERISTICS_APPCONTAINER=0x1000, IMAGE_DLLCHARACTERISTICS_WDM_DRIVER=0x2000, "
							 " IMAGE_DLLCHARACTERISTICS_GUARD_CF=0x4000, IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE=0x8000};");
#if RZ_BIN_PE64
	sdb_num_set(bin->kv, "pe_nt_image_headers64.offset", bin->nt_header_offset);
	sdb_set(bin->kv, "pe_nt_image_headers64.format", "[4]z?? signature (pe_image_file_header)fileHeader (pe_image_optional_header64)optionalHeader");
	sdb_set(bin->kv, "pe_image_optional_header64.format", "[2]Ex1x1x4x4x4x4x4x8x4x4x2x2x2x2x2x2x4x4x4x4[2]E[2]Bx8x8x8x8x4x4[16]?"
							      " (pe_magic)magic majorLinkerVersion minorLinkerVersion sizeOfCode sizeOfInitializedData"
							      " sizeOfUninitializedData addressOfEntryPoint baseOfCode imageBase"
							      " sectionAlignment fileAlignment majorOperatingSystemVersion minorOperatingSystemVersion"
							      " majorImageVersion minorImageVersion majorSubsystemVersion minorSubsystemVersion"
							      " win32VersionValue sizeOfImage sizeOfHeaders checkSum (pe_subsystem)subsystem (pe_dllcharacteristics)dllCharacteristics"
							      " sizeOfStackReserve sizeOfStackCommit sizeOfHeapReserve sizeOfHeapCommit loaderFlags"
							      " numberOfRvaAndSizes (pe_image_data_directory)dataDirectory");
#else
	sdb_num_set(bin->kv, "pe_nt_image_headers32.offset", bin->nt_header_offset);
	sdb_set(bin->kv, "pe_nt_image_headers32.format", "[4]z?? signature (pe_image_file_header)fileHeader (pe_image_optional_header32)optionalHeader");
	sdb_set(bin->kv, "pe_image_optional_header32.format", "[2]Ex1x1x4x4x4x4x4x4x4x4x4x2x2x2x2x2x2x4x4x4x4[2]E[2]Bx4x4x4x4x4x4[16]?"
							      " (pe_magic)magic majorLinkerVersion minorLinkerVersion sizeOfCode sizeOfInitializedData"
							      " sizeOfUninitializedData addressOfEntryPoint baseOfCode baseOfData imageBase"
							      " sectionAlignment fileAlignment majorOperatingSystemVersion minorOperatingSystemVersion"
							      " majorImageVersion minorImageVersion majorSubsystemVersion minorSubsystemVersion"
							      " win32VersionValue sizeOfImage sizeOfHeaders checkSum (pe_subsystem)subsystem (pe_dllcharacteristics)dllCharacteristics"
							      " sizeOfStackReserve sizeOfStackCommit sizeOfHeapReserve sizeOfHeapCommit loaderFlags numberOfRvaAndSizes"
							      " (pe_image_data_directory)dataDirectory");
#endif
	sdb_set(bin->kv, "pe_machine.cparse", "enum pe_machine { IMAGE_FILE_MACHINE_I386=0x014c, IMAGE_FILE_MACHINE_IA64=0x0200, IMAGE_FILE_MACHINE_AMD64=0x8664 };");
	sdb_set(bin->kv, "pe_characteristics.cparse", "enum pe_characteristics { "
						      " IMAGE_FILE_RELOCS_STRIPPED=0x0001, IMAGE_FILE_EXECUTABLE_IMAGE=0x0002, IMAGE_FILE_LINE_NUMS_STRIPPED=0x0004, "
						      " IMAGE_FILE_LOCAL_SYMS_STRIPPED=0x0008, IMAGE_FILE_AGGRESIVE_WS_TRIM=0x0010, IMAGE_FILE_LARGE_ADDRESS_AWARE=0x0020, "
						      " IMAGE_FILE_BYTES_REVERSED_LO=0x0080, IMAGE_FILE_32BIT_MACHINE=0x0100, IMAGE_FILE_DEBUG_STRIPPED=0x0200, "
						      " IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP=0x0400, IMAGE_FILE_NET_RUN_FROM_SWAP=0x0800, IMAGE_FILE_SYSTEM=0x1000, "
						      " IMAGE_FILE_DLL=0x2000, IMAGE_FILE_UP_SYSTEM_ONLY=0x4000, IMAGE_FILE_BYTES_REVERSED_HI=0x8000 };");
	sdb_set(bin->kv, "pe_image_file_header.format", "[2]Ex2tx4x4x2[2]B"
							" (pe_machine)machine numberOfSections timeDateStamp pointerToSymbolTable"
							" numberOfSymbols sizeOfOptionalHeader (pe_characteristics)characteristics");
	sdb_set(bin->kv, "pe_image_data_directory.format", "x4x4 virtualAddress size");

	// adding compile time to the SDB
	{
		sdb_num_set(bin->kv, "image_file_header.TimeDateStamp", bin->nt_headers->file_header.TimeDateStamp);
		char *timestr = rz_time_stamp_to_str(bin->nt_headers->file_header.TimeDateStamp);
		sdb_set_owned(bin->kv, "image_file_header.TimeDateStamp_string", timestr);
	}
	bin->optional_header = &bin->nt_headers->optional_header;
	bin->data_directory = (PE_(image_data_directory *)) & bin->optional_header->DataDirectory;

	if (bin->nt_headers->Signature != PE_NT_SIGNATURE_LE &&
		/* Check also for Phar Lap TNT DOS extender PL executable */
		(bin->wiped_dos_header || bin->nt_headers->Signature != PE_PHARLAP_SIGNATURE_LE)) {
		return false;
	}
	return true;
}
