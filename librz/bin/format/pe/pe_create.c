// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pe_create.c
 * Creation of minimal PE executables from code and data bytes (`rz-bin -C`).
 *
 * The file is built from the same PE/COFF structures the parser reads: they are
 * filled with their final values and written with the writers of pe_structs.c. The
 * layout is computed before anything is written, so no field needs to be patched later.
 *
 * The executable is laid out like the Microsoft linker lays out a program without
 * imports nor relocations:
 *
 *     image_dos_header      MZ header, e_lfanew points to the NT headers
 *     DOS stub              prints "This program cannot be run in DOS mode."
 *     image_nt_headers      PE signature, COFF file header, optional header
 *     image_section_header  .text, then .data (only with data)
 *     code                  .text, at the first file alignment after the headers
 *     data                  .data, at the next file alignment (only with data)
 *
 * The sections are aligned to 0x1000 in memory and to 0x200 in the file, and the
 * entry point is the start of .text. The image has no relocations, so it is loaded at
 * its preferred base address.
 */

#include "pe.h"
#include "pe_structs.h"

#if RZ_BIN_PE64
#define CREATE_FUNCTION                pe64_create
#define CREATE_MAGIC                   PE_IMAGE_FILE_TYPE_PE32PLUS
#define CREATE_IMAGE_BASE              0x140000000ULL
#define CREATE_MAX_ADDRESS             UT64_MAX
#define CREATE_SIZEOF_NT_HEADERS       PE_SIZEOF_PE64_IMAGE_NT_HEADERS
#define CREATE_SIZEOF_OPTIONAL_HEADER  PE_SIZEOF_PE64_IMAGE_OPTIONAL_HEADER
#define CREATE_CHARACTERISTICS_ADDRESS PE_IMAGE_FILE_LARGE_ADDRESS_AWARE
#define create_write_nt_headers_s      pe_write_pe64_image_nt_headers
#else
#define CREATE_FUNCTION                pe32_create
#define CREATE_MAGIC                   PE_IMAGE_FILE_TYPE_PE32
#define CREATE_IMAGE_BASE              0x400000ULL
#define CREATE_MAX_ADDRESS             UT32_MAX
#define CREATE_SIZEOF_NT_HEADERS       PE_SIZEOF_PE32_IMAGE_NT_HEADERS
#define CREATE_SIZEOF_OPTIONAL_HEADER  PE_SIZEOF_PE32_IMAGE_OPTIONAL_HEADER
#define CREATE_CHARACTERISTICS_ADDRESS PE_IMAGE_FILE_32BIT_MACHINE
#define create_write_nt_headers_s      pe_write_pe32_image_nt_headers
#endif

#define CREATE_SECTION_ALIGNMENT 0x1000
#define CREATE_FILE_ALIGNMENT    0x200
#define CREATE_NT_HEADERS_OFFSET 0x80 ///< after the DOS header and the DOS stub
#define CREATE_STACK_RESERVE     0x100000
#define CREATE_STACK_COMMIT      0x1000
#define CREATE_HEAP_RESERVE      0x100000
#define CREATE_HEAP_COMMIT       0x1000

/**
 * \brief DOS program that the MS-DOS header runs: it prints the message and exits
 */
static const ut8 create_dos_stub[] = {
	0x0e, // push cs
	0x1f, // pop ds
	0xba, 0x0e, 0x00, // mov dx, 0x000e (the message)
	0xb4, 0x09, // mov ah, 0x09 (print string)
	0xcd, 0x21, // int 0x21
	0xb8, 0x01, 0x4c, // mov ax, 0x4c01 (exit with 1)
	0xcd, 0x21, // int 0x21
	'T', 'h', 'i', 's', ' ', 'p', 'r', 'o', 'g', 'r', 'a', 'm', ' ', 'c', 'a', 'n', 'n', 'o', 't', ' ',
	'b', 'e', ' ', 'r', 'u', 'n', ' ', 'i', 'n', ' ', 'D', 'O', 'S', ' ', 'm', 'o', 'd', 'e', '.',
	'\r', '\r', '\n', '$'
};

/**
 * \brief Layout of the created file, computed before writing it
 */
typedef struct {
	ut16 machine;
	ut16 subsystem_major; ///< minimum Windows version for the machine
	ut16 subsystem_minor;
	ut16 nsections;
	ut32 size_of_headers; ///< file aligned
	ut32 code_rva;
	ut32 code_offset;
	ut32 code_size;
	ut32 code_raw_size; ///< file aligned
	bool has_data;
	ut32 data_rva;
	ut32 data_offset;
	ut32 data_size;
	ut32 data_raw_size; ///< file aligned
	ut32 size_of_image; ///< section aligned
	ut32 file_size;
} CreateLayout;

static inline ut64 align_up(ut64 value, ut64 alignment) {
	return (value + alignment - 1) & ~(alignment - 1);
}

/**
 * \brief Sets the machine of the file from the requested architecture
 * \param layout The layout to fill
 * \param arch The architecture name, x86 or arm
 * \param bits The bits of the architecture
 * \return false when the architecture cannot be created
 *
 * Windows runs ARM executables since Windows 8 (subsystem 6.2), the other ones since
 * Windows Vista (subsystem 6.0).
 */
static bool create_set_machine(RZ_NONNULL RZ_OUT CreateLayout *layout, RZ_NONNULL const char *arch, st32 bits) {
	layout->subsystem_major = 6;
	layout->subsystem_minor = 0;
#if RZ_BIN_PE64
	if (bits != 64) {
		RZ_LOG_ERROR("pe: cannot create a %" PFMT32d "-bit binary with pe64, use pe\n", bits);
		return false;
	}
	if (!strcmp(arch, "x86")) {
		layout->machine = PE_IMAGE_FILE_MACHINE_AMD64;
		return true;
	}
	if (!strcmp(arch, "arm")) {
		layout->machine = PE_IMAGE_FILE_MACHINE_ARM64;
		layout->subsystem_minor = 2;
		return true;
	}
#else
	if (bits == 64) {
		RZ_LOG_ERROR("pe: cannot create a 64-bit binary with pe, use pe64\n");
		return false;
	}
	if (!strcmp(arch, "x86") && bits == 32) {
		layout->machine = PE_IMAGE_FILE_MACHINE_I386;
		return true;
	}
	if (!strcmp(arch, "arm") && (bits == 32 || bits == 16)) {
		// Windows on ARM runs Thumb-2 code only
		layout->machine = PE_IMAGE_FILE_MACHINE_ARMNT;
		layout->subsystem_minor = 2;
		return true;
	}
#endif
	RZ_LOG_ERROR("pe: cannot create a binary for %s with %" PFMT32d " bits\n", arch, bits);
	return false;
}

/**
 * \brief Computes where every part of the file goes
 * \param layout The layout, with the machine already set
 * \param code_size The size of the code
 * \param data_size The size of the data, 0 when there is no data
 * \return false when the image does not fit the address space
 */
static bool create_compute_layout(RZ_NONNULL RZ_INOUT CreateLayout *layout, ut64 code_size, ut64 data_size) {
	layout->has_data = data_size > 0;
	layout->nsections = layout->has_data ? 2 : 1;

	ut64 headers_end = CREATE_NT_HEADERS_OFFSET + CREATE_SIZEOF_NT_HEADERS + layout->nsections * PE_SIZEOF_IMAGE_SECTION_HEADER;
	ut64 size_of_headers = align_up(headers_end, CREATE_FILE_ALIGNMENT);
	ut64 code_rva = align_up(size_of_headers, CREATE_SECTION_ALIGNMENT);
	ut64 code_raw_size = align_up(code_size, CREATE_FILE_ALIGNMENT);
	// a section takes at least one page, even without code
	ut64 end_rva = code_rva + align_up(RZ_MAX(code_size, 1), CREATE_SECTION_ALIGNMENT);
	ut64 data_rva = 0;
	ut64 data_raw_size = 0;
	if (layout->has_data) {
		data_rva = end_rva;
		data_raw_size = align_up(data_size, CREATE_FILE_ALIGNMENT);
		end_rva = data_rva + align_up(data_size, CREATE_SECTION_ALIGNMENT);
	}
	ut64 file_size = size_of_headers + code_raw_size + data_raw_size;
	if (end_rva > UT32_MAX || file_size > UT32_MAX || CREATE_IMAGE_BASE + end_rva > CREATE_MAX_ADDRESS) {
		RZ_LOG_ERROR("pe: the code and the data do not fit the address space\n");
		return false;
	}

	layout->size_of_headers = size_of_headers;
	layout->code_rva = code_rva;
	layout->code_offset = size_of_headers;
	layout->code_size = code_size;
	layout->code_raw_size = code_raw_size;
	layout->data_rva = data_rva;
	layout->data_offset = size_of_headers + code_raw_size;
	layout->data_size = data_size;
	layout->data_raw_size = data_raw_size;
	layout->size_of_image = end_rva;
	layout->file_size = file_size;
	return true;
}

/**
 * \brief Writes the MS-DOS header and the DOS stub
 * \param b The buffer
 * \param offset The offset of the header, moved past the stub
 * \return true on success, false when a write fails
 *
 * The values are the ones of the Microsoft linker: a 3 pages DOS program with a 4
 * paragraphs header and no relocations, whose stack ends after the stub.
 */
static bool create_write_dos_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset) {
	PE_(image_dos_header)
	dos = {
		.e_magic = 0x5a4d, // MZ
		.e_cblp = 0x90,
		.e_cp = 3,
		.e_cparhdr = 4,
		.e_maxalloc = 0xffff,
		.e_sp = 0xb8,
		.e_lfarlc = PE_SIZEOF_IMAGE_DOS_HEADER,
		.e_lfanew = CREATE_NT_HEADERS_OFFSET,
	};
	return pe_write_image_dos_header(b, offset, &dos, false) &&
		rz_buf_write_offset(b, offset, (ut8 *)create_dos_stub, sizeof(create_dos_stub));
}

/**
 * \brief Writes the NT headers: the PE signature, the file header and the optional header
 * \param b The buffer
 * \param offset The offset of the NT headers, moved past them
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_nt_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const CreateLayout *layout) {
	PE_(image_nt_headers)
	nt = {
		.Signature = 0x00004550, // PE\0\0
		.file_header = {
			.Machine = layout->machine,
			.NumberOfSections = layout->nsections,
			.SizeOfOptionalHeader = CREATE_SIZEOF_OPTIONAL_HEADER,
			.Characteristics = PE_IMAGE_FILE_EXECUTABLE_IMAGE | PE_IMAGE_FILE_RELOCS_STRIPPED | CREATE_CHARACTERISTICS_ADDRESS,
		},
		.optional_header = {
			.Magic = CREATE_MAGIC,
			.MajorLinkerVersion = 14,
			.SizeOfCode = layout->code_raw_size,
			.SizeOfInitializedData = layout->data_raw_size,
			.AddressOfEntryPoint = layout->code_rva,
			.BaseOfCode = layout->code_rva,
#if !RZ_BIN_PE64
			.BaseOfData = layout->data_rva,
#endif
			.ImageBase = CREATE_IMAGE_BASE,
			.SectionAlignment = CREATE_SECTION_ALIGNMENT,
			.FileAlignment = CREATE_FILE_ALIGNMENT,
			.MajorOperatingSystemVersion = layout->subsystem_major,
			.MinorOperatingSystemVersion = layout->subsystem_minor,
			.MajorSubsystemVersion = layout->subsystem_major,
			.MinorSubsystemVersion = layout->subsystem_minor,
			.SizeOfImage = layout->size_of_image,
			.SizeOfHeaders = layout->size_of_headers,
			.Subsystem = PE_IMAGE_SUBSYSTEM_WINDOWS_CUI,
			.DllCharacteristics = IMAGE_DLL_CHARACTERISTICS_NX_COMPAT | IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE,
			.SizeOfStackReserve = CREATE_STACK_RESERVE,
			.SizeOfStackCommit = CREATE_STACK_COMMIT,
			.SizeOfHeapReserve = CREATE_HEAP_RESERVE,
			.SizeOfHeapCommit = CREATE_HEAP_COMMIT,
			// all the data directories are empty
			.NumberOfRvaAndSizes = PE_IMAGE_DIRECTORY_ENTRIES,
		},
	};
	return create_write_nt_headers_s(b, offset, &nt, false);
}

/**
 * \brief Writes a section header
 * \param b The buffer
 * \param offset The offset of the section header, moved past it
 * \param name The name of the section, at most 8 characters
 * \param rva The address of the section, relative to the image base
 * \param size The size of the section in memory
 * \param fileoff The offset of the section in the file
 * \param raw_size The size of the section in the file, file aligned
 * \param characteristics The characteristics of the section, PE_IMAGE_SCN_*
 * \return true on success, false when a write fails
 */
static bool create_write_section(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const char *name,
	ut32 rva, ut32 size, ut32 fileoff, ut32 raw_size, ut32 characteristics) {
	PE_(image_section_header)
	section = {
		.Misc.VirtualSize = size,
		.VirtualAddress = rva,
		.SizeOfRawData = raw_size,
		.PointerToRawData = raw_size ? fileoff : 0,
		.Characteristics = characteristics,
	};
	// the name is padded with zeros, without a terminator when it takes 8 characters
	memcpy(section.Name, name, RZ_MIN(strlen(name), sizeof(section.Name)));
	return pe_write_image_section_header(b, offset, &section, false);
}

/**
 * \brief Writes the headers of the file
 * \param b The buffer, as big as the file
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL const CreateLayout *layout) {
	ut64 offset = 0;
	if (!create_write_dos_header(b, &offset)) {
		return false;
	}
	offset = CREATE_NT_HEADERS_OFFSET;
	if (!create_write_nt_headers(b, &offset, layout) ||
		!create_write_section(b, &offset, ".text", layout->code_rva, layout->code_size, layout->code_offset, layout->code_raw_size,
			IMAGE_SCN_CNT_CODE | PE_IMAGE_SCN_MEM_EXECUTE | PE_IMAGE_SCN_MEM_READ) ||
		(layout->has_data && !create_write_section(b, &offset, ".data", layout->data_rva, layout->data_size, layout->data_offset, layout->data_raw_size, IMAGE_SCN_CNT_INITIALIZED_DATA | PE_IMAGE_SCN_MEM_READ | PE_IMAGE_SCN_MEM_WRITE))) {
		return false;
	}
	if (offset > layout->size_of_headers) {
		RZ_LOG_ERROR("pe: the headers end at 0x%" PFMT64x ", after 0x%x\n", offset, layout->size_of_headers);
		return false;
	}
	return true;
}

/**
 * \brief Creates a minimal PE executable that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The code, at the entry point in the .text section
 * \param codelen The size of the code
 * \param data The data, in the .data section; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the executable: x86 or arm, with 32 bits for
 *        pe (16 is accepted for arm, which runs Thumb-2 code) and 64 bits for pe64
 * \return The file, or NULL on failure
 *
 * See the head of this file for the layout of the executable.
 */
RZ_IPI RZ_OWN RzBuffer *CREATE_FUNCTION(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt) {
	rz_return_val_if_fail(opt && opt->arch && codelen >= 0 && datalen >= 0 && (code || !codelen), NULL);
	if (!data) {
		datalen = 0;
	}

	CreateLayout layout = { 0 };
	if (!create_set_machine(&layout, opt->arch, opt->bits) ||
		!create_compute_layout(&layout, codelen, datalen)) {
		return NULL;
	}

	RzBuffer *b = rz_buf_new_empty(layout.file_size);
	if (!b) {
		return NULL;
	}
	ut64 code_offset = layout.code_offset;
	ut64 data_offset = layout.data_offset;
	if (!create_write_headers(b, &layout) ||
		(codelen && !rz_buf_write_offset(b, &code_offset, (ut8 *)code, codelen)) ||
		(datalen && !rz_buf_write_offset(b, &data_offset, (ut8 *)data, datalen))) {
		RZ_LOG_ERROR("pe: cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
