// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file elf_create.c
 * Creation of minimal ELF executables from code and data bytes (`rz-bin -C` and
 * `rz-gg -f elf`).
 *
 * The file is built from the same ELF structures the parser reads: they are filled
 * with their final values and written with the writers of elf_structs.c. The layout is
 * computed before anything is written, so no field needs to be patched later.
 *
 * The executable is laid out like the static linker lays out a program without
 * symbols:
 *
 *     Elf_(Ehdr)       ET_EXEC, entry point at the start of the code
 *     Elf_(Phdr)       PT_LOAD r-x, maps the file from 0 up to the end of the code
 *     Elf_(Phdr)       PT_LOAD rw-, maps the data (only with data)
 *     Elf_(Phdr)       PT_GNU_STACK rw-, the stack is not executable
 *     code             .text, aligned to 16 bytes
 *     data             .data, aligned to 16 bytes (only with data)
 *     .shstrtab        names of the sections
 *     Elf_(Shdr)[]     null section, .text, .data (only with data), .shstrtab
 *
 * The data segment starts on the page after the code, at an address with the same
 * offset in the page as its offset in the file, as the program header requires.
 *
 * cgc_create.c builds the same file as a DECREE executable of the Cyber Grand
 * Challenge: an i386 ELF32 with the CGCMAG magic, the CGC OS ABI, and a PT_PHDR
 * segment before the PT_LOAD ones instead of PT_GNU_STACK, since the DECREE loader
 * accepts only PT_NULL, PT_LOAD, PT_PHDR and PT_CGCPOV2 segments.
 */

#include "elf.h"
#include "elf_structs.h"

#if RZ_BIN_ELF64
#define CREATE_FUNCTION     elf64_create
#define CREATE_CLASS        ELFCLASS64
#define CREATE_WORD_ALIGN   8
#define CREATE_MAX_ADDRESS  UT64_MAX
#define CREATE_SIZEOF_EHDR  ELF_SIZEOF_ELF64_EHDR
#define CREATE_SIZEOF_PHDR  ELF_SIZEOF_ELF64_PHDR
#define CREATE_SIZEOF_SHDR  ELF_SIZEOF_ELF64_SHDR
#define create_write_ehdr_s elf_write_elf64_ehdr
#define create_write_phdr_s elf_write_elf64_phdr
#define create_write_shdr_s elf_write_elf64_shdr
#else
#if RZ_BIN_CGC
#define CREATE_FUNCTION   cgc_create
#define CREATE_MODULE     "cgc"
#define CREATE_MAGIC      CGCMAG
#define CREATE_OSABI      ELFOSABI_CGCOS
#define CREATE_ABIVERSION CGC_ABIVERSION
#else
#define CREATE_FUNCTION elf32_create
#endif
#define CREATE_CLASS        ELFCLASS32
#define CREATE_WORD_ALIGN   4
#define CREATE_MAX_ADDRESS  UT32_MAX
#define CREATE_SIZEOF_EHDR  ELF_SIZEOF_ELF32_EHDR
#define CREATE_SIZEOF_PHDR  ELF_SIZEOF_ELF32_PHDR
#define CREATE_SIZEOF_SHDR  ELF_SIZEOF_ELF32_SHDR
#define create_write_ehdr_s elf_write_elf32_ehdr
#define create_write_phdr_s elf_write_elf32_phdr
#define create_write_shdr_s elf_write_elf32_shdr
#endif

#ifndef CREATE_MODULE
#define CREATE_MODULE     "elf"
#define CREATE_MAGIC      ELFMAG
#define CREATE_OSABI      ELFOSABI_NONE
#define CREATE_ABIVERSION 0
#endif

#define CREATE_CODE_ALIGN  16
#define CREATE_DATA_ALIGN  16
#define CREATE_STACK_ALIGN 16

#define CREATE_NAME_TEXT     ".text"
#define CREATE_NAME_DATA     ".data"
#define CREATE_NAME_SHSTRTAB ".shstrtab"

/**
 * \brief Layout of the created file, computed before writing it
 */
typedef struct {
	ut16 machine; ///< e_machine
	ut32 flags; ///< e_flags
	ut64 base; ///< virtual address of the start of the file
	ut64 page_size; ///< maximum page size of the architecture, the alignment of the segments
	ut16 phnum;
	ut16 shnum;
	ut64 code_offset;
	ut64 code_size;
	bool has_data;
	ut64 data_offset;
	ut64 data_vaddr;
	ut64 data_size;
	ut64 shstrtab_offset;
	ut64 shstrtab_size;
	ut32 name_text; ///< offset of ".text" in .shstrtab
	ut32 name_data; ///< offset of ".data" in .shstrtab
	ut32 name_shstrtab; ///< offset of ".shstrtab" in .shstrtab
	ut64 shoff;
	ut64 file_size;
	bool thumb; ///< the entry point is Thumb code
} CreateLayout;

static inline ut64 align_up(ut64 value, ut64 alignment) {
	return (value + alignment - 1) & ~(alignment - 1);
}

/**
 * \brief Sets the machine of the file, its base address and its page size from the
 *        requested architecture, with the defaults of the GNU linker
 * \param layout The layout to fill
 * \param arch The architecture name, x86 or arm (only x86 for cgc)
 * \param bits The bits of the architecture
 * \return false when the architecture cannot be created
 */
static bool create_set_machine(RZ_NONNULL RZ_OUT CreateLayout *layout, RZ_NONNULL const char *arch, st32 bits) {
#if RZ_BIN_ELF64
	if (bits != 64) {
		RZ_LOG_ERROR("elf: cannot create a %" PFMT32d "-bit binary with elf64, use elf\n", bits);
		return false;
	}
	if (!strcmp(arch, "x86")) {
		layout->machine = EM_X86_64;
		layout->base = 0x400000;
		layout->page_size = 0x1000;
		return true;
	}
	if (!strcmp(arch, "arm")) {
		layout->machine = EM_AARCH64;
		layout->base = 0x400000;
		layout->page_size = 0x10000;
		return true;
	}
#elif RZ_BIN_CGC
	if (!strcmp(arch, "x86") && bits == 32) {
		layout->machine = EM_386;
		layout->base = 0x8048000;
		layout->page_size = 0x1000;
		return true;
	}
#else
	if (bits == 64) {
		RZ_LOG_ERROR("elf: cannot create a 64-bit binary with elf, use elf64\n");
		return false;
	}
	if (!strcmp(arch, "x86") && bits == 32) {
		layout->machine = EM_386;
		layout->base = 0x8048000;
		layout->page_size = 0x1000;
		return true;
	}
	if (!strcmp(arch, "arm") && (bits == 32 || bits == 16)) {
		layout->machine = EM_ARM;
		layout->flags = EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT;
		layout->thumb = bits == 16;
		layout->base = 0x10000;
		layout->page_size = 0x10000;
		return true;
	}
#endif
	RZ_LOG_ERROR(CREATE_MODULE ": cannot create a binary for %s with %" PFMT32d " bits\n", arch, bits);
	return false;
}

/**
 * \brief Computes where every part of the file goes
 * \param layout The layout, with the machine already set
 * \param code_size The size of the code
 * \param data_size The size of the data, 0 when there is no data
 * \return false when the file does not fit the address space
 */
static bool create_compute_layout(RZ_NONNULL RZ_INOUT CreateLayout *layout, ut64 code_size, ut64 data_size) {
	layout->has_data = data_size > 0;
	// PT_LOAD r-x, [PT_LOAD rw-], PT_GNU_STACK; cgc: PT_PHDR, PT_LOAD r-x, [PT_LOAD rw-]
	layout->phnum = layout->has_data ? 3 : 2;
	layout->shnum = layout->has_data ? 4 : 3; // null, .text, [.data], .shstrtab

	layout->code_offset = align_up(CREATE_SIZEOF_EHDR + layout->phnum * CREATE_SIZEOF_PHDR, CREATE_CODE_ALIGN);
	layout->code_size = code_size;
	ut64 code_end = layout->code_offset + code_size;
	ut64 end = code_end;

	layout->data_size = data_size;
	if (layout->has_data) {
		layout->data_offset = align_up(code_end, CREATE_DATA_ALIGN);
		layout->data_vaddr = align_up(layout->base + code_end, layout->page_size) + (layout->data_offset & (layout->page_size - 1));
		end = layout->data_offset + data_size;
	}

	// .shstrtab starts with the empty name of the null section
	layout->name_text = 1;
	layout->name_data = layout->name_text + sizeof(CREATE_NAME_TEXT);
	layout->name_shstrtab = layout->has_data ? layout->name_data + sizeof(CREATE_NAME_DATA) : layout->name_data;
	layout->shstrtab_offset = end;
	layout->shstrtab_size = layout->name_shstrtab + sizeof(CREATE_NAME_SHSTRTAB);

	layout->shoff = align_up(layout->shstrtab_offset + layout->shstrtab_size, CREATE_WORD_ALIGN);
	layout->file_size = layout->shoff + layout->shnum * CREATE_SIZEOF_SHDR;

	ut64 last_address = layout->has_data ? layout->data_vaddr + data_size : layout->base + code_end;
	if (layout->file_size > CREATE_MAX_ADDRESS || last_address > CREATE_MAX_ADDRESS) {
		RZ_LOG_ERROR(CREATE_MODULE ": the code and the data do not fit the address space\n");
		return false;
	}
	return true;
}

/**
 * \brief Writes the ELF header
 * \param b The buffer
 * \param offset The offset of the header, moved past it
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_ehdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const CreateLayout *layout) {
	Elf_(Ehdr) ehdr = {
		.e_type = ET_EXEC,
		.e_machine = layout->machine,
		.e_version = EV_CURRENT,
		// bit 0 of the entry point selects Thumb
		.e_entry = (layout->base + layout->code_offset) | (layout->thumb ? 1 : 0),
		.e_phoff = CREATE_SIZEOF_EHDR,
		.e_shoff = layout->shoff,
		.e_flags = layout->flags,
		.e_ehsize = CREATE_SIZEOF_EHDR,
		.e_phentsize = CREATE_SIZEOF_PHDR,
		.e_phnum = layout->phnum,
		.e_shentsize = CREATE_SIZEOF_SHDR,
		.e_shnum = layout->shnum,
		.e_shstrndx = layout->shnum - 1,
	};
	memcpy(ehdr.e_ident, CREATE_MAGIC, SELFMAG);
	ehdr.e_ident[EI_CLASS] = CREATE_CLASS;
	ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
	ehdr.e_ident[EI_VERSION] = EV_CURRENT;
	ehdr.e_ident[EI_OSABI] = CREATE_OSABI;
	ehdr.e_ident[EI_ABIVERSION] = CREATE_ABIVERSION;
	return create_write_ehdr_s(b, offset, &ehdr, false);
}

/**
 * \brief Writes a program header
 * \param b The buffer
 * \param offset The offset of the program header, moved past it
 * \param type The type of the segment, PT_*
 * \param flags The protection of the segment, PF_*
 * \param fileoff The offset of the segment in the file
 * \param vaddr The virtual address of the segment
 * \param size The size of the segment, in the file and in memory
 * \param align The alignment of the segment
 * \return true on success, false when a write fails
 */
static bool create_write_phdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut32 type, ut32 flags,
	ut64 fileoff, ut64 vaddr, ut64 size, ut64 align) {
	Elf_(Phdr) phdr = {
		.p_type = type,
		.p_flags = flags,
		.p_offset = fileoff,
		.p_vaddr = vaddr,
		.p_paddr = vaddr,
		.p_filesz = size,
		.p_memsz = size,
		.p_align = align,
	};
	return create_write_phdr_s(b, offset, &phdr, false);
}

/**
 * \brief Writes a section header
 * \param b The buffer
 * \param offset The offset of the section header, moved past it
 * \param name The offset of the name of the section in .shstrtab
 * \param type The type of the section, SHT_*
 * \param flags The flags of the section, SHF_*
 * \param addr The virtual address of the section, 0 when it is not loaded
 * \param fileoff The offset of the section in the file
 * \param size The size of the section
 * \param align The alignment of the section
 * \return true on success, false when a write fails
 */
static bool create_write_shdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut32 name, ut32 type, ut64 flags,
	ut64 addr, ut64 fileoff, ut64 size, ut64 align) {
	Elf_(Shdr) shdr = {
		.sh_name = name,
		.sh_type = type,
		.sh_flags = flags,
		.sh_addr = addr,
		.sh_offset = fileoff,
		.sh_size = size,
		.sh_addralign = align,
	};
	return create_write_shdr_s(b, offset, &shdr, false);
}

/**
 * \brief Writes the section names of .shstrtab
 * \param b The buffer, where the rest of .shstrtab is already zero
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_shstrtab(RZ_NONNULL RzBuffer *b, RZ_NONNULL const CreateLayout *layout) {
	ut64 text = layout->shstrtab_offset + layout->name_text;
	ut64 data = layout->shstrtab_offset + layout->name_data;
	ut64 shstrtab = layout->shstrtab_offset + layout->name_shstrtab;
	return rz_buf_write_offset(b, &text, (ut8 *)CREATE_NAME_TEXT, sizeof(CREATE_NAME_TEXT)) &&
		(!layout->has_data || rz_buf_write_offset(b, &data, (ut8 *)CREATE_NAME_DATA, sizeof(CREATE_NAME_DATA))) &&
		rz_buf_write_offset(b, &shstrtab, (ut8 *)CREATE_NAME_SHSTRTAB, sizeof(CREATE_NAME_SHSTRTAB));
}

/**
 * \brief Writes the headers, the section names and the section headers
 * \param b The buffer, as big as the file
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL const CreateLayout *layout) {
	ut64 offset = 0;
	const ut64 code_end = layout->code_offset + layout->code_size;
	if (!create_write_ehdr(b, &offset, layout)) {
		return false;
	}
#if RZ_BIN_CGC
	const ut64 phdrs_size = layout->phnum * CREATE_SIZEOF_PHDR;
	if (!create_write_phdr(b, &offset, PT_PHDR, PF_R, CREATE_SIZEOF_EHDR, layout->base + CREATE_SIZEOF_EHDR, phdrs_size, CREATE_WORD_ALIGN)) {
		return false;
	}
#endif
	if (!create_write_phdr(b, &offset, PT_LOAD, PF_R | PF_X, 0, layout->base, code_end, layout->page_size) ||
		(layout->has_data && !create_write_phdr(b, &offset, PT_LOAD, PF_R | PF_W, layout->data_offset, layout->data_vaddr, layout->data_size, layout->page_size))) {
		return false;
	}
#if !RZ_BIN_CGC
	if (!create_write_phdr(b, &offset, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, CREATE_STACK_ALIGN)) {
		return false;
	}
#endif

	offset = layout->shoff;
	if (!create_write_shstrtab(b, layout) ||
		!create_write_shdr(b, &offset, 0, SHT_NULL, 0, 0, 0, 0, 0) ||
		!create_write_shdr(b, &offset, layout->name_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR,
			layout->base + layout->code_offset, layout->code_offset, layout->code_size, CREATE_CODE_ALIGN) ||
		(layout->has_data && !create_write_shdr(b, &offset, layout->name_data, SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, layout->data_vaddr, layout->data_offset, layout->data_size, CREATE_DATA_ALIGN)) ||
		!create_write_shdr(b, &offset, layout->name_shstrtab, SHT_STRTAB, 0, 0, layout->shstrtab_offset, layout->shstrtab_size, 1)) {
		return false;
	}
	if (offset != layout->file_size) {
		RZ_LOG_ERROR(CREATE_MODULE ": the section headers end at 0x%" PFMT64x " instead of 0x%" PFMT64x "\n", offset, layout->file_size);
		return false;
	}
	return true;
}

/**
 * \brief Creates a minimal ELF executable (cgc: DECREE executable) that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The code, at the entry point in the .text section
 * \param codelen The size of the code
 * \param data The data, in the .data section; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the executable: x86 or arm, with 32 bits for
 *        elf (16 is accepted for arm) and 64 bits for elf64; only x86 with 32 bits for cgc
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
		RZ_LOG_ERROR(CREATE_MODULE ": cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
