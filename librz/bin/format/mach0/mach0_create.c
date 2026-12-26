// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file mach0_create.c
 * Creation of minimal Mach-O executables from code and data bytes (`rz-bin -C` and
 * `rz-gg -f mach0`).
 *
 * The file is built from the same Mach-O structures the parser reads: they are filled
 * with their final values and written with the writers of mach0_structs.c. The layout is
 * computed before anything is written, so no field needs to be patched later.
 *
 * The executable has the load commands the static linker emits for a program without
 * symbols:
 *
 *     mach_header(_64)        MH_EXECUTE
 *     LC_SEGMENT(_64)         __PAGEZERO, unmapped, catches NULL dereferences
 *     LC_SEGMENT(_64)         __TEXT, maps the file from 0, with the __text section
 *     LC_SEGMENT(_64)         __DATA, with the __data section (only with data)
 *     LC_SEGMENT(_64)         __LINKEDIT, empty
 *     LC_SYMTAB, LC_DYSYMTAB  empty symbol tables
 *     LC_LOAD_DYLINKER        /usr/lib/dyld
 *     LC_LOAD_DYLIB           /usr/lib/libSystem.B.dylib
 *     LC_MAIN                 entry point at the start of the code
 *
 * The code follows the load commands, aligned to 16 bytes, in the first pages of
 * __TEXT; the data starts on the page after the end of __TEXT.
 */

#include "mach0.h"
#include "mach0_structs.h"

#if RZ_BIN_MACH064
#define CREATE_MAGIC         MH_MAGIC_64
#define CREATE_LC_SEGMENT    LC_SEGMENT_64
#define CREATE_PAGEZERO_SIZE 0x100000000ULL
#define CREATE_CMD_ALIGN     8
#define CREATE_MAX_ADDRESS   UT64_MAX
#else
#define CREATE_MAGIC         MH_MAGIC
#define CREATE_LC_SEGMENT    LC_SEGMENT
#define CREATE_PAGEZERO_SIZE 0x1000ULL
#define CREATE_CMD_ALIGN     4
#define CREATE_MAX_ADDRESS   UT32_MAX
#endif

#define CREATE_CODE_ALIGN      16
#define CREATE_CODE_ALIGN_LOG2 4
#define CREATE_DYLINKER_PATH   "/usr/lib/dyld"
#define CREATE_LIBSYSTEM_PATH  "/usr/lib/libSystem.B.dylib"
#define CREATE_DYLIB_VERSION   0x10000 ///< 1.0.0, packed as xxxx.yy.zz

/**
 * \brief Layout of the created file, computed before writing it
 */
typedef struct {
	ut32 cputype;
	ut32 cpusubtype;
	ut32 flags; ///< flags of the Mach-O header
	ut64 page_size;
	ut64 text_vmaddr; ///< virtual address of __TEXT, which maps the file from offset 0
	ut32 ncmds;
	ut32 sizeofcmds;
	ut32 dylinker_cmdsize; ///< LC_LOAD_DYLINKER with its path, aligned
	ut32 dylib_cmdsize; ///< LC_LOAD_DYLIB with its path, aligned
	ut64 code_offset;
	ut64 code_size;
	ut64 text_filesize; ///< page aligned, so __TEXT ends on a page
	bool has_data;
	ut64 data_offset;
	ut64 data_size;
	ut64 data_filesize; ///< page aligned
	ut64 linkedit_offset; ///< end of the file
	bool thumb; ///< the entry point is Thumb code
} CreateLayout;

static inline ut64 align_up(ut64 value, ut64 alignment) {
	return (value + alignment - 1) & ~(alignment - 1);
}

/**
 * \brief Sets the CPU type of the file and its page size from the requested architecture
 * \param layout The layout to fill
 * \param arch The architecture name, x86 or arm
 * \param bits The bits of the architecture
 * \return false when the architecture cannot be created
 */
static bool create_set_cpu(RZ_NONNULL RZ_OUT CreateLayout *layout, RZ_NONNULL const char *arch, st32 bits) {
	layout->page_size = 0x1000;
	layout->flags = MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL;
#if RZ_BIN_MACH064
	if (bits != 64) {
		RZ_LOG_ERROR("mach0: cannot create a %" PFMT32d "-bit binary with mach064, use mach0\n", bits);
		return false;
	}
	if (!strcmp(arch, "x86")) {
		layout->cputype = CPU_TYPE_X86_64;
		layout->cpusubtype = CPU_SUBTYPE_X86_64_ALL;
		return true;
	}
	if (!strcmp(arch, "arm")) {
		layout->cputype = CPU_TYPE_ARM64;
		layout->cpusubtype = CPU_SUBTYPE_ARM64_ALL;
		// arm64 pages are 16 KiB and the kernel runs arm64 executables only with ASLR
		layout->page_size = 0x4000;
		layout->flags |= MH_PIE;
		return true;
	}
#else
	if (bits == 64) {
		RZ_LOG_ERROR("mach0: cannot create a 64-bit binary with mach0, use mach064\n");
		return false;
	}
	if (!strcmp(arch, "x86") && bits == 32) {
		layout->cputype = CPU_TYPE_X86;
		layout->cpusubtype = CPU_SUBTYPE_I386_ALL;
		return true;
	}
	if (!strcmp(arch, "arm") && (bits == 32 || bits == 16)) {
		layout->cputype = CPU_TYPE_ARM;
		layout->cpusubtype = CPU_SUBTYPE_ARM_V7;
		layout->thumb = bits == 16;
		return true;
	}
#endif
	RZ_LOG_ERROR("mach0: cannot create a binary for %s with %" PFMT32d " bits\n", arch, bits);
	return false;
}

/**
 * \brief Computes the size of a load command followed by a path
 * \param cmdsize The size of the load command structure
 * \param path The path that follows it
 * \return The size of both, aligned to the alignment of the load commands
 */
static ut32 create_path_cmdsize(ut32 cmdsize, RZ_NONNULL const char *path) {
	return align_up(cmdsize + strlen(path) + 1, CREATE_CMD_ALIGN);
}

/**
 * \brief Computes where every part of the file goes
 * \param layout The layout, with the CPU already set
 * \param code_size The size of the code
 * \param data_size The size of the data, 0 when there is no data
 * \return false when the file does not fit the address space
 */
static bool create_compute_layout(RZ_NONNULL RZ_INOUT CreateLayout *layout, ut64 code_size, ut64 data_size) {
	layout->has_data = data_size > 0;
	layout->dylinker_cmdsize = create_path_cmdsize(MACH0_SIZEOF_DYLINKER_COMMAND, CREATE_DYLINKER_PATH);
	layout->dylib_cmdsize = create_path_cmdsize(MACH0_SIZEOF_DYLIB_COMMAND, CREATE_LIBSYSTEM_PATH);

	ut32 nsegments = layout->has_data ? 4 : 3; // __PAGEZERO, __TEXT, [__DATA], __LINKEDIT
	ut32 nsections = layout->has_data ? 2 : 1; // __text, [__data]
	layout->ncmds = nsegments + 5; // LC_SYMTAB, LC_DYSYMTAB, LC_LOAD_DYLINKER, LC_LOAD_DYLIB, LC_MAIN
	layout->sizeofcmds = nsegments * MACH0_(MACH0_SIZEOF_SEGMENT_COMMAND) +
		nsections * MACH0_(MACH0_SIZEOF_SECTION) +
		MACH0_SIZEOF_SYMTAB_COMMAND +
		MACH0_SIZEOF_DYSYMTAB_COMMAND +
		layout->dylinker_cmdsize +
		layout->dylib_cmdsize +
		MACH0_SIZEOF_ENTRY_POINT_COMMAND;

	layout->text_vmaddr = CREATE_PAGEZERO_SIZE;
	layout->code_offset = align_up(MACH0_(MACH0_SIZEOF_MACH_HEADER) + layout->sizeofcmds, CREATE_CODE_ALIGN);
	layout->code_size = code_size;
	layout->text_filesize = align_up(layout->code_offset + code_size, layout->page_size);
	layout->data_offset = layout->text_filesize;
	layout->data_size = data_size;
	layout->data_filesize = align_up(data_size, layout->page_size);
	layout->linkedit_offset = layout->data_offset + layout->data_filesize;

	// __LINKEDIT is the last segment and takes one page
	ut64 end = layout->text_vmaddr + layout->linkedit_offset + layout->page_size;
	if (end > CREATE_MAX_ADDRESS) {
		RZ_LOG_ERROR("mach0: the code and the data do not fit the address space\n");
		return false;
	}
	// the file offsets of section, symoff and stroff are 32 bits also in mach064
	if (layout->linkedit_offset > UT32_MAX) {
		RZ_LOG_ERROR("mach0: the code and the data do not fit 32-bit file offsets\n");
		return false;
	}
	return true;
}

/**
 * \brief Writes a segment load command
 * \param b The buffer
 * \param offset The offset of the command, moved past it
 * \param name The segment name
 * \param vmaddr The virtual address of the segment
 * \param vmsize The virtual size of the segment
 * \param fileoff The offset of the segment in the file
 * \param filesize The size of the segment in the file
 * \param prot The protection of the segment, VM_PROT_*
 * \param nsects The number of sections that follow the command
 * \return true on success, false when a write fails
 */
static bool create_write_segment(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const char *name,
	ut64 vmaddr, ut64 vmsize, ut64 fileoff, ut64 filesize, ut32 prot, ut32 nsects) {
	struct MACH0_(segment_command) seg = {
		.cmd = CREATE_LC_SEGMENT,
		.cmdsize = MACH0_(MACH0_SIZEOF_SEGMENT_COMMAND) + nsects * MACH0_(MACH0_SIZEOF_SECTION),
		.vmaddr = vmaddr,
		.vmsize = vmsize,
		.fileoff = fileoff,
		.filesize = filesize,
		.maxprot = prot,
		.initprot = prot,
		.nsects = nsects,
		.flags = 0,
	};
	rz_str_ncpy(seg.segname, name, sizeof(seg.segname));
	return MACH0_(mach0_write_segment_command)(b, offset, &seg, false);
}

/**
 * \brief Writes a section, which follows the load command of its segment
 * \param b The buffer
 * \param offset The offset of the section, moved past it
 * \param segname The name of the segment that contains the section
 * \param sectname The name of the section
 * \param addr The virtual address of the section
 * \param size The size of the section
 * \param fileoff The offset of the section in the file
 * \param align The alignment of the section, as a power of 2
 * \param flags The type and the attributes of the section
 * \return true on success, false when a write fails
 */
static bool create_write_section(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const char *segname,
	RZ_NONNULL const char *sectname, ut64 addr, ut64 size, ut64 fileoff, ut32 align, ut32 flags) {
	struct MACH0_(section) sect = {
		.addr = addr,
		.size = size,
		.offset = fileoff,
		.align = align,
		.flags = flags,
	};
	rz_str_ncpy(sect.sectname, sectname, sizeof(sect.sectname));
	rz_str_ncpy(sect.segname, segname, sizeof(sect.segname));
	return MACH0_(mach0_write_section)(b, offset, &sect, false);
}

/**
 * \brief Writes the path that follows a load command and moves past the command
 * \param b The buffer
 * \param offset The offset of the path, moved to the end of the command
 * \param cmd_offset The offset of the load command
 * \param cmdsize The size of the load command with its path
 * \param path The path, the rest of the command is already zero
 * \return true on success, false when a write fails
 */
static bool create_write_path(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut64 cmd_offset, ut32 cmdsize, RZ_NONNULL const char *path) {
	if (!rz_buf_write_offset(b, offset, (ut8 *)path, strlen(path))) {
		return false;
	}
	*offset = cmd_offset + cmdsize;
	return true;
}

/**
 * \brief Writes the header and the load commands
 * \param b The buffer, as big as the file
 * \param layout The layout of the file
 * \return true on success, false when a write fails
 */
static bool create_write_load_commands(RZ_NONNULL RzBuffer *b, RZ_NONNULL const CreateLayout *layout) {
	ut64 offset = 0;
	struct MACH0_(mach_header) header = {
		.magic = CREATE_MAGIC,
		.cputype = layout->cputype,
		.cpusubtype = layout->cpusubtype,
		.filetype = MH_EXECUTE,
		.ncmds = layout->ncmds,
		.sizeofcmds = layout->sizeofcmds,
		.flags = layout->flags,
	};
	if (!MACH0_(mach0_write_mach_header)(b, &offset, &header, false)) {
		return false;
	}

	const ut64 text = layout->text_vmaddr;
	const ut32 code_flags = S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;
	if (!create_write_segment(b, &offset, "__PAGEZERO", 0, CREATE_PAGEZERO_SIZE, 0, 0, VM_PROT_NONE, 0) ||
		!create_write_segment(b, &offset, "__TEXT", text, layout->text_filesize, 0, layout->text_filesize, VM_PROT_READ | VM_PROT_EXECUTE, 1) ||
		!create_write_section(b, &offset, "__TEXT", "__text", text + layout->code_offset, layout->code_size, layout->code_offset, CREATE_CODE_ALIGN_LOG2, code_flags)) {
		return false;
	}
	if (layout->has_data &&
		(!create_write_segment(b, &offset, "__DATA", text + layout->data_offset, layout->data_filesize, layout->data_offset, layout->data_filesize, VM_PROT_READ | VM_PROT_WRITE, 1) ||
			!create_write_section(b, &offset, "__DATA", "__data", text + layout->data_offset, layout->data_size, layout->data_offset, 0, S_REGULAR))) {
		return false;
	}
	if (!create_write_segment(b, &offset, "__LINKEDIT", text + layout->linkedit_offset, layout->page_size, layout->linkedit_offset, 0, VM_PROT_READ, 0)) {
		return false;
	}

	struct symtab_command symtab = {
		.cmd = LC_SYMTAB,
		.cmdsize = MACH0_SIZEOF_SYMTAB_COMMAND,
		.symoff = layout->linkedit_offset,
		.stroff = layout->linkedit_offset,
	};
	struct dysymtab_command dysymtab = {
		.cmd = LC_DYSYMTAB,
		.cmdsize = MACH0_SIZEOF_DYSYMTAB_COMMAND,
	};
	if (!mach0_write_symtab_command(b, &offset, &symtab, false) ||
		!mach0_write_dysymtab_command(b, &offset, &dysymtab, false)) {
		return false;
	}

	ut64 cmd_offset = offset;
	struct dylinker_command dylinker = {
		.cmd = LC_LOAD_DYLINKER,
		.cmdsize = layout->dylinker_cmdsize,
		.name = MACH0_SIZEOF_DYLINKER_COMMAND,
	};
	if (!mach0_write_dylinker_command(b, &offset, &dylinker, false) ||
		!create_write_path(b, &offset, cmd_offset, dylinker.cmdsize, CREATE_DYLINKER_PATH)) {
		return false;
	}

	cmd_offset = offset;
	struct dylib_command dylib = {
		.cmd = LC_LOAD_DYLIB,
		.cmdsize = layout->dylib_cmdsize,
		.dylib = {
			.name = MACH0_SIZEOF_DYLIB_COMMAND,
			.timestamp = 2,
			.current_version = CREATE_DYLIB_VERSION,
			.compatibility_version = CREATE_DYLIB_VERSION,
		},
	};
	if (!mach0_write_dylib_command(b, &offset, &dylib, false) ||
		!create_write_path(b, &offset, cmd_offset, dylib.cmdsize, CREATE_LIBSYSTEM_PATH)) {
		return false;
	}

	struct entry_point_command entry = {
		.cmd = LC_MAIN,
		.cmdsize = MACH0_SIZEOF_ENTRY_POINT_COMMAND,
		// offset from the start of __TEXT, which is the start of the file; bit 0 selects Thumb
		.entryoff = layout->code_offset | (layout->thumb ? 1 : 0),
		.stacksize = 0,
	};
	if (!mach0_write_entry_point_command(b, &offset, &entry, false)) {
		return false;
	}
	if (offset != MACH0_(MACH0_SIZEOF_MACH_HEADER) + layout->sizeofcmds) {
		RZ_LOG_ERROR("mach0: the load commands are 0x%" PFMT64x " bytes instead of 0x%x\n",
			offset - MACH0_(MACH0_SIZEOF_MACH_HEADER), layout->sizeofcmds);
		return false;
	}
	return true;
}

/**
 * \brief Creates a minimal Mach-O executable that runs the given code
 * \param bin The RzBin instance, unused
 * \param code The code, at the entry point in the __text section
 * \param codelen The size of the code
 * \param data The data, in the __data section; can be NULL
 * \param datalen The size of the data
 * \param opt The architecture and bits of the executable: x86 or arm, with 32 bits for
 *        mach0 (16 is accepted for arm) and 64 bits for mach064
 * \return The file, or NULL on failure
 *
 * See the head of this file for the layout of the executable.
 */
RZ_IPI RZ_OWN RzBuffer *MACH0_(mach0_create)(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt) {
	rz_return_val_if_fail(opt && opt->arch && codelen >= 0 && datalen >= 0 && (code || !codelen), NULL);
	if (!data) {
		datalen = 0;
	}

	CreateLayout layout = { 0 };
	if (!create_set_cpu(&layout, opt->arch, opt->bits) ||
		!create_compute_layout(&layout, codelen, datalen)) {
		return NULL;
	}

	RzBuffer *b = rz_buf_new_empty(layout.linkedit_offset);
	if (!b) {
		return NULL;
	}
	ut64 code_offset = layout.code_offset;
	ut64 data_offset = layout.data_offset;
	if (!create_write_load_commands(b, &layout) ||
		(codelen && !rz_buf_write_offset(b, &code_offset, (ut8 *)code, codelen)) ||
		(datalen && !rz_buf_write_offset(b, &data_offset, (ut8 *)data, datalen))) {
		RZ_LOG_ERROR("mach0: cannot write the binary\n");
		rz_buf_free(b);
		return NULL;
	}
	return b;
}
