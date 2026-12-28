// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file mach0_structs.c
 * Writers of the Mach-O structures of <mach-o/loader.h> (mach0_defines.h), with the
 * RzBuffer offset API: each writer writes the fields at the offset and moves past them.
 *
 * The 64-bit structures end with _64, so MACH0_(mach0_write_segment_command) and
 * MACH0_(MACH0_SIZEOF_SEGMENT_COMMAND) select the right one in the code built for both
 * 32 and 64 bits.
 */

#include "mach0_structs.h"

/**
 * \brief Writes struct mach_header: header of 32-bit Mach-O files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_mach_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct mach_header *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->magic, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cputype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cpusubtype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->filetype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->ncmds, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sizeofcmds, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian);
}

/**
 * \brief Writes struct mach_header_64: header of 64-bit Mach-O files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_mach_header_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct mach_header_64 *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->magic, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cputype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cpusubtype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->filetype, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->ncmds, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sizeofcmds, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved, big_endian);
}

/**
 * \brief Writes struct segment_command: segment load command of 32-bit files (LC_SEGMENT)
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_segment_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct segment_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_offset(b, offset, (ut8 *)s->segname, sizeof(s->segname)) &&
		rz_buf_write_ble32_offset(b, offset, s->vmaddr, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->vmsize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->fileoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->filesize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->maxprot, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->initprot, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nsects, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian);
}

/**
 * \brief Writes struct segment_command_64: segment load command of 64-bit files (LC_SEGMENT_64)
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_segment_command_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct segment_command_64 *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_offset(b, offset, (ut8 *)s->segname, sizeof(s->segname)) &&
		rz_buf_write_ble64_offset(b, offset, s->vmaddr, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->vmsize, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->fileoff, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->filesize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->maxprot, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->initprot, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nsects, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian);
}

/**
 * \brief Writes struct section: section of a 32-bit segment, after its segment_command
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_section(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct section *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_offset(b, offset, (ut8 *)s->sectname, sizeof(s->sectname)) &&
		rz_buf_write_offset(b, offset, (ut8 *)s->segname, sizeof(s->segname)) &&
		rz_buf_write_ble32_offset(b, offset, s->addr, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->size, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->offset, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->align, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reloff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nreloc, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved1, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved2, big_endian);
}

/**
 * \brief Writes struct section_64: section of a 64-bit segment, after its segment_command_64
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_section_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct section_64 *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_offset(b, offset, (ut8 *)s->sectname, sizeof(s->sectname)) &&
		rz_buf_write_offset(b, offset, (ut8 *)s->segname, sizeof(s->segname)) &&
		rz_buf_write_ble64_offset(b, offset, s->addr, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->size, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->offset, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->align, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reloff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nreloc, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->flags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved1, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved2, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->reserved3, big_endian);
}

/**
 * \brief Writes struct symtab_command: symbol table load command (LC_SYMTAB)
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_symtab_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct symtab_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->symoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nsyms, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->stroff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->strsize, big_endian);
}

/**
 * \brief Writes struct dysymtab_command: dynamic symbol table load command (LC_DYSYMTAB)
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_dysymtab_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dysymtab_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->ilocalsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nlocalsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->iextdefsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nextdefsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->iundefsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nundefsym, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->tocoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->ntoc, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->modtaboff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nmodtab, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->extrefsymoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nextrefsyms, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->indirectsymoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nindirectsyms, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->extreloff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nextrel, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->locreloff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->nlocrel, big_endian);
}

/**
 * \brief Writes struct dylinker_command: dynamic linker load command (LC_LOAD_DYLINKER), followed by the path of the linker
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_dylinker_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylinker_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->name, big_endian);
}

/**
 * \brief Writes struct dylib: library of a dylib_command
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_dylib(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylib *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->name, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->timestamp, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->current_version, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->compatibility_version, big_endian);
}

/**
 * \brief Writes struct dylib_command: library load command (LC_LOAD_DYLIB), followed by the path of the library
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_dylib_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylib_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		mach0_write_dylib(b, offset, &s->dylib, big_endian);
}

/**
 * \brief Writes struct entry_point_command: entry point load command (LC_MAIN)
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool mach0_write_entry_point_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct entry_point_command *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->cmd, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->cmdsize, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->entryoff, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->stacksize, big_endian);
}
