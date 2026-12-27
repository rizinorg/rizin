// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file elf_structs.c
 * Writers of the ELF structures of the System V ABI (glibc_elf.h), with the RzBuffer
 * offset API: each writer writes the fields at the offset and moves past them.
 */

#include "elf_structs.h"

/**
 * \brief Writes Elf32_Ehdr: header of ELF32 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf32_ehdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Ehdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_offset(b, offset, (ut8 *)s->e_ident, sizeof(s->e_ident)) &&
		rz_buf_write_ble16_offset(b, offset, s->e_type, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_machine, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_version, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_entry, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_phoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_shoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_flags, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_ehsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_phentsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_phnum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shentsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shnum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shstrndx, big_endian);
}

/**
 * \brief Writes Elf64_Ehdr: header of ELF64 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf64_ehdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Ehdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_offset(b, offset, (ut8 *)s->e_ident, sizeof(s->e_ident)) &&
		rz_buf_write_ble16_offset(b, offset, s->e_type, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_machine, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_version, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->e_entry, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->e_phoff, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->e_shoff, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->e_flags, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_ehsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_phentsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_phnum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shentsize, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shnum, big_endian) &&
		rz_buf_write_ble16_offset(b, offset, s->e_shstrndx, big_endian);
}

/**
 * \brief Writes Elf32_Phdr: program header of ELF32 files, which describes a segment
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf32_phdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Phdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->p_type, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_offset, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_vaddr, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_paddr, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_filesz, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_memsz, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_flags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_align, big_endian);
}

/**
 * \brief Writes Elf64_Phdr: program header of ELF64 files, which describes a segment
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf64_phdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Phdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->p_type, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->p_flags, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_offset, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_vaddr, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_paddr, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_filesz, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_memsz, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->p_align, big_endian);
}

/**
 * \brief Writes Elf32_Shdr: section header of ELF32 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf32_shdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Shdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->sh_name, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_type, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_flags, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_addr, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_offset, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_size, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_link, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_info, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_addralign, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_entsize, big_endian);
}

/**
 * \brief Writes Elf64_Shdr: section header of ELF64 files
 * \param b The buffer to write to
 * \param offset The offset where the structure is written, moved past it
 * \param s The structure to write
 * \param big_endian True to write the integers in big endian
 * \return true on success, false when a write fails
 */
RZ_IPI bool elf_write_elf64_shdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Shdr *s, bool big_endian) {
	rz_return_val_if_fail(b && offset && s, false);
	return rz_buf_write_ble32_offset(b, offset, s->sh_name, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_type, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_flags, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_addr, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_offset, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_size, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_link, big_endian) &&
		rz_buf_write_ble32_offset(b, offset, s->sh_info, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_addralign, big_endian) &&
		rz_buf_write_ble64_offset(b, offset, s->sh_entsize, big_endian);
}
