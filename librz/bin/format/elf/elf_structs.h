// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file elf_structs.h
 * Writers of the ELF structures of the System V ABI (glibc_elf.h), with the RzBuffer
 * offset API: each writer writes the fields at the offset and moves past them.
 */

#ifndef ELF_STRUCTS_H
#define ELF_STRUCTS_H

#include <rz_util.h>
#include "elf_specs.h"

#define ELF_SIZEOF_ELF32_EHDR 52 ///< Size of Elf32_Ehdr in the file
#define ELF_SIZEOF_ELF64_EHDR 64 ///< Size of Elf64_Ehdr in the file
#define ELF_SIZEOF_ELF32_PHDR 32 ///< Size of Elf32_Phdr in the file
#define ELF_SIZEOF_ELF64_PHDR 56 ///< Size of Elf64_Phdr in the file
#define ELF_SIZEOF_ELF32_SHDR 40 ///< Size of Elf32_Shdr in the file
#define ELF_SIZEOF_ELF64_SHDR 64 ///< Size of Elf64_Shdr in the file

RZ_IPI bool elf_write_elf32_ehdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Ehdr *s, bool big_endian);
RZ_IPI bool elf_write_elf64_ehdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Ehdr *s, bool big_endian);
RZ_IPI bool elf_write_elf32_phdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Phdr *s, bool big_endian);
RZ_IPI bool elf_write_elf64_phdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Phdr *s, bool big_endian);
RZ_IPI bool elf_write_elf32_shdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf32_Shdr *s, bool big_endian);
RZ_IPI bool elf_write_elf64_shdr(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Elf64_Shdr *s, bool big_endian);

#endif /* ELF_STRUCTS_H */
