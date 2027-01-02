// SPDX-FileCopyrightText: 2008-2013 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2013 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2013 xvilka <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_types.h>
#include <rz_util.h>
#include "te_specs.h"
#include "te.h"

ut64 rz_bin_te_get_stripped_delta(struct rz_bin_te_obj_t *bin) {
	if (bin && bin->header) {
		if (bin->header->StrippedSize < sizeof(TE_image_file_header)) {
			return 0LL;
		}
		return bin->header->StrippedSize - sizeof(TE_image_file_header);
	}
	return 0LL;
}

#define macro_str(s) #s
#define rz_buf_read_le8_at(a, b, c) \
	(rz_buf_read_at(a, b, (ut8 *)c, sizeof(ut8)) == 1)
#define parse_header_value(off, bits, key) \
	do { \
		if (!rz_buf_read_le##bits##_at(bin->b, off, &bin->header->key)) { \
			RZ_LOG_ERROR("Failed to read TE_image_file_header." macro_str(key) "\n"); \
			return false; \
		} \
		off += (bits / 8); \
	} while (0)

static int rz_bin_te_init_hdr(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return false;
	} else if (!bin->kv) {
		RZ_LOG_ERROR("Sdb instance is empty\n");
		return false;
	} else if (!(bin->header = malloc(sizeof(TE_image_file_header)))) {
		RZ_LOG_ERROR("cannot allocate TE_image_file_header\n");
		return false;
	}

	ut64 offset = 0;
	parse_header_value(offset, 16, Signature);
	parse_header_value(offset, 16, Machine);
	parse_header_value(offset, 8, NumberOfSections);
	parse_header_value(offset, 8, Subsystem);
	parse_header_value(offset, 16, StrippedSize);
	parse_header_value(offset, 32, AddressOfEntryPoint);
	parse_header_value(offset, 32, BaseOfCode);
	parse_header_value(offset, 64, ImageBase);
	parse_header_value(offset, 32, DataDirectory[0].VirtualAddress);
	parse_header_value(offset, 32, DataDirectory[0].Size);
	parse_header_value(offset, 32, DataDirectory[1].VirtualAddress);
	parse_header_value(offset, 32, DataDirectory[1].Size);

	sdb_set(bin->kv, "te_machine.cparse", "enum te_machine { TE_IMAGE_FILE_MACHINE_UNKNOWN=0x0, TE_IMAGE_FILE_MACHINE_ALPHA=0x184, "
					      "TE_IMAGE_FILE_MACHINE_ALPHA64=0x284, TE_IMAGE_FILE_MACHINE_AM33=0x1d3, TE_IMAGE_FILE_MACHINE_AMD64=0x8664, "
					      "TE_IMAGE_FILE_MACHINE_ARM=0x1c0, TE_IMAGE_FILE_MACHINE_AXP64=0x184, TE_IMAGE_FILE_MACHINE_CEE=0xc0ee, "
					      "TE_IMAGE_FILE_MACHINE_CEF=0x0cef, TE_IMAGE_FILE_MACHINE_EBC=0x0ebc, TE_IMAGE_FILE_MACHINE_I386=0x014c, "
					      "TE_IMAGE_FILE_MACHINE_IA64=0x0200, TE_IMAGE_FILE_MACHINE_M32R=0x9041, TE_IMAGE_FILE_MACHINE_M68K=0x0268, "
					      "TE_IMAGE_FILE_MACHINE_MIPS16=0x0266, TE_IMAGE_FILE_MACHINE_MIPSFPU=0x0366, TE_IMAGE_FILE_MACHINE_MIPSFPU16=0x0466, "
					      "TE_IMAGE_FILE_MACHINE_POWERPC=0x01f0, TE_IMAGE_FILE_MACHINE_POWERPCFP=0x01f1, TE_IMAGE_FILE_MACHINE_R10000=0x0168, "
					      "TE_IMAGE_FILE_MACHINE_R3000=0x0162, TE_IMAGE_FILE_MACHINE_R4000=0x0166, TE_IMAGE_FILE_MACHINE_SH3=0x01a2, "
					      "TE_IMAGE_FILE_MACHINE_SH3DSP=0x01a3, TE_IMAGE_FILE_MACHINE_SH3E=0x01a4, TE_IMAGE_FILE_MACHINE_SH4=0x01a6, "
					      "TE_IMAGE_FILE_MACHINE_SH5=0x01a8, TE_IMAGE_FILE_MACHINE_THUMB=0x01c2, TE_IMAGE_FILE_MACHINE_TRICORE=0x0520, "
					      "TE_IMAGE_FILE_MACHINE_WCEMIPSV2=0x0169};");
	sdb_set(bin->kv, "te_subsystem.cparse", "enum te_subsystem { TE_IMAGE_SUBSYSTEM_UNKNOWN=0, TE_IMAGE_SUBSYSTEM_NATIVE=1, "
						"TE_IMAGE_SUBSYSTEM_WINDOWS_GUI=2, TE_IMAGE_SUBSYSTEM_WINDOWS_CUI=3, "
						"TE_IMAGE_SUBSYSTEM_POSIX_CUI=7, TE_IMAGE_SUBSYSTEM_WINDOWS_CE_GU=9, "
						"TE_IMAGE_SUBSYSTEM_EFI_APPLICATION=10, TE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER=11, TE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER=12, "
						"TE_IMAGE_SUBSYSTEM_EFI_ROM=13, TE_IMAGE_SUBSYSTEM_XBOX=14};");
	sdb_num_set(bin->kv, "te_header.offset", 0);
	sdb_set(bin->kv, "te_header.format", "[2]z[2]Ex1[1]Ex2x4x4x8"
					     " Signature (te_machine)Machine NumberOfSections (te_subsystem)Subsystem StrippedSize AddressOfEntryPoint BaseOfCode ImageBase");
	sdb_num_set(bin->kv, "te_directory1_header.offset", 24);
	sdb_set(bin->kv, "te_directory1_header.format", "x4x"
							" VirtualAddress Size");
	sdb_num_set(bin->kv, "te_directory2_header.offset", 32);
	sdb_set(bin->kv, "te_directory2_header.format", "x4x"
							" VirtualAddress Size");

	if (strncmp((char *)&bin->header->Signature, "VZ", 2)) {
		return false;
	}
	return true;
}

ut64 rz_bin_te_get_main_paddr(struct rz_bin_te_obj_t *bin) {
	RzBinAddr *entry = rz_bin_te_get_entrypoint(bin);
	ut64 addr = 0LL;
	ut8 buf[512];
	if (!bin) {
		return 0LL;
	}
	if (rz_buf_read_at(bin->b, entry->paddr, buf, sizeof(buf)) == -1) {
		RZ_LOG_ERROR("Failed to read TE entry\n");
	} else {
		if (buf[367] == 0xe8) {
			int delta = rz_read_at_le32(buf, 368);
			delta += 367 + 5;
			addr = entry->vaddr;
			if (delta >= (UT64_MAX - addr)) {
				free(entry);
				return UT64_MAX;
			}
			addr += delta;
		}
	}
	free(entry);
	return addr;
}

static TE_DWord rz_bin_te_vaddr_to_paddr(struct rz_bin_te_obj_t *bin, TE_DWord vaddr) {
	ut64 delta = rz_bin_te_get_stripped_delta(bin);
	for (int i = 0; i < bin->header->NumberOfSections; i++) {
		if (bin->section_header[i].VirtualAddress < delta ||
			bin->section_header[i].PointerToRawData < delta) {
			continue;
		}
		ut64 section_base = bin->section_header[i].VirtualAddress - delta;
		ut64 section_size = bin->section_header[i].VirtualSize;
		if (vaddr >= section_base && vaddr - section_base < section_size) {
			return (bin->section_header[i].PointerToRawData - delta) + (vaddr - section_base);
		}
	}
	return 0;
}

static int rz_bin_te_init_sections(struct rz_bin_te_obj_t *bin) {
	int sections_size = sizeof(TE_image_section_header) * bin->header->NumberOfSections;
	if (sections_size > bin->size) {
		RZ_LOG_ERROR("Invalid TE NumberOfSections value\n");
		return false;
	}
	if (!(bin->section_header = malloc(sections_size))) {
		RZ_LOG_ERROR("Failed to allocate TE sections headers\n");
		return false;
	}
	if (rz_buf_read_at(bin->b, sizeof(TE_image_file_header),
		    (ut8 *)bin->section_header, sections_size) == -1) {
		RZ_LOG_ERROR("Failed to read TE sections headers\n");
		return false;
	}
	return true;
}

static int rz_bin_te_init(struct rz_bin_te_obj_t *bin) {
	bin->header = NULL;
	bin->section_header = NULL;
	bin->endian = 0;
	if (!rz_bin_te_init_hdr(bin)) {
		RZ_LOG_WARN("File is not TE\n");
		return false;
	}
	if (!rz_bin_te_init_sections(bin)) {
		RZ_LOG_WARN("Cannot initialize sections\n");
		return false;
	}
	return true;
}

char *rz_bin_te_get_arch(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}
	switch (bin->header->Machine) {
	case TE_IMAGE_FILE_MACHINE_ALPHA:
	case TE_IMAGE_FILE_MACHINE_ALPHA64:
		return rz_str_dup("alpha");
	case TE_IMAGE_FILE_MACHINE_ARM:
	case TE_IMAGE_FILE_MACHINE_THUMB:
		return rz_str_dup("arm");
	case TE_IMAGE_FILE_MACHINE_M68K:
		return rz_str_dup("m68k");
	case TE_IMAGE_FILE_MACHINE_MIPS16:
	case TE_IMAGE_FILE_MACHINE_MIPSFPU:
	case TE_IMAGE_FILE_MACHINE_MIPSFPU16:
	case TE_IMAGE_FILE_MACHINE_WCEMIPSV2:
		return rz_str_dup("mips");
	case TE_IMAGE_FILE_MACHINE_POWERPC:
	case TE_IMAGE_FILE_MACHINE_POWERPCFP:
		return rz_str_dup("ppc");
	default:
		return rz_str_dup("x86");
	}
}

int rz_bin_te_get_bits(struct rz_bin_te_obj_t *bin) {
	return 32; // It is always 32 bit by now
}

RzBinAddr *rz_bin_te_get_entrypoint(struct rz_bin_te_obj_t *bin) {
	RzBinAddr *entry = NULL;

	if (!bin || !bin->header) {
		return NULL;
	}
	if (!(entry = malloc(sizeof(RzBinAddr)))) {
		perror("malloc (entrypoint)");
		return NULL;
	}
	ut64 delta = rz_bin_te_get_stripped_delta(bin);
	entry->vaddr = bin->header->AddressOfEntryPoint >= delta
		? bin->header->AddressOfEntryPoint - delta
		: 0;
	if (entry->vaddr == 0) { // in TE if EP = 0 then EP = baddr
		entry->vaddr = bin->header->ImageBase;
	}
	entry->paddr = rz_bin_te_vaddr_to_paddr(bin, entry->vaddr);
	return entry;
}

ut64 rz_bin_te_get_image_base(struct rz_bin_te_obj_t *bin) {
	if (bin && bin->header) {
		return (ut64)bin->header->ImageBase;
	}
	return 0LL;
}

char *rz_bin_te_get_cpu(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}
	switch (bin->header->Machine) {
	case TE_IMAGE_FILE_MACHINE_MIPS16:
		return rz_str_dup("mips16");
	case TE_IMAGE_FILE_MACHINE_MIPSFPU:
		return rz_str_dup("mips32");
	case TE_IMAGE_FILE_MACHINE_MIPSFPU16:
		return rz_str_dup("mips16");
	case TE_IMAGE_FILE_MACHINE_R10000:
		return rz_str_dup("r10000");
	case TE_IMAGE_FILE_MACHINE_R3000:
		return rz_str_dup("r3000");
	case TE_IMAGE_FILE_MACHINE_R4000:
		return rz_str_dup("r4000");
	case TE_IMAGE_FILE_MACHINE_WCEMIPSV2:
		return rz_str_dup("mips2");
	default:
		return NULL;
	}
}

char *rz_bin_te_get_machine(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}
	switch (bin->header->Machine) {
	case TE_IMAGE_FILE_MACHINE_ALPHA:
		return rz_str_dup("Alpha");
	case TE_IMAGE_FILE_MACHINE_ALPHA64:
		return rz_str_dup("Alpha 64");
	case TE_IMAGE_FILE_MACHINE_AM33:
		return rz_str_dup("AM33");
	case TE_IMAGE_FILE_MACHINE_AMD64:
		return rz_str_dup("AMD 64");
	case TE_IMAGE_FILE_MACHINE_ARM:
		return rz_str_dup("ARM");
	case TE_IMAGE_FILE_MACHINE_CEE:
		return rz_str_dup("CEE");
	case TE_IMAGE_FILE_MACHINE_CEF:
		return rz_str_dup("CEF");
	case TE_IMAGE_FILE_MACHINE_EBC:
		return rz_str_dup("EBC");
	case TE_IMAGE_FILE_MACHINE_I386:
		return rz_str_dup("i386");
	case TE_IMAGE_FILE_MACHINE_IA64:
		return rz_str_dup("ia64");
	case TE_IMAGE_FILE_MACHINE_M32R:
		return rz_str_dup("M32R");
	case TE_IMAGE_FILE_MACHINE_M68K:
		return rz_str_dup("M68K");
	case TE_IMAGE_FILE_MACHINE_MIPS16:
		return rz_str_dup("Mips 16");
	case TE_IMAGE_FILE_MACHINE_MIPSFPU:
		return rz_str_dup("Mips FPU");
	case TE_IMAGE_FILE_MACHINE_MIPSFPU16:
		return rz_str_dup("Mips FPU 16");
	case TE_IMAGE_FILE_MACHINE_POWERPC:
		return rz_str_dup("PowerPC");
	case TE_IMAGE_FILE_MACHINE_POWERPCFP:
		return rz_str_dup("PowerPC FP");
	case TE_IMAGE_FILE_MACHINE_R10000:
		return rz_str_dup("R10000");
	case TE_IMAGE_FILE_MACHINE_R3000:
		return rz_str_dup("R3000");
	case TE_IMAGE_FILE_MACHINE_R4000:
		return rz_str_dup("R4000");
	case TE_IMAGE_FILE_MACHINE_SH3:
		return rz_str_dup("SH3");
	case TE_IMAGE_FILE_MACHINE_SH3DSP:
		return rz_str_dup("SH3DSP");
	case TE_IMAGE_FILE_MACHINE_SH3E:
		return rz_str_dup("SH3E");
	case TE_IMAGE_FILE_MACHINE_SH4:
		return rz_str_dup("SH4");
	case TE_IMAGE_FILE_MACHINE_SH5:
		return rz_str_dup("SH5");
	case TE_IMAGE_FILE_MACHINE_THUMB:
		return rz_str_dup("Thumb");
	case TE_IMAGE_FILE_MACHINE_TRICORE:
		return rz_str_dup("Tricore");
	case TE_IMAGE_FILE_MACHINE_WCEMIPSV2:
		return rz_str_dup("WCE Mips V2");
	default:
		return rz_str_dup("unknown");
	}
}

char *rz_bin_te_get_os(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}

	switch (bin->header->Subsystem) {
	case TE_IMAGE_SUBSYSTEM_NATIVE:
		return rz_str_dup("native");
	case TE_IMAGE_SUBSYSTEM_WINDOWS_GUI:
	case TE_IMAGE_SUBSYSTEM_WINDOWS_CUI:
	case TE_IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
		return rz_str_dup("windows");
	case TE_IMAGE_SUBSYSTEM_POSIX_CUI:
		return rz_str_dup("posix");
	case TE_IMAGE_SUBSYSTEM_EFI_APPLICATION:
	case TE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
	case TE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
	case TE_IMAGE_SUBSYSTEM_EFI_ROM:
		return rz_str_dup("efi");
	case TE_IMAGE_SUBSYSTEM_XBOX:
		return rz_str_dup("xbox");
	default:
		// XXX: this is unknown
		return rz_str_dup("windows");
	}
}

struct rz_bin_te_section_t *rz_bin_te_get_sections(struct rz_bin_te_obj_t *bin) {
	struct rz_bin_te_section_t *sections = NULL;
	TE_image_section_header *shdr;
	int i, sections_count;
	if (!bin) {
		return NULL;
	}
	shdr = bin->section_header;
	sections_count = bin->header->NumberOfSections;

	if (!(sections = calloc((sections_count + 1), sizeof(struct rz_bin_te_section_t)))) {
		perror("malloc (sections)");
		return NULL;
	}
	ut64 delta = rz_bin_te_get_stripped_delta(bin);
	for (i = 0; i < sections_count; i++) {
		memcpy(sections[i].name, shdr[i].Name, TE_IMAGE_SIZEOF_NAME);
		// not a null terminated string if len==buflen
		// sections[i].name[TE_IMAGE_SIZEOF_NAME] = '\0';
		sections[i].vaddr = shdr[i].VirtualAddress >= delta ? shdr[i].VirtualAddress - delta : 0;
		sections[i].size = shdr[i].SizeOfRawData;
		sections[i].vsize = shdr[i].VirtualSize;
		sections[i].paddr = shdr[i].PointerToRawData >= delta ? shdr[i].PointerToRawData - delta : 0;
		sections[i].flags = shdr[i].Characteristics;
		sections[i].last = 0;
	}
	sections[i].last = 1;
	return sections;
}

char *rz_bin_te_get_subsystem(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}
	switch (bin->header->Subsystem) {
	case TE_IMAGE_SUBSYSTEM_NATIVE:
		return rz_str_dup("Native");
	case TE_IMAGE_SUBSYSTEM_WINDOWS_GUI:
		return rz_str_dup("Windows GUI");
	case TE_IMAGE_SUBSYSTEM_WINDOWS_CUI:
		return rz_str_dup("Windows CUI");
	case TE_IMAGE_SUBSYSTEM_POSIX_CUI:
		return rz_str_dup("POSIX CUI");
	case TE_IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
		return rz_str_dup("Windows CE GUI");
	case TE_IMAGE_SUBSYSTEM_EFI_APPLICATION:
		return rz_str_dup("EFI Application");
	case TE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
		return rz_str_dup("EFI Boot Service Driver");
	case TE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
		return rz_str_dup("EFI Runtime Driver");
	case TE_IMAGE_SUBSYSTEM_EFI_ROM:
		return rz_str_dup("EFI ROM");
	case TE_IMAGE_SUBSYSTEM_XBOX:
		return rz_str_dup("XBOX");
	default:
		return rz_str_dup("Unknown");
	}
}

void *rz_bin_te_free(struct rz_bin_te_obj_t *bin) {
	if (!bin) {
		return NULL;
	}
	free(bin->header);
	free(bin->section_header);
	rz_buf_free(bin->b);
	sdb_free(bin->kv);
	free(bin);
	return NULL;
}

struct rz_bin_te_obj_t *rz_bin_te_new(const char *file) {
	struct rz_bin_te_obj_t *bin = RZ_NEW0(struct rz_bin_te_obj_t);
	if (!bin) {
		return NULL;
	}
	bin->file = file;
	size_t binsz;
	ut8 *buf = (ut8 *)rz_file_slurp(file, &binsz);
	bin->size = binsz;
	if (!buf) {
		return rz_bin_te_free(bin);
	}
	bin->b = rz_buf_new_with_bytes(NULL, 0);
	if (!rz_buf_set_bytes(bin->b, buf, bin->size)) {
		free(buf);
		return rz_bin_te_free(bin);
	}
	free(buf);
	if (!rz_bin_te_init(bin)) {
		return rz_bin_te_free(bin);
	}
	return bin;
}

struct rz_bin_te_obj_t *rz_bin_te_new_buf(RzBuffer *buf) {
	struct rz_bin_te_obj_t *bin = RZ_NEW0(struct rz_bin_te_obj_t);
	if (!bin) {
		return NULL;
	}
	bin->kv = sdb_new0();
	bin->size = rz_buf_size(buf);
	bin->b = rz_buf_new_with_buf(buf);
	if (!bin->b || bin->size == UT64_MAX) {
		return rz_bin_te_free(bin);
	}
	if (!rz_bin_te_init(bin)) {
		return rz_bin_te_free(bin);
	}
	return bin;
}
