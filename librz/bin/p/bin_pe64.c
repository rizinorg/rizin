// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only
#define RZ_BIN_PE64 1

/* ARM64 PE32+ .pdata / .xdata exception record format */
#define PE64_ARM64_PDATA_ENTRY_SIZE       (2 * sizeof(ut32)) /* BeginAddress + UnwindData */
#define PE64_ARM64_PDATA_FLAG_MASK        0x3u
#define PE64_ARM64_PDATA_FLAG_XDATA       0u
#define PE64_ARM64_PDATA_FLAG_PACKED      1u
#define PE64_ARM64_PDATA_PACKED_LEN_SHIFT 2
#define PE64_ARM64_PDATA_PACKED_LEN_MASK  0x7ffu
#define PE64_ARM64_INSN_SIZE              4u
#define PE64_ARM64_XDATA_HEADER_SIZE      sizeof(ut32)
#define PE64_ARM64_XDATA_LEN_MASK         0x3ffffu
#define PE64_ARM64_XDATA_VERS_SHIFT       18
#define PE64_ARM64_XDATA_VERS_MASK        0x3u
#include "bin_pe.inc"
#define PE64_RUNTIME_FUNCTION_INDIRECT 0x1u

// equivalent of PE64_UNWIND_INFO but endian-free
typedef struct windows_x64_unwind_info_t {
	ut8 Version; // : 3;
	ut8 Flags; // : 5;
	ut8 SizeOfProlog;
	ut8 CountOfCodes;
	ut8 FrameRegister; // : 4;
	ut8 FrameOffset; // : 4;
} WinUnwindInfo;

static bool windows_unwind_info_read(WinUnwindInfo *info, RzBuffer *b, ut64 at) {
	ut8 tmp[sizeof(PE64_UNWIND_INFO)] = { 0 };

	if (!rz_buf_read_at(b, at, tmp, sizeof(tmp))) {
		return false;
	}

	// The ordering of bits in C bitfields is implementation defined.
	// this ensures the endianness (here is little endian) is kept
	info->Version = tmp[0] & 0x07;
	info->Flags = tmp[0] >> 3;
	info->SizeOfProlog = tmp[1];
	info->CountOfCodes = tmp[2];
	info->FrameRegister = tmp[3] & 0x0F;
	info->FrameOffset = tmp[3] >> 4;
	return true;
}

static bool pe64_check_buffer(RzBuffer *b) {
	ut64 length = rz_buf_size(b);
	if (length <= 0x3d) {
		return false;
	}

	ut16 idx;
	if (!rz_buf_read_le16_at(b, 0x3c, &idx)) {
		return false;
	}

	if (idx + 26 < length) {
		/* Here PE signature for usual PE files
		 * and PL signature for Phar Lap TNT DOS extender 32bit executables
		 */
		ut8 buf[2];
		rz_buf_read_at(b, 0, buf, sizeof(buf));
		if (!memcmp(buf, "MZ", 2)) {
			rz_buf_read_at(b, idx, buf, sizeof(buf));
			// TODO: Add one more indicator, to prevent false positives
			// if (!memcmp (buf, "PL", 2)) { return true; }
			if (!memcmp(buf, "PE", 2)) {
				rz_buf_read_at(b, idx + 0x18, buf, sizeof(buf));
				return !memcmp(buf, "\x0b\x02", 2);
			}
		}
	}
	return false;
}

static RzPVector /*<RzBinField *>*/ *pe64_fields(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_field_free);
	if (!ret) {
		return NULL;
	}

#define ROWL(buf, nam, siz, val, fmt) \
	rz_pvector_push(ret, rz_bin_field_new(addr, addr, siz, nam, rz_strf(buf, "0x%08" PFMT64x, (ut64)val), fmt, false));

	struct PE_(rz_bin_pe_obj_t) *bin = bf->o->bin_obj;
	ut64 addr = bin->rich_header_offset ? bin->rich_header_offset : 128;

	char tmpbuf[15];
	RzListIter *it;
	Pe_image_rich_entry *rich;
	rz_list_foreach (bin->rich_entries, it, rich) {
		rz_pvector_push(ret, rz_bin_field_new(addr, addr, 0, "RICH_ENTRY_NAME", rich->productName, "s", false));
		ROWL(tmpbuf, "RICH_ENTRY_ID", 2, rich->productId, "x");
		addr += 2;
		ROWL(tmpbuf, "RICH_ENTRY_VERSION", 2, rich->minVersion, "x");
		addr += 2;
		ROWL(tmpbuf, "RICH_ENTRY_TIMES", 4, rich->timesUsed, "x");
		addr += 4;
	}

	ROWL(tmpbuf, "Signature", 4, bin->nt_headers->Signature, "x");
	addr += 4;
	ROWL(tmpbuf, "Machine", 2, bin->nt_headers->file_header.Machine, "x");
	addr += 2;
	ROWL(tmpbuf, "NumberOfSections", 2, bin->nt_headers->file_header.NumberOfSections, "x");
	addr += 2;
	ROWL(tmpbuf, "TimeDateStamp", 4, bin->nt_headers->file_header.TimeDateStamp, "x");
	addr += 4;
	ROWL(tmpbuf, "PointerToSymbolTable", 4, bin->nt_headers->file_header.PointerToSymbolTable, "x");
	addr += 4;
	ROWL(tmpbuf, "NumberOfSymbols ", 4, bin->nt_headers->file_header.NumberOfSymbols, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfOptionalHeader", 2, bin->nt_headers->file_header.SizeOfOptionalHeader, "x");
	addr += 2;
	ROWL(tmpbuf, "Characteristics", 2, bin->nt_headers->file_header.Characteristics, "x");
	addr += 2;
	ROWL(tmpbuf, "Magic", 2, bin->nt_headers->optional_header.Magic, "x");
	addr += 2;
	ROWL(tmpbuf, "MajorLinkerVersion", 1, bin->nt_headers->optional_header.MajorLinkerVersion, "x");
	addr += 1;
	ROWL(tmpbuf, "MinorLinkerVersion", 1, bin->nt_headers->optional_header.MinorLinkerVersion, "x");
	addr += 1;
	ROWL(tmpbuf, "SizeOfCode", 4, bin->nt_headers->optional_header.SizeOfCode, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfInitializedData", 4, bin->nt_headers->optional_header.SizeOfInitializedData, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfUninitializedData", 4, bin->nt_headers->optional_header.SizeOfUninitializedData, "x");
	addr += 4;
	ROWL(tmpbuf, "AddressOfEntryPoint", 4, bin->nt_headers->optional_header.AddressOfEntryPoint, "x");
	addr += 4;
	ROWL(tmpbuf, "BaseOfCode", 4, bin->nt_headers->optional_header.BaseOfCode, "x");
	addr += 4;
	ROWL(tmpbuf, "ImageBase", 4, bin->nt_headers->optional_header.ImageBase, "x");
	addr += 4;
	ROWL(tmpbuf, "SectionAlignment", 4, bin->nt_headers->optional_header.SectionAlignment, "x");
	addr += 4;
	ROWL(tmpbuf, "FileAlignment", 4, bin->nt_headers->optional_header.FileAlignment, "x");
	addr += 4;
	ROWL(tmpbuf, "MajorOperatingSystemVersion", 2, bin->nt_headers->optional_header.MajorOperatingSystemVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "MinorOperatingSystemVersion", 2, bin->nt_headers->optional_header.MinorOperatingSystemVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "MajorImageVersion", 2, bin->nt_headers->optional_header.MajorImageVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "MinorImageVersion", 2, bin->nt_headers->optional_header.MinorImageVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "MajorSubsystemVersion", 2, bin->nt_headers->optional_header.MajorSubsystemVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "MinorSubsystemVersion", 2, bin->nt_headers->optional_header.MinorSubsystemVersion, "x");
	addr += 2;
	ROWL(tmpbuf, "Win32VersionValue", 4, bin->nt_headers->optional_header.Win32VersionValue, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfImage", 4, bin->nt_headers->optional_header.SizeOfImage, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfHeaders", 4, bin->nt_headers->optional_header.SizeOfHeaders, "x");
	addr += 4;
	ROWL(tmpbuf, "CheckSum", 4, bin->nt_headers->optional_header.CheckSum, "x");
	addr += 4;
	ROWL(tmpbuf, "Subsystem", 24, bin->nt_headers->optional_header.Subsystem, "x");
	addr += 2;
	ROWL(tmpbuf, "DllCharacteristics", 2, bin->nt_headers->optional_header.DllCharacteristics, "x");
	addr += 2;
	ROWL(tmpbuf, "SizeOfStackReserve", 4, bin->nt_headers->optional_header.SizeOfStackReserve, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfStackCommit", 4, bin->nt_headers->optional_header.SizeOfStackCommit, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfHeapReserve", 4, bin->nt_headers->optional_header.SizeOfHeapReserve, "x");
	addr += 4;
	ROWL(tmpbuf, "SizeOfHeapCommit", 4, bin->nt_headers->optional_header.SizeOfHeapCommit, "x");
	addr += 4;
	ROWL(tmpbuf, "LoaderFlags", 4, bin->nt_headers->optional_header.LoaderFlags, "x");
	addr += 4;
	ROWL(tmpbuf, "NumberOfRvaAndSizes", 4, bin->nt_headers->optional_header.NumberOfRvaAndSizes, "x");
	addr += 4;

	int i;
	ut64 tmp = addr;
	for (i = 0; i < PE_IMAGE_DIRECTORY_ENTRIES - 1; i++) {
		if (bin->nt_headers->optional_header.DataDirectory[i].Size > 0) {
			addr = tmp + i * 8;
			switch (i) {
			case PE_IMAGE_DIRECTORY_ENTRY_EXPORT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_EXPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_EXPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_IMPORT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_RESOURCE:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_RESOURCE", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_RESOURCE", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_EXCEPTION", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_EXCEPTION", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_SECURITY:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_SECURITY", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_SECURITY", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_BASERELOC:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_BASERELOC", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_BASERELOC", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_DEBUG:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_DEBUG", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_DEBUG", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_COPYRIGHT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_COPYRIGHT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_COPYRIGHT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_GLOBALPTR:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_GLOBALPTR", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_GLOBALPTR", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_TLS:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_TLS", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_TLS", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_IAT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_IAT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_IAT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			case PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR:
				ROWL(tmpbuf, "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 4,
					bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, "x");
				addr += 4;
				ROWL(tmpbuf, "SIZE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 4,
					bin->nt_headers->optional_header.DataDirectory[i].Size, "x");
				break;
			}
		}
	}

	return ret;
}

static RzStructuredData *pe64_structure(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);

	struct PE_(rz_bin_pe_obj_t) *bin = bf->o->bin_obj;
	if (!bin) {
		return NULL;
	}

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}

	RzStructuredData *pe64 = rz_structured_data_map_add_map(info, "pe64");
	if (!pe64) {
		rz_structured_data_free(info);
		return NULL;
	}

	RzStructuredData *image = rz_structured_data_map_add_map(pe64, "IMAGE_NT_HEADERS");
	if (!image) {
		rz_structured_data_free(info);
		return NULL;
	}

	rz_structured_data_map_add_unsigned(image, "Signature", bin->nt_headers->Signature, true);

	if (!(image = rz_structured_data_map_add_map(pe64, "IMAGE_FILE_HEADERS"))) {
		rz_structured_data_free(info);
		return NULL;
	}

	rz_structured_data_map_add_unsigned(image, "Machine", bin->nt_headers->file_header.Machine, true);
	rz_structured_data_map_add_unsigned(image, "NumberOfSections", bin->nt_headers->file_header.NumberOfSections, false);
	rz_structured_data_map_add_unsigned(image, "TimeDateStamp", bin->nt_headers->file_header.TimeDateStamp, false);
	rz_structured_data_map_add_unsigned(image, "PointerToSymbolTable", bin->nt_headers->file_header.PointerToSymbolTable, true);
	rz_structured_data_map_add_unsigned(image, "NumberOfSymbols", bin->nt_headers->file_header.NumberOfSymbols, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfOptionalHeader", bin->nt_headers->file_header.SizeOfOptionalHeader, false);
	rz_structured_data_map_add_unsigned(image, "Characteristics", bin->nt_headers->file_header.Characteristics, true);

	if (!(image = rz_structured_data_map_add_map(pe64, "IMAGE_OPTIONAL_HEADERS"))) {
		rz_structured_data_free(info);
		return NULL;
	}

	rz_structured_data_map_add_unsigned(image, "Magic", bin->nt_headers->optional_header.Magic, true);
	rz_structured_data_map_add_unsigned(image, "MajorLinkerVersion", bin->nt_headers->optional_header.MajorLinkerVersion, false);
	rz_structured_data_map_add_unsigned(image, "MinorLinkerVersion", bin->nt_headers->optional_header.MinorLinkerVersion, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfCode", bin->nt_headers->optional_header.SizeOfCode, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfInitializedData", bin->nt_headers->optional_header.SizeOfInitializedData, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfUninitializedData", bin->nt_headers->optional_header.SizeOfUninitializedData, false);
	rz_structured_data_map_add_unsigned(image, "AddressOfEntryPoint", bin->nt_headers->optional_header.AddressOfEntryPoint, true);
	rz_structured_data_map_add_unsigned(image, "BaseOfCode", bin->nt_headers->optional_header.BaseOfCode, true);
	rz_structured_data_map_add_unsigned(image, "ImageBase", bin->nt_headers->optional_header.ImageBase, true);
	rz_structured_data_map_add_unsigned(image, "SectionAlignment", bin->nt_headers->optional_header.SectionAlignment, true);
	rz_structured_data_map_add_unsigned(image, "FileAlignment", bin->nt_headers->optional_header.FileAlignment, true);
	rz_structured_data_map_add_unsigned(image, "MajorOperatingSystemVersion", bin->nt_headers->optional_header.MajorOperatingSystemVersion, true);
	rz_structured_data_map_add_unsigned(image, "MinorOperatingSystemVersion", bin->nt_headers->optional_header.MinorOperatingSystemVersion, true);
	rz_structured_data_map_add_unsigned(image, "MajorImageVersion", bin->nt_headers->optional_header.MajorImageVersion, true);
	rz_structured_data_map_add_unsigned(image, "MinorImageVersion", bin->nt_headers->optional_header.MinorImageVersion, true);
	rz_structured_data_map_add_unsigned(image, "MajorSubsystemVersion", bin->nt_headers->optional_header.MajorSubsystemVersion, true);
	rz_structured_data_map_add_unsigned(image, "MinorSubsystemVersion", bin->nt_headers->optional_header.MinorSubsystemVersion, true);
	rz_structured_data_map_add_unsigned(image, "Win32VersionValue", bin->nt_headers->optional_header.Win32VersionValue, true);
	rz_structured_data_map_add_unsigned(image, "SizeOfImage", bin->nt_headers->optional_header.SizeOfImage, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfHeaders", bin->nt_headers->optional_header.SizeOfHeaders, false);
	rz_structured_data_map_add_unsigned(image, "CheckSum", bin->nt_headers->optional_header.CheckSum, true);
	rz_structured_data_map_add_unsigned(image, "Subsystem", bin->nt_headers->optional_header.Subsystem, true);
	rz_structured_data_map_add_unsigned(image, "DllCharacteristics", bin->nt_headers->optional_header.DllCharacteristics, true);
	rz_structured_data_map_add_unsigned(image, "SizeOfStackReserve", bin->nt_headers->optional_header.SizeOfStackReserve, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfStackCommit", bin->nt_headers->optional_header.SizeOfStackCommit, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfHeapReserve", bin->nt_headers->optional_header.SizeOfHeapReserve, false);
	rz_structured_data_map_add_unsigned(image, "SizeOfHeapCommit", bin->nt_headers->optional_header.SizeOfHeapCommit, false);
	rz_structured_data_map_add_unsigned(image, "LoaderFlags", bin->nt_headers->optional_header.LoaderFlags, true);
	rz_structured_data_map_add_unsigned(image, "NumberOfRvaAndSizes", bin->nt_headers->optional_header.NumberOfRvaAndSizes, false);

	if (rz_list_length(bin->rich_entries) > 0) {
		if (!(image = rz_structured_data_map_add_array(pe64, "RICH_FIELDS"))) {
			rz_structured_data_free(info);
			return NULL;
		}

		RzListIter *it;
		Pe_image_rich_entry *entry;
		rz_list_foreach (bin->rich_entries, it, entry) {
			RzStructuredData *field = rz_structured_data_array_add_map(image);
			if (!field) {
				rz_structured_data_free(info);
				return NULL;
			}

			rz_structured_data_map_add_unsigned(field, "Product", entry->productId, false);
			rz_structured_data_map_add_string(field, "Name", entry->productName);
			rz_structured_data_map_add_unsigned(field, "Version", entry->minVersion, false);
			rz_structured_data_map_add_unsigned(field, "Times", entry->timesUsed, false);
		}
	}

	for (size_t i = 0; i < PE_IMAGE_DIRECTORY_ENTRIES - 1; i++) {
		if (bin->nt_headers->optional_header.DataDirectory[i].Size < 1) {
			continue;
		}

		const char *name = "unknown";
		switch (i) {
		case PE_IMAGE_DIRECTORY_ENTRY_EXPORT:
			name = "IMAGE_DIRECTORY_ENTRY_EXPORT";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_IMPORT:
			name = "IMAGE_DIRECTORY_ENTRY_IMPORT";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_RESOURCE:
			name = "IMAGE_DIRECTORY_ENTRY_RESOURCE";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION:
			name = "IMAGE_DIRECTORY_ENTRY_EXCEPTION";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_SECURITY:
			name = "IMAGE_DIRECTORY_ENTRY_SECURITY";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_BASERELOC:
			name = "IMAGE_DIRECTORY_ENTRY_BASERELOC";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_DEBUG:
			name = "IMAGE_DIRECTORY_ENTRY_DEBUG";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_COPYRIGHT:
			name = "IMAGE_DIRECTORY_ENTRY_COPYRIGHT";
			name = "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_GLOBALPTR:
			name = "IMAGE_DIRECTORY_ENTRY_GLOBALPTR";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_TLS:
			name = "IMAGE_DIRECTORY_ENTRY_TLS";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG:
			name = "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT:
			name = "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_IAT:
			name = "IMAGE_DIRECTORY_ENTRY_IAT";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT:
			name = "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT";
			break;
		case PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR:
			name = "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR";
			break;
		}

		if (!(image = rz_structured_data_map_add_map(pe64, name))) {
			rz_structured_data_free(info);
			return NULL;
		}
		rz_structured_data_map_add_unsigned(image, "VirtualAddress", bin->nt_headers->optional_header.DataDirectory[i].VirtualAddress, true);
		rz_structured_data_map_add_unsigned(image, "Size", bin->nt_headers->optional_header.DataDirectory[i].Size, false);
	}

	return info;
}

#define RzBinPEObj struct PE_(rz_bin_pe_obj_t)
static inline int find_section(RzBinPEObj *bin, PE_DWord rva) {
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

static inline ut64 rva_to_paddr(const struct rz_bin_pe_section_t *section, ut64 rva) {
	return section->paddr + (rva - section->vaddr);
}

static inline const struct rz_bin_pe_section_t *get_section(RzBinPEObj *bin, const struct rz_bin_pe_section_t *unwind_data_section, PE_DWord rva) {
	if (!unwind_data_section ||
		UT64_ADD_OVFCHK(unwind_data_section->vaddr, unwind_data_section->vsize) ||
		(rva < unwind_data_section->vaddr || rva >= unwind_data_section->vaddr + unwind_data_section->vsize)) {
		const int section_idx = find_section(bin, rva);
		if (section_idx == -1) {
			return NULL;
		}
		if (bin->sections[section_idx].paddr > rz_buf_size(bin->b)) {
			return NULL;
		}
		return &bin->sections[section_idx];
	}
	return unwind_data_section;
}

static bool read_pe64_runtime_function(RzBuffer *buf, ut64 base, PE64_RUNTIME_FUNCTION *rfcn, bool big_endian) {
	ut64 offset = base;
	return rz_buf_read_ble32_offset(buf, &offset, &rfcn->BeginAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, &offset, &rfcn->EndAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, &offset, &rfcn->UnwindInfoAddress, big_endian);
}

static bool read_pe64_scope_record(RzBuffer *buf, ut64 base, PE64_SCOPE_RECORD *record, bool big_endian) {
	ut64 offset = base;
	return rz_buf_read_ble32_offset(buf, &offset, &record->BeginAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, &offset, &record->EndAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, &offset, &record->HandlerAddress, big_endian) &&
		rz_buf_read_ble32_offset(buf, &offset, &record->JumpTarget, big_endian);
}

static RzPVector /*<RzBinTrycatch *>*/ *pe64_trycatch(RzBinFile *bf) {
	ut64 baseAddr = bf->o->opts.baseaddr;
	ut64 offset;

	struct PE_(rz_bin_pe_obj_t) *bin = bf->o->bin_obj;
	if (!bin->nt_headers || bin->nt_headers->file_header.Machine != PE_IMAGE_FILE_MACHINE_AMD64) {
		return NULL;
	}
	if (bin->optional_header->NumberOfRvaAndSizes < PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
		return NULL;
	}
	if (bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress == 0) {
		return NULL;
	}
	PE_(image_data_directory) *expdir = &bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (!expdir->Size) {
		return NULL;
	}
	const struct rz_bin_pe_section_t *pdata = get_section(bin, NULL, expdir->VirtualAddress);
	if (!pdata) {
		return NULL;
	}
	const ut64 paddr = rva_to_paddr(pdata, expdir->VirtualAddress);
	if (paddr > rz_buf_size(bin->b)) {
		return NULL;
	}

	RzPVector *tc_vec = rz_pvector_new((RzPVectorFree)rz_bin_trycatch_free);
	if (!tc_vec) {
		return NULL;
	}
	const struct rz_bin_pe_section_t *unwind_data_section = NULL;

	const ut64 end = RZ_MIN(rz_buf_size(bin->b), pdata->paddr + pdata->size);

	for (offset = paddr; offset < end; offset += sizeof(PE64_RUNTIME_FUNCTION)) {
		PE64_RUNTIME_FUNCTION rfcn = { 0 };
		bool suc = read_pe64_runtime_function(bin->b, offset, &rfcn, bin->big_endian);
		if (!rfcn.BeginAddress) {
			break;
		}
		ut32 savedBeginOff = rfcn.BeginAddress;
		ut32 savedEndOff = rfcn.EndAddress;
		while (suc && rfcn.UnwindData & 1) {
			ut64 paddr = rva_to_paddr(pdata, rfcn.UnwindData & ~1);
			suc = read_pe64_runtime_function(bin->b, paddr, &rfcn, bin->big_endian);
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
		suc = windows_unwind_info_read(&info, bin->b, unwind_data_paddr);
		if (!suc || info.Version != 1 || (!(info.Flags & PE64_UNW_FLAG_EHANDLER) && !(info.Flags & PE64_UNW_FLAG_CHAININFO))) {
			continue;
		}

		ut32 sizeOfCodeEntries = info.CountOfCodes % 2 ? info.CountOfCodes + 1 : info.CountOfCodes;
		sizeOfCodeEntries *= sizeof(PE64_UNWIND_CODE);
		ut64 exceptionDataOff = unwind_data_paddr + offsetof(PE64_UNWIND_INFO, UnwindCode) + sizeOfCodeEntries;

		if (info.Flags & PE64_UNW_FLAG_CHAININFO) {
			savedBeginOff = rfcn.BeginAddress;
			savedEndOff = rfcn.EndAddress;
			do {
				if (!read_pe64_runtime_function(bin->b, exceptionDataOff, &rfcn, bin->big_endian)) {
					break;
				}
				unwind_data_section = get_section(bin, unwind_data_section, rfcn.UnwindData);
				if (!unwind_data_section) {
					break;
				}
				unwind_data_paddr = rva_to_paddr(unwind_data_section, rfcn.UnwindData);
				suc = windows_unwind_info_read(&info, bin->b, unwind_data_paddr);
				if (!suc || info.Version != 1) {
					break;
				}
				while (suc && (unwind_data_paddr & 1)) {
					suc = read_pe64_runtime_function(bin->b, unwind_data_paddr & ~1, &rfcn, bin->big_endian);
					unwind_data_paddr = rva_to_paddr(unwind_data_section, rfcn.UnwindData);
				}
				if (!suc || info.Version != 1) {
					break;
				}
				sizeOfCodeEntries = info.CountOfCodes % 2 ? info.CountOfCodes + 1 : info.CountOfCodes;
				sizeOfCodeEntries *= sizeof(PE64_UNWIND_CODE);
				exceptionDataOff = unwind_data_paddr + offsetof(PE64_UNWIND_INFO, UnwindCode) + sizeOfCodeEntries;
			} while (info.Flags & PE64_UNW_FLAG_CHAININFO);
			if (!(info.Flags & PE64_UNW_FLAG_EHANDLER)) {
				continue;
			}
			rfcn.BeginAddress = savedBeginOff;
			rfcn.EndAddress = savedEndOff;
		}

		ut32 handler = 0;
		if (!rz_buf_read_ble32_at(bin->b, exceptionDataOff, &handler, bin->big_endian)) {
			continue;
		}
		exceptionDataOff += sizeof(ut32);

		PE64_SCOPE_TABLE tbl;
		if (!rz_buf_read_ble32_at(bin->b, exceptionDataOff, &tbl.Count, bin->big_endian)) {
			continue;
		}
		if (!unwind_data_section) {
			continue;
		}
		const ut64 last_scope_addr = RZ_MIN(rz_buf_size(bin->b), unwind_data_section->paddr + unwind_data_section->size) - sizeof(PE64_SCOPE_RECORD);
		PE64_SCOPE_RECORD scope;
		ut64 scopeRecOff = exceptionDataOff + sizeof(tbl);
		int i;
		for (i = 0; i < tbl.Count && scopeRecOff <= last_scope_addr; i++, scopeRecOff += sizeof(PE64_SCOPE_RECORD)) {
			if (!read_pe64_scope_record(bin->b, scopeRecOff, &scope, bin->big_endian)) {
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
			ut64 handlerAddr = scope.HandlerAddress == 1 ? 0 : scope.HandlerAddress + baseAddr;
			RzBinTrycatch *tc = rz_bin_trycatch_new(
				rfcn.BeginAddress + baseAddr,
				scope.BeginAddress + baseAddr,
				scope.EndAddress + baseAddr,
				scope.JumpTarget + baseAddr,
				handlerAddr);
			rz_pvector_push(tc_vec, tc);
		}
	}
	return tc_vec;
}

typedef struct {
	ut32 root_rva;
	ut32 begin_rva;
	ut32 end_rva;
} Pe64ChainedRange;

static int cmp_pe64_chained_range(const void *a, const void *b, void *user) {
	(void)user;
	const Pe64ChainedRange *ca = a;
	const Pe64ChainedRange *cb = b;
	if (ca->root_rva != cb->root_rva) {
		return RZ_NUM_CMP(ca->root_rva, cb->root_rva);
	}
	return RZ_NUM_CMP(ca->begin_rva, cb->begin_rva);
}

static bool pe64_read_unwind_info(struct PE_(rz_bin_pe_obj_t) * bin,
	const struct rz_bin_pe_section_t **sec_cache,
	ut64 buf_size,
	ut32 unwind_rva,
	WinUnwindInfo *info,
	ut64 *out_paddr,
	ut64 *out_sec_end) {
	const struct rz_bin_pe_section_t *sec = get_section(bin, *sec_cache, unwind_rva);
	if (!sec) {
		return false;
	}
	*sec_cache = sec;
	ut64 paddr = rva_to_paddr(sec, unwind_rva);
	ut64 sec_end = UT64_ADD_OVFCHK(sec->paddr, sec->size)
		? buf_size
		: RZ_MIN(buf_size, sec->paddr + sec->size);
	if (UT64_ADD_OVFCHK(paddr, sizeof(PE64_UNWIND_INFO)) ||
		paddr + sizeof(PE64_UNWIND_INFO) > sec_end ||
		!windows_unwind_info_read(info, bin->b, paddr) ||
		(info->Version != 1 && info->Version != 2)) {
		return false;
	}
	*out_paddr = paddr;
	*out_sec_end = sec_end;
	return true;
}

static bool pe64_read_runtime_function_at_rva(struct PE_(rz_bin_pe_obj_t) * bin,
	const struct rz_bin_pe_section_t **sec_cache,
	ut64 buf_size,
	ut32 target_rva,
	PE64_RUNTIME_FUNCTION *out) {
	const struct rz_bin_pe_section_t *sec = get_section(bin, *sec_cache, target_rva);
	if (!sec) {
		return false;
	}
	*sec_cache = sec;
	ut64 paddr = rva_to_paddr(sec, target_rva);
	ut64 sec_end = UT64_ADD_OVFCHK(sec->paddr, sec->size)
		? buf_size
		: RZ_MIN(buf_size, sec->paddr + sec->size);
	if (UT64_ADD_OVFCHK(paddr, sizeof(PE64_RUNTIME_FUNCTION)) ||
		paddr + sizeof(PE64_RUNTIME_FUNCTION) > sec_end) {
		return false;
	}
	return read_pe64_runtime_function(bin->b, paddr, out, bin->big_endian);
}

static ut32 pe64_chained_root_rva(struct PE_(rz_bin_pe_obj_t) * bin,
	const struct rz_bin_pe_section_t **sec_cache,
	ut64 buf_size,
	const PE64_RUNTIME_FUNCTION *start_rfcn) {
	PE64_RUNTIME_FUNCTION cur = *start_rfcn;
	for (ut32 depth = 0; depth < 16; depth++) {
		if (cur.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT) {
			ut32 target_rva = cur.UnwindData & ~PE64_RUNTIME_FUNCTION_INDIRECT;
			PE64_RUNTIME_FUNCTION parent = { 0 };
			if (!target_rva ||
				!pe64_read_runtime_function_at_rva(bin, sec_cache, buf_size, target_rva, &parent) ||
				!parent.BeginAddress) {
				return 0;
			}
			cur = parent;
			if (!(cur.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT)) {
				WinUnwindInfo info;
				ut64 unwind_paddr = 0, unwind_sec_end = 0;
				if (!pe64_read_unwind_info(bin, sec_cache, buf_size, cur.UnwindData, &info, &unwind_paddr, &unwind_sec_end)) {
					return 0;
				}
				if (!(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
					return cur.BeginAddress;
				}
			}
			continue;
		}
		WinUnwindInfo info;
		ut64 unwind_paddr = 0, unwind_sec_end = 0;
		if (!pe64_read_unwind_info(bin, sec_cache, buf_size, cur.UnwindData, &info, &unwind_paddr, &unwind_sec_end)) {
			return 0;
		}
		if (!(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
			return cur.BeginAddress;
		}
		ut64 code_bytes = (ut64)((info.CountOfCodes + 1u) & ~1u) * sizeof(PE64_UNWIND_CODE);
		ut64 chain_off = unwind_paddr + offsetof(PE64_UNWIND_INFO, UnwindCode) + code_bytes;
		PE64_RUNTIME_FUNCTION parent = { 0 };
		if (chain_off > unwind_sec_end || unwind_sec_end - chain_off < sizeof(PE64_RUNTIME_FUNCTION) ||
			!read_pe64_runtime_function(bin->b, chain_off, &parent, bin->big_endian) ||
			!parent.BeginAddress) {
			return 0;
		}
		cur = parent;
	}
	return 0;
}

static RzVector /*<RzInterval>*/ *pe64_arm64_function_ranges(
	RzBinPEObj *bin, ut64 paddr, ut64 end, ut64 buf_size, ut64 baseAddr,
	RzVector /*<RzInterval>*/ *res) {
	const struct rz_bin_pe_section_t *unwind_data_section = NULL;
	const struct rz_bin_pe_section_t *code_section = NULL;

	for (ut64 offset = paddr; offset + PE64_ARM64_PDATA_ENTRY_SIZE <= end; offset += PE64_ARM64_PDATA_ENTRY_SIZE) {
		ut32 begin_rva = 0, unwind_data = 0;
		ut64 pos = offset;
		if (!rz_buf_read_ble32_offset(bin->b, &pos, &begin_rva, bin->big_endian) ||
			!rz_buf_read_ble32_offset(bin->b, &pos, &unwind_data, bin->big_endian)) {
			break;
		}
		if (!begin_rva) {
			break;
		}
		ut32 flag = unwind_data & PE64_ARM64_PDATA_FLAG_MASK;
		ut64 func_len = 0;
		switch (flag) {
		case PE64_ARM64_PDATA_FLAG_PACKED:
			func_len = (ut64)((unwind_data >> PE64_ARM64_PDATA_PACKED_LEN_SHIFT) & PE64_ARM64_PDATA_PACKED_LEN_MASK) * PE64_ARM64_INSN_SIZE;
			break;
		case PE64_ARM64_PDATA_FLAG_XDATA: {
			ut32 xdata_rva = unwind_data & ~PE64_ARM64_PDATA_FLAG_MASK;
			if (!xdata_rva) {
				rz_warn_if_reached();
				continue;
			}
			unwind_data_section = get_section(bin, unwind_data_section, xdata_rva);
			if (!unwind_data_section) {
				rz_warn_if_reached();
				continue;
			}
			ut64 xdata_paddr = rva_to_paddr(unwind_data_section, xdata_rva);
			if (UT64_ADD_OVFCHK(unwind_data_section->paddr, unwind_data_section->size)) {
				goto error;
			}
			ut64 xdata_sec_end = RZ_MIN(buf_size, unwind_data_section->paddr + unwind_data_section->size);
			if (UT64_ADD_OVFCHK(xdata_paddr, PE64_ARM64_XDATA_HEADER_SIZE)) {
				goto error;
			}
			if (xdata_paddr + PE64_ARM64_XDATA_HEADER_SIZE > xdata_sec_end) {
				rz_warn_if_reached();
				continue;
			}
			ut32 hdr = 0;
			ut64 xdata_pos = xdata_paddr;
			if (!rz_buf_read_ble32_offset(bin->b, &xdata_pos, &hdr, bin->big_endian)) {
				rz_warn_if_reached();
				continue;
			}
			ut32 xdata_vers = (hdr >> PE64_ARM64_XDATA_VERS_SHIFT) & PE64_ARM64_XDATA_VERS_MASK;
			if (xdata_vers != 0) {
				continue;
			}
			func_len = (ut64)(hdr & PE64_ARM64_XDATA_LEN_MASK) * PE64_ARM64_INSN_SIZE;
			break;
		}
		default:
			break;
		}
		if (!func_len) {
			continue;
		}
		if (UT64_ADD_OVFCHK(begin_rva, func_len)) {
			goto error;
		}
		ut64 end_rva = begin_rva + func_len;
		code_section = get_section(bin, code_section, begin_rva);
		if (!code_section || !(code_section->perm & PE_IMAGE_SCN_MEM_EXECUTE)) {
			continue;
		}
		if (UT64_ADD_OVFCHK(code_section->vaddr, code_section->vsize)) {
			goto error;
		}
		if (end_rva > (ut64)code_section->vaddr + code_section->vsize) {
			continue;
		}
		if (UT64_ADD_OVFCHK(baseAddr, begin_rva) ||
			UT64_ADD_OVFCHK(baseAddr, end_rva)) {
			goto error;
		}
		RzInterval fr = { .addr = baseAddr + begin_rva, .size = func_len };
		if (!rz_vector_push(res, &fr)) {
			rz_vector_free(res);
			return NULL;
		}
	}
	return res;
error:
	rz_warn_if_reached();
	rz_vector_free(res);
	return NULL;
}

static RzVector /*<RzInterval>*/ *pe64_function_ranges(RZ_NONNULL RzBinFile *bf, RZ_NONNULL RZ_OUT bool *is_vaddr) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj && is_vaddr, NULL);
	*is_vaddr = true;
	struct PE_(rz_bin_pe_obj_t) *bin = bf->o->bin_obj;
	if (!bin->nt_headers || !bin->optional_header) {
		rz_warn_if_reached();
		return NULL;
	}
	const ut16 machine = bin->nt_headers->file_header.Machine;
	if (machine != PE_IMAGE_FILE_MACHINE_AMD64 && machine != PE_IMAGE_FILE_MACHINE_ARM64) {
		RZ_LOG_WARN("pe64: unsupported machine 0x%x for .pdata function ranges\n", machine);
		return NULL;
	}
	if (bin->optional_header->NumberOfRvaAndSizes <= PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
		return NULL;
	}
	PE_(image_data_directory) *expdir = &bin->optional_header->DataDirectory[PE_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
	if (!expdir->VirtualAddress || !expdir->Size) {
		return NULL;
	}
	if (!bin->sections || bin->num_sections < 1) {
		rz_warn_if_reached();
		return NULL;
	}

	const struct rz_bin_pe_section_t *pdata = get_section(bin, NULL, expdir->VirtualAddress);
	if (!pdata) {
		rz_warn_if_reached();
		return NULL;
	}
	const ut64 paddr = rva_to_paddr(pdata, expdir->VirtualAddress);
	const ut64 buf_size = rz_buf_size(bin->b);
	if (paddr >= buf_size) {
		rz_warn_if_reached();
		return NULL;
	}

	RzVector /*<RzInterval>*/ *res = rz_vector_new(sizeof(RzInterval), NULL, NULL);
	if (!res) {
		return NULL;
	}

	HtUU *primary_by_rva = NULL;
	RzVector /*<Pe64ChainedRange>*/ chained;
	rz_vector_init(&chained, sizeof(Pe64ChainedRange), NULL, NULL);

	const ut64 baseAddr = bf->o->opts.baseaddr;
	if (UT64_ADD_OVFCHK(paddr, expdir->Size) ||
		UT64_ADD_OVFCHK(pdata->paddr, pdata->size)) {
		goto error;
	}
	const ut64 dir_end = paddr + expdir->Size;
	const ut64 sec_end = pdata->paddr + pdata->size;
	const ut64 end = RZ_MIN(buf_size, RZ_MIN(dir_end, sec_end));

	if (machine == PE_IMAGE_FILE_MACHINE_ARM64) {
		rz_vector_fini(&chained);
		return pe64_arm64_function_ranges(bin, paddr, end, buf_size, baseAddr, res);
	}

	const struct rz_bin_pe_section_t *code_section = NULL;
	const struct rz_bin_pe_section_t *unwind_data_section = NULL;
	primary_by_rva = ht_uu_new();

	for (ut64 offset = paddr; offset + sizeof(PE64_RUNTIME_FUNCTION) <= end; offset += sizeof(PE64_RUNTIME_FUNCTION)) {
		PE64_RUNTIME_FUNCTION rfcn = { 0 };
		if (!read_pe64_runtime_function(bin->b, offset, &rfcn, bin->big_endian)) {
			break;
		}
		if (!rfcn.BeginAddress) {
			break;
		}
		if (rfcn.EndAddress <= rfcn.BeginAddress) {
			continue;
		}
		/* Validate that BeginAddress lies inside an executable section */
		code_section = get_section(bin, code_section, rfcn.BeginAddress);
		if (!code_section || !(code_section->perm & PE_IMAGE_SCN_MEM_EXECUTE)) {
			continue;
		}
		if (UT64_ADD_OVFCHK(code_section->vaddr, code_section->vsize)) {
			goto error;
		}
		if (rfcn.EndAddress > (ut64)code_section->vaddr + code_section->vsize) {
			continue;
		}
		if (UT64_ADD_OVFCHK(baseAddr, rfcn.BeginAddress) ||
			UT64_ADD_OVFCHK(baseAddr, rfcn.EndAddress)) {
			goto error;
		}
		bool is_chained = (rfcn.UnwindData & PE64_RUNTIME_FUNCTION_INDIRECT) != 0;
		if (!is_chained) {
			WinUnwindInfo info;
			ut64 unwind_paddr = 0, unwind_sec_end = 0;
			if (pe64_read_unwind_info(bin, &unwind_data_section, buf_size, rfcn.UnwindData, &info, &unwind_paddr, &unwind_sec_end) &&
				(info.Flags & PE64_UNW_FLAG_CHAININFO)) {
				is_chained = true;
			}
		}
		if (is_chained) {
			ut32 root_rva = pe64_chained_root_rva(bin, &unwind_data_section, buf_size, &rfcn);
			if (root_rva) {
				Pe64ChainedRange ch = {
					.root_rva = root_rva,
					.begin_rva = rfcn.BeginAddress,
					.end_rva = rfcn.EndAddress,
				};
				rz_vector_push(&chained, &ch);
			}
			continue;
		}

		RzInterval fr = {
			.addr = baseAddr + rfcn.BeginAddress,
			.size = (ut64)(rfcn.EndAddress - rfcn.BeginAddress),
		};
		ut64 idx = rz_vector_len(res);
		if (!rz_vector_push(res, &fr)) {
			rz_vector_fini(&chained);
			ht_uu_free(primary_by_rva);
			rz_vector_free(res);
			return NULL;
		}
		if (primary_by_rva) {
			ht_uu_insert(primary_by_rva, rfcn.BeginAddress, idx);
		}
	}

	if (primary_by_rva && !rz_vector_empty(&chained)) {
		rz_vector_sort(&chained, cmp_pe64_chained_range, false, NULL);
		Pe64ChainedRange *ch;
		rz_vector_foreach (&chained, ch) {
			bool found = false;
			ut64 idx = ht_uu_find(primary_by_rva, ch->root_rva, &found);
			if (!found || idx >= rz_vector_len(res)) {
				continue;
			}
			RzInterval *fr = rz_vector_index_ptr(res, idx);
			if (!fr || !fr->size) {
				continue;
			}
			ut64 fr_end = fr->addr + fr->size;
			ut64 c_start = baseAddr + ch->begin_rva;
			ut64 c_end = baseAddr + ch->end_rva;
			if (c_start >= fr->addr && c_start <= fr_end) {
				if (c_end > fr_end) {
					fr->size = c_end - fr->addr;
				}
			} else {
				/* Non-contiguous hot/cold split: leave upper bound open */
				fr->size = 0;
			}
		}
	}
	rz_vector_fini(&chained);
	ht_uu_free(primary_by_rva);
	return res;
error:
	rz_warn_if_reached();
	rz_vector_fini(&chained);
	ht_uu_free(primary_by_rva);
	rz_vector_free(res);
	return NULL;
}

RzBinPlugin rz_bin_plugin_pe64 = {
	.name = "pe64",
	.desc = "PE64 (PE32+) binary",
	.license = "LGPL3",
	.author = "nibble",
	.get_sdb = &pe_get_sdb,
	.load_buffer = &pe_load_buffer,
	.destroy = &pe_destroy,
	.check_buffer = &pe64_check_buffer,
	.baddr = &pe_baddr,
	.binsym = &pe_binsym,
	.entries = &pe_entries,
	.maps = &pe_maps,
	.sections = &pe_sections,
	.symbols = &pe_symbols,
	.imports = &pe_imports,
	.info = &pe_info,
	.bin_structure = &pe64_structure,
	.fields = &pe64_fields,
	.libs = &pe_libs,
	.relocs = &pe_relocs,
	.get_offset = &pe_get_offset,
	.get_vaddr = &pe_get_vaddr,
	.trycatch = &pe64_trycatch,
	.function_ranges = &pe64_function_ranges,
	.hashes = &pe_compute_hashes,
	.resources = &pe_resources,
	.strings = &pe_strings,
	.section_flag_to_rzlist = &PE_(section_flag_to_rzlist),
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_pe64,
	.version = RZ_VERSION
};
#endif
