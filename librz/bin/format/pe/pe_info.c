// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_set.h>
#include "pe.h"

#define PE_MAX_LOAD_CONFIG_ENTRIES 65536

#ifdef RZ_BIN_PE64
#define PE_PTR_SIZE                         8
#define pe_buf_read_pointer_offset(b, o, p) rz_buf_read_le64_offset(b, o, p)
#else
#define PE_PTR_SIZE                         4
#define pe_buf_read_pointer_offset(b, o, p) rz_buf_read_le32_offset(b, o, p)
#endif

static inline int is_thumb(const PeObj *bin) {
	return bin->nt_headers->optional_header.AddressOfEntryPoint & 1;
}

static inline int is_arm(const PeObj *bin) {
	switch (bin->nt_headers->file_header.Machine) {
	case PE_IMAGE_FILE_MACHINE_ARM:
	case PE_IMAGE_FILE_MACHINE_ARM64:
	case PE_IMAGE_FILE_MACHINE_ARMNT:
	case PE_IMAGE_FILE_MACHINE_THUMB:
		return 1;
	}
	return 0;
}

#define LC_READ_U16(dst) \
	do { \
		if (offset > end || end - offset < 2) { \
			return true; \
		} \
		if (!rz_buf_read_le16_offset(b, &offset, &(dst))) { \
			return false; \
		} \
	} while (0)

#define LC_READ_U32(dst) \
	do { \
		if (offset > end || end - offset < 4) { \
			return true; \
		} \
		if (!rz_buf_read_le32_offset(b, &offset, &(dst))) { \
			return false; \
		} \
	} while (0)

#define LC_READ_PTR(dst) \
	do { \
		if (offset > end || end - offset < PE_PTR_SIZE) { \
			return true; \
		} \
		if (!pe_buf_read_pointer_offset(b, &offset, &(dst))) { \
			return false; \
		} \
	} while (0)

static bool read_image_load_config_directory(RzBuffer *b, ut64 offset, PE_(image_load_config_directory) * config_dir) {
	const ut64 start = offset;
	if (!rz_buf_read_le32_offset(b, &offset, &config_dir->Size) || config_dir->Size < 4) {
		return false;
	}
	if (config_dir->Size > UT64_MAX - start) {
		return false;
	}
	const ut64 end = start + config_dir->Size;

	LC_READ_U32(config_dir->TimeDateStamp);
	LC_READ_U16(config_dir->MajorVersion);
	LC_READ_U16(config_dir->MinorVersion);
	LC_READ_U32(config_dir->GlobalFlagsClear);
	LC_READ_U32(config_dir->GlobalFlagsSet);
	LC_READ_U32(config_dir->CriticalSectionDefaultTimeout);
	LC_READ_PTR(config_dir->DeCommitFreeBlockThreshold);
	LC_READ_PTR(config_dir->DeCommitTotalFreeThreshold);
	LC_READ_PTR(config_dir->LockPrefixTable);
	LC_READ_PTR(config_dir->MaximumAllocationSize);
	LC_READ_PTR(config_dir->VirtualMemoryThreshold);
	LC_READ_PTR(config_dir->ProcessAffinityMask);
	LC_READ_U32(config_dir->ProcessHeapFlags);
	LC_READ_U16(config_dir->CSDVersion);
	LC_READ_U16(config_dir->DependentLoadFlags);
	LC_READ_PTR(config_dir->EditList);
	LC_READ_PTR(config_dir->SecurityCookie);
	LC_READ_PTR(config_dir->SEHandlerTable);
	LC_READ_PTR(config_dir->SEHandlerCount);
	LC_READ_PTR(config_dir->GuardCFCheckFunction);
	LC_READ_PTR(config_dir->GuardCFCheckDispatch);
	LC_READ_PTR(config_dir->GuardCFFunctionTable);
	LC_READ_PTR(config_dir->GuardCFFunctionCount);
	LC_READ_U32(config_dir->GuardFlags);
	LC_READ_U16(config_dir->CodeIntegrity.Flags);
	LC_READ_U16(config_dir->CodeIntegrity.Catalog);
	LC_READ_U32(config_dir->CodeIntegrity.CatalogOffset);
	LC_READ_U32(config_dir->CodeIntegrity.Reserved);
	LC_READ_PTR(config_dir->GuardAddressTakenIatEntryTable);
	LC_READ_PTR(config_dir->GuardAddressTakenIatEntryCount);
	LC_READ_PTR(config_dir->GuardLongJumpTargetTable);
	LC_READ_PTR(config_dir->GuardLongJumpTargetCount);
	LC_READ_PTR(config_dir->DynamicValueRelocTable);
	LC_READ_PTR(config_dir->CHPEMetadataPointer);
	LC_READ_PTR(config_dir->GuardRFFailureRoutine);
	LC_READ_PTR(config_dir->GuardRFFailureRoutineFunctionPointer);
	LC_READ_U32(config_dir->DynamicValueRelocTableOffset);
	LC_READ_U16(config_dir->DynamicValueRelocTableSection);
	LC_READ_U16(config_dir->Reserved2);
	LC_READ_PTR(config_dir->GuardRFVerifyStackPointerFunctionPointer);
	LC_READ_U32(config_dir->HotPatchTableOffset);
	LC_READ_U32(config_dir->Reserved3);
	LC_READ_PTR(config_dir->EnclaveConfigurationPointer);
	LC_READ_PTR(config_dir->VolatileMetadataPointer);
	LC_READ_PTR(config_dir->GuardEHContinuationTable);
	LC_READ_PTR(config_dir->GuardEHContinuationCount);
	LC_READ_PTR(config_dir->GuardXFGCheckFunctionPointer);
	LC_READ_PTR(config_dir->GuardXFGDispatchFunctionPointer);
	LC_READ_PTR(config_dir->GuardXFGTableDispatchFunctionPointer);
	LC_READ_PTR(config_dir->CastGuardOsDeterminedFailureMode);
	return true;
}

#undef LC_READ_U16
#undef LC_READ_U32
#undef LC_READ_PTR

static bool pe_rva_to_mapped_paddr(const PeObj *bin, ut64 rva, ut64 *out_paddr, ut64 *out_avail) {
	if (!bin->sections) {
		return false;
	}
	for (int i = 0; !bin->sections[i].last; i++) {
		const struct pe_section_t *sec = &bin->sections[i];
		ut64 span = RZ_MAX(sec->vsize, sec->size);
		if (rva >= sec->vaddr && rva - sec->vaddr < span) {
			ut64 rel = rva - sec->vaddr;
			if (rel >= sec->size || sec->paddr > bin->size || rel > bin->size - sec->paddr) {
				return false;
			}
			*out_paddr = sec->paddr + rel;
			*out_avail = RZ_MIN(sec->size - rel, bin->size - *out_paddr);
			return true;
		}
	}
	return false;
}

static bool pe_rva_in_exec_section(const PeObj *bin, ut32 rva) {
	if (!bin->sections) {
		return false;
	}
	for (int i = 0; !bin->sections[i].last; i++) {
		const struct pe_section_t *sec = &bin->sections[i];
		if (!(sec->flags & PE_IMAGE_SCN_MEM_EXECUTE)) {
			continue;
		}
		ut64 span = RZ_MAX(sec->vsize, sec->size);
		if (rva >= sec->vaddr && (ut64)rva - sec->vaddr < span) {
			return true;
		}
	}
	return false;
}

static RZ_OWN RzVector /*<ut64>*/ *pe_read_load_config_rva_table(const PeObj *bin, RzBuffer *buf, ut64 table_va, ut64 count, ut32 stride) {
	if (!table_va || !count || stride < 4) {
		return NULL;
	}
	const ut64 image_base = PE_(bin_pe_get_image_base)(bin);
	if (table_va < image_base) {
		return NULL;
	}
	ut64 table_paddr = 0;
	ut64 avail = 0;
	if (!pe_rva_to_mapped_paddr(bin, table_va - image_base, &table_paddr, &avail)) {
		return NULL;
	}
	const ut64 max_entries = RZ_MIN(count, RZ_MIN((ut64)PE_MAX_LOAD_CONFIG_ENTRIES, avail / stride));
	if (!max_entries) {
		return NULL;
	}
	RzVector *out = rz_vector_new(sizeof(ut64), NULL, NULL);
	RzSetU *seen = rz_set_u_new();
	if (!out || !seen) {
		rz_vector_free(out);
		rz_set_u_free(seen);
		return NULL;
	}
	for (ut64 i = 0; i < max_entries; i++) {
		ut32 rva = 0;
		if (!rz_buf_read_le32_at(buf, table_paddr + i * stride, &rva)) {
			break;
		}
		if (!rva || !pe_rva_in_exec_section(bin, rva) || UT64_ADD_OVFCHK(image_base, rva)) {
			continue;
		}
		ut64 va = image_base + rva;
		if (rz_set_u_contains(seen, va)) {
			continue;
		}
		rz_set_u_add(seen, va);
		rz_vector_push(out, &va);
	}
	rz_set_u_free(seen);
	if (rz_vector_empty(out)) {
		rz_vector_free(out);
		return NULL;
	}
	return out;
}

/**
 * \brief Frees a decoded PeLoadConfig structure
 */
void PE_(bin_pe_free_load_config)(RZ_NULLABLE PeLoadConfig *lc) {
	if (!lc) {
		return;
	}
	rz_vector_free(lc->seh_handlers);
	rz_vector_free(lc->guard_cf_functions);
	rz_vector_free(lc->guard_eh_continuations);
	rz_vector_free(lc->guard_longjmp_targets);
	free(lc);
}

/**
 * \brief Decodes IMAGE_LOAD_CONFIG_DIRECTORY, canary status, and control-flow/SEH target tables
 * \param bin The PE object
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_load_config)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->has_canary = false;
	if (!bin->data_directory) {
		return;
	}
	ut64 load_cfg_va = bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
	if (!load_cfg_va) {
		return;
	}
	ut64 load_cfg_pa = 0;
	ut64 avail = 0;
	if (!pe_rva_to_mapped_paddr(bin, load_cfg_va, &load_cfg_pa, &avail) || avail < 4) {
		return;
	}
	PE_(image_load_config_directory)
	config_dir = { 0 };
	if (!read_image_load_config_directory(buf, load_cfg_pa, &config_dir)) {
		return;
	}
	bin->has_canary = config_dir.SecurityCookie != 0;

	PeLoadConfig *lc = RZ_NEW0(PeLoadConfig);
	if (!lc) {
		return;
	}
	lc->size = config_dir.Size;
	lc->security_cookie = config_dir.SecurityCookie;
	lc->guard_flags = config_dir.GuardFlags;
	lc->guard_cf_check_function = config_dir.GuardCFCheckFunction;
	lc->guard_cf_dispatch_function = config_dir.GuardCFCheckDispatch;

	const ut32 extra = (config_dir.GuardFlags & PE_IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK) >>
		PE_IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT;
	const ut32 cf_stride = 4 + extra;

#ifndef RZ_BIN_PE64
	lc->seh_handlers = pe_read_load_config_rva_table(bin, buf, config_dir.SEHandlerTable, config_dir.SEHandlerCount, 4);
#endif
	if (config_dir.GuardFlags & PE_IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) {
		lc->guard_cf_functions = pe_read_load_config_rva_table(bin, buf, config_dir.GuardCFFunctionTable, config_dir.GuardCFFunctionCount, cf_stride);
	}
	if (config_dir.GuardFlags & PE_IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT) {
		lc->guard_eh_continuations = pe_read_load_config_rva_table(bin, buf, config_dir.GuardEHContinuationTable, config_dir.GuardEHContinuationCount, cf_stride);
	}
	if (config_dir.GuardFlags & PE_IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT) {
		lc->guard_longjmp_targets = pe_read_load_config_rva_table(bin, buf, config_dir.GuardLongJumpTargetTable, config_dir.GuardLongJumpTargetCount, 4);
	}

	bin->load_config = lc;
}

/**
 * \brief Returns the decoded load config metadata, or NULL when absent
 */
const PeLoadConfig *PE_(bin_pe_get_load_config)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->load_config;
}

static void pe_add_va_array(RzStructuredData *parent, const char *key, RZ_NULLABLE const RzVector /*<ut64>*/ *vec) {
	if (!vec || rz_vector_empty(vec)) {
		return;
	}
	RzStructuredData *arr = rz_structured_data_map_add_array(parent, key);
	if (!arr) {
		return;
	}
	ut64 *va;
	rz_vector_foreach (vec, va) {
		rz_structured_data_array_add_unsigned(arr, *va, true);
	}
}

/**
 * \brief Serializes decoded LoadConfig target tables into RzStructuredData for iH/iHj
 * \return Owned RzStructuredData map when at least one target table is present, or NULL
 */
RZ_OWN RzStructuredData *PE_(bin_pe_load_config_to_structure)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	const PeLoadConfig *lc = bin->load_config;
	if (!lc || (!lc->seh_handlers && !lc->guard_cf_functions && !lc->guard_eh_continuations && !lc->guard_longjmp_targets)) {
		return NULL;
	}
	RzStructuredData *map = rz_structured_data_new_map();
	if (!map) {
		return NULL;
	}
	rz_structured_data_map_add_unsigned(map, "Size", lc->size, false);
	if (lc->security_cookie) {
		rz_structured_data_map_add_unsigned(map, "SecurityCookie", lc->security_cookie, true);
	}
	if (lc->guard_flags) {
		rz_structured_data_map_add_unsigned(map, "GuardFlags", lc->guard_flags, true);
	}
	if (lc->guard_cf_check_function) {
		rz_structured_data_map_add_unsigned(map, "GuardCFCheckFunction", lc->guard_cf_check_function, true);
	}
	if (lc->guard_cf_dispatch_function) {
		rz_structured_data_map_add_unsigned(map, "GuardCFCheckDispatch", lc->guard_cf_dispatch_function, true);
	}
	pe_add_va_array(map, "SEHandlers", lc->seh_handlers);
	pe_add_va_array(map, "GuardCFFunctions", lc->guard_cf_functions);
	pe_add_va_array(map, "GuardEHContinuations", lc->guard_eh_continuations);
	pe_add_va_array(map, "GuardLongJumpTargets", lc->guard_longjmp_targets);
	return map;
}

/**
 * \brief Returns whether the file uses a stack canary
 */
bool PE_(bin_pe_has_canary)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, false);
	return bin->has_canary;
}

// TODO: make it const! like in elf
char *PE_(bin_pe_get_machine)(const PeObj *bin) {
	const char *machine = NULL;

	if (bin && bin->nt_headers) {
		switch (bin->nt_headers->file_header.Machine) {
		case PE_IMAGE_FILE_MACHINE_ALPHA: machine = "Alpha"; break;
		case PE_IMAGE_FILE_MACHINE_ALPHA64: machine = "Alpha 64"; break;
		case PE_IMAGE_FILE_MACHINE_AM33: machine = "AM33"; break;
		case PE_IMAGE_FILE_MACHINE_AMD64: machine = "AMD 64"; break;
		case PE_IMAGE_FILE_MACHINE_ARM: machine = "ARM"; break;
		case PE_IMAGE_FILE_MACHINE_ARMNT: machine = "ARM Thumb-2"; break;
		case PE_IMAGE_FILE_MACHINE_ARM64: machine = "ARM64"; break;
		case PE_IMAGE_FILE_MACHINE_CEE: machine = "CEE"; break;
		case PE_IMAGE_FILE_MACHINE_CEF: machine = "CEF"; break;
		case PE_IMAGE_FILE_MACHINE_EBC: machine = "EBC"; break;
		case PE_IMAGE_FILE_MACHINE_I386: machine = "i386"; break;
		case PE_IMAGE_FILE_MACHINE_IA64: machine = "ia64"; break;
		case PE_IMAGE_FILE_MACHINE_M32R: machine = "M32R"; break;
		case PE_IMAGE_FILE_MACHINE_M68K: machine = "M68K"; break;
		case PE_IMAGE_FILE_MACHINE_MIPS16: machine = "Mips 16"; break;
		case PE_IMAGE_FILE_MACHINE_MIPSFPU: machine = "Mips FPU"; break;
		case PE_IMAGE_FILE_MACHINE_MIPSFPU16: machine = "Mips FPU 16"; break;
		case PE_IMAGE_FILE_MACHINE_POWERPC: machine = "PowerPC"; break;
		case PE_IMAGE_FILE_MACHINE_POWERPCFP: machine = "PowerPC FP"; break;
		case PE_IMAGE_FILE_MACHINE_POWERPCBE: machine = "PowerPC BE"; break;
		case PE_IMAGE_FILE_MACHINE_R10000: machine = "R10000"; break;
		case PE_IMAGE_FILE_MACHINE_R3000: machine = "R3000"; break;
		case PE_IMAGE_FILE_MACHINE_R4000: machine = "R4000"; break;
		case PE_IMAGE_FILE_MACHINE_SH3: machine = "SH3"; break;
		case PE_IMAGE_FILE_MACHINE_SH3DSP: machine = "SH3DSP"; break;
		case PE_IMAGE_FILE_MACHINE_SH3E: machine = "SH3E"; break;
		case PE_IMAGE_FILE_MACHINE_SH4: machine = "SH4"; break;
		case PE_IMAGE_FILE_MACHINE_SH5: machine = "SH5"; break;
		case PE_IMAGE_FILE_MACHINE_THUMB: machine = "Thumb"; break;
		case PE_IMAGE_FILE_MACHINE_TRICORE: machine = "Tricore"; break;
		case PE_IMAGE_FILE_MACHINE_WCEMIPSV2: machine = "WCE Mips V2"; break;
		case PE_IMAGE_FILE_MACHINE_RISCV32: machine = "RISC-V 32-bit"; break;
		case PE_IMAGE_FILE_MACHINE_RISCV64: machine = "RISC-V 64-bit"; break;
		case PE_IMAGE_FILE_MACHINE_RISCV128: machine = "RISC-V 128-bit"; break;
		default: machine = "unknown";
		}
	}
	return rz_str_dup(machine);
}

char *PE_(bin_pe_get_cpu)(const PeObj *bin) {
	const char *cpu = NULL;

	if (bin && bin->nt_headers) {
		switch (bin->nt_headers->file_header.Machine) {
		case PE_IMAGE_FILE_MACHINE_MIPS16: cpu = "mips16"; break;
		case PE_IMAGE_FILE_MACHINE_MIPSFPU: cpu = "mips2"; break;
		case PE_IMAGE_FILE_MACHINE_MIPSFPU16: cpu = "mips16"; break;
		case PE_IMAGE_FILE_MACHINE_R10000: cpu = "r10000"; break;
		case PE_IMAGE_FILE_MACHINE_R3000: cpu = "r3000"; break;
		case PE_IMAGE_FILE_MACHINE_R4000: cpu = "r4000"; break;
		case PE_IMAGE_FILE_MACHINE_WCEMIPSV2: cpu = "mips2"; break; // ISA MIPS32
		default: return NULL;
		}
	}
	return rz_str_dup(cpu);
}

// TODO: make it const! like in elf
char *PE_(bin_pe_get_os)(const PeObj *bin) {
	char *os;
	if (!bin || !bin->nt_headers) {
		return NULL;
	}
	switch (bin->nt_headers->optional_header.Subsystem) {
	case PE_IMAGE_SUBSYSTEM_NATIVE:
		os = rz_str_dup("native");
		break;
	case PE_IMAGE_SUBSYSTEM_WINDOWS_GUI:
	case PE_IMAGE_SUBSYSTEM_WINDOWS_CUI:
	case PE_IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
		os = rz_str_dup("windows");
		break;
	case PE_IMAGE_SUBSYSTEM_POSIX_CUI:
		os = rz_str_dup("posix");
		break;
	case PE_IMAGE_SUBSYSTEM_EFI_APPLICATION:
	case PE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
	case PE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
	case PE_IMAGE_SUBSYSTEM_EFI_ROM:
		os = rz_str_dup("efi");
		break;
	case PE_IMAGE_SUBSYSTEM_XBOX:
		os = rz_str_dup("xbox");
		break;
	default:
		// XXX: this is unknown
		os = rz_str_dup("windows");
	}
	return os;
}

// TODO: make it const
char *PE_(bin_pe_get_class)(const PeObj *bin) {
	if (bin && bin->nt_headers) {
		switch (bin->nt_headers->optional_header.Magic) {
		case PE_IMAGE_FILE_TYPE_PE32: return rz_str_dup("PE32");
		case PE_IMAGE_FILE_TYPE_PE32PLUS: return rz_str_dup("PE32+");
		default: return rz_str_dup("Unknown");
		}
	}
	return NULL;
}

char *PE_(bin_pe_get_arch)(const PeObj *bin) {
	char *arch;
	if (!bin || !bin->nt_headers) {
		return rz_str_dup("x86");
	}
	switch (bin->nt_headers->file_header.Machine) {
	case PE_IMAGE_FILE_MACHINE_ALPHA:
	case PE_IMAGE_FILE_MACHINE_ALPHA64:
		arch = rz_str_dup("alpha");
		break;
	case PE_IMAGE_FILE_MACHINE_ARM:
	case PE_IMAGE_FILE_MACHINE_ARMNT:
	case PE_IMAGE_FILE_MACHINE_THUMB:
		arch = rz_str_dup("arm");
		break;
	case PE_IMAGE_FILE_MACHINE_M68K:
		arch = rz_str_dup("m68k");
		break;
	case PE_IMAGE_FILE_MACHINE_MIPS16:
	case PE_IMAGE_FILE_MACHINE_MIPSFPU:
	case PE_IMAGE_FILE_MACHINE_MIPSFPU16:
	case PE_IMAGE_FILE_MACHINE_WCEMIPSV2:
	case PE_IMAGE_FILE_MACHINE_R10000:
	case PE_IMAGE_FILE_MACHINE_R3000:
	case PE_IMAGE_FILE_MACHINE_R4000:
		arch = rz_str_dup("mips");
		break;
	case PE_IMAGE_FILE_MACHINE_POWERPC:
	case PE_IMAGE_FILE_MACHINE_POWERPCFP:
	case PE_IMAGE_FILE_MACHINE_POWERPCBE:
		arch = rz_str_dup("ppc");
		break;
	case PE_IMAGE_FILE_MACHINE_EBC:
		arch = rz_str_dup("ebc");
		break;
	case PE_IMAGE_FILE_MACHINE_ARM64:
		arch = rz_str_dup("arm");
		break;
	case PE_IMAGE_FILE_MACHINE_RISCV32:
	case PE_IMAGE_FILE_MACHINE_RISCV64:
	case PE_IMAGE_FILE_MACHINE_RISCV128:
		arch = rz_str_dup("riscv");
		break;
	default:
		arch = rz_str_dup("x86");
	}
	return arch;
}

char *PE_(bin_pe_get_subsystem)(const PeObj *bin) {
	char *subsystem = NULL;
	if (bin && bin->nt_headers) {
		switch (bin->nt_headers->optional_header.Subsystem) {
		case PE_IMAGE_SUBSYSTEM_NATIVE:
			subsystem = "Native";
			break;
		case PE_IMAGE_SUBSYSTEM_WINDOWS_GUI:
			subsystem = "Windows GUI";
			break;
		case PE_IMAGE_SUBSYSTEM_WINDOWS_CUI:
			subsystem = "Windows CUI";
			break;
		case PE_IMAGE_SUBSYSTEM_POSIX_CUI:
			subsystem = "POSIX CUI";
			break;
		case PE_IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:
			subsystem = "Windows CE GUI";
			break;
		case PE_IMAGE_SUBSYSTEM_EFI_APPLICATION:
			subsystem = "EFI Application";
			break;
		case PE_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER:
			subsystem = "EFI Boot Service Driver";
			break;
		case PE_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:
			subsystem = "EFI Runtime Driver";
			break;
		case PE_IMAGE_SUBSYSTEM_EFI_ROM:
			subsystem = "EFI ROM";
			break;
		case PE_IMAGE_SUBSYSTEM_XBOX:
			subsystem = "XBOX";
			break;
		default:
			subsystem = "Unknown";
			break;
		}
	}
	return rz_str_dup(subsystem);
}

char *PE_(bin_pe_get_cc)(const PeObj *bin) {
	if (bin && bin->nt_headers) {
		if (is_arm(bin)) {
			if (is_thumb(bin)) {
				return rz_str_dup("arm16");
			}
			switch (bin->nt_headers->optional_header.Magic) {
			case PE_IMAGE_FILE_TYPE_PE32: return rz_str_dup("arm32");
			case PE_IMAGE_FILE_TYPE_PE32PLUS: return rz_str_dup("arm64");
			}
		} else {
			switch (bin->nt_headers->optional_header.Magic) {
			case PE_IMAGE_FILE_TYPE_PE32: return rz_str_dup("cdecl");
			case PE_IMAGE_FILE_TYPE_PE32PLUS: return rz_str_dup("ms");
			}
		}
	}
	return NULL;
}

char *PE_(bin_pe_get_compiler)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return NULL;
	}
	int major = (int)bin->nt_headers->optional_header.MajorLinkerVersion;
	int minor = (int)bin->nt_headers->optional_header.MinorLinkerVersion;
	if (major || minor) {
		return rz_str_newf("Linker %02d.%02d", major, minor);
	}
	return NULL;
}

ut32 PE_(bin_pe_get_claimed_checksum)(const PeObj *bin) {
	if (!bin || !bin->optional_header) {
		return 0;
	}
	return bin->optional_header->CheckSum;
}

typedef struct {
	ut64 *computed_cs;
	bool big_endian;
} checksum_ctx;

static ut64 buf_fwd_checksum(const ut8 *buf, ut64 size, void *user) {
	checksum_ctx *ctx = user;
	ut64 computed_cs = *ctx->computed_cs;
	ut64 i;
	for (i = 0; i + 4 <= size; i += 4) {
		ut32 cur = rz_read_at_ble32(buf, i, ctx->big_endian);

		computed_cs = (computed_cs & 0xFFFFFFFF) + cur + (computed_cs >> 32);
		if (computed_cs >> 32) {
			computed_cs = (computed_cs & 0xFFFFFFFF) + (computed_cs >> 32);
		}
	}
	// the bytes after the last word are summed as a little endian word padded with zeros
	if (i < size) {
		ut32 cur = 0;
		for (ut64 j = 0; i + j < size; j++) {
			cur |= (ut32)buf[i + j] << (j * 8);
		}
		computed_cs = (computed_cs & 0xFFFFFFFF) + cur + (computed_cs >> 32);
		if (computed_cs >> 32) {
			computed_cs = (computed_cs & 0xFFFFFFFF) + (computed_cs >> 32);
		}
		i = size;
	}
	*ctx->computed_cs = computed_cs;
	return i;
}

/**
 * \brief Computes the checksum of the file, as the CheckSum field of the optional header
 * \param bin The PE object
 * \param buf The buffer
 * \return The checksum, or 0 on failure
 *
 * The file is summed as 32-bit words with the carries folded back, skipping the
 * CheckSum field; a partial word at the end of a range is padded with zeros. The sum
 * is folded to 16 bits and the size of the file is added.
 */
static ut32 compute_actual_checksum(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin->nt_header_offset) {
		return 0;
	}
	ut64 computed_cs = 0;
	// the CheckSum field is 0x40 bytes after the start of the optional header
	const ut64 checksum_rel_off = PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER + PE_OPT_HEADER_CHECKSUM_OFFSET;
	if (UT64_ADD_OVFCHK(bin->nt_header_offset, checksum_rel_off)) {
		return 0;
	}
	const ut64 checksum_offset = bin->nt_header_offset + checksum_rel_off;
	if (UT64_ADD_OVFCHK(checksum_offset, PE_CHECKSUM_FIELD_SIZE) || checksum_offset + PE_CHECKSUM_FIELD_SIZE > bin->size) {
		return 0;
	}
	checksum_ctx ctx = { &computed_cs, bin->big_endian };
	rz_buf_fwd_scan(buf, 0, checksum_offset, buf_fwd_checksum, &ctx);
	rz_buf_fwd_scan(buf, checksum_offset + PE_CHECKSUM_FIELD_SIZE, bin->size - checksum_offset - PE_CHECKSUM_FIELD_SIZE, buf_fwd_checksum, &ctx);

	// 32bits -> 16bits
	computed_cs = (computed_cs & 0xFFFF) + (computed_cs >> 16);
	computed_cs = (computed_cs) + (computed_cs >> 16);
	computed_cs = (computed_cs & 0xFFFF);

	// add filesize
	computed_cs += bin->size;
	return computed_cs;
}

/**
 * \brief Computes the checksum of the file into the object
 */
RZ_IPI void PE_(bin_pe_init_actual_checksum)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->actual_checksum = compute_actual_checksum(bin, buf);
}

/**
 * \brief Returns the checksum of the file, computed at load
 */
ut32 PE_(bin_pe_get_actual_checksum)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, 0);
	return bin->actual_checksum;
}

ut32 PE_(bin_pe_get_bits)(const PeObj *bin) {
	if (!(bin && bin->nt_headers)) {
		return 32;
	}
	switch (bin->nt_headers->file_header.Machine) {
	case PE_IMAGE_FILE_MACHINE_ARM: return is_thumb(bin) ? 16 : 32; // Arm32
	case PE_IMAGE_FILE_MACHINE_ARM64: return 64; // Aarch64
	case PE_IMAGE_FILE_MACHINE_ARMNT: return 16; // ARM Thumb-2
	case PE_IMAGE_FILE_MACHINE_THUMB: return 16; // ARM Thumb/Thumb-2
	case PE_IMAGE_FILE_MACHINE_MIPS16: return 32;
	case PE_IMAGE_FILE_MACHINE_MIPSFPU: return 32;
	case PE_IMAGE_FILE_MACHINE_MIPSFPU16: return 32;
	case PE_IMAGE_FILE_MACHINE_WCEMIPSV2: return 32; // MIPS WCE v2
	case PE_IMAGE_FILE_MACHINE_R10000: return 64;
	case PE_IMAGE_FILE_MACHINE_R3000: return 32;
	case PE_IMAGE_FILE_MACHINE_R4000: return 64;
	default: break;
	}
	switch (bin->nt_headers->optional_header.Magic) {
	case PE_IMAGE_FILE_TYPE_PE32: return 32;
	case PE_IMAGE_FILE_TYPE_PE32PLUS: return 64;
	default: break;
	}
	return 32;
}

#define HASCHR(x) (bin->nt_headers->file_header.Characteristics & (x))

bool PE_(bin_pe_is_dll)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	return HASCHR(PE_IMAGE_FILE_DLL);
}

/**
 * \brief Returns whether the image can be loaded at any address (ASLR)
 * \param bin The PE object
 * \return true when the image asks for a dynamic base and its relocations were not stripped
 *
 * From the PE format documentation of Microsoft:
 * - IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: "DLL can be relocated at load time."
 * - IMAGE_FILE_RELOCS_STRIPPED: "the file does not contain base relocations and must
 *   therefore be loaded at its preferred base address."
 *
 * An image without base relocations and without IMAGE_FILE_RELOCS_STRIPPED can still be
 * moved: its code needs no fixups, as the one of position independent code.
 */
bool PE_(bin_pe_is_pie)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, false);
	if (!bin->nt_headers) {
		return false;
	}
	const bool dynamic_base = bin->nt_headers->optional_header.DllCharacteristics & IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE;
	const bool relocs_stripped = bin->nt_headers->file_header.Characteristics & PE_IMAGE_FILE_RELOCS_STRIPPED;
	return dynamic_base && !relocs_stripped;
}

bool PE_(bin_pe_is_big_endian)(const PeObj *bin) {
	ut16 arch;
	if (!bin || !bin->nt_headers) {
		return false;
	}
	arch = bin->nt_headers->file_header.Machine;
	if (arch == PE_IMAGE_FILE_MACHINE_I386 ||
		arch == PE_IMAGE_FILE_MACHINE_AMD64) {
		return false;
	} else if (arch == PE_IMAGE_FILE_MACHINE_POWERPCBE) {
		return true;
	}
	return HASCHR(PE_IMAGE_FILE_BYTES_REVERSED_HI);
}

bool PE_(bin_pe_is_stripped_relocs)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	return HASCHR(PE_IMAGE_FILE_RELOCS_STRIPPED);
}

bool PE_(bin_pe_is_stripped_line_nums)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	return HASCHR(PE_IMAGE_FILE_LINE_NUMS_STRIPPED);
}

bool PE_(bin_pe_is_stripped_local_syms)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	return HASCHR(PE_IMAGE_FILE_LOCAL_SYMS_STRIPPED);
}

bool PE_(bin_pe_is_stripped_debug)(const PeObj *bin) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	return HASCHR(PE_IMAGE_FILE_DEBUG_STRIPPED);
}

static inline bool bin_buf_contains(const PeObj *bin, ut64 offset, ut64 nbytes) {
	if (UT64_ADD_OVFCHK(offset, nbytes)) {
		return false;
	}
	return offset + nbytes <= bin->size;
}

/**
 * Check whether an directory entry is empty (filled with zeroes)
 */
static inline bool image_import_directory_is_empty(const PE_(image_import_directory) * dir) {
	return !(dir->FirstThunk || dir->Name || dir->TimeDateStamp || dir->Characteristics || dir->ForwarderChain);
}

/**
 * \brief Adds the name of a library, in lowercase, to a set
 * \param bin The PE object
 * \param buf The buffer
 * \param libs The set of the names
 * \param name_rva The RVA of the name
 * \return false when the name cannot be read or is empty
 */
static bool add_library_name(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RzSetS *libs, PE_DWord name_rva) {
	ut64 name_offset = PE_(bin_pe_rva_to_paddr)(bin, name_rva);
	char *name = name_offset < bin->size ? rz_buf_get_nstring(buf, name_offset, PE_STRING_LENGTH - 1, false) : NULL;
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return false;
	}
	rz_str_case(name, false);
	rz_set_s_add(libs, name);
	free(name);
	return true;
}

/**
 * \brief Reads the names of the libraries of the import and delay import directories, in lowercase
 */
static RZ_OWN RzPVector /*<char *>*/ *read_libs(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin_buf_contains(bin, bin->import_directory_offset, bin->import_directory_size)) {
		return NULL;
	}
	PE_(image_import_directory)
	curr_import_dir;
	PE_(image_delay_import_directory)
	curr_delay_import_dir;

	RzSetS *libs = rz_set_s_new(HT_STR_DUP);
	if (!libs) {
		return NULL;
	}
	ut64 dir_off = bin->import_directory_offset;
	if (dir_off != 0 && dir_off < bin->size) {
		const ut64 end_off = dir_off + bin->import_directory_size;
		while (dir_off < end_off) {
			if (!PE_(read_image_import_directory)(buf, &dir_off, &curr_import_dir)) {
				break;
			}
			if (image_import_directory_is_empty(&curr_import_dir)) {
				break;
			}
			if (!add_library_name(bin, buf, libs, curr_import_dir.Name)) {
				break;
			}
		}
	}
	dir_off = bin->delay_import_directory_offset;
	if (dir_off != 0 && dir_off < bin->size) {
		while (true) {
			if (!PE_(read_image_delay_import_directory)(buf, &dir_off, &curr_delay_import_dir)) {
				break;
			}
			if (curr_delay_import_dir.Name == 0 || curr_delay_import_dir.DelayImportNameTable == 0) {
				break;
			}
			if (!add_library_name(bin, buf, libs, curr_delay_import_dir.Name)) {
				break;
			}
		}
	}
	RzPVector *vec = rz_set_s_to_vector(libs);
	rz_set_s_free(libs);
	return vec;
}

/**
 * \brief Reads the names of the libraries into the object
 */
RZ_IPI void PE_(bin_pe_init_libs)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->libs = read_libs(bin, buf);
}

/**
 * \brief Returns the names of the libraries the file imports from, in lowercase
 * \return The names, or NULL when there are none
 */
RZ_BORROW const RzPVector /*<char *>*/ *PE_(bin_pe_get_libs)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->libs;
}

ut32 PE_(bin_pe_get_image_size)(const PeObj *bin) {
	return bin->nt_headers->optional_header.SizeOfImage;
}

/**
 * \brief Computes the entry point of the file
 * \param bin The PE object, with its headers and sections
 * \return The entry point, or NULL on failure
 *
 * When AddressOfEntryPoint is outside of the file, the entry point is the start of the
 * first executable section, or of the first section.
 */
static RZ_OWN struct pe_addr_t *compute_entrypoint(RZ_NONNULL const PeObj *bin) {
	struct pe_addr_t *entry = NULL;
	int i;
	ut64 base_addr = PE_(bin_pe_get_image_base)(bin);
	if (!bin->optional_header) {
		return NULL;
	}
	if (!(entry = malloc(sizeof(struct pe_addr_t)))) {
		rz_sys_perror("malloc (entrypoint)");
		return NULL;
	}
	PE_DWord pe_entry = bin->optional_header->AddressOfEntryPoint;
	entry->vaddr = PE_(bin_pe_rva_to_va)(bin, pe_entry);
	entry->paddr = PE_(bin_pe_rva_to_paddr)(bin, pe_entry);
	// haddr is the address of AddressOfEntryPoint in header.
	entry->haddr = bin->dos_header->e_lfanew + 4 + sizeof(PE_(image_file_header)) + 16;

	if (entry->paddr >= bin->size) {
		struct pe_section_t *sections = bin->sections;
		ut64 paddr = 0;
		for (i = 0; i < bin->num_sections; i++) {
			if (sections[i].perm & PE_IMAGE_SCN_MEM_EXECUTE) {
				entry->paddr = sections[i].paddr;
				entry->vaddr = sections[i].vaddr + base_addr;
				paddr = 1;
				break;
			}
		}
		if (!paddr) {
			ut64 min_off = -1;
			for (i = 0; i < bin->num_sections; i++) {
				// get the lowest section's paddr
				if (sections[i].paddr < min_off) {
					entry->paddr = sections[i].paddr;
					entry->vaddr = sections[i].vaddr + base_addr;
					min_off = sections[i].paddr;
				}
			}
			if (min_off == -1) {
				// no section just a hack to try to fix entrypoint
				// maybe doesn't work always
				int sa = RZ_MAX(bin->optional_header->SectionAlignment, 0x1000);
				entry->paddr = pe_entry & ((sa << 1) - 1);
				entry->vaddr = entry->paddr + base_addr;
			}
		}
	}
	if (!entry->paddr) {
		struct pe_section_t *sections = bin->sections;
		for (i = 0; i < bin->num_sections; i++) {
			// If there is a section with x without w perm is a good candidate to be the entrypoint
			if (sections[i].perm & PE_IMAGE_SCN_MEM_EXECUTE && !(sections[i].perm & PE_IMAGE_SCN_MEM_WRITE)) {
				entry->paddr = sections[i].paddr;
				entry->vaddr = sections[i].vaddr + base_addr;
				break;
			}
		}
	}

	if (is_arm(bin) && entry->vaddr & 1) {
		entry->vaddr--;
		if (entry->paddr & 1) {
			entry->paddr--;
		}
	}
	return entry;
}

ut64 PE_(bin_pe_get_image_base)(const PeObj *bin) {
	ut64 imageBase = 0;
	if (!bin || !bin->nt_headers) {
		return 0LL;
	}
	imageBase = bin->nt_headers->optional_header.ImageBase;
	if (!imageBase) {
		// this should only happens with messed up binaries
		// XXX this value should be user defined by bin.baddr
		// but from here we can not access config API
		imageBase = 0x10000;
	}
	return imageBase;
}

static inline bool read_and_follow_jump(struct pe_addr_t *entry, RzBuffer *buf, ut8 *b, int len, bool big_endian) {
	if (!rz_buf_read_at(buf, entry->paddr, b, len)) {
		return false;
	}
	if (b[0] != 0xe9) {
		return true;
	}
	const st32 jmp_dst = rz_read_ble32(b + 1, big_endian) + 5;
	entry->paddr += jmp_dst;
	entry->vaddr += jmp_dst;
	return rz_buf_read_at(buf, entry->paddr, b, len) > 0;
}

static inline bool follow_offset(struct pe_addr_t *entry, RzBuffer *buf, ut8 *b, size_t len, bool big_endian, size_t instr_off) {
	if (instr_off + 5 >= len) {
		return false;
	}
	const st32 dst_offset = rz_read_ble32(b + instr_off + 1, big_endian) + instr_off + 5;
	entry->paddr += dst_offset;
	entry->vaddr += dst_offset;
	return read_and_follow_jump(entry, buf, b, len, big_endian);
}

/**
 * \brief Returns a copy of the entry point, which the finders of main move
 */
static RZ_OWN struct pe_addr_t *copy_entrypoint(RZ_NONNULL const PeObj *bin) {
	return bin->entrypoint ? RZ_NEWCOPY(struct pe_addr_t, bin->entrypoint) : NULL;
}

static RZ_OWN struct pe_addr_t *check_msvcseh(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	ut8 b[512];
	size_t n = 0;
	struct pe_addr_t *entry = copy_entrypoint(bin);
	if (!entry) {
		return NULL;
	}
	ZERO_FILL(b);
	if (rz_buf_read_at(buf, entry->paddr, b, sizeof(b)) < 0) {
		RZ_LOG_INFO("Cannot read entry at 0x%08" PFMT64x "\n", entry->paddr);
		free(entry);
		return NULL;
	}

	read_and_follow_jump(entry, buf, b, sizeof(b), bin->big_endian);

	// MSVC SEH
	// E8 13 09 00 00  call    0x44C388
	// E9 05 00 00 00  jmp     0x44BA7F
	if (b[0] == 0xe8 && b[5] == 0xe9) {
		if (follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 5)) {
			// case1:
			// from des address of jmp search for 68 xx xx xx xx e8 and test xx xx xx xx = imagebase
			// 68 00 00 40 00  push    0x400000
			// E8 3E F9 FF FF  call    0x44B4FF
			ut32 imageBase = bin->nt_headers->optional_header.ImageBase;
			for (n = 0; n < sizeof(b) - 6; n++) {
				const ut32 tmp_imgbase = rz_read_ble32(b + n + 1, bin->big_endian);
				if (b[n] == 0x68 && tmp_imgbase == imageBase && b[n + 5] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 5);
					return entry;
				}
			}
			// case2:
			//  from des address of jmp search for 50 FF xx FF xx E8
			// 50			 push    eax
			// FF 37			 push    dword ptr[edi]
			// FF 36          push    dword ptr[esi]
			// E8 6F FC FF FF call    _main
			for (n = 0; n < sizeof(b) - 6; n++) {
				if (b[n] == 0x50 && b[n + 1] == 0xff && b[n + 3] == 0xff && b[n + 5] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 5);
					return entry;
				}
			}
			// case3:
			// 50                                         push    eax
			// FF 35 0C E2 40 00                          push    xxxxxxxx
			// FF 35 08 E2 40 00                          push    xxxxxxxx
			// E8 2B FD FF FF                             call    _main
			for (n = 0; n < sizeof(b) - 20; n++) {
				if (b[n] == 0x50 && b[n + 1] == 0xff && b[n + 7] == 0xff && b[n + 13] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 13);
					return entry;
				}
			}
			// case4:
			// 50                                        push    eax
			// 57                                        push    edi
			// FF 36                                     push    dword ptr[esi]
			// E8 D9 FD FF FF                            call    _main
			for (n = 0; n < sizeof(b) - 5; n++) {
				if (b[n] == 0x50 && b[n + 1] == 0x57 && b[n + 2] == 0xff && b[n + 4] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 4);
					return entry;
				}
			}
			// case5:
			// 57                                        push    edi
			// 56                                        push    esi
			// FF 36                                     push    dword ptr[eax]
			// E8 D9 FD FF FF                            call    _main
			for (n = 0; n < sizeof(b) - 5; n++) {
				if (b[n] == 0x57 && b[n + 1] == 0x56 && b[n + 2] == 0xff && b[n + 4] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 4);
					return entry;
				}
			}
		}
	}

	// MSVC 32bit debug
	if (b[3] == 0xe8) {
		// 55                    push ebp
		// 8B EC                 mov ebp, esp
		// E8 xx xx xx xx        call xxxxxxxx
		// 5D                    pop ebp
		// C3                    ret
		follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 3);
		if (b[8] == 0xe8) {
			// 55                    push ebp
			// 8B EC                 mov ebp, esp
			// E8 xx xx xx xx        call xxxxxxxx
			// E8 xx xx xx xx        call xxxxxxxx <- Follow this
			// 5D                    pop ebp
			// C3                    ret
			follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 8);
			for (n = 0; n < sizeof(b) - 17; n++) {
				// E8 xx xx xx xx    call sub.ucrtbased.dll__register_thread_local_exe_atexit_callback
				// 83 C4 04          add esp, 4
				// E8 xx xx xx xx    call xxxxxxxx <- Follow this
				// 89 xx xx          mov dword [xxxx], eax
				// E8 xx xx xx xx    call xxxxxxxx
				if (b[n] == 0xe8 && !memcmp(b + n + 5, "\x83\xc4\x04", 3) && b[n + 8] == 0xe8 && b[n + 13] == 0x89 && b[n + 16] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 8);
					int j, calls = 0;
					for (j = 0; j < sizeof(b) - 4; j++) {
						if (b[j] == 0xe8) {
							// E8 xx xx xx xx        call xxxxxxxx
							calls++;
							if (calls == 4) {
								follow_offset(entry, buf, b, sizeof(b), bin->big_endian, j);
								return entry;
							}
						}
					}
				}
			}
		}
	}

	// MSVC AMD64
	int i;
	for (i = 0; i < sizeof(b) - 14; i++) {
		if (b[i] == 0x48 && b[i + 1] == 0x83 && b[i + 2] == 0xEC) {
			break;
		}
	}
	bool found_caller = false;
	if (b[i + 13] == 0xe9) {
		// 48 83 EC 28       sub     rsp, 0x28
		// E8 xx xx xx xx    call    xxxxxxxx
		// 48 83 C4 28       add     rsp, 0x28
		// E9 xx xx xx xx    jmp     xxxxxxxx <- Follow this
		found_caller = follow_offset(entry, buf, b, sizeof(b), bin->big_endian, i + 13);
	} else {
		// Debug
		// 48 83 EC 28       sub     rsp, 0x28
		// E8 xx xx xx xx    call    xxxxxxxx
		// 48 83 C4 28       add     rsp, 0x28
		// C3                ret
		follow_offset(entry, buf, b, sizeof(b), bin->big_endian, i + 4);
		if (b[9] == 0xe8) {
			// 48 83 EC 28       sub     rsp, 0x28
			// E8 xx xx xx xx    call    xxxxxxxx
			// E8 xx xx xx xx    call    xxxxxxxx <- Follow this
			// 48 83 C4 28       add     rsp, 0x28
			// C3                ret
			follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 9);
			if (b[0x129] == 0xe8) {
				// E8 xx xx xx xx        call xxxxxxxx
				found_caller = follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 0x129);
			}
		}
	}
	if (found_caller) {
		// from des address of jmp, search for 4C ... 48 ... 8B ... E8
		// 4C 8B C0                    mov     r8, rax
		// 48 8B 17                    mov     rdx, qword [rdi]
		// 8B 0B                       mov     ecx, dword [rbx]
		// E8 xx xx xx xx              call    main
		// or
		// 4C 8B 44 24 28              mov r8, qword [rsp + 0x28]
		// 48 8B 54 24 30              mov rdx, qword [rsp + 0x30]
		// 8B 4C 24 20                 mov ecx, dword [rsp + 0x20]
		// E8 xx xx xx xx              call    main
		for (n = 0; n < sizeof(b) - 14; n++) {
			if (b[n] == 0x4c && b[n + 3] == 0x48 && b[n + 6] == 0x8b && b[n + 8] == 0xe8) {
				follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 8);
				return entry;
			} else if (b[n] == 0x4c && b[n + 5] == 0x48 && b[n + 10] == 0x8b && b[n + 14] == 0xe8) {
				follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 14);
				return entry;
			}
		}
	}
	// Microsoft Visual-C
	//  50                  push eax
	//  FF 75 9C            push dword [ebp - local_64h]
	//  56                  push    esi
	//  56                  push    esi
	//  FF 15 CC C0  44 00  call dword [sym.imp.KERNEL32.dll_GetModuleHandleA]
	//  50                  push    eax
	//  E8 DB DA 00 00      call    main
	//  89 45 A0            mov dword [ebp - local_60h], eax
	//  50                  push    eax
	//  E8 2D 00 00  00     call 0x4015a6
	if (b[188] == 0x50 && b[201] == 0xe8) {
		follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 201);
		return entry;
	}

	if (b[292] == 0x50 && b[303] == 0xe8) {
		follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 303);
		return entry;
	}

	free(entry);
	return NULL;
}

static RZ_OWN struct pe_addr_t *check_mingw(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	struct pe_addr_t *entry;
	bool sw = false;
	ut8 b[1024];
	size_t n = 0;
	entry = copy_entrypoint(bin);
	if (!entry) {
		return NULL;
	}
	ZERO_FILL(b);
	if (rz_buf_read_at(buf, entry->paddr, b, sizeof(b)) < 0) {
		RZ_LOG_INFO("Cannot read entry at 0x%08" PFMT64x "\n", entry->paddr);
		free(entry);
		return NULL;
	}
	// mingw
	// 55                                         push    ebp
	// 89 E5                                      mov     ebp, esp
	// 83 EC 08                                   sub     esp, 8
	// C7 04 24 01 00 00 00                       mov     dword ptr[esp], 1
	// FF 15 C8 63 41 00                          call    ds : __imp____set_app_type
	// E8 B8 FE FF FF                             call    ___mingw_CRTStartup
	if (b[0] == 0x55 && b[1] == 0x89 && b[3] == 0x83 && b[6] == 0xc7 && b[13] == 0xff && b[19] == 0xe8) {
		sw = follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 19);
	}
	// 83 EC 1C                                   sub     esp, 1Ch
	// C7 04 24 01 00 00 00                       mov[esp + 1Ch + var_1C], 1
	// FF 15 F8 60 40 00                          call    ds : __imp____set_app_type
	// E8 6B FD FF FF                             call    ___mingw_CRTStartup
	if (b[0] == 0x83 && b[3] == 0xc7 && b[10] == 0xff && b[16] == 0xe8) {
		sw = follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 16);
	}
	// 83 EC 0C                                            sub     esp, 0Ch
	// C7 05 F4 0A 81 00 00 00 00 00                       mov     ds : _mingw_app_type, 0
	// ED E8 3E AD 24 00                                      call    ___security_init_cookie
	// F2 83 C4 0C                                            add     esp, 0Ch
	// F5 E9 86 FC FF FF                                      jmp     ___tmainCRTStartup
	if (b[0] == 0x83 && b[3] == 0xc7 && b[13] == 0xe8 && b[18] == 0x83 && b[21] == 0xe9) {
		sw = follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 21);
	}
	if (sw) {
		// case1:
		// from des address of call search for a1 xx xx xx xx 89 xx xx e8 xx xx xx xx
		// A1 04 50 44 00                             mov     eax, ds:dword_445004
		// 89 04 24                                   mov[esp + 28h + lpTopLevelExceptionFilter], eax
		// E8 A3 01 00 00                             call    sub_4013EE
		for (n = 0; n < sizeof(b) - 12; n++) {
			if (b[n] == 0xa1 && b[n + 5] == 0x89 && b[n + 8] == 0xe8) {
				follow_offset(entry, buf, b, sizeof(b), bin->big_endian, n + 8);
				return entry;
			}
		}
	}
	free(entry);
	return NULL;
}

static RZ_OWN struct pe_addr_t *check_unknow(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	struct pe_addr_t *entry;
	ut8 b[512];
	ZERO_FILL(b);
	entry = copy_entrypoint(bin);
	if (!entry) {
		return NULL;
	}
	// option2: /x 8bff558bec83ec20
	if (rz_buf_read_at(buf, entry->paddr, b, 512) < 1) {
		RZ_LOG_INFO("Cannot read entry at 0x%08" PFMT64x "\n", entry->paddr);
		free(entry);
		return NULL;
	}
	/* Decode the jmp instruction, this gets the address of the 'main'
	   function for PE produced by a compiler whose name someone forgot to
	   write down. */
	// this is dirty only a single byte check, can return false positives
	if (b[367] == 0xe8) {
		follow_offset(entry, buf, b, sizeof(b), bin->big_endian, 367);
		return entry;
	}
	size_t i;
	for (i = 0; i < 512 - 16; i++) {
		// 5. ff 15 .. .. .. .. 50 e8 [main]
		if (!memcmp(b + i, "\xff\x15", 2)) {
			if (b[i + 6] == 0x50) {
				if (b[i + 7] == 0xe8) {
					follow_offset(entry, buf, b, sizeof(b), bin->big_endian, i + 7);
					return entry;
				}
			}
		}
	}
	free(entry);
	return NULL;
}

/**
 * \brief Computes the entry point and finds main, from the code at the entry point
 * \param bin The PE object, with its headers and sections
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_entrypoint)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->entrypoint = compute_entrypoint(bin);
	if (!bin->entrypoint) {
		return;
	}
	struct pe_addr_t *winmain = check_msvcseh(bin, buf);
	if (!winmain) {
		winmain = check_mingw(bin, buf);
	}
	if (!winmain) {
		winmain = check_unknow(bin, buf);
	}
	bin->main_addr = winmain;
}

/**
 * \brief Returns the entry point of the file
 * \return The entry point, or NULL when the file has none
 */
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_entrypoint)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->entrypoint;
}

/**
 * \brief Returns the address of main
 * \return The address, or NULL when main was not found
 */
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_main_vaddr)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->main_addr;
}

// the header of the Go pclntab: a 4-byte magic, 2 null bytes, the pc quantum, the size of
// a pointer, then words of the size of a pointer
#define GO_PCLNTAB_PADDING_OFFSET     4 ///< 2 null bytes
#define GO_PCLNTAB_QUANTUM_OFFSET     6
#define GO_PCLNTAB_PTRSIZE_OFFSET     7
#define GO_PCLNTAB_WORDS_OFFSET       8
#define GO_PCLNTAB_HEADER_WORDS       8 ///< words of the header since Go 1.18
#define GO_PCLNTAB_HEADER_SIZE(ptrsz) (GO_PCLNTAB_WORDS_OFFSET + GO_PCLNTAB_HEADER_WORDS * (ut32)(ptrsz))
#define GO_PCLNTAB_MAGIC_READ_SIZE    16 ///< bytes read to check the magic and the first fields
#define GO_PCLNTAB_ALIGNMENT          8 ///< the pclntab is aligned to 8 bytes
#define GO_PCLNTAB_MAX_FUNCTIONS      0x100000 ///< more functions mean a false positive
#define GO_PCLNTAB_FTAB_ENTRY_SIZE    4 ///< the function table has 2 * nfunc + 1 entries
#define GO_PCLNTAB_SCAN_CHUNK_SIZE    0x10000

/**
 * \brief Returns whether a value is a valid pc quantum of the Go pclntab: 1, 2 or 4
 */
static bool is_go_pc_quantum(ut8 quantum) {
	return quantum == 1 || quantum == 2 || quantum == 4;
}

/**
 * \brief Returns whether a value is a valid pointer size of the Go pclntab: 4 or 8
 */
static bool is_go_ptr_size(ut8 ptrsize) {
	return ptrsize == 4 || ptrsize == 8;
}

static bool is_go_pclntab(ut8 *magic) {
#define IS_GOPCLNTAB_1_2_LE(x)  (x[0] == 0xfb && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_2_BE(x)  (x[3] == 0xfb && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_16_LE(x) (x[0] == 0xfa && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_16_BE(x) (x[3] == 0xfa && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_18_LE(x) (x[0] == 0xf0 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_18_BE(x) (x[3] == 0xf0 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_20_LE(x) (x[0] == 0xf1 && x[1] == 0xff && x[2] == 0xff && x[3] == 0xff && x[4] == 0x00 && x[5] == 0x00)
#define IS_GOPCLNTAB_1_20_BE(x) (x[3] == 0xf1 && x[2] == 0xff && x[1] == 0xff && x[0] == 0xff && x[4] == 0x00 && x[5] == 0x00)
	return IS_GOPCLNTAB_1_2_LE(magic) || IS_GOPCLNTAB_1_2_BE(magic) ||
		IS_GOPCLNTAB_1_16_LE(magic) || IS_GOPCLNTAB_1_16_BE(magic) ||
		IS_GOPCLNTAB_1_18_LE(magic) || IS_GOPCLNTAB_1_18_BE(magic) ||
		IS_GOPCLNTAB_1_20_LE(magic) || IS_GOPCLNTAB_1_20_BE(magic);
#undef IS_GOPCLNTAB_1_2_LE
#undef IS_GOPCLNTAB_1_2_BE
#undef IS_GOPCLNTAB_1_16_LE
#undef IS_GOPCLNTAB_1_16_BE
#undef IS_GOPCLNTAB_1_18_LE
#undef IS_GOPCLNTAB_1_18_BE
#undef IS_GOPCLNTAB_1_20_LE
#undef IS_GOPCLNTAB_1_20_BE
}

/**
 * \brief Validate a Go 1.18+ pcHeader whose 4-byte magic was randomized.
 *
 * Obfuscators such as garble (https://github.com/burrowers/garble, >= v0.9.0)
 * randomize the pclntab magic while preserving the pcHeader layout and
 * subtable offsets. Match the header structurally against .text vaddr.
 */
static bool is_obfuscated_go_pclntab_1_18(RZ_NONNULL RzBuffer *b, ut64 header_offset, RZ_NONNULL const ut8 *buf, ut32 avail, ut8 ptrsize, ut64 text_vaddr) {
	ut32 hdr_size = GO_PCLNTAB_HEADER_SIZE(ptrsize);
	if (avail < hdr_size || buf[GO_PCLNTAB_PADDING_OFFSET] || buf[GO_PCLNTAB_PADDING_OFFSET + 1] ||
		!is_go_pc_quantum(buf[GO_PCLNTAB_QUANTUM_OFFSET]) || buf[GO_PCLNTAB_PTRSIZE_OFFSET] != ptrsize) {
		return false;
	}
	ut64 words[GO_PCLNTAB_HEADER_WORDS];
	ut64 offset = header_offset + GO_PCLNTAB_WORDS_OFFSET;
	for (size_t k = 0; k < RZ_ARRAY_SIZE(words); k++) {
		if (ptrsize == 8) {
			if (!rz_buf_read_le64_offset(b, &offset, &words[k])) {
				return false;
			}
			continue;
		}
		ut32 word = 0;
		if (!rz_buf_read_le32_offset(b, &offset, &word)) {
			return false;
		}
		words[k] = word;
	}
	ut64 nfunc = words[0];
	ut64 text_start = words[2];
	ut64 funcname_off = words[3];
	ut64 cu_off = words[4];
	ut64 filetab_off = words[5];
	ut64 pctab_off = words[6];
	ut64 pcln_off = words[7];
	if (nfunc == 0 || nfunc > GO_PCLNTAB_MAX_FUNCTIONS || text_start != text_vaddr) {
		return false;
	}
	if (funcname_off < hdr_size || funcname_off > cu_off || cu_off > filetab_off ||
		filetab_off > pctab_off || pctab_off > pcln_off || pcln_off >= avail) {
		return false;
	}
	ut64 ftab_size = ((nfunc * 2) + 1) * GO_PCLNTAB_FTAB_ENTRY_SIZE;
	return ftab_size <= (ut64)avail - pcln_off;
}

/**
 * \brief Finds the pclntab of a Go binary in its data sections
 * \param bin The PE object
 * \param buf The buffer
 * \param size The size of the pclntab: the rest of its section
 * \param vaddr The virtual address of the pclntab
 * \return The offset of the pclntab, or 0 when not found
 */
static ut64 find_go_pclntab(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_OUT ut32 *size, RZ_NONNULL RZ_OUT ut64 *vaddr) {
	ut8 magic[GO_PCLNTAB_MAGIC_READ_SIZE];
	struct pe_section_t *sections = bin->sections;
	if (!sections) {
		return 0;
	}
	ut64 ba = PE_(bin_pe_get_image_base)(bin);
	ut64 text_vaddr = 0;
	for (int i = 0; !sections[i].last; i++) {
		if (!text_vaddr && RZ_STR_EQ((char *)sections[i].name, ".text")) {
			text_vaddr = ba + sections[i].vaddr;
		}
		if (!strstr((char *)sections[i].name, "data")) {
			continue;
		}
		ut64 offset = sections[i].paddr;
		ut32 section_size = sections[i].size;
		for (ut32 pos = 0; pos < section_size; pos += GO_PCLNTAB_ALIGNMENT) {
			if ((section_size - pos) < sizeof(magic)) {
				break;
			}
			ut64 magic_offset = offset + pos;
			if (!rz_buf_read_offset(buf, &magic_offset, magic, sizeof(magic))) {
				break;
			}
			if (!is_go_pc_quantum(magic[GO_PCLNTAB_QUANTUM_OFFSET]) || !is_go_ptr_size(magic[GO_PCLNTAB_PTRSIZE_OFFSET])) {
				continue;
			}
			if (is_go_pclntab(magic)) {
				if (size) {
					*size = section_size - pos;
				}
				if (vaddr) {
					*vaddr = ba + sections[i].vaddr + pos;
				}
				return offset + pos;
			}
		}
	}

	if (!text_vaddr) {
		return 0;
	}
	ut8 expected_ptrsize = PE_(bin_pe_get_bits)(bin) == 64 ? 8 : 4;
	ut32 hdr_size = GO_PCLNTAB_HEADER_SIZE(expected_ptrsize);
	const ut32 chunk_cap = GO_PCLNTAB_SCAN_CHUNK_SIZE;
	ut8 *chunk = malloc(chunk_cap + hdr_size);
	if (!chunk) {
		return 0;
	}
	for (int i = 0; !sections[i].last; i++) {
		if (!strstr((char *)sections[i].name, "data") || sections[i].size < hdr_size) {
			continue;
		}
		ut64 offset = sections[i].paddr;
		ut32 section_size = sections[i].size;
		for (ut64 base = 0; base < section_size; base += chunk_cap) {
			ut32 rem = section_size - (ut32)base;
			ut32 read_len = RZ_MIN(rem, chunk_cap + hdr_size);
			// the section can end after the end of the file
			ut64 chunk_offset = offset + base;
			ut64 buf_size = rz_buf_size(buf);
			ut32 avail = chunk_offset < buf_size ? (ut32)RZ_MIN((ut64)read_len, buf_size - chunk_offset) : 0;
			if (avail < hdr_size || !rz_buf_read_offset(buf, &chunk_offset, chunk, avail)) {
				break;
			}
			ut32 limit = RZ_MIN(chunk_cap, avail - hdr_size + 1);
			for (ut32 rel = 0; rel < limit; rel += GO_PCLNTAB_ALIGNMENT) {
				if (rel + hdr_size > avail) {
					break;
				}
				ut64 pos = base + rel;
				if (is_obfuscated_go_pclntab_1_18(buf, offset + pos, chunk + rel, section_size - (ut32)pos, expected_ptrsize, text_vaddr)) {
					if (size) {
						*size = section_size - (ut32)pos;
					}
					if (vaddr) {
						*vaddr = ba + sections[i].vaddr + pos;
					}
					free(chunk);
					return offset + pos;
				}
			}
			if (avail < read_len) {
				break;
			}
		}
	}
	free(chunk);
	return 0;
}

/**
 * \brief Finds the pclntab of a Go binary and stores its location in the object
 * \param bin The PE object, with its final sections
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_init_go_pclntab)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->go_pclntab_paddr = find_go_pclntab(bin, buf, &bin->go_pclntab_size, &bin->go_pclntab_vaddr);
}
