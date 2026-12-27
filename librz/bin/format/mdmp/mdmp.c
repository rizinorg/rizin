// SPDX-FileCopyrightText: 2016-2017 Davis
// SPDX-FileCopyrightText: 2016-2017 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>

#include "mdmp.h"
// XXX: this is a random number, no idea how long it should be.
#define COMMENTS_SIZE 32

#define MDMP_SIZEOF_HEADER    32 ///< size of MINIDUMP_HEADER in the file
#define MDMP_SIZEOF_DIRECTORY 12 ///< size of MINIDUMP_DIRECTORY in the file

/**
 * \brief Returns the offset in the file of the memory that starts at a virtual address
 * \param obj The minidump
 * \param vaddr The start of a memory range of the Memory64ListStream
 * \return The offset, or 0 when no memory range starts at vaddr
 */
RZ_IPI ut64 mdmp_get_paddr(RZ_NONNULL const MiniDmpObj *obj, ut64 vaddr) {
	rz_return_val_if_fail(obj, 0);
	// the memory ranges are stored one after the other, from base_rva
	ut64 paddr = obj->streams.memories64.base_rva;
	MiniDmpMemDescr64 *memory;
	RzListIter *it;
	rz_list_foreach (obj->streams.memories64.memories, it, memory) {
		if (vaddr == memory->start_of_memory_range) {
			return paddr;
		}
		paddr += memory->data_size;
	}
	return 0;
}

/**
 * \brief Returns the memory information of the region that starts at a virtual address
 * \param obj The minidump
 * \param vaddr The base address of the region
 * \return The information, or NULL when the dump has none for the region
 */
RZ_IPI RZ_BORROW MiniDmpMemInfo *mdmp_get_mem_info(RZ_NONNULL const MiniDmpObj *obj, ut64 vaddr) {
	rz_return_val_if_fail(obj, NULL);
	MiniDmpMemInfo *mem_info;
	RzListIter *it;
	rz_list_foreach (obj->streams.memory_infos, it, mem_info) {
		if (mem_info->allocation_base && vaddr == mem_info->base_address) {
			return mem_info;
		}
	}
	return NULL;
}

/**
 * \brief Returns the permissions of the region that starts at a virtual address
 * \param obj The minidump
 * \param vaddr The base address of the region
 * \return The permissions, RZ_PERM_R when the dump has no information for the region
 */
RZ_IPI ut32 mdmp_get_perm(RZ_NONNULL const MiniDmpObj *obj, ut64 vaddr) {
	rz_return_val_if_fail(obj, 0);
	const MiniDmpMemInfo *mem_info = mdmp_get_mem_info(obj, vaddr);
	if (!mem_info) {
		return RZ_PERM_R;
	}

	/* FIXME: Have I got these mappings right, I am not sure I have!!! */
	switch (mem_info->protect) {
	case MINIDUMP_PAGE_READONLY:
		return RZ_PERM_R;
	case MINIDUMP_PAGE_READWRITE:
		return RZ_PERM_RW;
	case MINIDUMP_PAGE_EXECUTE:
		return RZ_PERM_X;
	case MINIDUMP_PAGE_EXECUTE_READ:
		return RZ_PERM_RX;
	case MINIDUMP_PAGE_EXECUTE_READWRITE:
		return RZ_PERM_RWX;
	case MINIDUMP_PAGE_NOACCESS:
	case MINIDUMP_PAGE_WRITECOPY:
	case MINIDUMP_PAGE_EXECUTE_WRITECOPY:
	case MINIDUMP_PAGE_GUARD:
	case MINIDUMP_PAGE_NOCACHE:
	case MINIDUMP_PAGE_WRITECOMBINE:
	default:
		return 0;
	}
}

static void mdmp_pe32_bin_free(RZ_NULLABLE RZ_OWN struct Pe32_mdmp_pe_bin *pe_bin) {
	if (!pe_bin) {
		return;
	}
	Pe32_bin_pe_free(pe_bin->bin);
	free(pe_bin);
}

static void mdmp_pe64_bin_free(RZ_NULLABLE RZ_OWN struct Pe64_mdmp_pe_bin *pe_bin) {
	if (!pe_bin) {
		return;
	}
	Pe64_bin_pe_free(pe_bin->bin);
	free(pe_bin);
}

/**
 * \brief Frees a minidump
 */
RZ_IPI void mdmp_free(RZ_NULLABLE RZ_OWN MiniDmpObj *obj) {
	if (!obj) {
		return;
	}
	rz_list_free(obj->streams.ex_threads);
	rz_list_free(obj->streams.memories);
	rz_list_free(obj->streams.memories64.memories);
	rz_list_free(obj->streams.memory_infos);
	rz_list_free(obj->streams.modules);
	rz_list_free(obj->streams.operations);
	rz_list_free(obj->streams.thread_infos);
	rz_list_free(obj->streams.threads);
	rz_list_free(obj->streams.token_infos);
	rz_list_free(obj->streams.unloaded_modules);
	free(obj->streams.exception);
	free(obj->streams.system_info);
	free(obj->streams.comments_a);
	free(obj->streams.comments_w);
	free(obj->streams.handle_data);
	free(obj->streams.function_table);
	free(obj->streams.misc_info.misc_info_1);
	rz_list_free(obj->pe32_bins);
	rz_list_free(obj->pe64_bins);
	free(obj->hdr);
	sdb_free(obj->kv);
	free(obj);
}

static void mdmp_obj_sdb_init(MiniDmpObj *obj) {
	/* TODO: Handle unions, can we? */
	/* FIXME: Why are we getting struct missing errors when it finds them */
	sdb_set(obj->kv, "mdmp_mem_state.cparse",
		"enum mdmp_mem_state { MEM_COMMIT=0x1000, "
		"MEM_FREE=0x10000, MEM_RESERVE=0x02000 };");

	sdb_set(obj->kv, "mdmp_mem_type.cparse",
		"enum mdmp_mem_type { MEM_IMAGE=0x1000000, "
		"MEM_MAPPED=0x40000, MEM_PRIVATE=0x20000 };");

	sdb_set(obj->kv, "mdmp_page_protect.cparse",
		"enum mdmp_page_protect { PAGE_NOACCESS=1, "
		"PAGE_READONLY=2, PAGE_READWRITE=4, PAGE_WRITECOPY=8, "
		"PAGE_EXECUTE=0x10, PAGE_EXECUTE_READ=0x20, "
		"PAGE_EXECUTE_READWRITE=0x40, PAGE_EXECUTE_WRITECOPY=0x80, "
		"PAGE_GUARD=0x100, PAGE_NOCACHE=0x200, "
		"PAGE_WRITECOMBINE=0x400, PAGE_TARGETS_INVALID=0x40000000 };");

	sdb_set(obj->kv, "mdmp_misc1_flags.cparse",
		"enum mdmp_misc1_flags { MINIDUMP_MISC1_PROCESS_ID=1, "
		"MINIDUMP_MISC1_PROCESS_TIMES=2, "
		"MINIDUMP_MISC1_PROCESSOR_POWER_INFO=4 };");

	sdb_set(obj->kv, "mdmp_processor_architecture.cparse",
		"enum mdmp_processor_architecture { "
		"PROCESSOR_ARCHITECTURE_INTEL=0, "
		"PROCESSOR_ARCHITECTURE_ARM=5, "
		"PROCESSOR_ARCHITECTURE_IA64=6, "
		"PROCESSOR_ARCHITECTURE_AMD64=9, "
		"PROCESSOR_ARCHITECTURE_UNKNOWN=0xffff };");

	sdb_set(obj->kv, "mdmp_product_type.cparse",
		"enum mdmp_product_type { "
		"VER_NT_WORKSTATION=1, VER_NT_DOMAIN_CONTROLLER=2, "
		"VER_NT_SERVER=3 };");

	sdb_set(obj->kv, "mdmp_platform_id.cparse",
		"enum mdmp_platform_id { "
		"VER_PLATFORM_WIN32s=0, "
		"VER_PLATFORM_WIN32_WINDOWS=1, "
		"VER_PLATFORM_WIN32_NT=2 };");

	sdb_set(obj->kv, "mdmp_suite_mask.cparse",
		"enum mdmp_suite_mask { "
		"VER_SUITE_SMALLBUSINESS=1, VER_SUITE_ENTERPRISE=2, "
		"VER_SUITE_BACKOFFICE=4, VER_SUITE_TERMINAL=0x10, "
		"VER_SUITE_SMALLBUSINESS_RESTRICTED=0x20, "
		"VER_SUITE_EMBEDDEDNT=0x40, VER_SUITE_DATACENTER=0x80, "
		"VER_SUITE_SINGLEUSERTS=0x100, VER_SUITE_PERSONAL=0x200, "
		"VER_SUITE_BLADE=0x400, VER_SUITE_STORAGE_SERVER=0x2000, "
		"VER_SUITE_COMPUTE_SERVER=0x4000 };");

	sdb_set(obj->kv, "mdmp_callback_type.cparse",
		"enum mdmp_callback_type { ModuleCallback=0,"
		"ThreadCallback=1, ThreadExCallback=2, "
		"IncludeThreadCallback=3, IncludeModuleCallback=4, "
		"MemoryCallback=5, CancelCallback=6, "
		"WriteKernelMinidumpCallback=7, "
		"KernelMinidumpStatusCallback=8, "
		"RemoveMemoryCallback=9, "
		"IncludeVmRegionCallback=10, "
		"IoStartCallback=11, IoWriteAllCallback=12, "
		"IoFinishCallback=13, ReadMemoryFailureCallback=14, "
		"SecondaryFlagsCallback=15 };");

	sdb_set(obj->kv, "mdmp_exception_code.cparse",
		"enum mdmp_exception_code { "
		"DBG_CONTROL_C=0x40010005, "
		"EXCEPTION_GUARD_PAGE_VIOLATION=0x80000001, "
		"EXCEPTION_DATATYPE_MISALIGNMENT=0x80000002, "
		"EXCEPTION_BREAKPOINT=0x80000003, "
		"EXCEPTION_SINGLE_STEP=0x80000004, "
		"EXCEPTION_ACCESS_VIOLATION=0xc0000005, "
		"EXCEPTION_IN_PAGE_ERROR=0xc0000006, "
		"EXCEPTION_INVALID_HANDLE=0xc0000008, "
		"EXCEPTION_ILLEGAL_INSTRUCTION=0xc000001d, "
		"EXCEPTION_NONCONTINUABLE_EXCEPTION=0xc0000025, "
		"EXCEPTION_INVALID_DISPOSITION=0xc0000026, "
		"EXCEPTION_ARRAY_BOUNDS_EXCEEDED=0xc000008c, "
		"EXCEPTION_FLOAT_DENORMAL_OPERAND=0xc000008d, "
		"EXCEPTION_FLOAT_DIVIDE_BY_ZERO=0xc000008e, "
		"EXCEPTION_FLOAT_INEXACT_RESULT=0xc000008f, "
		"EXCEPTION_FLOAT_INVALID_OPERATION=0xc0000090, "
		"EXCEPTION_FLOAT_OVERFLOW=0xc0000091, "
		"EXCEPTION_FLOAT_STACK_CHECK=0xc0000092, "
		"EXCEPTION_FLOAT_UNDERFLOW=0xc0000093, "
		"EXCEPTION_INTEGER_DIVIDE_BY_ZERO=0xc0000094, "
		"EXCEPTION_INTEGER_OVERFLOW=0xc0000095, "
		"EXCEPTION_PRIVILEGED_INSTRUCTION=0xc0000096, "
		"EXCEPTION_STACK_OVERFLOW=0xc00000fd, "
		"EXCEPTION_POSSIBLE_DEADLOCK=0xc0000194 };");

	sdb_set(obj->kv, "mdmp_exception_flags.cparse",
		"enum mdmp_exception_flags { "
		"EXCEPTION_CONTINUABLE=0, "
		"EXCEPTION_NONCONTINUABLE=1 };");

	sdb_set(obj->kv, "mdmp_handle_object_information_type.cparse",
		"enum mdmp_handle_object_information_type { "
		"MiniHandleObjectInformationNone=0, "
		"MiniThreadInformation1=1, MiniMutantInformation1=2, "
		"MiniMutantInformation2=3, MiniMutantProcessInformation1=4, "
		"MiniProcessInformation2=5 };");

	sdb_set(obj->kv, "mdmp_secondary_flags.cparse",
		"enum mdmp_secondary_flags { "
		"MiniSecondaryWithoutPowerInfo=0 };");

	sdb_set(obj->kv, "mdmp_stream_type.cparse",
		"enum mdmp_stream_type { UnusedStream=0, "
		"ReservedStream0=1, ReservedStream1=2, "
		"ThreadListStream=3, ModuleListStream=4, "
		"MemoryListStream=5, ExceptionStream=6, "
		"SystemInfoStream=7, ThreadExListStream=8, "
		"Memory64ListStream=9, CommentStreamA=10, "
		"CommentStreamW=11, HandleDataStream=12, "
		"FunctionTableStream=13, UnloadedModuleListStream=14, "
		"MiscInfoStream=15, MemoryInfoListStream=16, "
		"ThreadInfoListStream=17, "
		"HandleOperationListStream=18, "
		"LastReservedStream=0xffff };");

	sdb_set(obj->kv, "mdmp_type.cparse", "enum mdmp_type { "
					     "MiniDumpNormal=0x0, "
					     "MiniDumpWithDataSegs=0x1, "
					     "MiniDumpWithFullMemory=0x2, "
					     "MiniDumpWithHandleData=0x4, "
					     "MiniDumpFilterMemory=0x8, "
					     "MiniDumpScanMemory=0x10, "
					     "MiniDumpWithUnloadedModule=0x20, "
					     "MiniDumpWihinDirectlyReferencedMemory=0x40, "
					     "MiniDumpFilterWithModulePaths=0x80,"
					     "MiniDumpWithProcessThreadData=0x100, "
					     "MiniDumpWithPrivateReadWriteMemory=0x200, "
					     "MiniDumpWithoutOptionalDate=0x400, "
					     "MiniDumpWithFullMemoryInfo=0x800, "
					     "MiniDumpWithThreadInfo=0x1000, "
					     "MiniDumpWithCodeSegs=0x2000, "
					     "MiniDumpWithoutAuxiliaryState=0x4000, "
					     "MiniDumpWithFullAuxiliaryState=0x8000, "
					     "MiniDumpWithPrivateWriteCopyMemory=0x10000, "
					     "MiniDumpIgnoreInaccessibleMemory=0x20000, "
					     "MiniDumpWithTokenInformation=0x40000, "
					     "MiniDumpWithModuleHeaders=0x80000, "
					     "MiniDumpFilterTriage=0x100000, "
					     "MiniDumpValidTypeFlags=0x1fffff };");

	sdb_set(obj->kv, "mdmp_module_write_flags.cparse",
		"enum mdmp_module_write_flags { "
		"ModuleWriteModule=0, ModuleWriteDataSeg=2, "
		"ModuleWriteMiscRecord=4, ModuleWriteCvRecord=8, "
		"ModuleReferencedByMemory=0x10, ModuleWriteTlsData=0x20, "
		"ModuleWriteCodeSegs=0x40 };");

	sdb_set(obj->kv, "mdmp_thread_write_flags.cparse",
		"enum mdmp_thread_write_flags { "
		"ThreadWriteThread=0, ThreadWriteStack=2, "
		"ThreadWriteContext=4, ThreadWriteBackingStore=8, "
		"ThreadWriteInstructionWindow=0x10, "
		"ThreadWriteThreadData=0x20, "
		"ThreadWriteThreadInfo=0x40 };");

	sdb_set(obj->kv, "mdmp_context_flags.cparse",
		"enum mdmp_context_flags { CONTEXT_i386=0x10000, "
		"CONTEXT_CONTROL=0x10001, CONTEXT_INTEGER=0x10002, "
		"CONTEXT_SEGMENTS=0x10004, CONTEXT_FLOATING_POINT=0x10008, "
		"CONTEXT_DEBUG_REGISTERS=0x10010, "
		"CONTEXT_EXTENDED_REGISTERS=0x10020 };");

	sdb_set(obj->kv, "mdmp_location_descriptor.format",
		"d4d4 DataSize RVA");
	sdb_set(obj->kv, "mdmp_location_descriptor64.format",
		"x8x8 DataSize RVA");
	sdb_set(obj->kv, "mdmp_memory_descriptor.format", "x8? "
							  "StartOfMemoryRange "
							  "(mdmp_location_descriptor)Memory");
	sdb_set(obj->kv, "mdmp_memory_descriptor64.format", "x8x8 "
							    "StartOfMemoryRange DataSize");

	sdb_set(obj->kv, "mdmp_vs_fixedfileinfo.format", "d4d4d4d4d4d4d4d4d4d4d4d4d4 "
							 "dwSignature dwStrucVersion dwFileVersionMs "
							 "dwFileVersionLs dwProductVersionMs "
							 "dwProductVersionLs dwFileFlagsMask dwFileFlags "
							 "dwFileOs dwFileType dwFileSubtype dwFileDateMs "
							 "dwFileDateLs");

	sdb_set(obj->kv, "mdmp_string.format", "d4Z Length Buffer");
}

/**
 * \brief Reads the header of the minidump (MINIDUMP_HEADER)
 * \param b The buffer
 * \param offset The offset of the header, moved past it
 * \param hdr The header to fill
 * \return true on success, false when the buffer ends before the header
 */
static bool mdmp_read_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpHeader *hdr) {
	return rz_buf_read_le32_offset(b, offset, &hdr->signature) &&
		rz_buf_read_le32_offset(b, offset, &hdr->version) &&
		rz_buf_read_le32_offset(b, offset, &hdr->number_of_streams) &&
		rz_buf_read_le32_offset(b, offset, &hdr->stream_directory_rva) &&
		rz_buf_read_le32_offset(b, offset, &hdr->check_sum) &&
		rz_buf_read_le32_offset(b, offset, &hdr->reserved) &&
		rz_buf_read_le64_offset(b, offset, &hdr->flags);
}

/**
 * \brief Reads and checks the header of the minidump
 * \param obj The minidump
 * \param buf The buffer of the dump
 * \return true on success, false when the header is invalid
 */
static bool mdmp_init_hdr(RZ_NONNULL MiniDmpObj *obj, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	ut64 offset = 0;
	obj->hdr = RZ_NEW0(MiniDmpHeader);
	if (!obj->hdr || !mdmp_read_header(buf, &offset, obj->hdr)) {
		return false;
	}
	if (!obj->hdr->number_of_streams) {
		RZ_LOG_WARN("mdmp: the dump has no streams\n");
		return false;
	}
	if (obj->hdr->stream_directory_rva < MDMP_SIZEOF_HEADER) {
		RZ_LOG_ERROR("mdmp: the stream directory is inside the header\n");
		return false;
	}
	if (obj->hdr->check_sum) {
		RZ_LOG_INFO("mdmp: the checksum is present but cannot be validated\n");
		return false;
	}

	sdb_num_set(obj->kv, "mdmp.hdr.time_date_stamp", obj->hdr->time_date_stamp);
	sdb_num_set(obj->kv, "mdmp.hdr.flags", obj->hdr->flags);
	sdb_num_set(obj->kv, "mdmp_header.offset", 0);
	sdb_set(obj->kv, "mdmp_header.format", "[4]zd4d4d4d4t[8]B Signature "
					       "Version NumberOfStreams StreamDirectoryRVA CheckSum "
					       "TimeDateStamp (mdmp_type)Flags");

	return true;
}

static bool mdmp_read_memory_list64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMemList64 *list) {
	return rz_buf_read_le64_offset(b, offset, &list->number_of_memory_ranges) &&
		rz_buf_read_le64_offset(b, offset, &list->base_rva);
}

static bool mdmp_read_location_descriptor32(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpLocDescr32 *desc) {
	return rz_buf_read_le32_offset(b, offset, &desc->data_size) &&
		rz_buf_read_le32_offset(b, offset, &desc->rva);
}

static bool mdmp_read_memory_descriptor32(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMemDescr32 *desc) {
	return rz_buf_read_le64_offset(b, offset, &desc->start_of_memory_range) &&
		mdmp_read_location_descriptor32(b, offset, &desc->memory);
}

static bool mdmp_read_memory_descriptor64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMemDescr64 *desc) {
	return rz_buf_read_le64_offset(b, offset, &desc->start_of_memory_range) &&
		rz_buf_read_le64_offset(b, offset, &desc->data_size);
}

static bool mdmp_read_thread_ex(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpThreadEx *th) {
	return rz_buf_read_le32_offset(b, offset, &th->thread_id) &&
		rz_buf_read_le32_offset(b, offset, &th->suspend_count) &&
		rz_buf_read_le32_offset(b, offset, &th->priority_class) &&
		rz_buf_read_le32_offset(b, offset, &th->priority) &&
		rz_buf_read_le64_offset(b, offset, &th->teb) &&
		mdmp_read_memory_descriptor32(b, offset, &th->stack) &&
		mdmp_read_location_descriptor32(b, offset, &th->thread_context) &&
		mdmp_read_memory_descriptor32(b, offset, &th->backing_store);
}

static bool mdmp_read_vs_fixedfileinfo(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT VSFixedFileInfo *info) {
	return rz_buf_read_le32_offset(b, offset, &info->dw_signature) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_struc_version) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_version_ms) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_version_ls) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_product_version_ms) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_product_version_ls) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_flags_mask) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_flags) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_os) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_type) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_subtype) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_date_ms) &&
		rz_buf_read_le32_offset(b, offset, &info->dw_file_date_ls);
}

#define MDMP_MAX_MODULE_NAME_SIZE 0x10000 ///< longest name of a module read, in bytes

/**
 * \brief Reads the name of a module: a MINIDUMP_STRING, a length in bytes then UTF-16LE characters
 * \param buf The buffer of the dump
 * \param rva The offset of the string
 * \return The name in UTF-8, or NULL when it cannot be read
 */
static RZ_OWN char *mdmp_read_module_name(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 rva) {
	ut64 offset = rva;
	ut32 length = 0;
	if (!rz_buf_read_le32_offset(buf, &offset, &length) || !length || length > MDMP_MAX_MODULE_NAME_SIZE) {
		RZ_LOG_INFO("mdmp: invalid name of a module at 0x%" PFMT64x "\n", rva);
		return NULL;
	}
	ut8 *utf16 = malloc(length);
	if (!utf16) {
		return NULL;
	}
	char *name = NULL;
	if (rz_buf_read_offset(buf, &offset, utf16, length)) {
		name = (char *)rz_str_utf16_to_utf8(utf16, length, false);
	} else {
		RZ_LOG_INFO("mdmp: cannot read the name of a module at 0x%" PFMT64x "\n", rva);
	}
	free(utf16);
	return name;
}

static void mdmp_module_free(RZ_NULLABLE RZ_OWN MiniDmpModule *module) {
	if (!module) {
		return;
	}
	free(module->name);
	free(module);
}

static bool mdmp_read_module(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpModule *module) {
	return rz_buf_read_le64_offset(b, offset, &module->base_of_image) &&
		rz_buf_read_le32_offset(b, offset, &module->size_of_image) &&
		rz_buf_read_le32_offset(b, offset, &module->check_sum) &&
		rz_buf_read_le32_offset(b, offset, &module->time_date_stamp) &&
		rz_buf_read_le32_offset(b, offset, &module->module_name_rva) &&
		mdmp_read_vs_fixedfileinfo(b, offset, &module->version_info) &&
		mdmp_read_location_descriptor32(b, offset, &module->cv_record) &&
		mdmp_read_location_descriptor32(b, offset, &module->misc_record) &&
		rz_buf_read_le64_offset(b, offset, &module->reserved_0) &&
		rz_buf_read_le64_offset(b, offset, &module->reserved_1);
}

static bool mdmp_read_exception(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpException *exc) {
	return rz_buf_read_le32_offset(b, offset, &exc->exception_code) &&
		rz_buf_read_le32_offset(b, offset, &exc->exception_flags) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_record) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_address) &&
		rz_buf_read_le32_offset(b, offset, &exc->number_parameters) &&
		rz_buf_read_le32_offset(b, offset, &exc->__unused_alignment) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[0]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[1]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[2]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[3]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[4]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[5]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[6]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[7]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[8]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[9]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[10]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[11]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[12]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[13]) &&
		rz_buf_read_le64_offset(b, offset, &exc->exception_information[14]);
}

static bool mdmp_read_exception_stream(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpExcStream *stream) {
	return rz_buf_read_le32_offset(b, offset, &stream->thread_id) &&
		rz_buf_read_le32_offset(b, offset, &stream->__alignment) &&
		mdmp_read_exception(b, offset, &stream->exception_record) &&
		mdmp_read_location_descriptor32(b, offset, &stream->thread_context);
}

static bool mdmp_read_function_table_stream(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpFuncTableStream *stream) {
	return rz_buf_read_le32_offset(b, offset, &stream->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &stream->size_of_descriptor) &&
		rz_buf_read_le32_offset(b, offset, &stream->size_of_native_descriptor) &&
		rz_buf_read_le32_offset(b, offset, &stream->size_of_function_entry) &&
		rz_buf_read_le32_offset(b, offset, &stream->number_of_descriptors) &&
		rz_buf_read_le32_offset(b, offset, &stream->size_of_align_pad);
}

static bool mdmp_read_handle_data_stream(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpHandleDataStream *stream) {
	return rz_buf_read_le32_offset(b, offset, &stream->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &stream->size_of_descriptor) &&
		rz_buf_read_le32_offset(b, offset, &stream->number_of_descriptors) &&
		rz_buf_read_le32_offset(b, offset, &stream->reserved);
}

static bool mdmp_read_memory_info_list(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMemInfoList *list) {
	return rz_buf_read_le32_offset(b, offset, &list->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &list->size_of_entry) &&
		rz_buf_read_le64_offset(b, offset, &list->number_of_entries);
}

static bool mdmp_read_memory_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMemInfo *info) {
	return rz_buf_read_le64_offset(b, offset, &info->base_address) &&
		rz_buf_read_le64_offset(b, offset, &info->allocation_base) &&
		rz_buf_read_le32_offset(b, offset, &info->allocation_protect) &&
		rz_buf_read_le32_offset(b, offset, &info->__alignment_1) &&
		rz_buf_read_le64_offset(b, offset, &info->region_size) &&
		rz_buf_read_le32_offset(b, offset, &info->state) &&
		rz_buf_read_le32_offset(b, offset, &info->protect) &&
		rz_buf_read_le32_offset(b, offset, &info->type) &&
		rz_buf_read_le32_offset(b, offset, &info->__alignment_2);
}

static bool mdmp_read_misc_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpMiscInfo *info) {
	return rz_buf_read_le32_offset(b, offset, &info->size_of_info) &&
		rz_buf_read_le32_offset(b, offset, &info->flags_1) &&
		rz_buf_read_le32_offset(b, offset, &info->process_id) &&
		rz_buf_read_le32_offset(b, offset, &info->process_create_time) &&
		rz_buf_read_le32_offset(b, offset, &info->process_user_time) &&
		rz_buf_read_le32_offset(b, offset, &info->process_kernel_time);
}

static bool mdmp_read_system_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpSysInfo *info) {
	return rz_buf_read_le16_offset(b, offset, &info->processor_architecture) &&
		rz_buf_read_le16_offset(b, offset, &info->processor_level) &&
		rz_buf_read_le16_offset(b, offset, &info->processor_revision) &&
		rz_buf_read8_offset(b, offset, &info->number_of_processors) &&
		rz_buf_read8_offset(b, offset, &info->product_type) &&
		rz_buf_read_le32_offset(b, offset, &info->major_version) &&
		rz_buf_read_le32_offset(b, offset, &info->minor_version) &&
		rz_buf_read_le32_offset(b, offset, &info->build_number) &&
		rz_buf_read_le32_offset(b, offset, &info->platform_id) &&
		rz_buf_read_le32_offset(b, offset, &info->csd_version_rva) &&
		rz_buf_read_le32_offset(b, offset, &info->reserved_1) &&
		rz_buf_read_le64_offset(b, offset, &info->cpu.other_cpu_info.processor_features[0]) &&
		rz_buf_read_le64_offset(b, offset, &info->cpu.other_cpu_info.processor_features[1]);
}

static bool mdmp_read_thread_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpThreadInfo *info) {
	return rz_buf_read_le32_offset(b, offset, &info->thread_id) &&
		rz_buf_read_le32_offset(b, offset, &info->dump_flags) &&
		rz_buf_read_le32_offset(b, offset, &info->dump_error) &&
		rz_buf_read_le32_offset(b, offset, &info->exit_status) &&
		rz_buf_read_le64_offset(b, offset, &info->create_time) &&
		rz_buf_read_le64_offset(b, offset, &info->exit_time) &&
		rz_buf_read_le64_offset(b, offset, &info->kernel_time) &&
		rz_buf_read_le64_offset(b, offset, &info->user_time) &&
		rz_buf_read_le64_offset(b, offset, &info->start_address) &&
		rz_buf_read_le64_offset(b, offset, &info->affinity);
}

static bool mdmp_read_thread_info_list(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpThreadInfoList *list) {
	return rz_buf_read_le32_offset(b, offset, &list->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &list->size_of_entry) &&
		rz_buf_read_le32_offset(b, offset, &list->number_of_entries);
}

static bool mdmp_read_token_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpTokenInfo *info) {
	return rz_buf_read_le32_offset(b, offset, &info->token_size) &&
		rz_buf_read_le32_offset(b, offset, &info->token_id) &&
		rz_buf_read_le64_offset(b, offset, &info->token_handle);
}

static bool mdmp_read_token_info_list(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpTokenInfoList *list) {
	return rz_buf_read_le32_offset(b, offset, &list->size_of_list) &&
		rz_buf_read_le32_offset(b, offset, &list->number_of_entries) &&
		rz_buf_read_le32_offset(b, offset, &list->list_header_size) &&
		rz_buf_read_le32_offset(b, offset, &list->element_header_size);
}

static bool mdmp_read_unloaded_module(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpUnloadedModule *module) {
	return rz_buf_read_le64_offset(b, offset, &module->base_of_image) &&
		rz_buf_read_le32_offset(b, offset, &module->size_of_image) &&
		rz_buf_read_le32_offset(b, offset, &module->check_sum) &&
		rz_buf_read_le32_offset(b, offset, &module->time_date_stamp) &&
		rz_buf_read_le32_offset(b, offset, &module->module_name_rva);
}

static bool mdmp_read_unloaded_module_list(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpUnloadedModuleList *list) {
	return rz_buf_read_le32_offset(b, offset, &list->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &list->size_of_entry) &&
		rz_buf_read_le32_offset(b, offset, &list->number_of_entries);
}

static bool mdmp_read_avrf_backtrace_information(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT AVRFBacktraceInfo *info) {
	if (!rz_buf_read_le32_offset(b, offset, &info->depth) ||
		!rz_buf_read_le32_offset(b, offset, &info->index)) {
		return false;
	}
	for (size_t i = 0; i < AVRF_MAX_TRACES; ++i) {
		if (!rz_buf_read_le64_offset(b, offset, &info->return_addresses[i])) {
			return false;
		}
	}
	return true;
}

static bool mdmp_read_avrf_handle_operation(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT AVRFHandleOp *op) {
	return rz_buf_read_le64_offset(b, offset, &op->handle) &&
		rz_buf_read_le32_offset(b, offset, &op->process_id) &&
		rz_buf_read_le32_offset(b, offset, &op->thread_id) &&
		rz_buf_read_le32_offset(b, offset, &op->operation_type) &&
		rz_buf_read_le32_offset(b, offset, &op->spare_0) &&
		mdmp_read_avrf_backtrace_information(b, offset, &op->back_trace_information);
}

static bool mdmp_read_handle_operation_list(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpHandleOpList *list) {
	return rz_buf_read_le32_offset(b, offset, &list->size_of_header) &&
		rz_buf_read_le32_offset(b, offset, &list->size_of_entry) &&
		rz_buf_read_le32_offset(b, offset, &list->number_of_entries) &&
		rz_buf_read_le32_offset(b, offset, &list->reserved);
}

/**
 * \brief Reads a stream of the minidump, following its entry in the stream directory
 * \param obj The minidump
 * \param buf The buffer of the dump
 * \param entry The directory entry of the stream
 * \return false when the stream is outside of the file, true otherwise
 *
 * Unknown and partially read streams are skipped.
 */
static bool mdmp_memory_info_list_is_valid(ut32 data_size, const MiniDmpMemInfoList *list) {
	return data_size >= sizeof(MiniDmpMemInfoList) &&
		list->size_of_header >= sizeof(MiniDmpMemInfoList) &&
		list->size_of_entry >= sizeof(MiniDmpMemInfo) &&
		list->size_of_header <= data_size &&
		list->number_of_entries <=
			(data_size - list->size_of_header) / list->size_of_entry;
}

static bool mdmp_init_directory_entry(RZ_NONNULL MiniDmpObj *obj, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const MiniDmpDir *entry) {
	MiniDmpHandleOpList handle_operation_list = { 0 };
	MiniDmpMemList32 memory_list = { 0 };
	MiniDmpMemList64 memory64_list = { 0 };
	MiniDmpMemInfoList memory_info_list = { 0 };
	MiniDmpModuleList module_list = { 0 };
	MiniDmpThreadList thread_list = { 0 };
	MiniDmpThreadExList thread_ex_list = { 0 };
	MiniDmpThreadInfoList thread_info_list = { 0 };
	MiniDmpTokenInfoList token_info_list = { 0 };
	MiniDmpUnloadedModuleList unloaded_module_list = { 0 };
	ut64 offset = entry->location.rva;
	char tmpbuf[256];

	/* We could confirm data sizes but a malcious MDMP will always get around
	** this! But we can ensure that the data is not outside of the file */
	if ((ut64)entry->location.rva + entry->location.data_size > rz_buf_size(buf)) {
		RZ_LOG_ERROR("mdmp: the stream is larger than the file\n");
		return false;
	}

	switch (entry->stream_type) {
	case THREAD_LIST_STREAM:
		if (!rz_buf_read_le32_offset(buf, &offset, &thread_list.number_of_threads)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_thread.format", "d4d4d4d4x8?? "
						       "ThreadId SuspendCount PriorityClass Priority "
						       "Teb (mdmp_memory_descriptor)Stack "
						       "(mdmp_location_descriptor)ThreadContext");
		sdb_num_set(obj->kv, "mdmp_thread_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_thread_list.format",
			rz_strf(tmpbuf, "d[%d]? "
					"NumberOfThreads (mdmp_thread)Threads",
				thread_list.number_of_threads));

		/* TODO: Not yet fully parsed or utilised */
		break;
	case MODULE_LIST_STREAM:
		if (!rz_buf_read_le32_offset(buf, &offset, &module_list.number_of_modules)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_module.format", "x8d4d4td4???x8x8 "
						       "BaseOfImage SizeOfImage CheckSum "
						       "TimeDateStamp ModuleNameRVA "
						       "(mdmp_vs_fixedfileinfo)VersionInfo "
						       "(mdmp_location_descriptor)CvRecord "
						       "(mdmp_location_descriptor)MiscRecord "
						       "Reserved0 Reserved1");
		sdb_num_set(obj->kv, "mdmp_module_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_module_list.format",
			rz_strf(tmpbuf, "d[%d]? "
					"NumberOfModule (mdmp_module)Modules",
				module_list.number_of_modules));

		for (ut32 i = 0; i < module_list.number_of_modules; i++) {
			MiniDmpModule *module = RZ_NEW0(MiniDmpModule);
			if (!module) {
				break;
			}
			if (!mdmp_read_module(buf, &offset, module)) {
				free(module);
				break;
			}
			module->name = mdmp_read_module_name(buf, module->module_name_rva);
			if (!rz_list_append(obj->streams.modules, module)) {
				mdmp_module_free(module);
				break;
			}
		}
		break;
	case MEMORY_LIST_STREAM:
		if (!rz_buf_read_le32_offset(buf, &offset, &memory_list.number_of_memory_ranges)) {
			break;
		}

		sdb_num_set(obj->kv, "mdmp_memory_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_memory_list.format",
			rz_strf(tmpbuf, "d[%d]? "
					"NumberOfMemoryRanges "
					"(mdmp_memory_descriptor)MemoryRanges ",
				memory_list.number_of_memory_ranges));

		for (ut32 i = 0; i < memory_list.number_of_memory_ranges; i++) {
			MiniDmpMemDescr32 *desc = RZ_NEW(MiniDmpMemDescr32);
			if (!desc ||
				!mdmp_read_memory_descriptor32(buf, &offset, desc) ||
				!rz_list_append(obj->streams.memories, desc)) {
				free(desc);
				break;
			}
		}
		break;
	case EXCEPTION_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.exception = RZ_NEW(MiniDmpExcStream);
		if (!obj->streams.exception ||
			!mdmp_read_exception_stream(buf, &offset, obj->streams.exception)) {
			RZ_FREE(obj->streams.exception);
			break;
		}

		sdb_set(obj->kv, "mdmp_exception.format", "[4]E[4]Ex8x8d4d4[15]x8 "
							  "(mdmp_exception_code)ExceptionCode "
							  "(mdmp_exception_flags)ExceptionFlags "
							  "ExceptionRecord ExceptionAddress "
							  "NumberParameters __UnusedAlignment "
							  "ExceptionInformation");
		sdb_num_set(obj->kv, "mdmp_exception_stream.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_exception_stream.format", "d4d4?? "
								 "ThreadId __Alignment "
								 "(mdmp_exception)ExceptionRecord "
								 "(mdmp_location_descriptor)ThreadContext");

		break;
	case SYSTEM_INFO_STREAM:
		obj->streams.system_info = RZ_NEW(MiniDmpSysInfo);
		if (!obj->streams.system_info ||
			!mdmp_read_system_info(buf, &offset, obj->streams.system_info)) {
			RZ_FREE(obj->streams.system_info);
			break;
		}
		sdb_num_set(obj->kv, "mdmp_system_info.offset",
			entry->location.rva);
		/* TODO: We need E as a byte! */
		sdb_set(obj->kv, "mdmp_system_info.format", "[2]Ex2x2x1Bd4d4d4[4]Ed4[2]Ex2[2]x8 "
							    "(mdmp_processor_architecture)ProcessorArchitecture "
							    "ProcessorLevel ProcessorRevision NumberOfProcessors "
							    "(mdmp_product_type)ProductType "
							    "MajorVersion MinorVersion BuildNumber (mdmp_platform_id)PlatformId "
							    "CsdVersionRva (mdmp_suite_mask)SuiteMask Reserved2 ProcessorFeatures");

		break;
	case THREAD_EX_LIST_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		if (!rz_buf_read_le32_offset(buf, &offset, &thread_ex_list.number_of_threads)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_thread_ex.format", "d4d4d4d4x8??? "
							  "ThreadId SuspendCount PriorityClass Priority "
							  "Teb (mdmp_memory_descriptor)Stack "
							  "(mdmp_location_descriptor)ThreadContext "
							  "(mdmp_memory_descriptor)BackingStore");
		sdb_num_set(obj->kv, "mdmp_thread_ex_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_thread_ex_list.format",
			rz_strf(tmpbuf, "d[%d]? NumberOfThreads "
					"(mdmp_thread_ex)Threads",
				thread_ex_list.number_of_threads));

		for (ut32 i = 0; i < thread_ex_list.number_of_threads; i++) {
			MiniDmpThreadEx *thread = RZ_NEW(MiniDmpThreadEx);
			if (!thread ||
				!mdmp_read_thread_ex(buf, &offset, thread) ||
				!rz_list_append(obj->streams.ex_threads, thread)) {
				free(thread);
				break;
			}
		}
		break;
	case MEMORY_64_LIST_STREAM:
		if (!mdmp_read_memory_list64(buf, &offset, &memory64_list)) {
			break;
		}

		sdb_num_set(obj->kv, "mdmp_memory64_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_memory64_list.format",
			rz_strf(tmpbuf, "qq[%" PFMT64d "]? NumberOfMemoryRanges "
					"BaseRva "
					"(mdmp_memory_descriptor64)MemoryRanges",
				memory64_list.number_of_memory_ranges));

		obj->streams.memories64.base_rva = memory64_list.base_rva;
		for (ut64 i = 0; i < memory64_list.number_of_memory_ranges; i++) {
			MiniDmpMemDescr64 *desc = RZ_NEW(MiniDmpMemDescr64);
			if (!desc ||
				!mdmp_read_memory_descriptor64(buf, &offset, desc) ||
				!rz_list_append(obj->streams.memories64.memories, desc)) {
				free(desc);
				break;
			}
		}
		break;
	case COMMENT_STREAM_A:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.comments_a = RZ_NEWS(ut8, COMMENTS_SIZE);
		if (!obj->streams.comments_a || !rz_buf_read_offset(buf, &offset, obj->streams.comments_a, COMMENTS_SIZE)) {
			RZ_FREE(obj->streams.comments_a);
			break;
		}

		sdb_num_set(obj->kv, "mdmp_comment_stream_a.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_comment_stream_a.format",
			"s CommentA");

		break;
	case COMMENT_STREAM_W:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.comments_w = RZ_NEWS(ut8, COMMENTS_SIZE);
		if (!obj->streams.comments_w || !rz_buf_read_offset(buf, &offset, obj->streams.comments_w, COMMENTS_SIZE)) {
			RZ_FREE(obj->streams.comments_w);
			break;
		}

		sdb_num_set(obj->kv, "mdmp_comment_stream_w.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_comment_stream_w.format",
			"s CommentW");

		break;
	case HANDLE_DATA_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.handle_data = RZ_NEW(MiniDmpHandleDataStream);
		if (!obj->streams.handle_data ||
			!mdmp_read_handle_data_stream(buf, &offset, obj->streams.handle_data)) {
			RZ_FREE(obj->streams.handle_data);
			break;
		}

		sdb_num_set(obj->kv, "mdmp_handle_data_stream.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_handle_data_stream.format", "d4d4d4d4 "
								   "SizeOfHeader SizeOfDescriptor "
								   "NumberOfDescriptors Reserved");
		break;
	case FUNCTION_TABLE_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.function_table = RZ_NEW(MiniDmpFuncTableStream);
		if (!obj->streams.function_table ||
			!mdmp_read_function_table_stream(buf, &offset, obj->streams.function_table)) {
			RZ_FREE(obj->streams.function_table);
			break;
		}

		sdb_num_set(obj->kv, "mdmp_function_table_stream.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_function_table_stream.format", "d4d4d4d4d4d4 "
								      "SizeOfHeader SizeOfDescriptor SizeOfNativeDescriptor "
								      "SizeOfFunctionEntry NumberOfDescriptors SizeOfAlignPad");
		break;
	case UNLOADED_MODULE_LIST_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		if (!mdmp_read_unloaded_module_list(buf, &offset, &unloaded_module_list)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_unloaded_module.format", "x8d4d4td4 "
								"BaseOfImage SizeOfImage CheckSum TimeDateStamp "
								"ModuleNameRva");
		sdb_num_set(obj->kv, "mdmp_unloaded_module_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_unloaded_module_list.format", "d4d4d4 "
								     "SizeOfHeader SizeOfEntry NumberOfEntries");

		for (ut32 i = 0; i < unloaded_module_list.number_of_entries; i++) {
			MiniDmpUnloadedModule *module = RZ_NEW(MiniDmpUnloadedModule);
			if (!module ||
				!mdmp_read_unloaded_module(buf, &offset, module) ||
				!rz_list_append(obj->streams.unloaded_modules, module)) {
				free(module);
				break;
			}
		}
		break;
	case MISC_INFO_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		obj->streams.misc_info.misc_info_1 = RZ_NEW(MiniDmpMiscInfo);
		if (!obj->streams.misc_info.misc_info_1 ||
			!mdmp_read_misc_info(buf, &offset, obj->streams.misc_info.misc_info_1)) {
			RZ_FREE(obj->streams.misc_info.misc_info_1);
			break;
		}

		/* TODO: Handle different sizes */
		sdb_num_set(obj->kv, "mdmp_misc_info.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_misc_info.format", "d4[4]Bd4tttd4d4d4d4d4 "
							  "SizeOfInfo (mdmp_misc1_flags)Flags1 ProcessId "
							  "ProcessCreateTime ProcessUserTime ProcessKernelTime "
							  "ProcessorMaxMhz ProcessorCurrentMhz "
							  "ProcessorMhzLimit ProcessorMaxIdleState "
							  "ProcessorCurrentIdleState");

		break;
	case MEMORY_INFO_LIST_STREAM:
		if (entry->location.data_size < sizeof(MiniDmpMemInfoList) ||
				!mdmp_read_memory_info_list(buf, &offset, &memory_info_list)) {
			break;
		}

		if (!mdmp_memory_info_list_is_valid(entry->location.data_size, &memory_info_list)) {
			RZ_LOG_WARN("mdmp: invalid memory info list size\n");
			break;
		}

		sdb_set(obj->kv, "mdmp_memory_info.format",
			"x8x8[4]Ed4x8[4]E[4]E[4]Ed4 BaseAddress AllocationBase "
			"(mdmp_page_protect)AllocationProtect __Alignment1 RegionSize "
			"(mdmp_mem_state)State (mdmp_page_protect)Protect "
			"(mdmp_mem_type)Type __Alignment2");
		sdb_num_set(obj->kv, "mdmp_memory_info_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_memory_info_list.format",
			rz_strf(tmpbuf, "ddq[%" PFMT64d "]? SizeOfHeader SizeOfEntry "
				"NumberOfEntries (mdmp_memory_info)MemoryInfo",
				memory_info_list.number_of_entries));

		offset = (ut64)entry->location.rva + memory_info_list.size_of_header;
		for (ut64 i = 0; i < memory_info_list.number_of_entries; i++) {
			MiniDmpMemInfo *info = RZ_NEW(MiniDmpMemInfo);
			if (!info ||
					!mdmp_read_memory_info(buf, &offset, info) ||
					!rz_list_append(obj->streams.memory_infos, info)) {
				free(info);
				break;
			}
			offset += memory_info_list.size_of_entry - sizeof(*info);
		}
		break;
	case THREAD_INFO_LIST_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		if (!mdmp_read_thread_info_list(buf, &offset, &thread_info_list)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_thread_info.format", "d4d4d4d4ttttx8x8 "
							    "ThreadId DumpFlags DumpError ExitStatus CreateTime "
							    "ExitTime KernelTime UserTime StartAddress Affinity");
		sdb_num_set(obj->kv, "mdmp_thread_info_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_thread_info_list.format", "d4d4d4 "
								 "SizeOfHeader SizeOfEntry NumberOfEntries");

		for (ut32 i = 0; i < thread_info_list.number_of_entries; i++) {
			MiniDmpThreadInfo *info = RZ_NEW(MiniDmpThreadInfo);
			if (!info ||
				!mdmp_read_thread_info(buf, &offset, info) ||
				!rz_list_append(obj->streams.thread_infos, info)) {
				free(info);
				break;
			}
		}
		break;
	case HANDLE_OPERATION_LIST_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		if (!mdmp_read_handle_operation_list(buf, &offset, &handle_operation_list)) {
			break;
		}

		sdb_num_set(obj->kv, "mdmp_handle_operation_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_handle_operation_list.format", "d4d4d4d4 "
								      "SizeOfHeader SizeOfEntry NumberOfEntries Reserved");

		for (ut32 i = 0; i < handle_operation_list.number_of_entries; i++) {
			AVRFHandleOp *op = RZ_NEW(AVRFHandleOp);
			if (!op ||
				!mdmp_read_avrf_handle_operation(buf, &offset, op) ||
				!rz_list_append(obj->streams.operations, op)) {
				free(op);
				break;
			}
		}

		break;
	case TOKEN_STREAM:
		/* TODO: Not fully parsed or utilised */
		if (!mdmp_read_token_info_list(buf, &offset, &token_info_list)) {
			break;
		}

		sdb_set(obj->kv, "mdmp_token_info.format", "d4d4x8 "
							   "TokenSize TokenId TokenHandle");

		sdb_num_set(obj->kv, "mdmp_token_info_list.offset",
			entry->location.rva);
		sdb_set(obj->kv, "mdmp_token_info_list.format", "d4d4d4d4 "
								"TokenListSize TokenListEntries ListHeaderSize ElementHeaderSize");

		for (ut32 i = 0; i < token_info_list.number_of_entries; i++) {
			MiniDmpTokenInfo *info = RZ_NEW(MiniDmpTokenInfo);
			if (!info ||
				!mdmp_read_token_info(buf, &offset, info) ||
				!rz_list_append(obj->streams.token_infos, info)) {
				free(info);
				break;
			}
		}
		break;

	case LAST_RESERVED_STREAM:
		/* TODO: Not yet fully parsed or utilised */
		break;
	case UNUSED_STREAM:
	case RESERVED_STREAM_0:
	case RESERVED_STREAM_1:
		/* Silently ignore reserved streams */
		break;
	default:
		RZ_LOG_WARN("mdmp: unknown stream type %" PFMT32u "\n", entry->stream_type);
		break;
	}
	return true;
}

/**
 * \brief Reads an entry of the stream directory (MINIDUMP_DIRECTORY)
 * \param b The buffer
 * \param offset The offset of the entry, moved past it
 * \param entry The entry to fill
 * \return true on success, false when the buffer ends before the entry
 */
static bool mdmp_read_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT MiniDmpDir *entry) {
	return rz_buf_read_le32_offset(b, offset, &entry->stream_type) &&
		mdmp_read_location_descriptor32(b, offset, &entry->location);
}

/**
 * \brief Reads the stream directory and the streams it lists
 * \param obj The minidump, with its header
 * \param buf The buffer of the dump
 * \return false when an entry cannot be read or its stream is outside of the file
 */
static bool mdmp_init_directory(RZ_NONNULL MiniDmpObj *obj, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	sdb_num_set(obj->kv, "mdmp_directory.offset",
		obj->hdr->stream_directory_rva);
	sdb_set(obj->kv, "mdmp_directory.format", "[4]E? "
						  "(mdmp_stream_type)StreamType "
						  "(mdmp_location_descriptor)Location");

	ut64 offset = obj->hdr->stream_directory_rva;
	ut64 bytes_left = offset < obj->size ? obj->size - offset : 0;
	ut64 max_entries = RZ_MIN(obj->hdr->number_of_streams, bytes_left / MDMP_SIZEOF_DIRECTORY);
	if (max_entries < obj->hdr->number_of_streams) {
		RZ_LOG_ERROR("mdmp: %" PFMT32u " streams do not fit the file\n", obj->hdr->number_of_streams);
	}
	for (ut64 i = 0; i < max_entries; i++) {
		MiniDmpDir entry = { 0 };
		if (!mdmp_read_directory(buf, &offset, &entry) || !mdmp_init_directory_entry(obj, buf, &entry)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Makes the sections of a PE image dumped from memory point to their data
 * \param pe_buf The image, as it was mapped in memory
 * \return true on success, false when the headers cannot be read or written
 *
 * In memory the sections are at their virtual address, so PointerToRawData becomes
 * VirtualAddress. The section headers are the same for PE32 and PE32+.
 */
static bool mdmp_patch_pe_headers(RZ_NONNULL RzBuffer *pe_buf) {
	Pe64_image_dos_header dos_hdr;
	Pe64_image_nt_headers nt_hdr;
	ut64 offset = 0;
	if (!Pe64_read_dos_header(pe_buf, &offset, &dos_hdr)) {
		return false;
	}
	offset = dos_hdr.e_lfanew;
	if (!Pe64_read_nt_headers(pe_buf, &offset, &nt_hdr)) {
		return false;
	}
	ut64 sect_hdrs_off = dos_hdr.e_lfanew + PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER + nt_hdr.file_header.SizeOfOptionalHeader;
	for (ut16 i = 0; i < nt_hdr.file_header.NumberOfSections; i++) {
		Pe64_image_section_header section_hdr;
		ut64 section_offset = sect_hdrs_off + (ut64)i * PE_IMAGE_SIZEOF_SECTION_HEADER;
		offset = section_offset;
		if (!Pe64_read_image_section_header(pe_buf, &offset, &section_hdr)) {
			return false;
		}
		section_hdr.PointerToRawData = section_hdr.VirtualAddress;
		offset = section_offset;
		if (!Pe64_write_image_section_header(pe_buf, &offset, &section_hdr)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Checks whether a dumped module is a PE file with the given optional header magic
 * \param buf The module
 * \param magic PE_IMAGE_FILE_TYPE_PE32 or PE_IMAGE_FILE_TYPE_PE32PLUS
 * \return true when the module has the MZ and PE signatures and the magic
 */
static bool mdmp_check_pe_buf(RZ_NONNULL RzBuffer *buf, ut16 magic) {
	ut64 length = rz_buf_size(buf);
	ut8 mz[PE_SIGNATURE_SIZE] = { 0 };
	ut64 offset = 0;
	if (!rz_buf_read_offset(buf, &offset, mz, sizeof(mz)) || memcmp(mz, PE_DOS_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return false;
	}
	ut32 e_lfanew = 0;
	offset = PE_DOS_HEADER_LFANEW_OFFSET;
	const ut64 magic_end = PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER + sizeof(ut16);
	if (!rz_buf_read_le32_offset(buf, &offset, &e_lfanew) || (ut64)e_lfanew + magic_end > length) {
		return false;
	}
	ut8 signature[PE_SIGNATURE_SIZE] = { 0 };
	offset = e_lfanew;
	if (!rz_buf_read_offset(buf, &offset, signature, sizeof(signature)) || memcmp(signature, PE_NT_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return false;
	}
	ut16 optional_magic = 0;
	offset = (ut64)e_lfanew + PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER;
	return rz_buf_read_le16_offset(buf, &offset, &optional_magic) && optional_magic == magic;
}

/**
 * \brief Copies the image of a module from the memory of the dump
 * \param buf The buffer of the dump
 * \param paddr The offset of the image in the dump
 * \param size The size of the image
 * \return The image, which can end before size at the end of the dump, or NULL
 */
static RZ_OWN RzBuffer *mdmp_read_module_image(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 paddr, ut32 size) {
	ut64 buf_size = rz_buf_size(buf);
	if (paddr >= buf_size) {
		return NULL;
	}
	size_t length = RZ_MIN((ut64)size, buf_size - paddr);
	ut8 *bytes = malloc(RZ_MAX(length, 1));
	if (!bytes) {
		return NULL;
	}
	ut64 offset = paddr;
	RzBuffer *image = rz_buf_read_offset(buf, &offset, bytes, length) ? rz_buf_new_with_bytes(bytes, length) : NULL;
	free(bytes);
	return image;
}

/**
 * \brief Returns whether a list of PE modules has one loaded at a virtual address
 */
static bool mdmp_has_pe32_bin(RZ_NONNULL RzList /*<struct Pe32_mdmp_pe_bin *>*/ *bins, ut64 vaddr) {
	RzListIter *it;
	struct Pe32_mdmp_pe_bin *bin;
	rz_list_foreach (bins, it, bin) {
		if (bin->vaddr == vaddr) {
			return true;
		}
	}
	return false;
}

static bool mdmp_has_pe64_bin(RZ_NONNULL RzList /*<struct Pe64_mdmp_pe_bin *>*/ *bins, ut64 vaddr) {
	RzListIter *it;
	struct Pe64_mdmp_pe_bin *bin;
	rz_list_foreach (bins, it, bin) {
		if (bin->vaddr == vaddr) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Decodes the PE images of the modules whose memory is in the dump
 * \param obj The minidump, with its modules and its memory ranges
 * \param buf The buffer of the dump
 *
 * A module can be listed more than once: only the first one is decoded.
 */
static void mdmp_init_pe_bins(RZ_NONNULL MiniDmpObj *obj, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	MiniDmpModule *module;
	RzListIter *it;
	rz_list_foreach (obj->streams.modules, it, module) {
		ut64 paddr = mdmp_get_paddr(obj, module->base_of_image);
		if (!paddr) {
			continue;
		}
		RzBuffer *image = mdmp_read_module_image(buf, paddr, module->size_of_image);
		if (!image) {
			continue;
		}
		if (mdmp_check_pe_buf(image, PE_IMAGE_FILE_TYPE_PE32) && !mdmp_has_pe32_bin(obj->pe32_bins, module->base_of_image)) {
			struct Pe32_mdmp_pe_bin *pe32_bin = RZ_NEW0(struct Pe32_mdmp_pe_bin);
			if (pe32_bin) {
				mdmp_patch_pe_headers(image);
				pe32_bin->vaddr = module->base_of_image;
				pe32_bin->paddr = paddr;
				pe32_bin->bin = Pe32_bin_pe_new_buf(image, false);
				if (!pe32_bin->bin || !rz_list_append(obj->pe32_bins, pe32_bin)) {
					mdmp_pe32_bin_free(pe32_bin);
				}
			}
		} else if (mdmp_check_pe_buf(image, PE_IMAGE_FILE_TYPE_PE32PLUS) && !mdmp_has_pe64_bin(obj->pe64_bins, module->base_of_image)) {
			struct Pe64_mdmp_pe_bin *pe64_bin = RZ_NEW0(struct Pe64_mdmp_pe_bin);
			if (pe64_bin) {
				mdmp_patch_pe_headers(image);
				pe64_bin->vaddr = module->base_of_image;
				pe64_bin->paddr = paddr;
				pe64_bin->bin = Pe64_bin_pe_new_buf(image, false);
				if (!pe64_bin->bin || !rz_list_append(obj->pe64_bins, pe64_bin)) {
					mdmp_pe64_bin_free(pe64_bin);
				}
			}
		}
		rz_buf_free(image);
	}
}

/**
 * \brief Decodes a minidump
 * \param buf The buffer of the dump: it is only read while decoding, and not kept
 * \return The minidump, or NULL when the buffer is not a valid minidump
 */
RZ_IPI RZ_OWN MiniDmpObj *mdmp_new_buf(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	MiniDmpObj *obj = RZ_NEW0(MiniDmpObj);
	if (!obj) {
		return NULL;
	}
	obj->kv = sdb_new0();
	obj->size = rz_buf_size(buf);
	if (!obj->kv ||
		!(obj->streams.ex_threads = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.memories = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.memories64.memories = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.memory_infos = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.modules = rz_list_newf((RzListFree)mdmp_module_free)) ||
		!(obj->streams.operations = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.thread_infos = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.token_infos = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.threads = rz_list_newf((RzListFree)free)) ||
		!(obj->streams.unloaded_modules = rz_list_newf((RzListFree)free)) ||
		!(obj->pe32_bins = rz_list_newf((RzListFree)mdmp_pe32_bin_free)) ||
		!(obj->pe64_bins = rz_list_newf((RzListFree)mdmp_pe64_bin_free))) {
		mdmp_free(obj);
		return NULL;
	}
	mdmp_obj_sdb_init(obj);
	if (!mdmp_init_hdr(obj, buf)) {
		RZ_LOG_ERROR("mdmp: invalid header\n");
		mdmp_free(obj);
		return NULL;
	}
	if (!mdmp_init_directory(obj, buf)) {
		RZ_LOG_ERROR("mdmp: invalid stream directory\n");
		mdmp_free(obj);
		return NULL;
	}
	mdmp_init_pe_bins(obj, buf);
	return obj;
}
