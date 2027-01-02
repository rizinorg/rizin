// SPDX-FileCopyrightText: 2008 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include <rz_vector.h>

#include "pe_specs.h"
#include "../dotnet/dotnet.h"

#ifndef PE_H
#define PE_H

#define RZ_BIN_PE_SCN_IS_SHAREABLE(x)  x &PE_IMAGE_SCN_MEM_SHARED
#define RZ_BIN_PE_SCN_IS_EXECUTABLE(x) x &PE_IMAGE_SCN_MEM_EXECUTE
#define RZ_BIN_PE_SCN_IS_READABLE(x)   x &PE_IMAGE_SCN_MEM_READ
#define RZ_BIN_PE_SCN_IS_WRITABLE(x)   x &PE_IMAGE_SCN_MEM_WRITE

// SECTION FLAGS FOR EXE/PE/DLL START
#define IMAGE_SCN_TYPE_REG               0x00000000 // Reserved
#define IMAGE_SCN_TYPE_D_SECT            0x00000001 // Reserved
#define IMAGE_SCN_TYPE_NO_LOAD           0x00000002 // Reserved
#define IMAGE_SCN_TYPE_GROUP             0x00000004 // Reserved
#define IMAGE_SCN_TYPE_NO_PAD            0x00000008 // The section should not be padded to the next boundary. This flag is obsolete and is replaced by #define IMAGE_SCN_ALIGN_1BYTES. This is valid only for object files.
#define IMAGE_SCN_TYPE_COPY              0x00000010 // Reserved
#define IMAGE_SCN_CNT_CODE               0x00000020 // The section contains executable code.
#define IMAGE_SCN_CNT_INITIALIZED_DATA   0x00000040 // The section contains initialized data.
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080 // The section contains uninitialized data.
#define IMAGE_SCN_LNK_OTHER              0x00000100 // Reserved for future use.
#define IMAGE_SCN_LNK_INFO               0x00000200 // The section contains comments or other information. The .drectve section has this type. This is valid for object files only.
#define IMAGE_SCN_TYPE_OVER              0x00000400 // Reserved
#define IMAGE_SCN_LNK_REMOVE             0x00000800 // The section will not become part of the image. This is valid only for object files.
#define IMAGE_SCN_LNK_COMDAT             0x00001000 // The section contains COMDAT data. For more information, see COMDAT Sections (Object Only). This is valid only for object files.
#define IMAGE_SCN_NO_DEFER_SPEC_EXC      0x00004000 // Reset speculative exceptions handling bits in the TLB entries for this section.
#define IMAGE_SCN_MEM_PROTECTED          0x00004000
#define IMAGE_SCN_GPREL                  0x00008000 // The section contains data referenced through the global pointer (GP).
#define IMAGE_SCN_MEM_FARDATA            0x00008000
#define IMAGE_SCN_MEM_SYSHEAP            0x00010000
#define IMAGE_SCN_MEM_PURGEABLE          0x00020000 // Reserved for future use.
#define IMAGE_SCN_MEM_16BIT              0x00020000 // Reserved for future use.
#define IMAGE_SCN_MEM_LOCKED             0x00040000 // Reserved for future use.
#define IMAGE_SCN_MEM_PRELOAD            0x00080000 // Reserved for future use.
#define IMAGE_SCN_ALIGN_1BYTES           0x00100000 // Align data on a 1-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_2BYTES           0x00200000 // Align data on a 2-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_4BYTES           0x00300000 // Align data on a 4-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_8BYTES           0x00400000 // Align data on an 8-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_16BYTES          0x00500000 // Align data on a 16-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_32BYTES          0x00600000 // Align data on a 32-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_64BYTES          0x00700000 // Align data on a 64-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_128BYTES         0x00800000 // Align data on a 128-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_256BYTES         0x00900000 // Align data on a 256-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_512BYTES         0x00A00000 // Align data on a 512-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_1024BYTES        0x00B00000 // Align data on a 1024-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_2048BYTES        0x00C00000 // Align data on a 2048-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_4096BYTES        0x00D00000 // Align data on a 4096-byte boundary. Valid only for object files.
#define IMAGE_SCN_ALIGN_8192BYTES        0x00E00000 // Align data on an 8192-byte boundary. Valid only for object files.
#define IMAGE_SCN_LNK_NRELOC_OVFL        0x01000000 // The section contains extended relocations.
#define IMAGE_SCN_MEM_DISCARDABLE        0x02000000 // The section can be discarded as needed.
#define IMAGE_SCN_MEM_NOT_CACHED         0x04000000 // The section cannot be cached.
#define IMAGE_SCN_MEM_NOT_PAGED          0x08000000 // The section is not pageable.
#define IMAGE_SCN_MEM_SHARED             0x10000000 // Section is shareable.
#define IMAGE_SCN_MEM_EXECUTE            0x20000000 // Section is executable.
#define IMAGE_SCN_MEM_READ               0x40000000 // Section is readable.
#define IMAGE_SCN_MEM_WRITE              0x80000000 // Section is writable.

#define PE_SCN_ALIGN_MASK 0x00F00000

// For the following relocation structs,
// See: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-reloc-section-image-only
typedef struct pe_reloc_block_t {
	ut32 page_rva; ///< RVA of the block
	ut32 block_size; ///< Size of the block
} PeRelocBlock;

// encoding is 12 bits for type and 4 bits for offset.
#define PE_RELOC_ENT_TYPE(val)   ((val) >> 12)
#define PE_RELOC_ENT_OFFSET(val) ((val) & 0xfff)

typedef struct pe_reloc_ent_t {
	ut16 raw_val; ///< Type + Offset of the relocation entry
	ut32 page_rva; ///< RVA of the block to which the relocation entry belongs
} PeRelocEnt;

struct pe_addr_t {
	ut64 vaddr;
	ut64 paddr;
	ut64 haddr;
};

struct pe_section_t {
	ut8 name[PE_IMAGE_SIZEOF_SHORT_NAME * 3];
	ut64 size;
	ut64 vsize;
	ut64 vaddr;
	ut64 paddr;
	ut64 flags;
	ut64 perm;
	int last;
};

struct pe_import_t {
	ut8 name[PE_NAME_LENGTH + 1];
	ut8 libname[PE_NAME_LENGTH + 1];
	ut64 vaddr;
	ut64 paddr;
	ut64 hint;
	ut64 ordinal;
	int last;
};

struct pe_export_t {
	ut8 name[PE_NAME_LENGTH + 1];
	ut8 libname[PE_NAME_LENGTH + 1];
	ut8 forwarder[PE_NAME_LENGTH + 1];
	ut64 vaddr;
	ut64 paddr;
	ut64 ordinal;
	int last;
};

struct pe_string_t {
	char string[PE_STRING_LENGTH];
	ut64 vaddr;
	ut64 paddr;
	ut64 size;
	char type;
	int last;
};

typedef struct _PE_RESOURCE {
	char *timestr;
	char *type;
	char *language;
	char *name;
	Pe_image_resource_data_entry *data;
} PeResource;

#define GUIDSTR_LEN       41
#define DBG_FILE_NAME_LEN 255

typedef struct SDebugInfo {
	char guidstr[GUIDSTR_LEN];
	char file_name[DBG_FILE_NAME_LEN];
} SDebugInfo;

/**
 * \brief A resource embedded in the CLR resources directory
 */
typedef struct {
	char *name;
	ut64 paddr; ///< offset of the data, after its length
	ut64 vaddr;
	ut32 size;
	bool is_public;
} PeClrResource;

/**
 * \brief A string of the \#US heap of the .NET metadata
 */
typedef struct {
	char *string; ///< in UTF-8
	ut64 paddr;
	ut64 vaddr;
	ut32 size; ///< bytes of the UTF-16LE string
	ut32 length; ///< characters of the UTF-16LE string
} PeClrString;

/**
 * \brief The code of a method of the .NET metadata
 */
typedef struct {
	ut64 vaddr; ///< virtual address of the code, after the method header
	ut64 paddr; ///< physical address of the code, after the method header
	ut32 size; ///< size of the code
	bool valid; ///< false when the method header cannot be read
} PeClrMethod;

/**
 * \brief A scope of the __C_specific_handler of the x64 exception data or a clause of a .NET
 *        method; the addresses are RVAs
 */
typedef struct {
	ut64 source; ///< start of the function
	ut64 from; ///< start of the protected code
	ut64 to; ///< end of the protected code
	ut64 handler; ///< the handler, or the __finally block
	ut64 filter; ///< the filter of the handler, valid when has_filter
	bool has_filter;
} PeException;

/**
 * \brief Copies a name into a name of an import or an export
 * \param dst The name to fill, PE_NAME_LENGTH + 1 bytes
 * \param src The name to copy, which can miss its terminator
 * \param src_size The size of src: the bytes after it are never read
 *
 * The name is truncated after PE_NAME_LENGTH bytes.
 */
static inline void pe_copy_name(RZ_NONNULL RZ_OUT ut8 *dst, RZ_NONNULL const char *src, size_t src_size) {
	size_t length = rz_str_nlen(src, RZ_MIN(src_size, PE_NAME_LENGTH));
	memcpy(dst, src, length);
	dst[length] = '\0';
}

/**
 * \brief An embedded payload detected in a PE resource or overlay
 */
typedef struct {
	char *source; ///< Origin: "resource:<type>/<name>", "clr_resource:<name>", "overlay", or "overlay:post_cert"
	const char *format; ///< Detected format tag ("pe32", "pe64", "elf", "macho", "zip", ...)
	ut64 offset; ///< File offset (paddr) of the detected payload
	ut64 size; ///< Payload size in bytes within its enclosing region
	double entropy; ///< Shannon entropy of the payload [0.0, 8.0]
} PeEmbeddedPayload;

// pe_payloads.c
RZ_IPI void pe_embedded_payload_fini(void *e, void *user);
RZ_IPI void pe_scan_embedded_payloads(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 size,
	RZ_NONNULL const char *source, RZ_NONNULL RzVector /*<PeEmbeddedPayload>*/ *out);
RZ_IPI RZ_OWN RzStructuredData *pe_payloads_to_structure(RZ_NULLABLE const RzVector /*<PeEmbeddedPayload>*/ *payloads);

// pe_create.c
RZ_IPI RZ_OWN RzBuffer *pe32_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);
RZ_IPI RZ_OWN RzBuffer *pe64_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);

#endif

#define PeObj struct PE_(obj_t)
struct PE_(obj_t) {
	// these pointers contain a copy of the headers and sections!
	PE_(image_dos_header) * dos_header;
	PE_(image_nt_headers) * nt_headers;
	PE_(image_optional_header) * optional_header; // not free this just pointer into nt_headers
	PE_(image_data_directory) * data_directory; // not free this just pointer into nt_headers
	PE_(image_section_header) * section_header;
	PE_(image_export_directory) * export_directory;
	PE_(image_tls_directory) * tls_directory;
	Pe_image_resource_directory *resource_directory;
	Pe_image_security_directory *security_directory;

	RzBinDotnetObj *clr; ///< .NET metadata, NULL when the file has none

	/* store the section information for future use */
	struct pe_section_t *sections;

	// these values define the real offset into the untouched binary
	ut64 rich_header_offset;
	ut64 nt_header_offset;
	ut64 section_header_offset;
	ut64 import_directory_offset;
	ut64 export_directory_offset;
	ut64 resource_directory_offset;
	ut64 delay_import_directory_offset;

	ut64 import_directory_size; ///< bytes of the import descriptors, up to the end of the file
	ut64 size;
	int num_sections;
	bool verbose;
	bool big_endian;
	RzList /*<Pe_image_rich_entry *>*/ *rich_entries;
	RzList /*<PeResource *>*/ *resources;
	RzVector /*<PeRelocEnt>*/ *relocs;
	const char *file;
	Sdb *kv;
	RzCMS *cms;
	RzSpcIndirectDataContent *spcinfo;
	char *authentihash;
	bool is_authhash_valid;
	bool is_signed;
	RzHash *hash;

	// decoded at load by PE_(bin_pe_new_buf)
	struct pe_addr_t *entrypoint; ///< NULL when the file has none
	struct pe_addr_t *main_addr; ///< NULL when main was not found
	struct pe_import_t *imports; ///< ended by an entry whose last is set, NULL when none
	struct pe_export_t *exports; ///< ended by an entry whose last is set, NULL when none
	RzPVector /*<char *>*/ *libs; ///< names of the imported libraries, in lowercase
	SDebugInfo *debug_info; ///< CodeView information, NULL when none
	ut32 actual_checksum; ///< checksum computed from the file
	bool has_canary; ///< the load config has a security cookie
	RzVector /*<PeClrResource>*/ *clr_resources;
	RzVector /*<PeClrString>*/ *clr_strings;
	RzVector /*<PeClrMethod>*/ *clr_methods; ///< indexed by MethodDef RID - 1
	RzVector /*<PeException>*/ *clr_exceptions; ///< exception handlers of the .NET methods
	struct pe_addr_t *clr_entrypoint; ///< NULL when there is no managed one
	RzVector /*<PeException>*/ *exceptions; ///< x64 exception data, only for PE32+
	ut64 go_pclntab_paddr; ///< 0 when the file has no Go pclntab
	ut64 go_pclntab_vaddr;
	ut32 go_pclntab_size;
	ut64 overlay_offset; ///< File offset of the PE overlay, 0 when none
	ut64 overlay_size; ///< Size of the PE overlay in bytes, 0 when none
	RzVector /*<PeEmbeddedPayload>*/ *payloads; ///< Embedded payloads detected in resources and overlay
};

#define COFF_SYMBOL_SIZE 18

// pe_clr.c
RZ_IPI bool PE_(bin_pe_init_clr)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI void PE_(bin_pe_init_clr_data)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_OWN RzList /*<RzBinSymbol *>*/ *PE_(bin_pe_get_clr_symbols)(RZ_NONNULL const PeObj *bin);
RZ_BORROW const RzVector /*<PeClrResource>*/ *PE_(bin_pe_get_clr_resources)(RZ_NONNULL const PeObj *bin);
RZ_BORROW const RzVector /*<PeClrString>*/ *PE_(bin_pe_get_clr_user_strings)(RZ_NONNULL const PeObj *bin);
RZ_OWN RzPVector /*<RzBinClass *>*/ *PE_(bin_pe_get_clr_classes)(RZ_NONNULL const PeObj *bin);
void PE_(bin_pe_get_clr_imports)(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzPVector /*<RzBinImport *>*/ *out);
void PE_(bin_pe_get_clr_libs)(RZ_NONNULL const PeObj *bin, RZ_NONNULL RzPVector /*<char *>*/ *out);
ut64 PE_(bin_pe_get_clr_methoddef_offset)(RZ_NONNULL const PeObj *bin, ut32 method_rid);
ut64 PE_(bin_pe_get_clr_us_offset)(RZ_NONNULL const PeObj *bin, ut32 us_offset);
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_clr_entrypoint)(RZ_NONNULL const PeObj *bin);

// pe_debug.c
RZ_IPI void PE_(bin_pe_init_debug_data)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const SDebugInfo *PE_(bin_pe_get_debug_data)(RZ_NONNULL const PeObj *bin);

// pe_exports.c
RZ_IPI bool PE_(bin_pe_init_exports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI void PE_(bin_pe_parse_exports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const struct pe_export_t *PE_(bin_pe_get_exports)(RZ_NONNULL const PeObj *bin);

// pe_hdr.c
RZ_IPI bool PE_(bin_pe_init_hdr)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe_imports.c
RZ_IPI bool PE_(bin_pe_init_imports)(RZ_NONNULL PeObj *bin);
RZ_IPI bool PE_(read_image_import_directory)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_import_directory) * import_dir);
RZ_IPI bool PE_(read_image_delay_import_directory)(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_delay_import_directory) * directory);
RZ_IPI void PE_(bin_pe_parse_imports)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const struct pe_import_t *PE_(bin_pe_get_imports)(RZ_NONNULL const PeObj *bin);

// pe_relocs.c
RZ_IPI bool PE_(bin_pe_init_relocs)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
bool PE_(bin_pe_has_base_relocs)(RZ_NONNULL const PeObj *bin);

// pe_info.c
char *PE_(bin_pe_get_arch)(const PeObj *bin);
char *PE_(bin_pe_get_cc)(const PeObj *bin);
char *PE_(bin_pe_get_compiler)(const PeObj *bin);
char *PE_(bin_pe_get_machine)(const PeObj *bin);
char *PE_(bin_pe_get_cpu)(const PeObj *bin);
char *PE_(bin_pe_get_os)(const PeObj *bin);
char *PE_(bin_pe_get_class)(const PeObj *bin);
ut32 PE_(bin_pe_get_bits)(const PeObj *bin);
char *PE_(bin_pe_get_subsystem)(const PeObj *bin);
bool PE_(bin_pe_is_dll)(const PeObj *bin);
bool PE_(bin_pe_is_pie)(RZ_NONNULL const PeObj *bin);
bool PE_(bin_pe_is_big_endian)(const PeObj *bin);
bool PE_(bin_pe_is_stripped_relocs)(const PeObj *bin);
bool PE_(bin_pe_is_stripped_line_nums)(const PeObj *bin);
bool PE_(bin_pe_is_stripped_local_syms)(const PeObj *bin);
bool PE_(bin_pe_is_stripped_debug)(const PeObj *bin);
ut32 PE_(bin_pe_get_claimed_checksum)(const PeObj *bin);
RZ_IPI void PE_(bin_pe_init_actual_checksum)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
ut32 PE_(bin_pe_get_actual_checksum)(RZ_NONNULL const PeObj *bin);
RZ_IPI void PE_(bin_pe_init_canary)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
bool PE_(bin_pe_has_canary)(RZ_NONNULL const PeObj *bin);
RZ_IPI void PE_(bin_pe_init_entrypoint)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_entrypoint)(RZ_NONNULL const PeObj *bin);
RZ_BORROW const struct pe_addr_t *PE_(bin_pe_get_main_vaddr)(RZ_NONNULL const PeObj *bin);
ut32 PE_(bin_pe_get_image_size)(const PeObj *bin);
RZ_IPI void PE_(bin_pe_init_libs)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const RzPVector /*<char *>*/ *PE_(bin_pe_get_libs)(RZ_NONNULL const PeObj *bin);
ut64 PE_(bin_pe_get_image_base)(const PeObj *bin);
RZ_IPI void PE_(bin_pe_init_go_pclntab)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe_overlay.c
ut64 PE_(bin_pe_get_overlay)(const PeObj *bin, ut64 *size);
RZ_IPI void PE_(bin_pe_init_overlay)(RZ_NONNULL PeObj *bin);
RZ_IPI void PE_(bin_pe_init_payloads)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe_rsrc.c
RZ_IPI void PE_(bin_pe_parse_resource)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI void PE_(bin_pe_init_rich_info)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI bool PE_(bin_pe_init_resource)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe_section.c
RZ_IPI bool PE_(bin_pe_init_sections)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN struct pe_section_t *PE_(bin_pe_parse_sections)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_IPI void PE_(bin_pe_check_sections)(RZ_NONNULL PeObj *bin);
RzList /*<char *>*/ *PE_(section_flag_to_rzlist)(ut64 flag);

// pe_security.c
RZ_IPI bool PE_(bin_pe_init_security)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
RZ_BORROW const char *PE_(bin_pe_get_authentihash)(RZ_NONNULL const PeObj *bin);
RZ_IPI RZ_OWN char *PE_(bin_pe_compute_authentihash)(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);
bool PE_(bin_pe_is_authhash_valid)(const PeObj *bin);
void PE_(free_security_directory)(Pe_image_security_directory *security_directory);

// pe_tls.c
RZ_IPI bool PE_(bin_pe_init_tls)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe64_exceptions.c
RZ_IPI void PE_(bin_pe_init_exceptions)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf);

// pe.c
PE_DWord PE_(bin_pe_rva_to_paddr)(RZ_NONNULL const PeObj *bin, PE_DWord rva);
PE_DWord PE_(bin_pe_rva_to_va)(RZ_NONNULL const PeObj *bin, PE_DWord rva);
PE_DWord PE_(bin_pe_va_to_rva)(RZ_NONNULL const PeObj *bin, PE_DWord va);
void PE_(bin_pe_free)(RZ_NULLABLE RZ_OWN PeObj *bin);
RZ_OWN PeObj *PE_(bin_pe_new_buf)(RZ_BORROW RZ_NONNULL RzBuffer *buf, bool verbose);
