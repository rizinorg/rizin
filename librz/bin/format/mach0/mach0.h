// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_types.h>
#include "mach0_specs.h"

#ifndef _INCLUDE_RZ_BIN_MACH0_H_
#define _INCLUDE_RZ_BIN_MACH0_H_

#define RZ_BIN_MACH0_STRING_LENGTH 256

#define CSMAGIC_CODEDIRECTORY      0xfade0c02
#define CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0
#define CSMAGIC_DETACHED_SIGNATURE 0xfade0cc1 /* multi-arch collection of embedded signatures */
#define CSMAGIC_ENTITLEMENTS       0xfade7171
#define CSMAGIC_REQUIREMENT        0xfade0c00 /* single Requirement blob */
#define CSMAGIC_REQUIREMENTS       0xfade0c01 /* Requirements vector (internal requirements) */
#define CSMAGIC_BLOBWRAPPER        0xfade0b01 /* CMS signature, among other things */

#define CS_PAGE_SIZE 4096

#define CS_HASHTYPE_SHA1             1
#define CS_HASHTYPE_SHA256           2
#define CS_HASHTYPE_SHA256_TRUNCATED 3

#define CS_HASH_SIZE_SHA1             20
#define CS_HASH_SIZE_SHA256           32
#define CS_HASH_SIZE_SHA256_TRUNCATED 20

#define CSSLOT_CODEDIRECTORY    0
#define CSSLOT_INFOSLOT         1
#define CSSLOT_REQUIREMENTS     2
#define CSSLOT_RESOURCEDIR      3
#define CSSLOT_APPLICATION      4
#define CSSLOT_ENTITLEMENTS     5
#define CSSLOT_DER_ENTITLEMENTS 7
#define CSSLOT_CMS_SIGNATURE    0x10000

#define CSSLOT_ALTERNATE_CODEDIRECTORIES   0x1000
#define CSSLOT_ALTERNATE_CODEDIRECTORY_MAX 5

#define CS_SUPPORTSSCATTER 0x20100 ///< first code directory version having scatterOffset
#define CS_SUPPORTSTEAMID  0x20200 ///< first code directory version having teamIDOffset

/**
 * The identifier is read from the designated requirement, assuming it is the only one in the
 * requirements blob and that it starts with `identifier "<ident>"`:
 * requirements header (12) + index (8) + requirement header (12) + opAnd (4) + opIdent (4) + length (4)
 */
#define CS_REQUIREMENTS_FIRST_LENGTH_OFFSET 24 ///< offset of the length of the first requirement within the requirements blob
#define CS_REQUIREMENTS_IDENT_OFFSET        44 ///< offset of the identifier string within the requirements blob
#define CS_REQUIREMENT_MAX_LENGTH           256 ///< maximum accepted length of the requirement holding the identifier
#define CS_REQUIREMENT_IDENT_MAX_LENGTH     227 ///< maximum length of the identifier string (256 - 28 - 1)

/*
 * Terminology used by the Mach-O code (keep the three distinct):
 *
 * - virtual address (vaddr): address in the memory image of the binary, as mapped by the segments (vmaddr).
 * - physical address (paddr): offset in the buffer the object is parsed from, i.e. the one given to
 *   MACH0_(new_buf)() and bound by obj_t::size. It is not related to the physical addresses of an MMU.
 *   When that buffer is only a part of the opened file (e.g. a slice of a fat binary or a dyld sub-cache),
 *   the RzBin plugins add the offset of the part (e.g. boffset) to get the physical address in the opened file.
 * - file offset: an offset as stored in the Mach-O structures (e.g. fileoff, dataoff, symoff, stroff).
 *   It is relative to the beginning of the file containing the Mach-O, not to its header (see opts_t::header_at),
 *   and it is converted into a physical address by adding opts_t::symbols_off to the offsets of the
 *   symbols and the exports (0 except for the images of a dyld sub-cache).
 *
 * Other offsets (e.g. within a load command or a blob) are always explicitly relative to something.
 */

struct section_t {
	ut64 offset; ///< file offset of the section data, as stored in the section header (or the segment for core files)
	ut64 addr; ///< virtual address of the section
	ut64 size; ///< size of the section data in the file (0 for S_ZEROFILL sections)
	ut64 vsize; ///< size of the section in memory
	ut32 align;
	ut32 flags;
	int perm;
	char name[RZ_BIN_MACH0_STRING_LENGTH];
	int last;
};

struct symbol_t {
	ut64 offset; ///< physical address of the symbol
	ut64 addr; ///< virtual address of the symbol
	ut64 size;
	int bits;
	int type;
	bool is_imported;
	char *name;
	bool last;
};

struct reloc_t {
	ut64 offset; ///< physical address of the location to relocate
	ut64 addr; ///< virtual address of the location to relocate
	st64 addend;
	ut8 type;
	int ord;
	int last;
	char name[256];
	bool external : 1,
		pc_relative : 1,
		chained : 1;
	ut8 size;
	ut64 target; ///< virtual address the relocation points to (within the reloc targets map), set when patching
};

struct addr_t {
	ut64 offset; ///< physical address
	ut64 addr; ///< virtual address
	ut64 haddr; ///< physical address of the header field defining it (e.g. LC_MAIN entryoff or the thread pc)
	int last;
};

struct lib_t {
	char name[RZ_BIN_MACH0_STRING_LENGTH];
	int last;
};

struct blob_index_t {
	ut32 type;
	ut32 offset; ///< offset of the blob from the beginning of the super blob
};

struct blob_t {
	ut32 magic;
	ut32 length;
};

struct super_blob_t {
	struct blob_t blob;
	ut32 count;
	struct blob_index_t index[];
};

struct MACH0_(opts_t) {
	ut64 header_at; ///< physical address of the Mach-O header (not 0 for the images of a dyld cache or a kernelcache)
	ut64 symbols_off; ///< added to the file offsets of the symbols and the exports to get their physical addresses (dyld sub-caches)
	bool patch_relocs;
};

/**
 * Info parsed from struct dyld_chained_fixups_header and descendants, or synthesized from BIND_OPCODE_THREADED
 */
struct mach0_chained_fixups_t {
	struct rz_dyld_chained_starts_in_segment **starts;
	ut32 starts_count;
	enum dyld_chained_import_format imports_format;
	RzVector /*<void>*/ imports; // contained type is dynamically specified by imports_format above
	ut64 symbols_base_paddr; ///< physical address of the strings referenced by name_offset in dyld_chained_import* structs, or UT64_MAX if unsupported
	char *symbols; ///< copy of the strings referenced by name_offset in dyld_chained_import* structs
	ut64 symbols_size; ///< size of symbols
	RzVector /*<struct mach0_chained_fixup_t>*/ fixups; ///< all the chained pointers, resolved at parse time
};

/**
 * Generic, but not size-optimized container for info contained in any dyld_chained_import* struct
 */
struct MACH0_(chained_import_t) {
	st32 lib_ordinal;
	bool weak_import;
	ut32 name_offset;
	const char *name; ///< if non-null, this is the name, otherwise name_offset should be used
	st64 addend;
};

/**
 * Info about a single chained fixup
 */
struct mach0_chained_fixup_t {
	ut64 paddr; ///< physical address of the chained pointer
	ut32 size; ///< bytes
	ut64 result; ///< value to write
	bool is_bind;
	ut64 addend;
	ut32 bind_ordinal; ///< if is_bind, the ordinal of the chained import
};

/**
 * \brief Layout of the code directory blob of a code signature
 */
typedef struct {
	ut32 magic; ///< magic number (CSMAGIC_CODEDIRECTORY)
	ut32 length; ///< total length of CodeDirectory blob
	ut32 version; ///< compatibility version
	ut32 flags; ///< setup and mode flags
	ut32 hashOffset; ///< offset of hash slot element at index zero
	ut32 identOffset; ///< offset of identifier string
	ut32 nSpecialSlots; ///< number of special hash slots
	ut32 nCodeSlots; ///< number of ordinary (code) hash slots
	ut32 codeLimit; ///< limit to main image signature range
	ut8 hashSize; ///< size of each hash in bytes
	ut8 hashType; ///< type of hash (cdHashType* constants)
	ut8 platform; ///< unused (must be zero)
	ut8 pageSize; ///< log2(page size in bytes); 0 => infinite
	ut32 spare2; ///< unused (must be zero)
	// the fields below are available only on newer versions
	ut32 scatterOffset;
	ut32 teamIDOffset;
} CSCodeDirectory;

/**
 * \brief Code directory blob of a code signature, as parsed from the binary
 */
struct mach0_code_directory_t {
	ut32 slot; ///< CSSLOT_CODEDIRECTORY or one of the alternate code directories slots
	ut64 offset; ///< physical address of the code directory blob
	CSCodeDirectory cd;
	char *identity; ///< identifier string, NULL if missing
	char *team_id; ///< team identifier, NULL if missing
	const char *hash_algo; ///< hash algorithm of the code directory, NULL if unknown
	ut8 *cdhash; ///< hash of the whole code directory, NULL if not computed
	RzHashSize cdhash_size;
};

/**
 * \brief Entry of the index of the embedded signature super blob
 */
struct mach0_code_signature_blob_t {
	ut32 type; ///< CSSLOT_* value
	ut32 offset; ///< offset of the blob from the beginning of the super blob
	bool has_header; ///< whether the blob header below was read
	ut32 magic;
	ut32 length;
};

/**
 * \brief Code signature (LC_CODE_SIGNATURE) as parsed from the binary
 */
struct mach0_code_signature_t {
	bool present; ///< true when the super blob header was parsed
	ut64 offset; ///< physical address of the super blob (the dataoff file offset of LC_CODE_SIGNATURE)
	ut32 size; ///< size of the signature data (datasize)
	ut32 magic;
	ut32 length;
	ut32 count;
	RzVector /*<struct mach0_code_signature_blob_t>*/ blobs;
	RzVector /*<struct mach0_code_directory_t>*/ code_directories;
	char *requirements_ident; ///< identifier found in the requirements blob, NULL if missing
	RzCMS *cms; ///< CMS signature (CSSLOT_CMS_SIGNATURE), NULL if missing or invalid
};

/**
 * \brief Write to apply on the file to patch a relocation or a chained fixup
 */
struct mach0_patch_t {
	ut64 paddr; ///< physical address where to write
	ut32 size; ///< bytes to write
	ut64 value; ///< value to write, stored in the endianness of the binary by MACH0_(apply_patches)()
};

/**
 * \brief Tool entry of a LC_BUILD_VERSION load command
 */
struct mach0_build_tool_t {
	ut32 tool;
	ut32 version;
	bool has_version; ///< false when the load command is too small to contain the version
};

/**
 * \brief Load command as parsed from the binary.
 *
 * The command specific data is valid only when `has_data` is true
 * and the field of the union to use depends on `cmd`.
 */
struct mach0_load_command_t {
	ut64 offset; ///< physical address of the load command
	ut32 cmd;
	ut32 cmdsize;
	bool is_valid; ///< false when cmdsize is invalid; this is always the last parsed load command
	bool has_data; ///< true when the command specific data below has been parsed
	union {
		struct {
			ut32 platform;
			ut32 minos;
			ut32 sdk;
			ut32 ntools;
			RzVector /*<struct mach0_build_tool_t>*/ *tools;
		} build_version; ///< LC_BUILD_VERSION
		struct entry_point_command entry_point; ///< LC_MAIN
		struct {
			struct dylib dylib; ///< for a dylib_use_command, timestamp holds DYLIB_USE_MARKER
			char *name;
			bool is_use_command; ///< the command is a dylib_use_command (macOS 15+) and use_flags is valid
			ut32 use_flags; ///< DYLIB_USE_* flags
		} dylib; ///< LC_ID_DYLIB, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
		struct {
			struct dylinker_command command;
			char *name;
		} dylinker; ///< LC_LOAD_DYLINKER, LC_ID_DYLINKER, LC_DYLD_ENVIRONMENT
		struct uuid_command uuid; ///< LC_UUID
		struct {
			struct MACH0_(segment_command) command;
			RzVector /*<struct MACH0_(section)>*/ *sections; ///< NULL when cmdsize does not match nsects
		} segment; ///< LC_SEGMENT, LC_SEGMENT_64
		struct {
			struct rpath_command command;
			char *path;
		} rpath; ///< LC_RPATH
		struct encryption_info_command encryption_info; ///< LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64
		struct linkedit_data_command linkedit; ///< all the commands using struct linkedit_data_command
		struct symtab_command symtab; ///< LC_SYMTAB
		struct dysymtab_command dysymtab; ///< LC_DYSYMTAB
		struct dyld_info_command dyld_info; ///< LC_DYLD_INFO, LC_DYLD_INFO_ONLY
		struct version_min_command version_min; ///< LC_VERSION_MIN_*
		struct source_version_command source_version; ///< LC_SOURCE_VERSION
		struct {
			struct thread_command command;
			ut32 flavor;
			ut32 count;
		} thread; ///< LC_THREAD, LC_UNIXTHREAD
		struct symseg_command symseg; ///< LC_SYMSEG
		struct {
			struct fvmlib fvmlib;
			char *name;
		} fvmlib; ///< LC_LOADFVMLIB, LC_IDFVMLIB
		struct {
			struct fvmfile_command command;
			char *name;
		} fvmfile; ///< LC_FVMFILE
		struct {
			ut32 count; ///< number of strings declared by the command (LC_LINKER_OPTION only)
			RzPVector /*<char *>*/ *strings;
		} strings; ///< LC_IDENT, LC_LINKER_OPTION
		struct {
			struct prebound_dylib_command command;
			char *name;
		} prebound_dylib; ///< LC_PREBOUND_DYLIB
		struct routines_command_64 routines; ///< LC_ROUTINES, LC_ROUTINES_64 (the 32 bit fields are zero extended)
		struct {
			ut32 offset; ///< offset of the name within the load command
			char *name;
		} sub; ///< LC_SUB_FRAMEWORK, LC_SUB_UMBRELLA, LC_SUB_CLIENT, LC_SUB_LIBRARY
		struct twolevel_hints_command twolevel_hints; ///< LC_TWOLEVEL_HINTS
		struct prebind_cksum_command prebind_cksum; ///< LC_PREBIND_CKSUM
		struct note_command note; ///< LC_NOTE
		struct {
			struct fileset_entry_command command;
			char *entry_id;
		} fileset_entry; ///< LC_FILESET_ENTRY
		struct {
			struct target_triple_command command;
			char *triple;
		} target_triple; ///< LC_TARGET_TRIPLE
	};
};

/**
 * \brief Entry of the exports trie (LC_DYLD_INFO)
 */
struct mach0_export_t {
	char *name;
	ut64 flags;
	ut64 offset; ///< physical address of the export (or of its resolver), from its offset to the Mach-O header in the trie
};

typedef void (*mach0_import_foreach_cb)(RZ_NONNULL RZ_OWN char *name, int ord, void *user);
typedef void (*mach0_chained_fixup_foreach_cb)(struct mach0_chained_fixup_t *fixup, void *user);

struct MACH0_(obj_t) {
	struct MACH0_(opts_t) options;
	struct MACH0_(mach_header) hdr;
	struct MACH0_(segment_command) * segs;
	char *intrp;
	char *compiler;
	int nsegs;
	struct mach0_chained_fixups_t chained_fixups;
	struct MACH0_(section) * sects;
	int nsects;
	struct MACH0_(nlist) * symtab;
	ut8 *symstr;
	ut8 *func_start; // buffer that hold the data from LC_FUNCTION_STARTS
	int symstrlen;
	int nsymtab;
	ut32 *indirectsyms;
	ut32 nindirectsyms;

	/**
	 * Imports by ordinal from chained imports or undefined symbols, depending on MACH0_(has_chained_fixups)()
	 */
	RzPVector /*<RzBinImport *>*/ imports_by_ord;

	HtPP /*<char *, RzBinImport *>*/ *imports_by_name; ///< other imports created only by name

	struct dysymtab_command dysymtab;
	struct load_command main_cmd;
	struct dyld_info_command *dyld_info;
	struct dylib_table_of_contents *toc;
	ut32 ntoc;
	struct MACH0_(dylib_module) * modtab;
	ut32 nmodtab;
	struct thread_command thread;
	ut8 *signature;
	union {
		struct x86_thread_state32 x86_32;
		struct x86_thread_state64 x86_64;
		struct ppc_thread_state32 ppc_32;
		struct ppc_thread_state64 ppc_64;
		struct arm_thread_state32 arm_32;
		struct arm_thread_state64 arm_64;
		struct sparc_thread_state_regs sparc;
		struct mc680x0_thread_state mc680x0;
		struct hppa_frame_thread_state hppa;
		struct m88k_thread_state_grf m88k;
		struct i860_thread_state_regs i860;
	} thread_state; ///< state of the thread defining the entrypoint
	char (*libs)[RZ_BIN_MACH0_STRING_LENGTH];
	int nlibs;
	ut64 size; ///< size of the buffer containing the binary, i.e. the upper bound of the physical addresses
	ut64 baddr; ///< base virtual address (of the segment at file offset 0)
	ut64 entry; ///< LC_MAIN: offset of main from the base virtual address (entryoff); LC_THREAD/LC_UNIXTHREAD: virtual address of the program counter
	bool big_endian;
	const char *file;
	ut32 platform; ///< MACH0_PLATFORM_*, or an unknown value from the bin, or UT32_MAX if not determined
	Sdb *kv;
	bool has_pac_sections;
	bool is_encrypted;
	bool has_blocks_ext;
	int dbg_info;
	const char *lang;
	int uuidn;
	int func_size;
	void *user; ///< user data passed to va2pa
	/**
	 * \brief Optional conversion of a virtual address into a physical address, used by the ObjC parser instead of the sections
	 *
	 * Called with obj_t::user as \p user. It returns the physical address of the virtual address \p p in the opened file
	 * (e.g. the whole dyld cache, not only the buffer of this object) or 0 if \p p is not mapped; \p offset (optional)
	 * receives the offset of \p p from the beginning of the map containing it and \p left (optional) the number of bytes
	 * of the map from \p p to its end.
	 */
	ut64 (*va2pa)(ut64 p, ut32 *offset, ut32 *left, void *user);
	struct symbol_t *symbols; ///< lazily converted from symtab and exports, use only MACH0_(get_symbols)()
	ut64 main_addr; ///< virtual address of main: 0 when not found, UT64_MAX when not searched yet

	RzVector /*<struct mach0_load_command_t>*/ load_commands; ///< all the load commands as parsed
	RzVector /*<struct mach0_export_t>*/ exports; ///< exports trie entries
	size_t exports_count; ///< number of exports declared by the trie (can be bigger than exports length on malformed tries)
	struct addr_t entrypoint; ///< entrypoint resolved from obj_t::entry, valid when has_entrypoint
	bool has_entrypoint;
	ut64 main_fallback; ///< virtual address of main detected via the x86 heuristic, used when LC_MAIN points to 0

	RzPVector /*<RzBinSection *>*/ *sections_cache;
	RzSkipList /* struct reloc_t * */ *relocs; ///< parsed relocations, NULL on error
	ut64 reloc_targets_map_base; ///< base virtual address where to map the artificial reloc target vfile
	RzPVector /*<struct reloc_t *>*/ *patchable_relocs; ///< weak pointers to relocs in `relocs` which should be patched
	RzVector /*<struct mach0_patch_t>*/ patches; ///< all the writes needed to patch relocs and chained fixups
	bool has_patched_vfile; ///< whether the file needs a patched virtual file (even if empty)
	struct mach0_code_signature_t code_signature; ///< parsed LC_CODE_SIGNATURE
	RzHash *hash;
};

#define MACH0_VFILE_NAME_RELOC_TARGETS "reloc-targets"
#define MACH0_VFILE_NAME_PATCHED       "patched"

RZ_IPI void MACH0_(opts_set_default)(RZ_NONNULL RZ_OUT struct MACH0_(opts_t) * options);
RZ_IPI RZ_OWN struct MACH0_(obj_t) * MACH0_(new_buf)(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_BORROW RZ_NULLABLE struct MACH0_(opts_t) * options);
RZ_IPI void MACH0_(mach0_free)(RZ_OWN RZ_NULLABLE struct MACH0_(obj_t) * mo);
RZ_IPI RZ_OWN RzBuffer *MACH0_(mach0_create)(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);
RZ_IPI RZ_OWN struct section_t *MACH0_(get_sections)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN char *MACH0_(section_type_to_string)(ut64 type);
RZ_IPI RZ_OWN RzList /*<char *>*/ *MACH0_(section_flag_to_rzlist)(ut64 flag);
RZ_IPI RZ_OWN RzPVector /*<RzBinMap *>*/ *MACH0_(get_maps_unpatched)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 boffset);
RZ_IPI RZ_OWN RzPVector /*<RzBinMap *>*/ *MACH0_(get_maps)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 boffset);
RZ_IPI RZ_OWN RzPVector /*<RzBinSection *>*/ *MACH0_(get_segments)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin, ut64 boffset);
RZ_IPI const struct symbol_t *MACH0_(get_symbols)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin);
RZ_IPI void MACH0_(imports_foreach)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL mach0_import_foreach_cb cb, RZ_NULLABLE void *user);
RZ_IPI size_t MACH0_(imports_count)(RZ_NONNULL struct MACH0_(obj_t) * bin);
RZ_IPI RZ_BORROW RzSkipList *MACH0_(get_relocs)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN struct addr_t *MACH0_(get_entrypoint)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN struct lib_t *MACH0_(get_libs)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI ut64 MACH0_(get_baddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN char *MACH0_(get_class)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI int MACH0_(get_bits)(RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI bool MACH0_(is_pie)(RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI bool MACH0_(has_nx)(RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI bool MACH0_(has_ptr_auth)(RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN HtSS *MACH0_(get_security)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI const char *MACH0_(get_intrp)(RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI const char *MACH0_(get_platform)(RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI const char *MACH0_(get_cputype)(RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN char *MACH0_(get_cpusubtype)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN char *MACH0_(get_cpusubtype_from_hdr)(RZ_BORROW RZ_NONNULL const struct MACH0_(mach_header) * hdr);
RZ_IPI RZ_OWN char *MACH0_(get_filetype)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN char *MACH0_(get_filetype_from_hdr)(RZ_BORROW RZ_NONNULL const struct MACH0_(mach_header) * hdr);
RZ_IPI ut64 MACH0_(get_main)(RZ_NONNULL struct MACH0_(obj_t) * bin);
RZ_IPI const char *MACH0_(get_cputype_from_hdr)(RZ_NONNULL const struct MACH0_(mach_header) * hdr);
RZ_IPI int MACH0_(get_bits_from_hdr)(RZ_NONNULL const struct MACH0_(mach_header) * hdr);
RZ_IPI RZ_OWN struct MACH0_(mach_header) * MACH0_(get_hdr)(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NULLABLE RZ_OUT bool *is_big_endian);
RZ_IPI RZ_OWN RzStructuredData *MACH0_(mach_structure)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin);
RZ_IPI RZ_OWN RzPVector /*<RzBinField *>*/ *MACH0_(mach_fields)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 base);
RZ_IPI RZ_OWN char *MACH0_(get_name)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * mo, ut32 stridx, bool filter);
RZ_IPI ut64 MACH0_(paddr_to_vaddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 offset);
RZ_IPI ut64 MACH0_(vaddr_to_paddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 addr);
RZ_IPI bool MACH0_(vaddr_to_paddr_checked)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 addr, RZ_NONNULL RZ_OUT ut64 *paddr);

RZ_IPI bool MACH0_(parse_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf, ut32 offset, ut32 size);
RZ_IPI void MACH0_(reconstruct_chained_fixups_from_threaded)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf);
RZ_IPI void MACH0_(parse_chained_fixups_pointers)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL RzBuffer *buf);
RZ_IPI void MACH0_(parse_relocs)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf);
RZ_IPI void MACH0_(parse_patches)(RZ_NONNULL struct MACH0_(obj_t) * obj);
RZ_IPI bool MACH0_(has_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj);
RZ_IPI bool MACH0_(segment_has_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj, size_t seg_index);
RZ_IPI void MACH0_(patch_chained_fixups)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL RZ_OUT RzBuffer *out_buf);
RZ_IPI void MACH0_(chained_fixups_foreach)(RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_NONNULL mach0_chained_fixup_foreach_cb cb, RZ_NULLABLE void *user);
RZ_IPI size_t MACH0_(chained_imports_count)(RZ_NONNULL struct MACH0_(obj_t) * obj);
RZ_IPI bool MACH0_(get_chained_import)(RZ_NONNULL struct MACH0_(obj_t) * obj, ut32 ordinal, RZ_NONNULL RZ_OUT struct MACH0_(chained_import_t) * dst);
RZ_IPI RZ_OWN char *MACH0_(chained_import_read_symbol_name)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * obj, RZ_BORROW RZ_NONNULL struct MACH0_(chained_import_t) * imp);
RZ_IPI RZ_OWN char *MACH0_(read_chained_symbol)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * obj, ut32 name_offset);

RZ_IPI bool MACH0_(needs_reloc_patching)(RZ_NONNULL const struct MACH0_(obj_t) * obj);
RZ_IPI ut64 MACH0_(reloc_target_size)(RZ_NONNULL const struct MACH0_(obj_t) * obj);
RZ_IPI ut64 MACH0_(reloc_targets_vfile_size)(RZ_NONNULL const struct MACH0_(obj_t) * obj);
RZ_IPI ut64 MACH0_(reloc_targets_map_base)(RZ_NONNULL const struct MACH0_(obj_t) * obj);
RZ_IPI bool MACH0_(needs_patched_vfile)(RZ_NONNULL const struct MACH0_(obj_t) * obj);
RZ_IPI void MACH0_(apply_patches)(RZ_NONNULL const struct MACH0_(obj_t) * obj, RZ_NONNULL RZ_OUT RzBuffer *out_buf);

typedef void (*BindOpcodesThreadedTableSizeCb)(ut64 table_size, void *user);
typedef void (*BindOpcodesBindCb)(ut64 paddr, ut64 vaddr, st64 addend, ut8 rel_type, int lib_ord, int sym_ord, const char *sym_name, void *user);
typedef void (*BindOpcodesThreadedApplyCb)(int seg_idx, ut64 seg_off, void *user);
RZ_IPI void MACH0_(bind_opcodes_foreach)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL RzBuffer *buf,
	RZ_NONNULL BindOpcodesThreadedTableSizeCb threaded_table_size_cb,
	RZ_NULLABLE BindOpcodesBindCb do_bind_cb,
	RZ_NONNULL BindOpcodesThreadedApplyCb threaded_apply_cb,
	RZ_NULLABLE void *user);

#endif
