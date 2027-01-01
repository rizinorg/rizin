// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <rz_types.h>
#include <rz_util.h>
#include "mach0.h"
#include <rz_hash.h>
#include <rz_analysis.h>

#include "mach0_utils.inc"

/**
 * The code signature blobs (super blob, blob indexes, code directory, etc..)
 * are always stored as big endian, regardless of the endianness of the binary.
 */
#define MACH0_CS_BIG_ENDIAN true

// on-disk size of the segment and section structures
#if RZ_BIN_MACH064
#define MACH0_SEGMENT_COMMAND_SIZE 72
#define MACH0_SECTION_SIZE         80
#define MACH0_WORD_SIZE            8
#else
#define MACH0_SEGMENT_COMMAND_SIZE 56
#define MACH0_SECTION_SIZE         68
#define MACH0_WORD_SIZE            4
#endif

// on-disk size of the LC_BUILD_VERSION command (without tools) and of each build tool entry
#define MACH0_BUILD_VERSION_COMMAND_SIZE 24
#define MACH0_BUILD_TOOL_VERSION_SIZE    8

// segment and section names are 16 bytes long and are not NUL terminated when all bytes are used
#define MACH0_NAME_SIZE 16

// limits the number of sections to avoid huge allocations on fuzzed binaries
#define MACH0_MAX_SECTIONS 128
// mask applied to the number of sections when the header declares more than MACH0_MAX_SECTIONS
#define MACH0_SECTIONS_WRAP_MASK 0xf
// symbols are not imported when the dynamic symbol table declares more undefined symbols than this
#define MACH0_MAX_UNDEFINED_SYMBOLS 0xfffff
// a symbol name ends at the NUL terminator or at this byte
#define MACH0_SYMBOL_NAME_END 0xff
// load commands having none of these bits set in cmdsize are treated as the end of the list
#define MACH0_LOAD_COMMAND_SIZE_MASK 0xffffff
// alignment used for the segments of core files, which have no sections
#define MACH0_CORE_SEGMENT_ALIGN 0x1000

// main fallback: number of bytes read at the entrypoint and searched for the first call
#define MACH0_MAIN_FALLBACK_READ_SIZE 128
#define MACH0_MAIN_FALLBACK_SCAN_SIZE 64
#define X86_CALL_REL32_OPCODE         0xe8
#define X86_CALL_REL32_SIZE           5

/**
 * Reads a value which has the size of the word of the binary (4 bytes for mach0, 8 bytes for mach064)
 */
#if RZ_BIN_MACH064
#define mach0_read_word_offset rz_buf_read_ble64_offset
#else
#define mach0_read_word_offset rz_buf_read_ble32_offset
#endif

typedef struct {
	struct symbol_t *symbols;
	int j;
	int symbols_count;
	HtSP *hash;
} SymCtx;

/**
 * \brief Node of the exports trie (LC_DYLD_INFO export_off), stored as RzTrieNode::data
 */
typedef struct {
	char *label; ///< label of the edge leading to this node (NULL for the root)
	ut64 node_offset; ///< offset of the node from the beginning of the exports trie
	size_t depth; ///< number of edges from the root
	bool is_export; ///< the node is terminal and holds the export information below
	bool is_reexport;
	bool has_resolver;
	ut64 flags;
	ut64 offset; ///< physical address of the export: its offset from the Mach-O header in the trie + opts_t::header_at
	ut64 resolver; ///< physical address of the resolver (EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER), computed like offset
} ExportTrieNode;

/**
 * \brief Key used to insert a single child node into the exports RzTrie
 */
typedef struct {
	const char *label;
	ut64 node_offset;
	size_t depth;
} ExportTrieEdge;

/**
 * \brief Context used while visiting the exports RzTrie
 */
typedef struct {
	struct MACH0_(obj_t) * bin;
	RzTrieNode *root;
	RzStrBuf name; ///< name of the visited node, as concatenation of the labels from the root
	RzVector /*<size_t>*/ name_lengths; ///< length of name before appending the label of each visited node
	size_t count;
	bool collect;
} ExportTrieVisitCtx;

static ut64 entry_to_vaddr(const struct MACH0_(obj_t) * bin) {
	switch (bin->main_cmd.cmd) {
	case LC_MAIN:
		return bin->entry + bin->baddr;
	case LC_UNIXTHREAD:
	case LC_THREAD:
		return bin->entry;
	default:
		return 0;
	}
}

/**
 * \brief Converts a virtual address into a physical address by using the segments
 *
 * The physical address is computed from the file offset (fileoff) of the segment mapping \p addr.
 *
 * \param bin Mach-O object
 * \param addr Virtual address to convert
 * \return The physical address or 0 if \p addr does not belong to any segment
 */
RZ_IPI ut64 MACH0_(vaddr_to_paddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 addr) {
	rz_return_val_if_fail(bin, 0);
	ut64 paddr = 0;
	return MACH0_(vaddr_to_paddr_checked)(bin, addr, &paddr) ? paddr : 0;
}

/**
 * \brief Converts a virtual address into a physical address by using the segments
 *
 * Unlike MACH0_(vaddr_to_paddr)(), a virtual address mapped at the physical address 0
 * can be told apart from an unmapped one.
 *
 * \param bin Mach-O object
 * \param addr Virtual address to convert
 * \param paddr Set to the physical address of \p addr when it is mapped
 * \return true if \p addr belongs to a segment
 */
RZ_IPI bool MACH0_(vaddr_to_paddr_checked)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 addr, RZ_NONNULL RZ_OUT ut64 *paddr) {
	rz_return_val_if_fail(bin && paddr, false);
	if (!bin->segs) {
		return false;
	}

	for (size_t i = 0; i < bin->nsegs; i++) {
		const ut64 segment_base = (ut64)bin->segs[i].vmaddr;
		const ut64 segment_size = (ut64)bin->segs[i].vmsize;
		if (addr >= segment_base && addr - segment_base < segment_size) {
			*paddr = bin->segs[i].fileoff + (addr - segment_base);
			return true;
		}
	}
	return false;
}

/**
 * \brief Converts a physical address into a virtual address by using the segments
 *
 * The segment is found by its file offset (fileoff) and file size.
 *
 * \param bin Mach-O object
 * \param offset Physical address to convert
 * \return The virtual address or 0 if \p offset does not belong to any segment
 */
RZ_IPI ut64 MACH0_(paddr_to_vaddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 offset) {
	rz_return_val_if_fail(bin, 0);
	if (!bin->segs) {
		return 0;
	}

	for (size_t i = 0; i < bin->nsegs; i++) {
		ut64 segment_base = (ut64)bin->segs[i].fileoff;
		ut64 segment_size = (ut64)bin->segs[i].filesize;
		if (offset >= segment_base && offset - segment_base < segment_size) {
			return bin->segs[i].vmaddr + (offset - segment_base);
		}
	}
	return 0;
}

static void init_sdb_formats(struct MACH0_(obj_t) * bin) {
	/*
	 * These definitions are used by rz -nn
	 * must be kept in sync with librz/bin/d/macho
	 */
	sdb_set(bin->kv, "mach0_build_platform.cparse",
		"enum mach0_build_platform"
		"{MACOS=1, IOS=2, TVOS=3, WATCHOS=4, BRIDGEOS=5, IOSMAC=6, IOSSIMULATOR=7, TVOSSIMULATOR=8, WATCHOSSIMULATOR=9};");
	sdb_set(bin->kv, "mach0_build_tool.cparse",
		"enum mach0_build_tool"
		"{CLANG=1, SWIFT=2, LD=3};");
	sdb_set(bin->kv, "mach0_load_command_type.cparse",
		"enum mach0_load_command_type"
		"{ LC_SEGMENT=0x00000001ULL, LC_SYMTAB=0x00000002ULL, LC_SYMSEG=0x00000003ULL, LC_THREAD=0x00000004ULL, LC_UNIXTHREAD=0x00000005ULL, LC_LOADFVMLIB=0x00000006ULL, LC_IDFVMLIB=0x00000007ULL, LC_IDENT=0x00000008ULL, LC_FVMFILE=0x00000009ULL, LC_PREPAGE=0x0000000aULL, LC_DYSYMTAB=0x0000000bULL, LC_LOAD_DYLIB=0x0000000cULL, LC_ID_DYLIB=0x0000000dULL, LC_LOAD_DYLINKER=0x0000000eULL, LC_ID_DYLINKER=0x0000000fULL, LC_PREBOUND_DYLIB=0x00000010ULL, LC_ROUTINES=0x00000011ULL, LC_SUB_FRAMEWORK=0x00000012ULL, LC_SUB_UMBRELLA=0x00000013ULL, LC_SUB_CLIENT=0x00000014ULL, LC_SUB_LIBRARY=0x00000015ULL, LC_TWOLEVEL_HINTS=0x00000016ULL, LC_PREBIND_CKSUM=0x00000017ULL, LC_LOAD_WEAK_DYLIB=0x80000018ULL, LC_SEGMENT_64=0x00000019ULL, LC_ROUTINES_64=0x0000001aULL, LC_UUID=0x0000001bULL, LC_RPATH=0x8000001cULL, LC_CODE_SIGNATURE=0x0000001dULL, LC_SEGMENT_SPLIT_INFO=0x0000001eULL, LC_REEXPORT_DYLIB=0x8000001fULL, LC_LAZY_LOAD_DYLIB=0x00000020ULL, LC_ENCRYPTION_INFO=0x00000021ULL, LC_DYLD_INFO=0x00000022ULL, LC_DYLD_INFO_ONLY=0x80000022ULL, LC_LOAD_UPWARD_DYLIB=0x80000023ULL, LC_VERSION_MIN_MACOSX=0x00000024ULL, LC_VERSION_MIN_IPHONEOS=0x00000025ULL, LC_FUNCTION_STARTS=0x00000026ULL, LC_DYLD_ENVIRONMENT=0x00000027ULL, LC_MAIN=0x80000028ULL, LC_DATA_IN_CODE=0x00000029ULL, LC_SOURCE_VERSION=0x0000002aULL, LC_DYLIB_CODE_SIGN_DRS=0x0000002bULL, LC_ENCRYPTION_INFO_64=0x0000002cULL, LC_LINKER_OPTION=0x0000002dULL, LC_LINKER_OPTIMIZATION_HINT=0x0000002eULL, LC_VERSION_MIN_TVOS=0x0000002fULL, LC_VERSION_MIN_WATCHOS=0x00000030ULL, LC_NOTE=0x00000031ULL, LC_BUILD_VERSION=0x00000032ULL, LC_DYLD_EXPORTS_TRIE=0x80000033ULL, LC_DYLD_CHAINED_FIXUPS=0x80000034ULL, LC_FILESET_ENTRY=0x80000035ULL, LC_ATOM_INFO=0x00000036ULL, LC_FUNCTION_VARIANTS=0x00000037ULL, LC_FUNCTION_VARIANT_FIXUPS=0x00000038ULL, LC_TARGET_TRIPLE=0x00000039ULL, LC_LAZY_LOAD_DYLIB_INFO=0x0000003aULL };");
	sdb_set(bin->kv, "mach0_header_filetype.cparse",
		"enum mach0_header_filetype"
		"{MH_OBJECT=1, MH_EXECUTE=2, MH_FVMLIB=3, MH_CORE=4, MH_PRELOAD=5, MH_DYLIB=6, MH_DYLINKER=7, MH_BUNDLE=8, MH_DYLIB_STUB=9, MH_DSYM=10, MH_KEXT_BUNDLE=11};");
	sdb_set(bin->kv, "mach0_header_flags.cparse",
		"enum mach0_header_flags"
		"{MH_NOUNDEFS=1, MH_INCRLINK=2,MH_DYLDLINK=4,MH_BINDATLOAD=8,MH_PREBOUND=0x10, MH_SPLIT_SEGS=0x20,MH_LAZY_INIT=0x40,MH_TWOLEVEL=0x80, MH_FORCE_FLAT=0x100,MH_NOMULTIDEFS=0x200,MH_NOFIXPREBINDING=0x400, MH_PREBINDABLE=0x800, MH_ALLMODSBOUND=0x1000, MH_SUBSECTIONS_VIA_SYMBOLS=0x2000, MH_CANONICAL=0x4000,MH_WEAK_DEFINES=0x8000, MH_BINDS_TO_WEAK=0x10000,MH_ALLOW_STACK_EXECUTION=0x20000, MH_ROOT_SAFE=0x40000,MH_SETUID_SAFE=0x80000, MH_NO_REEXPORTED_DYLIBS=0x100000,MH_PIE=0x200000, MH_DEAD_STRIPPABLE_DYLIB=0x400000, MH_HAS_TLV_DESCRIPTORS=0x800000, MH_NO_HEAP_EXECUTION=0x1000000};");
	sdb_set(bin->kv, "mach0_section_types.cparse",
		"enum mach0_section_types"
		"{S_REGULAR=0, S_ZEROFILL=1, S_CSTRING_LITERALS=2, S_4BYTE_LITERALS=3, S_8BYTE_LITERALS=4, S_LITERAL_POINTERS=5, S_NON_LAZY_SYMBOL_POINTERS=6, S_LAZY_SYMBOL_POINTERS=7, S_SYMBOL_STUBS=8, S_MOD_INIT_FUNC_POINTERS=9, S_MOD_TERM_FUNC_POINTERS=0xa, S_COALESCED=0xb, S_GB_ZEROFILL=0xc, S_INTERPOSING=0xd, S_16BYTE_LITERALS=0xe, S_DTRACE_DOF=0xf, S_LAZY_DYLIB_SYMBOL_POINTERS=0x10, S_THREAD_LOCAL_REGULAR=0x11, S_THREAD_LOCAL_ZEROFILL=0x12, S_THREAD_LOCAL_VARIABLES=0x13, S_THREAD_LOCAL_VARIABLE_POINTERS=0x14, S_THREAD_LOCAL_INIT_FUNCTION_POINTERS=0x15, S_INIT_FUNC_OFFSETS=0x16};");
	sdb_set(bin->kv, "mach0_section_attrs.cparse",
		"enum mach0_section_attrs"
		"{S_ATTR_PURE_INSTRUCTIONS=0x800000ULL, S_ATTR_NO_TOC=0x400000ULL, S_ATTR_STRIP_STATIC_SYMS=0x200000ULL, S_ATTR_NO_DEAD_STRIP=0x100000ULL, S_ATTR_LIVE_SUPPORT=0x080000ULL, S_ATTR_SELF_MODIFYING_CODE=0x040000ULL, S_ATTR_DEBUG=0x020000ULL, S_ATTR_SOME_INSTRUCTIONS=0x000004ULL, S_ATTR_EXT_RELOC=0x000002ULL, S_ATTR_LOC_RELOC=0x000001ULL};");
	sdb_set(bin->kv, "mach0_header.format",
		"x4x4x4[4]Ed4d4[4]B "
		"magic cputype cpusubtype (mach0_header_filetype)filetype ncmds sizeofcmds (mach0_header_flags)flags");
	sdb_set(bin->kv, "mach0_segment.format",
		"[4]Ed4[16]zx4x4x4x4o4o4d4x4 "
		"(mach0_load_command_type)cmd cmdsize segname vmaddr vmsize fileoff filesize maxprot initprot nsects flags");
	sdb_set(bin->kv, "mach0_segment64.format",
		"[4]Ed4[16]zx8x8x8x8o4o4d4x4 "
		"(mach0_load_command_type)cmd cmdsize segname vmaddr vmsize fileoff filesize maxprot initprot nsects flags");
	sdb_set(bin->kv, "mach0_symtab_command.format",
		"[4]Ed4x4d4x4d4 "
		"(mach0_load_command_type)cmd cmdsize symoff nsyms stroff strsize");
	sdb_set(bin->kv, "mach0_dysymtab_command.format",
		"[4]Ed4d4d4d4d4d4d4d4d4d4d4x4d4x4d4x4x4x4d4 "
		"(mach0_load_command_type)cmd cmdsize ilocalsym nlocalsym iextdefsym nextdefsym iundefsym nundefsym tocoff ntoc moddtaboff nmodtab extrefsymoff nextrefsyms inddirectsymoff nindirectsyms extreloff nextrel locreloff nlocrel");
	sdb_set(bin->kv, "mach0_section.format",
		"[16]z[16]zx4x4x4x4x4x4[1]E[3]Bx4x4 "
		"sectname segname addr size offset align reloff nreloc (mach0_section_types)flags_type (mach0_section_attrs)flags_attr reserved1 reserved2");
	sdb_set(bin->kv, "mach0_section64.format",
		"[16]z[16]zx8x8x4x4x4x4[1]E[3]Bx4x4x4 "
		"sectname segname addr size offset align reloff nreloc (mach0_section_types)flags_type (mach0_section_attrs)flags_attr reserved1 reserved2 reserved3");
	sdb_set(bin->kv, "mach0_dylib.format",
		"x4x4x4x4z "
		"name_offset timestamp current_version compatibility_version name");
	sdb_set(bin->kv, "mach0_dylib_command.format",
		"[4]Ed4? "
		"(mach0_load_command_type)cmd cmdsize (mach0_dylib)dylib");
	sdb_set(bin->kv, "mach0_id_dylib_command.format",
		"[4]Ed4? "
		"(mach0_load_command_type)cmd cmdsize (mach0_dylib)dylib");
	sdb_set(bin->kv, "mach0_uuid_command.format",
		"[4]Ed4[16]x1 "
		"(mach0_load_command_type)cmd cmdsize uuid");
	sdb_set(bin->kv, "mach0_rpath_command.format",
		"[4]Ed4x4z "
		"(mach0_load_command_type)cmd cmdsize path_offset path");
	sdb_set(bin->kv, "mach0_entry_point_command.format",
		"[4]Ed4x8x8 "
		"(mach0_load_command_type)cmd cmdsize entryoff stacksize");
	sdb_set(bin->kv, "mach0_encryption_info64_command.format",
		"[4]Ed4x4d4d4x4 "
		"(mach0_load_command_type)cmd cmdsize offset size id padding");
	sdb_set(bin->kv, "mach0_encryption_info_command.format",
		"[4]Ed4x4d4d4 "
		"(mach0_load_command_type)cmd cmdsize offset size id");
	sdb_set(bin->kv, "mach0_code_signature_command.format",
		"[4]Ed4x4d4 "
		"(mach0_load_command_type)cmd cmdsize offset size");
	sdb_set(bin->kv, "mach0_dyld_info_only_command.format",
		"[4]Ed4x4d4x4d4x4d4x4d4x4d4 "
		"(mach0_load_command_type)cmd cmdsize rebase_off rebase_size bind_off bind_size weak_bind_off weak_bind_size lazy_bind_off lazy_bind_size export_off export_size");
	sdb_set(bin->kv, "mach0_load_dylinker_command.format",
		"[4]Ed4x4z "
		"(mach0_load_command_type)cmd cmdsize name_offset name");
	sdb_set(bin->kv, "mach0_id_dylinker_command.format",
		"[4]Ed4x4zd4 "
		"(mach0_load_command_type)cmd cmdsize name_offset name");
	sdb_set(bin->kv, "mach0_build_version_command.format",
		"[4]Ed4[4]Ex4x4d4 "
		"(mach0_load_command_type)cmd cmdsize (mach0_build_platform)platform minos sdk ntools");
	sdb_set(bin->kv, "mach0_build_version_tool.format",
		"[4]Ex4 "
		"(mach0_build_tool)tool version");
	sdb_set(bin->kv, "mach0_source_version_command.format",
		"[4]Ed4x8 "
		"(mach0_load_command_type)cmd cmdsize version");
	sdb_set(bin->kv, "mach0_function_starts_command.format",
		"[4]Ed4x4d4 "
		"(mach0_load_command_type)cmd cmdsize offset size");
	sdb_set(bin->kv, "mach0_data_in_code_command.format",
		"[4]Ed4x4d4 "
		"(mach0_load_command_type)cmd cmdsize offset size");
	sdb_set(bin->kv, "mach0_version_min_command.format",
		"[4]Ed4x4x4 "
		"(mach0_load_command_type)cmd cmdsize version reserved");
	sdb_set(bin->kv, "mach0_segment_split_info_command.format",
		"[4]Ed4x4d4 "
		"(mach0_load_command_type)cmd cmdsize offset size");
	sdb_set(bin->kv, "mach0_unixthread_command.format",
		"[4]Ed4d4d4 "
		"(mach0_load_command_type)cmd cmdsize flavor count");
}

/* Structure parsers; each of them reads the structure at the physical address *offset and moves *offset after it. */

static bool mach0_init_mach_header(RzBuffer *b, ut64 *offset, struct MACH0_(mach_header) * hdr, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &hdr->magic, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->cputype, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->cpusubtype, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->filetype, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->ncmds, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->sizeofcmds, big_endian) &&
#if RZ_BIN_MACH064
		rz_buf_read_ble32_offset(b, offset, &hdr->flags, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &hdr->reserved, big_endian);
#else
		rz_buf_read_ble32_offset(b, offset, &hdr->flags, big_endian);
#endif
}

static bool mach0_init_load_command(RzBuffer *b, ut64 *offset, struct load_command *lc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &lc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &lc->cmdsize, big_endian);
}

static bool mach0_init_segment_command(RzBuffer *b, ut64 *offset, struct MACH0_(segment_command) * seg, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &seg->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &seg->cmdsize, big_endian) &&
		rz_buf_read_offset(b, offset, (ut8 *)seg->segname, sizeof(seg->segname)) &&
		mach0_read_word_offset(b, offset, &seg->vmaddr, big_endian) &&
		mach0_read_word_offset(b, offset, &seg->vmsize, big_endian) &&
		mach0_read_word_offset(b, offset, &seg->fileoff, big_endian) &&
		mach0_read_word_offset(b, offset, &seg->filesize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &seg->maxprot, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &seg->initprot, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &seg->nsects, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &seg->flags, big_endian);
}

static bool mach0_init_section(RzBuffer *b, ut64 *offset, struct MACH0_(section) * sect, bool big_endian) {
	return rz_buf_read_offset(b, offset, (ut8 *)sect->sectname, sizeof(sect->sectname)) &&
		rz_buf_read_offset(b, offset, (ut8 *)sect->segname, sizeof(sect->segname)) &&
		mach0_read_word_offset(b, offset, &sect->addr, big_endian) &&
		mach0_read_word_offset(b, offset, &sect->size, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->offset, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->align, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->reloff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->nreloc, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->flags, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->reserved1, big_endian) &&
#if RZ_BIN_MACH064
		rz_buf_read_ble32_offset(b, offset, &sect->reserved2, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sect->reserved3, big_endian);
#else
		rz_buf_read_ble32_offset(b, offset, &sect->reserved2, big_endian);
#endif
}

static bool mach0_init_symtab_command(RzBuffer *b, ut64 *offset, struct symtab_command *st, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &st->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &st->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &st->symoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &st->nsyms, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &st->stroff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &st->strsize, big_endian);
}

static bool mach0_init_nlist(RzBuffer *b, ut64 *offset, struct MACH0_(nlist) * nl, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &nl->n_strx, big_endian) &&
		rz_buf_read8_offset(b, offset, &nl->n_type) &&
		rz_buf_read8_offset(b, offset, &nl->n_sect) &&
		rz_buf_read_ble16_offset(b, offset, (ut16 *)&nl->n_desc, big_endian) &&
		mach0_read_word_offset(b, offset, &nl->n_value, big_endian);
}

static bool mach0_init_dysymtab_command(RzBuffer *b, ut64 *offset, struct dysymtab_command *dy, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &dy->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->ilocalsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nlocalsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->iextdefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nextdefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->iundefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nundefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->tocoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->ntoc, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->modtaboff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nmodtab, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->extrefsymoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nextrefsyms, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->indirectsymoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nindirectsyms, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->extreloff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nextrel, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->locreloff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->nlocrel, big_endian);
}

static bool mach0_init_dylib_table_of_contents(RzBuffer *b, ut64 *offset, struct dylib_table_of_contents *toc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &toc->symbol_index, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &toc->module_index, big_endian);
}

static bool mach0_init_dylib_module(RzBuffer *b, ut64 *offset, struct MACH0_(dylib_module) * mod, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &mod->module_name, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->iextdefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->nextdefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->irefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->nrefsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->ilocalsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->nlocalsym, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->iextrel, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->nextrel, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->iinit_iterm, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->ninit_nterm, big_endian) &&
#if RZ_BIN_MACH064
		rz_buf_read_ble32_offset(b, offset, &mod->objc_module_info_size, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &mod->objc_module_info_addr, big_endian);
#else
		rz_buf_read_ble32_offset(b, offset, &mod->objc_module_info_addr, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &mod->objc_module_info_size, big_endian);
#endif
}

static bool mach0_init_linkedit_data_command(RzBuffer *b, ut64 *offset, struct linkedit_data_command *link, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &link->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &link->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &link->dataoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &link->datasize, big_endian);
}

static bool mach0_init_blob(RzBuffer *b, ut64 *offset, struct blob_t *blob) {
	return rz_buf_read_ble32_offset(b, offset, &blob->magic, MACH0_CS_BIG_ENDIAN) &&
		rz_buf_read_ble32_offset(b, offset, &blob->length, MACH0_CS_BIG_ENDIAN);
}

static bool mach0_init_super_blob(RzBuffer *b, ut64 *offset, struct super_blob_t *super) {
	return mach0_init_blob(b, offset, &super->blob) &&
		rz_buf_read_ble32_offset(b, offset, &super->count, MACH0_CS_BIG_ENDIAN);
}

static bool mach0_init_blob_index(RzBuffer *b, ut64 *offset, struct blob_index_t *index) {
	return rz_buf_read_ble32_offset(b, offset, &index->type, MACH0_CS_BIG_ENDIAN) &&
		rz_buf_read_ble32_offset(b, offset, &index->offset, MACH0_CS_BIG_ENDIAN);
}

static bool mach0_init_code_directory(RzBuffer *b, ut64 *offset, CSCodeDirectory *cd) {
	if (!rz_buf_read_ble32_offset(b, offset, &cd->magic, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->length, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->version, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->flags, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->hashOffset, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->identOffset, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->nSpecialSlots, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->nCodeSlots, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->codeLimit, MACH0_CS_BIG_ENDIAN) ||
		!rz_buf_read8_offset(b, offset, &cd->hashSize) ||
		!rz_buf_read8_offset(b, offset, &cd->hashType) ||
		!rz_buf_read8_offset(b, offset, &cd->platform) ||
		!rz_buf_read8_offset(b, offset, &cd->pageSize) ||
		!rz_buf_read_ble32_offset(b, offset, &cd->spare2, MACH0_CS_BIG_ENDIAN)) {
		return false;
	}
	// optional fields, which depends on the code directory version
	cd->scatterOffset = 0;
	cd->teamIDOffset = 0;
	if (cd->version >= CS_SUPPORTSSCATTER &&
		!rz_buf_read_ble32_offset(b, offset, &cd->scatterOffset, MACH0_CS_BIG_ENDIAN)) {
		cd->scatterOffset = 0;
		return true;
	}
	if (cd->version >= CS_SUPPORTSTEAMID &&
		!rz_buf_read_ble32_offset(b, offset, &cd->teamIDOffset, MACH0_CS_BIG_ENDIAN)) {
		cd->teamIDOffset = 0;
	}
	return true;
}

static bool mach0_init_thread_command(RzBuffer *b, ut64 *offset, struct thread_command *thread, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &thread->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &thread->cmdsize, big_endian);
}

static bool mach0_init_x86_thread_state32(RzBuffer *b, ut64 *offset, struct x86_thread_state32 *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_x86_thread_state64(RzBuffer *b, ut64 *offset, struct x86_thread_state64 *ts, bool big_endian) {
	// all the registers are 64 bits wide
	return rz_buf_read_ble64_array_offset(b, offset, (ut64 *)ts, sizeof(*ts) / sizeof(ut64), big_endian);
}

static bool mach0_init_ppc_thread_state32(RzBuffer *b, ut64 *offset, struct ppc_thread_state32 *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_ppc_thread_state64(RzBuffer *b, ut64 *offset, struct ppc_thread_state64 *ts, bool big_endian) {
	// srr0, srr1 and r0-r31 are 64 bits wide and stored contiguously
	const size_t n_gpr = (rz_offsetof(struct ppc_thread_state64, cr) / sizeof(ut64));
	return rz_buf_read_ble64_array_offset(b, offset, &ts->srr0, n_gpr, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ts->cr, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->xer, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->lr, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->ctr, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ts->vrsave, big_endian);
}

static bool mach0_init_arm_thread_state32(RzBuffer *b, ut64 *offset, struct arm_thread_state32 *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_arm_thread_state64(RzBuffer *b, ut64 *offset, struct arm_thread_state64 *ts, bool big_endian) {
	return rz_buf_read_ble64_array_offset(b, offset, ts->x, RZ_ARRAY_SIZE(ts->x), big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->fp, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->lr, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->sp, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ts->pc, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ts->cpsr, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ts->flags, big_endian);
}

static bool mach0_init_mc680x0_thread_state(RzBuffer *b, ut64 *offset, struct mc680x0_thread_state *ts, bool big_endian) {
	return rz_buf_read_ble32_array_offset(b, offset, ts->d, RZ_ARRAY_SIZE(ts->d), big_endian) &&
		rz_buf_read_ble32_array_offset(b, offset, ts->a, RZ_ARRAY_SIZE(ts->a), big_endian) &&
		rz_buf_read_ble16_offset(b, offset, &ts->pad0, big_endian) &&
		rz_buf_read_ble16_offset(b, offset, &ts->sr, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ts->pc, big_endian);
}

static bool mach0_init_sparc_thread_state_regs(RzBuffer *b, ut64 *offset, struct sparc_thread_state_regs *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_hppa_frame_thread_state(RzBuffer *b, ut64 *offset, struct hppa_frame_thread_state *ts, bool big_endian) {
	// all the fields are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_m88k_thread_state_grf(RzBuffer *b, ut64 *offset, struct m88k_thread_state_grf *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_i860_thread_state_regs(RzBuffer *b, ut64 *offset, struct i860_thread_state_regs *ts, bool big_endian) {
	// all the registers are 32 bits wide
	return rz_buf_read_ble32_array_offset(b, offset, (ut32 *)ts, sizeof(*ts) / sizeof(ut32), big_endian);
}

static bool mach0_init_dylib_command(RzBuffer *b, ut64 *offset, struct dylib_command *dl, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &dl->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dl->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dl->dylib.name, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dl->dylib.timestamp, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dl->dylib.current_version, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dl->dylib.compatibility_version, big_endian);
}

static bool mach0_init_dylinker_command(RzBuffer *b, ut64 *offset, struct dylinker_command *dy, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &dy->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &dy->name, big_endian);
}

static bool mach0_init_uuid_command(RzBuffer *b, ut64 *offset, struct uuid_command *uc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &uc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &uc->cmdsize, big_endian) &&
		rz_buf_read_offset(b, offset, uc->uuid, sizeof(uc->uuid));
}

static bool mach0_init_rpath_command(RzBuffer *b, ut64 *offset, struct rpath_command *rc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &rc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &rc->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &rc->path, big_endian);
}

static bool mach0_init_encryption_info_command(RzBuffer *b, ut64 *offset, struct encryption_info_command *eic, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &eic->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &eic->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &eic->cryptoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &eic->cryptsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &eic->cryptid, big_endian);
}

static bool mach0_init_entry_point_command(RzBuffer *b, ut64 *offset, struct entry_point_command *ep, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &ep->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ep->cmdsize, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ep->entryoff, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &ep->stacksize, big_endian);
}

static bool mach0_init_dyld_info_command(RzBuffer *b, ut64 *offset, struct dyld_info_command *di, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &di->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->rebase_off, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->rebase_size, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->bind_off, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->bind_size, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->weak_bind_off, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->weak_bind_size, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->lazy_bind_off, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->lazy_bind_size, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->export_off, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &di->export_size, big_endian);
}

static bool mach0_init_version_min_command(RzBuffer *b, ut64 *offset, struct version_min_command *vm, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &vm->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &vm->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &vm->version, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &vm->sdk, big_endian);
}

static bool mach0_init_source_version_command(RzBuffer *b, ut64 *offset, struct source_version_command *sv, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &sv->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &sv->cmdsize, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &sv->version, big_endian);
}

static bool mach0_init_symseg_command(RzBuffer *b, ut64 *offset, struct symseg_command *ss, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &ss->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ss->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ss->offset, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &ss->size, big_endian);
}

static bool mach0_init_fvmlib_command(RzBuffer *b, ut64 *offset, struct fvmlib_command *fc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &fc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->fvmlib.name, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->fvmlib.minor_version, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->fvmlib.header_addr, big_endian);
}

static bool mach0_init_fvmfile_command(RzBuffer *b, ut64 *offset, struct fvmfile_command *fc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &fc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->name, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fc->header_addr, big_endian);
}

static bool mach0_init_prebound_dylib_command(RzBuffer *b, ut64 *offset, struct prebound_dylib_command *pd, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &pd->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pd->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pd->name, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pd->nmodules, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pd->linked_modules, big_endian);
}

/**
 * \brief Reads a LC_ROUTINES (32 bit fields, zero extended) or a LC_ROUTINES_64 command
 */
static bool mach0_init_routines_command(RzBuffer *b, ut64 *offset, struct routines_command_64 *rc, bool is_64, bool big_endian) {
	if (!rz_buf_read_ble32_offset(b, offset, &rc->cmd, big_endian) ||
		!rz_buf_read_ble32_offset(b, offset, &rc->cmdsize, big_endian)) {
		return false;
	}
	uint64_t *fields[] = {
		&rc->init_address,
		&rc->init_module,
		&rc->reserved1,
		&rc->reserved2,
		&rc->reserved3,
		&rc->reserved4,
		&rc->reserved5,
		&rc->reserved6,
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		if (is_64) {
			ut64 value = 0;
			if (!rz_buf_read_ble64_offset(b, offset, &value, big_endian)) {
				return false;
			}
			*fields[i] = value;
		} else {
			ut32 value = 0;
			if (!rz_buf_read_ble32_offset(b, offset, &value, big_endian)) {
				return false;
			}
			*fields[i] = value;
		}
	}
	return true;
}

/**
 * \brief Reads the commands made of the header and the offset of a string from the beginning of the command (LC_SUB_FRAMEWORK, LC_SUB_UMBRELLA, LC_SUB_CLIENT, LC_SUB_LIBRARY)
 */
static bool mach0_init_sub_command(RzBuffer *b, ut64 *offset, struct load_command *lc, ut32 *str_offset, bool big_endian) {
	return mach0_init_load_command(b, offset, lc, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, str_offset, big_endian);
}

static bool mach0_init_twolevel_hints_command(RzBuffer *b, ut64 *offset, struct twolevel_hints_command *th, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &th->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &th->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &th->offset, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &th->nhints, big_endian);
}

static bool mach0_init_prebind_cksum_command(RzBuffer *b, ut64 *offset, struct prebind_cksum_command *pc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &pc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pc->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &pc->cksum, big_endian);
}

static bool mach0_init_linker_option_command(RzBuffer *b, ut64 *offset, struct linker_option_command *lo, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &lo->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &lo->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &lo->count, big_endian);
}

static bool mach0_init_note_command(RzBuffer *b, ut64 *offset, struct note_command *nc, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &nc->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &nc->cmdsize, big_endian) &&
		rz_buf_read_offset(b, offset, (ut8 *)nc->data_owner, sizeof(nc->data_owner)) &&
		rz_buf_read_ble64_offset(b, offset, &nc->offset, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &nc->size, big_endian);
}

static bool mach0_init_target_triple_command(RzBuffer *b, ut64 *offset, struct target_triple_command *tt, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &tt->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &tt->cmdsize, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &tt->triple, big_endian);
}

static bool mach0_init_fileset_entry_command(RzBuffer *b, ut64 *offset, struct fileset_entry_command *fe, bool big_endian) {
	return rz_buf_read_ble32_offset(b, offset, &fe->cmd, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fe->cmdsize, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &fe->vmaddr, big_endian) &&
		rz_buf_read_ble64_offset(b, offset, &fe->fileoff, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fe->entry_id, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, &fe->reserved, big_endian);
}

static bool mach0_init_build_version_command(RzBuffer *b, ut64 *offset, struct load_command *lc, ut32 *platform, ut32 *minos, ut32 *sdk, ut32 *ntools, bool big_endian) {
	return mach0_init_load_command(b, offset, lc, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, platform, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, minos, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, sdk, big_endian) &&
		rz_buf_read_ble32_offset(b, offset, ntools, big_endian);
}

/**
 * \brief Detects the endianness of the binary by checking the magic at the physical address \p offset
 */
static bool mach0_parse_magic(RzBuffer *b, ut64 offset, bool *big_endian) {
	ut32 magic = 0;
	for (int i = 0; i < 2; ++i) {
		ut64 cursor = offset;
		bool is_be = i == 1;
		if (!rz_buf_read_ble32_offset(b, &cursor, &magic, is_be)) {
			return false;
		}
		switch (magic) {
		case MH_MAGIC:
		case MH_MAGIC_64:
		case FAT_MAGIC:
			*big_endian = is_be;
			return true;
		default:
			break;
		}
	}
	return false;
}

static bool init_hdr(struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	if (!mach0_parse_magic(buf, bin->options.header_at, &bin->big_endian)) {
		return false; // object files are magic == 0, but body is different :?
	}
	ut64 offset = bin->options.header_at;
	if (!mach0_init_mach_header(buf, &offset, &bin->hdr, bin->big_endian)) {
		RZ_LOG_ERROR("mach0: read (hdr)\n");
		return false;
	}
	init_sdb_formats(bin);
	sdb_num_set(bin->kv, "mach0_header.offset", 0); // wat about fatmach0?
	return true;
}

static bool is_pac_section(const char *name, size_t size) {
	return !rz_str_cmp(name, "__auth_stubs", size) ||
		!rz_str_cmp(name, "__auth_got", size) ||
		!rz_str_cmp(name, "__auth_ptr", size);
}

static bool parse_segments(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	size_t j, k, sect;
	ut32 size_sects;
	char tmpbuf[128];

	if (!UT32_MUL(&size_sects, bin->nsegs, sizeof(struct MACH0_(segment_command)))) {
		return false;
	}
	if (!size_sects || size_sects > bin->size) {
		return false;
	}
	if (off > bin->size || off + sizeof(struct MACH0_(segment_command)) > bin->size) {
		return false;
	}
	struct MACH0_(segment_command) *segs = realloc(bin->segs, bin->nsegs * sizeof(struct MACH0_(segment_command)));
	if (!segs) {
		return false;
	}
	bin->segs = segs;
	j = bin->nsegs - 1;
	ut64 offset = off;
	if (!mach0_init_segment_command(buf, &offset, &bin->segs[j], bin->big_endian)) {
		RZ_LOG_ERROR("mach0: read (seg)\n");
		return false;
	}

#if RZ_BIN_MACH064
	sdb_num_set(bin->kv, rz_strf(tmpbuf, "mach0_segment64_%zu.offset", j), off);
#else
	sdb_num_set(bin->kv, rz_strf(tmpbuf, "mach0_segment_%zu.offset", j), off);
#endif

	sdb_num_set(bin->kv, "mach0_segments.count", 0);

	if (bin->segs[j].nsects > 0) {
		sect = bin->nsects;
		const ut64 total_nsects = (ut64)bin->nsects + bin->segs[j].nsects;
		if (total_nsects > MACH0_MAX_SECTIONS) {
			int new_nsects = total_nsects & MACH0_SECTIONS_WRAP_MASK;
			RZ_LOG_WARN("mach0: header contains too many sections (%" PFMT64u "). Wrapping to %d\n",
				total_nsects, new_nsects);
			bin->nsects = new_nsects;
		} else {
			bin->nsects = (int)total_nsects;
		}
		if ((int)bin->nsects < 1) {
			RZ_LOG_WARN("mach0: invalid number of sections\n");
			bin->nsects = sect;
			return false;
		}
		if (!UT32_MUL(&size_sects, bin->nsects - sect, sizeof(struct MACH0_(section)))) {
			bin->nsects = sect;
			return false;
		}
		if (!size_sects || size_sects > bin->size) {
			bin->nsects = sect;
			return false;
		}

		if (bin->segs[j].cmdsize != sizeof(struct MACH0_(segment_command)) + (ut64)sizeof(struct MACH0_(section)) * bin->segs[j].nsects) {
			bin->nsects = sect;
			return false;
		}

		if (off + sizeof(struct MACH0_(segment_command)) > bin->size ||
			off + sizeof(struct MACH0_(segment_command)) + size_sects > bin->size) {
			bin->nsects = sect;
			return false;
		}

		struct MACH0_(section) *sects = realloc(bin->sects, bin->nsects * sizeof(struct MACH0_(section)));
		if (!sects) {
			bin->nsects = sect;
			return false;
		}
		bin->sects = sects;

		for (k = sect, j = 0; k < bin->nsects; k++, j++) {
			ut64 section_offset = off + sizeof(struct MACH0_(segment_command)) + j * sizeof(struct MACH0_(section));
			offset = section_offset;
			if (!mach0_init_section(buf, &offset, &bin->sects[k], bin->big_endian)) {
				RZ_LOG_ERROR("mach0: read (sects)\n");
				bin->nsects = sect;
				return false;
			}

			if (is_pac_section(bin->sects[k].sectname, MACH0_NAME_SIZE) ||
				is_pac_section(bin->sects[k].segname, MACH0_NAME_SIZE)) {
				bin->has_pac_sections = true;
			}

			sdb_num_set(bin->kv, rz_strf(tmpbuf, "mach0_section_%.16s_%.16s.offset", bin->sects[k].segname, bin->sects[k].sectname), section_offset);
#if RZ_BIN_MACH064
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_section_%.16s_%.16s.format", bin->sects[k].segname, bin->sects[k].sectname), "mach0_section64");
#else
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_section_%.16s_%.16s.format", bin->sects[k].segname, bin->sects[k].sectname), "mach0_section");
#endif
		}
	}
	return true;
}

#define Error(x) \
	error_message = x; \
	goto error;
static bool parse_symtab(struct MACH0_(obj_t) * mo, RzBuffer *buf, ut64 off) {
	struct symtab_command st = { 0 };
	ut32 size_sym;
	size_t i;
	const char *error_message = "";
	const bool be = mo->big_endian;

	if (off > (ut64)mo->size || off + sizeof(struct symtab_command) > (ut64)mo->size) {
		return false;
	}
	ut64 offset = off;
	if (!mach0_init_symtab_command(buf, &offset, &st, be)) {
		RZ_LOG_ERROR("mach0: read (symtab)\n");
		return false;
	}
	const ut64 symoff = (ut64)st.symoff + mo->options.symbols_off;
	const ut64 stroff = (ut64)st.stroff + mo->options.symbols_off;

	// A binary may contain more than one LC_SYMTAB: the last one wins.
	RZ_FREE(mo->symtab);
	RZ_FREE(mo->symstr);
	mo->nsymtab = 0;
	mo->symstrlen = 0;
	if (st.strsize > 0 && st.strsize < mo->size && st.nsyms > 0) {
		mo->nsymtab = st.nsyms;
		if (stroff > mo->size || st.strsize > mo->size - stroff) {
			Error("fail");
		}
		if (!UT32_MUL(&size_sym, mo->nsymtab, sizeof(struct MACH0_(nlist)))) {
			Error("fail2");
		}
		if (!size_sym) {
			Error("symbol size is zero");
		}
		if (symoff > mo->size || size_sym > mo->size - symoff) {
			Error("symoff is out of bounds");
		}
		if (SZT_ADD_OVFCHK(st.strsize, 2)) {
			Error("symbol string table is too large");
		}
		if (!(mo->symstr = calloc(1, (size_t)st.strsize + 2))) {
			Error("cannot allocate the symbol string table");
		}
		mo->symstrlen = st.strsize;
		offset = stroff;
		if (!rz_buf_read_offset(buf, &offset, mo->symstr, st.strsize)) {
			Error("Error: read (symstr)");
		}
		if (!(mo->symtab = calloc(mo->nsymtab, sizeof(struct MACH0_(nlist))))) {
			goto error;
		}
		offset = symoff;
		for (i = 0; i < mo->nsymtab; i++) {
			if (!mach0_init_nlist(buf, &offset, &mo->symtab[i], be)) {
				Error("read (nlist)");
			}
		}
	}
	return true;
error:
	RZ_FREE(mo->symstr);
	RZ_FREE(mo->symtab);
	mo->nsymtab = 0;
	mo->symstrlen = 0;
	RZ_LOG_ERROR("mach0: %s\n", error_message);
	return false;
}

/**
 * \brief Checks that the table of \p count entries of \p entry_size bytes at the physical address \p offset fits in the binary
 *
 * The values come from the file: this must be checked before allocating the table.
 */
static bool table_fits_in_bin(const struct MACH0_(obj_t) * bin, ut64 offset, ut64 count, ut64 entry_size) {
	if (!count || !entry_size || offset > bin->size || count > (bin->size - offset) / entry_size) {
		return false;
	}
	return true;
}

/**
 * \brief Frees the tables read from LC_DYSYMTAB and resets their counters
 */
static void dysymtab_fini(RZ_NULLABLE struct MACH0_(obj_t) * bin) {
	if (!bin) {
		return;
	}
	RZ_FREE(bin->toc);
	bin->ntoc = 0;
	RZ_FREE(bin->modtab);
	bin->nmodtab = 0;
	RZ_FREE(bin->indirectsyms);
	bin->nindirectsyms = 0;
}

static bool parse_dysymtab(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	size_t i;

	if (off > bin->size || off + sizeof(struct dysymtab_command) > bin->size) {
		return false;
	}

	ut64 offset = off;
	if (!mach0_init_dysymtab_command(buf, &offset, &bin->dysymtab, bin->big_endian)) {
		RZ_LOG_ERROR("mach0: read (dysymtab)\n");
		return false;
	}

	// A binary may contain more than one LC_DYSYMTAB: the last one wins.
	dysymtab_fini(bin);

	if (bin->dysymtab.ntoc > 0) {
		if (!table_fits_in_bin(bin, bin->dysymtab.tocoff, bin->dysymtab.ntoc, sizeof(struct dylib_table_of_contents))) {
			goto error;
		}
		if (!(bin->toc = calloc(bin->dysymtab.ntoc, sizeof(struct dylib_table_of_contents)))) {
			goto error;
		}
		bin->ntoc = bin->dysymtab.ntoc;
		offset = bin->dysymtab.tocoff;
		for (i = 0; i < bin->ntoc; i++) {
			if (!mach0_init_dylib_table_of_contents(buf, &offset, &bin->toc[i], bin->big_endian)) {
				RZ_LOG_ERROR("mach0: read (toc)\n");
				goto error;
			}
		}
	}
	if (bin->dysymtab.nmodtab > 0) {
		if (!table_fits_in_bin(bin, bin->dysymtab.modtaboff, bin->dysymtab.nmodtab, sizeof(struct MACH0_(dylib_module)))) {
			goto error;
		}
		if (!(bin->modtab = calloc(bin->dysymtab.nmodtab, sizeof(struct MACH0_(dylib_module))))) {
			goto error;
		}
		bin->nmodtab = bin->dysymtab.nmodtab;
		offset = bin->dysymtab.modtaboff;
		for (i = 0; i < bin->nmodtab; i++) {
			if (!mach0_init_dylib_module(buf, &offset, &bin->modtab[i], bin->big_endian)) {
				RZ_LOG_ERROR("mach0: read (modtab)\n");
				goto error;
			}
		}
	}
	if (bin->dysymtab.nindirectsyms > 0) {
		if (!table_fits_in_bin(bin, bin->dysymtab.indirectsymoff, bin->dysymtab.nindirectsyms, sizeof(ut32))) {
			goto error;
		}
		if (!(bin->indirectsyms = calloc(bin->dysymtab.nindirectsyms, sizeof(ut32)))) {
			goto error;
		}
		bin->nindirectsyms = bin->dysymtab.nindirectsyms;
		offset = bin->dysymtab.indirectsymoff;
		if (!rz_buf_read_ble32_array_offset(buf, &offset, bin->indirectsyms, bin->nindirectsyms, bin->big_endian)) {
			RZ_LOG_ERROR("mach0: read (indirect syms)\n");
			goto error;
		}
	}
	/* TODO extrefsyms, extrel, locrel */
	return true;

error:
	dysymtab_fini(bin);
	return false;
}

static const char *code_directory_hash_algo(ut8 hash_type) {
	switch (hash_type) {
	case CS_HASHTYPE_SHA1:
		return "sha1";
	case CS_HASHTYPE_SHA256:
	case CS_HASHTYPE_SHA256_TRUNCATED:
		return "sha256";
	case 4: // CS_HASHTYPE_SHA384
		return "sha384";
	default:
		return NULL;
	}
}

/**
 * \brief Reads a string stored at \p string_offset from the beginning of the blob at the physical address \p blob_offset of \p blob_length bytes
 */
static char *read_blob_string(RzBuffer *buf, ut64 blob_offset, ut32 blob_length, ut32 string_offset) {
	if (!string_offset || string_offset >= blob_length) {
		return NULL;
	}
	return rz_buf_get_nstring(buf, blob_offset + string_offset, blob_length - string_offset, false);
}

static void code_directory_fini(void *element, RZ_UNUSED void *user) {
	struct mach0_code_directory_t *dir = element;
	free(dir->identity);
	free(dir->team_id);
	free(dir->cdhash);
}

static void code_signature_init(struct mach0_code_signature_t *cs) {
	rz_vector_init(&cs->blobs, sizeof(struct mach0_code_signature_blob_t), NULL, NULL);
	rz_vector_init(&cs->code_directories, sizeof(struct mach0_code_directory_t), code_directory_fini, NULL);
}

static void code_signature_fini(struct mach0_code_signature_t *cs) {
	rz_vector_fini(&cs->blobs);
	rz_vector_fini(&cs->code_directories);
	free(cs->requirements_ident);
	rz_pkcs7_cms_free(cs->cms);
}

/**
 * \brief Parses a code directory blob and its identifiers and computes its hash (CDHash)
 */
static void parse_code_directory(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut32 slot, ut64 off) {
	struct mach0_code_directory_t dir = { 0 };
	dir.slot = slot;
	dir.offset = off;
	ut64 offset = off;
	if (!mach0_init_code_directory(buf, &offset, &dir.cd) || dir.cd.magic != CSMAGIC_CODEDIRECTORY) {
		RZ_LOG_ERROR("mach0: invalid code directory at 0x%" PFMT64x "\n", off);
		return;
	}
	// the scatter and team id offsets exist only on newer versions
	if (dir.cd.version < CS_SUPPORTSSCATTER) {
		dir.cd.scatterOffset = 0;
	}
	if (dir.cd.version < CS_SUPPORTSTEAMID) {
		dir.cd.teamIDOffset = 0;
	}
	const ut32 length = off < bin->size ? RZ_MIN(dir.cd.length, bin->size - off) : 0;
	dir.identity = read_blob_string(buf, off, length, dir.cd.identOffset);
	dir.team_id = read_blob_string(buf, off, length, dir.cd.teamIDOffset);
	dir.hash_algo = code_directory_hash_algo(dir.cd.hashType);

	if (dir.hash_algo && length == dir.cd.length && length > 0) {
		ut8 *blob = malloc(length);
		offset = off;
		if (blob && rz_buf_read_offset(buf, &offset, blob, length)) {
			dir.cdhash = rz_hash_cfg_calculate_small_block(bin->hash, dir.hash_algo, blob, length, &dir.cdhash_size);
		}
		free(blob);
	}
	if (!rz_vector_push(&bin->code_signature.code_directories, &dir)) {
		code_directory_fini(&dir, NULL);
	}
}

/**
 * \brief Parses the CMS signature (PKCS#7, DER encoded) wrapped into the blob at the physical address \p off
 */
static void parse_cms_signature(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	struct blob_t wrapper = { 0 };
	ut64 offset = off;
	if (!mach0_init_blob(buf, &offset, &wrapper) || wrapper.length <= sizeof(struct blob_t)) {
		return;
	}
	ut32 der_size = wrapper.length - sizeof(struct blob_t);
	if (offset > bin->size || der_size > bin->size - offset) {
		RZ_LOG_ERROR("mach0: invalid CMS signature size\n");
		return;
	}
	ut8 *der = malloc(der_size);
	if (!der) {
		return;
	}
	if (rz_buf_read_offset(buf, &offset, der, der_size)) {
		rz_pkcs7_cms_free(bin->code_signature.cms);
		bin->code_signature.cms = rz_pkcs7_cms_parse(der, der_size);
	}
	free(der);
}

static void set_signature(struct MACH0_(obj_t) * bin, const char *message) {
	free(bin->signature);
	bin->signature = (ut8 *)rz_str_dup(message);
}

/**
 * \brief Parses the entitlements blob at the physical address \p off and stores them into bin->signature
 */
static void parse_entitlements(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	if (off > bin->size || off + sizeof(struct blob_t) > bin->size) {
		set_signature(bin, "Malformed entitlement");
		return;
	}
	struct blob_t entitlements = { 0 };
	ut64 offset = off;
	if (!mach0_init_blob(buf, &offset, &entitlements)) {
		return;
	}
	if (entitlements.length <= sizeof(struct blob_t) + 1) {
		set_signature(bin, "Malformed entitlement");
		return;
	}
	const ut32 len = entitlements.length - sizeof(struct blob_t);
	if (len > bin->size || off + sizeof(struct blob_t) + len > rz_buf_size(buf)) {
		set_signature(bin, "Malformed entitlement");
		return;
	}
	ut8 *signature = RZ_NEWS0(ut8, len + 1);
	if (!signature) {
		return;
	}
	// offset already points at the end of the blob header
	if (!rz_buf_read_offset(buf, &offset, signature, len)) {
		free(signature);
		set_signature(bin, "Malformed entitlement");
		return;
	}
	free(bin->signature);
	bin->signature = signature;
}

/**
 * \brief Parses the identifier stored in the requirements blob at the physical address \p off
 */
static void parse_requirements(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	ut32 slot_size = 0;
	ut64 offset = off + CS_REQUIREMENTS_FIRST_LENGTH_OFFSET;
	if (!rz_buf_read_ble32_offset(buf, &offset, &slot_size, MACH0_CS_BIG_ENDIAN)) {
		return;
	}
	if (slot_size >= CS_REQUIREMENT_MAX_LENGTH) {
		RZ_LOG_DEBUG("mach0: invalid code slot size\n");
		return;
	}
	char *ident = rz_buf_get_nstring(buf, off + CS_REQUIREMENTS_IDENT_OFFSET, RZ_MIN(slot_size, CS_REQUIREMENT_IDENT_MAX_LENGTH), false);
	if (!ident) {
		return;
	}
	sdb_set(bin->kv, "mach0.ident", ident);
	free(bin->code_signature.requirements_ident);
	bin->code_signature.requirements_ident = ident;
}

/**
 * \brief Parses the code signature referenced by the LC_CODE_SIGNATURE command at the physical address \p off
 */
static bool parse_signature(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	struct linkedit_data_command link = { 0 };
	struct super_blob_t super = { { 0 } };
	struct mach0_code_signature_t *cs = &bin->code_signature;
	// A binary may contain more than one LC_CODE_SIGNATURE: the last one wins.
	RZ_FREE(bin->signature);
	code_signature_fini(cs);
	memset(cs, 0, sizeof(*cs));
	code_signature_init(cs);

	if (off > bin->size || off + sizeof(struct linkedit_data_command) > bin->size) {
		return false;
	}
	ut64 offset = off;
	if (!mach0_init_linkedit_data_command(buf, &offset, &link, bin->big_endian)) {
		RZ_LOG_ERROR("mach0: failed to get data while parsing LC_CODE_SIGNATURE command\n");
		return false;
	}

	ut64 data = link.dataoff;
	if (data > bin->size || data + sizeof(struct super_blob_t) > bin->size) {
		set_signature(bin, "Malformed entitlement");
		return true;
	}

	offset = data;
	if (!mach0_init_super_blob(buf, &offset, &super)) {
		return false;
	}
	cs->present = true;
	cs->offset = data;
	cs->size = link.datasize;
	cs->magic = super.blob.magic;
	cs->length = super.blob.length;
	cs->count = super.count;

	// the blob index cannot be bigger than the signature data
	ut32 max_count = 0;
	const ut64 data_size = RZ_MIN((ut64)link.datasize, bin->size - data);
	if (data_size > sizeof(struct super_blob_t)) {
		max_count = (data_size - sizeof(struct super_blob_t)) / sizeof(struct blob_index_t);
	}
	if (super.count > max_count) {
		RZ_LOG_WARN("mach0: code signature blob count %u exceeds its data size, limiting it to %u\n", super.count, max_count);
	}
	const ut32 count = RZ_MIN(super.count, max_count);
	for (ut32 i = 0; i < count; i++) {
		if (data + i > bin->size) {
			set_signature(bin, "Malformed entitlement");
			break;
		}
		struct blob_index_t idx = { 0 };
		offset = data + sizeof(struct super_blob_t) + (i * sizeof(struct blob_index_t));
		if (!mach0_init_blob_index(buf, &offset, &idx)) {
			break;
		}
		const ut64 blob_offset = data + idx.offset;
		struct mach0_code_signature_blob_t blob = {
			.type = idx.type,
			.offset = idx.offset,
		};
		struct blob_t header = { 0 };
		offset = blob_offset;
		if (blob_offset < bin->size && mach0_init_blob(buf, &offset, &header)) {
			blob.has_header = true;
			blob.magic = header.magic;
			blob.length = header.length;
		}
		rz_vector_push(&cs->blobs, &blob);

		switch (idx.type) {
		case CSSLOT_ENTITLEMENTS:
			parse_entitlements(bin, buf, blob_offset);
			break;
		case CSSLOT_CODEDIRECTORY:
			parse_code_directory(bin, buf, idx.type, blob_offset);
			break;
		case CSSLOT_CMS_SIGNATURE: // ASN1/DER PKCS#7 signature
			parse_cms_signature(bin, buf, blob_offset);
			break;
		case CSSLOT_REQUIREMENTS:
			parse_requirements(bin, buf, blob_offset);
			break;
		case CSSLOT_INFOSLOT:
		case CSSLOT_RESOURCEDIR:
		case CSSLOT_APPLICATION:
		case CSSLOT_DER_ENTITLEMENTS:
			// TODO: parse those codesign slots
			break;
		default:
			if (idx.type >= CSSLOT_ALTERNATE_CODEDIRECTORIES &&
				idx.type < CSSLOT_ALTERNATE_CODEDIRECTORIES + CSSLOT_ALTERNATE_CODEDIRECTORY_MAX) {
				parse_code_directory(bin, buf, idx.type, blob_offset);
				break;
			}
			RZ_LOG_DEBUG("mach0: unknown code signature slot 0x%x\n", idx.type);
			break;
		}
	}
	if (!bin->signature) {
		set_signature(bin, "No entitlement found");
	}
	return true;
}

// the lowest 2 bits of the hppa and m88k program counters are flags, not part of the virtual address
#define THREAD_STATE_PC_FLAGS_MASK 3

/**
 * \brief Reads the thread state \p flavor at the physical address \p state_off when it is the one holding the program counter
 * \param state_end Physical address of the end of the state (bound to the load command and to the buffer)
 * \param pc Set to the program counter (a virtual address)
 * \param pc_offset Set to the physical address of the program counter register within the thread state
 * \return false when \p flavor does not hold the program counter or the state cannot be read
 */
static bool thread_state_read_pc(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut32 flavor, ut64 state_off, ut64 state_end, ut64 *pc, ut64 *pc_offset) {
	const bool be = bin->big_endian;
	ut64 offset = state_off;

// reads the state into bin->thread_state.member and returns its program counter (masked with pc_mask)
#define READ_STATE(type, init, member, pc_member, pc_mask) \
	do { \
		/* the in-memory structs may have padding, thus the bytes read are checked instead of sizeof() */ \
		if (!init(buf, &offset, &bin->thread_state.member, be) || offset > state_end) { \
			RZ_LOG_WARN("mach0: cannot read the thread state " #type "\n"); \
			return false; \
		} \
		*pc = bin->thread_state.member.pc_member & (pc_mask); \
		*pc_offset = state_off + rz_offsetof(type, pc_member); \
		return true; \
	} while (0)

	switch (bin->hdr.cputype) {
	case CPU_TYPE_I386:
	case CPU_TYPE_X86_64:
		switch (flavor) {
		case X86_THREAD_STATE32:
		case NEXT_I386_THREAD_STATE:
			READ_STATE(struct x86_thread_state32, mach0_init_x86_thread_state32, x86_32, eip, UT64_MAX);
		case X86_THREAD_STATE64:
			READ_STATE(struct x86_thread_state64, mach0_init_x86_thread_state64, x86_64, rip, UT64_MAX);
		case X86_THREAD_STATE: {
			// the state starts with a header containing the actual flavor and count
			ut32 inner_flavor = 0, inner_count = 0;
			if (!rz_buf_read_ble32_offset(buf, &offset, &inner_flavor, be) ||
				!rz_buf_read_ble32_offset(buf, &offset, &inner_count, be) ||
				inner_flavor == X86_THREAD_STATE) {
				return false;
			}
			return thread_state_read_pc(bin, buf, inner_flavor, offset, state_end, pc, pc_offset);
		}
		default:
			return false;
		}
	case CPU_TYPE_POWERPC:
	case CPU_TYPE_POWERPC64:
		switch (flavor) {
		case PPC_THREAD_STATE:
			READ_STATE(struct ppc_thread_state32, mach0_init_ppc_thread_state32, ppc_32, srr0, UT64_MAX);
		case PPC_THREAD_STATE64:
			READ_STATE(struct ppc_thread_state64, mach0_init_ppc_thread_state64, ppc_64, srr0, UT64_MAX);
		default:
			return false;
		}
	case CPU_TYPE_ARM:
		if (flavor != ARM_THREAD_STATE) {
			return false;
		}
		READ_STATE(struct arm_thread_state32, mach0_init_arm_thread_state32, arm_32, r15, UT64_MAX);
	case CPU_TYPE_ARM64:
		if (flavor != ARM_THREAD_STATE64) {
			return false;
		}
		READ_STATE(struct arm_thread_state64, mach0_init_arm_thread_state64, arm_64, pc, UT64_MAX);
	case CPU_TYPE_MC680x0:
		if (flavor != M68K_THREAD_STATE_REGS) {
			return false;
		}
		READ_STATE(struct mc680x0_thread_state, mach0_init_mc680x0_thread_state, mc680x0, pc, UT64_MAX);
	case CPU_TYPE_SPARC:
		if (flavor != SPARC_THREAD_STATE_REGS) {
			return false;
		}
		READ_STATE(struct sparc_thread_state_regs, mach0_init_sparc_thread_state_regs, sparc, pc, UT64_MAX);
	case CPU_TYPE_HPPA:
		if (flavor != HPPA_FRAME_THREAD_STATE) {
			return false;
		}
		READ_STATE(struct hppa_frame_thread_state, mach0_init_hppa_frame_thread_state, hppa, pcoq_front, ~(ut64)THREAD_STATE_PC_FLAGS_MASK);
	case CPU_TYPE_MC88000:
		if (flavor != M88K_THREAD_STATE_GRF) {
			return false;
		}
		READ_STATE(struct m88k_thread_state_grf, mach0_init_m88k_thread_state_grf, m88k, xip, ~(ut64)THREAD_STATE_PC_FLAGS_MASK);
	case CPU_TYPE_I860:
		if (flavor != I860_THREAD_STATE_REGS) {
			return false;
		}
		READ_STATE(struct i860_thread_state_regs, mach0_init_i860_thread_state_regs, i860, pc, UT64_MAX);
	default:
		return false;
	}
#undef READ_STATE
}

/**
 * \brief Parses a LC_THREAD or LC_UNIXTHREAD command and, when \p is_first_thread, uses its program counter as entrypoint
 *
 * The command contains a list of (flavor, count, state) entries; the program counter is taken from
 * the first state of a flavor holding it (core files store also the float and exception states).
 * An unknown architecture is not an error: the binary just has no entrypoint.
 */
static int parse_thread(struct MACH0_(obj_t) * bin, RzBuffer *buf, struct load_command *lc, ut64 off, bool is_first_thread) {
	ut64 pc = UT64_MAX, pc_offset = UT64_MAX;
	const bool be = bin->big_endian;

	if (off > bin->size || off + sizeof(struct thread_command) > bin->size) {
		return false;
	}

	ut64 offset = off;
	if (!mach0_init_thread_command(buf, &offset, &bin->thread, be)) {
		RZ_LOG_ERROR("mach0: read (thread)\n");
		return false;
	}
	if (off + sizeof(struct thread_command) + 2 * sizeof(ut32) > bin->size) {
		return false;
	}

	const ut64 end = RZ_MIN(off + lc->cmdsize, (ut64)bin->size);
	bool has_state = false;
	while (offset + 2 * sizeof(ut32) <= end) {
		ut32 flavor = 0, count = 0;
		if (!rz_buf_read_ble32_offset(buf, &offset, &flavor, be) ||
			!rz_buf_read_ble32_offset(buf, &offset, &count, be)) {
			break;
		}
		const ut64 state_off = offset;
		const ut64 state_end = RZ_MIN(state_off + (ut64)count * sizeof(ut32), end);
		has_state = true;
		if (thread_state_read_pc(bin, buf, flavor, state_off, state_end, &pc, &pc_offset)) {
			break;
		}
		if (!count) {
			break;
		}
		offset = state_off + (ut64)count * sizeof(ut32);
	}
	if (!has_state) {
		RZ_LOG_ERROR("mach0: read (thread)\n");
		return false;
	}
	if (pc == UT64_MAX) {
		RZ_LOG_WARN("mach0: cannot find the program counter of the thread (cputype %" PFMT32u ")\n", bin->hdr.cputype);
	}

	if (is_first_thread) {
		bin->main_cmd = *lc;
		if (pc != UT64_MAX) {
			bin->entry = pc;
		}
		if (pc_offset != UT64_MAX) {
			sdb_num_set(bin->kv, "mach0.entry.offset", pc_offset);
		}
	}
	return true;
}

static int parse_function_starts(struct MACH0_(obj_t) * bin, RzBuffer *buf, ut64 off) {
	struct linkedit_data_command fc = { 0 };

	if (off > bin->size || off + sizeof(struct linkedit_data_command) > bin->size) {
		RZ_LOG_ERROR("mach0: likely overflow while parsing LC_FUNCTION_STARTS command\n");
		return false;
	}
	// only the last LC_FUNCTION_STARTS is kept
	RZ_FREE(bin->func_start);
	bin->func_size = 0;
	ut64 offset = off;
	if (!mach0_init_linkedit_data_command(buf, &offset, &fc, bin->big_endian)) {
		RZ_LOG_ERROR("mach0: failed to get data while parsing LC_FUNCTION_STARTS command\n");
		return false;
	}

	if ((int)fc.datasize > 0) {
		if (fc.dataoff > bin->size || fc.datasize > bin->size - fc.dataoff) {
			RZ_LOG_ERROR("mach0: likely overflow while parsing LC_FUNCTION_STARTS command\n");
			return false;
		}
		ut8 *data = calloc(1, (size_t)fc.datasize + 1);
		if (!data) {
			RZ_LOG_ERROR("mach0: failed to allocate buffer\n");
			return false;
		}
		offset = fc.dataoff;
		if (!rz_buf_read_offset(buf, &offset, data, fc.datasize)) {
			free(data);
			RZ_LOG_ERROR("mach0: failed to get data while parsing LC_FUNCTION_STARTS\n");
			return false;
		}
		data[fc.datasize] = 0; // null-terminated buffer
		bin->func_start = data;
		bin->func_size = fc.datasize;
		return true;
	}
	bin->func_start = NULL;
	return false;
}

/**
 * \brief Appends the library \p name to bin->libs
 * \return false when \p name is NULL or on allocation failure
 */
static bool add_library(struct MACH0_(obj_t) * bin, const char *name) {
	char tmpbuf[32];
	if (!name) {
		return false;
	}
	void *relibs = realloc(bin->libs, (bin->nlibs + 1) * RZ_BIN_MACH0_STRING_LENGTH);
	if (!relibs) {
		return false;
	}
	bin->libs = relibs;
	const int lib = bin->nlibs++;
	rz_str_ncpy(bin->libs[lib], name, RZ_BIN_MACH0_STRING_LENGTH);
	sdb_set(bin->kv, rz_strf(tmpbuf, "libs.%d.name", lib), bin->libs[lib]);
	return true;
}

static const char *cmd_to_string(ut32 cmd) {
	switch (cmd) {
	case LC_DATA_IN_CODE:
		return "LC_DATA_IN_CODE";
	case LC_CODE_SIGNATURE:
		return "LC_CODE_SIGNATURE";
	case LC_RPATH:
		return "LC_RPATH";
	case LC_TWOLEVEL_HINTS:
		return "LC_TWOLEVEL_HINTS";
	case LC_PREBIND_CKSUM:
		return "LC_PREBIND_CKSUM";
	case LC_SEGMENT:
		return "LC_SEGMENT";
	case LC_SEGMENT_64:
		return "LC_SEGMENT_64";
	case LC_SYMTAB:
		return "LC_SYMTAB";
	case LC_SYMSEG:
		return "LC_SYMSEG";
	case LC_DYSYMTAB:
		return "LC_DYSYMTAB";
	case LC_PREBOUND_DYLIB:
		return "LC_PREBOUND_DYLIB";
	case LC_ROUTINES:
		return "LC_ROUTINES";
	case LC_ROUTINES_64:
		return "LC_ROUTINES_64";
	case LC_SUB_FRAMEWORK:
		return "LC_SUB_FRAMEWORK";
	case LC_SUB_UMBRELLA:
		return "LC_SUB_UMBRELLA";
	case LC_SUB_CLIENT:
		return "LC_SUB_CLIENT";
	case LC_SUB_LIBRARY:
		return "LC_SUB_LIBRARY";
	case LC_FUNCTION_STARTS:
		return "LC_FUNCTION_STARTS";
	case LC_DYLIB_CODE_SIGN_DRS:
		return "LC_DYLIB_CODE_SIGN_DRS";
	case LC_NOTE:
		return "LC_NOTE";
	case LC_BUILD_VERSION:
		return "LC_BUILD_VERSION";
	case LC_VERSION_MIN_MACOSX:
		return "LC_VERSION_MIN_MACOSX";
	case LC_VERSION_MIN_IPHONEOS:
		return "LC_VERSION_MIN_IPHONEOS";
	case LC_VERSION_MIN_TVOS:
		return "LC_VERSION_MIN_TVOS";
	case LC_VERSION_MIN_WATCHOS:
		return "LC_VERSION_MIN_WATCHOS";
	case LC_DYLD_INFO:
		return "LC_DYLD_INFO";
	case LC_DYLD_INFO_ONLY:
		return "LC_DYLD_INFO_ONLY";
	case LC_DYLD_ENVIRONMENT:
		return "LC_DYLD_ENVIRONMENT";
	case LC_SOURCE_VERSION:
		return "LC_SOURCE_VERSION";
	case LC_MAIN:
		return "LC_MAIN";
	case LC_UUID:
		return "LC_UUID";
	case LC_ID_DYLIB:
		return "LC_ID_DYLIB";
	case LC_ID_DYLINKER:
		return "LC_ID_DYLINKER";
	case LC_LAZY_LOAD_DYLIB:
		return "LC_LAZY_LOAD_DYLIB";
	case LC_ENCRYPTION_INFO:
		return "LC_ENCRYPTION_INFO";
	case LC_ENCRYPTION_INFO_64:
		return "LC_ENCRYPTION_INFO_64";
	case LC_SEGMENT_SPLIT_INFO:
		return "LC_SEGMENT_SPLIT_INFO";
	case LC_REEXPORT_DYLIB:
		return "LC_REEXPORT_DYLIB";
	case LC_LINKER_OPTION:
		return "LC_LINKER_OPTION";
	case LC_LINKER_OPTIMIZATION_HINT:
		return "LC_LINKER_OPTIMIZATION_HINT";
	case LC_LOAD_DYLINKER:
		return "LC_LOAD_DYLINKER";
	case LC_LOAD_DYLIB:
		return "LC_LOAD_DYLIB";
	case LC_LOAD_WEAK_DYLIB:
		return "LC_LOAD_WEAK_DYLIB";
	case LC_THREAD:
		return "LC_THREAD";
	case LC_UNIXTHREAD:
		return "LC_UNIXTHREAD";
	case LC_LOADFVMLIB:
		return "LC_LOADFVMLIB";
	case LC_IDFVMLIB:
		return "LC_IDFVMLIB";
	case LC_IDENT:
		return "LC_IDENT";
	case LC_FVMFILE:
		return "LC_FVMFILE";
	case LC_PREPAGE:
		return "LC_PREPAGE";
	case LC_LOAD_UPWARD_DYLIB:
		return "LC_LOAD_UPWARD_DYLIB";
	case LC_DYLD_EXPORTS_TRIE:
		return "LC_DYLD_EXPORTS_TRIE";
	case LC_DYLD_CHAINED_FIXUPS:
		return "LC_DYLD_CHAINED_FIXUPS";
	case LC_FILESET_ENTRY:
		return "LC_FILESET_ENTRY";
	case LC_ATOM_INFO:
		return "LC_ATOM_INFO";
	case LC_FUNCTION_VARIANTS:
		return "LC_FUNCTION_VARIANTS";
	case LC_FUNCTION_VARIANT_FIXUPS:
		return "LC_FUNCTION_VARIANT_FIXUPS";
	case LC_TARGET_TRIPLE:
		return "LC_TARGET_TRIPLE";
	case LC_LAZY_LOAD_DYLIB_INFO:
		return "LC_LAZY_LOAD_DYLIB_INFO";
	}
	return "";
}

static const char *cmd_to_pf_definition(ut32 cmd) {
	switch (cmd) {
	case LC_BUILD_VERSION:
		return "mach0_build_version_command";
	case LC_CODE_SIGNATURE:
		return "mach0_code_signature_command";
	case LC_DATA_IN_CODE:
		return "mach0_data_in_code_command";
	case LC_DYLD_INFO:
	case LC_DYLD_INFO_ONLY:
		return "mach0_dyld_info_only_command";
	case LC_DYLD_ENVIRONMENT:
		return NULL;
	case LC_DYLIB_CODE_SIGN_DRS:
		return NULL;
	case LC_DYSYMTAB:
		return "mach0_dysymtab_command";
	case LC_ENCRYPTION_INFO:
		return "mach0_encryption_info_command";
	case LC_ENCRYPTION_INFO_64:
		return "mach0_encryption_info64_command";
	case LC_FUNCTION_STARTS:
		return "mach0_function_starts_command";
	case LC_FVMFILE:
		return NULL;
	case LC_ID_DYLIB:
		return "mach0_id_dylib_command";
	case LC_ID_DYLINKER:
		return "mach0_id_dylinker_command";
	case LC_IDENT:
		return NULL;
	case LC_IDFVMLIB:
		return NULL;
	case LC_LINKER_OPTION:
		return NULL;
	case LC_LINKER_OPTIMIZATION_HINT:
		return NULL;
	case LC_LOAD_DYLINKER:
		return "mach0_load_dylinker_command";
	case LC_LAZY_LOAD_DYLIB:
	case LC_LOAD_WEAK_DYLIB:
	case LC_LOAD_DYLIB:
		return "mach0_dylib_command";
	case LC_LOADFVMLIB:
		return NULL;
	case LC_MAIN:
		return "mach0_entry_point_command";
	case LC_NOTE:
		return NULL;
	case LC_PREBIND_CKSUM:
		return NULL;
	case LC_PREBOUND_DYLIB:
		return NULL;
	case LC_PREPAGE:
		return NULL;
	case LC_REEXPORT_DYLIB:
		return NULL;
	case LC_ROUTINES:
		return NULL;
	case LC_ROUTINES_64:
		return NULL;
	case LC_RPATH:
		return "mach0_rpath_command";
	case LC_SEGMENT:
		return "mach0_segment";
	case LC_SEGMENT_64:
		return "mach0_segment64";
	case LC_SEGMENT_SPLIT_INFO:
		return "mach0_segment_split_info_command";
	case LC_SOURCE_VERSION:
		return "mach0_source_version_command";
	case LC_SUB_FRAMEWORK:
		return NULL;
	case LC_SUB_UMBRELLA:
		return NULL;
	case LC_SUB_CLIENT:
		return NULL;
	case LC_SUB_LIBRARY:
		return NULL;
	case LC_SYMTAB:
		return "mach0_symtab_command";
	case LC_SYMSEG:
		return NULL;
	case LC_TWOLEVEL_HINTS:
		return NULL;
	case LC_UUID:
		return "mach0_uuid_command";
	case LC_VERSION_MIN_MACOSX:
	case LC_VERSION_MIN_IPHONEOS:
	case LC_VERSION_MIN_TVOS:
	case LC_VERSION_MIN_WATCHOS:
		return "mach0_version_min_command";
	case LC_THREAD:
		return NULL;
	case LC_UNIXTHREAD:
		return "mach0_unixthread_command";
	}
	return NULL;
}

static void load_command_fini(void *element, RZ_UNUSED void *user) {
	struct mach0_load_command_t *lc = element;
	if (!lc->has_data) {
		return;
	}
	switch (lc->cmd) {
	case LC_BUILD_VERSION:
		rz_vector_free(lc->build_version.tools);
		break;
	case LC_ID_DYLIB:
	case LC_LOAD_DYLIB:
	case LC_LOAD_WEAK_DYLIB:
	case LC_REEXPORT_DYLIB:
	case LC_LAZY_LOAD_DYLIB:
	case LC_LOAD_UPWARD_DYLIB:
		free(lc->dylib.name);
		break;
	case LC_LOAD_DYLINKER:
	case LC_ID_DYLINKER:
	case LC_DYLD_ENVIRONMENT:
		free(lc->dylinker.name);
		break;
	case LC_SEGMENT:
	case LC_SEGMENT_64:
		rz_vector_free(lc->segment.sections);
		break;
	case LC_RPATH:
		free(lc->rpath.path);
		break;
	case LC_LOADFVMLIB:
	case LC_IDFVMLIB:
		free(lc->fvmlib.name);
		break;
	case LC_FVMFILE:
		free(lc->fvmfile.name);
		break;
	case LC_IDENT:
	case LC_LINKER_OPTION:
		rz_pvector_free(lc->strings.strings);
		break;
	case LC_PREBOUND_DYLIB:
		free(lc->prebound_dylib.name);
		break;
	case LC_SUB_FRAMEWORK:
	case LC_SUB_UMBRELLA:
	case LC_SUB_CLIENT:
	case LC_SUB_LIBRARY:
		free(lc->sub.name);
		break;
	case LC_FILESET_ENTRY:
		free(lc->fileset_entry.entry_id);
		break;
	case LC_TARGET_TRIPLE:
		free(lc->target_triple.triple);
		break;
	default:
		break;
	}
}

static void export_fini(void *element, RZ_UNUSED void *user) {
	struct mach0_export_t *export = element;
	free(export->name);
}

/**
 * \brief Reads the string stored at \p name_offset within the load command \p lc
 */
static char *mach0_read_load_command_string(RzBuffer *b, const struct mach0_load_command_t *lc, ut32 name_offset) {
	if (name_offset >= lc->cmdsize) {
		return NULL;
	}
	return rz_buf_get_nstring(b, lc->offset + name_offset, lc->cmdsize - name_offset, false);
}

/**
 * \brief Reads up to \p max_count NUL terminated strings stored after the first \p header_size bytes of \p lc
 *
 * The strings are bound to cmdsize and the reading stops at the first empty string (i.e. the padding).
 */
static RzPVector /*<char *>*/ *mach0_read_load_command_strings(RzBuffer *b, const struct mach0_load_command_t *lc, ut64 header_size, ut64 max_count) {
	RzPVector *strings = rz_pvector_new(free);
	if (!strings) {
		return NULL;
	}
	const ut64 buf_size = rz_buf_size(b);
	ut64 str_offset = header_size;
	for (ut64 i = 0; i < max_count && str_offset < lc->cmdsize && lc->offset + str_offset < buf_size; i++) {
		char *str = rz_buf_get_nstring(b, lc->offset + str_offset, lc->cmdsize - str_offset, false);
		if (RZ_STR_ISEMPTY(str) || !rz_pvector_push(strings, str)) {
			free(str);
			break;
		}
		str_offset += strlen(str) + 1;
	}
	return strings;
}

/**
 * \brief Parses the sections that follows a segment load command
 */
static RzVector /*<struct MACH0_(section)>*/ *mach0_parse_segment_sections(RzBuffer *b, const struct mach0_load_command_t *lc, bool big_endian) {
	const ut32 nsects = lc->segment.command.nsects;
	const ut64 sections_size = (ut64)nsects * MACH0_SECTION_SIZE;
	if (sections_size > lc->cmdsize || MACH0_SEGMENT_COMMAND_SIZE + sections_size > lc->cmdsize) {
		return NULL;
	}
	RzVector *sections = rz_vector_new(sizeof(struct MACH0_(section)), NULL, NULL);
	if (!sections || !rz_vector_reserve(sections, nsects)) {
		rz_vector_free(sections);
		return NULL;
	}
	ut64 offset = lc->offset + MACH0_SEGMENT_COMMAND_SIZE;
	for (ut32 i = 0; i < nsects; i++) {
		struct MACH0_(section) sect = { 0 };
		if (!mach0_init_section(b, &offset, &sect, big_endian)) {
			break;
		}
		rz_vector_push(sections, &sect);
	}
	return sections;
}

/**
 * \brief Parses the command specific data of a load command and stores it into \p lc
 */
static void parse_load_command_data(struct MACH0_(obj_t) * bin, RzBuffer *buf, struct mach0_load_command_t *lc) {
	RzBuffer *b = buf;
	const bool be = bin->big_endian;
	ut64 offset = lc->offset;

	switch (lc->cmd) {
	case LC_BUILD_VERSION: {
		struct load_command hdr = { 0 };
		if (!mach0_init_build_version_command(b, &offset, &hdr,
			    &lc->build_version.platform, &lc->build_version.minos,
			    &lc->build_version.sdk, &lc->build_version.ntools, be)) {
			return;
		}
		lc->build_version.tools = rz_vector_new(sizeof(struct mach0_build_tool_t), NULL, NULL);
		if (!lc->build_version.tools) {
			return;
		}
		// the tools are stored after the command, within cmdsize.
		for (ut32 k = 0; k < lc->build_version.ntools; k++) {
			const ut64 tool_offset = MACH0_BUILD_VERSION_COMMAND_SIZE + (ut64)k * MACH0_BUILD_TOOL_VERSION_SIZE;
			if (tool_offset >= lc->cmdsize) {
				break;
			}
			struct mach0_build_tool_t tool = { 0 };
			offset = lc->offset + tool_offset;
			if (!rz_buf_read_ble32_offset(b, &offset, &tool.tool, be)) {
				break;
			}
			tool.has_version = (tool_offset + sizeof(tool.tool)) < lc->cmdsize &&
				rz_buf_read_ble32_offset(b, &offset, &tool.version, be);
			rz_vector_push(lc->build_version.tools, &tool);
			if (!tool.has_version) {
				break;
			}
		}
		lc->has_data = true;
		break;
	}
	case LC_MAIN:
		lc->has_data = mach0_init_entry_point_command(b, &offset, &lc->entry_point, be);
		break;
	case LC_ID_DYLIB:
	case LC_LOAD_DYLIB:
	case LC_LOAD_WEAK_DYLIB:
	case LC_REEXPORT_DYLIB:
	case LC_LAZY_LOAD_DYLIB:
	case LC_LOAD_UPWARD_DYLIB: {
		struct dylib_command dl = { 0 };
		if (!mach0_init_dylib_command(b, &offset, &dl, be)) {
			return;
		}
		lc->dylib.dylib = dl.dylib;
		lc->dylib.name = mach0_read_load_command_string(b, lc, dl.dylib.name);
		if (dl.dylib.name == DYLIB_USE_NAME_OFFSET && dl.dylib.timestamp == DYLIB_USE_MARKER) {
			// dylib_use_command: the flags follow the compatibility version
			lc->dylib.is_use_command = rz_buf_read_ble32_offset(b, &offset, &lc->dylib.use_flags, be);
		}
		lc->has_data = true;
		break;
	}
	case LC_LOAD_DYLINKER:
	case LC_ID_DYLINKER:
	case LC_DYLD_ENVIRONMENT:
		if (!mach0_init_dylinker_command(b, &offset, &lc->dylinker.command, be)) {
			return;
		}
		lc->dylinker.name = mach0_read_load_command_string(b, lc, lc->dylinker.command.name);
		lc->has_data = true;
		break;
	case LC_UUID:
		lc->has_data = mach0_init_uuid_command(b, &offset, &lc->uuid, be);
		break;
	case LC_SEGMENT:
	case LC_SEGMENT_64:
		if (!mach0_init_segment_command(b, &offset, &lc->segment.command, be)) {
			return;
		}
		lc->segment.sections = mach0_parse_segment_sections(b, lc, be);
		lc->has_data = true;
		break;
	case LC_RPATH:
		if (!mach0_init_rpath_command(b, &offset, &lc->rpath.command, be)) {
			return;
		}
		lc->rpath.path = mach0_read_load_command_string(b, lc, lc->rpath.command.path);
		lc->has_data = true;
		break;
	case LC_ENCRYPTION_INFO:
	case LC_ENCRYPTION_INFO_64:
		lc->has_data = mach0_init_encryption_info_command(b, &offset, &lc->encryption_info, be);
		break;
	case LC_CODE_SIGNATURE:
	case LC_SEGMENT_SPLIT_INFO:
	case LC_FUNCTION_STARTS:
	case LC_DATA_IN_CODE:
	case LC_DYLIB_CODE_SIGN_DRS:
	case LC_LINKER_OPTIMIZATION_HINT:
	case LC_DYLD_EXPORTS_TRIE:
	case LC_DYLD_CHAINED_FIXUPS:
	case LC_ATOM_INFO:
	case LC_FUNCTION_VARIANTS:
	case LC_FUNCTION_VARIANT_FIXUPS:
	case LC_LAZY_LOAD_DYLIB_INFO:
		lc->has_data = mach0_init_linkedit_data_command(b, &offset, &lc->linkedit, be);
		break;
	case LC_SYMTAB:
		lc->has_data = mach0_init_symtab_command(b, &offset, &lc->symtab, be);
		break;
	case LC_DYSYMTAB:
		lc->has_data = mach0_init_dysymtab_command(b, &offset, &lc->dysymtab, be);
		break;
	case LC_DYLD_INFO:
	case LC_DYLD_INFO_ONLY:
		lc->has_data = mach0_init_dyld_info_command(b, &offset, &lc->dyld_info, be);
		break;
	case LC_VERSION_MIN_MACOSX:
	case LC_VERSION_MIN_IPHONEOS:
	case LC_VERSION_MIN_TVOS:
	case LC_VERSION_MIN_WATCHOS:
		lc->has_data = mach0_init_version_min_command(b, &offset, &lc->version_min, be);
		break;
	case LC_SOURCE_VERSION:
		lc->has_data = mach0_init_source_version_command(b, &offset, &lc->source_version, be);
		break;
	case LC_THREAD:
	case LC_UNIXTHREAD:
		lc->has_data = mach0_init_thread_command(b, &offset, &lc->thread.command, be) &&
			rz_buf_read_ble32_offset(b, &offset, &lc->thread.flavor, be) &&
			rz_buf_read_ble32_offset(b, &offset, &lc->thread.count, be);
		break;
	case LC_SYMSEG:
		lc->has_data = mach0_init_symseg_command(b, &offset, &lc->symseg, be);
		break;
	case LC_LOADFVMLIB:
	case LC_IDFVMLIB: {
		struct fvmlib_command fc = { 0 };
		if (!mach0_init_fvmlib_command(b, &offset, &fc, be)) {
			return;
		}
		lc->fvmlib.fvmlib = fc.fvmlib;
		lc->fvmlib.name = mach0_read_load_command_string(b, lc, fc.fvmlib.name);
		lc->has_data = true;
		break;
	}
	case LC_IDENT: {
		// obsolete: the strings follow the command header
		struct load_command hdr = { 0 };
		if (!mach0_init_load_command(b, &offset, &hdr, be)) {
			return;
		}
		lc->strings.count = 0;
		lc->strings.strings = mach0_read_load_command_strings(b, lc, sizeof(struct load_command), UT64_MAX);
		lc->has_data = lc->strings.strings != NULL;
		break;
	}
	case LC_FVMFILE:
		if (!mach0_init_fvmfile_command(b, &offset, &lc->fvmfile.command, be)) {
			return;
		}
		lc->fvmfile.name = mach0_read_load_command_string(b, lc, lc->fvmfile.command.name);
		lc->has_data = true;
		break;
	case LC_PREPAGE:
		// obsolete: the command has no data besides its header
		break;
	case LC_PREBOUND_DYLIB:
		if (!mach0_init_prebound_dylib_command(b, &offset, &lc->prebound_dylib.command, be)) {
			return;
		}
		lc->prebound_dylib.name = mach0_read_load_command_string(b, lc, lc->prebound_dylib.command.name);
		lc->has_data = true;
		break;
	case LC_ROUTINES:
	case LC_ROUTINES_64:
		lc->has_data = mach0_init_routines_command(b, &offset, &lc->routines, lc->cmd == LC_ROUTINES_64, be);
		break;
	case LC_SUB_FRAMEWORK:
	case LC_SUB_UMBRELLA:
	case LC_SUB_CLIENT:
	case LC_SUB_LIBRARY: {
		struct load_command hdr = { 0 };
		if (!mach0_init_sub_command(b, &offset, &hdr, &lc->sub.offset, be)) {
			return;
		}
		lc->sub.name = mach0_read_load_command_string(b, lc, lc->sub.offset);
		lc->has_data = true;
		break;
	}
	case LC_TWOLEVEL_HINTS:
		lc->has_data = mach0_init_twolevel_hints_command(b, &offset, &lc->twolevel_hints, be);
		break;
	case LC_PREBIND_CKSUM:
		lc->has_data = mach0_init_prebind_cksum_command(b, &offset, &lc->prebind_cksum, be);
		break;
	case LC_LINKER_OPTION: {
		struct linker_option_command lo = { 0 };
		if (!mach0_init_linker_option_command(b, &offset, &lo, be)) {
			return;
		}
		lc->strings.count = lo.count;
		lc->strings.strings = mach0_read_load_command_strings(b, lc, sizeof(struct linker_option_command), lo.count);
		lc->has_data = lc->strings.strings != NULL;
		break;
	}
	case LC_NOTE:
		lc->has_data = mach0_init_note_command(b, &offset, &lc->note, be);
		break;
	case LC_TARGET_TRIPLE:
		if (!mach0_init_target_triple_command(b, &offset, &lc->target_triple.command, be)) {
			return;
		}
		lc->target_triple.triple = mach0_read_load_command_string(b, lc, lc->target_triple.command.triple);
		lc->has_data = true;
		break;
	case LC_FILESET_ENTRY:
		if (!mach0_init_fileset_entry_command(b, &offset, &lc->fileset_entry.command, be)) {
			return;
		}
		lc->fileset_entry.entry_id = mach0_read_load_command_string(b, lc, lc->fileset_entry.command.entry_id);
		lc->has_data = true;
		break;
	default:
		break;
	}
}

/**
 * \brief Parses all the load commands and stores them into bin->load_commands
 *
 * The last load command stored is marked as invalid when its size is invalid.
 *
 * \return false when a load command is out of bounds or cannot be read
 */
static bool parse_load_commands(struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	ut64 off = sizeof(struct MACH0_(mach_header)) + bin->options.header_at;
	for (ut64 i = 0; i < bin->hdr.ncmds; i++) {
		if (off > bin->size || off + sizeof(struct load_command) > bin->size) {
			RZ_LOG_ERROR("mach0: out of bounds command\n");
			return false;
		}
		struct load_command hdr = { 0 };
		ut64 offset = off;
		if (!mach0_init_load_command(buf, &offset, &hdr, bin->big_endian)) {
			RZ_LOG_ERROR("mach0: read (lc) at 0x%08" PFMT64x "\n", off);
			return false;
		}

		struct mach0_load_command_t lc = { 0 };
		lc.offset = off;
		lc.cmd = hdr.cmd;
		lc.cmdsize = hdr.cmdsize;
		lc.is_valid = hdr.cmdsize >= 1 && off + hdr.cmdsize <= bin->size;
		if (hdr.cmdsize >= 1) {
			parse_load_command_data(bin, buf, &lc);
		}
		if (!rz_vector_push(&bin->load_commands, &lc)) {
			load_command_fini(&lc, NULL);
			return false;
		}
		if (!lc.is_valid) {
			RZ_LOG_WARN("mach0: load command %" PFMT64u " has cmdsize < 1 (0x%" PFMT64x " vs 0x%" PFMT64x ")\n", i,
				(ut64)(off + lc.cmdsize), (ut64)(bin->size));
			break;
		}
		off += hdr.cmdsize;
	}
	return true;
}

static int init_items(struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	bool is_first_thread = true;
	char tmpbuf[64];

	bin->uuidn = 0;
	bin->platform = UT32_MAX;
	bin->is_encrypted = 0;
	if (bin->hdr.sizeofcmds > bin->size) {
		RZ_LOG_WARN("mach0: hdr.sizeofcmds is bigger than the file\n");
	}

	const bool all_parsed = parse_load_commands(bin, buf);
	const size_t n_commands = rz_vector_len(&bin->load_commands);
	for (size_t i = 0; i < n_commands; i++) {
		struct mach0_load_command_t *lc = rz_vector_index_ptr(&bin->load_commands, i);
		if (!lc->is_valid) {
			break;
		}
		const ut64 off = lc->offset;
		struct load_command cmd = { .cmd = lc->cmd, .cmdsize = lc->cmdsize };

		sdb_num_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".offset", (ut64)i), off);
		const char *format_name = cmd_to_pf_definition(lc->cmd);
		if (format_name) {
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".format", (ut64)i), format_name);
		} else {
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".format", (ut64)i), "[4]Ed (mach_load_command_type)cmd size");
		}

		switch (lc->cmd) {
		case LC_DATA_IN_CODE:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "data_in_code");
			break;
		case LC_RPATH:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "rpath");
			break;
		case LC_SEGMENT_64:
		case LC_SEGMENT:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "segment");
			bin->nsegs++;
			if (!parse_segments(bin, buf, off)) {
				RZ_LOG_ERROR("mach0: error parsing segment\n");
				bin->nsegs--;
				return false;
			}
			break;
		case LC_SYMTAB:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "symtab");
			if (!parse_symtab(bin, buf, off)) {
				RZ_LOG_ERROR("mach0: error parsing symtab\n");
				return false;
			}
			break;
		case LC_DYSYMTAB:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "dysymtab");
			if (!parse_dysymtab(bin, buf, off)) {
				RZ_LOG_ERROR("mach0: error parsing dysymtab\n");
				return false;
			}
			break;
		case LC_DYLIB_CODE_SIGN_DRS:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "dylib_code_sign_drs");
			break;
		case LC_VERSION_MIN_MACOSX:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "version_min_macosx");
			if (bin->platform == UT32_MAX) {
				bin->platform = MACH0_PLATFORM_MACOS;
			}
			break;
		case LC_VERSION_MIN_IPHONEOS:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "version_min_iphoneos");
			if (bin->platform == UT32_MAX) {
				bin->platform = MACH0_PLATFORM_IOS;
			}
			break;
		case LC_VERSION_MIN_TVOS:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "version_min_tvos");
			if (bin->platform == UT32_MAX) {
				bin->platform = MACH0_PLATFORM_TVOS;
			}
			break;
		case LC_VERSION_MIN_WATCHOS:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "version_min_watchos");
			if (bin->platform == UT32_MAX) {
				bin->platform = MACH0_PLATFORM_WATCHOS;
			}
			break;
		case LC_BUILD_VERSION:
			if (!lc->has_data) {
				break;
			}
			bin->platform = lc->build_version.platform;
			break;
		case LC_UUID:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "uuid");
			if (off + sizeof(struct uuid_command) > bin->size) {
				RZ_LOG_ERROR("mach0: UUID out of bounds\n");
				return false;
			}
			if (lc->has_data) {
				char key[128];
				char val[128];
				snprintf(key, sizeof(key) - 1, "uuid.%d", bin->uuidn++);
				rz_hex_bin2str(lc->uuid.uuid, sizeof(lc->uuid.uuid), val);
				sdb_set(bin->kv, key, val);
			}
			break;
		case LC_ENCRYPTION_INFO_64:
			/* TODO: the struct is probably different here */
		case LC_ENCRYPTION_INFO:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "encryption_info");
			if (off + sizeof(struct MACH0_(encryption_info_command)) > bin->size) {
				RZ_LOG_ERROR("mach0: encryption info out of bounds\n");
				return false;
			}
			if (lc->has_data) {
				bin->is_encrypted = lc->encryption_info.cryptid;
				sdb_set(bin->kv, "crypto", "true");
				sdb_num_set(bin->kv, "cryptid", lc->encryption_info.cryptid);
				sdb_num_set(bin->kv, "cryptoff", lc->encryption_info.cryptoff);
				sdb_num_set(bin->kv, "cryptsize", lc->encryption_info.cryptsize);
				sdb_num_set(bin->kv, "cryptheader", off);
			}
			break;
		case LC_LOAD_DYLINKER: {
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "dylinker");
			RZ_FREE(bin->intrp);
			if (off + sizeof(struct dylinker_command) > bin->size) {
				RZ_LOG_ERROR("mach0: Cannot parse dylinker command\n");
				return false;
			}
			if (!lc->has_data) {
				RZ_LOG_ERROR("mach0: read (LC_LOAD_DYLINKER) at 0x%08" PFMT64x "\n", off);
			} else {
				bin->intrp = rz_str_dup(lc->dylinker.name);
			}
		} break;
		case LC_MAIN:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "main");

			if (!is_first_thread) {
				RZ_LOG_ERROR("mach0: LC_MAIN with other threads\n");
				return false;
			}
			if (off + sizeof(struct entry_point_command) > bin->size || !lc->has_data) {
				RZ_LOG_ERROR("mach0: invalid command size for main\n");
				return false;
			}

			bin->entry = lc->entry_point.entryoff;
			bin->main_cmd = cmd;

			sdb_num_set(bin->kv, "mach0.entry.offset", off + sizeof(struct load_command));
			sdb_num_set(bin->kv, "stacksize", lc->entry_point.stacksize);

			is_first_thread = false;
			break;
		case LC_UNIXTHREAD:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "unixthread");
			if (!is_first_thread) {
				RZ_LOG_ERROR("mach0: LC_UNIXTHREAD with other threads\n");
				return false;
			}
			// fallthrough
		case LC_THREAD:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "thread");
			if (!parse_thread(bin, buf, &cmd, off, is_first_thread)) {
				RZ_LOG_ERROR("mach0: Cannot parse thread\n");
				return false;
			}
			is_first_thread = false;
			break;
		case LC_LOAD_DYLIB:
		case LC_LOAD_WEAK_DYLIB:
		case LC_LAZY_LOAD_DYLIB:
		case LC_LOAD_UPWARD_DYLIB:
		case LC_REEXPORT_DYLIB:
			// the library ordinals count all of these commands, in order
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), lc->cmd == LC_REEXPORT_DYLIB ? "dylib" : "load_dylib");
			if (!add_library(bin, lc->has_data ? lc->dylib.name : NULL)) {
				RZ_LOG_ERROR("mach0: Cannot parse dylib\n");
				return false;
			}
			break;
		case LC_LOADFVMLIB:
			// fixed VM shared libraries (NeXTSTEP)
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "load_fvmlib");
			if (!add_library(bin, lc->has_data ? lc->fvmlib.name : NULL)) {
				RZ_LOG_ERROR("mach0: Cannot parse fvmlib\n");
				return false;
			}
			break;
		case LC_DYLD_INFO:
		case LC_DYLD_INFO_ONLY:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "dyld_info");
			free(bin->dyld_info);
			bin->dyld_info = calloc(1, sizeof(struct dyld_info_command));
			if (bin->dyld_info) {
				if (off + sizeof(struct dyld_info_command) > bin->size) {
					RZ_LOG_ERROR("mach0: Cannot parse dyldinfo\n");
					RZ_FREE(bin->dyld_info);
					return false;
				}
				ut64 offset = off;
				if (!mach0_init_dyld_info_command(buf, &offset, bin->dyld_info, bin->big_endian)) {
					RZ_FREE(bin->dyld_info);
					RZ_LOG_ERROR("mach0: read (LC_DYLD_INFO) at 0x%08" PFMT64x "\n", off);
				}
			}
			break;
		case LC_CODE_SIGNATURE:
			parse_signature(bin, buf, off);
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "signature");
			/* ut32 dataoff
			// ut32 datasize */
			break;
		case LC_SOURCE_VERSION:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "version");
			/* uint64_t  version;  */
			/* A.B.C.D.E packed as a24.x10.c10.d10.e10 */
			break;
		case LC_SEGMENT_SPLIT_INFO:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "split_info");
			/* TODO */
			break;
		case LC_FUNCTION_STARTS:
			sdb_set(bin->kv, rz_strf(tmpbuf, "mach0_cmd_%" PFMT64u ".cmd", (ut64)i), "function_starts");
			if (!parse_function_starts(bin, buf, off)) {
				RZ_LOG_ERROR("mach0: Cannot parse LC_FUNCTION_STARTS\n");
			}
			break;
		default:
			// RZ_LOG_ERROR("mach0: Unknown header command %x\n", lc->cmd);
			break;
		}
	}
	if (!all_parsed) {
		return false;
	}

	// these commands require all the segments to be already parsed
	bool has_chained_fixups = false;
	for (size_t i = 0; i < n_commands; i++) {
		const struct mach0_load_command_t *lc = rz_vector_index_ptr(&bin->load_commands, i);
		if (!lc->is_valid) {
			break;
		}
		switch (lc->cmd) {
		case LC_DYLD_CHAINED_FIXUPS:
			if (lc->has_data) {
				has_chained_fixups = MACH0_(parse_chained_fixups)(bin, buf, lc->linkedit.dataoff, lc->linkedit.datasize);
			}
			break;
		default:
			break;
		}
	}

	if (!has_chained_fixups && bin->hdr.cputype == CPU_TYPE_ARM64 &&
		(bin->hdr.cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
		// clang-format off
		MACH0_(reconstruct_chained_fixups_from_threaded)(bin, buf);
		// clang-format on
	}
	return true;
}

static bool add_export(struct MACH0_(obj_t) * bin, const char *name, ut64 flags, ut64 offset) {
	struct mach0_export_t export = {
		.name = rz_str_dup(name),
		.flags = flags,
		.offset = offset,
	};
	if (!export.name || !rz_vector_push(&bin->exports, &export)) {
		free(export.name);
		return false;
	}
	return true;
}

// exports tries are expected to be shallow, this limits the recursion while visiting malformed ones
#define EXPORT_TRIE_MAX_DEPTH 4096

static bool export_trie_node_match(const RzTrieNode *n, const void *key, size_t idx) {
	const ExportTrieNode *node = n->data;
	const ExportTrieEdge *edge = key;
	return node && node->node_offset == edge[idx].node_offset && !rz_str_cmp(node->label, edge[idx].label, -1);
}

static void export_trie_node_init(RzTrieNode *n, const void *key, size_t idx) {
	const ExportTrieEdge *edge = key;
	ExportTrieNode *node = RZ_NEW0(ExportTrieNode);
	if (!node) {
		return;
	}
	node->label = rz_str_dup(edge[idx].label);
	node->node_offset = edge[idx].node_offset;
	node->depth = edge[idx].depth;
	n->data = node;
}

static void export_trie_node_free(RzTrieNode *n) {
	ExportTrieNode *node = n->data;
	if (node) {
		free(node->label);
		free(node);
	}
	n->data = NULL;
}

/**
 * \brief Adds a child to \p parent for the edge \p edge
 */
static RzTrieNode *export_trie_add_child(RzTrie *trie, RzTrieNode *parent, const ExportTrieEdge *edge) {
	// insert a key of a single element by using parent as the root of the trie
	RzTrie subtrie = *trie;
	subtrie.root = parent;
	RzTrieNode *child = rz_trie_insert(&subtrie, edge, 1, NULL, NULL);
	if (!child || !child->data) {
		return NULL;
	}
	// is_end is set only for the nodes that are exports
	child->is_end = false;
	return child;
}

/**
 * \brief Parses the export information and the edges of the trie node \p n and adds its children to \p trie
 * \return false if the trie is malformed
 */
static bool export_trie_parse_node(struct MACH0_(obj_t) * bin, RzTrie *trie, RzTrieNode *n, const ut8 *data, ut64 size,
	RzSetU *visited, RzPVector /*<RzTrieNode *>*/ *children) {
	ExportTrieNode *node = n->data;
	ut8 *p = (ut8 *)data + node->node_offset;
	ut8 *end = (ut8 *)data + size;

	ut64 len = read_uleb128(&p, end);
	if (len == UT64_MAX) {
		return false;
	}
	if (len) {
		node->flags = read_uleb128(&p, end);
		if (node->flags == UT64_MAX) {
			return false;
		}
		node->offset = read_uleb128(&p, end);
		if (node->offset == UT64_MAX) {
			return false;
		}
		node->is_reexport = node->flags & EXPORT_SYMBOL_FLAGS_REEXPORT;
		node->has_resolver = node->flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER;
		if (node->has_resolver) {
			ut64 resolver = read_uleb128(&p, end);
			if (resolver == UT64_MAX) {
				return false;
			}
			node->resolver = resolver + bin->options.header_at;
		} else if (node->is_reexport) {
			// TODO: handle the name of the reexported symbol
			p += strlen((char *)p) + 1;
			if (p >= end) {
				return false;
			}
		}
		if (!node->is_reexport) {
			node->offset += bin->options.header_at;
		}
		node->is_export = true;
		n->is_end = true;
	}

	ut64 child_count = read_uleb128(&p, end);
	if (child_count == UT64_MAX) {
		return false;
	}
	for (ut64 i = 0; i < child_count; i++) {
		ExportTrieEdge edge = {
			.label = (const char *)p,
			.depth = node->depth + 1,
		};
		p += strlen(edge.label) + 1;
		if (p >= end) {
			return false;
		}
		edge.node_offset = read_uleb128(&p, end);
		if (edge.node_offset == UT64_MAX || edge.node_offset >= size ||
			edge.depth > EXPORT_TRIE_MAX_DEPTH || rz_set_u_contains(visited, edge.node_offset)) {
			// out of bounds, too deep or a node reachable more than once (i.e. loops)
			return false;
		}
		rz_set_u_add(visited, edge.node_offset);
		RzTrieNode *child = export_trie_add_child(trie, n, &edge);
		if (!child || !rz_pvector_push(children, child)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Parses the exports trie in \p data into a RzTrie mirroring it
 *
 * Each RzTrieNode corresponds to a node of the exports trie and holds an ExportTrieNode;
 * the children keep the same order as in the exports trie.
 * On malformed tries the nodes parsed until the error are kept.
 */
static RzTrie *export_trie_parse(struct MACH0_(obj_t) * bin, const ut8 *data, ut64 size) {
	RzTrie *trie = rz_trie_new(export_trie_node_match, export_trie_node_init, export_trie_node_free);
	if (!trie) {
		return NULL;
	}
	ExportTrieNode *root = RZ_NEW0(ExportTrieNode);
	if (!root) {
		rz_trie_free(trie);
		return NULL;
	}
	trie->root->data = root;

	RzSetU *visited = rz_set_u_new();
	RzPVector *stack = rz_pvector_new(NULL);
	RzPVector *children = rz_pvector_new(NULL);
	if (!visited || !stack || !children) {
		goto end;
	}
	rz_set_u_add(visited, 0);
	rz_pvector_push(stack, trie->root);
	while (!rz_pvector_empty(stack)) {
		RzTrieNode *n = rz_pvector_pop(stack);
		rz_pvector_clear(children);
		bool valid = export_trie_parse_node(bin, trie, n, data, size, visited, children);
		// push the children in reverse order, to visit the nodes in the same order of the exports trie
		for (size_t i = rz_pvector_len(children); i > 0; i--) {
			rz_pvector_push(stack, rz_pvector_at(children, i - 1));
		}
		if (!valid) {
			RZ_LOG_ERROR("mach0: malformed export trie\n");
			break;
		}
	}

end:
	rz_set_u_free(visited);
	rz_pvector_free(stack);
	rz_pvector_free(children);
	return trie;
}

static void export_trie_visit_pre(RzTrieNode *n, void *user) {
	ExportTrieVisitCtx *ctx = user;
	const ExportTrieNode *node = n->data;
	size_t name_length = rz_strbuf_length(&ctx->name);
	rz_vector_push(&ctx->name_lengths, &name_length);
	if (!node) {
		return;
	}
	if (node->label) {
		rz_strbuf_append(&ctx->name, node->label);
	}
	if (!node->is_export || node->is_reexport) {
		return;
	}
	if (ctx->collect) {
		if (n == ctx->root) {
			// an export without a name; stop collecting the exports, but keep counting them.
			RZ_LOG_ERROR("mach0: malformed export trie\n");
			ctx->collect = false;
		} else {
			const char *name = rz_strbuf_get(&ctx->name);
			if (node->has_resolver) {
				char *stub_name = rz_str_newf("stub.%s", name);
				add_export(ctx->bin, stub_name, node->flags, node->offset);
				add_export(ctx->bin, name, node->flags, node->resolver);
				free(stub_name);
			} else {
				add_export(ctx->bin, name, node->flags, node->offset);
			}
		}
	}
	ctx->count += node->has_resolver ? 2 : 1;
}

static void export_trie_visit_post(RzTrieNode *n, void *user) {
	ExportTrieVisitCtx *ctx = user;
	size_t name_length = 0;
	rz_vector_pop(&ctx->name_lengths, &name_length);
	rz_strbuf_slice(&ctx->name, 0, name_length);
}

/**
 * \brief Parses the exports trie pointed by LC_DYLD_INFO and stores the exports into bin->exports
 */
static void parse_exports(struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	if (!bin->dyld_info) {
		return;
	}
	ut64 size = bin->dyld_info->export_size;
	ut64 buf_size = rz_buf_size(buf);
	// the export offset is relative to the symbols offset (dyld sub-caches can be larger than 4 GiB)
	if (UT64_ADD_OVFCHK(bin->dyld_info->export_off, bin->options.symbols_off)) {
		return;
	}
	const ut64 export_off = (ut64)bin->dyld_info->export_off + bin->options.symbols_off;
	// check the bounds before allocating: export_size comes from the file
	if (!size || size >= SIZE_MAX || export_off > buf_size || size > buf_size - export_off) {
		return;
	}
	// NUL terminated, to safely read the labels
	ut8 *data = calloc(size + 1, 1);
	if (!data) {
		return;
	}
	ut64 offset = export_off;
	if (!rz_buf_read_offset(buf, &offset, data, size)) {
		free(data);
		return;
	}
	RzTrie *trie = export_trie_parse(bin, data, size);
	free(data);
	if (!trie) {
		return;
	}

	ExportTrieVisitCtx ctx = {
		.bin = bin,
		.root = trie->root,
		.collect = true,
	};
	rz_strbuf_init(&ctx.name);
	rz_vector_init(&ctx.name_lengths, sizeof(size_t), NULL, NULL);
	rz_trie_dfs(trie->root, export_trie_visit_pre, NULL, export_trie_visit_post, &ctx);
	rz_strbuf_fini(&ctx.name);
	rz_vector_fini(&ctx.name_lengths);
	rz_trie_free(trie);
	bin->exports_count = ctx.count;
}

static void init_entrypoint(struct MACH0_(obj_t) * bin) {
	ut64 ea = entry_to_vaddr(bin);
	if (ea == 0 || ea == UT64_MAX) {
		return;
	}
	bin->entrypoint.addr = ea;
	bin->entrypoint.offset = MACH0_(vaddr_to_paddr)(bin, ea);
	bin->entrypoint.haddr = sdb_num_get(bin->kv, "mach0.entry.offset");
	bin->has_entrypoint = true;
	sdb_num_set(bin->kv, "mach0.entry.vaddr", bin->entrypoint.addr);
	sdb_num_set(bin->kv, "mach0.entry.paddr", bin->entry);
}

/**
 * \brief Finds main via the first call after the entrypoint.
 * XXX: X86 only and hacky! Used only when LC_MAIN points to the virtual address 0 (entryoff and base virtual address are 0).
 */
static ut64 find_main_fallback(struct MACH0_(obj_t) * bin, RzBuffer *buf) {
	ut8 b[MACH0_MAIN_FALLBACK_READ_SIZE];
	// LC_MAIN entryoff is an offset from the base virtual address
	const ut64 entry_vaddr = bin->entry + bin->baddr;
	ut64 entry_paddr = 0;
	if (!MACH0_(vaddr_to_paddr_checked)(bin, entry_vaddr, &entry_paddr) ||
		entry_paddr > bin->size || sizeof(b) > bin->size - entry_paddr) {
		return UT64_MAX;
	}
	ut64 offset = entry_paddr;
	if (!rz_buf_read_offset(buf, &offset, b, sizeof(b))) {
		return UT64_MAX;
	}
	for (int i = 0; i < MACH0_MAIN_FALLBACK_SCAN_SIZE; i++) {
		if (b[i] == X86_CALL_REL32_OPCODE && !b[i + 3] && !b[i + 4]) {
			st32 delta = (st32)rz_read_le32(b + i + 1);
			// virtual address of the target of the call
			return entry_vaddr + i + X86_CALL_REL32_SIZE + delta;
		}
	}
	return entry_vaddr;
}

static bool init(struct MACH0_(obj_t) * mo, RzBuffer *buf) {
	if (!init_hdr(mo, buf)) {
		return false;
	}
	if (!init_items(mo, buf)) {
		RZ_LOG_ERROR("mach0: cannot initialize items\n");
	}
	mo->baddr = MACH0_(get_baddr)(mo);
	parse_exports(mo, buf);
	init_entrypoint(mo);
	if (mo->main_cmd.cmd == LC_MAIN && !(mo->entry + mo->baddr)) {
		mo->main_fallback = find_main_fallback(mo, buf);
	}
	// the chained pointers and the relocations depend on the base virtual address
	MACH0_(parse_chained_fixups_pointers)(mo, buf);
	MACH0_(parse_relocs)(mo, buf);
	MACH0_(parse_patches)(mo);
	return true;
}

/**
 * \brief Frees the Mach-O object and all the parsed data owned by it
 * \param mo Mach-O object to free, can be NULL
 */
RZ_IPI void MACH0_(mach0_free)(RZ_OWN RZ_NULLABLE struct MACH0_(obj_t) * mo) {
	if (!mo) {
		return;
	}

	size_t i;
	if (mo->symbols) {
		for (i = 0; !mo->symbols[i].last; i++) {
			free(mo->symbols[i].name);
		}
		free(mo->symbols);
	}
	free(mo->segs);
	free(mo->sects);
	free(mo->symtab);
	free(mo->symstr);
	free(mo->indirectsyms);
	rz_pvector_fini(&mo->imports_by_ord);
	if (mo->imports_by_name) {
		ht_pp_free(mo->imports_by_name);
	}
	free(mo->dyld_info);
	free(mo->toc);
	free(mo->modtab);
	free(mo->libs);
	free(mo->func_start);
	free(mo->signature);
	free(mo->intrp);
	free(mo->compiler);
	rz_vector_fini(&mo->load_commands);
	rz_vector_fini(&mo->exports);
	struct mach0_chained_fixups_t *cf = &mo->chained_fixups;
	if (cf->starts) {
		for (i = 0; i < cf->starts_count; i++) {
			if (cf->starts[i]) {
				free(cf->starts[i]->page_start);
				free(cf->starts[i]->chain_starts);
				free(cf->starts[i]);
			}
		}
		free(cf->starts);
	}
	rz_vector_fini(&cf->imports);
	rz_vector_fini(&cf->fixups);
	free(cf->symbols);
	rz_pvector_free(mo->patchable_relocs);
	rz_skiplist_free(mo->relocs);
	rz_hash_free(mo->hash);
	rz_vector_fini(&mo->patches);
	code_signature_fini(&mo->code_signature);
	rz_pvector_free(mo->sections_cache);
	sdb_free(mo->kv);
	free(mo);
}

/**
 * \brief Initializes \p options with the default Mach-O loading options
 * \param options Options to initialize
 */
RZ_IPI void MACH0_(opts_set_default)(RZ_NONNULL RZ_OUT struct MACH0_(opts_t) * options) {
	rz_return_if_fail(options);
	options->header_at = 0;
	options->symbols_off = 0;
	options->patch_relocs = true;
}

/**
 * \brief Parses the mach0 binary contained in \p buf
 * \param buf Buffer containing the Mach-O binary, which is not referenced by the returned object
 * \param options Loading options; the defaults are used when NULL
 * \return The parsed Mach-O object, to be freed with MACH0_(mach0_free)(), or NULL on failure
 *
 * All the information of the binary is parsed here only once and stored in the returned object;
 * all the other MACH0_() apis use the parsed information without reading again the buffer.
 */
RZ_IPI RZ_OWN struct MACH0_(obj_t) * MACH0_(new_buf)(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_BORROW RZ_NULLABLE struct MACH0_(opts_t) * options) {
	rz_return_val_if_fail(buf, NULL);
	struct MACH0_(obj_t) *bin = RZ_NEW0(struct MACH0_(obj_t));
	if (!bin) {
		return NULL;
	}
	bin->main_addr = UT64_MAX;
	bin->main_fallback = UT64_MAX;
	bin->kv = sdb_new(NULL, "bin.mach0", 0);
	bin->hash = rz_hash_new();
	bin->size = rz_buf_size(buf);
	rz_pvector_init(&bin->imports_by_ord, NULL);
	rz_vector_init(&bin->load_commands, sizeof(struct mach0_load_command_t), load_command_fini, NULL);
	rz_vector_init(&bin->exports, sizeof(struct mach0_export_t), export_fini, NULL);
	rz_vector_init(&bin->chained_fixups.fixups, sizeof(struct mach0_chained_fixup_t), NULL, NULL);
	rz_vector_init(&bin->patches, sizeof(struct mach0_patch_t), NULL, NULL);
	code_signature_init(&bin->code_signature);
	if (options) {
		bin->options = *options;
	}
	if (!init(bin, buf)) {
		MACH0_(mach0_free)(bin);
		return NULL;
	}
	return bin;
}

static int prot2perm(int x) {
	int r = 0;
	if (x & VM_PROT_READ) {
		r |= RZ_PERM_R;
	}
	if (x & VM_PROT_WRITE) {
		r |= RZ_PERM_W;
	}
	if (x & VM_PROT_EXECUTE) {
		r |= RZ_PERM_X;
	}
	return r;
}

static bool __isDataSection(RzBinSection *sect) {
	if (strstr(sect->name, "_cstring")) {
		return true;
	}
	if (strstr(sect->name, "_objc_methname")) {
		return true;
	}
	if (strstr(sect->name, "_objc_classname")) {
		return true;
	}
	if (strstr(sect->name, "_objc_methtype")) {
		return true;
	}
	return false;
}

/**
 * \brief Returns the maps of the binary without the patched relocs
 * \param bin Mach-O object
 * \param boffset Offset of the Mach-O within the file (relevant for fat binaries)
 * \return A vector of RzBinMap, or NULL on failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinMap *>*/ *MACH0_(get_maps_unpatched)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 boffset) {
	rz_return_val_if_fail(bin, NULL);
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	if (!ret) {
		return NULL;
	}
	for (size_t i = 0; i < bin->nsegs; i++) {
		const struct MACH0_(segment_command) *seg = &bin->segs[i];
		if (!seg->initprot) {
			continue;
		}
		RzBinMap *map = RZ_NEW0(RzBinMap);
		if (!map) {
			break;
		}
		map->psize = seg->vmsize;
		map->vaddr = seg->vmaddr;
		map->vsize = seg->vmsize;
		map->name = rz_str_ndup(seg->segname, MACH0_NAME_SIZE);
		rz_str_filter(map->name);
		map->perm = prot2perm(seg->initprot);
		// boffset is relevant for fatmach0 where the mach0 is located boffset into the whole file
		// the rebasing vfile above however is based at the mach0 already
		map->paddr = seg->fileoff + boffset;
		rz_pvector_push(ret, map);
	}
	return ret;
}

/**
 * \brief Whether any of the patches computed at parse time writes in the range [from, to]
 */
static bool is_patched_in(const struct MACH0_(obj_t) * bin, ut64 from, ut64 to) {
	const struct mach0_patch_t *patch;
	rz_vector_foreach (&bin->patches, patch) {
		if (!patch->size) {
			continue;
		}
		ut64 end = UT64_ADD_OVFCHK(patch->paddr, patch->size - 1) ? UT64_MAX : patch->paddr + patch->size - 1;
		if (patch->paddr <= to && end >= from) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Returns the maps of the binary, using the patched virtual file where the relocs are patched
 * \param bin Mach-O object
 * \param boffset Offset of the Mach-O within the file (relevant for fat binaries)
 * \return A vector of RzBinMap, or NULL on failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinMap *>*/ *MACH0_(get_maps)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 boffset) {
	rz_return_val_if_fail(bin, NULL);
	RzPVector *ret = MACH0_(get_maps_unpatched)(bin, boffset);
	if (!ret) {
		return NULL;
	}
	if (MACH0_(needs_patched_vfile)(bin)) {
		// use the patched vfile for everything from the file which is patched
		void **it;
		rz_pvector_foreach (ret, it) {
			RzBinMap *map = *it;
			if (map->vfile_name) {
				continue;
			}
			ut64 buf_addr = map->paddr - boffset;
			if (!map->psize) {
				continue;
			}
			// fileoff and the sizes come from the file: clamp the end of the range
			ut64 buf_end = UT64_ADD_OVFCHK(buf_addr, map->psize - 1) ? UT64_MAX : buf_addr + map->psize - 1;
			if (!is_patched_in(bin, buf_addr, buf_end)) {
				// avoid using the patched file if there is nothing different in this range
				continue;
			}
			map->vfile_name = rz_str_dup(MACH0_VFILE_NAME_PATCHED);
			map->paddr = buf_addr;
		}
	}
	// adds the map for the reloc targets
	rz_bin_relocs_patch_maps(ret, NULL, boffset,
		MACH0_(reloc_targets_map_base)(bin), MACH0_(reloc_targets_vfile_size)(bin),
		MACH0_VFILE_NAME_PATCHED, MACH0_VFILE_NAME_RELOC_TARGETS);
	return ret;
}

/**
 * \brief Returns the segments and the sections of the binary
 * \param bin Mach-O object, which caches the result
 * \param boffset Offset of the Mach-O within the file (relevant for fat binaries)
 * \return A vector of RzBinSection, or NULL on failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinSection *>*/ *MACH0_(get_segments)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin, ut64 boffset) {
	rz_return_val_if_fail(bin, NULL);
	if (bin->sections_cache) {
		return rz_pvector_clone(bin->sections_cache);
	}
	RzPVector *vec = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	size_t i, j;

	if (bin->nsegs > 0) {
		struct MACH0_(segment_command) * seg;
		for (i = 0; i < bin->nsegs; i++) {
			seg = &bin->segs[i];
			if (!seg->initprot) {
				continue;
			}
			RzBinSection *s = rz_bin_section_new(NULL);
			if (!s) {
				break;
			}
			s->vaddr = seg->vmaddr;
			s->vsize = seg->vmsize;
			s->size = seg->vmsize;
			s->paddr = seg->fileoff;
			s->paddr += boffset;
			// TODO s->flags = seg->flags;
			s->name = rz_str_ndup(seg->segname, MACH0_NAME_SIZE);
			s->is_segment = true;
			rz_str_filter(s->name);
			s->perm = prot2perm(seg->initprot);
			rz_pvector_push(vec, s);
		}
	}
	if (bin->nsects > 0) {
		int last_section = RZ_MIN(bin->nsects, MACH0_MAX_SECTIONS); // maybe drop this limit?
		for (i = 0; i < last_section; i++) {
			RzBinSection *s = RZ_NEW0(RzBinSection);
			if (!s) {
				break;
			}
			s->vaddr = (ut64)bin->sects[i].addr;
			s->vsize = (ut64)bin->sects[i].size;
			s->align = (ut64)(1ULL << (bin->sects[i].align & 63));
			s->is_segment = false;
			s->size = (bin->sects[i].flags == S_ZEROFILL) ? 0 : (ut64)bin->sects[i].size;
			// The bottom byte of flags is the section type
			s->type = bin->sects[i].flags & SECTION_TYPE;
			s->flags = bin->sects[i].flags & SECTION_ATTRIBUTES;
			// XXX flags
			// sections without data in the file (e.g. S_ZEROFILL) have offset 0
			s->paddr = bin->sects[i].offset ? (ut64)bin->sects[i].offset + boffset : 0;
			int segment_index = 0;
			// s->perm =prot2perm (bin->segs[j].initprot);
			for (j = 0; j < bin->nsegs; j++) {
				if (s->vaddr >= bin->segs[j].vmaddr &&
					s->vaddr < (bin->segs[j].vmaddr + bin->segs[j].vmsize)) {
					s->perm = prot2perm(bin->segs[j].initprot);
					segment_index = j;
					break;
				}
			}
			char *section_name = rz_str_ndup(bin->sects[i].sectname, MACH0_NAME_SIZE);
			char *segment_name = rz_str_newf("%zu.%s", i, bin->segs[segment_index].segname);
			s->name = rz_str_newf("%s.%s", segment_name, section_name);
			s->is_data = __isDataSection(s);
			if (strstr(section_name, "interpos") || strstr(section_name, "__mod_")) {
				const int ws = MACH0_WORD_SIZE;
				s->layout.type = RZ_META_TYPE_DATA;
				s->layout.element_size = ws;
				s->layout.count = s->vsize / ws;
			}
			rz_pvector_push(vec, s);
			free(segment_name);
			free(section_name);
		}
	}
	bin->sections_cache = vec;
	return rz_pvector_clone(vec);
}

/**
 * \brief Converts the type of a section (S_* values) into a string
 * \param type Section type
 * \return The name of the type, or its hexadecimal value when unknown
 */
RZ_IPI RZ_OWN char *MACH0_(section_type_to_string)(ut64 type) {
	switch (type) {
	case S_REGULAR:
		return rz_str_dup("REGULAR");
	case S_ZEROFILL:
		return rz_str_dup("ZEROFILL");
	case S_CSTRING_LITERALS:
		return rz_str_dup("CSTRING_LITERALS");
	case S_4BYTE_LITERALS:
		return rz_str_dup("4BYTE_LITERALS");
	case S_LITERAL_POINTERS:
		return rz_str_dup("LITERAL_POINTERS");
	case S_NON_LAZY_SYMBOL_POINTERS:
		return rz_str_dup("NON_LAZY_SYMBOL_POINTERS");
	case S_LAZY_SYMBOL_POINTERS:
		return rz_str_dup("LAZY_SYMBOL_POINTERS");
	case S_SYMBOL_STUBS:
		return rz_str_dup("SYMBOL_STUBS");
	case S_MOD_INIT_FUNC_POINTERS:
		return rz_str_dup("MOD_INIT_FUNC_POINTERS");
	case S_MOD_TERM_FUNC_POINTERS:
		return rz_str_dup("MOD_TERM_FUNC_POINTERS");
	case S_COALESCED:
		return rz_str_dup("COALESCED");
	case S_GB_ZEROFILL:
		return rz_str_dup("GB_ZEROFILL");
	default:
		return rz_str_newf("0x%" PFMT64x, type);
	}
}

/**
 * \brief Converts the attributes of a section (S_ATTR_* values) into a list of names
 * \param flag Section flags
 * \return A list of static strings (not to be freed), one for each attribute set in \p flag
 */
RZ_IPI RZ_OWN RzList /*<char *>*/ *MACH0_(section_flag_to_rzlist)(ut64 flag) {
	RzList *flag_list = rz_list_new();
	if (flag & S_ATTR_PURE_INSTRUCTIONS) {
		rz_list_append(flag_list, "PURE_INSTRUCTIONS");
	}
	if (flag & S_ATTR_NO_TOC) {
		rz_list_append(flag_list, "NO_TOC");
	}
	if (flag & S_ATTR_SOME_INSTRUCTIONS) {
		rz_list_append(flag_list, "SOME_INSTRUCTIONS");
	}
	if (flag & S_ATTR_EXT_RELOC) {
		rz_list_append(flag_list, "EXT_RELOC");
	}
	if (flag & S_ATTR_SELF_MODIFYING_CODE) {
		rz_list_append(flag_list, "SELF_MODIFYING_CODE");
	}
	if (flag & S_ATTR_DEBUG) {
		rz_list_append(flag_list, "DEBUG");
	}
	if (flag & S_ATTR_LIVE_SUPPORT) {
		rz_list_append(flag_list, "LIVE_SUPPORT");
	}
	if (flag & S_ATTR_STRIP_STATIC_SYMS) {
		rz_list_append(flag_list, "STRIP_STATIC_SYMS");
	}
	if (flag & S_ATTR_NO_DEAD_STRIP) {
		rz_list_append(flag_list, "NO_DEAD_STRIP");
	}
	return flag_list;
}

// XXX this function is called so many times
/**
 * \brief Returns the sections of the binary (or its segments when there are no sections, like in core files)
 * \param bin Mach-O object
 * \return An array terminated by an element with \c last set, to be freed with free(), or NULL on failure
 */
RZ_IPI RZ_OWN struct section_t *MACH0_(get_sections)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	struct section_t *sections;
	char sectname[64], raw_segname[MACH0_NAME_SIZE + 1];
	size_t i, j;

	/* for core files */
	if (bin->nsects < 1 && bin->nsegs > 0) {
		const struct MACH0_(segment_command) * seg;
		if (!(sections = calloc((bin->nsegs + 1), sizeof(struct section_t)))) {
			return NULL;
		}
		for (i = 0; i < bin->nsegs; i++) {
			seg = &bin->segs[i];
			sections[i].addr = seg->vmaddr;
			sections[i].offset = seg->fileoff;
			sections[i].size = seg->vmsize;
			sections[i].vsize = seg->vmsize;
			sections[i].align = MACH0_CORE_SEGMENT_ALIGN;
			sections[i].flags = seg->flags;
			rz_strf(sectname, "%.16s", seg->segname);
			sectname[MACH0_NAME_SIZE] = 0;
			rz_str_filter(sectname);
			// hack to support multiple sections with same name
			sections[i].perm = prot2perm(seg->initprot);
			sections[i].last = 0;
		}
		sections[i].last = 1;
		return sections;
	}

	if (!bin->sects || bin->nsects < 1) {
		return NULL;
	}
	ut32 to = RZ_MIN(bin->nsects, MACH0_MAX_SECTIONS); // limit number of sections here to avoid fuzzed bins
	if (!(sections = calloc(to + 1, sizeof(struct section_t)))) {
		return NULL;
	}
	for (i = 0; i < to; i++) {
		sections[i].offset = (ut64)bin->sects[i].offset;
		sections[i].addr = (ut64)bin->sects[i].addr;
		sections[i].size = (bin->sects[i].flags == S_ZEROFILL) ? 0 : (ut64)bin->sects[i].size;
		sections[i].vsize = (ut64)bin->sects[i].size;
		sections[i].align = bin->sects[i].align;
		sections[i].flags = bin->sects[i].flags;
		rz_strf(sectname, "%.16s", bin->sects[i].sectname);
		rz_str_filter(sectname);
		rz_strf(raw_segname, "%.16s", bin->sects[i].segname);
		for (j = 0; j < bin->nsegs; j++) {
			if (sections[i].addr >= bin->segs[j].vmaddr &&
				sections[i].addr < (bin->segs[j].vmaddr + bin->segs[j].vmsize)) {
				sections[i].perm = prot2perm(bin->segs[j].initprot);
				break;
			}
		}
		snprintf(sections[i].name, sizeof(sections[i].name),
			"%d.%s.%s", (int)i, raw_segname, sectname);
		sections[i].last = 0;
	}
	sections[i].last = 1;
	return sections;
}

static bool parse_import_stub(struct MACH0_(obj_t) * bin, struct symbol_t *symbol, int idx) {
	size_t i, j, nsyms, stridx;
	const char *symstr;
	if (idx < 0) {
		return false;
	}
	symbol->offset = 0LL;
	symbol->addr = 0LL;
	symbol->name = NULL;
	symbol->is_imported = true;

	if (!bin || !bin->sects || !bin->symtab || !bin->indirectsyms || idx >= bin->nsymtab) {
		return false;
	}
	for (i = 0; i < bin->nsects; i++) {
		if ((bin->sects[i].flags & SECTION_TYPE) == S_SYMBOL_STUBS && bin->sects[i].reserved2 > 0) {
			ut64 sect_size = bin->sects[i].size;
			ut32 sect_fragment = bin->sects[i].reserved2;
			if (bin->sects[i].offset > bin->size) {
				RZ_LOG_ERROR("mach0: section offset starts way beyond the end of the file\n");
				continue;
			}
			if (sect_size > bin->size) {
				RZ_LOG_ERROR("mach0: invalid symbol table size\n");
				sect_size = bin->size - bin->sects[i].offset;
			}
			// the stubs of the section are indexed by the indirect symbols from reserved1
			const size_t first_indirect = bin->sects[i].reserved1;
			if (first_indirect >= (size_t)bin->nindirectsyms) {
				continue;
			}
			nsyms = RZ_MIN(sect_size / sect_fragment, (size_t)bin->nindirectsyms - first_indirect);
			for (j = 0; j < nsyms; j++) {
				if (idx != bin->indirectsyms[first_indirect + j]) {
					continue;
				}
				symbol->type = RZ_BIN_MACH0_SYMBOL_TYPE_LOCAL;
				const ut64 delta = (ut64)j * bin->sects[i].reserved2;
				symbol->offset = bin->sects[i].offset + delta;
				symbol->addr = bin->sects[i].addr + delta;
				symbol->size = 0;
				stridx = bin->symtab[idx].n_strx;
				if (stridx < bin->symstrlen) {
					symstr = (char *)bin->symstr + stridx;
				} else {
					symstr = "???";
				}
				// Remove the extra underscore that every import seems to have in Mach-O.
				if (*symstr == '_') {
					symstr++;
				}
				symbol->name = rz_str_dup(symstr);
				return true;
			}
		}
	}
	return false;
}

static int inSymtab(HtSP *hash, const char *name, ut64 addr) {
	bool found = false;
	char *key = rz_str_newf("%" PFMT64x ".%s", addr, name);
	ht_sp_find(hash, key, &found);
	if (found) {
		free(key);
		return true;
	}
	ht_sp_insert(hash, key, "1");
	free(key);
	return false;
}

/**
 * \brief Get a string from the string table referenced by the LC_SYMTAB command.
 * \param mo Mach-O object
 * \param stridx The index into the string table, such as n_strx from a nlist symbol entry
 * \param filter Whether to call rz_str_filter() on the string before returning
 * \return The string, or NULL if \p stridx is out of bounds or the string is not valid
 */
RZ_IPI RZ_OWN char *MACH0_(get_name)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * mo, ut32 stridx, bool filter) {
	rz_return_val_if_fail(mo, NULL);
	size_t i = 0;
	if (!mo->symstr || stridx >= mo->symstrlen) {
		return NULL;
	}
	int len = mo->symstrlen - stridx;
	const char *symstr = (const char *)mo->symstr + stridx;
	for (i = 0; i < len; i++) {
		if ((ut8)symstr[i] == MACH0_SYMBOL_NAME_END || !symstr[i]) {
			len = i;
			break;
		}
	}
	if (len > 0) {
		char *res = rz_str_ndup(symstr, len);
		if (filter) {
			rz_str_filter(res);
		}
		return res;
	}
	return NULL;
}

static void assign_export_symbol_t(struct MACH0_(obj_t) * bin, const char *name, ut64 flags, ut64 offset, void *ctx) {
	SymCtx *sym_ctx = (SymCtx *)ctx;
	int j = sym_ctx->j;
	if (j < sym_ctx->symbols_count) {
		sym_ctx->symbols[j].offset = offset;
		sym_ctx->symbols[j].addr = MACH0_(paddr_to_vaddr)(bin, offset);
		if (inSymtab(sym_ctx->hash, name, sym_ctx->symbols[j].addr)) {
			return;
		}
		sym_ctx->symbols[j].size = 0;
		sym_ctx->symbols[j].type = RZ_BIN_MACH0_SYMBOL_TYPE_EXT;
		sym_ctx->symbols[j].name = rz_str_dup(name);
		sym_ctx->j++;
	}
}

/**
 * \brief Returns the symbols of the binary
 * \param bin Mach-O object, which caches the symbols
 * \return An array terminated by an element with \c last set, owned by \p bin, or NULL on failure
 */
RZ_IPI const struct symbol_t *MACH0_(get_symbols)(RZ_BORROW RZ_NONNULL struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	struct symbol_t *symbols;
	int j = 0, s = 0, stridx = 0;
	size_t symbols_size = 0, symbols_count = 0;
	ut64 to = 0, from = 0, i = 0;

	if (bin->symbols) {
		return bin->symbols;
	}

	HtSP *hash = ht_sp_new(HT_STR_DUP, NULL, NULL);
	if (!hash) {
		return NULL;
	}

	rz_return_val_if_fail(bin, NULL);
	int n_exports = bin->exports_count;

	symbols_count = n_exports;
	j = 0; // symbol_idx

	int bits = MACH0_(get_bits_from_hdr)(&bin->hdr);
	if (bin->symtab && bin->symstr) {
		/* parse dynamic symbol table */
		// the counts come from the file: the ranges they describe are within the symbol table
		// and are clamped to it below, so a bigger count only allocates entries that are never used
		const ut64 nsymtab = bin->nsymtab;
		const ut64 count = RZ_MIN((ut64)bin->dysymtab.nextdefsym, nsymtab) + RZ_MIN((ut64)bin->dysymtab.nlocalsym, nsymtab) +
			RZ_MIN((ut64)bin->dysymtab.nundefsym, nsymtab) + nsymtab + 1;
		if (count > SIZE_MAX) {
			RZ_LOG_ERROR("mach0: detected symbols count overflow\n");
			ht_sp_free(hash);
			return NULL;
		}
		symbols_count = count;
		if (SZT_MUL_OVFCHK(symbols_count, 2)) {
			RZ_LOG_ERROR("mach0: detected symbols count overflow\n");
			ht_sp_free(hash);
			return NULL;
		}
		symbols_size = symbols_count * 2;
		symbols = RZ_NEWS0(struct symbol_t, symbols_size);
		if (!symbols) {
			ht_sp_free(hash);
			return NULL;
		}
		bin->main_addr = 0;
		for (s = 0; s < 2; s++) {
			switch (s) {
			case 0:
				from = bin->dysymtab.iextdefsym;
				to = from + bin->dysymtab.nextdefsym;
				break;
			case 1:
				from = bin->dysymtab.ilocalsym;
				to = from + bin->dysymtab.nlocalsym;
				break;
#if NOT_USED
			case 2:
				from = bin->dysymtab.iundefsym;
				to = from + bin->dysymtab.nundefsym;
				break;
#endif
			}
			if (from == to) {
				continue;
			}

			from = RZ_MIN(RZ_MAX(0, from), symbols_size);
			to = RZ_MIN(RZ_MIN(to, bin->nsymtab), symbols_size);

			const size_t maxsymbols = symbols_size;
			if (symbols_count >= maxsymbols) {
				symbols_count = maxsymbols - 1;
				RZ_LOG_WARN("mach0: symbol table is truncated\n");
			}
			for (i = from; i < to && j < symbols_count; i++, j++) {
				symbols[j].offset = MACH0_(vaddr_to_paddr)(bin, bin->symtab[i].n_value);
				symbols[j].addr = bin->symtab[i].n_value;
				symbols[j].size = 0; /* TODO: Is it anywhere? */
				symbols[j].bits = bin->symtab[i].n_desc & N_ARM_THUMB_DEF ? 16 : bits;
				symbols[j].is_imported = false;
				symbols[j].type = (bin->symtab[i].n_type & N_EXT)
					? RZ_BIN_MACH0_SYMBOL_TYPE_EXT
					: RZ_BIN_MACH0_SYMBOL_TYPE_LOCAL;
				stridx = bin->symtab[i].n_strx;
				symbols[j].name = MACH0_(get_name)(bin, stridx, false);
				symbols[j].last = false;

				const char *name = symbols[j].name;
				if (bin->main_addr == 0 && name) {
					if (!strcmp(name, "__Dmain")) {
						bin->main_addr = symbols[j].addr;
					} else if (strstr(name, "4main") && !strstr(name, "STATIC")) {
						bin->main_addr = symbols[j].addr;
					} else if (!strcmp(name, "_main")) {
						bin->main_addr = symbols[j].addr;
					} else if (!strcmp(name, "main")) {
						bin->main_addr = symbols[j].addr;
					}
				}
				if (inSymtab(hash, symbols[j].name, symbols[j].addr)) {
					free(symbols[j].name);
					symbols[j].name = NULL;
					j--;
				}
			}
		}
		to = RZ_MIN((ut32)bin->nsymtab, bin->dysymtab.iundefsym + bin->dysymtab.nundefsym);
		for (i = bin->dysymtab.iundefsym; i < to; i++) {
			if (j >= symbols_count) {
				RZ_LOG_ERROR("mach0: failed to get symbols\n");
				break;
			}
			if (parse_import_stub(bin, &symbols[j], i)) {
				symbols[j++].last = false;
			}
		}

		for (i = 0; i < bin->nsymtab && i < symbols_count; i++) {
			struct MACH0_(nlist) *st = &bin->symtab[i];
			if (st->n_type & N_STAB) {
				continue;
			}
			// 0 is for imports
			// 1 is for symbols
			// 2 is for func.eh (exception handlers?)
			int section = st->n_sect;
			if (section == 1 && j < symbols_count) {
				// check if symbol exists already
				/* is symbol */
				symbols[j].addr = st->n_value;
				symbols[j].offset = MACH0_(vaddr_to_paddr)(bin, symbols[j].addr);
				symbols[j].size = 0; /* find next symbol and crop */
				symbols[j].type = (st->n_type & N_EXT)
					? RZ_BIN_MACH0_SYMBOL_TYPE_EXT
					: RZ_BIN_MACH0_SYMBOL_TYPE_LOCAL;
				char *sym_name = MACH0_(get_name)(bin, st->n_strx, false);
				if (sym_name) {
					symbols[j].name = sym_name;
				} else {
					symbols[j].name = rz_str_newf("entry%" PFMT64u, i);
				}
				symbols[j].last = false;
				if (inSymtab(hash, symbols[j].name, symbols[j].addr)) {
					RZ_FREE(symbols[j].name);
				} else {
					j++;
				}

				const char *name = symbols[i].name;
				if (bin->main_addr == 0 && name) {
					if (name && !strcmp(name, "__Dmain")) {
						bin->main_addr = symbols[i].addr;
					} else if (name && strstr(name, "4main") && !strstr(name, "STATIC")) {
						bin->main_addr = symbols[i].addr;
					} else if (symbols[i].name && !strcmp(symbols[i].name, "_main")) {
						bin->main_addr = symbols[i].addr;
					}
				}
			}
		}
	} else if (!n_exports) {
		ht_sp_free(hash);
		return NULL;
	} else {
		if (SZT_ADD_OVFCHK(symbols_count, 1)) {
			ht_sp_free(hash);
			return NULL;
		}
		symbols_size = symbols_count + 1;
		if (!(symbols = RZ_NEWS0(struct symbol_t, symbols_size))) {
			ht_sp_free(hash);
			return NULL;
		}
	}
	if (n_exports && (symbols_count - j) >= n_exports) {
		SymCtx sym_ctx;
		sym_ctx.symbols = symbols;
		sym_ctx.j = j;
		sym_ctx.symbols_count = symbols_count;
		sym_ctx.hash = hash;
		const struct mach0_export_t *export;
		rz_vector_foreach (&bin->exports, export) {
			assign_export_symbol_t(bin, export->name, export->flags, export->offset, &sym_ctx);
		}
		j = sym_ctx.j;
	}
	ht_sp_free(hash);
	symbols[j].last = true;
	bin->symbols = symbols;
	return symbols;
}

static void imports_foreach_undefsym(struct MACH0_(obj_t) * bin, mach0_import_foreach_cb cb, void *user) {
	if (!bin->sects || !bin->symtab || !bin->symstr || !bin->indirectsyms || bin->dysymtab.nundefsym > MACH0_MAX_UNDEFINED_SYMBOLS) {
		return;
	}
	for (int i = 0; i < bin->dysymtab.nundefsym; i++) {
		int idx = bin->dysymtab.iundefsym + i;
		if (idx < 0 || idx >= bin->nsymtab) {
			RZ_LOG_WARN("mach0: imports index out of bounds. Ignoring relocs\n");
			return;
		}
		int stridx = bin->symtab[idx].n_strx;
		char *imp_name = MACH0_(get_name)(bin, stridx, false);
		if (!imp_name) {
			continue;
		}
		cb(imp_name, i, user);
	}
}

static void imports_foreach_chained(struct MACH0_(obj_t) * bin, mach0_import_foreach_cb cb, void *user) {
	size_t ci_count = MACH0_(chained_imports_count)(bin);
	for (size_t i = 0; i < ci_count; i++) {
		struct MACH0_(chained_import_t) import;
		if (!MACH0_(get_chained_import)(bin, i, &import)) {
			continue;
		}
		char *name = MACH0_(chained_import_read_symbol_name)(bin, &import);
		if (!name) {
			continue;
		}
		cb(name, i, user);
	}
}

/**
 * \brief Iterates over all the available imports
 * \param bin Mach-O object
 * \param cb Callback called for each import; the name string passed to it is not freed
 *            automatically and should either be moved or freed by \p cb itself
 * \param user User data passed to \p cb
 */
RZ_IPI void MACH0_(imports_foreach)(RZ_NONNULL struct MACH0_(obj_t) * bin, RZ_NONNULL mach0_import_foreach_cb cb, RZ_NULLABLE void *user) {
	rz_return_if_fail(bin && cb);
	if (MACH0_(has_chained_fixups)(bin)) {
		imports_foreach_chained(bin, cb, user);
	} else {
		imports_foreach_undefsym(bin, cb, user);
	}
}

/**
 * \brief Upper bound for the number of items MACH0_(imports_foreach)() will emit
 * \param bin Mach-O object
 * \return The maximum number of imports
 */
RZ_IPI size_t MACH0_(imports_count)(RZ_NONNULL struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, 0);
	if (MACH0_(has_chained_fixups)(bin)) {
		return MACH0_(chained_imports_count)(bin);
	} else {
		if (bin->dysymtab.nundefsym > bin->nsymtab) {
			RZ_LOG_ERROR("mach0: invalid nundefsym value in LC_DYSYMTAB\n");
			return 0;
		}
		return bin->dysymtab.nundefsym;
	}
}

/**
 * \brief Returns the entrypoint of the binary
 * \param bin Mach-O object
 * \return The entrypoint, or NULL if the binary has none
 */
RZ_IPI RZ_OWN struct addr_t *MACH0_(get_entrypoint)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	if (!bin->has_entrypoint) {
		return NULL;
	}
	struct addr_t *entry = RZ_NEW0(struct addr_t);
	if (!entry) {
		return NULL;
	}
	*entry = bin->entrypoint;
	return entry;
}

/**
 * \brief Returns the libraries the binary depends on
 * \param bin Mach-O object
 * \return An array terminated by an element with \c last set, to be freed with free(), or NULL if there are no libraries
 */
RZ_IPI RZ_OWN struct lib_t *MACH0_(get_libs)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	struct lib_t *libs;
	int i;

	if (!bin->nlibs) {
		return NULL;
	}
	if (!(libs = calloc((bin->nlibs + 1), sizeof(struct lib_t)))) {
		return NULL;
	}
	for (i = 0; i < bin->nlibs; i++) {
		strncpy(libs[i].name, bin->libs[i], RZ_BIN_MACH0_STRING_LENGTH - 1);
		libs[i].name[RZ_BIN_MACH0_STRING_LENGTH - 1] = '\0';
		libs[i].last = 0;
	}
	libs[i].last = 1;
	return libs;
}

/**
 * \brief Returns the base virtual address of the binary
 * \param bin Mach-O object
 * \return The virtual address of the segment at file offset 0, or 0 when not applicable
 */
RZ_IPI ut64 MACH0_(get_baddr)(RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, 0);
	int i;

	if (bin->hdr.filetype != MH_EXECUTE && bin->hdr.filetype != MH_DYLINKER &&
		bin->hdr.filetype != MH_FILESET) {
		return 0;
	}
	for (i = 0; i < bin->nsegs; i++) {
		if (bin->segs[i].fileoff == 0 && bin->segs[i].filesize != 0) {
			return bin->segs[i].vmaddr;
		}
	}
	return 0;
}

/**
 * \brief Returns the class of the binary
 * \param bin Mach-O object (unused)
 * \return "MACH064" or "MACH0"
 */
RZ_IPI RZ_OWN char *MACH0_(get_class)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
#if RZ_BIN_MACH064
	return rz_str_dup("MACH064");
#else
	return rz_str_dup("MACH0");
#endif
}

// XXX we are mixing up bits from cpu and opcodes
// since thumb use 16 bits opcode but run in 32 bits
// cpus  so here we should only return 32 or 64
/**
 * \brief Returns the bits of the binary, taking into account the thumb mode of the entrypoint
 * \param bin Mach-O object
 * \return The bits, or 32 when \p bin is NULL
 */
RZ_IPI int MACH0_(get_bits)(RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	if (bin) {
		int bits = MACH0_(get_bits_from_hdr)(&bin->hdr);
		if (bin->hdr.cputype == CPU_TYPE_ARM && bin->entry & 1) {
			return 16;
		}
		return bits;
	}
	return 32;
}

/**
 * \brief Returns the bits from the Mach-O header
 * \param hdr Mach-O header
 * \return The bits
 */
RZ_IPI int MACH0_(get_bits_from_hdr)(RZ_NONNULL const struct MACH0_(mach_header) * hdr) {
	rz_return_val_if_fail(hdr, 32);
	if (hdr->magic == MH_MAGIC_64 || hdr->magic == MH_CIGAM_64) {
		return 64;
	}
	if (hdr->cputype == CPU_TYPE_ARM64_32) { // new apple watch aka arm64_32
		return 64;
	}
	// armv7k (watchOS) is thumb only; the subtype is stored in the lower bits, the upper ones are the capabilities
	if (hdr->cputype == CPU_TYPE_ARM && (hdr->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM_V7K) {
		return 16;
	}
	return 32;
}

/**
 * \brief Returns the dynamic linker (LC_LOAD_DYLINKER) used by the binary
 * \param bin Mach-O object
 * \return The path of the dynamic linker, owned by \p bin, or NULL if missing
 */
RZ_IPI const char *MACH0_(get_intrp)(RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return bin ? bin->intrp : NULL;
}

/**
 * \brief Returns the platform the binary was built for
 * \param bin Mach-O object
 * \return The name of the platform
 */
RZ_IPI const char *MACH0_(get_platform)(RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, "unknown");
	return rz_mach0_platform_to_string(bin->platform);
}

/**
 * \brief Returns the cpu type from the Mach-O header
 * \param hdr Mach-O header
 * \return The name of the cpu type
 */
RZ_IPI const char *MACH0_(get_cputype_from_hdr)(RZ_NONNULL const struct MACH0_(mach_header) * hdr) {
	rz_return_val_if_fail(hdr, "unknown");
	return rz_mach0_cputype_to_string(hdr->cputype);
}

/**
 * \brief Returns the cpu type of the binary
 * \param bin Mach-O object
 * \return The name of the cpu type, or "unknown" when \p bin is NULL
 */
RZ_IPI const char *MACH0_(get_cputype)(RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return bin ? MACH0_(get_cputype_from_hdr)(&bin->hdr) : "unknown";
}

/**
 * \brief Returns the cpu subtype from the Mach-O header
 * \param hdr Mach-O header
 * \return The name of the cpu subtype
 */
RZ_IPI RZ_OWN char *MACH0_(get_cpusubtype_from_hdr)(RZ_BORROW RZ_NONNULL const struct MACH0_(mach_header) * hdr) {
	rz_return_val_if_fail(hdr, NULL);
	return rz_str_dup(rz_mach0_cpusubtype_tostring(hdr->cputype, hdr->cpusubtype));
}

/**
 * \brief Returns the cpu subtype of the binary
 * \param bin Mach-O object
 * \return The name of the cpu subtype, or "Unknown" when \p bin is NULL
 */
RZ_IPI RZ_OWN char *MACH0_(get_cpusubtype)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return bin ? MACH0_(get_cpusubtype_from_hdr)(&bin->hdr) : rz_str_dup("Unknown");
}

/**
 * \brief Checks if the binary is a position independent executable
 * \param bin Mach-O object
 * \return true if the binary is an executable with the MH_PIE flag set
 */
RZ_IPI bool MACH0_(is_pie)(RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return (bin && bin->hdr.filetype == MH_EXECUTE && bin->hdr.flags & MH_PIE);
}

/**
 * \brief Checks if the binary has a non executable heap
 * \param bin Mach-O object
 * \return true if the binary is an executable with the MH_NO_HEAP_EXECUTION flag set
 */
RZ_IPI bool MACH0_(has_nx)(RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return (bin && bin->hdr.filetype == MH_EXECUTE &&
		bin->hdr.flags & MH_NO_HEAP_EXECUTION);
}

/**
 * \brief Checks if the binary uses ARM pointer authentication
 * \param bin Mach-O object
 * \return true if the binary has __auth_* sections or is an arm64e binary
 */
RZ_IPI bool MACH0_(has_ptr_auth)(RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, false);
	if (bin->has_pac_sections) {
		return true;
	}

	// if we have arm64e then probably we have ARM PAC support
	const ut32 subtype = (bin->hdr.cpusubtype & ~CPU_SUBTYPE_MASK);
	return bin->hdr.cputype == CPU_TYPE_ARM64 && subtype == CPU_SUBTYPE_ARM64E;
}

static bool mach0_find_entitlement(const struct MACH0_(obj_t) * bin, const char *key, bool *boolean) {
	const char *booltag = NULL;
	char *keytag = rz_str_newf("<key>%s</key>", key);
	const char *match = strstr((const char *)bin->signature, keytag);
	if (!match) {
		free(keytag);
		return false;
	}

	match += strlen(keytag);
	free(keytag);

	booltag = rz_str_trim_head_ro(match);

	*boolean = false;
	if (!strncmp(booltag, "<true/>", strlen("<true/>"))) {
		*boolean = true;
		return true;
	} else if (!strncmp(booltag, "<false/>", strlen("<false/>"))) {
		*boolean = false;
		return true;
	}

	RZ_LOG_ERROR("mach0: expected a boolean but was: %s\n", booltag);
	return false;
}

static const char *mach0_security_features[] = {
	// Opts into the hardened runtime framework
	"com.apple.security.hardened-runtime",
	// Opts into the hardened process framework
	"com.apple.security.hardened-process",
	// Enables type-aware memory allocations
	"com.apple.security.hardened-process.hardened-heap",
	// Marks memory used for internal platform state as read-only
	"com.apple.security.hardened-process.dyld-ro",
	// Enables hardware memory tagging
	"com.apple.security.hardened-process.checked-allocations",
	// Logs faults instead of crashing (debug)
	"com.apple.security.hardened-process.checked-allocations.soft-mode",
	// Tags memory containing only data
	"com.apple.security.hardened-process.checked-allocations.enable-pure-data",
	// Enables whether to prevent receiving tagged memory from other processes
	"com.apple.security.hardened-process.checked-allocations.no-tagged-receive",
	// Allows execution of JIT-compiled code
	"com.apple.security.cs.allow-jit",
	// Allows Unsigned Executable Memory Entitlement
	"com.apple.security.cs.allow-unsigned-executable-memory",
	// Allows DYLD environment variables to inject code in app
	"com.apple.security.cs.allow-dyld-environment-variables",
	// Disables Library Validation Entitlement
	"com.apple.security.cs.disable-library-validation",
	// Disables all code signing protections while launching an app, and during its execution.
	"com.apple.security.cs.disable-executable-page-protection",
	// Enables the app to attach to other processes or get task ports.
	"com.apple.security.cs.debugger",
};

/**
 * \brief Returns the security features enabled via the entitlements of the binary
 * \param bin Mach-O object
 * \return A table of entitlement name to "true" or "false", or NULL if there are no entitlements
 */
RZ_IPI RZ_OWN HtSS *MACH0_(get_security)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	if (RZ_STR_ISEMPTY(bin->signature)) {
		return NULL;
	}

	HtSS *security = ht_ss_new(HT_STR_DUP, HT_STR_DUP);
	if (!security) {
		return NULL;
	}

	for (size_t i = 0; i < RZ_ARRAY_SIZE(mach0_security_features); ++i) {
		bool enabled = false;
		const char *entitlement = mach0_security_features[i];
		if (!mach0_find_entitlement(bin, entitlement, &enabled)) {
			continue;
		}
		ht_ss_insert(security, entitlement, (char *)rz_str_bool(enabled));
	}

	return security;
}

/**
 * \brief Returns the description of the file type from the Mach-O header
 * \param hdr Mach-O header
 * \return The description of the file type
 */
RZ_IPI RZ_OWN char *MACH0_(get_filetype_from_hdr)(RZ_BORROW RZ_NONNULL const struct MACH0_(mach_header) * hdr) {
	rz_return_val_if_fail(hdr, NULL);
	const char *mhtype = "Unknown";
	switch (hdr->filetype) {
	case MH_OBJECT: mhtype = "Relocatable object"; break;
	case MH_EXECUTE: mhtype = "Executable file"; break;
	case MH_FVMLIB: mhtype = "Fixed VM shared library"; break;
	case MH_CORE: mhtype = "Core file"; break;
	case MH_PRELOAD: mhtype = "Preloaded executable file"; break;
	case MH_DYLIB: mhtype = "Dynamically bound shared library"; break;
	case MH_DYLINKER: mhtype = "Dynamic link editor"; break;
	case MH_BUNDLE: mhtype = "Dynamically bound bundle file"; break;
	case MH_DYLIB_STUB: mhtype = "Shared library stub for static linking (no sections)"; break;
	case MH_DSYM: mhtype = "Companion file with only debug sections"; break;
	case MH_KEXT_BUNDLE: mhtype = "Kernel extension bundle file"; break;
	case MH_FILESET: mhtype = "Kernel cache file"; break;
	}
	return rz_str_dup(mhtype);
}

/**
 * \brief Returns the description of the file type of the binary
 * \param bin Mach-O object
 * \return The description of the file type, or "Unknown" when \p bin is NULL
 */
RZ_IPI RZ_OWN char *MACH0_(get_filetype)(RZ_BORROW RZ_NULLABLE const struct MACH0_(obj_t) * bin) {
	return bin ? MACH0_(get_filetype_from_hdr)(&bin->hdr) : rz_str_dup("Unknown");
}

/**
 * \brief Returns the virtual address of the main function
 * \param bin Mach-O object, which caches the result
 * \return The virtual address of main, or UT64_MAX if not found
 */
RZ_IPI ut64 MACH0_(get_main)(RZ_NONNULL struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, UT64_MAX);
	// 0 = sscanned but no main found
	// -1 = not scanned, so no main
	// other = virtual address of main
	if (bin->main_addr == UT64_MAX) {
		(void)MACH0_(get_symbols)(bin);
	}
	if (bin->main_addr != 0 && bin->main_addr != UT64_MAX) {
		return bin->main_addr;
	}

	ut64 addr = UT64_MAX;
	if (bin->main_cmd.cmd == LC_MAIN) {
		addr = bin->entry + bin->baddr;
	}
	if (!addr) {
		addr = bin->main_fallback;
	}
	return bin->main_addr = addr;
}

/**
 * \brief Converts a version encoded as xxxx.yy.zz into a string.
 */
static const char *version_to_string(char *buffer, size_t size, ut32 version) {
	snprintf(buffer, size, "%u.%u.%u", version >> 16, (version >> 8) & 0xff, version & 0xff);
	return buffer;
}

/**
 * \brief Converts a source version encoded as a24.b10.c10.d10.e10 into a string.
 */
static const char *source_version_to_string(char *buffer, size_t size, ut64 version) {
	snprintf(buffer, size, "%" PFMT64u ".%" PFMT64u ".%" PFMT64u ".%" PFMT64u ".%" PFMT64u,
		version >> 40, (version >> 30) & 0x3ff, (version >> 20) & 0x3ff, (version >> 10) & 0x3ff, version & 0x3ff);
	return buffer;
}

static const char *cputype_to_string(ut32 cputype) {
	switch (cputype) {
	case CPU_TYPE_VAX: return "vax";
	case CPU_TYPE_MC680x0: return "m68k";
	case CPU_TYPE_X86: return "x86";
	case CPU_TYPE_X86_64: return "x86_64";
	case CPU_TYPE_MIPS: return "mips";
	case CPU_TYPE_MC98000: return "mc98000";
	case CPU_TYPE_HPPA: return "HPPA";
	case CPU_TYPE_ARM: return "arm";
	case CPU_TYPE_ARM64: return "arm64";
	case CPU_TYPE_ARM64_32: return "arm64_32";
	case CPU_TYPE_MC88000: return "mc88000";
	case CPU_TYPE_SPARC: return "sparc";
	case CPU_TYPE_I860: return "i860";
	case CPU_TYPE_POWERPC: return "ppc";
	case CPU_TYPE_POWERPC64: return "ppc64";
	default: return NULL;
	}
}

static bool mach_structure_add_section(RzStructuredData *sections, const struct MACH0_(section) * sect) {
	RzStructuredData *s = rz_structured_data_array_add_map(sections);
	if (!s) {
		return false;
	}
	rz_structured_data_map_add_string_n(s, "SectName", sect->sectname, sizeof(sect->sectname));
	rz_structured_data_map_add_string_n(s, "SegName", sect->segname, sizeof(sect->segname));
	rz_structured_data_map_add_unsigned(s, "Addr", sect->addr, true);
	rz_structured_data_map_add_unsigned(s, "Size", sect->size, true);
	rz_structured_data_map_add_unsigned(s, "Offset", sect->offset, true);
	rz_structured_data_map_add_unsigned(s, "Align", sect->align, false);
	rz_structured_data_map_add_unsigned(s, "RelOff", sect->reloff, true);
	rz_structured_data_map_add_unsigned(s, "nReloc", sect->nreloc, false);
	rz_structured_data_map_add_unsigned(s, "Flags", sect->flags, true);
	rz_structured_data_map_add_unsigned(s, "Reserved1", sect->reserved1, false);
	rz_structured_data_map_add_unsigned(s, "Reserved2", sect->reserved2, false);
#if RZ_BIN_MACH064
	rz_structured_data_map_add_unsigned(s, "Reserved3", sect->reserved3, false);
#endif
	return true;
}

/**
 * \brief Adds the command specific data of \p lc to \p lc_info
 */
static bool mach_structure_add_load_command(RzStructuredData *lc_info, const struct mach0_load_command_t *lc) {
	char tmp[128];
	switch (lc->cmd) {
	case LC_SEGMENT:
	case LC_SEGMENT_64: {
		const struct MACH0_(segment_command) *seg = &lc->segment.command;
		rz_structured_data_map_add_string_n(lc_info, "Name", seg->segname, sizeof(seg->segname));
		rz_structured_data_map_add_unsigned(lc_info, "VmAddr", seg->vmaddr, true);
		rz_structured_data_map_add_unsigned(lc_info, "VmSize", seg->vmsize, true);
		rz_structured_data_map_add_unsigned(lc_info, "FileOff", seg->fileoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "FileSize", seg->filesize, true);
		rz_structured_data_map_add_unsigned(lc_info, "MaxProt", seg->maxprot, true);
		rz_structured_data_map_add_unsigned(lc_info, "InitProt", seg->initprot, true);
		rz_structured_data_map_add_unsigned(lc_info, "nSects", seg->nsects, false);
		rz_structured_data_map_add_unsigned(lc_info, "Flags", seg->flags, true);
		if (!lc->segment.sections) {
			break;
		}
		RzStructuredData *sections = rz_structured_data_map_add_array(lc_info, "Sections");
		if (!sections) {
			return false;
		}
		const struct MACH0_(section) * sect;
		rz_vector_foreach (lc->segment.sections, sect) {
			if (!mach_structure_add_section(sections, sect)) {
				return false;
			}
		}
		break;
	}
	case LC_SYMTAB:
		rz_structured_data_map_add_unsigned(lc_info, "SymOff", lc->symtab.symoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nSyms", lc->symtab.nsyms, false);
		rz_structured_data_map_add_unsigned(lc_info, "StrOff", lc->symtab.stroff, true);
		rz_structured_data_map_add_unsigned(lc_info, "StrSize", lc->symtab.strsize, false);
		break;
	case LC_DYSYMTAB: {
		const struct dysymtab_command *dy = &lc->dysymtab;
		rz_structured_data_map_add_unsigned(lc_info, "iLocalSym", dy->ilocalsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "nLocalSym", dy->nlocalsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "iExtDefSym", dy->iextdefsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "nExtDefSym", dy->nextdefsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "iUndefSym", dy->iundefsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "nUndefSym", dy->nundefsym, false);
		rz_structured_data_map_add_unsigned(lc_info, "TocOff", dy->tocoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nToc", dy->ntoc, false);
		rz_structured_data_map_add_unsigned(lc_info, "ModTabOff", dy->modtaboff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nModTab", dy->nmodtab, false);
		rz_structured_data_map_add_unsigned(lc_info, "ExtRefSymOff", dy->extrefsymoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nExtRefSyms", dy->nextrefsyms, false);
		rz_structured_data_map_add_unsigned(lc_info, "IndirectSymOff", dy->indirectsymoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nIndirectSyms", dy->nindirectsyms, false);
		rz_structured_data_map_add_unsigned(lc_info, "ExtRelOff", dy->extreloff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nExtRel", dy->nextrel, false);
		rz_structured_data_map_add_unsigned(lc_info, "LocRelOff", dy->locreloff, true);
		rz_structured_data_map_add_unsigned(lc_info, "nLocRel", dy->nlocrel, false);
		break;
	}
	case LC_ID_DYLIB:
	case LC_LOAD_DYLIB:
	case LC_LOAD_WEAK_DYLIB:
	case LC_REEXPORT_DYLIB:
	case LC_LAZY_LOAD_DYLIB:
	case LC_LOAD_UPWARD_DYLIB:
		rz_structured_data_map_add_string(lc_info, lc->cmd == LC_ID_DYLIB ? "Id" : "LoadDyLib", rz_str_get(lc->dylib.name));
		if (lc->dylib.is_use_command) {
			rz_structured_data_map_add_unsigned(lc_info, "UseFlags", lc->dylib.use_flags, true);
		} else {
			rz_structured_data_map_add_unsigned(lc_info, "Timestamp", lc->dylib.dylib.timestamp, false);
		}
		rz_structured_data_map_add_string(lc_info, "Current", version_to_string(tmp, sizeof(tmp), lc->dylib.dylib.current_version));
		rz_structured_data_map_add_string(lc_info, "Compat", version_to_string(tmp, sizeof(tmp), lc->dylib.dylib.compatibility_version));
		break;
	case LC_LOAD_DYLINKER:
	case LC_ID_DYLINKER:
	case LC_DYLD_ENVIRONMENT:
		rz_structured_data_map_add_string(lc_info, "Name", rz_str_get(lc->dylinker.name));
		break;
	case LC_UUID:
		rz_hex_bin2str(lc->uuid.uuid, sizeof(lc->uuid.uuid), tmp);
		rz_structured_data_map_add_string(lc_info, "UUID", tmp);
		break;
	case LC_RPATH:
		rz_structured_data_map_add_string(lc_info, "rPath", rz_str_get(lc->rpath.path));
		break;
	case LC_ENCRYPTION_INFO:
	case LC_ENCRYPTION_INFO_64:
		rz_structured_data_map_add_unsigned(lc_info, "CryptOffset", lc->encryption_info.cryptoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "CryptSize", lc->encryption_info.cryptsize, false);
		rz_structured_data_map_add_unsigned(lc_info, "CryptId", lc->encryption_info.cryptid, false);
		break;
	case LC_CODE_SIGNATURE:
	case LC_SEGMENT_SPLIT_INFO:
	case LC_FUNCTION_STARTS:
	case LC_DATA_IN_CODE:
	case LC_DYLIB_CODE_SIGN_DRS:
	case LC_LINKER_OPTIMIZATION_HINT:
	case LC_DYLD_EXPORTS_TRIE:
	case LC_DYLD_CHAINED_FIXUPS:
	case LC_ATOM_INFO:
	case LC_FUNCTION_VARIANTS:
	case LC_FUNCTION_VARIANT_FIXUPS:
	case LC_LAZY_LOAD_DYLIB_INFO:
		rz_structured_data_map_add_unsigned(lc_info, "DataOffset", lc->linkedit.dataoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "DataSize", lc->linkedit.datasize, false);
		break;
	case LC_DYLD_INFO:
	case LC_DYLD_INFO_ONLY: {
		const struct dyld_info_command *di = &lc->dyld_info;
		rz_structured_data_map_add_unsigned(lc_info, "RebaseOff", di->rebase_off, true);
		rz_structured_data_map_add_unsigned(lc_info, "RebaseSize", di->rebase_size, false);
		rz_structured_data_map_add_unsigned(lc_info, "BindOff", di->bind_off, true);
		rz_structured_data_map_add_unsigned(lc_info, "BindSize", di->bind_size, false);
		rz_structured_data_map_add_unsigned(lc_info, "WeakBindOff", di->weak_bind_off, true);
		rz_structured_data_map_add_unsigned(lc_info, "WeakBindSize", di->weak_bind_size, false);
		rz_structured_data_map_add_unsigned(lc_info, "LazyBindOff", di->lazy_bind_off, true);
		rz_structured_data_map_add_unsigned(lc_info, "LazyBindSize", di->lazy_bind_size, false);
		rz_structured_data_map_add_unsigned(lc_info, "ExportOff", di->export_off, true);
		rz_structured_data_map_add_unsigned(lc_info, "ExportSize", di->export_size, false);
		break;
	}
	case LC_VERSION_MIN_MACOSX:
	case LC_VERSION_MIN_IPHONEOS:
	case LC_VERSION_MIN_TVOS:
	case LC_VERSION_MIN_WATCHOS:
		rz_structured_data_map_add_string(lc_info, "Version", version_to_string(tmp, sizeof(tmp), lc->version_min.version));
		rz_structured_data_map_add_string(lc_info, "SDK", version_to_string(tmp, sizeof(tmp), lc->version_min.sdk));
		break;
	case LC_SOURCE_VERSION:
		rz_structured_data_map_add_string(lc_info, "Version", source_version_to_string(tmp, sizeof(tmp), lc->source_version.version));
		break;
	case LC_BUILD_VERSION: {
		rz_structured_data_map_add_string(lc_info, "Platform", rz_mach0_platform_to_string(lc->build_version.platform));
		rz_structured_data_map_add_string(lc_info, "MinOS", version_to_string(tmp, sizeof(tmp), lc->build_version.minos));
		rz_structured_data_map_add_string(lc_info, "SDK", version_to_string(tmp, sizeof(tmp), lc->build_version.sdk));
		rz_structured_data_map_add_unsigned(lc_info, "nTools", lc->build_version.ntools, false);
		RzStructuredData *build_vers = rz_structured_data_map_add_array(lc_info, "BuildVersionTool");
		if (!build_vers) {
			return false;
		}
		const struct mach0_build_tool_t *tool;
		rz_vector_foreach (lc->build_version.tools, tool) {
			RzStructuredData *build = rz_structured_data_array_add_map(build_vers);
			if (!build) {
				return false;
			}
			rz_structured_data_map_add_string(build, "Tool", rz_mach0_build_version_tool_to_string(tool->tool));
			if (tool->has_version) {
				rz_structured_data_map_add_string(build, "Version", version_to_string(tmp, sizeof(tmp), tool->version));
			}
		}
		break;
	}
	case LC_MAIN:
		rz_structured_data_map_add_unsigned(lc_info, "Entry", lc->entry_point.entryoff, true);
		rz_structured_data_map_add_unsigned(lc_info, "StackSize", lc->entry_point.stacksize, false);
		break;
	case LC_THREAD:
	case LC_UNIXTHREAD:
		rz_structured_data_map_add_unsigned(lc_info, "Flavor", lc->thread.flavor, false);
		rz_structured_data_map_add_unsigned(lc_info, "Count", lc->thread.count, false);
		break;
	case LC_SYMSEG:
		rz_structured_data_map_add_unsigned(lc_info, "SymSegOff", lc->symseg.offset, true);
		rz_structured_data_map_add_unsigned(lc_info, "SymSegSize", lc->symseg.size, false);
		break;
	case LC_LOADFVMLIB:
	case LC_IDFVMLIB:
		rz_structured_data_map_add_string(lc_info, "Name", rz_str_get(lc->fvmlib.name));
		rz_structured_data_map_add_unsigned(lc_info, "MinorVersion", lc->fvmlib.fvmlib.minor_version, false);
		rz_structured_data_map_add_unsigned(lc_info, "HeaderAddr", lc->fvmlib.fvmlib.header_addr, true);
		break;
	case LC_FVMFILE:
		rz_structured_data_map_add_string(lc_info, "Name", rz_str_get(lc->fvmfile.name));
		rz_structured_data_map_add_unsigned(lc_info, "HeaderAddr", lc->fvmfile.command.header_addr, true);
		break;
	case LC_IDENT:
	case LC_LINKER_OPTION: {
		if (lc->cmd == LC_LINKER_OPTION) {
			rz_structured_data_map_add_unsigned(lc_info, "Count", lc->strings.count, false);
		}
		RzStructuredData *strings = rz_structured_data_map_add_array(lc_info, lc->cmd == LC_IDENT ? "Strings" : "Options");
		if (!strings) {
			return false;
		}
		void **it;
		rz_pvector_foreach (lc->strings.strings, it) {
			rz_structured_data_array_add_string(strings, (const char *)*it);
		}
		break;
	}
	case LC_PREBOUND_DYLIB:
		rz_structured_data_map_add_string(lc_info, "Name", rz_str_get(lc->prebound_dylib.name));
		rz_structured_data_map_add_unsigned(lc_info, "nModules", lc->prebound_dylib.command.nmodules, false);
		rz_structured_data_map_add_unsigned(lc_info, "LinkedModulesOff", lc->prebound_dylib.command.linked_modules, true);
		break;
	case LC_ROUTINES:
	case LC_ROUTINES_64:
		rz_structured_data_map_add_unsigned(lc_info, "InitAddress", lc->routines.init_address, true);
		rz_structured_data_map_add_unsigned(lc_info, "InitModule", lc->routines.init_module, false);
		break;
	case LC_SUB_FRAMEWORK:
		rz_structured_data_map_add_string(lc_info, "Umbrella", rz_str_get(lc->sub.name));
		break;
	case LC_SUB_UMBRELLA:
		rz_structured_data_map_add_string(lc_info, "SubUmbrella", rz_str_get(lc->sub.name));
		break;
	case LC_SUB_CLIENT:
		rz_structured_data_map_add_string(lc_info, "Client", rz_str_get(lc->sub.name));
		break;
	case LC_SUB_LIBRARY:
		rz_structured_data_map_add_string(lc_info, "SubLibrary", rz_str_get(lc->sub.name));
		break;
	case LC_TWOLEVEL_HINTS:
		rz_structured_data_map_add_unsigned(lc_info, "HintsOff", lc->twolevel_hints.offset, true);
		rz_structured_data_map_add_unsigned(lc_info, "nHints", lc->twolevel_hints.nhints, false);
		break;
	case LC_PREBIND_CKSUM:
		rz_structured_data_map_add_unsigned(lc_info, "CheckSum", lc->prebind_cksum.cksum, true);
		break;
	case LC_NOTE:
		rz_structured_data_map_add_string_n(lc_info, "DataOwner", lc->note.data_owner, sizeof(lc->note.data_owner));
		rz_structured_data_map_add_unsigned(lc_info, "NoteOff", lc->note.offset, true);
		rz_structured_data_map_add_unsigned(lc_info, "NoteSize", lc->note.size, false);
		break;
	case LC_TARGET_TRIPLE:
		rz_structured_data_map_add_string(lc_info, "Triple", rz_str_get(lc->target_triple.triple));
		break;
	case LC_FILESET_ENTRY:
		rz_structured_data_map_add_string(lc_info, "EntryId", rz_str_get(lc->fileset_entry.entry_id));
		rz_structured_data_map_add_unsigned(lc_info, "VmAddr", lc->fileset_entry.command.vmaddr, true);
		rz_structured_data_map_add_unsigned(lc_info, "FileOff", lc->fileset_entry.command.fileoff, true);
		break;
	default:
		break;
	}
	return true;
}

static const char *code_signature_slot_to_string(ut32 slot) {
	switch (slot) {
	case CSSLOT_CODEDIRECTORY: return "CodeDirectory";
	case CSSLOT_INFOSLOT: return "InfoSlot";
	case CSSLOT_REQUIREMENTS: return "Requirements";
	case CSSLOT_RESOURCEDIR: return "ResourceDir";
	case CSSLOT_APPLICATION: return "Application";
	case CSSLOT_ENTITLEMENTS: return "Entitlements";
	case CSSLOT_DER_ENTITLEMENTS: return "DerEntitlements";
	case CSSLOT_CMS_SIGNATURE: return "CmsSignature";
	default:
		if (slot >= CSSLOT_ALTERNATE_CODEDIRECTORIES &&
			slot < CSSLOT_ALTERNATE_CODEDIRECTORIES + CSSLOT_ALTERNATE_CODEDIRECTORY_MAX) {
			return "AlternateCodeDirectory";
		}
		return NULL;
	}
}

static bool mach_structure_add_code_directory(RzStructuredData *dirs, const struct mach0_code_directory_t *dir) {
	RzStructuredData *d = rz_structured_data_array_add_map(dirs);
	if (!d) {
		return false;
	}
	const CSCodeDirectory *cd = &dir->cd;
	rz_structured_data_map_add_unsigned(d, "Slot", dir->slot, true);
	rz_structured_data_map_add_unsigned(d, "Offset", dir->offset, true);
	rz_structured_data_map_add_unsigned(d, "Magic", cd->magic, true);
	rz_structured_data_map_add_unsigned(d, "Length", cd->length, false);
	rz_structured_data_map_add_unsigned(d, "Version", cd->version, true);
	rz_structured_data_map_add_unsigned(d, "Flags", cd->flags, true);
	rz_structured_data_map_add_unsigned(d, "HashOffset", cd->hashOffset, true);
	rz_structured_data_map_add_unsigned(d, "IdentOffset", cd->identOffset, true);
	rz_structured_data_map_add_unsigned(d, "nSpecialSlots", cd->nSpecialSlots, false);
	rz_structured_data_map_add_unsigned(d, "nCodeSlots", cd->nCodeSlots, false);
	rz_structured_data_map_add_unsigned(d, "CodeLimit", cd->codeLimit, true);
	rz_structured_data_map_add_unsigned(d, "HashSize", cd->hashSize, false);
	rz_structured_data_map_add_unsigned(d, "HashType", cd->hashType, false);
	rz_structured_data_map_add_unsigned(d, "Platform", cd->platform, false);
	rz_structured_data_map_add_unsigned(d, "PageSize", cd->pageSize ? 1ULL << RZ_MIN(cd->pageSize, 63) : 0, true);
	if (cd->version >= CS_SUPPORTSSCATTER) {
		rz_structured_data_map_add_unsigned(d, "ScatterOffset", cd->scatterOffset, true);
	}
	if (cd->version >= CS_SUPPORTSTEAMID) {
		rz_structured_data_map_add_unsigned(d, "TeamIdOffset", cd->teamIDOffset, true);
	}
	if (dir->identity) {
		rz_structured_data_map_add_string(d, "Identity", dir->identity);
	}
	if (dir->team_id) {
		rz_structured_data_map_add_string(d, "TeamId", dir->team_id);
	}
	if (dir->hash_algo) {
		rz_structured_data_map_add_string(d, "HashAlgorithm", dir->hash_algo);
	}
	if (dir->cdhash && dir->cdhash_size) {
		char *hex = rz_hex_bin2strdup(dir->cdhash, dir->cdhash_size);
		if (hex) {
			rz_structured_data_map_add_string(d, "CDHash", hex);
			free(hex);
		}
	}
	return true;
}

/**
 * \brief Adds the parsed code signature (LC_CODE_SIGNATURE) to \p mach0
 */
static bool mach_structure_add_code_signature(RzStructuredData *mach0, const struct MACH0_(obj_t) * bin) {
	const struct mach0_code_signature_t *cs = &bin->code_signature;
	if (!cs->present) {
		return true;
	}
	RzStructuredData *sig = rz_structured_data_map_add_map(mach0, "CodeSignature");
	if (!sig) {
		return false;
	}
	rz_structured_data_map_add_unsigned(sig, "Offset", cs->offset, true);
	rz_structured_data_map_add_unsigned(sig, "Size", cs->size, false);
	rz_structured_data_map_add_unsigned(sig, "Magic", cs->magic, true);
	rz_structured_data_map_add_unsigned(sig, "Length", cs->length, false);
	rz_structured_data_map_add_unsigned(sig, "Count", cs->count, false);

	RzStructuredData *blobs = rz_structured_data_map_add_array(sig, "Blobs");
	if (!blobs) {
		return false;
	}
	const struct mach0_code_signature_blob_t *blob;
	rz_vector_foreach (&cs->blobs, blob) {
		RzStructuredData *b = rz_structured_data_array_add_map(blobs);
		if (!b) {
			return false;
		}
		const char *type = code_signature_slot_to_string(blob->type);
		if (type) {
			rz_structured_data_map_add_string(b, "Type", type);
		} else {
			rz_structured_data_map_add_unsigned(b, "Type", blob->type, true);
		}
		rz_structured_data_map_add_unsigned(b, "Offset", blob->offset, true);
		if (blob->has_header) {
			rz_structured_data_map_add_unsigned(b, "Magic", blob->magic, true);
			rz_structured_data_map_add_unsigned(b, "Length", blob->length, false);
		}
	}

	if (!rz_vector_empty(&cs->code_directories)) {
		RzStructuredData *dirs = rz_structured_data_map_add_array(sig, "CodeDirectories");
		if (!dirs) {
			return false;
		}
		const struct mach0_code_directory_t *dir;
		rz_vector_foreach (&cs->code_directories, dir) {
			if (!mach_structure_add_code_directory(dirs, dir)) {
				return false;
			}
		}
	}
	if (cs->requirements_ident) {
		rz_structured_data_map_add_string(sig, "RequirementsIdentifier", cs->requirements_ident);
	}
	if (bin->signature) {
		rz_structured_data_map_add_string(sig, "Entitlements", (const char *)bin->signature);
	}
	if (cs->cms) {
		RzStructuredData *cms = rz_pkcs7_cms_to_structure(cs->cms);
		if (cms && !rz_structured_data_map_add(sig, "CMS", cms)) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Returns the parsed internal structure of the binary (header, load commands and code signature)
 * \param bin Mach-O object
 * \return The structured data, or NULL on failure
 */
RZ_IPI RZ_OWN RzStructuredData *MACH0_(mach_structure)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin) {
	rz_return_val_if_fail(bin, NULL);
	const struct MACH0_(mach_header) *mh = &bin->hdr;

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}

#if RZ_BIN_MACH064
	RzStructuredData *mach0 = rz_structured_data_map_add_map(info, "mach0_64");
#else
	RzStructuredData *mach0 = rz_structured_data_map_add_map(info, "mach0");
#endif
	if (!mach0) {
		goto fail;
	}

	rz_structured_data_map_add_unsigned(mach0, "Magic", mh->magic, true);
	const char *cputype = cputype_to_string(mh->cputype);
	if (cputype) {
		rz_structured_data_map_add_string(mach0, "CpuType", cputype);
	} else {
		rz_structured_data_map_add_unsigned(mach0, "CpuType", mh->cputype, true);
	}
	rz_structured_data_map_add_unsigned(mach0, "CpuSubType", mh->cpusubtype, true);
	rz_structured_data_map_add_unsigned(mach0, "FileType", mh->filetype, true);
	rz_structured_data_map_add_unsigned(mach0, "nCmds", mh->ncmds, false);
	rz_structured_data_map_add_unsigned(mach0, "sizeOfCmds", mh->sizeofcmds, false);
	rz_structured_data_map_add_unsigned(mach0, "Flags", mh->flags, true);
#if RZ_BIN_MACH064
	rz_structured_data_map_add_unsigned(mach0, "Reserved", mh->reserved, true);
#endif

	if (mh->ncmds < 1) {
		return info;
	}

	RzStructuredData *lcmds = rz_structured_data_map_add_array(mach0, "LoadCommands");
	if (!lcmds) {
		goto fail;
	}

	const struct mach0_load_command_t *lc;
	rz_vector_foreach (&bin->load_commands, lc) {
		RzStructuredData *lc_info = rz_structured_data_array_add_map(lcmds);
		if (!lc_info) {
			goto fail;
		}

		const char *lc_name = cmd_to_string(lc->cmd);
		if (RZ_STR_ISNOTEMPTY(lc_name)) {
			rz_structured_data_map_add_string(lc_info, "LcType", lc_name);
		} else {
			rz_structured_data_map_add_unsigned(lc_info, "LcType", lc->cmd, true);
		}
		rz_structured_data_map_add_unsigned(lc_info, "Offset", lc->offset, true);
		rz_structured_data_map_add_unsigned(lc_info, "CmdSize", lc->cmdsize, false);

		if (lc->cmdsize < 1) {
			RZ_LOG_ERROR("mach0: invalid size for a load command\n");
			break;
		}
		if (lc->has_data && !mach_structure_add_load_command(lc_info, lc)) {
			goto fail;
		}
	}

	if (!mach_structure_add_code_signature(mach0, bin)) {
		goto fail;
	}
	return info;

fail:
	rz_warn_if_reached();
	rz_structured_data_free(info);
	return NULL;
}

/**
 * \brief Returns the fields of the Mach-O header and load commands
 * \param bin Mach-O object
 * \param base Added to the physical addresses of the fields: 0 to report physical addresses,
 *             or the virtual address of the physical address 0 to report virtual addresses
 * \return A vector of RzBinField, or NULL on failure
 */
RZ_IPI RZ_OWN RzPVector /*<RzBinField *>*/ *MACH0_(mach_fields)(RZ_BORROW RZ_NONNULL const struct MACH0_(obj_t) * bin, ut64 base) {
	rz_return_val_if_fail(bin, NULL);
	const ut64 length = bin->size;
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_field_free);
	if (!ret) {
		return NULL;
	}
	char tmpbuf[128];

	rz_pvector_push(ret, rz_bin_field_new(base, base, 1, "header", "mach0_header", "mach0_header", true));

	size_t n = 0;
	const struct mach0_load_command_t *lc;
	rz_vector_foreach (&bin->load_commands, lc) {
		const ut64 paddr = lc->offset;
		const ut64 addr = base + paddr;
		if (paddr + sizeof(struct load_command) > length) {
			break;
		}
		if (lc->cmdsize < 1) {
			RZ_LOG_ERROR("mach0: invalid size for a load command\n");
			break;
		}
		if (!(lc->cmdsize & MACH0_LOAD_COMMAND_SIZE_MASK)) {
			break;
		}
		const char *pf_definition = cmd_to_pf_definition(lc->cmd);
		if (pf_definition) {
			rz_pvector_push(ret, rz_bin_field_new(addr, addr, 1, rz_strf(tmpbuf, "load_command_%zu_%s", n, cmd_to_string(lc->cmd)), pf_definition, pf_definition, true));
		}
		switch (lc->cmd) {
		case LC_BUILD_VERSION: {
			if (!lc->has_data || !lc->build_version.tools) {
				break;
			}
			// only the tools actually read: cmdsize and ntools come from the file
			ut64 off = MACH0_BUILD_VERSION_COMMAND_SIZE;
			for (size_t j = 0; j < rz_vector_len(lc->build_version.tools); j++) {
				rz_pvector_push(ret, rz_bin_field_new(addr + off, addr + off, 1, rz_strf(tmpbuf, "tool_%zu", j), "mach0_build_version_tool", "mach0_build_version_tool", true));
				off += MACH0_BUILD_TOOL_VERSION_SIZE;
			}
			break;
		}
		case LC_SEGMENT:
		case LC_SEGMENT_64: {
			if (!lc->has_data || !lc->segment.sections) {
				break;
			}
#if RZ_BIN_MACH064
			const char *sname = "mach0_section64";
#else
			const char *sname = "mach0_section";
#endif
			ut64 off = MACH0_SEGMENT_COMMAND_SIZE;
			size_t j;
			for (j = 0; j < rz_vector_len(lc->segment.sections); j++) {
				rz_pvector_push(ret, rz_bin_field_new(addr + off, addr + off, 1, rz_strf(tmpbuf, "section_%zu", j), sname, sname, true));
				off += MACH0_SECTION_SIZE;
			}
			break;
		}
		default:
			// TODO
			break;
		}
		n++;
	}
	return ret;
}

/**
 * \brief Parses only the Mach-O header at the beginning of \p buf
 * \param buf Buffer containing the Mach-O binary
 * \param is_big_endian When not NULL, it is set to the endianness of the binary
 * \return The parsed header, or NULL on failure
 *
 * This is used where parsing the whole binary is not needed, like in the fat Mach-O extractor.
 */
RZ_IPI RZ_OWN struct MACH0_(mach_header) * MACH0_(get_hdr)(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NULLABLE RZ_OUT bool *is_big_endian) {
	rz_return_val_if_fail(buf, NULL);
	struct MACH0_(mach_header) *macho_hdr = RZ_NEW0(struct MACH0_(mach_header));
	bool big_endian = false;
	if (!macho_hdr) {
		return NULL;
	}
	ut32 magic = 0;
	ut64 offset = 0;
	if (!rz_buf_read_le32_offset(buf, &offset, &magic)) {
		free(macho_hdr);
		return NULL;
	}
	if (!mach0_parse_magic(buf, 0, &big_endian)) {
		big_endian = false;
	}
	if (is_big_endian) {
		*is_big_endian = big_endian;
	}
	offset = 0;
	if (!mach0_init_mach_header(buf, &offset, macho_hdr, big_endian)) {
		free(macho_hdr);
		return NULL;
	}
	return macho_hdr;
}
