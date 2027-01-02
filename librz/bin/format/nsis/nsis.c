// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nsis.c
 * \brief Parser and payload extractor for NSIS (Nullsoft Scriptable Install System) archives.
 */

#include "nsis.h"
#include "../pe/pe_specs.h"
#include <rz_util/ht_up.h>
#include <rz_util/rz_utf8.h>

// XOR-masked so the literal NSIS FirstHeader magic is never embedded verbatim in .rodata.
#define NSIS_SIG_MASK 0x5aU
static const ut8 NSIS_SIG_MASKED[16] = {
	0xef ^ NSIS_SIG_MASK, 0xbe ^ NSIS_SIG_MASK, 0xad ^ NSIS_SIG_MASK, 0xde ^ NSIS_SIG_MASK,
	'N' ^ NSIS_SIG_MASK, 'u' ^ NSIS_SIG_MASK, 'l' ^ NSIS_SIG_MASK, 'l' ^ NSIS_SIG_MASK,
	's' ^ NSIS_SIG_MASK, 'o' ^ NSIS_SIG_MASK, 'f' ^ NSIS_SIG_MASK, 't' ^ NSIS_SIG_MASK,
	'I' ^ NSIS_SIG_MASK, 'n' ^ NSIS_SIG_MASK, 's' ^ NSIS_SIG_MASK, 't' ^ NSIS_SIG_MASK
};

#define NSIS_SCAN_CHUNK            (64U * 1024U)
#define NSIS_MAX_SCAN_BYTES        (8U * 1024U * 1024U)
#define NSIS_ALIGN_512             512ULL
#define NSIS_PE_DOS_HDR_SIZE       0x40U
#define NSIS_PE_LFANEW_OFF         0x3cU
#define NSIS_PE_MIN_OFF            4U
#define NSIS_PE_SIG_MACH_SIZE      6U
#define NSIS_PE_COFF_HDR_SIZE      24U
#define NSIS_PE_OPT_HDR_SZ_OFF     20U
#define NSIS_PE_SECT_HDR_SIZE      40U
#define NSIS_PE_SECT_RAWSZ_OFF     16U
#define NSIS_MAX_PE_SECTS          96U
#define NSIS_MAX_LIBNAME_LEN       180U
#define NSIS_ASCII_PRINT_MIN       0x20U
#define NSIS_ASCII_DEL             0x7fU
#define NSIS_ASCII_MAX             0x80U
#define NSIS_MAX_HEADER_BYTES      (16U * 1024U * 1024U)
#define NSIS_MAX_OPCODES           262144U
#define NSIS_MAX_PAGES             4096U
#define NSIS_MAX_ENTRIES           16384U
#define NSIS_MAX_ENTRY_BYTES       (64U * 1024U * 1024U)
#define NSIS_MAX_SOLID_BYTES       NSIS_MAX_TOTAL_EXTRACT_BYTES
#define NSIS_MAX_STUB_BYTES        (16U * 1024U * 1024U)
#define NSIS_MAX_LZMA_DICT         (128U * 1024U * 1024U)
#define NSIS_LZMA_MAX_PROP         225U
#define NSIS_MAX_STR_DEPTH         4U
#define NSIS_MAX_STR_OUT           8192U
#define NSIS_FLAG_COMPRESSED       0x80000000U
#define NSIS_SIZE_MASK             0x7fffffffU
#define NSIS_BHO_SIZE_32           8U
#define NSIS_BHO_SIZE_64           12U
#define NSIS_LEGACY_NUM_BLOCKS     7U
#define NSIS_LEGACY_7BLK_PAGES_OFF 276U
#define NSIS_PARAMS_LANGTAB_SZ_OFF 0x20U
#define NSIS_PARAMS_CALLBACKS_OFF  0x28U
#define NSIS_NUM_CBS_STD           10U
#define NSIS_NUM_CBS_LEGACY        9U
#define NSIS_MAX_INST_TYPES        32U
#define NSIS_LANGTABLE_HDR_SIZE    10U
#define NSIS_LANG_EN_US            1033U
#define NSIS_PAGE_SIZE             64U
#define NSIS_SEC_STRIDE_UNICODE    2072U
#define NSIS_REG_STR_FLAG          0x80U
#define NSIS_REG_STR_64_BIT        0x40U
#define NSIS_REG_STR_OFF_MASK      0x3fU

/* Opcode layout shift boundaries */
#define NSIS_LOG_RAW_LOG        63U
#define NSIS_LOG_RAW_MAX        70U
#define NSIS_PARK_RAW_FONT_VER  44U
#define NSIS_PARK_RAW_FONT_NAME 45U
#define NSIS_PARK1_RAW_FPUTWS   58U
#define NSIS_PARK1_RAW_FGETWS   59U
#define NSIS_PARK1_RAW_LOCKWIN  69U
#define NSIS_PARK1_RAW_FINDPROC 70U
#define NSIS_PARK2_RAW_FPUTWS   59U
#define NSIS_PARK2_RAW_FGETWS   60U
#define NSIS_PARK2_RAW_LOCKWIN  70U
#define NSIS_PARK2_RAW_FINDPROC 71U
#define NSIS_PARK3_RAW_FPUTWS   60U
#define NSIS_PARK3_RAW_FGETWS   61U
#define NSIS_PARK3_RAW_WRUNINST 66U
#define NSIS_PARK3_RAW_LOG      67U
#define NSIS_PARK3_RAW_LOCKWIN  72U
#define NSIS_PARK3_RAW_FINDPROC 73U

/* String escape tokens by dialect */
#define NSIS2_CODE_SKIP  252U
#define NSIS2_CODE_VAR   253U
#define NSIS2_CODE_SHELL 254U
#define NSIS2_CODE_LANG  255U

#define NSIS3_CODE_LANG  1U
#define NSIS3_CODE_SHELL 2U
#define NSIS3_CODE_VAR   3U
#define NSIS3_CODE_SKIP  4U

#define PARK_CODE_SKIP  0xe000U
#define PARK_CODE_VAR   0xe001U
#define PARK_CODE_SHELL 0xe002U
#define PARK_CODE_LANG  0xe003U

static const char *const nsis_builtin_vars[] = {
	"CMDLINE",
	"INSTDIR",
	"OUTDIR",
	"EXEDIR",
	"LANGUAGE",
	"TEMP",
	"PLUGINSDIR",
	"EXEPATH",
	"EXEFILE",
	"HWNDPARENT",
	"_CLICK",
	"_OUTDIR",
};

static const char *const nsis_shell_folders[] = {
	"DESKTOP",
	"INTERNET",
	"SMPROGRAMS",
	"CONTROLS",
	"PRINTERS",
	"DOCUMENTS",
	"FAVORITES",
	"SMSTARTUP",
	"RECENT",
	"SENDTO",
	"BITBUCKET",
	"STARTMENU",
	NULL,
	"MUSIC",
	"VIDEOS",
	NULL,
	"DESKTOP",
	"DRIVES",
	"NETWORK",
	"NETHOOD",
	"FONTS",
	"TEMPLATES",
	"STARTMENU",
	"SMPROGRAMS",
	"SMSTARTUP",
	"DESKTOP",
	"APPDATA",
	"PRINTHOOD",
	"LOCALAPPDATA",
	"ALTSTARTUP",
	"ALTSTARTUP",
	"FAVORITES",
	"INTERNET_CACHE",
	"COOKIES",
	"HISTORY",
	"APPDATA",
	"WINDIR",
	"SYSDIR",
	"PROGRAM_FILES",
	"PICTURES",
	"PROFILE",
	"SYSTEMX86",
	"PROGRAM_FILESX86",
	"PROGRAM_FILES_COMMON",
	"PROGRAM_FILES_COMMONX86",
	"TEMPLATES",
	"DOCUMENTS",
	"ADMINTOOLS",
	"ADMINTOOLS",
	"CONNECTIONS",
	NULL,
	NULL,
	NULL,
	"MUSIC",
	"PICTURES",
	"VIDEOS",
	"RESOURCES",
	"RESOURCES_LOCALIZED",
	"COMMON_OEM_LINKS",
	"CDBURN_AREA",
	NULL,
	"COMPUTERSNEARME",
};

static void nsis_decode_sig(ut8 sig_out[16]) {
	volatile ut8 mask = NSIS_SIG_MASK;
	for (size_t i = 0; i < 16; i++) {
		sig_out[i] = NSIS_SIG_MASKED[i] ^ mask;
	}
}

static void nsis_entry_free(NsisEntry *e) {
	if (!e) {
		return;
	}
	free(e->name);
	free(e->libname);
	free(e->arch);
	free(e->machine);
	rz_buf_free(e->buf);
	free(e);
}

/**
 * \brief Free a parsed NsisArchive and all owned buffers/entries.
 */
RZ_IPI void rz_bin_nsis_free(RZ_NULLABLE NsisArchive *arch) {
	if (!arch) {
		return;
	}
	rz_pvector_free(arch->entries);
	free(arch->header_buf);
	free(arch->solid_data);
	free(arch);
}

/**
 * \brief Return a static human-readable name for an NsisCodec.
 */
RZ_IPI const char *rz_bin_nsis_codec_name(NsisCodec codec) {
	switch (codec) {
	case NSIS_CODEC_STORED:
		return "stored";
	case NSIS_CODEC_ZLIB:
		return "zlib";
	case NSIS_CODEC_LZMA:
		return "lzma";
	case NSIS_CODEC_LZMA_BCJ:
		return "lzma+bcj";
	default:
		return "unknown";
	}
}

/**
 * \brief Format an NSIS variable index (0..9, R0..R9, built-ins, or user variables) into \p buf.
 */
RZ_IPI void rz_bin_nsis_var_name(ut32 var_idx, RZ_OUT char *buf, size_t buf_sz) {
	if (!buf || buf_sz == 0) {
		return;
	}
	if (var_idx < 10) {
		snprintf(buf, buf_sz, "$%" PFMT32u, var_idx);
	} else if (var_idx < 20) {
		snprintf(buf, buf_sz, "$R%" PFMT32u, var_idx - 10);
	} else if (var_idx - 20 < RZ_ARRAY_SIZE(nsis_builtin_vars)) {
		snprintf(buf, buf_sz, "$%s", nsis_builtin_vars[var_idx - 20]);
	} else {
		ut32 user_idx = var_idx - (20U + (ut32)RZ_ARRAY_SIZE(nsis_builtin_vars));
		snprintf(buf, buf_sz, "$VAR_%" PFMT32u, user_idx);
	}
}

/**
 * \brief Normalize a raw opcode from a detected NSIS layout into the canonical NSIS_EW_* enum.
 */
RZ_IPI ut32 rz_bin_nsis_normalize_opcode(NsisOpcodeLayout layout, ut32 raw_op) {
	switch (layout) {
	case NSIS_LAYOUT_STANDARD:
		return raw_op < NSIS_EW_LOG ? raw_op : NSIS_EW_INVALID;
	case NSIS_LAYOUT_LOG:
		if (raw_op < NSIS_LOG_RAW_LOG) {
			return raw_op;
		}
		if (raw_op == NSIS_LOG_RAW_LOG) {
			return NSIS_EW_LOG;
		}
		if (raw_op <= NSIS_LOG_RAW_MAX) {
			return raw_op - 1;
		}
		return NSIS_EW_INVALID;
	case NSIS_LAYOUT_PARK1:
		if (raw_op < NSIS_PARK1_RAW_FPUTWS) {
			return raw_op;
		}
		if (raw_op == NSIS_PARK1_RAW_FPUTWS) {
			return NSIS_EW_FPUTWS;
		}
		if (raw_op == NSIS_PARK1_RAW_FGETWS) {
			return NSIS_EW_FGETWS;
		}
		if (raw_op <= NSIS_PARK1_RAW_LOCKWIN) {
			return raw_op - 2;
		}
		if (raw_op == NSIS_PARK1_RAW_FINDPROC) {
			return NSIS_EW_FINDPROC;
		}
		return NSIS_EW_INVALID;
	case NSIS_LAYOUT_PARK2:
		if (raw_op < NSIS_PARK_RAW_FONT_VER) {
			return raw_op;
		}
		if (raw_op == NSIS_PARK_RAW_FONT_VER) {
			return NSIS_EW_GETFONTVERSION;
		}
		if (raw_op < NSIS_PARK2_RAW_FPUTWS) {
			return raw_op - 1;
		}
		if (raw_op == NSIS_PARK2_RAW_FPUTWS) {
			return NSIS_EW_FPUTWS;
		}
		if (raw_op == NSIS_PARK2_RAW_FGETWS) {
			return NSIS_EW_FGETWS;
		}
		if (raw_op <= NSIS_PARK2_RAW_LOCKWIN) {
			return raw_op - 3;
		}
		if (raw_op == NSIS_PARK2_RAW_FINDPROC) {
			return NSIS_EW_FINDPROC;
		}
		return NSIS_EW_INVALID;
	case NSIS_LAYOUT_PARK3:
		if (raw_op < NSIS_PARK_RAW_FONT_VER) {
			return raw_op;
		}
		if (raw_op == NSIS_PARK_RAW_FONT_VER) {
			return NSIS_EW_GETFONTVERSION;
		}
		if (raw_op == NSIS_PARK_RAW_FONT_NAME) {
			return NSIS_EW_GETFONTNAME;
		}
		if (raw_op < NSIS_PARK3_RAW_FPUTWS) {
			return raw_op - 2;
		}
		if (raw_op == NSIS_PARK3_RAW_FPUTWS) {
			return NSIS_EW_FPUTWS;
		}
		if (raw_op == NSIS_PARK3_RAW_FGETWS) {
			return NSIS_EW_FGETWS;
		}
		if (raw_op <= NSIS_PARK3_RAW_WRUNINST) {
			return raw_op - 4;
		}
		if (raw_op == NSIS_PARK3_RAW_LOG) {
			return NSIS_EW_LOG;
		}
		if (raw_op <= NSIS_PARK3_RAW_LOCKWIN) {
			return raw_op - 5;
		}
		if (raw_op == NSIS_PARK3_RAW_FINDPROC) {
			return NSIS_EW_FINDPROC;
		}
		return NSIS_EW_INVALID;
	default:
		return NSIS_EW_INVALID;
	}
}

static bool nsis_is_unicode(NsisDialect dialect) {
	return dialect == NSIS_DIALECT_NSIS3_UNICODE || dialect == NSIS_DIALECT_PARK_UNICODE;
}

static bool nsis_lzma_props_plausible(const ut8 p[5], ut8 range_byte0) {
	if (p[0] >= NSIS_LZMA_MAX_PROP || range_byte0 != 0) {
		return false;
	}
	ut32 dict = rz_read_le32(p + 1);
	if (dict == 0 || dict > NSIS_MAX_LZMA_DICT) {
		return false;
	}
	return true;
}

static bool nsis_parse_blocks_with_stride(const ut8 *hdr, size_t hdr_len, bool is_64bit, NsisBlockHeader blocks[NSIS_NUM_BLOCKS], ut32 *strings_off_out, ut32 *strings_len_out) {
	ut32 bho_size = is_64bit ? NSIS_BHO_SIZE_64 : NSIS_BHO_SIZE_32;
	if (!hdr || hdr_len < 4U + (size_t)NSIS_NUM_BLOCKS * bho_size) {
		return false;
	}
	for (size_t i = 0; i < NSIS_NUM_BLOCKS; i++) {
		const ut8 *bp = hdr + 4U + i * bho_size;
		if (is_64bit && rz_read_le32(bp + 4) != 0) {
			return false;
		}
		blocks[i].offset = rz_read_le32(bp);
		blocks[i].num = rz_read_le32(bp + bho_size - 4U);
		/* NSIS_BLOCK_DATA offset points into the post-header datablock, not CommonHeader. */
		if (i < NSIS_BLOCK_DATA && blocks[i].offset > hdr_len) {
			return false;
		}
	}

	const NsisBlockHeader *pages = &blocks[NSIS_BLOCK_PAGES];
	if (pages->num > NSIS_MAX_PAGES ||
		(ut64)pages->num * NSIS_PAGE_SIZE > hdr_len - pages->offset) {
		return false;
	}

	const NsisBlockHeader *sections = &blocks[NSIS_BLOCK_SECTIONS];
	if (sections->num > NSIS_MAX_SECTIONS) {
		return false;
	}

	const NsisBlockHeader *entries = &blocks[NSIS_BLOCK_ENTRIES];
	if (entries->num > NSIS_MAX_OPCODES ||
		(ut64)entries->num * NSIS_ENTRY_SIZE > hdr_len - entries->offset) {
		return false;
	}
	if (is_64bit && entries->num > 0 && entries->offset < 4U + NSIS_NUM_BLOCKS * NSIS_BHO_SIZE_64) {
		return false;
	}

	const NsisBlockHeader *strings = &blocks[NSIS_BLOCK_STRINGS];
	if (strings->offset >= hdr_len) {
		return false;
	}
	ut32 str_end = (ut32)hdr_len;
	for (size_t i = 0; i < NSIS_BLOCK_DATA; i++) {
		if (blocks[i].offset > strings->offset && blocks[i].offset < str_end) {
			str_end = blocks[i].offset;
		}
	}
	if (str_end <= strings->offset) {
		return false;
	}
	if (strings_off_out) {
		*strings_off_out = strings->offset;
	}
	if (strings_len_out) {
		*strings_len_out = str_end - strings->offset;
	}
	return true;
}

static bool nsis_validate_common_header(const ut8 *hdr, size_t hdr_len, NsisArchive *arch) {
	if (!hdr || !arch || hdr_len < NSIS_MIN_COMMON_HEADER_SIZE) {
		return false;
	}
	bool is_64bit = false;
	NsisBlockHeader blocks[NSIS_NUM_BLOCKS] = { 0 };
	ut32 strings_off = 0;
	ut32 strings_len = 0;

	if (nsis_parse_blocks_with_stride(hdr, hdr_len, true, blocks, &strings_off, &strings_len)) {
		is_64bit = true;
	} else if (!nsis_parse_blocks_with_stride(hdr, hdr_len, false, blocks, &strings_off, &strings_len)) {
		return false;
	}

	memcpy(arch->blocks, blocks, sizeof(arch->blocks));
	arch->strings_off = strings_off;
	arch->strings_len = strings_len;
	arch->is_64bit = is_64bit;
	ut32 num_bhs = (!is_64bit && blocks[NSIS_BLOCK_PAGES].offset == NSIS_LEGACY_7BLK_PAGES_OFF)
		? NSIS_LEGACY_NUM_BLOCKS
		: NSIS_NUM_BLOCKS;
	ut32 bho_size = is_64bit ? NSIS_BHO_SIZE_64 : NSIS_BHO_SIZE_32;
	arch->params_offset = 4U + bho_size * num_bhs;
	arch->callbacks_offset = arch->params_offset + NSIS_PARAMS_CALLBACKS_OFF;
	arch->num_callbacks = (num_bhs == NSIS_LEGACY_NUM_BLOCKS) ? NSIS_NUM_CBS_LEGACY : NSIS_NUM_CBS_STD;
	arch->install_dir_offset = arch->callbacks_offset + arch->num_callbacks * 4U +
		(NSIS_MAX_INST_TYPES + 1U) * 4U;
	return true;
}

static bool nsis_try_decode_header(RzBuffer *buf, NsisArchive *arch) {
	ut64 data_start = arch->first_header_off + NSIS_FIRST_HEADER_SIZE;
	if (data_start >= arch->datablock_end || arch->datablock_end - data_start < 4) {
		return false;
	}
	ut64 avail = arch->datablock_end - data_start;
	ut64 off = data_start;
	ut32 first_len = 0;
	if (!rz_buf_read_le32_offset(buf, &off, &first_len)) {
		return false;
	}

	/* 1. Non-solid stored (uncompressed) */
	if ((first_len & NSIS_FLAG_COMPRESSED) == 0 &&
		first_len == arch->header_size &&
		avail >= 4 && first_len <= avail - 4) {
		ut8 *hdr = malloc(arch->header_size);
		if (!hdr) {
			return false;
		}
		ut64 hdr_off = off;
		if (rz_buf_read_offset(buf, &hdr_off, hdr, arch->header_size) &&
			nsis_validate_common_header(hdr, arch->header_size, arch)) {
			arch->header_buf = hdr;
			arch->header_len = arch->header_size;
			arch->codec = NSIS_CODEC_STORED;
			arch->solid = false;
			arch->datablock_off = hdr_off;
			return true;
		}
		free(hdr);
	}

	/* 2. Non-solid compressed (LZMA+BCJ, LZMA, or raw deflate zlib) */
	if ((first_len & NSIS_FLAG_COMPRESSED) != 0) {
		ut32 comp_len = first_len & NSIS_SIZE_MASK;
		if (comp_len > 0 && avail >= 4 && comp_len <= avail - 4) {
			ut64 comp_off = off;
			ut8 probe[8] = { 0 };
			size_t probe_len = (size_t)RZ_MIN((ut64)sizeof(probe), comp_len);
			ut64 probe_off = comp_off;
			if (rz_buf_read_offset(buf, &probe_off, probe, probe_len)) {
				size_t out_len = 0;
				/* Non-solid LZMA+BCJ */
				if (comp_len >= 7 && probe_len >= 7 && probe[0] <= 1 &&
					nsis_lzma_props_plausible(probe + 1, probe[6])) {
					ut8 *hdr = rz_lzma_raw_dec_buf_bounded(buf, comp_off + 6, comp_len - 6,
						probe + 1, probe[0] != 0, arch->header_size, false, &out_len);
					if (hdr && out_len == arch->header_size &&
						nsis_validate_common_header(hdr, out_len, arch)) {
						arch->header_buf = hdr;
						arch->header_len = out_len;
						arch->codec = NSIS_CODEC_LZMA_BCJ;
						arch->solid = false;
						arch->datablock_off = comp_off + comp_len;
						return true;
					}
					free(hdr);
				}
				/* Non-solid LZMA */
				if (comp_len >= 6 && probe_len >= 6 &&
					nsis_lzma_props_plausible(probe, probe[5])) {
					ut8 *hdr = rz_lzma_raw_dec_buf_bounded(buf, comp_off + 5, comp_len - 5,
						probe, false, arch->header_size, false, &out_len);
					if (hdr && out_len == arch->header_size &&
						nsis_validate_common_header(hdr, out_len, arch)) {
						arch->header_buf = hdr;
						arch->header_len = out_len;
						arch->codec = NSIS_CODEC_LZMA;
						arch->solid = false;
						arch->datablock_off = comp_off + comp_len;
						return true;
					}
					free(hdr);
				}
				/* Non-solid Zlib (raw deflate) */
				{
					ut8 *hdr = rz_inflatew_buf_bounded(buf, comp_off, comp_len,
						arch->header_size, false, -15, &out_len);
					if (hdr && out_len == arch->header_size &&
						nsis_validate_common_header(hdr, out_len, arch)) {
						arch->header_buf = hdr;
						arch->header_len = out_len;
						arch->codec = NSIS_CODEC_ZLIB;
						arch->solid = false;
						arch->datablock_off = comp_off + comp_len;
						return true;
					}
					free(hdr);
				}
			}
		}
	}

	/* 3. Solid compressed stream starting at data_start: first 4 decompressed bytes == header_size */
	if (arch->header_size > NSIS_MAX_HEADER_BYTES - 4) {
		return false;
	}
	size_t need = (size_t)arch->header_size + 4;
	ut8 probe[8] = { 0 };
	size_t probe_len = (size_t)RZ_MIN((ut64)sizeof(probe), avail);
	ut64 probe_off = data_start;
	if (probe_len == 0 || !rz_buf_read_offset(buf, &probe_off, probe, probe_len)) {
		return false;
	}

	/* Solid LZMA+BCJ */
	if (avail >= 7 && probe_len >= 7 && probe[0] <= 1 &&
		nsis_lzma_props_plausible(probe + 1, probe[6])) {
		size_t out_len = 0;
		ut8 *tmp = rz_lzma_raw_dec_buf_bounded(buf, data_start + 6, avail - 6,
			probe + 1, probe[0] != 0, need, true, &out_len);
		if (tmp && out_len == need && rz_read_le32(tmp) == arch->header_size &&
			nsis_validate_common_header(tmp + 4, arch->header_size, arch)) {
			ut8 *hdr = malloc(arch->header_size);
			if (hdr) {
				memcpy(hdr, tmp + 4, arch->header_size);
				free(tmp);
				arch->header_buf = hdr;
				arch->header_len = arch->header_size;
				arch->codec = NSIS_CODEC_LZMA_BCJ;
				arch->solid = true;
				arch->solid_bcj_flag = probe[0] != 0;
				memcpy(arch->solid_lzma_props, probe + 1, 5);
				arch->datablock_off = data_start + 6;
				return true;
			}
		}
		free(tmp);
	}

	/* Solid LZMA */
	if (avail >= 6 && probe_len >= 6 && nsis_lzma_props_plausible(probe, probe[5])) {
		size_t out_len = 0;
		ut8 *tmp = rz_lzma_raw_dec_buf_bounded(buf, data_start + 5, avail - 5,
			probe, false, need, true, &out_len);
		if (tmp && out_len == need && rz_read_le32(tmp) == arch->header_size &&
			nsis_validate_common_header(tmp + 4, arch->header_size, arch)) {
			ut8 *hdr = malloc(arch->header_size);
			if (hdr) {
				memcpy(hdr, tmp + 4, arch->header_size);
				free(tmp);
				arch->header_buf = hdr;
				arch->header_len = arch->header_size;
				arch->codec = NSIS_CODEC_LZMA;
				arch->solid = true;
				memcpy(arch->solid_lzma_props, probe, 5);
				arch->datablock_off = data_start + 5;
				return true;
			}
		}
		free(tmp);
	}

	/* Solid Zlib */
	{
		size_t out_len = 0;
		ut8 *tmp = rz_inflatew_buf_bounded(buf, data_start, avail, need, true, -15, &out_len);
		if (tmp && out_len == need && rz_read_le32(tmp) == arch->header_size &&
			nsis_validate_common_header(tmp + 4, arch->header_size, arch)) {
			ut8 *hdr = malloc(arch->header_size);
			if (hdr) {
				memcpy(hdr, tmp + 4, arch->header_size);
				free(tmp);
				arch->header_buf = hdr;
				arch->header_len = arch->header_size;
				arch->codec = NSIS_CODEC_ZLIB;
				arch->solid = true;
				arch->datablock_off = data_start;
				return true;
			}
		}
		free(tmp);
	}

	return false;
}

static bool nsis_try_first_header_at(RzBuffer *buf, ut64 file_sz, ut64 fh_off, const ut8 sig[16], NsisArchive *arch_out) {
	if (fh_off > file_sz || file_sz - fh_off < NSIS_FIRST_HEADER_SIZE + 4) {
		return false;
	}
	ut64 off = fh_off;
	ut32 flags = 0;
	ut8 fh_sig[16];
	ut32 header_size = 0;
	ut32 archive_size = 0;
	if (!rz_buf_read_le32_offset(buf, &off, &flags) ||
		!rz_buf_read_offset(buf, &off, fh_sig, sizeof(fh_sig)) ||
		!rz_buf_read_le32_offset(buf, &off, &header_size) ||
		!rz_buf_read_le32_offset(buf, &off, &archive_size)) {
		return false;
	}
	if (memcmp(fh_sig, sig, 16) != 0) {
		return false;
	}
	if ((flags & ~0xfU) != 0) {
		return false;
	}
	if (header_size < NSIS_MIN_COMMON_HEADER_SIZE || header_size > NSIS_MAX_HEADER_BYTES) {
		return false;
	}
	if (archive_size < NSIS_FIRST_HEADER_SIZE + 4) {
		return false;
	}
	ut64 avail = file_sz - fh_off;
	ut64 eff_arc = RZ_MIN((ut64)archive_size, avail);
	bool has_crc = ((flags & NSIS_FH_FLAG_FORCE_CRC) != 0) || ((flags & NSIS_FH_FLAG_NO_CRC) == 0);
	ut64 db_end = fh_off + eff_arc;
	if (has_crc && archive_size <= avail && eff_arc > NSIS_FIRST_HEADER_SIZE + 8) {
		db_end -= 4;
	}
	if (db_end <= fh_off + NSIS_FIRST_HEADER_SIZE + 4) {
		return false;
	}

	NsisArchive tmp;
	memset(&tmp, 0, sizeof(tmp));
	tmp.first_header_off = fh_off;
	tmp.fh_flags = flags;
	tmp.header_size = header_size;
	tmp.archive_size = archive_size;
	tmp.datablock_end = db_end;

	if (!nsis_try_decode_header(buf, &tmp)) {
		return false;
	}

	if (arch_out) {
		*arch_out = tmp;
	} else {
		free(tmp.header_buf);
	}
	return true;
}

static bool nsis_pe_overlay_offset(RzBuffer *buf, ut64 file_sz, ut64 *overlay_out) {
	if (file_sz < NSIS_PE_DOS_HDR_SIZE) {
		return false;
	}
	ut64 off = 0;
	ut8 mz[2] = { 0 };
	if (!rz_buf_read_offset(buf, &off, mz, sizeof(mz)) ||
		mz[0] != 'M' || mz[1] != 'Z') {
		return false;
	}
	off = NSIS_PE_LFANEW_OFF;
	ut32 pe_off = 0;
	if (!rz_buf_read_le32_offset(buf, &off, &pe_off)) {
		return false;
	}
	if (pe_off < NSIS_PE_DOS_HDR_SIZE || (ut64)pe_off > file_sz - NSIS_PE_COFF_HDR_SIZE) {
		return false;
	}
	off = pe_off;
	ut8 pe_sig[4] = { 0 };
	ut16 machine = 0;
	ut16 num_sects = 0;
	ut16 opt_sz = 0;
	if (!rz_buf_read_offset(buf, &off, pe_sig, sizeof(pe_sig)) ||
		memcmp(pe_sig, "PE\0\0", 4) != 0 ||
		!rz_buf_read_le16_offset(buf, &off, &machine) ||
		!rz_buf_read_le16_offset(buf, &off, &num_sects)) {
		return false;
	}
	(void)machine;
	off = (ut64)pe_off + NSIS_PE_OPT_HDR_SZ_OFF;
	if (!rz_buf_read_le16_offset(buf, &off, &opt_sz)) {
		return false;
	}
	if (num_sects == 0 || num_sects > NSIS_MAX_PE_SECTS) {
		return false;
	}
	ut64 sect_off = (ut64)pe_off + NSIS_PE_COFF_HDR_SIZE + (ut64)opt_sz;
	ut64 sects_bytes = (ut64)num_sects * NSIS_PE_SECT_HDR_SIZE;
	if (sect_off > file_sz || sects_bytes > file_sz - sect_off) {
		return false;
	}
	ut64 max_end = 0;
	for (ut16 i = 0; i < num_sects; i++) {
		ut64 sh_off = sect_off + (ut64)i * NSIS_PE_SECT_HDR_SIZE + NSIS_PE_SECT_RAWSZ_OFF;
		ut32 raw_sz = 0;
		ut32 raw_ptr = 0;
		if (!rz_buf_read_le32_offset(buf, &sh_off, &raw_sz) ||
			!rz_buf_read_le32_offset(buf, &sh_off, &raw_ptr)) {
			return false;
		}
		if (raw_sz == 0) {
			continue;
		}
		ut64 end = (ut64)raw_ptr + (ut64)raw_sz;
		if (end <= file_sz && end > max_end) {
			max_end = end;
		}
	}
	if (max_end == 0 || max_end >= file_sz) {
		return false;
	}
	*overlay_out = max_end;
	return true;
}

static bool nsis_locate_archive(RzBuffer *buf, NsisArchive *arch_out) {
	ut64 file_sz = rz_buf_size(buf);
	if (file_sz == UT64_MAX || file_sz < NSIS_FIRST_HEADER_SIZE + 4) {
		return false;
	}
	ut8 sig[16];
	nsis_decode_sig(sig);

	/* Fast path 1: standalone overlay at offset 0 (e.g. extracted uninstaller NSIS archive) */
	if (nsis_try_first_header_at(buf, file_sz, 0, sig, arch_out)) {
		return true;
	}

	/* Fast path 2: PE overlay (exact and 512-byte aligned, catches non-aligned malware stubs) */
	ut64 pe_ov = 0;
	if (nsis_pe_overlay_offset(buf, file_sz, &pe_ov)) {
		if (nsis_try_first_header_at(buf, file_sz, pe_ov, sig, arch_out)) {
			return true;
		}
		ut64 aligned = (pe_ov + (NSIS_ALIGN_512 - 1ULL)) & ~(NSIS_ALIGN_512 - 1ULL);
		if (aligned != pe_ov && aligned < file_sz &&
			nsis_try_first_header_at(buf, file_sz, aligned, sig, arch_out)) {
			return true;
		}
	}

	/* Fallback: chunked 512-byte aligned scan capped at NSIS_MAX_SCAN_BYTES */
	ut64 scan_limit = RZ_MIN(file_sz, (ut64)NSIS_MAX_SCAN_BYTES);
	if (scan_limit < NSIS_FIRST_HEADER_SIZE + 4) {
		return false;
	}
	ut8 *chunk = malloc(NSIS_SCAN_CHUNK);
	if (!chunk) {
		return false;
	}
	bool found = false;
	ut64 off = NSIS_ALIGN_512;
	while (off <= scan_limit - (NSIS_FIRST_HEADER_SIZE + 4)) {
		size_t win = (size_t)RZ_MIN((ut64)NSIS_SCAN_CHUNK, scan_limit - off);
		ut64 rd_off = off;
		if (win < NSIS_FIRST_HEADER_SIZE || !rz_buf_read_offset(buf, &rd_off, chunk, win)) {
			break;
		}
		for (ut64 rel = 0; rel <= (ut64)win - NSIS_FIRST_HEADER_SIZE; rel += NSIS_ALIGN_512) {
			if (memcmp(chunk + rel + 4, sig, 16) == 0) {
				if (nsis_try_first_header_at(buf, file_sz, off + rel, sig, arch_out)) {
					found = true;
					break;
				}
			}
		}
		if (found) {
			break;
		}
		ut64 step = ((ut64)win / NSIS_ALIGN_512) * NSIS_ALIGN_512;
		if (step == 0 || UT64_ADD_OVFCHK(off, step)) {
			break;
		}
		off += step;
	}
	free(chunk);
	return found;
}

static bool nsis_is_plausible_shell_pair(ut8 c0, ut8 c1) {
	if (c0 == 0 || c1 == 0) {
		return false;
	}
	if ((c0 & NSIS_REG_STR_FLAG) != 0) {
		return true;
	}
	return c0 < RZ_ARRAY_SIZE(nsis_shell_folders) && c1 < RZ_ARRAY_SIZE(nsis_shell_folders);
}

static void nsis_detect_dialect(NsisArchive *arch) {
	const ut8 *sb = arch->header_buf + arch->strings_off;
	size_t slen = arch->strings_len;
	bool is_unicode = false;

	/* Check section struct stride if sections exist: ANSI = 1048, Unicode = 2072 or 16416 */
	if (arch->blocks[NSIS_BLOCK_SECTIONS].num > 0 &&
		arch->blocks[NSIS_BLOCK_ENTRIES].offset > arch->blocks[NSIS_BLOCK_SECTIONS].offset) {
		ut64 sec_bytes = arch->blocks[NSIS_BLOCK_ENTRIES].offset - arch->blocks[NSIS_BLOCK_SECTIONS].offset;
		ut64 stride = sec_bytes / arch->blocks[NSIS_BLOCK_SECTIONS].num;
		if (stride >= NSIS_SEC_STRIDE_UNICODE) {
			is_unicode = true;
		}
	}

	/* Inspect strings block UTF-16LE pattern: starts with NUL u16 (00 00) followed by UTF-16LE chars/tokens */
	if (!is_unicode && slen >= 6 && sb[0] == 0 && sb[1] == 0) {
		size_t sample = RZ_MIN(slen, (size_t)256) & ~(size_t)1;
		size_t zero_hi = 0;
		size_t ascii_lo = 0;
		size_t tok_hits = 0;
		for (size_t i = 2; i + 1 < sample; i += 2) {
			ut16 w = rz_read_le16(sb + i);
			if ((w >= PARK_CODE_SKIP && w <= PARK_CODE_LANG) ||
				(w >= NSIS3_CODE_LANG && w <= NSIS3_CODE_SKIP)) {
				tok_hits++;
			}
			if (sb[i + 1] == 0) {
				zero_hi++;
				if (sb[i] >= 0x20 && sb[i] < 0x7f) {
					ascii_lo++;
				}
			}
		}
		size_t total_words = (sample - 2) / 2;
		if (ascii_lo >= 3 && (zero_hi + tok_hits) * 2 >= total_words) {
			is_unicode = true;
		}
	}

	if (is_unicode) {
		size_t nwords = RZ_MIN(slen / 2, (size_t)65536);
		bool strong_nsis3 = false;
		size_t park_hits = 0;
		size_t nsis3_hits = 0;
		for (size_t i = 0; i + 2 < nwords; i++) {
			ut16 w0 = rz_read_le16(sb + i * 2);
			ut16 w1 = rz_read_le16(sb + (i + 1) * 2);
			ut16 w2 = rz_read_le16(sb + (i + 2) * 2);
			if (w0 == 0 && w1 == NSIS3_CODE_VAR && (w2 & 0x8080U) == 0x8080U) {
				strong_nsis3 = true;
				break;
			}
			if (w1 >= PARK_CODE_SKIP && w1 <= PARK_CODE_LANG && w2 != 0) {
				park_hits++;
			} else if (w0 == 0 && w1 == NSIS3_CODE_SHELL &&
				nsis_is_plausible_shell_pair((ut8)(w2 & 0xff), (ut8)(w2 >> 8))) {
				nsis3_hits++;
			}
		}
		if (strong_nsis3) {
			arch->dialect = NSIS_DIALECT_NSIS3_UNICODE;
		} else if (park_hits > nsis3_hits) {
			arch->dialect = NSIS_DIALECT_PARK_UNICODE;
		} else {
			arch->dialect = NSIS_DIALECT_NSIS3_UNICODE;
		}
	} else {
		size_t nbytes = RZ_MIN(slen, (size_t)65536);
		bool strong_nsis3 = false;
		size_t nsis2_hits = 0;
		size_t nsis3_hits = 0;
		for (size_t i = 0; i + 3 < nbytes; i++) {
			if (sb[i] != 0) {
				continue;
			}
			ut8 c = sb[i + 1];
			ut8 c0 = sb[i + 2];
			ut8 c1 = sb[i + 3];
			if (c == NSIS3_CODE_VAR && (c0 & 0x80U) != 0 && (c1 & 0x80U) != 0) {
				strong_nsis3 = true;
				break;
			}
			if (c == NSIS3_CODE_SHELL && nsis_is_plausible_shell_pair(c0, c1)) {
				nsis3_hits++;
			} else if (c == NSIS2_CODE_VAR && (c0 & 0x80U) != 0 && (c1 & 0x80U) != 0) {
				nsis2_hits++;
			} else if (c == NSIS2_CODE_SHELL && nsis_is_plausible_shell_pair(c0, c1)) {
				nsis2_hits++;
			}
		}
		if (strong_nsis3 || nsis3_hits > nsis2_hits) {
			arch->dialect = NSIS_DIALECT_NSIS3_ANSI;
		} else {
			arch->dialect = NSIS_DIALECT_NSIS2_ANSI;
		}
	}
}

static bool nsis_lang_lookup(const NsisArchive *arch, ut32 lang_idx, st32 *str_off_out) {
	if (!arch || arch->blocks[NSIS_BLOCK_LANGTABLES].num == 0 ||
		arch->langtable_size <= NSIS_LANGTABLE_HDR_SIZE) {
		return false;
	}
	ut32 max_ids = (arch->langtable_size - NSIS_LANGTABLE_HDR_SIZE) / 4;
	if (lang_idx >= max_ids) {
		return false;
	}
	ut32 lt_base = arch->blocks[NSIS_BLOCK_LANGTABLES].offset;
	ut32 lt_num = arch->blocks[NSIS_BLOCK_LANGTABLES].num;

	/* Prefer English (1033) when available, otherwise use the first language table */
	ut32 chosen = 0;
	for (ut32 k = 0; k < lt_num; k++) {
		ut64 off = (ut64)lt_base + (ut64)k * arch->langtable_size;
		if (off > arch->header_len || arch->header_len - off < arch->langtable_size) {
			break;
		}
		ut16 lid = rz_read_le16(arch->header_buf + off);
		if (lid == NSIS_LANG_EN_US) {
			chosen = k;
			break;
		}
	}
	ut64 entry_off = (ut64)lt_base + (ut64)chosen * arch->langtable_size +
		NSIS_LANGTABLE_HDR_SIZE + (ut64)lang_idx * 4;
	if (entry_off > arch->header_len || arch->header_len - entry_off < 4) {
		return false;
	}
	*str_off_out = (st32)rz_read_le32(arch->header_buf + entry_off);
	return true;
}

static bool nsis_str_eq_u16_ascii(const ut8 *p, size_t avail_bytes, const char *ascii) {
	size_t i = 0;
	for (; ascii[i] != '\0'; i++) {
		if ((i + 1) * 2 > avail_bytes) {
			return false;
		}
		if (rz_read_le16(p + i * 2) != (ut8)ascii[i]) {
			return false;
		}
	}
	return (i + 1) * 2 <= avail_bytes && rz_read_le16(p + i * 2) == 0;
}

static bool nsis_str_eq_ascii(const ut8 *p, size_t avail_bytes, const char *ascii) {
	size_t len = strlen(ascii);
	return len < avail_bytes && memcmp(p, ascii, len + 1) == 0;
}

static void nsis_append_shell(const NsisArchive *arch, RzStrBuf *sb, ut8 idx1, ut8 idx2) {
	if ((idx1 & NSIS_REG_STR_FLAG) != 0) {
		ut32 reg_off = idx1 & NSIS_REG_STR_OFF_MASK;
		bool is64 = (idx1 & NSIS_REG_STR_64_BIT) != 0;
		const ut8 *sblk = arch->header_buf + arch->strings_off;
		const char *base_name = NULL;
		if (nsis_is_unicode(arch->dialect)) {
			size_t boff = (size_t)reg_off * 2;
			if (boff < arch->strings_len) {
				size_t rem = arch->strings_len - boff;
				if (nsis_str_eq_u16_ascii(sblk + boff, rem, "ProgramFilesDir")) {
					base_name = is64 ? "$PROGRAMFILES64" : "$PROGRAMFILES";
				} else if (nsis_str_eq_u16_ascii(sblk + boff, rem, "CommonFilesDir")) {
					base_name = is64 ? "$COMMONFILES64" : "$COMMONFILES";
				}
			}
		} else if (reg_off < arch->strings_len) {
			size_t rem = arch->strings_len - reg_off;
			if (nsis_str_eq_ascii(sblk + reg_off, rem, "ProgramFilesDir")) {
				base_name = is64 ? "$PROGRAMFILES64" : "$PROGRAMFILES";
			} else if (nsis_str_eq_ascii(sblk + reg_off, rem, "CommonFilesDir")) {
				base_name = is64 ? "$COMMONFILES64" : "$COMMONFILES";
			}
		}
		if (base_name) {
			rz_strbuf_append(sb, base_name);
		} else {
			rz_strbuf_appendf(sb, "$REG_%" PFMT32u, reg_off);
		}
		return;
	}

	if (idx1 < RZ_ARRAY_SIZE(nsis_shell_folders) && nsis_shell_folders[idx1]) {
		rz_strbuf_appendf(sb, "$%s", nsis_shell_folders[idx1]);
		return;
	}
	if (idx2 < RZ_ARRAY_SIZE(nsis_shell_folders) && nsis_shell_folders[idx2]) {
		rz_strbuf_appendf(sb, "$%s", nsis_shell_folders[idx2]);
		return;
	}
	rz_strbuf_appendf(sb, "$SHELL_%u_%u", (unsigned)idx1, (unsigned)idx2);
}

static void nsis_append_char_escaped(RzStrBuf *sb, ut32 cp, bool escape_script) {
	if (escape_script) {
		switch (cp) {
		case '\t':
			rz_strbuf_append(sb, "$\\t");
			return;
		case '\n':
			rz_strbuf_append(sb, "$\\n");
			return;
		case '\r':
			rz_strbuf_append(sb, "$\\r");
			return;
		case '"':
			rz_strbuf_append(sb, "$\\\"");
			return;
		case '$':
			rz_strbuf_append(sb, "$$");
			return;
		default:
			break;
		}
	}
	if (cp < 0x80) {
		char c = (char)cp;
		rz_strbuf_append_n(sb, &c, 1);
	} else {
		ut8 utf8[4];
		size_t n = rz_utf8_encode(utf8, (RzCodePoint)cp);
		if (n > 0) {
			rz_strbuf_append_n(sb, (const char *)utf8, n);
		}
	}
}

static void nsis_decode_string_rec(const NsisArchive *arch, st32 str_off, bool escape_script, ut32 depth, RzStrBuf *sb) {
	if (depth >= NSIS_MAX_STR_DEPTH || rz_strbuf_length(sb) >= NSIS_MAX_STR_OUT) {
		return;
	}
	if (str_off < 0) {
		ut32 lang_idx = (ut32)(-(st64)str_off - 1);
		st32 resolved = 0;
		if (nsis_lang_lookup(arch, lang_idx, &resolved) && resolved > 0) {
			nsis_decode_string_rec(arch, resolved, escape_script, depth + 1, sb);
		} else {
			rz_strbuf_appendf(sb, "$(LSTR_%" PFMT32u ")", lang_idx);
		}
		return;
	}

	const ut8 *sblk = arch->header_buf + arch->strings_off;
	size_t slen = arch->strings_len;
	char vbuf[32];

	if (nsis_is_unicode(arch->dialect)) {
		ut64 boff = (ut64)(ut32)str_off * 2;
		if (boff >= slen) {
			return;
		}
		size_t pos = (size_t)boff;
		bool is_park = arch->dialect == NSIS_DIALECT_PARK_UNICODE;
		while (pos + 1 < slen && rz_strbuf_length(sb) < NSIS_MAX_STR_OUT) {
			ut16 c = rz_read_le16(sblk + pos);
			pos += 2;
			if (c == 0) {
				break;
			}
			if (is_park) {
				if (c >= PARK_CODE_SKIP && c <= PARK_CODE_LANG) {
					if (pos + 1 >= slen) {
						break;
					}
					ut16 n = rz_read_le16(sblk + pos);
					pos += 2;
					if (n == 0) {
						break;
					}
					if (c == PARK_CODE_SKIP) {
						nsis_append_char_escaped(sb, n, escape_script);
					} else if (c == PARK_CODE_SHELL) {
						nsis_append_shell(arch, sb, (ut8)(n & 0xff), (ut8)(n >> 8));
					} else {
						ut32 idx = n & 0x7fffU;
						if (c == PARK_CODE_VAR) {
							rz_bin_nsis_var_name(idx, vbuf, sizeof(vbuf));
							rz_strbuf_append(sb, vbuf);
						} else {
							nsis_decode_string_rec(arch, -(st32)(idx + 1), escape_script, depth + 1, sb);
						}
					}
					continue;
				}
			} else if (c <= NSIS3_CODE_SKIP) {
				if (pos + 1 >= slen) {
					break;
				}
				ut16 n = rz_read_le16(sblk + pos);
				pos += 2;
				if (n == 0) {
					break;
				}
				if (c == NSIS3_CODE_SKIP) {
					nsis_append_char_escaped(sb, n, escape_script);
				} else if (c == NSIS3_CODE_SHELL) {
					nsis_append_shell(arch, sb, (ut8)(n & 0xff), (ut8)(n >> 8));
				} else {
					ut32 idx = (ut32)((n & 0x7fU) | (((n >> 8) & 0x7fU) << 7));
					if (c == NSIS3_CODE_VAR) {
						rz_bin_nsis_var_name(idx, vbuf, sizeof(vbuf));
						rz_strbuf_append(sb, vbuf);
					} else {
						nsis_decode_string_rec(arch, -(st32)(idx + 1), escape_script, depth + 1, sb);
					}
				}
				continue;
			}
			/* Handle UTF-16 surrogate pairs */
			if (c >= 0xd800 && c <= 0xdbff && pos + 1 < slen) {
				ut16 lo = rz_read_le16(sblk + pos);
				if (lo >= 0xdc00 && lo <= 0xdfff) {
					pos += 2;
					ut32 cp = 0x10000U + (((ut32)(c - 0xd800) << 10) | (ut32)(lo - 0xdc00));
					nsis_append_char_escaped(sb, cp, escape_script);
					continue;
				}
			}
			nsis_append_char_escaped(sb, c, escape_script);
		}
		return;
	}

	/* ANSI (NSIS-2 or NSIS-3) */
	size_t pos = (size_t)(ut32)str_off;
	if (pos >= slen) {
		return;
	}
	bool is_v3 = arch->dialect == NSIS_DIALECT_NSIS3_ANSI;
	while (pos < slen && rz_strbuf_length(sb) < NSIS_MAX_STR_OUT) {
		ut8 c = sblk[pos++];
		if (c == 0) {
			break;
		}
		bool is_special = is_v3 ? (c <= NSIS3_CODE_SKIP) : (c >= NSIS2_CODE_SKIP);
		if (is_special) {
			if (pos >= slen) {
				break;
			}
			ut8 c0 = sblk[pos++];
			if (c0 == 0) {
				break;
			}
			ut8 skip_tok = is_v3 ? NSIS3_CODE_SKIP : NSIS2_CODE_SKIP;
			if (c == skip_tok) {
				nsis_append_char_escaped(sb, c0, escape_script);
				continue;
			}
			if (pos >= slen) {
				break;
			}
			ut8 c1 = sblk[pos++];
			if (c1 == 0) {
				break;
			}
			ut8 shell_tok = is_v3 ? NSIS3_CODE_SHELL : NSIS2_CODE_SHELL;
			ut8 var_tok = is_v3 ? NSIS3_CODE_VAR : NSIS2_CODE_VAR;
			if (c == shell_tok) {
				nsis_append_shell(arch, sb, c0, c1);
			} else {
				ut32 idx = (ut32)((c0 & 0x7fU) | (((ut32)(c1 & 0x7fU)) << 7));
				if (c == var_tok) {
					rz_bin_nsis_var_name(idx, vbuf, sizeof(vbuf));
					rz_strbuf_append(sb, vbuf);
				} else {
					nsis_decode_string_rec(arch, -(st32)(idx + 1), escape_script, depth + 1, sb);
				}
			}
			continue;
		}
		nsis_append_char_escaped(sb, c, escape_script);
	}
}

/**
 * \brief Decode an NSIS string table entry (or negative language-string ID) into a UTF-8 string.
 */
RZ_IPI RZ_OWN char *rz_bin_nsis_decode_string(RZ_NONNULL const NsisArchive *arch, st32 str_off, bool escape_script) {
	rz_return_val_if_fail(arch && arch->header_buf, NULL);
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	nsis_decode_string_rec(arch, str_off, escape_script, 0, &sb);
	char *res = rz_strbuf_drain_nofree(&sb);
	return res ? res : rz_str_dup("");
}

static const ut8 nsis_cmd_max_params[NSIS_EW_COUNT] = {
	0, /* INVALID */
	0, /* RET */
	1, /* NOP */
	1, /* ABORT */
	0, /* QUIT */
	2, /* CALL */
	6, /* UPDATETEXT */
	1, /* SLEEP */
	0, /* BRINGTOFRONT */
	2, /* CHDETAILSVIEW */
	2, /* SETFILEATTRIBUTES */
	3, /* CREATEDIR */
	3, /* IFFILEEXISTS */
	4, /* SETFLAG */
	4, /* IFFLAG */
	2, /* GETFLAG */
	4, /* RENAME */
	3, /* GETFULLPATHNAME */
	2, /* SEARCHPATH */
	2, /* GETTEMPFILENAME */
	6, /* EXTRACTFILE */
	2, /* DELETEFILE */
	6, /* MESSAGEBOX */
	2, /* RMDIR */
	2, /* STRLEN */
	4, /* ASSIGNVAR */
	5, /* STRCMP */
	3, /* READENVSTR */
	6, /* INTCMP */
	4, /* INTOP */
	4, /* INTFMT */
	6, /* PUSHPOP */
	5, /* FINDWINDOW */
	6, /* SENDMESSAGE */
	3, /* ISWINDOW */
	3, /* GETDLGITEM */
	2, /* SETCTLCOLORS */
	4, /* SETBRANDINGIMAGE */
	5, /* CREATEFONT */
	4, /* SHOWWINDOW */
	6, /* SHELLEXEC */
	3, /* EXECUTE */
	3, /* GETFILETIME */
	4, /* GETDLLVERSION */
	6, /* REGISTERDLL */
	6, /* CREATESHORTCUT */
	4, /* COPYFILES */
	1, /* REBOOT */
	5, /* WRITEINI */
	4, /* READINISTR */
	5, /* DELREG */
	6, /* WRITEREG */
	5, /* READREGSTR */
	5, /* REGENUM */
	1, /* FCLOSE */
	4, /* FOPEN */
	3, /* FPUTS */
	4, /* FGETS */
	4, /* FSEEK */
	1, /* FINDCLOSE */
	2, /* FINDNEXT */
	3, /* FINDFIRST */
	4, /* WRITEUNINSTALLER */
	5, /* SECTIONSET */
	4, /* INSTTYPESET */
	6, /* GETOSINFO / GETLABELADDR */
	2, /* GETFUNCTIONADDR (reserved) */
	1, /* LOCKWINDOW */
	4, /* FPUTWS */
	4, /* FGETWS */
	2, /* LOG */
	2, /* FINDPROC */
	2, /* GETFONTVERSION */
	2, /* GETFONTNAME */
};

static st32 nsis_find_bad_cmd(const NsisArchive *arch, NsisOpcodeLayout layout) {
	const NsisBlockHeader *entries = &arch->blocks[NSIS_BLOCK_ENTRIES];
	const ut8 *base = arch->header_buf + entries->offset;
	bool is_nsis3 = arch->dialect == NSIS_DIALECT_NSIS3_ANSI || arch->dialect == NSIS_DIALECT_NSIS3_UNICODE;
	st32 bad_cmd = -1;

	for (ut32 i = 0; i < entries->num; i++) {
		const ut8 *ep = base + (size_t)i * NSIS_ENTRY_SIZE;
		ut32 id = rz_bin_nsis_normalize_opcode(layout, rz_read_le32(ep));
		if (id == NSIS_EW_INVALID || id >= NSIS_EW_COUNT) {
			continue;
		}
		if (bad_cmd >= 0 && id >= (ut32)bad_cmd) {
			continue;
		}
		if (id == NSIS_EW_GETFUNCTIONADDR || (!is_nsis3 && id == NSIS_EW_GETOSINFO)) {
			bad_cmd = (st32)id;
			continue;
		}
		ut32 nparams = 0;
		for (ut32 k = 6; k > 0; k--) {
			if (rz_read_le32(ep + k * 4U) != 0) {
				nparams = k;
				break;
			}
		}
		if (id == NSIS_EW_FINDPROC && nparams == 0) {
			bad_cmd = (st32)id;
			continue;
		}
		if (nparams > nsis_cmd_max_params[id]) {
			bad_cmd = (st32)id;
		}
	}
	return bad_cmd;
}

static void nsis_detect_layout(NsisArchive *arch) {
	arch->layout = (arch->dialect == NSIS_DIALECT_PARK_UNICODE) ? NSIS_LAYOUT_PARK1 : NSIS_LAYOUT_STANDARD;

	const NsisBlockHeader *entries = &arch->blocks[NSIS_BLOCK_ENTRIES];
	const ut8 *base = arch->header_buf + entries->offset;
	bool detected_by_uninst = false;

	/* Probe EW_WRITEUNINSTALLER signature: params[4]==0, params[5]==0, params[3] == "$INSTDIR\\" + params[0] */
	for (ut32 i = 0; i < entries->num; i++) {
		const ut8 *ep = base + (size_t)i * NSIS_ENTRY_SIZE;
		ut32 raw_op = rz_read_le32(ep);
		if (raw_op < NSIS_EW_WRITEUNINSTALLER || raw_op > NSIS_EW_WRITEUNINSTALLER + 4) {
			continue;
		}
		st32 p0 = (st32)rz_read_le32(ep + 4);
		st32 p3 = (st32)rz_read_le32(ep + 16);
		ut32 p4 = rz_read_le32(ep + 20);
		ut32 p5 = rz_read_le32(ep + 24);
		if (p4 != 0 || p5 != 0 || p0 <= 0 || p3 <= 0) {
			continue;
		}
		char *s0 = rz_bin_nsis_decode_string(arch, p0, false);
		char *s3 = rz_bin_nsis_decode_string(arch, p3, false);
		bool match = s0 && s3 && RZ_STR_ISNOTEMPTY(s0) &&
			rz_str_startswith(s3, "$INSTDIR\\") &&
			RZ_STR_EQ(s3 + strlen("$INSTDIR\\"), s0);
		free(s0);
		free(s3);
		if (match) {
			ut32 delta = raw_op - NSIS_EW_WRITEUNINSTALLER;
			if (delta == 0) {
				arch->layout = NSIS_LAYOUT_STANDARD;
			} else if (delta == 2) {
				arch->layout = NSIS_LAYOUT_PARK1;
			} else if (delta == 3) {
				arch->layout = NSIS_LAYOUT_PARK2;
			} else if (delta == 4) {
				arch->layout = NSIS_LAYOUT_PARK3;
			}
			detected_by_uninst = true;
			break;
		}
	}

	/* Parameter-count validation detects NSIS_LAYOUT_LOG and Park2/Park3 without WriteUninstaller */
	st32 bad_cmd = nsis_find_bad_cmd(arch, arch->layout);
	if (bad_cmd < 0 || bad_cmd < (st32)NSIS_EW_REGISTERDLL) {
		return;
	}
	if (arch->dialect == NSIS_DIALECT_PARK_UNICODE && !detected_by_uninst &&
		bad_cmd < (st32)NSIS_EW_SECTIONSET) {
		static const NsisOpcodeLayout park_order[3] = {
			NSIS_LAYOUT_PARK3,
			NSIS_LAYOUT_PARK2,
			NSIS_LAYOUT_PARK1,
		};
		for (size_t k = 0; k < RZ_ARRAY_SIZE(park_order); k++) {
			st32 b = nsis_find_bad_cmd(arch, park_order[k]);
			if (b < 0 || b >= (st32)NSIS_EW_SECTIONSET) {
				arch->layout = park_order[k];
				bad_cmd = b;
				break;
			}
		}
	}
	if (arch->layout == NSIS_LAYOUT_STANDARD && bad_cmd >= (st32)NSIS_EW_SECTIONSET) {
		st32 log_bad = nsis_find_bad_cmd(arch, NSIS_LAYOUT_LOG);
		if (log_bad < 0 || log_bad > bad_cmd) {
			arch->layout = NSIS_LAYOUT_LOG;
		}
	}
}

static bool nsis_ensure_solid_data(RzBuffer *buf, NsisArchive *arch) {
	if (!arch->solid) {
		return true;
	}
	if (arch->solid_data) {
		return true;
	}
	if (arch->datablock_off >= arch->datablock_end) {
		return false;
	}
	ut64 stream_len = arch->datablock_end - arch->datablock_off;
	size_t max_total = NSIS_MAX_SOLID_BYTES;
	size_t out_len = 0;
	ut8 *full = NULL;

	if (arch->codec == NSIS_CODEC_LZMA || arch->codec == NSIS_CODEC_LZMA_BCJ) {
		full = rz_lzma_raw_dec_buf_bounded(buf, arch->datablock_off, stream_len,
			arch->solid_lzma_props, arch->solid_bcj_flag, max_total, true, &out_len);
	} else if (arch->codec == NSIS_CODEC_ZLIB) {
		full = rz_inflatew_buf_bounded(buf, arch->datablock_off, stream_len,
			max_total, true, -15, &out_len);
	}
	if (!full) {
		return false;
	}
	size_t hdr_prefix = (size_t)arch->header_size + 4;
	if (out_len < hdr_prefix) {
		free(full);
		return false;
	}
	size_t tail_len = out_len - hdr_prefix;
	if (tail_len > 0) {
		memmove(full, full + hdr_prefix, tail_len);
	}
	ut8 *shrunk = realloc(full, tail_len ? tail_len : 1);
	arch->solid_data = shrunk ? shrunk : full;
	arch->solid_len = tail_len;
	return true;
}

static bool nsis_read_non_solid_chunk_meta(RzBuffer *buf, const NsisArchive *arch, ut32 rel_off, bool *is_comp_out, ut32 *sz_out) {
	ut64 abs_off = arch->datablock_off + (ut64)rel_off;
	if (abs_off > arch->datablock_end || arch->datablock_end - abs_off < 4) {
		return false;
	}
	ut64 off = abs_off;
	ut32 sz_field = 0;
	if (!rz_buf_read_le32_offset(buf, &off, &sz_field)) {
		return false;
	}
	bool comp = (sz_field & NSIS_FLAG_COMPRESSED) != 0;
	ut32 sz = sz_field & NSIS_SIZE_MASK;
	if ((ut64)sz > arch->datablock_end - off) {
		return false;
	}
	if (is_comp_out) {
		*is_comp_out = comp;
	}
	if (sz_out) {
		*sz_out = sz;
	}
	return true;
}

static ut8 *nsis_decompress_non_solid_chunk(RzBuffer *buf, const NsisArchive *arch, ut32 rel_off, size_t max_out, size_t *out_len) {
	bool is_comp = false;
	ut32 sz = 0;
	if (!nsis_read_non_solid_chunk_meta(buf, arch, rel_off, &is_comp, &sz)) {
		return NULL;
	}
	ut64 data_off = arch->datablock_off + (ut64)rel_off + 4;
	if (!is_comp || arch->codec == NSIS_CODEC_STORED) {
		if (sz > max_out) {
			return NULL;
		}
		ut8 *raw = malloc(sz ? sz : 1);
		if (!raw) {
			return NULL;
		}
		ut64 off = data_off;
		if (sz > 0 && !rz_buf_read_offset(buf, &off, raw, sz)) {
			free(raw);
			return NULL;
		}
		*out_len = sz;
		return raw;
	}

	if (arch->codec == NSIS_CODEC_ZLIB) {
		return rz_inflatew_buf_bounded(buf, data_off, sz, max_out, false, -15, out_len);
	}
	if (arch->codec == NSIS_CODEC_LZMA) {
		if (sz < 6) {
			return NULL;
		}
		ut64 off = data_off;
		ut8 props[5];
		if (!rz_buf_read_offset(buf, &off, props, sizeof(props))) {
			return NULL;
		}
		return rz_lzma_raw_dec_buf_bounded(buf, off, sz - 5, props, false, max_out, false, out_len);
	}
	if (arch->codec == NSIS_CODEC_LZMA_BCJ) {
		if (sz < 7) {
			return NULL;
		}
		ut64 off = data_off;
		ut8 bcj_byte = 0;
		ut8 props[5];
		if (!rz_buf_read8_offset(buf, &off, &bcj_byte) || bcj_byte > 1 ||
			!rz_buf_read_offset(buf, &off, props, sizeof(props))) {
			return NULL;
		}
		return rz_lzma_raw_dec_buf_bounded(buf, off, sz - 6, props, bcj_byte != 0, max_out, false, out_len);
	}
	return NULL;
}

static ut8 *nsis_extract_chunk_bytes(RzBuffer *buf, NsisArchive *arch, ut32 rel_off, size_t max_out, size_t *out_len) {
	if (!arch->solid) {
		return nsis_decompress_non_solid_chunk(buf, arch, rel_off, max_out, out_len);
	}
	if (!nsis_ensure_solid_data(buf, arch)) {
		return NULL;
	}
	if ((ut64)rel_off > arch->solid_len || arch->solid_len - rel_off < 4) {
		return NULL;
	}
	ut32 sz = rz_read_le32(arch->solid_data + rel_off);
	if (sz > max_out || (ut64)sz > arch->solid_len - ((ut64)rel_off + 4)) {
		return NULL;
	}
	ut8 *out = malloc(sz ? sz : 1);
	if (!out) {
		return NULL;
	}
	if (sz > 0) {
		memcpy(out, arch->solid_data + rel_off + 4, sz);
	}
	*out_len = sz;
	return out;
}

static bool nsis_path_is_rooted(const char *p) {
	if (RZ_STR_ISEMPTY(p)) {
		return false;
	}
	return p[0] == '$' || p[0] == '\\' || p[0] == '/' || (p[0] != '\0' && p[1] == ':');
}

static char *nsis_combine_path(const char *outdir, const char *fname) {
	if (RZ_STR_ISEMPTY(fname)) {
		return NULL;
	}
	/* If fname already starts with a variable, drive letter, or path separator, keep it as-is */
	if (nsis_path_is_rooted(fname)) {
		return rz_str_dup(fname);
	}
	if (RZ_STR_ISEMPTY(outdir) || RZ_STR_EQ(outdir, "$INSTDIR") || RZ_STR_EQ(outdir, "$OUTDIR")) {
		return rz_str_dup(fname);
	}
	const char *prefix = outdir;
	if (rz_str_startswith(prefix, "$INSTDIR\\") || rz_str_startswith(prefix, "$INSTDIR/")) {
		prefix += strlen("$INSTDIR\\");
	}
	if (RZ_STR_ISEMPTY(prefix)) {
		return rz_str_dup(fname);
	}
	size_t plen = strlen(prefix);
	bool has_sep = prefix[plen - 1] == '\\' || prefix[plen - 1] == '/';
	return rz_str_newf("%s%s%s", prefix, has_sep ? "" : "\\", fname);
}

static bool nsis_has_offset_entry(const RzPVector /*<NsisEntry *>*/ *entries, HtUP *ref_offs, ut32 data_off, const char *name) {
	bool found = false;
	if (ref_offs) {
		(void)ht_up_find(ref_offs, (ut64)data_off, &found);
		if (!found) {
			return false;
		}
	}
	void **it;
	rz_pvector_foreach (entries, it) {
		const NsisEntry *e = *it;
		if (e->data_offset == data_off && RZ_STR_EQ(e->name, name)) {
			return true;
		}
	}
	return false;
}

static bool nsis_offset_is_referenced(HtUP *ref_offs, ut32 rel_off) {
	bool found = false;
	if (ref_offs) {
		(void)ht_up_find(ref_offs, (ut64)rel_off, &found);
	}
	return found;
}

static void nsis_collect_entries(RzBuffer *buf, NsisArchive *arch) {
	const NsisBlockHeader *entries_blk = &arch->blocks[NSIS_BLOCK_ENTRIES];
	const ut8 *base = arch->header_buf + entries_blk->offset;
	char *cur_outdir = NULL;
	HtUP *ref_offs = ht_up_new(NULL, NULL);

	for (ut32 i = 0; i < entries_blk->num && rz_pvector_len(arch->entries) < NSIS_MAX_ENTRIES; i++) {
		const ut8 *ep = base + (size_t)i * NSIS_ENTRY_SIZE;
		ut32 op = rz_bin_nsis_normalize_opcode(arch->layout, rz_read_le32(ep));
		st32 p0 = (st32)rz_read_le32(ep + 4);
		st32 p1 = (st32)rz_read_le32(ep + 8);
		st32 p2 = (st32)rz_read_le32(ep + 12);
		st32 p3 = (st32)rz_read_le32(ep + 16);

		if (op == NSIS_EW_CREATEDIR && p1 != 0) {
			/* SetOutPath */
			char *dir = rz_bin_nsis_decode_string(arch, p0, false);
			if (dir) {
				free(cur_outdir);
				cur_outdir = dir;
			}
		} else if (op == NSIS_EW_EXTRACTFILE) {
			ut32 data_off = (ut32)p2;
			char *raw_name = rz_bin_nsis_decode_string(arch, p1, false);
			char *full_name = nsis_combine_path(cur_outdir, raw_name);
			free(raw_name);
			if (!full_name) {
				full_name = rz_str_newf("file_0x%" PFMT32x ".bin", data_off);
			}
			if (!full_name || nsis_has_offset_entry(arch->entries, ref_offs, data_off, full_name)) {
				free(full_name);
				continue;
			}
			bool is_comp = true;
			ut32 csz = 0;
			if (!arch->solid && !nsis_read_non_solid_chunk_meta(buf, arch, data_off, &is_comp, &csz)) {
				free(full_name);
				continue;
			}
			NsisEntry *ent = RZ_NEW0(NsisEntry);
			if (!ent) {
				free(full_name);
				break;
			}
			ent->name = full_name;
			ent->data_offset = data_off;
			ent->comp_size = csz;
			ent->is_compressed = is_comp;
			if (!rz_pvector_push(arch->entries, ent)) {
				nsis_entry_free(ent);
				break;
			}
			if (ref_offs) {
				ht_up_update(ref_offs, (ut64)data_off, ent);
			}
		} else if (op == NSIS_EW_WRITEUNINSTALLER) {
			ut32 patch_off = (ut32)p1;
			ut32 icon_sz = (ut32)p2;
			/* WriteUninstaller does not inherit SetOutPath; use params[3] if params[0] is relative */
			char *raw_name = rz_bin_nsis_decode_string(arch, p0, false);
			char *full_name = NULL;
			if (RZ_STR_ISNOTEMPTY(raw_name)) {
				if (!nsis_path_is_rooted(raw_name) && p3 > 0) {
					char *alt = rz_bin_nsis_decode_string(arch, p3, false);
					if (RZ_STR_ISNOTEMPTY(alt)) {
						if (rz_str_startswith(alt, "$INSTDIR\\") || rz_str_startswith(alt, "$INSTDIR/")) {
							full_name = rz_str_dup(alt + strlen("$INSTDIR\\"));
							free(alt);
						} else {
							full_name = alt;
						}
					} else {
						free(alt);
					}
				}
				if (!full_name) {
					full_name = rz_str_dup(raw_name);
				}
			}
			free(raw_name);
			if (RZ_STR_ISEMPTY(full_name)) {
				free(full_name);
				full_name = rz_str_dup("Uninstall.exe");
			}
			if (!full_name || nsis_has_offset_entry(arch->entries, ref_offs, patch_off, full_name)) {
				free(full_name);
				continue;
			}
			bool is_comp = true;
			ut32 patch_csz = 0;
			ut32 uninst_off = 0;
			bool has_patch = (icon_sz != 0);
			if (!arch->solid) {
				if (!nsis_read_non_solid_chunk_meta(buf, arch, patch_off, &is_comp, &patch_csz)) {
					free(full_name);
					continue;
				}
				if (!has_patch) {
					/* NSIS 3.08+ unpatched uninstaller: patch_off points directly to uninstaller archive */
					uninst_off = patch_off;
				} else {
					if (UT32_ADD_OVFCHK(patch_off, 4) || UT32_ADD_OVFCHK(patch_off + 4, patch_csz)) {
						free(full_name);
						continue;
					}
					uninst_off = patch_off + 4 + patch_csz;
					if (!nsis_read_non_solid_chunk_meta(buf, arch, uninst_off, NULL, NULL)) {
						uninst_off = UT32_MAX;
					}
				}
			} else if (!has_patch) {
				uninst_off = patch_off;
			} else {
				/* Solid stream: uninst chunk follows the icon patch chunk */
				if (UT32_ADD_OVFCHK(patch_off, 4) || UT32_ADD_OVFCHK(patch_off + 4, icon_sz)) {
					free(full_name);
					continue;
				}
				uninst_off = patch_off + 4 + icon_sz;
			}
			NsisEntry *ent = RZ_NEW0(NsisEntry);
			if (!ent) {
				free(full_name);
				break;
			}
			ent->name = full_name;
			ent->data_offset = patch_off;
			ent->comp_size = patch_csz;
			ent->uncomp_size = icon_sz;
			ent->uninst_data_offset = uninst_off;
			ent->is_compressed = is_comp;
			ent->is_uninstaller = true;
			ent->has_icon_patch = has_patch;
			if (!rz_pvector_push(arch->entries, ent)) {
				nsis_entry_free(ent);
				break;
			}
			if (ref_offs) {
				ht_up_update(ref_offs, (ut64)patch_off, ent);
				if (uninst_off != UT32_MAX) {
					ht_up_update(ref_offs, (ut64)uninst_off, ent);
				}
			}
		}
	}
	free(cur_outdir);

	/* Walk non-solid datablock chain to recover any unreferenced payloads */
	if (!arch->solid && arch->datablock_off < arch->datablock_end) {
		ut64 pos = arch->datablock_off;
		ut32 unref_idx = 0;
		while (arch->datablock_end - pos >= 4 && rz_pvector_len(arch->entries) < NSIS_MAX_ENTRIES) {
			ut32 rel = (ut32)(pos - arch->datablock_off);
			bool is_comp = false;
			ut32 csz = 0;
			if (!nsis_read_non_solid_chunk_meta(buf, arch, rel, &is_comp, &csz)) {
				break;
			}
			if (csz > 0 && !nsis_offset_is_referenced(ref_offs, rel)) {
				NsisEntry *ent = RZ_NEW0(NsisEntry);
				if (!ent) {
					break;
				}
				ent->name = rz_str_newf("unreferenced_%" PFMT32u "_0x%" PFMT32x ".bin", unref_idx++, rel);
				if (!ent->name) {
					free(ent);
					break;
				}
				ent->data_offset = rel;
				ent->comp_size = csz;
				ent->is_compressed = is_comp;
				ent->is_unreferenced = true;
				if (!rz_pvector_push(arch->entries, ent)) {
					nsis_entry_free(ent);
					break;
				}
				if (ref_offs) {
					ht_up_update(ref_offs, (ut64)rel, ent);
				}
			}
			ut64 step = 4ULL + (ut64)csz;
			if (step > arch->datablock_end - pos) {
				break;
			}
			pos += step;
		}
	} else if (arch->solid && nsis_ensure_solid_data(buf, arch)) {
		/* Walk solid stream chunk chain for any unreferenced payloads */
		size_t pos = 0;
		ut32 unref_idx = 0;
		while (pos + 4 <= arch->solid_len && rz_pvector_len(arch->entries) < NSIS_MAX_ENTRIES) {
			ut32 sz = rz_read_le32(arch->solid_data + pos);
			if (sz > arch->solid_len - (pos + 4)) {
				break;
			}
			ut32 rel = (ut32)pos;
			if (sz > 0 && !nsis_offset_is_referenced(ref_offs, rel)) {
				NsisEntry *ent = RZ_NEW0(NsisEntry);
				if (!ent) {
					break;
				}
				ent->name = rz_str_newf("unreferenced_%" PFMT32u "_0x%" PFMT32x ".bin", unref_idx++, rel);
				if (!ent->name) {
					free(ent);
					break;
				}
				ent->data_offset = rel;
				ent->comp_size = sz;
				ent->uncomp_size = sz;
				ent->is_compressed = false;
				ent->is_unreferenced = true;
				if (!rz_pvector_push(arch->entries, ent)) {
					nsis_entry_free(ent);
					break;
				}
				if (ref_offs) {
					ht_up_update(ref_offs, (ut64)rel, ent);
				}
			}
			pos += 4 + (size_t)sz;
		}
	}
	ht_up_free(ref_offs);
}

static char *nsis_sanitize_name(const char *raw) {
	if (RZ_STR_ISEMPTY(raw)) {
		return rz_str_dup("unnamed");
	}
	const char *p = raw;
	/* Strip leading drive letters or slashes */
	if (p[0] != '\0' && p[1] == ':') {
		p += 2;
	}
	while (*p == '\\' || *p == '/') {
		p++;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	while (*p && rz_strbuf_length(&sb) < NSIS_MAX_LIBNAME_LEN) {
		const char *sep = p;
		while (*sep && *sep != '\\' && *sep != '/') {
			sep++;
		}
		size_t seg_len = (size_t)(sep - p);
		if (seg_len > 0 && !(seg_len == 1 && p[0] == '.') &&
			!(seg_len == 2 && p[0] == '.' && p[1] == '.')) {
			if (rz_strbuf_length(&sb) > 0 && rz_strbuf_length(&sb) < NSIS_MAX_LIBNAME_LEN) {
				rz_strbuf_append(&sb, "_");
			}
			for (size_t i = 0; i < seg_len && rz_strbuf_length(&sb) < NSIS_MAX_LIBNAME_LEN; i++) {
				ut8 c = (ut8)p[i];
				if (c < NSIS_ASCII_PRINT_MIN || c == NSIS_ASCII_DEL ||
					(c < NSIS_ASCII_MAX && strchr(":?*<>|\"$", (char)c))) {
					rz_strbuf_append(&sb, "_");
				} else {
					rz_strbuf_append_n(&sb, (const char *)&p[i], 1);
				}
			}
		}
		p = *sep ? sep + 1 : sep;
	}
	char *out = rz_strbuf_drain_nofree(&sb);
	if (RZ_STR_ISEMPTY(out)) {
		free(out);
		return rz_str_dup("unnamed");
	}
	return out;
}

static void nsis_probe_entry_pe(NsisEntry *ent) {
	if (!ent || !ent->buf || ent->size < NSIS_PE_DOS_HDR_SIZE) {
		return;
	}
	ut64 off = 0;
	ut8 mz[2] = { 0 };
	if (!rz_buf_read_offset(ent->buf, &off, mz, sizeof(mz)) ||
		mz[0] != 'M' || mz[1] != 'Z') {
		return;
	}
	off = NSIS_PE_LFANEW_OFF;
	ut32 pe_off = 0;
	if (!rz_buf_read_le32_offset(ent->buf, &off, &pe_off)) {
		return;
	}
	if (pe_off < NSIS_PE_MIN_OFF || (ut64)pe_off > ent->size - NSIS_PE_SIG_MACH_SIZE) {
		return;
	}
	off = pe_off;
	ut8 pe_sig[4] = { 0 };
	ut16 mach = 0;
	if (!rz_buf_read_offset(ent->buf, &off, pe_sig, sizeof(pe_sig)) ||
		memcmp(pe_sig, "PE\0\0", 4) != 0 ||
		!rz_buf_read_le16_offset(ent->buf, &off, &mach)) {
		return;
	}
	switch (mach) {
	case PE_IMAGE_FILE_MACHINE_I386:
		ent->arch = rz_str_dup("x86");
		ent->machine = rz_str_dup("i386");
		ent->bits = 32;
		break;
	case PE_IMAGE_FILE_MACHINE_AMD64:
		ent->arch = rz_str_dup("x86");
		ent->machine = rz_str_dup("AMD 64");
		ent->bits = 64;
		break;
	case PE_IMAGE_FILE_MACHINE_ARM:
		ent->arch = rz_str_dup("arm");
		ent->machine = rz_str_dup("ARM");
		ent->bits = 32;
		break;
	case PE_IMAGE_FILE_MACHINE_ARMNT:
		ent->arch = rz_str_dup("arm");
		ent->machine = rz_str_dup("ARM Thumb-2");
		ent->bits = 16;
		break;
	case PE_IMAGE_FILE_MACHINE_ARM64:
		ent->arch = rz_str_dup("arm");
		ent->machine = rz_str_dup("ARM64");
		ent->bits = 64;
		break;
	default:
		break;
	}
}

static RzBuffer *nsis_build_uninstaller(RzBuffer *buf, NsisArchive *arch, const NsisEntry *ent) {
	if (ent->uninst_data_offset == UT32_MAX) {
		return NULL;
	}
	size_t patch_len = 0;
	ut8 *patch = ent->has_icon_patch
		? nsis_extract_chunk_bytes(buf, arch, ent->data_offset, NSIS_MAX_ENTRY_BYTES, &patch_len)
		: NULL;
	size_t uninst_len = 0;
	ut8 *uninst = nsis_extract_chunk_bytes(buf, arch, ent->uninst_data_offset, NSIS_MAX_ENTRY_BYTES, &uninst_len);
	if (!uninst) {
		free(patch);
		return NULL;
	}

	/* If the outer binary has a PE stub before FirstHeader, reconstruct stub + optional icon patch + uninst archive */
	if (arch->first_header_off >= NSIS_PE_DOS_HDR_SIZE && arch->first_header_off <= NSIS_MAX_STUB_BYTES) {
		ut64 stub_off = 0;
		ut8 mz[2] = { 0 };
		if (rz_buf_read_offset(buf, &stub_off, mz, sizeof(mz)) && mz[0] == 'M' && mz[1] == 'Z') {
			size_t stub_len = (size_t)arch->first_header_off;
			if (uninst_len <= NSIS_MAX_ENTRY_BYTES - stub_len) {
				size_t total = stub_len + uninst_len;
				ut8 *rebuilt = malloc(total);
				stub_off = 0;
				if (rebuilt && rz_buf_read_offset(buf, &stub_off, rebuilt, stub_len)) {
					if (patch) {
						size_t pos = 0;
						while (pos + 4 <= patch_len) {
							ut32 psz = rz_read_le32(patch + pos);
							pos += 4;
							if (psz == 0 || pos + 4 > patch_len) {
								break;
							}
							ut32 poff = rz_read_le32(patch + pos);
							pos += 4;
							if ((ut64)psz > patch_len - pos) {
								break;
							}
							if ((ut64)poff <= stub_len && (ut64)psz <= stub_len - poff) {
								memcpy(rebuilt + poff, patch + pos, psz);
							}
							pos += psz;
						}
					}
					memcpy(rebuilt + stub_len, uninst, uninst_len);
					free(patch);
					free(uninst);
					RzBuffer *out = rz_buf_new_with_pointers(rebuilt, total, true);
					if (!out) {
						free(rebuilt);
					}
					return out;
				}
				free(rebuilt);
			}
		}
	}

	/* Standalone overlay without PE stub: emit the nested uninstaller NSIS archive directly */
	free(patch);
	RzBuffer *out = rz_buf_new_with_pointers(uninst, uninst_len, true);
	if (!out) {
		free(uninst);
	}
	return out;
}

static RzBuffer *nsis_extract_entry_buf(RzBuffer *buf, NsisArchive *arch, const NsisEntry *ent) {
	if (ent->is_script) {
		char *script = rz_bin_nsis_decompile_script(arch);
		if (!script) {
			return NULL;
		}
		size_t slen = strlen(script);
		RzBuffer *res = rz_buf_new_with_pointers((ut8 *)script, slen, true);
		if (!res) {
			free(script);
		}
		return res;
	}
	if (ent->is_uninstaller) {
		return nsis_build_uninstaller(buf, arch, ent);
	}
	size_t out_len = 0;
	ut8 *data = nsis_extract_chunk_bytes(buf, arch, ent->data_offset, NSIS_MAX_ENTRY_BYTES, &out_len);
	if (!data) {
		return NULL;
	}
	RzBuffer *res = rz_buf_new_with_pointers(data, out_len, true);
	if (!res) {
		free(data);
	}
	return res;
}

static void nsis_populate_entries(RzBuffer *buf, NsisArchive *arch) {
	RzPVector *ready = rz_pvector_new((RzPVectorFree)nsis_entry_free);
	if (!ready) {
		return;
	}
	size_t n = rz_pvector_len(arch->entries);
	ut64 total_extracted = 0;
	for (size_t i = 0; i < n; i++) {
		NsisEntry *ent = rz_pvector_at(arch->entries, i);
		if (!ent) {
			continue;
		}
		RzBuffer *ebuf = nsis_extract_entry_buf(buf, arch, ent);
		if (!ebuf) {
			continue;
		}
		ut64 esz = rz_buf_size(ebuf);
		if (esz == UT64_MAX || esz > NSIS_MAX_TOTAL_EXTRACT_BYTES - total_extracted) {
			rz_buf_free(ebuf);
			break;
		}
		char *libname = nsis_sanitize_name(ent->name);
		if (!libname) {
			rz_buf_free(ebuf);
			break;
		}
		ent->buf = ebuf;
		ent->size = esz;
		ent->libname = libname;
		nsis_probe_entry_pe(ent);
		if (!rz_pvector_push(ready, ent)) {
			ent->buf = NULL;
			ent->libname = NULL;
			rz_buf_free(ebuf);
			free(libname);
			break;
		}
		rz_pvector_set(arch->entries, i, NULL);
		total_extracted += esz;
	}
	rz_pvector_free(arch->entries);
	arch->entries = ready;
}

/**
 * \brief Check whether \p buf contains a valid NSIS archive.
 */
RZ_IPI bool rz_bin_nsis_check_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, false);
	return nsis_locate_archive(buf, NULL);
}

/**
 * \brief Parse an NSIS archive from \p buf, extracting all entries and metadata in one pass.
 */
RZ_IPI RZ_OWN NsisArchive *rz_bin_nsis_new_from_buffer(RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(buf, NULL);
	NsisArchive *arch = RZ_NEW0(NsisArchive);
	if (!arch) {
		return NULL;
	}
	if (!nsis_locate_archive(buf, arch)) {
		free(arch);
		return NULL;
	}
	arch->common_flags = rz_read_le32(arch->header_buf);
	ut32 langtab_sz_off = arch->params_offset + NSIS_PARAMS_LANGTAB_SZ_OFF;
	if (arch->header_len >= (size_t)langtab_sz_off + 4) {
		arch->langtable_size = rz_read_le32(arch->header_buf + langtab_sz_off);
	}
	arch->entries = rz_pvector_new((RzPVectorFree)nsis_entry_free);
	if (!arch->entries) {
		rz_bin_nsis_free(arch);
		return NULL;
	}
	nsis_detect_dialect(arch);
	nsis_detect_layout(arch);
	nsis_collect_entries(buf, arch);
	if (arch->blocks[NSIS_BLOCK_ENTRIES].num > 0) {
		NsisEntry *script_ent = RZ_NEW0(NsisEntry);
		if (script_ent) {
			script_ent->name = rz_str_dup("[NSIS].nsi");
			script_ent->is_script = true;
			if (!script_ent->name || !rz_pvector_push(arch->entries, script_ent)) {
				nsis_entry_free(script_ent);
			}
		}
	}
	nsis_populate_entries(buf, arch);
	RZ_FREE(arch->solid_data);
	arch->solid_len = 0;
	RZ_FREE(arch->header_buf);
	arch->header_len = 0;
	return arch;
}
