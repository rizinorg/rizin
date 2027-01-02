// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_hash.h>

#define PE_PAYLOAD_MAX_COUNT        64
#define PE_PAYLOAD_MAX_SCAN_SIZE    0x100000 ///< 1 MiB scan cap per region
#define PE_PAYLOAD_ENTROPY_MAX_SIZE 0x40000 ///< 256 KiB entropy sample cap
#define PE_PAYLOAD_SCAN_CHUNK_SIZE  0x1000 ///< 4 KiB streaming scan chunk
#define PE_PAYLOAD_MIN_REGION_SIZE  6

#define PE_PAYLOAD_MIN_PE_SIZE      0x40
#define PE_PAYLOAD_MIN_LFANEW       4
#define PE_PAYLOAD_MAX_LFANEW       0x10000
#define PE_PAYLOAD_NT_SIG_LE        0x00004550U ///< "PE\0\0" little-endian
#define PE_PAYLOAD_OPT_SIZE_OFFSET  (PE_NT_SIGNATURE_FIELD_SIZE + 16) ///< SizeOfOptionalHeader in NT header
#define PE_PAYLOAD_OPT_MAGIC_OFFSET (PE_NT_SIGNATURE_FIELD_SIZE + PE_IMAGE_SIZEOF_FILE_HEADER)
#define PE_PAYLOAD_NT_OPT_MAGIC_END (PE_PAYLOAD_OPT_MAGIC_OFFSET + sizeof(ut16))

#define PE_PAYLOAD_MIN_ELF_SIZE    52 ///< sizeof(Elf32_Ehdr)
#define PE_PAYLOAD_ELF_IDENT_LEN   7
#define PE_PAYLOAD_ELF_CLASS_32    1
#define PE_PAYLOAD_ELF_CLASS_64    2
#define PE_PAYLOAD_ELF_DATA_LSB    1
#define PE_PAYLOAD_ELF_DATA_MSB    2
#define PE_PAYLOAD_ELF_VERSION_CUR 1

#define PE_PAYLOAD_MIN_MACHO32_SIZE 28 ///< sizeof(mach_header) == sizeof(fat_header) + sizeof(fat_arch)
#define PE_PAYLOAD_MIN_MACHO64_SIZE 32 ///< sizeof(mach_header_64)
#define PE_PAYLOAD_MACHO_HDR_READ   20 ///< magic + cputype + cpusubtype + filetype + ncmds
#define PE_PAYLOAD_MACHO_FTYPE_OFF  12
#define PE_PAYLOAD_MACHO_NCMDS_OFF  16
#define PE_PAYLOAD_MACHO_FTYPE_MAX  12 ///< MH_FILESET
#define PE_PAYLOAD_MACHO_NCMDS_MAX  4096
#define PE_PAYLOAD_MACHO_MAGIC_BE32 0xfeedfaceU
#define PE_PAYLOAD_MACHO_MAGIC_LE32 0xcefaedfeU
#define PE_PAYLOAD_MACHO_MAGIC_BE64 0xfeedfacfU
#define PE_PAYLOAD_MACHO_MAGIC_LE64 0xcffaedfeU
#define PE_PAYLOAD_FAT_MAGIC_BE     0xcafebabeU
#define PE_PAYLOAD_FAT_MAGIC_LE     0xbebafecaU
#define PE_PAYLOAD_FAT_NFAT_OFF     4
#define PE_PAYLOAD_FAT_CPUTYPE_OFF  8
#define PE_PAYLOAD_FAT_HDR_SIZE     8
#define PE_PAYLOAD_FAT_ARCH_SIZE    20
#define PE_PAYLOAD_FAT_MAX_ARCH     32
#define PE_PAYLOAD_FAT_CPU_MASK     0x00ffffffU
#define PE_PAYLOAD_FAT_CPU_MAX      0x20U

#define PE_PAYLOAD_ZIP_LFH_MIN_SIZE  30
#define PE_PAYLOAD_ZIP_EOCD_MIN_SIZE 22
#define PE_PAYLOAD_ZIP_VER_OFF       4
#define PE_PAYLOAD_ZIP_METHOD_OFF    8
#define PE_PAYLOAD_ZIP_FNAME_OFF     26
#define PE_PAYLOAD_ZIP_VER_MAX       100
#define PE_PAYLOAD_ZIP_FNAME_MAX     4096
#define PE_PAYLOAD_ZIP_METHOD_STORE  0
#define PE_PAYLOAD_ZIP_METHOD_DEFL   8
#define PE_PAYLOAD_ZIP_METHOD_DEFL64 9
#define PE_PAYLOAD_ZIP_METHOD_BZIP2  12
#define PE_PAYLOAD_ZIP_METHOD_LZMA   14
#define PE_PAYLOAD_ZIP_METHOD_ZSTD   93
#define PE_PAYLOAD_ZIP_METHOD_AES    99
#define PE_PAYLOAD_ZIP_EOCD_DISK_OFF 4
#define PE_PAYLOAD_ZIP_EOCD_CD_OFF   6

#define PE_PAYLOAD_GZIP_HDR_SIZE     10
#define PE_PAYLOAD_GZIP_MIN_SIZE     18
#define PE_PAYLOAD_GZIP_ID1          0x1f
#define PE_PAYLOAD_GZIP_ID2          0x8b
#define PE_PAYLOAD_GZIP_CM_DEFLATE   0x08
#define PE_PAYLOAD_GZIP_FLG_RESERVED 0xe0
#define PE_PAYLOAD_GZIP_XFL_MAX      2
#define PE_PAYLOAD_GZIP_XFL_FAST     4
#define PE_PAYLOAD_GZIP_OS_MAX       13
#define PE_PAYLOAD_GZIP_OS_UNKNOWN   255

#define PE_PAYLOAD_ZSTD_MIN_SIZE     6
#define PE_PAYLOAD_7Z_MIN_SIZE       32
#define PE_PAYLOAD_RAR_MIN_SIZE      20
#define PE_PAYLOAD_CAB_MIN_SIZE      36
#define PE_PAYLOAD_CAB_HDR_CHECK_LEN 16
#define PE_PAYLOAD_CAB_SIZE_OFF      8
#define PE_PAYLOAD_CAB_RES2_OFF      12
#define PE_PAYLOAD_XZ_MIN_SIZE       24
#define PE_PAYLOAD_BZIP2_MIN_SIZE    14
#define PE_PAYLOAD_BZIP2_HDR_LEN     10
#define PE_PAYLOAD_BZIP2_BLOCK_OFF   4

static const ut8 pe_magic_elf[] = { 0x7f, 'E', 'L', 'F' };
static const ut8 pe_magic_zip_lfh[] = { 'P', 'K', 0x03, 0x04 };
static const ut8 pe_magic_zip_eocd[] = { 'P', 'K', 0x05, 0x06 };
static const ut8 pe_magic_zstd[] = { 0x28, 0xb5, 0x2f, 0xfd };
static const ut8 pe_magic_7z[] = { '7', 'z', 0xbc, 0xaf, 0x27, 0x1c };
static const ut8 pe_magic_rar4[] = { 'R', 'a', 'r', '!', 0x1a, 0x07, 0x00 };
static const ut8 pe_magic_rar5[] = { 'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00 };
static const ut8 pe_magic_cab[] = { 'M', 'S', 'C', 'F', 0x00, 0x00, 0x00, 0x00 };
static const ut8 pe_magic_xz[] = { 0xfd, '7', 'z', 'X', 'Z', 0x00 };
static const ut8 pe_magic_bzip2_block[] = { 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
static const ut8 pe_magic_inno[] = "Inno Setup Setup Data";
static const ut8 pe_magic_nsis[] = {
	0xef, 0xbe, 0xad, 0xde, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't'
};

/**
 * \brief Frees owned fields of a PeEmbeddedPayload element
 */
RZ_IPI void pe_embedded_payload_fini(void *e, RZ_UNUSED void *user) {
	PeEmbeddedPayload *payload = e;
	free(payload->source);
}

/**
 * \brief Reads \p len bytes from \p buf starting at \p offset
 */
static bool read_bytes_at(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, RZ_NONNULL RZ_OUT ut8 *dst, size_t len) {
	ut64 cur = offset;
	return rz_buf_read_offset(buf, &cur, dst, len);
}

/**
 * \brief Validates an embedded PE32 or PE32+ header at \p offset
 */
static const char *detect_pe_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_MIN_PE_SIZE) {
		return NULL;
	}
	ut8 dos[PE_PAYLOAD_MIN_PE_SIZE];
	if (!read_bytes_at(buf, offset, dos, sizeof(dos)) ||
		memcmp(dos, PE_DOS_SIGNATURE, PE_SIGNATURE_SIZE)) {
		return NULL;
	}
	ut32 e_lfanew = rz_read_le32(dos + PE_DOS_HEADER_LFANEW_OFFSET);
	if (e_lfanew < PE_PAYLOAD_MIN_LFANEW || e_lfanew > PE_PAYLOAD_MAX_LFANEW ||
		(ut64)e_lfanew + PE_PAYLOAD_NT_OPT_MAGIC_END > remaining) {
		return NULL;
	}
	ut8 nt_hdr[PE_PAYLOAD_NT_OPT_MAGIC_END];
	if (!read_bytes_at(buf, offset + e_lfanew, nt_hdr, sizeof(nt_hdr)) ||
		rz_read_le32(nt_hdr) != PE_PAYLOAD_NT_SIG_LE) {
		return NULL;
	}
	ut16 opt_size = rz_read_le16(nt_hdr + PE_PAYLOAD_OPT_SIZE_OFFSET);
	if (opt_size < sizeof(ut16)) {
		return NULL;
	}
	ut16 opt_magic = rz_read_le16(nt_hdr + PE_PAYLOAD_OPT_MAGIC_OFFSET);
	if (opt_magic == PE_IMAGE_FILE_TYPE_PE32) {
		return "pe32";
	}
	if (opt_magic == PE_IMAGE_FILE_TYPE_PE32PLUS) {
		return "pe64";
	}
	return NULL;
}

/**
 * \brief Validates an embedded ELF header at \p offset
 */
static const char *detect_elf_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_MIN_ELF_SIZE) {
		return NULL;
	}
	ut8 ident[PE_PAYLOAD_ELF_IDENT_LEN];
	if (!read_bytes_at(buf, offset, ident, sizeof(ident)) ||
		memcmp(ident, pe_magic_elf, sizeof(pe_magic_elf))) {
		return NULL;
	}
	if ((ident[4] != PE_PAYLOAD_ELF_CLASS_32 && ident[4] != PE_PAYLOAD_ELF_CLASS_64) ||
		(ident[5] != PE_PAYLOAD_ELF_DATA_LSB && ident[5] != PE_PAYLOAD_ELF_DATA_MSB) ||
		ident[6] != PE_PAYLOAD_ELF_VERSION_CUR) {
		return NULL;
	}
	return "elf";
}

/**
 * \brief Validates an embedded thin or fat Mach-O header at \p offset
 */
static const char *detect_macho_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_MIN_MACHO32_SIZE) {
		return NULL;
	}
	ut8 hdr[PE_PAYLOAD_MACHO_HDR_READ];
	if (!read_bytes_at(buf, offset, hdr, sizeof(hdr))) {
		return NULL;
	}
	ut32 magic_be = rz_read_be32(hdr);
	if (magic_be == PE_PAYLOAD_FAT_MAGIC_BE || magic_be == PE_PAYLOAD_FAT_MAGIC_LE) {
		bool is_be = (magic_be == PE_PAYLOAD_FAT_MAGIC_BE);
		ut32 nfat = rz_read_ble32(hdr + PE_PAYLOAD_FAT_NFAT_OFF, is_be);
		ut32 cputype = rz_read_ble32(hdr + PE_PAYLOAD_FAT_CPUTYPE_OFF, is_be);
		if (nfat == 0 || nfat > PE_PAYLOAD_FAT_MAX_ARCH ||
			PE_PAYLOAD_FAT_HDR_SIZE + (ut64)nfat * PE_PAYLOAD_FAT_ARCH_SIZE > remaining) {
			return NULL;
		}
		ut32 cpu_base = cputype & PE_PAYLOAD_FAT_CPU_MASK;
		if (cpu_base == 0 || cpu_base > PE_PAYLOAD_FAT_CPU_MAX) {
			return NULL;
		}
		return "macho";
	}

	bool is_be = false;
	ut64 min_size = PE_PAYLOAD_MIN_MACHO32_SIZE;
	if (magic_be == PE_PAYLOAD_MACHO_MAGIC_BE32) {
		is_be = true;
	} else if (magic_be == PE_PAYLOAD_MACHO_MAGIC_LE32) {
		is_be = false;
	} else if (magic_be == PE_PAYLOAD_MACHO_MAGIC_BE64) {
		is_be = true;
		min_size = PE_PAYLOAD_MIN_MACHO64_SIZE;
	} else if (magic_be == PE_PAYLOAD_MACHO_MAGIC_LE64) {
		is_be = false;
		min_size = PE_PAYLOAD_MIN_MACHO64_SIZE;
	} else {
		return NULL;
	}
	if (remaining < min_size) {
		return NULL;
	}
	ut32 filetype = rz_read_ble32(hdr + PE_PAYLOAD_MACHO_FTYPE_OFF, is_be);
	ut32 ncmds = rz_read_ble32(hdr + PE_PAYLOAD_MACHO_NCMDS_OFF, is_be);
	if (filetype == 0 || filetype > PE_PAYLOAD_MACHO_FTYPE_MAX ||
		ncmds == 0 || ncmds > PE_PAYLOAD_MACHO_NCMDS_MAX) {
		return NULL;
	}
	return "macho";
}

/**
 * \brief Validates an embedded ZIP archive header at \p offset
 */
static const char *detect_zip_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_ZIP_EOCD_MIN_SIZE) {
		return NULL;
	}
	ut8 hdr[PE_PAYLOAD_ZIP_LFH_MIN_SIZE];
	size_t hdr_len = (size_t)RZ_MIN(remaining, sizeof(hdr));
	if (!read_bytes_at(buf, offset, hdr, hdr_len)) {
		return NULL;
	}
	if (!memcmp(hdr, pe_magic_zip_lfh, sizeof(pe_magic_zip_lfh))) {
		if (hdr_len < PE_PAYLOAD_ZIP_LFH_MIN_SIZE) {
			return NULL;
		}
		ut16 version = rz_read_le16(hdr + PE_PAYLOAD_ZIP_VER_OFF);
		ut16 method = rz_read_le16(hdr + PE_PAYLOAD_ZIP_METHOD_OFF);
		ut16 fname_len = rz_read_le16(hdr + PE_PAYLOAD_ZIP_FNAME_OFF);
		if (version > PE_PAYLOAD_ZIP_VER_MAX) {
			return NULL;
		}
		switch (method) {
		case PE_PAYLOAD_ZIP_METHOD_STORE:
		case PE_PAYLOAD_ZIP_METHOD_DEFL:
		case PE_PAYLOAD_ZIP_METHOD_DEFL64:
		case PE_PAYLOAD_ZIP_METHOD_BZIP2:
		case PE_PAYLOAD_ZIP_METHOD_LZMA:
		case PE_PAYLOAD_ZIP_METHOD_ZSTD:
		case PE_PAYLOAD_ZIP_METHOD_AES:
			break;
		default:
			return NULL;
		}
		if (fname_len == 0 || fname_len > PE_PAYLOAD_ZIP_FNAME_MAX ||
			PE_PAYLOAD_ZIP_LFH_MIN_SIZE + (ut64)fname_len > remaining) {
			return NULL;
		}
		return "zip";
	}
	if (!memcmp(hdr, pe_magic_zip_eocd, sizeof(pe_magic_zip_eocd))) {
		ut16 disk = rz_read_le16(hdr + PE_PAYLOAD_ZIP_EOCD_DISK_OFF);
		ut16 cd_disk = rz_read_le16(hdr + PE_PAYLOAD_ZIP_EOCD_CD_OFF);
		return (disk == 0 && cd_disk == 0) ? "zip" : NULL;
	}
	return NULL;
}

/**
 * \brief Validates an embedded GZIP header at \p offset
 */
static const char *detect_gzip_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_GZIP_MIN_SIZE) {
		return NULL;
	}
	ut8 hdr[PE_PAYLOAD_GZIP_HDR_SIZE];
	if (!read_bytes_at(buf, offset, hdr, sizeof(hdr))) {
		return NULL;
	}
	if (hdr[1] != PE_PAYLOAD_GZIP_ID2 || hdr[2] != PE_PAYLOAD_GZIP_CM_DEFLATE ||
		(hdr[3] & PE_PAYLOAD_GZIP_FLG_RESERVED) != 0) {
		return NULL;
	}
	if (hdr[8] != 0 && hdr[8] != PE_PAYLOAD_GZIP_XFL_MAX && hdr[8] != PE_PAYLOAD_GZIP_XFL_FAST) {
		return NULL;
	}
	if (hdr[9] > PE_PAYLOAD_GZIP_OS_MAX && hdr[9] != PE_PAYLOAD_GZIP_OS_UNKNOWN) {
		return NULL;
	}
	return "gzip";
}

/**
 * \brief Validates an embedded MS-CAB header at \p offset
 */
static const char *detect_cab_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_CAB_MIN_SIZE) {
		return NULL;
	}
	ut8 hdr[PE_PAYLOAD_CAB_HDR_CHECK_LEN];
	if (!read_bytes_at(buf, offset, hdr, sizeof(hdr)) ||
		memcmp(hdr, pe_magic_cab, sizeof(pe_magic_cab))) {
		return NULL;
	}
	ut32 cb_cabinet = rz_read_le32(hdr + PE_PAYLOAD_CAB_SIZE_OFF);
	ut32 reserved2 = rz_read_le32(hdr + PE_PAYLOAD_CAB_RES2_OFF);
	if (cb_cabinet < PE_PAYLOAD_CAB_MIN_SIZE || reserved2 != 0) {
		return NULL;
	}
	return "cab";
}

/**
 * \brief Validates an embedded BZip2 stream header at \p offset
 */
static const char *detect_bzip2_payload(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining) {
	if (remaining < PE_PAYLOAD_BZIP2_MIN_SIZE) {
		return NULL;
	}
	ut8 hdr[PE_PAYLOAD_BZIP2_HDR_LEN];
	if (!read_bytes_at(buf, offset, hdr, sizeof(hdr))) {
		return NULL;
	}
	if (hdr[1] != 'Z' || hdr[2] != 'h' || hdr[3] < '1' || hdr[3] > '9' ||
		memcmp(hdr + PE_PAYLOAD_BZIP2_BLOCK_OFF, pe_magic_bzip2_block, sizeof(pe_magic_bzip2_block))) {
		return NULL;
	}
	return "bzip2";
}

/**
 * \brief Checks a fixed-bytes magic signature at \p offset
 */
static bool match_fixed_magic(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining,
	RZ_NONNULL const ut8 *magic, size_t magic_len, ut64 min_size) {
	if (remaining < min_size) {
		return false;
	}
	ut8 sample[sizeof(pe_magic_inno)];
	rz_return_val_if_fail(magic_len <= sizeof(sample), false);
	return read_bytes_at(buf, offset, sample, magic_len) && !memcmp(sample, magic, magic_len);
}

/**
 * \brief Detects an embedded executable, archive, or installer format at \p offset
 */
static const char *detect_payload_format(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 remaining, ut8 lead) {
	switch (lead) {
	case 'M': {
		const char *pe = detect_pe_payload(buf, offset, remaining);
		return pe ? pe : detect_cab_payload(buf, offset, remaining);
	}
	case 0x7f:
		return detect_elf_payload(buf, offset, remaining);
	case 0xfe:
	case 0xcf:
	case 0xce:
	case 0xca:
	case 0xbe:
		return detect_macho_payload(buf, offset, remaining);
	case 'P':
		return detect_zip_payload(buf, offset, remaining);
	case PE_PAYLOAD_GZIP_ID1:
		return detect_gzip_payload(buf, offset, remaining);
	case 0x28:
		return match_fixed_magic(buf, offset, remaining, pe_magic_zstd, sizeof(pe_magic_zstd),
			       PE_PAYLOAD_ZSTD_MIN_SIZE)
			? "zstd"
			: NULL;
	case '7':
		return match_fixed_magic(buf, offset, remaining, pe_magic_7z, sizeof(pe_magic_7z),
			       PE_PAYLOAD_7Z_MIN_SIZE)
			? "7z"
			: NULL;
	case 'R':
		if (match_fixed_magic(buf, offset, remaining, pe_magic_rar5, sizeof(pe_magic_rar5),
			    PE_PAYLOAD_RAR_MIN_SIZE)) {
			return "rar5";
		}
		if (match_fixed_magic(buf, offset, remaining, pe_magic_rar4, sizeof(pe_magic_rar4),
			    PE_PAYLOAD_RAR_MIN_SIZE)) {
			return "rar4";
		}
		return NULL;
	case 0xfd:
		return match_fixed_magic(buf, offset, remaining, pe_magic_xz, sizeof(pe_magic_xz),
			       PE_PAYLOAD_XZ_MIN_SIZE)
			? "xz"
			: NULL;
	case 'B':
		return detect_bzip2_payload(buf, offset, remaining);
	case 'I':
		return match_fixed_magic(buf, offset, remaining, pe_magic_inno, sizeof(pe_magic_inno) - 1,
			       sizeof(pe_magic_inno) - 1)
			? "inno"
			: NULL;
	case 0xef:
		return match_fixed_magic(buf, offset, remaining, pe_magic_nsis, sizeof(pe_magic_nsis),
			       sizeof(pe_magic_nsis))
			? "nsis"
			: NULL;
	default:
		return NULL;
	}
}

/**
 * \brief Computes Shannon entropy over a bounded prefix of a payload region
 */
static double compute_region_entropy(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 size) {
	size_t sample_len = (size_t)RZ_MIN(size, PE_PAYLOAD_ENTROPY_MAX_SIZE);
	ut8 *sample = malloc(sample_len);
	if (!sample) {
		return 0.0;
	}
	ut64 cur = offset;
	double entropy = 0.0;
	if (rz_buf_read_offset(buf, &cur, sample, sample_len)) {
		entropy = rz_hash_entropy(sample, sample_len);
	}
	free(sample);
	return entropy;
}

#define PE_PAYLOAD_PREFILTER_LEN 4

/**
 * \brief Fast 2-to-4 byte buffered magic prefilter to avoid per-offset RzBuffer reads
 */
static inline bool payload_magic_prefilter(RZ_NONNULL const ut8 *p) {
	switch (p[0]) {
	case 'M':
		return p[1] == 'Z' || (p[1] == 'S' && p[2] == 'C' && p[3] == 'F');
	case 0x7f:
		return p[1] == 'E' && p[2] == 'L' && p[3] == 'F';
	case 0xfe:
		return p[1] == 0xed && p[2] == 0xfa && (p[3] == 0xce || p[3] == 0xcf);
	case 0xcf:
	case 0xce:
		return p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe;
	case 0xca:
		return p[1] == 0xfe && p[2] == 0xba && p[3] == 0xbe;
	case 0xbe:
		return p[1] == 0xba && p[2] == 0xfe && p[3] == 0xca;
	case 'P':
		return p[1] == 'K' && ((p[2] == 0x03 && p[3] == 0x04) || (p[2] == 0x05 && p[3] == 0x06));
	case PE_PAYLOAD_GZIP_ID1:
		return p[1] == PE_PAYLOAD_GZIP_ID2 && p[2] == PE_PAYLOAD_GZIP_CM_DEFLATE;
	case 0x28:
		return p[1] == 0xb5 && p[2] == 0x2f && p[3] == 0xfd;
	case '7':
		return p[1] == 'z' && p[2] == 0xbc && p[3] == 0xaf;
	case 'R':
		return p[1] == 'a' && p[2] == 'r' && p[3] == '!';
	case 0xfd:
		return p[1] == '7' && p[2] == 'z' && p[3] == 'X';
	case 'B':
		return p[1] == 'Z' && p[2] == 'h' && p[3] >= '1' && p[3] <= '9';
	case 'I':
		return p[1] == 'n' && p[2] == 'n' && p[3] == 'o';
	case 0xef:
		return p[1] == 0xbe && p[2] == 0xad && p[3] == 0xde;
	default:
		return false;
	}
}

/**
 * \brief Scans a PE resource or overlay region for embedded payloads and appends any match to \p out
 * \param buf The PE file buffer
 * \param offset Start file offset of the region
 * \param size Size of the region in bytes
 * \param source Region origin label (e.g. "resource:RCDATA/101" or "overlay")
 * \param out Output vector of PeEmbeddedPayload entries
 */
RZ_IPI void pe_scan_embedded_payloads(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset, ut64 size,
	RZ_NONNULL const char *source, RZ_NONNULL RzVector /*<PeEmbeddedPayload>*/ *out) {
	rz_return_if_fail(buf && source && out);
	ut64 file_size = rz_buf_size(buf);
	if (file_size == UT64_MAX || rz_vector_len(out) >= PE_PAYLOAD_MAX_COUNT || offset >= file_size || !size) {
		return;
	}
	size = RZ_MIN(size, file_size - offset);
	if (size < PE_PAYLOAD_MIN_REGION_SIZE) {
		return;
	}

	const ut64 region_end = offset + size;
	const ut64 scan_limit = RZ_MIN(size, PE_PAYLOAD_MAX_SCAN_SIZE);
	ut8 chunk[PE_PAYLOAD_SCAN_CHUNK_SIZE + PE_PAYLOAD_PREFILTER_LEN - 1];

	for (ut64 rel = 0; rel < scan_limit;) {
		ut64 remaining_region = region_end - (offset + rel);
		if (remaining_region < PE_PAYLOAD_MIN_REGION_SIZE) {
			break;
		}
		size_t step = (size_t)RZ_MIN((ut64)PE_PAYLOAD_SCAN_CHUNK_SIZE, scan_limit - rel);
		size_t to_read = (size_t)RZ_MIN((ut64)step + PE_PAYLOAD_PREFILTER_LEN - 1, remaining_region);
		ut64 cur = offset + rel;
		if (!rz_buf_read_offset(buf, &cur, chunk, to_read)) {
			break;
		}
		for (size_t i = 0; i < step; i++) {
			ut64 abs_off = offset + rel + i;
			ut64 remaining = region_end - abs_off;
			if (remaining < PE_PAYLOAD_MIN_REGION_SIZE) {
				return;
			}
			if (!payload_magic_prefilter(chunk + i)) {
				continue;
			}
			const char *fmt = detect_payload_format(buf, abs_off, remaining, chunk[i]);
			if (!fmt) {
				continue;
			}
			PeEmbeddedPayload entry = {
				.source = rz_str_dup(source),
				.format = fmt,
				.offset = abs_off,
				.size = remaining,
				.entropy = compute_region_entropy(buf, abs_off, remaining),
			};
			if (!entry.source || !rz_vector_push(out, &entry)) {
				free(entry.source);
			}
			return;
		}
		rel += step;
	}
}

/**
 * \brief Converts detected embedded payloads into an RzStructuredData array for iH/iHj
 * \param payloads Vector of detected PeEmbeddedPayload entries, or NULL
 * \return Owned RzStructuredData array, or NULL when empty or on allocation failure
 */
RZ_IPI RZ_OWN RzStructuredData *pe_payloads_to_structure(RZ_NULLABLE const RzVector /*<PeEmbeddedPayload>*/ *payloads) {
	if (!payloads || rz_vector_empty(payloads)) {
		return NULL;
	}
	RzStructuredData *arr = rz_structured_data_new_array();
	if (!arr) {
		return NULL;
	}
	const PeEmbeddedPayload *p;
	rz_vector_foreach (payloads, p) {
		RzStructuredData *item = rz_structured_data_array_add_map(arr);
		if (!item) {
			rz_structured_data_free(arr);
			return NULL;
		}
		rz_structured_data_map_add_string(item, "Source", rz_str_get(p->source));
		rz_structured_data_map_add_string(item, "Format", rz_str_get(p->format));
		rz_structured_data_map_add_unsigned(item, "Offset", p->offset, true);
		rz_structured_data_map_add_unsigned(item, "Size", p->size, false);
		rz_structured_data_map_add_double(item, "Entropy", p->entropy);
	}
	return arr;
}
