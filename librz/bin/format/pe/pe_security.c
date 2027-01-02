// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_hash.h>

static const char *PE_(bin_pe_get_claimed_authentihash)(PeObj *bin) {
	if (!bin->spcinfo) {
		return NULL;
	}
	RzASN1Binary *digest = bin->spcinfo->messageDigest.digest;
	if (!digest) {
		return NULL;
	}
	return rz_hex_bin2strdup(digest->binary, digest->length);
}

static ut64 buf_fwd_hash(const ut8 *buf, ut64 size, void *user) {
	return rz_hash_cfg_update((RzHashCfg *)user, buf, size) ? size : 0;
}

RZ_IPI RZ_OWN char *PE_(bin_pe_compute_authentihash)(RZ_NONNULL const PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin->spcinfo || !bin->spcinfo->messageDigest.digestAlgorithm.algorithm) {
		return NULL;
	}

	const char *algorithm = bin->spcinfo->messageDigest.digestAlgorithm.algorithm->string;

	// algorithm is now: "<name> (<oid>)""
	const char *space = rz_str_trim_head_wp(algorithm);
	char *hashtype = rz_str_ndup(algorithm, space - algorithm);
	rz_str_replace_char(hashtype, '-', 0);

	RzHashCfg *md = rz_hash_cfg_new_with_algo2(bin->hash, hashtype);
	if (!md) {
		free(hashtype);
		return NULL;
	}
	ut32 checksum_paddr = bin->nt_header_offset + 4 + sizeof(PE_(image_file_header)) + 0x40;
	ut32 security_entry_offset = bin->nt_header_offset + sizeof(PE_(image_nt_headers)) - 96;
	PE_(image_data_directory) *data_dir_security = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_SECURITY];
	PE_DWord security_dir_offset = data_dir_security->VirtualAddress;
	ut32 security_dir_size = data_dir_security->Size;
	rz_buf_fwd_scan(buf, 0, checksum_paddr, buf_fwd_hash, md);
	rz_buf_fwd_scan(buf, checksum_paddr + 4, security_entry_offset - checksum_paddr - 4, buf_fwd_hash, md);
	rz_buf_fwd_scan(buf, security_entry_offset + 8, security_dir_offset - security_entry_offset - 8, buf_fwd_hash, md);
	rz_buf_fwd_scan(buf, security_dir_offset + security_dir_size, rz_buf_size(buf) - security_dir_offset - security_dir_size, buf_fwd_hash, md);

	RzHashSize digest_size = 0;
	const ut8 *digest = NULL;
	if (!rz_hash_cfg_final(md) ||
		!(digest = rz_hash_cfg_get_result(md, hashtype, &digest_size))) {

		free(hashtype);
		rz_hash_cfg_free(md);
		return NULL;
	}

	char *hashstr = rz_hex_bin2strdup(digest, digest_size);
	free(hashtype);
	rz_hash_cfg_free(md);
	return hashstr;
}

/**
 * \brief Returns the authentihash of the file, computed at load
 */
RZ_BORROW const char *PE_(bin_pe_get_authentihash)(RZ_NONNULL const PeObj *bin) {
	rz_return_val_if_fail(bin, NULL);
	return bin->authentihash;
}
bool PE_(bin_pe_is_authhash_valid)(const PeObj *bin) {
	return bin->is_authhash_valid;
}

#define PE_WIN_CERTIFICATE_HEADER_SIZE 8 ///< dwLength, wRevision and wCertificateType

/**
 * \brief Reads an entry of the attribute certificate table (WIN_CERTIFICATE)
 * \param b The buffer
 * \param offset The offset of the entry, moved to the next entry
 * \param end The end of the certificate table
 * \return The entry, or NULL when it is invalid
 *
 * The entries are aligned to 8 bytes, the padding is not part of the certificate.
 */
static RZ_OWN Pe_certificate *read_certificate(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, ut64 end) {
	ut64 entry_offset = *offset;
	ut64 cursor = entry_offset;
	Pe_certificate *cert = RZ_NEW0(Pe_certificate);
	if (!cert) {
		return NULL;
	}
	if (!rz_buf_read_le32_offset(b, &cursor, &cert->dwLength) ||
		!rz_buf_read_le16_offset(b, &cursor, &cert->wRevision) ||
		!rz_buf_read_le16_offset(b, &cursor, &cert->wCertificateType)) {
		free(cert);
		return NULL;
	}
	ut64 aligned_length = (RZ_ROUND((ut64)cert->dwLength, 8));
	if (cert->dwLength < PE_WIN_CERTIFICATE_HEADER_SIZE || entry_offset + aligned_length > end) {
		RZ_LOG_INFO("pe: invalid certificate entry at 0x%" PFMT64x "\n", entry_offset);
		free(cert);
		return NULL;
	}
	size_t data_size = cert->dwLength - PE_WIN_CERTIFICATE_HEADER_SIZE;
	cert->bCertificate = malloc(RZ_MAX(data_size, 1));
	if (!cert->bCertificate || !rz_buf_read_offset(b, &cursor, cert->bCertificate, data_size)) {
		free(cert->bCertificate);
		free(cert);
		return NULL;
	}
	*offset = entry_offset + aligned_length;
	return cert;
}

RZ_IPI bool PE_(bin_pe_init_security)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	if (!bin || !bin->nt_headers) {
		return false;
	}
	if (bin->nt_headers->optional_header.NumberOfRvaAndSizes < 5) {
		return false;
	}
	PE_(image_data_directory) *data_dir_security = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_SECURITY];
	PE_DWord paddr = data_dir_security->VirtualAddress;
	ut32 size = data_dir_security->Size;
	if (size < 8 || paddr > bin->size || paddr + size > bin->size) {
		RZ_LOG_INFO("Invalid certificate table\n");
		return false;
	}

	Pe_image_security_directory *security_directory = RZ_NEW0(Pe_image_security_directory);
	if (!security_directory) {
		return false;
	}
	bin->security_directory = security_directory;

	const ut64 end = (ut64)paddr + size;
	ut64 offset = paddr;
	while (offset < end) {
		Pe_certificate **tmp = (Pe_certificate **)realloc(security_directory->certificates, (security_directory->length + 1) * sizeof(Pe_certificate *));
		if (!tmp) {
			return false;
		}
		security_directory->certificates = tmp;
		Pe_certificate *cert = read_certificate(buf, &offset, end);
		if (!cert) {
			return false;
		}
		if (!bin->cms && cert->wCertificateType == PE_WIN_CERT_TYPE_PKCS_SIGNED_DATA) {
			bin->cms = rz_pkcs7_cms_parse(cert->bCertificate, cert->dwLength - PE_WIN_CERTIFICATE_HEADER_SIZE);
			bin->spcinfo = bin->cms ? rz_pkcs7_spcinfo_parse(bin->cms) : NULL;
		}
		if (!bin->cms || !bin->spcinfo) {
			free(cert->bCertificate);
			free(cert);
			return false;
		}
		security_directory->certificates[security_directory->length] = cert;
		security_directory->length++;
	}

	if (bin->cms && bin->spcinfo) {
		if (!bin->authentihash) {
			bin->authentihash = PE_(bin_pe_compute_authentihash)(bin, buf);
		}
		const char *actual_authentihash = bin->authentihash;
		const char *claimed_authentihash = PE_(bin_pe_get_claimed_authentihash)(bin);
		if (actual_authentihash && claimed_authentihash) {
			bin->is_authhash_valid = !strcmp(actual_authentihash, claimed_authentihash);
		} else {
			bin->is_authhash_valid = false;
		}
		free((void *)claimed_authentihash);
	}
	bin->is_signed = bin->cms != NULL;
	return true;
}

void PE_(free_security_directory)(Pe_image_security_directory *security_directory) {
	if (!security_directory) {
		return;
	}
	size_t numCert = 0;
	for (; numCert < security_directory->length; numCert++) {
		free(security_directory->certificates[numCert]->bCertificate);
		free(security_directory->certificates[numCert]);
	}
	free(security_directory->certificates);
	free(security_directory);
}
