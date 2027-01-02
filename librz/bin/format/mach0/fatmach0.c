// SPDX-FileCopyrightText: 2010-2013 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <rz_types.h>
#include <rz_util.h>
#include "fatmach0.h"

/**
 * \brief Reads the fat header (always big endian) at \p offset and advances \p offset past it
 * \param b Buffer containing the fat binary
 * \param offset Physical address of the header, set to the address after it
 * \param hdr Header to fill
 * \return true on success, false if the buffer is too small
 */
static bool fatmach0_init_header(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT struct fat_header *hdr) {
	return rz_buf_read_be32_offset(b, offset, &hdr->magic) &&
		rz_buf_read_be32_offset(b, offset, &hdr->nfat_arch);
}

/**
 * \brief Reads a fat_arch entry (always big endian) at \p offset and advances \p offset past it
 * \param b Buffer containing the fat binary
 * \param offset Physical address of the entry, set to the address after it
 * \param arch Entry to fill
 * \return true on success, false if the buffer is too small
 */
static bool fatmach0_init_arch(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT struct fat_arch *arch) {
	return rz_buf_read_be32_offset(b, offset, &arch->cputype) &&
		rz_buf_read_be32_offset(b, offset, &arch->cpusubtype) &&
		rz_buf_read_be32_offset(b, offset, &arch->offset) &&
		rz_buf_read_be32_offset(b, offset, &arch->size) &&
		rz_buf_read_be32_offset(b, offset, &arch->align);
}

/**
 * \brief Parses the fat header and the fat_arch entries of bin->b into \p bin
 * \param bin Fat object with b and size already set
 * \return true on success, false if the binary is not a valid fat binary
 */
static bool bin_fatmach0_init(RZ_NONNULL RZ_BORROW struct fatmach0_obj_t *bin) {
	ut64 offset = 0;
	if (!fatmach0_init_header(bin->b, &offset, &bin->hdr)) {
		RZ_LOG_ERROR("fatmach0: cannot read fat_header\n");
		return false;
	}
	bin->nfat_arch = bin->hdr.nfat_arch;
	if (sizeof(struct fat_header) + (ut64)bin->nfat_arch * sizeof(struct fat_arch) > bin->size) {
		return false;
	}
	if (bin->hdr.magic != FAT_MAGIC || !bin->nfat_arch) {
		RZ_LOG_ERROR("fatmach0: invalid FAT_MAGIC\n");
		return false;
	}
	if (SZT_MUL_OVFCHK(bin->nfat_arch, sizeof(struct fat_arch))) {
		RZ_LOG_ERROR("fatmach0: invalid nfat_arch %" PFMT32u "\n", bin->nfat_arch);
		return false;
	}
	if (!(bin->archs = RZ_NEWS0(struct fat_arch, bin->nfat_arch))) {
		RZ_LOG_ERROR("fatmach0: cannot allocate %" PFMT32u " fat_arch entries\n", bin->nfat_arch);
		return false;
	}
	// the fat_arch entries follow the header
	for (size_t i = 0; i < bin->nfat_arch; i++) {
		if (!fatmach0_init_arch(bin->b, &offset, &bin->archs[i])) {
			RZ_LOG_ERROR("fatmach0: cannot read fat_arch\n");
			RZ_FREE(bin->archs);
			return false;
		}
		bin->archs[i].align = bin->archs[i].align < 1 ? 1 : bin->archs[i].align;
	}
	return true;
}

/**
 * \brief Extracts the slice \p idx of the fat binary
 * \param bin Fat object
 * \param idx Index of the slice, in [0, nfat_arch)
 * \param narch When not NULL, set to the number of slices
 * \return The slice, whose buffer is a slice of bin->b; NULL if \p idx is invalid or the slice is out of bounds or empty
 */
RZ_IPI RZ_OWN struct fatmach0_arch_t *fatmach0_extract(RZ_NULLABLE RZ_BORROW struct fatmach0_obj_t *bin, int idx, RZ_NULLABLE RZ_OUT int *narch) {
	if (!bin || !bin->archs || idx < 0 || (ut32)idx >= bin->nfat_arch) {
		return NULL;
	}
	if (bin->archs[idx].offset > bin->size ||
		bin->archs[idx].size > bin->size - bin->archs[idx].offset) {
		return NULL;
	}
	if (narch) {
		*narch = (int)RZ_MIN(bin->nfat_arch, (ut32)INT_MAX);
	}
	if (!bin->archs[idx].size) {
		RZ_LOG_ERROR("fatmach0: skipping corrupted sub-bin %d (size %" PFMT32u ")\n", idx, bin->archs[idx].size);
		return NULL;
	}
	struct fatmach0_arch_t *ret = RZ_NEW0(struct fatmach0_arch_t);
	if (!ret) {
		return NULL;
	}
	ret->size = bin->archs[idx].size;
	ret->offset = bin->archs[idx].offset;
	ret->b = rz_buf_new_slice(bin->b, ret->offset, ret->size);
	if (!ret->b) {
		free(ret);
		return NULL;
	}
	return ret;
}

/**
 * \brief Frees the fat object \p bin and its buffer reference
 * \param bin Fat object, can be NULL
 */
RZ_IPI void fatmach0_free(RZ_NULLABLE RZ_OWN struct fatmach0_obj_t *bin) {
	if (!bin) {
		return;
	}
	free(bin->archs);
	rz_buf_free(bin->b);
	free(bin);
}

/**
 * \brief Reads the whole file \p file and parses it as a fat binary
 * \param file Path of the file; the pointer is stored into the object, so it must outlive it
 * \return The fat object, or NULL on failure
 */
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_new(RZ_NONNULL RZ_BORROW const char *file) {
	rz_return_val_if_fail(file, NULL);
	struct fatmach0_obj_t *bin = RZ_NEW0(struct fatmach0_obj_t);
	if (!bin) {
		return NULL;
	}
	bin->file = file;
	size_t binsz;
	ut8 *buf = (ut8 *)rz_file_slurp(file, &binsz);
	bin->size = binsz;
	if (!buf) {
		fatmach0_free(bin);
		return NULL;
	}
	bin->b = rz_buf_new_with_bytes(NULL, 0);
	if (!bin->b || !rz_buf_set_bytes(bin->b, buf, bin->size)) {
		free(buf);
		fatmach0_free(bin);
		return NULL;
	}
	free(buf);
	if (!bin_fatmach0_init(bin)) {
		fatmach0_free(bin);
		return NULL;
	}
	return bin;
}

/**
 * \brief Parses the buffer \p b as a fat binary
 * \param b Buffer containing the fat binary; the object takes a new reference to it
 * \return The fat object, or NULL on failure
 */
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_from_buffer_new(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	rz_return_val_if_fail(b, NULL);
	struct fatmach0_obj_t *bo = RZ_NEW0(struct fatmach0_obj_t);
	if (!bo) {
		return NULL;
	}
	bo->b = rz_buf_ref(b);
	bo->size = rz_buf_size(bo->b); // XXX implicit in bo->b
	if (!bin_fatmach0_init(bo)) {
		fatmach0_free(bo);
		return NULL;
	}
	return bo;
}

/**
 * \brief Parses a copy of the \p size bytes at \p buf as a fat binary
 * \param buf Bytes of the fat binary, NULL fails
 * \param size Number of bytes at \p buf
 * \return The fat object, or NULL on failure
 */
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_from_bytes_new(RZ_NULLABLE RZ_BORROW const ut8 *buf, ut64 size) {
	struct fatmach0_obj_t *bin = RZ_NEW0(struct fatmach0_obj_t);
	if (!bin) {
		return NULL;
	}
	if (!buf) {
		fatmach0_free(bin);
		return NULL;
	}
	bin->b = rz_buf_new_with_bytes(NULL, 0);
	bin->size = size;
	if (!bin->b || !rz_buf_set_bytes(bin->b, buf, size)) {
		fatmach0_free(bin);
		return NULL;
	}
	if (!bin_fatmach0_init(bin)) {
		fatmach0_free(bin);
		return NULL;
	}
	return bin;
}
