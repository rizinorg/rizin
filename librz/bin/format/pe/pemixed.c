// SPDX-FileCopyrightText: 2018 JohnPeng47 <johnpeng47@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pemixed.h"

#define CLR_FLAG_IL_ONLY 0x01 ///< COMIMAGE_FLAGS_ILONLY: the file has only .NET code

/**
 * \brief Creates a buffer with the MS-DOS part of the file, the bytes before the PE header
 * \param pe The PE object of the file
 * \param b The buffer of the file
 * \return The buffer, or NULL when the MS-DOS part cannot be read
 */
// TODO: return mz file instead pe
static RZ_OWN RzBuffer *create_dos_buf(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b) {
	ut64 pe_hdr_off = pe->dos_header->e_lfanew;
	ut8 *bytes = malloc(RZ_MAX(pe_hdr_off, 1));
	if (!bytes) {
		return NULL;
	}
	ut64 offset = 0;
	if (!rz_buf_read_offset(b, &offset, bytes, pe_hdr_off)) {
		RZ_LOG_ERROR("pemixed: cannot read the ms-dos part of the file\n");
		free(bytes);
		return NULL;
	}
	RzBuffer *dos = rz_buf_new_with_bytes(bytes, pe_hdr_off);
	free(bytes);
	return dos;
}

/**
 * \brief Creates a copy of the file without its .NET data directory, for the native code
 * \param pe The PE object of the file
 * \param b The buffer of the file
 * \return The buffer, or NULL on failure
 */
static RZ_OWN RzBuffer *create_native_buf(RZ_NONNULL const PeObj *pe, RZ_BORROW RZ_NONNULL RzBuffer *b) {
	RzBuffer *native = rz_buf_new_with_buf(b);
	if (!native) {
		RZ_LOG_ERROR("pemixed: cannot copy the buffer\n");
		return NULL;
	}
	ut64 offset = (ut64)pe->dos_header->e_lfanew + 4 + PE_IMAGE_SIZEOF_FILE_HEADER +
		PE_IMAGE_OPTIONAL_HEADER_DIRECTORIES_OFFSET +
		PE_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR * PE_IMAGE_SIZEOF_DATA_DIRECTORY;
	if (!rz_buf_write_le32_offset(native, &offset, 0) || // VirtualAddress
		!rz_buf_write_le32_offset(native, &offset, 0)) { // Size
		RZ_LOG_ERROR("pemixed: cannot clear the .net data directory\n");
		rz_buf_free(native);
		return NULL;
	}
	return native;
}

/**
 * \brief Returns the buffer of a part of the file
 * \param bin The mixed file
 * \param sub_bin SUB_BIN_DOS, SUB_BIN_NATIVE or SUB_BIN_NET
 * \return The buffer, or NULL when the part is unknown or missing
 */
RZ_BORROW RzBuffer *rz_bin_pemixed_extract(RZ_NONNULL struct rz_bin_pemixed_obj_t *bin, int sub_bin) {
	rz_return_val_if_fail(bin, NULL);
	switch (sub_bin) {
	case SUB_BIN_DOS:
		return bin->dos_buf;
	case SUB_BIN_NATIVE:
		return bin->native_buf;
	case SUB_BIN_NET:
		return bin->b;
	default:
		return NULL;
	}
}

/**
 * \brief Frees a mixed file
 */
void rz_bin_pemixed_free(RZ_NULLABLE RZ_OWN struct rz_bin_pemixed_obj_t *bin) {
	if (!bin) {
		return;
	}
	PE_(bin_pe_free)(bin->pe);
	rz_buf_free(bin->dos_buf);
	rz_buf_free(bin->native_buf);
	rz_buf_free(bin->b);
	free(bin);
}

/**
 * \brief Decodes a PE file with .NET and native code
 * \param buf The bytes of the file
 * \param size The size of the file
 * \return The mixed file, or NULL when the file is not a PE file with both kinds of code
 */
RZ_OWN struct rz_bin_pemixed_obj_t *rz_bin_pemixed_from_bytes_new(RZ_NONNULL const ut8 *buf, ut64 size) {
	rz_return_val_if_fail(buf, NULL);
	struct rz_bin_pemixed_obj_t *bin = RZ_NEW0(struct rz_bin_pemixed_obj_t);
	if (!bin) {
		return NULL;
	}
	bin->b = rz_buf_new_with_bytes(buf, size);
	if (!bin->b) {
		goto error;
	}
	bin->pe = PE_(bin_pe_new_buf)(bin->b, true);
	// a file with only .NET code is not mixed
	if (!bin->pe || !bin->pe->clr || !bin->pe->clr->header || bin->pe->clr->header->Flags & CLR_FLAG_IL_ONLY) {
		goto error;
	}
	bin->dos_buf = create_dos_buf(bin->pe, bin->b);
	bin->native_buf = create_native_buf(bin->pe, bin->b);
	return bin;

error:
	rz_bin_pemixed_free(bin);
	return NULL;
}
