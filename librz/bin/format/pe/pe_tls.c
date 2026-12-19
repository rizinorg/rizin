// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

static bool tls_va_to_rva(PeObj *bin, PE_DWord va, PE_DWord *rva_out) {
	PE_DWord rva = PE_(bin_pe_va_to_rva)(bin, va);
	if (bin->optional_header->SizeOfImage) {
		PE_DWord image_base = PE_(bin_pe_get_image_base)(bin);
		if (va < image_base || rva >= bin->optional_header->SizeOfImage) {
			return false;
		}
	}
	*rva_out = rva;
	return true;
}

/**
 * \brief Stores the addresses of the TLS callbacks in the sdb of the object
 * \param bin The PE object
 * \param buf The buffer
 * \param callbacks The offset of the array of callbacks, which ends with a null address
 */
static void bin_pe_store_tls_callbacks(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 callbacks) {
	char tmpbuf[64];
	ut64 offset = callbacks;
	for (ut32 count = 0;; count++) {
		ut64 haddr = offset;
		PE_DWord callback_va = 0;
		if (!RZ_BUF_READ_PE_DWORD_OFFSET(buf, &offset, &callback_va)) {
			RZ_LOG_INFO("pe: cannot read the tls callback at 0x%" PFMT64x "\n", haddr);
			return;
		}
		PE_DWord callback_rva = 0;
		if (!callback_va || !tls_va_to_rva(bin, callback_va, &callback_rva)) {
			return;
		}
		sdb_num_set(bin->kv, rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_vaddr", count), callback_va);
		sdb_num_set(bin->kv, rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_paddr", count), PE_(bin_pe_rva_to_paddr)(bin, callback_rva));
		sdb_num_set(bin->kv, rz_strf(tmpbuf, "pe.tls_callback%" PFMT32u "_haddr", count), haddr);
	}
}

/**
 * \brief Reads the TLS directory
 * \param b The buffer
 * \param offset The offset of the directory, moved past it
 * \param tls_directory The directory to fill
 * \return true on success, false when the buffer ends before the directory
 */
static bool read_tls_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_(image_tls_directory) * tls_directory) {
	return RZ_BUF_READ_PE_DWORD_OFFSET(b, offset, &tls_directory->StartAddressOfRawData) &&
		RZ_BUF_READ_PE_DWORD_OFFSET(b, offset, &tls_directory->EndAddressOfRawData) &&
		RZ_BUF_READ_PE_DWORD_OFFSET(b, offset, &tls_directory->AddressOfIndex) &&
		RZ_BUF_READ_PE_DWORD_OFFSET(b, offset, &tls_directory->AddressOfCallBacks) &&
		rz_buf_read_le32_offset(b, offset, &tls_directory->SizeOfZeroFill) &&
		rz_buf_read_le32_offset(b, offset, &tls_directory->Characteristics);
}

/**
 * \brief Reads the TLS directory and stores the addresses of its callbacks
 * \param bin The PE object
 * \param buf The buffer
 * \return true when the file has a valid TLS directory, false otherwise
 */
RZ_IPI bool PE_(bin_pe_init_tls)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(bin && bin->data_directory, false);
	const PE_(image_data_directory) *data_dir_tls = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_TLS];
	if (!data_dir_tls->VirtualAddress) {
		return false;
	}

	PE_(image_tls_directory) *tls_directory = RZ_NEW0(PE_(image_tls_directory));
	if (!tls_directory) {
		return false;
	}
	ut64 offset = PE_(bin_pe_rva_to_paddr)(bin, data_dir_tls->VirtualAddress);
	if (!read_tls_directory(buf, &offset, tls_directory)) {
		RZ_LOG_INFO("pe: cannot read the tls directory\n");
		free(tls_directory);
		return false;
	}
	bin->tls_directory = tls_directory;
	if (!tls_directory->AddressOfCallBacks || tls_directory->EndAddressOfRawData < tls_directory->StartAddressOfRawData) {
		return true;
	}
	PE_DWord callbacks_rva = 0;
	if (tls_va_to_rva(bin, tls_directory->AddressOfCallBacks, &callbacks_rva)) {
		bin_pe_store_tls_callbacks(bin, buf, PE_(bin_pe_rva_to_paddr)(bin, callbacks_rva));
	}
	return true;
}
