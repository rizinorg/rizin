// SPDX-FileCopyrightText: 2011 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "p9bin.h"

/**
 * Architectures of Plan 9 and 9front, with the text address and the segment alignment
 * that the linkers use by default (INITTEXT without the header, INITRND): 8l, 5l, kl,
 * vl and ql place the text at 0x1000 with 4 KiB pages, 6l at 2 MiB with 2 MiB
 * alignment, 7l at 64 KiB with 64 KiB alignment.
 *
 * The kernel text masks and the data alignment of boot images are those of libmach
 * (the ktmask of 8.c, 6.c and 5.c, and commonboot() of executable.c); boot images of
 * the other architectures are not detected.
 */
static const P9Arch p9_archs[] = {
	{ I_MAGIC, "x86", 32, false, 0x1000, 0x1000, 0xf0000000, 0x1000 },
	{ S_MAGIC, "x86", 64, false, 0x200000, 0x200000, 0xffff800000000000ULL, 0x1000 },
	{ E_MAGIC, "arm", 32, false, 0x1000, 0x1000, 0xc0000000, 0x1000 },
	{ R_MAGIC, "arm", 64, false, 0x10000, 0x10000, 0, 1 },
	{ K_MAGIC, "sparc", 32, true, 0x1000, 0x1000, 0, 1 },
	{ U_MAGIC, "sparc", 64, true, 0x1000, 0x1000, 0, 1 },
	{ V_MAGIC, "mips", 32, true, 0x1000, 0x1000, 0, 1 },
	{ M_MAGIC, "mips", 32, true, 0x1000, 0x1000, 0, 1 },
	{ N_MAGIC, "mips", 32, false, 0x1000, 0x1000, 0, 1 },
	{ P_MAGIC, "mips", 32, false, 0x1000, 0x1000, 0, 1 },
	{ Q_MAGIC, "ppc", 32, true, 0x1000, 0x1000, 0, 1 },
	{ T_MAGIC, "ppc", 64, true, 0x1000, 0x1000, 0, 1 },
};

/**
 * \brief Rounds a value up to a multiple of a power of two
 * \param value The value
 * \param align The power of two
 * \return The rounded value
 */
static inline ut64 p9_align_up(ut64 value, ut64 align) {
	return (value + align - 1) & ~(align - 1);
}

/**
 * \brief Finds the architecture of a magic number
 * \param magic The magic number of the header
 * \return The architecture, or NULL when the magic is not a known Plan 9 one
 */
RZ_IPI RZ_BORROW const P9Arch *p9_arch_from_magic(ut32 magic) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(p9_archs); i++) {
		if (p9_archs[i].magic == magic) {
			return &p9_archs[i];
		}
	}
	return NULL;
}

/**
 * \brief Checks whether the buffer starts with the magic of a Plan 9 executable
 * \param b The buffer
 * \return true when the magic is a known Plan 9 one
 */
RZ_IPI bool p9_check_buffer(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	rz_return_val_if_fail(b, false);
	ut32 magic;
	return rz_buf_read_be32_at(b, 0, &magic) && p9_arch_from_magic(magic);
}

/**
 * \brief Reads the header, with the 64-bit entry point of the expansion
 * \param b The buffer
 * \param offset The offset of the header, moved past it
 * \param header The header to fill
 * \return true on success, false when the file is too small
 */
static bool p9_read_header(RZ_NONNULL RZ_BORROW RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT P9Header *header) {
	if (!rz_buf_read_be32_offset(b, offset, &header->magic) ||
		!rz_buf_read_be32_offset(b, offset, &header->text) ||
		!rz_buf_read_be32_offset(b, offset, &header->data) ||
		!rz_buf_read_be32_offset(b, offset, &header->bss) ||
		!rz_buf_read_be32_offset(b, offset, &header->syms) ||
		!rz_buf_read_be32_offset(b, offset, &header->entry) ||
		!rz_buf_read_be32_offset(b, offset, &header->spsz) ||
		!rz_buf_read_be32_offset(b, offset, &header->pcsz)) {
		return false;
	}
	header->entry64 = 0;
	return !(header->magic & HDR_MAGIC) || rz_buf_read_be64_offset(b, offset, &header->entry64);
}

/**
 * \brief Decodes a Plan 9 executable
 * \param b The buffer of the file, only read during the call
 * \return The decoded executable, or NULL when the file is not a valid one
 *
 * The sizes come from the file: the offsets of the parts are computed in 64 bits, so
 * they cannot overflow, and parts past the end of the file are kept as the header says
 * (the maps only read what the file has).
 */
RZ_IPI RZ_OWN P9Obj *p9_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *b) {
	rz_return_val_if_fail(b, NULL);
	P9Obj *obj = RZ_NEW0(P9Obj);
	if (!obj) {
		return NULL;
	}
	ut64 offset = 0;
	if (!p9_read_header(b, &offset, &obj->header)) {
		RZ_LOG_ERROR("p9: cannot read the header\n");
		p9_free(obj);
		return NULL;
	}
	const P9Arch *arch = p9_arch_from_magic(obj->header.magic);
	if (!arch) {
		RZ_LOG_ERROR("p9: unknown magic 0x%" PFMT32x "\n", obj->header.magic);
		p9_free(obj);
		return NULL;
	}
	const P9Header *hdr = &obj->header;
	obj->arch = arch->arch;
	obj->bits = arch->bits;
	obj->big_endian = arch->big_endian;
	obj->text_vaddr = arch->text_vaddr;
	obj->segment_align = arch->segment_align;
	obj->header_size = offset;
	obj->entry = hdr->magic & HDR_MAGIC ? hdr->entry64 : hdr->entry;

	obj->text_offset = obj->header_size;
	obj->data_offset = obj->text_offset + hdr->text;
	obj->syms_offset = obj->data_offset + hdr->data;
	obj->spsz_offset = obj->syms_offset + hdr->syms;
	obj->pcsz_offset = obj->spsz_offset + hdr->spsz;
	obj->size = obj->pcsz_offset + hdr->pcsz;
	obj->file_size = rz_buf_size(b);

	obj->boot_image = obj->entry & arch->kernel_mask;
	if (obj->boot_image) {
		// the entry comes from the file: the text and the aligned data after it must not wrap
		if (UT64_ADD_OVFCHK(obj->entry, (ut64)hdr->text + arch->boot_data_align)) {
			RZ_LOG_ERROR("p9: the boot image at 0x%" PFMT64x " does not fit the address space\n", obj->entry);
			p9_free(obj);
			return NULL;
		}
		// the header is stripped when the image is loaded
		obj->text_vaddr = obj->entry;
		obj->text_segment_offset = obj->text_offset;
		obj->text_segment_size = hdr->text;
		obj->segment_align = arch->boot_data_align;
		obj->data_vaddr = p9_align_up(obj->text_vaddr + hdr->text, arch->boot_data_align);
	} else {
		obj->text_segment_offset = 0;
		obj->text_segment_size = obj->data_offset;
		obj->data_vaddr = p9_align_up(obj->text_vaddr + obj->text_segment_size, obj->segment_align);
	}
	return obj;
}

/**
 * \brief Frees a decoded Plan 9 executable
 * \param obj The executable; can be NULL
 */
RZ_IPI void p9_free(RZ_NULLABLE RZ_OWN P9Obj *obj) {
	free(obj);
}
