// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin_dwarf.h>
#include "dwarf_private.h"

/**
 * \brief Reads the .debug_addr entry at \p index, counting from \p base
 *
 * \param self .debug_addr reader
 * \param address Output address
 * \param address_size Size of each entry in bytes
 * \param base Offset of the first entry (DW_AT_addr_base)
 * \param index Entry index
 * \return true on success, false if the entry is out of bounds or can't be read
 */
RZ_API bool rz_bin_dwarf_addr_get(
	RZ_BORROW RZ_NONNULL const RzBinDwarfAddr *self,
	RZ_BORROW RZ_NONNULL ut64 *address,
	ut8 address_size, ut64 base, ut64 index) {
	rz_return_val_if_fail(self && self->R && address, false);
	RzBinEndianReader *R = self->R;
	RET_FALSE_IF_FAIL(R);
	// Use division so a huge index can't overflow
	if (!address_size || base > R_size(R) ||
		index >= (R_size(R) - base) / address_size) {
		return false;
	}
	RET_FALSE_IF_FAIL(R_seek(R, (st64)(base + (index * address_size)), SEEK_SET));
	RET_FALSE_IF_FAIL(R_read_address(R, address, address_size));
	return true;
}

RZ_API void rz_bin_dwarf_addr_free(RzBinDwarfAddr *self) {
	if (!self) {
		return;
	}
	R_free(self->R);
	free(self);
}

RZ_API RZ_OWN RzBinDwarfAddr *rz_bin_dwarf_addr_new(RZ_OWN RZ_NONNULL RzBinEndianReader *R) {
	rz_return_val_if_fail(R, NULL);
	RzBinDwarfAddr *self = RZ_NEW0(RzBinDwarfAddr);
	RET_NULL_IF_FAIL(self);
	self->R = R;
	return self;
}

RZ_API RZ_OWN RzBinDwarfAddr *rz_bin_dwarf_addr_from_file(RZ_BORROW RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(bf, NULL);
	RzBinEndianReader *r = RzBinEndianReader_from_file(bf, ".debug_addr");
	RET_NULL_IF_FAIL(r);
	return rz_bin_dwarf_addr_new(r);
}
