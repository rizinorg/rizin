// SPDX-FileCopyrightText: 2016 Davis
// SPDX-FileCopyrightText: 2016 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef MDMP_PE_H
#define MDMP_PE_H

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "pe/pe.h"

#include "mdmp_specs.h"

/**
 * \brief A PE module whose image is in the memory of the dump
 */
struct PE_(mdmp_pe_bin) {
	ut64 vaddr; ///< address of the image in memory
	ut64 paddr; ///< offset of the image in the dump
	struct PE_(obj_t) * bin; ///< the decoded image
};

RZ_IPI RZ_OWN RzPVector /*<RzBinAddr *>*/ *PE_(mdmp_pe_get_entrypoint)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin);
RZ_IPI RZ_OWN RzPVector /*<RzBinImport *>*/ *PE_(mdmp_pe_get_imports)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin);
RZ_IPI RZ_OWN RzPVector /*<RzBinSection *>*/ *PE_(mdmp_pe_get_sections)(RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin);
RZ_IPI RZ_OWN RzPVector /*<RzBinSymbol *>*/ *PE_(mdmp_pe_get_symbols)(RZ_NONNULL RzBin *rbin, RZ_NONNULL const struct PE_(mdmp_pe_bin) * pe_bin);

#endif /* MDMP_PE_H */
