// SPDX-FileCopyrightText: 2010-2013 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef FATMACH0_H
#define FATMACH0_H

#include <rz_types.h>
#include "mach0_specs.h"

struct fatmach0_obj_t {
	const char *file;
	ut64 size;
	ut32 nfat_arch;
	struct fat_header hdr;
	struct fat_arch *archs;
	RzBuffer *b;
};

struct fatmach0_arch_t {
	ut32 size;
	ut32 offset;
	RzBuffer *b;
	int last;
};

RZ_IPI RZ_OWN struct fatmach0_arch_t *fatmach0_extract(RZ_NULLABLE RZ_BORROW struct fatmach0_obj_t *bin, int idx, RZ_NULLABLE RZ_OUT int *narch);
RZ_IPI void fatmach0_free(RZ_NULLABLE RZ_OWN struct fatmach0_obj_t *bin);
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_new(RZ_NONNULL RZ_BORROW const char *file);
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_from_bytes_new(RZ_NULLABLE RZ_BORROW const ut8 *buf, ut64 size);
RZ_IPI RZ_OWN struct fatmach0_obj_t *fatmach0_from_buffer_new(RZ_NONNULL RZ_BORROW RzBuffer *b);

#endif /* FATMACH0_H */
