// SPDX-FileCopyrightText: 2018 JohnPeng47 <johnpeng47@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include "pe.h"

#define SUB_BIN_DOS    0
#define SUB_BIN_NATIVE 1
#define SUB_BIN_NET    2

#ifndef _INCLUDE_RZ_BIN_PEMIXED_H_
#define _INCLUDE_RZ_BIN_PEMIXED_H_

/**
 * \brief A mixed .NET and native PE file, split in its MS-DOS, native and .NET parts
 */
struct rz_bin_pemixed_obj_t {
	PeObj *pe; ///< the decoded file
	RzBuffer *b; ///< the whole file, the .NET part
	RzBuffer *dos_buf; ///< the bytes before the PE header
	RzBuffer *native_buf; ///< the file without its .NET data directory
};

RZ_API RZ_BORROW RzBuffer *rz_bin_pemixed_extract(RZ_NONNULL struct rz_bin_pemixed_obj_t *bin, int sub_bin);
RZ_API void rz_bin_pemixed_free(RZ_NULLABLE RZ_OWN struct rz_bin_pemixed_obj_t *bin);
RZ_API RZ_OWN struct rz_bin_pemixed_obj_t *rz_bin_pemixed_from_bytes_new(RZ_NONNULL const ut8 *buf, ut64 size);

#endif
