// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file p9_structs.h
 * Writers of the Plan 9 a.out structures (a.out(6)), with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 */

#ifndef P9_STRUCTS_H
#define P9_STRUCTS_H

#include "p9bin.h"

RZ_IPI bool p9_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const P9Header *s);

#endif /* P9_STRUCTS_H */
