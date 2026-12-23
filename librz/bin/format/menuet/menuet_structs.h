// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file menuet_structs.h
 * Writers of the Menuet executable structures, with the RzBuffer offset API:
 * each writer writes the fields at the offset and moves past them.
 */

#ifndef MENUET_STRUCTS_H
#define MENUET_STRUCTS_H

#include "menuet.h"

RZ_IPI bool menuet_write_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const MenuetHeader *s);

#endif /* MENUET_STRUCTS_H */
