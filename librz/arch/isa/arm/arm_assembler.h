// SPDX-FileCopyrightText: 2014 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef ARM_ASSEMBLER_H
#define ARM_ASSEMBLER_H

#include <rz_types.h>

RZ_IPI bool arm_assemble(RZ_NONNULL const char *str, ut64 off, bool thumb, RZ_NONNULL RZ_OUT ut32 *code);
RZ_IPI bool a64_assemble(RZ_NONNULL const char *str, ut64 pc, RZ_NONNULL RZ_OUT ut32 *code);
RZ_IPI bool a32_assemble(RZ_NONNULL const char *str, ut64 pc, RZ_NONNULL RZ_OUT ut32 *code);

#endif
