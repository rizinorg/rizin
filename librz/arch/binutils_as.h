// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef BINUTILS_AS_H
#define BINUTILS_AS_H

#include <rz_types.h>
#include <rz_asm.h>

RZ_IPI RzAsmAssembleStatus binutils_assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NONNULL const char *as, RZ_NONNULL const char *env, RZ_NONNULL const char *header, RZ_NONNULL const char *cmd_opt, RZ_NULLABLE RZ_OUT char **error);

#endif
