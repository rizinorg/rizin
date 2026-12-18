// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SH_ASSEMBLER_H
#define RZ_SH_ASSEMBLER_H

#include <rz_asm.h>
#include "common.h"
#include "disassembler.h"

RZ_IPI RzAsmAssembleStatus sh_assembler(RZ_NONNULL const char *buffer, ut64 pc, SHCpu cpu, RZ_NONNULL RZ_OUT ut16 *opcode, RZ_NULLABLE RZ_OUT char **error);

#endif // RZ_SH_ASSEMBLER_H
