// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef X86_ASSEMBLER_H
#define X86_ASSEMBLER_H

#include <rz_types.h>

/**
 * \brief The longest x86 instruction (in bytes).
 */
#define X86_MAX_INSN_SIZE 15

RZ_IPI bool x86_assemble(RZ_NONNULL const char *str, ut64 pc, int bits, RZ_NONNULL RZ_OUT ut8 *out, RZ_NONNULL RZ_OUT size_t *size);

#endif /* X86_ASSEMBLER_H */
