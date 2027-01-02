// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file arch_sh.c
 * SuperH specific comments.
 */

#include "assembler_private.h"

/**
 * \brief Behavior of sh: `!` starts a comment, as in GNU as; no specific directives.
 */
RZ_IPI const AssemblerArch assembler_arch_sh = {
	.arch = "sh",
	.comments = "!",
	.align_in_bytes = false,
};
