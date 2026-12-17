// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file arch_x86.c
 * x86 specific directives.
 */

#include "assembler_private.h"

/**
 * \brief `.intel_syntax [noprefix|prefix]`: selects the Intel syntax for the following instructions.
 *
 * The argument is accepted for compatibility with GNU as and ignored.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_intel_syntax(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (*args && rz_str_casecmp(args, "noprefix") && rz_str_casecmp(args, "prefix")) {
		assembler_error(st, "%s: unexpected argument '%s'", st->dir->name, args);
		return false;
	}
	as->a->syntax = RZ_ASM_SYNTAX_INTEL;
	return true;
}

/**
 * \brief `.att_syntax [noprefix|prefix]`: selects the AT&T syntax for the following instructions.
 *
 * With the AT&T syntax the GNU as based plugin is preferred when the selected
 * one cannot assemble. The argument is accepted for compatibility and ignored.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_att_syntax(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (*args && rz_str_casecmp(args, "noprefix") && rz_str_casecmp(args, "prefix")) {
		assembler_error(st, "%s: unexpected argument '%s'", st->dir->name, args);
		return false;
	}
	as->a->syntax = RZ_ASM_SYNTAX_ATT;
	return true;
}

/**
 * \brief Directives accepted only when the architecture being parsed is x86.
 */
static const AssemblerDir assembler_x86_directives[] = {
	{ ".att_syntax", assembler_dir_att_syntax, false }, ///< `.att_syntax [prefix]`: selects the AT&T syntax
	{ ".intel_syntax", assembler_dir_intel_syntax, false }, ///< `.intel_syntax [noprefix]`: selects the Intel syntax
};

/**
 * \brief Behavior of x86: .align in bytes and the directives above.
 */
RZ_IPI const AssemblerArch assembler_arch_x86 = {
	.arch = "x86",
	.comments = NULL,
	.align_in_bytes = true,
	.directives = assembler_x86_directives,
	.n_directives = RZ_ARRAY_SIZE(assembler_x86_directives),
};
