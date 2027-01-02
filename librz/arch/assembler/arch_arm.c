// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file arch_arm.c
 * ARM/Thumb specific directives and comments.
 *
 * On arm `@` starts a comment, as in GNU as.
 */

#include "assembler_private.h"

/**
 * \brief `.arm`: selects the arm plugin with 32 bits (A32 instructions) for the following statements.
 *
 * Same as `.arch arm` followed by `.bits 32`.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive (must be empty)
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_arm(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_no_args(st, args)) {
		return false;
	}
	if (!rz_asm_use(as->a, "arm") || !rz_asm_set_bits(as->a, 32)) {
		assembler_error(st, "%s: cannot select arm 32 bits", st->dir->name);
		return false;
	}
	return true;
}

/**
 * \brief `.thumb`: selects the arm plugin with 16 bits (Thumb instructions) for the following statements.
 *
 * Same as `.arch arm` followed by `.bits 16`.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive (must be empty)
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_thumb(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_no_args(st, args)) {
		return false;
	}
	if (!rz_asm_use(as->a, "arm") || !rz_asm_set_bits(as->a, 16)) {
		assembler_error(st, "%s: cannot select thumb", st->dir->name);
		return false;
	}
	return true;
}

/**
 * \brief `.syntax unified|divided`: accepted for compatibility with GNU as, it does not change the output.
 *
 * The argument is checked; the plugin decides which syntax it accepts.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_syntax(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (rz_str_casecmp(args, "unified") && rz_str_casecmp(args, "divided")) {
		assembler_error(st, "%s: expected 'unified' or 'divided' but got '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief `.thumb_func`: accepted for compatibility with GNU as, it does not change the output.
 *
 * GNU as marks the next label as a Thumb function in the symbol table,
 * but the output has no symbol table.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive (must be empty)
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_thumb_func(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_no_args(st, args);
}

/**
 * \brief Directives accepted only when the architecture being parsed is arm.
 */
static const AssemblerDir assembler_arm_directives[] = {
	{ ".arm", assembler_dir_arm, false }, ///< `.arm`: selects arm 32 bits
	{ ".syntax", assembler_dir_syntax, false }, ///< `.syntax unified|divided`: accepted for compatibility
	{ ".thumb", assembler_dir_thumb, false }, ///< `.thumb`: selects arm 16 bits (thumb)
	{ ".thumb_func", assembler_dir_thumb_func, false }, ///< `.thumb_func`: accepted for compatibility
};

/**
 * \brief Behavior of arm: `@` comments, .align in powers of 2 and the directives above.
 */
RZ_IPI const AssemblerArch assembler_arch_arm = {
	.arch = "arm",
	.comments = "@",
	.align_in_bytes = false,
	.directives = assembler_arm_directives,
	.n_directives = RZ_ARRAY_SIZE(assembler_arm_directives),
};
