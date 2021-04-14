// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file arch_arm.c
 * ARM/Thumb specific directives and comments (included by assembler.c).
 */

/**
 * \brief .arm: selects arm 32 bits.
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
 * \brief .thumb: selects arm 16 bits (thumb).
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
 * \brief .syntax unified|divided: accepted for compatibility (arm), it does not change the output.
 */
static bool assembler_dir_syntax(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (rz_str_casecmp(args, "unified") && rz_str_casecmp(args, "divided")) {
		assembler_error(st, "%s: expected 'unified' or 'divided' but got '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief .thumb_func: accepted for compatibility (arm), the output has no symbol table.
 */
static bool assembler_dir_thumb_func(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_no_args(st, args);
}

static const AssemblerDir assembler_arm_directives[] = {
	{ ".arm", assembler_dir_arm, false },
	{ ".syntax", assembler_dir_syntax, false },
	{ ".thumb", assembler_dir_thumb, false },
	{ ".thumb_func", assembler_dir_thumb_func, false },
};

static const AssemblerArch assembler_arch_arm = {
	.arch = "arm",
	.comments = "@",
	.align_in_bytes = false,
	.directives = assembler_arm_directives,
	.n_directives = RZ_ARRAY_SIZE(assembler_arm_directives),
};
