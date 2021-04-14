// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file arch_x86.c
 * x86 specific directives (included by assembler.c).
 */

/**
 * \brief .intel_syntax [noprefix]: selects the intel syntax.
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
 * \brief .att_syntax [prefix]: selects the AT&T syntax.
 */
static bool assembler_dir_att_syntax(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (*args && rz_str_casecmp(args, "noprefix") && rz_str_casecmp(args, "prefix")) {
		assembler_error(st, "%s: unexpected argument '%s'", st->dir->name, args);
		return false;
	}
	as->a->syntax = RZ_ASM_SYNTAX_ATT;
	return true;
}

static const AssemblerDir assembler_x86_directives[] = {
	{ ".att_syntax", assembler_dir_att_syntax, false },
	{ ".intel_syntax", assembler_dir_intel_syntax, false },
};

static const AssemblerArch assembler_arch_x86 = {
	.arch = "x86",
	.comments = NULL,
	.align_in_bytes = true,
	.directives = assembler_x86_directives,
	.n_directives = RZ_ARRAY_SIZE(assembler_x86_directives),
};
