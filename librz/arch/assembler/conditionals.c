// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file conditionals.c
 * Conditional assembly (.if family, .else, .elseif, .endif) and the
 * diagnostic directives (.err, .error, .warning), as in GNU as.
 *
 * They are handled while parsing: the statements of a false conditional
 * block are dropped, and the expressions can use only the constants defined
 * before them. A conditional block must end in the file or in the macro
 * expansion where it starts.
 */

#include "assembler_private.h"

/**
 * \brief Returns true when the statements being parsed are assembled.
 *
 * \param as The assembler
 * \return false within a false branch of a conditional block.
 */
RZ_IPI bool assembler_cond_active(RZ_NONNULL Assembler *as) {
	const AsmCond *cond = rz_vector_tail(&as->conds);
	return !cond || cond->active;
}

/**
 * \brief Returns the innermost conditional block opened in the file or macro expansion being parsed.
 *
 * \param as The assembler
 * \return The block or NULL when none is open.
 */
static AsmCond *assembler_cond_current(RZ_NONNULL Assembler *as) {
	return rz_vector_len(&as->conds) > as->cond_base ? rz_vector_tail(&as->conds) : NULL;
}

/**
 * \brief Splits the arguments of .ifc/.ifnc: two strings separated by a comma.
 *
 * Each string can be quoted with single quotes, otherwise it is trimmed.
 *
 * \param st     The directive (for the error messages)
 * \param args   The arguments
 * \param first  The first string is appended here
 * \param second The second string is appended here
 * \return false on failure (an error is logged).
 */
static bool assembler_cond_strings(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args, RZ_NONNULL RzStrBuf *first, RZ_NONNULL RzStrBuf *second) {
	const char *p = rz_str_trim_head_ro(args);
	RzStrBuf *out[2] = { first, second };
	for (int i = 0; i < 2; ++i) {
		p = rz_str_trim_head_ro(p);
		if (*p == '\'') {
			const char *end = strchr(p + 1, '\'');
			if (!end) {
				assembler_error(st, "%s: missing closing '", st->dir->name);
				return false;
			}
			rz_strbuf_append_n(out[i], p + 1, end - p - 1);
			p = rz_str_trim_head_ro(end + 1);
		} else {
			// unquoted: the first string ends at the comma, the second at the end of the line
			const char *end = i == 0 ? strchr(p, ',') : p + strlen(p);
			if (!end) {
				end = p + strlen(p);
			}
			const char *last = end;
			while (last > p && IS_WHITECHAR(last[-1])) {
				last--;
			}
			rz_strbuf_append_n(out[i], p, last - p);
			p = end;
		}
		if (i == 0) {
			if (*p != ',') {
				assembler_error(st, "%s: expected two strings separated by a comma", st->dir->name);
				return false;
			}
			p++;
		} else if (*p) {
			assembler_error(st, "%s: unexpected '%s' after the second string", st->dir->name, p);
			return false;
		}
	}
	return true;
}

/**
 * \brief Splits the arguments of .ifeqs/.ifnes: two double quoted strings separated by a comma.
 *
 * The escape sequences of the strings are decoded.
 *
 * \param st     The directive (for the error messages)
 * \param args   The arguments
 * \param first  The first string is appended here
 * \param second The second string is appended here
 * \return false on failure (an error is logged).
 */
static bool assembler_cond_quoted_strings(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args, RZ_NONNULL RzStrBuf *first, RZ_NONNULL RzStrBuf *second) {
	const char *p = rz_str_trim_head_ro(args);
	RzStrBuf *out[2] = { first, second };
	for (int i = 0; i < 2; ++i) {
		p = rz_str_trim_head_ro(p);
		const char *end = *p == '"' ? p + 1 : NULL;
		while (end && *end && *end != '"') {
			end += end[0] == '\\' && end[1] ? 2 : 1;
		}
		if (!end || *end != '"') {
			assembler_error(st, "%s: expected a double quoted string", st->dir->name);
			return false;
		}
		char *quoted = rz_str_ndup(p, end - p + 1);
		const bool ok = quoted && assembler_decode_string(st, quoted, out[i]);
		free(quoted);
		if (!ok) {
			return false;
		}
		p = rz_str_trim_head_ro(end + 1);
		if (i == 0) {
			if (*p != ',') {
				assembler_error(st, "%s: expected two strings separated by a comma", st->dir->name);
				return false;
			}
			p++;
		} else if (*p) {
			assembler_error(st, "%s: unexpected '%s' after the second string", st->dir->name, p);
			return false;
		}
	}
	return true;
}

/**
 * \brief Evaluates the condition of a .if family directive.
 *
 * \param as    The assembler
 * \param st    The directive (`.if`, `.ifdef`, ...)
 * \param name  The directive name without the leading `.if` / `.elseif` (i.e. "eq" for .ifeq)
 * \param value Set to the result of the condition
 * \return false on failure (an error is logged).
 */
static bool assembler_cond_eval(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *name, RZ_NONNULL RZ_OUT bool *value) {
	const char *args = st->text;
	if (!strcmp(name, "def") || !strcmp(name, "ndef") || !strcmp(name, "notdef")) {
		const size_t n = assembler_symbol_length(args);
		if (!n || args[n]) {
			assembler_error(st, "%s: expected a symbol name but got '%s'", st->dir->name, args);
			return false;
		}
		const bool defined = ht_sp_find(as->parse_symbols, args, NULL) != NULL;
		*value = !strcmp(name, "def") ? defined : !defined;
		return true;
	} else if (!strcmp(name, "b") || !strcmp(name, "nb")) {
		*value = !strcmp(name, "b") ? !*args : !!*args;
		return true;
	} else if (!strcmp(name, "c") || !strcmp(name, "nc") || !strcmp(name, "eqs") || !strcmp(name, "nes")) {
		RzStrBuf first, second;
		rz_strbuf_init(&first);
		rz_strbuf_init(&second);
		const bool quoted = !strcmp(name, "eqs") || !strcmp(name, "nes");
		const bool ok = quoted ? assembler_cond_quoted_strings(st, args, &first, &second) : assembler_cond_strings(st, args, &first, &second);
		if (ok) {
			const bool equal = rz_strbuf_length(&first) == rz_strbuf_length(&second) &&
				!memcmp(rz_strbuf_get(&first), rz_strbuf_get(&second), rz_strbuf_length(&first));
			*value = (!strcmp(name, "c") || !strcmp(name, "eqs")) ? equal : !equal;
		}
		rz_strbuf_fini(&first);
		rz_strbuf_fini(&second);
		return ok;
	}

	ut64 number = 0;
	if (!assembler_parse_eval(as, st, args, false, &number)) {
		return false;
	}
	const st64 v = (st64)number;
	if (!*name || !strcmp(name, "ne")) {
		*value = v != 0;
	} else if (!strcmp(name, "eq")) {
		*value = v == 0;
	} else if (!strcmp(name, "ge")) {
		*value = v >= 0;
	} else if (!strcmp(name, "gt")) {
		*value = v > 0;
	} else if (!strcmp(name, "le")) {
		*value = v <= 0;
	} else if (!strcmp(name, "lt")) {
		*value = v < 0;
	} else {
		rz_warn_if_reached();
		return false;
	}
	return true;
}

/**
 * \brief `.if` family: opens a conditional block, assembled when the condition is true.
 *
 * - `.if expr`, `.ifne expr`: when expr is not zero
 * - `.ifeq`, `.ifge`, `.ifgt`, `.ifle`, `.iflt expr`: compares expr (signed) with zero
 * - `.ifdef sym`, `.ifndef sym`, `.ifnotdef sym`: when sym is (not) defined before
 * - `.ifb text`, `.ifnb text`: when the argument is (not) blank
 * - `.ifc s1,s2`, `.ifnc s1,s2`: compares two strings, optionally quoted with '
 * - `.ifeqs "s1","s2"`, `.ifnes "s1","s2"`: compares two double quoted strings
 *
 * The expressions can use only the constants defined before the directive
 * (see assembler_parse_eval()). Within a block which is not assembled the
 * condition is not evaluated. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_if(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	AsmCond cond = {
		.dir = st->dir->name,
		.file = as->file,
		.line = st->line,
		.parent_active = assembler_cond_active(as),
	};
	if (cond.parent_active) {
		// the condition of a block which is not assembled is not evaluated
		bool value = false;
		if (!assembler_cond_eval(as, st, st->dir->name + strlen(".if"), &value)) {
			return false;
		}
		cond.active = cond.taken = value;
	}
	return rz_vector_push(&as->conds, &cond) != NULL;
}

/**
 * \brief `.elseif expr`: alternative branch of the current conditional block.
 *
 * The branch is assembled when no previous branch was and expr is not zero.
 * Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_elseif(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	AsmCond *cond = assembler_cond_current(as);
	if (!cond) {
		assembler_error(st, ".elseif without .if");
		return false;
	} else if (cond->has_else) {
		assembler_error(st, ".elseif after .else");
		return false;
	} else if (!cond->parent_active || cond->taken) {
		cond->active = false;
		return true;
	}
	bool value = false;
	if (!assembler_cond_eval(as, st, "", &value)) {
		return false;
	}
	cond->active = cond->taken = value;
	return true;
}

/**
 * \brief `.else`: last branch of the current conditional block.
 *
 * The branch is assembled when no previous branch was. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_else(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	AsmCond *cond = assembler_cond_current(as);
	if (!cond) {
		assembler_error(st, ".else without .if");
		return false;
	} else if (cond->has_else) {
		assembler_error(st, "duplicate .else");
		return false;
	} else if (!assembler_no_args(st, st->text)) {
		return false;
	}
	cond->has_else = true;
	cond->active = cond->parent_active && !cond->taken;
	cond->taken = true;
	return true;
}

/**
 * \brief `.endif`: closes the current conditional block. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_endif(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	if (!assembler_cond_current(as)) {
		assembler_error(st, ".endif without .if");
		return false;
	} else if (!assembler_no_args(st, st->text)) {
		return false;
	}
	rz_vector_pop(&as->conds, NULL);
	return true;
}

/**
 * \brief Decodes the optional double quoted message of .error/.warning.
 *
 * \param st       The directive
 * \param fallback The message used when there is no argument
 * \return The message or NULL on failure (an error is logged).
 */
static RZ_OWN char *assembler_diag_message(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *fallback) {
	if (!*st->text) {
		return rz_str_dup(fallback);
	} else if (st->text[0] != '"') {
		assembler_error(st, "%s: expected a double quoted string but got '%s'", st->dir->name, st->text);
		return NULL;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	if (!assembler_decode_string(st, st->text, &sb)) {
		rz_strbuf_fini(&sb);
		return NULL;
	}
	return rz_strbuf_drain_nofree(&sb);
}

/**
 * \brief `.error ["message"]`: stops the assembly with an error.
 *
 * The message defaults to the one of GNU as. Handled while parsing, so it
 * can be used within a conditional block to reject a configuration.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_error(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st) {
	char *message = assembler_diag_message(st, ".error directive invoked in source file");
	if (message) {
		assembler_error(st, "%s", message);
		free(message);
	}
	return false;
}

/**
 * \brief `.err`: stops the assembly with an error, like .error without message.
 *
 * Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_err(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st) {
	if (assembler_no_args(st, st->text)) {
		assembler_error(st, ".err encountered");
	}
	return false;
}

/**
 * \brief `.warning ["message"]`: prints a warning and continues.
 *
 * The message defaults to the one of GNU as. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_warning(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st) {
	char *message = assembler_diag_message(st, ".warning directive invoked in source file");
	if (!message) {
		return false;
	}
	assembler_warn(st, "%s", message);
	free(message);
	return true;
}
