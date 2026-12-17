// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file macros.c
 * Macros (.macro, .endm, .exitm, .purgem) and repeated blocks (.rept, .irp,
 * .irpc, .endr), as in GNU as.
 *
 * ```
 * .macro name [param[=default][:req|:vararg] ...]
 *     body: \param is the argument, \@ the number of expanded macros, \() is empty
 * .endm
 * name arg1, arg2, param=value
 *
 * .rept count (at most UT16_MAX)
 *     body: \+ is the iteration number (from 0)
 * .endr
 *
 * .irp symbol, value1, value2 ...
 *     body: \symbol is the value, \+ the iteration number (from 0)
 * .endr
 *
 * .irpc symbol, characters
 *     body: \symbol is the character, \+ the iteration number (from 0)
 * .endr
 * ```
 *
 * The body is recorded as text while parsing and every invocation parses the
 * body with the arguments in place; a repeated block is expanded as soon as
 * its .endr is reached. The statements of an expansion report the line of the
 * invocation (of the block for .rept, .irp and .irpc) in the error messages.
 */

#include "assembler_private.h"

#define ASSEMBLER_MAX_MACRO_DEPTH 100

/**
 * \brief A parameter of a macro (or the symbol of .irp and .irpc).
 */
typedef struct assembler_macro_param_t {
	char *name; ///< parameter name
	char *def; ///< default value (NULL when there is none)
	bool required; ///< `:req`, an argument is needed
	bool vararg; ///< `:vararg`, it takes all the remaining arguments
} AsmMacroParam;

/**
 * \brief Frees a macro parameter.
 *
 * \param e The AsmMacroParam to free
 */
static void assembler_macro_param_free(RZ_NULLABLE RZ_OWN void *e) {
	AsmMacroParam *param = e;
	if (!param) {
		return;
	}
	free(param->name);
	free(param->def);
	free(param);
}

/**
 * \brief Frees a macro or a repeated block.
 *
 * \param e The AsmMacro to free
 */
RZ_IPI void assembler_macro_free(RZ_NULLABLE RZ_OWN void *e) {
	AsmMacro *macro = e;
	if (!macro) {
		return;
	}
	free(macro->name);
	rz_pvector_fini(&macro->params);
	rz_pvector_fini(&macro->values);
	rz_strbuf_fini(&macro->body);
	free(macro);
}

/**
 * \brief Allocates a macro or a repeated block defined at the current statement.
 *
 * \param as   The assembler
 * \param st   The statement defining it
 * \param kind The kind of definition
 * \param name The name (copied)
 * \param size The length of the name
 * \return The definition or NULL on failure.
 */
static RZ_OWN AsmMacro *assembler_macro_new(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, AsmMacroKind kind, RZ_NONNULL const char *name, size_t size) {
	AsmMacro *macro = RZ_NEW0(AsmMacro);
	if (!macro || !(macro->name = rz_str_ndup(name, size))) {
		free(macro);
		return NULL;
	}
	macro->kind = kind;
	rz_pvector_init(&macro->params, assembler_macro_param_free);
	rz_pvector_init(&macro->values, free);
	rz_strbuf_init(&macro->body);
	macro->file = as->file;
	macro->line = st->line;
	return macro;
}

/**
 * \brief Finds a parameter of a macro by name (case sensitive).
 *
 * \param macro The macro
 * \param name  The name (not NUL terminated)
 * \param size  The length of \p name
 * \param index When not NULL, set to the index of the parameter
 * \return The parameter or NULL when the macro has no parameter named \p name.
 */
static const AsmMacroParam *assembler_macro_param(RZ_NONNULL const AsmMacro *macro, RZ_NONNULL const char *name, size_t size, RZ_NULLABLE size_t *index) {
	for (size_t i = 0; i < rz_pvector_len(&macro->params); ++i) {
		const AsmMacroParam *param = rz_pvector_at(&macro->params, i);
		if (strlen(param->name) == size && !strncmp(param->name, name, size)) {
			if (index) {
				*index = i;
			}
			return param;
		}
	}
	return NULL;
}

/**
 * \brief Returns the length of the first word of \p text, a symbol which can start with a dot.
 *
 * \param text The text
 * \param size The length of \p text
 * \return The length of the word, 0 when \p text does not start with a word followed by a space or its end.
 */
static size_t assembler_macro_word(RZ_NONNULL const char *text, size_t size) {
	size_t n = 0;
	while (n < size && assembler_is_symbol_char(text[n])) {
		n++;
	}
	return n && !IS_DIGIT(text[0]) && (n == size || IS_WHITECHAR(text[n])) ? n : 0;
}

/**
 * \brief Finds the macro invoked by a statement.
 *
 * \param as    The assembler
 * \param text  The statement
 * \param size  The length of the statement
 * \param name  Set to the length of the macro name
 * \return The macro or NULL when the statement is not a macro invocation.
 */
RZ_IPI AsmMacro *assembler_macro_find(RZ_NONNULL Assembler *as, RZ_NONNULL const char *text, size_t size, RZ_NONNULL RZ_OUT size_t *name) {
	const size_t n = assembler_macro_word(text, size);
	if (!n || !ht_sp_size(as->macros)) {
		return NULL;
	}
	char *lower = rz_str_ndup(text, n);
	if (!lower) {
		return NULL;
	}
	rz_str_case(lower, false);
	AsmMacro *macro = ht_sp_find(as->macros, lower, NULL);
	free(lower);
	*name = n;
	return macro;
}

/**
 * \brief `.macro name [param[=default][:req|:vararg] ...]`: starts recording a macro.
 *
 * The following statements, up to the matching .endm, are recorded as the
 * body; a statement starting with \p name then expands it, with `\param`
 * replaced by the argument, `\@` by the number of macros expanded so far and
 * `\()` by nothing. A parameter can have a default value, be required (`:req`)
 * or take all the remaining arguments (`:vararg`, only the last one).
 * The macro names are case insensitive and have precedence over the
 * instructions and the directives. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_macro(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	const char *p = st->text;
	// the name can be followed by a space or a comma
	const size_t len = assembler_symbol_length(p);
	if (!len || IS_DIGIT(*p) || (p[len] && p[len] != ',' && !IS_WHITECHAR(p[len]))) {
		assembler_error(st, ".macro: missing or invalid macro name");
		return false;
	}
	AsmMacro *macro = assembler_macro_new(as, st, ASM_MACRO_DEFINITION, p, len);
	if (!macro) {
		return false;
	}
	rz_str_case(macro->name, false);
	if (ht_sp_find(as->macros, macro->name, NULL)) {
		assembler_error(st, ".macro: macro '%s' is already defined", macro->name);
		assembler_macro_free(macro);
		return false;
	}

	// parameters separated by commas or spaces
	p += len;
	for (;;) {
		while (*p == ',' || IS_WHITECHAR(*p)) {
			p++;
		}
		if (!*p) {
			break;
		}
		const size_t pn = assembler_symbol_length(p);
		if (!pn || IS_DIGIT(*p)) {
			assembler_error(st, ".macro: invalid parameter '%s'", p);
			assembler_macro_free(macro);
			return false;
		}
		AsmMacroParam *param = RZ_NEW0(AsmMacroParam);
		if (!param || !(param->name = rz_str_ndup(p, pn)) || !rz_pvector_push(&macro->params, param)) {
			assembler_macro_param_free(param);
			assembler_macro_free(macro);
			return false;
		}
		if (assembler_macro_param(macro, param->name, pn, NULL) != param) {
			assembler_error(st, ".macro: duplicate parameter '%s'", param->name);
			assembler_macro_free(macro);
			return false;
		}
		p += pn;
		if (*p == ':') {
			const size_t qn = assembler_symbol_length(p + 1);
			if (qn == 3 && !strncmp(p + 1, "req", 3)) {
				param->required = true;
			} else if (qn == 6 && !strncmp(p + 1, "vararg", 6)) {
				param->vararg = true;
			} else {
				assembler_error(st, ".macro: invalid qualifier for '%s'", param->name);
				assembler_macro_free(macro);
				return false;
			}
			p += 1 + qn;
		}
		p = rz_str_trim_head_ro(p);
		if (*p == '=') {
			// the default value ends at the next comma or space
			p = rz_str_trim_head_ro(p + 1);
			const char *end = p;
			if (*end == '"') {
				end = strchr(end + 1, '"');
				end = end ? end + 1 : p + strlen(p);
			} else {
				while (*end && *end != ',' && !IS_WHITECHAR(*end)) {
					end++;
				}
			}
			param->def = *p == '"' && end - p >= 2 && end[-1] == '"' ? rz_str_ndup(p + 1, end - p - 2) : rz_str_ndup(p, end - p);
			p = end;
		}
		if (param->vararg && *rz_str_trim_head_ro(p)) {
			assembler_error(st, ".macro: the vararg parameter '%s' must be the last one", param->name);
			assembler_macro_free(macro);
			return false;
		}
	}
	as->macro_def = macro;
	return true;
}

static bool assembler_block_expand(RZ_NONNULL Assembler *as, RZ_NONNULL AsmMacro *block);

/**
 * \brief Returns true when the \p size characters of \p text are \p word (case insensitive).
 */
static inline bool assembler_macro_is_word(RZ_NONNULL const char *text, size_t size, RZ_NONNULL const char *word) {
	return size == strlen(word) && !rz_str_ncasecmp(text, word, size);
}

/**
 * \brief Records a statement of the macro or repeated block being defined.
 *
 * `.endm` ends a macro definition and `.endr` a repeated block, which is then
 * expanded; the nested definitions of the same kind are recorded as they are.
 *
 * \param as   The assembler
 * \param text The statement (comments already removed)
 * \param size The length of the statement
 * \return false on failure.
 */
RZ_IPI bool assembler_macro_record(RZ_NONNULL Assembler *as, RZ_NONNULL const char *text, size_t size) {
	AsmMacro *macro = as->macro_def;
	while (size && IS_WHITECHAR(*text)) {
		text++;
		size--;
	}
	// the directive can follow labels (i.e. `end: .endr`), as in GNU as; the
	// labels are not substituted yet, so they can contain `\param` and `\+`
	const char *word = text;
	size_t left = size;
	for (;;) {
		size_t len = 0;
		while (len < left && word[len] != ':' && !IS_WHITECHAR(word[len])) {
			len++;
		}
		if (!len || len >= left || word[len] != ':' || (len + 1 < left && !IS_WHITECHAR(word[len + 1]))) {
			break;
		}
		word += len + 1;
		left -= len + 1;
		while (left && IS_WHITECHAR(*word)) {
			word++;
			left--;
		}
	}
	const size_t n = assembler_macro_word(word, left);
	const bool is_macro = macro->kind == ASM_MACRO_DEFINITION;
	if (is_macro ? assembler_macro_is_word(word, n, ".macro") : (assembler_macro_is_word(word, n, ".rept") || assembler_macro_is_word(word, n, ".irp") || assembler_macro_is_word(word, n, ".irpc"))) {
		macro->nesting++;
	} else if (assembler_macro_is_word(word, n, is_macro ? ".endm" : ".endr")) {
		if (!macro->nesting) {
			// the labels before the end directive are part of the body
			if (word > text && (!rz_strbuf_append_n(&macro->body, text, word - text) || !rz_strbuf_append(&macro->body, "\n"))) {
				return false;
			}
			as->macro_def = NULL;
			if (!is_macro) {
				const bool ok = assembler_block_expand(as, macro);
				assembler_macro_free(macro);
				return ok;
			} else if (!ht_sp_insert(as->macros, macro->name, macro)) {
				assembler_macro_free(macro);
				return false;
			}
			return true;
		}
		macro->nesting--;
	}
	if (!size) {
		return true;
	}
	return rz_strbuf_append_n(&macro->body, text, size) && rz_strbuf_append(&macro->body, "\n");
}

/**
 * \brief `.endm` outside of a macro definition: always an error.
 *
 * Within a definition .endm is consumed by assembler_macro_record(). Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_endm(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st) {
	assembler_error(st, ".endm without .macro");
	return false;
}

/**
 * \brief `.exitm`: stops the expansion of the current macro.
 *
 * The rest of the expansion, and the repetitions of the blocks within it,
 * are not parsed. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_exitm(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	if (!as->macro_depth) {
		assembler_error(st, ".exitm outside of a macro");
		return false;
	} else if (!assembler_no_args(st, st->text)) {
		return false;
	}
	as->macro_exit = true;
	return true;
}

/**
 * \brief `.purgem name`: deletes the macro \p name, which can be defined again.
 *
 * Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_purgem(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	char *name = rz_str_dup(st->text);
	if (!name) {
		return false;
	}
	rz_str_case(name, false);
	const bool ok = ht_sp_delete(as->macros, name);
	if (!ok) {
		assembler_error(st, ".purgem: macro '%s' is not defined", st->text);
	}
	free(name);
	return ok;
}

/**
 * \brief An argument of a macro invocation.
 */
typedef struct assembler_macro_arg_t {
	const char *start; ///< start of the argument in the invocation
	char *value; ///< value, without the enclosing quotes
} AsmMacroArg;

/**
 * \brief Splits the arguments of a macro invocation.
 *
 * The arguments are separated by commas, or by spaces when there is no comma
 * outside quotes and parentheses. A double quoted argument loses its quotes.
 *
 * \return The arguments (AsmMacroArg) or NULL on failure.
 */
static RZ_OWN RzVector /*<AsmMacroArg>*/ *assembler_macro_split(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args) {
	// use the commas as separators when there is at least one
	bool commas = false;
	char quote = 0;
	int depth = 0;
	for (const char *p = args; *p && !commas; ++p) {
		if (quote) {
			quote = *p == quote ? 0 : quote;
			p += *p == '\\' && p[1] ? 1 : 0;
		} else if (*p == '"' || *p == '\'') {
			quote = *p;
		} else if (*p == '(' || *p == '[') {
			depth++;
		} else if ((*p == ')' || *p == ']') && depth > 0) {
			depth--;
		} else if (*p == ',' && !depth) {
			commas = true;
		}
	}

	RzVector *vec = rz_vector_new(sizeof(AsmMacroArg), NULL, NULL);
	if (!vec) {
		return NULL;
	}
	const char *p = rz_str_trim_head_ro(args);
	while (*p) {
		const char *start = p;
		RzStrBuf sb;
		rz_strbuf_init(&sb);
		quote = 0;
		depth = 0;
		for (; *p; ++p) {
			if (quote) {
				if (*p == '\\' && p[1] == '"') {
					rz_strbuf_append_n(&sb, p, 2);
					p++;
					continue;
				} else if (*p == quote) {
					quote = 0;
					continue;
				}
			} else if (*p == '"') {
				quote = *p;
				continue;
			} else if (*p == '(' || *p == '[') {
				depth++;
			} else if ((*p == ')' || *p == ']') && depth > 0) {
				depth--;
			} else if (!depth && (commas ? *p == ',' : IS_WHITECHAR(*p))) {
				break;
			}
			rz_strbuf_append_n(&sb, p, 1);
		}
		if (quote) {
			assembler_error(st, "missing closing \" in the macro arguments");
			rz_strbuf_fini(&sb);
			goto fail;
		}
		AsmMacroArg arg = { .start = start, .value = rz_strbuf_drain_nofree(&sb) };
		if (!arg.value) {
			goto fail;
		}
		rz_str_trim(arg.value);
		if (!rz_vector_push(vec, &arg)) {
			free(arg.value);
			goto fail;
		}
		if (*p == ',') {
			p++;
		}
		p = rz_str_trim_head_ro(p);
		if (commas && !*p && p[-1] == ',') {
			// a trailing comma is an empty argument
			AsmMacroArg empty = { .start = p, .value = rz_str_dup("") };
			if (!empty.value || !rz_vector_push(vec, &empty)) {
				free(empty.value);
				goto fail;
			}
		}
	}
	return vec;

fail:;
	AsmMacroArg *it;
	rz_vector_foreach (vec, it) {
		free(it->value);
	}
	rz_vector_free(vec);
	return NULL;
}

/**
 * \brief Assigns the arguments of an invocation to the parameters of the macro.
 *
 * \param st     The invocation
 * \param macro  The macro
 * \param list   The arguments of the invocation
 * \param values Set to the value of every parameter (borrowed from the arguments or the defaults)
 * \return false on failure (an error is logged).
 */
static bool assembler_macro_bind(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const AsmMacro *macro, RZ_NONNULL RzVector /*<AsmMacroArg>*/ *list, RZ_NONNULL RZ_OUT char **values) {
	const size_t n_params = rz_pvector_len(&macro->params);
	size_t next = 0;
	AsmMacroArg *arg;
	rz_vector_foreach (list, arg) {
		// keyword argument: param=value
		const size_t kn = assembler_symbol_length(arg->value);
		size_t index = 0;
		if (kn && arg->value[kn] == '=' && arg->value[kn + 1] != '=' &&
			assembler_macro_param(macro, arg->value, kn, &index)) {
			if (values[index]) {
				assembler_error(st, "%s: the parameter '%.*s' is given twice", macro->name, (int)kn, arg->value);
				return false;
			}
			values[index] = arg->value + kn + 1;
			next = index + 1;
			continue;
		}
		while (next < n_params && values[next]) {
			next++;
		}
		if (next >= n_params) {
			assembler_error(st, "%s: too many arguments", macro->name);
			return false;
		}
		const AsmMacroParam *param = rz_pvector_at(&macro->params, next);
		if (param->vararg) {
			// all the remaining arguments, as written
			char *rest = rz_str_dup(arg->start);
			if (!rest) {
				return false;
			}
			rz_str_trim(rest);
			free(arg->value);
			arg->value = rest;
			values[next] = rest;
			return true;
		}
		values[next++] = arg->value;
	}
	return true;
}

/**
 * \brief Writes the body of a macro or repeated block with the parameters replaced.
 *
 * In a macro `\@` is replaced by \p counter, in a repeated block `\+` is;
 * `\()` is removed and `\param` is replaced by the value of the parameter.
 *
 * \param macro   The macro or repeated block
 * \param values  The values of the parameters
 * \param counter The value of `\@` (macro) or `\+` (repeated block)
 * \param sb      The output
 * \return false on failure.
 */
static bool assembler_macro_subst(RZ_NONNULL AsmMacro *macro, RZ_NONNULL const char **values, ut64 counter, RZ_NONNULL RZ_OUT RzStrBuf *sb) {
	const char counter_char = macro->kind == ASM_MACRO_DEFINITION ? '@' : '+';
	bool ok = true;
	for (const char *p = rz_strbuf_get(&macro->body); ok && *p;) {
		const char *bs = strchr(p, '\\');
		if (!bs) {
			ok = rz_strbuf_append(sb, p);
			break;
		} else if (bs > p) {
			ok = rz_strbuf_append_n(sb, p, bs - p);
			p = bs;
			continue;
		} else if (p[1] == counter_char) {
			ok = rz_strbuf_appendf(sb, "%" PFMT64u, counter);
			p += 2;
			continue;
		} else if (p[1] == '(' && p[2] == ')') {
			p += 3;
			continue;
		}
		const size_t n = assembler_symbol_length(p + 1);
		size_t index = 0;
		if (n && assembler_macro_param(macro, p + 1, n, &index)) {
			ok = rz_strbuf_append(sb, values[index]);
			p += n + 1;
			continue;
		}
		ok = rz_strbuf_append_n(sb, p++, 1);
	}
	return ok;
}

/**
 * \brief Expands a macro invocation and parses the result.
 *
 * \param as    The assembler
 * \param st    The invocation (its text is the arguments)
 * \param macro The macro
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_macro_expand(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL AsmMacro *macro) {
	if (as->macro_depth >= ASSEMBLER_MAX_MACRO_DEPTH) {
		assembler_error(st, "%s: macros nested too deeply (max %d)", macro->name, ASSEMBLER_MAX_MACRO_DEPTH);
		return false;
	}
	const size_t n_params = rz_pvector_len(&macro->params);
	RzVector *list = assembler_macro_split(st, st->text);
	char **values = list ? RZ_NEWS0(char *, n_params + 1) : NULL;
	bool ok = values && assembler_macro_bind(st, macro, list, values);
	for (size_t i = 0; ok && i < n_params; ++i) {
		const AsmMacroParam *param = rz_pvector_at(&macro->params, i);
		if (values[i] && *values[i]) {
			continue;
		} else if (param->required) {
			assembler_error(st, "%s: missing value for the required parameter '%s'", macro->name, param->name);
			ok = false;
		} else {
			values[i] = param->def ? param->def : "";
		}
	}

	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ok = ok && assembler_macro_subst(macro, (const char **)values, as->macro_count++, &sb);
	if (ok) {
		const ut32 line = as->line_override;
		as->line_override = st->line;
		as->macro_depth++;
		ok = assembler_parse(as, rz_strbuf_get(&sb));
		as->macro_depth--;
		as->macro_exit = false;
		as->line_override = line;
	}
	rz_strbuf_fini(&sb);
	free(values);
	if (list) {
		AsmMacroArg *arg;
		rz_vector_foreach (list, arg) {
			free(arg->value);
		}
		rz_vector_free(list);
	}
	return ok;
}

/**
 * \brief `.rept count`: starts recording a block repeated \p count times.
 *
 * The block ends with the matching .endr and is expanded right away, with
 * `\+` replaced by the iteration number (from 0). The count is an expression
 * of constants defined before and is at most UT16_MAX; a negative count is
 * ignored with a warning, as in GNU as. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_rept(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	ut64 count = 0;
	if (!assembler_parse_eval(as, st, st->text, false, &count)) {
		return false;
	} else if ((st64)count < 0) {
		assembler_warn(st, "negative count for .rept, the block is ignored");
		count = 0;
	} else if (count > UT16_MAX) {
		assembler_error(st, ".rept: the count %" PFMT64u " is bigger than %u", count, UT16_MAX);
		return false;
	}
	AsmMacro *block = assembler_macro_new(as, st, ASM_MACRO_REPT, ".rept", 5);
	if (!block) {
		return false;
	}
	block->count = count;
	as->macro_def = block;
	return true;
}

/**
 * \brief Adds the characters of the argument of .irpc to the values of \p block.
 *
 * The argument is a word or a double quoted string (without escape sequences).
 *
 * \return false on failure (an error is logged).
 */
static bool assembler_irpc_values(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *text, RZ_NONNULL AsmMacro *block) {
	const char *start = text;
	const char *end = NULL;
	if (*text == '"') {
		start = text + 1;
		if (!(end = strchr(start, '"'))) {
			assembler_error(st, ".irpc: missing closing \" in '%s'", text);
			return false;
		}
		text = end + 1;
	} else {
		for (end = text; *end && *end != ',' && !IS_WHITECHAR(*end); ++end) {
		}
		text = end;
	}
	if (*rz_str_trim_head_ro(text)) {
		assembler_error(st, ".irpc: unexpected '%s' after the characters", rz_str_trim_head_ro(text));
		return false;
	}
	for (const char *c = start; c < end; ++c) {
		char *value = rz_str_ndup(c, 1);
		if (!value || !rz_pvector_push(&block->values, value)) {
			free(value);
			return false;
		}
	}
	return true;
}

/**
 * \brief Adds the values of .irp to the values of \p block.
 *
 * The values are separated by commas, or by spaces when there are no commas.
 *
 * \return false on failure (an error is logged).
 */
static bool assembler_irp_values(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *text, RZ_NONNULL AsmMacro *block) {
	RzVector *list = assembler_macro_split(st, text);
	if (!list) {
		return false;
	}
	bool ok = true;
	AsmMacroArg *arg;
	rz_vector_foreach (list, arg) {
		if (ok && rz_pvector_push(&block->values, arg->value)) {
			arg->value = NULL;
		} else {
			ok = false;
			free(arg->value);
		}
	}
	rz_vector_free(list);
	return ok;
}

/**
 * \brief Starts recording a .irp or .irpc block, repeated for each value.
 *
 * Without values the block is assembled once with an empty symbol.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param kind ASM_MACRO_IRP or ASM_MACRO_IRPC
 * \return false on failure (an error is logged).
 */
static bool assembler_irp_start(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, AsmMacroKind kind) {
	const char *dir = kind == ASM_MACRO_IRPC ? ".irpc" : ".irp";
	const char *p = st->text;
	const size_t n = assembler_symbol_length(p);
	if (!n || IS_DIGIT(*p) || (p[n] && p[n] != ',' && !IS_WHITECHAR(p[n]))) {
		assembler_error(st, "%s: missing or invalid symbol", dir);
		return false;
	}
	AsmMacro *block = assembler_macro_new(as, st, kind, dir, strlen(dir));
	AsmMacroParam *param = block ? RZ_NEW0(AsmMacroParam) : NULL;
	if (!param || !(param->name = rz_str_ndup(p, n)) || !rz_pvector_push(&block->params, param)) {
		assembler_macro_param_free(param);
		assembler_macro_free(block);
		return false;
	}
	p = rz_str_trim_head_ro(p + n);
	if (*p == ',') {
		p = rz_str_trim_head_ro(p + 1);
	}
	bool ok = kind == ASM_MACRO_IRPC ? assembler_irpc_values(st, p, block) : assembler_irp_values(st, p, block);
	if (ok && rz_pvector_empty(&block->values)) {
		char *empty = rz_str_dup("");
		ok = empty && rz_pvector_push(&block->values, empty);
		if (!ok) {
			free(empty);
		}
	}
	if (!ok) {
		assembler_macro_free(block);
		return false;
	}
	as->macro_def = block;
	return true;
}

/**
 * \brief `.irp symbol, values...`: starts recording a block repeated for each value.
 *
 * The block ends with the matching .endr and is expanded right away, with
 * `\symbol` replaced by the value and `\+` by the iteration number (from 0).
 * The values are separated by commas, or by spaces when there are no commas;
 * without values the block is assembled once with an empty symbol.
 * Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_irp(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	return assembler_irp_start(as, st, ASM_MACRO_IRP);
}

/**
 * \brief `.irpc symbol, characters`: starts recording a block repeated for each character.
 *
 * The block ends with the matching .endr and is expanded right away, with
 * `\symbol` replaced by the character and `\+` by the iteration number (from 0).
 * The characters are a word or a double quoted string. Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_irpc(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	return assembler_irp_start(as, st, ASM_MACRO_IRPC);
}

/**
 * \brief `.endr` outside of a repeated block: always an error.
 *
 * Within a block .endr is consumed by assembler_macro_record(). Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_endr(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st) {
	assembler_error(st, ".endr without .rept, .irp or .irpc");
	return false;
}

/**
 * \brief Assembles a recorded .rept, .irp or .irpc block once per repetition.
 *
 * The repetitions stop on failure and after a .exitm of the macro containing the block.
 *
 * \param as    The assembler
 * \param block The block
 * \return false on failure (an error is logged).
 */
static bool assembler_block_expand(RZ_NONNULL Assembler *as, RZ_NONNULL AsmMacro *block) {
	const ut64 count = block->kind == ASM_MACRO_REPT ? block->count : rz_pvector_len(&block->values);
	const ut32 line = as->line_override;
	if (!line) {
		as->line_override = block->line;
	}
	bool ok = true;
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (ut64 i = 0; ok && !as->macro_exit && i < count; ++i) {
		const char *value = block->kind != ASM_MACRO_REPT ? rz_pvector_at(&block->values, i) : "";
		rz_strbuf_fini(&sb);
		ok = assembler_macro_subst(block, &value, i, &sb) && assembler_parse(as, rz_strbuf_get(&sb));
	}
	rz_strbuf_fini(&sb);
	as->line_override = line;
	return ok;
}
