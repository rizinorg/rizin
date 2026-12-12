// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file assembler.c
 * Multi-line assembler used by rz_asm_assemble_source().
 *
 * The source is assembled in 5 steps:
 * 1. parse:   the text is split into statements (labels, directives and
 *             instructions), comments are removed.
 * 2. collect: every label and constant (.equ/.set) is registered in the
 *             symbol table, so forward references are known before layout.
 * 3. layout:  passes are repeated until the address of every symbol and the
 *             base of every section stop changing; each pass assembles the
 *             statements with the values known so far.
 * 4. encode:  a last strict pass, where every error is reported.
 * 5. link:    the sections are concatenated (.text first, then the others
 *             in order of appearance) into the RzAssemblerOutput.
 *
 * Instructions are encoded by calling the assemble() callback of the
 * selected RzAsmPlugin directly, with the pc set to the instruction address.
 * This file is included by asm.c.
 */

#define ASSEMBLER_MAX_PASSES 16
#define ASSEMBLER_MAX_SIZE   ST32_MAX

typedef enum {
	ASM_STMT_LABEL = 0, ///< `name:`
	ASM_STMT_DIRECTIVE, ///< `.directive args`
	ASM_STMT_INSTRUCTION, ///< anything else, encoded by the plugin
} AsmStmtType;

typedef enum {
	ASM_SYM_LABEL = 0, ///< address of a label
	ASM_SYM_CONSTANT, ///< value defined via .equ/.set
} AsmSymbolType;

typedef struct assembler_t Assembler;
typedef struct assembler_macro_t AsmMacro;
typedef struct assembler_stmt_t AsmStmt;

/**
 * \brief Directive handler: it can change the state of the assembler or emit data.
 */
typedef bool (*AsmDirHandler)(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args);

/**
 * \brief Directive handler called while parsing (i.e. .include, .if): the statement is not kept.
 */
typedef bool (*AsmDirParse)(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);

typedef struct assembler_directive_t {
	const char *name; ///< directive name, including the leading dot
	AsmDirHandler handler; ///< handler called at every pass
	bool defines_symbol; ///< true when the directive defines a constant (.equ/.set)
	AsmDirParse parse; ///< handler called while parsing, instead of keeping the statement
	bool conditional; ///< true for the conditional directives, parsed also within a false block
} AssemblerDir;

/**
 * \brief State of an open conditional block.
 */
typedef struct assembler_cond_t {
	const char *dir; ///< directive which opened the block (for the error messages)
	const char *file; ///< file containing the directive (NULL for the main source)
	ut32 line; ///< line of the directive
	bool parent_active; ///< true when the enclosing block is assembled
	bool active; ///< true when the current branch is assembled
	bool taken; ///< true when a branch was already assembled
	bool has_else; ///< true after .else
} AsmCond;

/**
 * \brief A symbol defined before the statement being parsed.
 */
typedef struct assembler_parse_symbol_t {
	bool constant; ///< true when the value is known while parsing (a constant with a constant value)
	ut64 value; ///< the value, when constant
} AsmParseSymbol;

struct assembler_stmt_t {
	AsmStmtType type; ///< statement kind
	ut32 line; ///< line number in the source, starting from 1
	const char *file; ///< included file containing the statement (owned by Assembler.files), NULL for the main source
	char *text; ///< label name, directive arguments or instruction text
	char *symbol; ///< constant name for .equ/.set
	char *expr; ///< constant expression for .equ/.set
	const AssemblerDir *dir; ///< directive descriptor
	ut32 section; ///< index of the section containing the statement
	ut64 address; ///< absolute address of the statement
	ut8 *bytes; ///< encoded bytes
	size_t size; ///< number of encoded bytes
};

typedef struct assembler_symbol_t {
	AsmSymbolType type; ///< symbol kind
	ut32 line; ///< line where the symbol is defined
	ut64 value; ///< value of the last pass
	bool known; ///< true when value was set at least once
	bool defined; ///< true when the symbol was defined in the current pass
} AsmSymbol;

typedef struct assembler_section_t {
	char *name; ///< section name
	ut64 base; ///< offset of the section from the start of the output
	size_t size; ///< size of the section
	ut64 cursor; ///< current offset within the section
	RzStrBuf pool; ///< literal pool, placed after the last statement of the section
	ut64 pool_offset; ///< offset of the literal pool within the section
	bool pool_known; ///< true when pool_offset was computed by a previous pass
	size_t pool_align; ///< alignment of the literal pool (size of its biggest slot)
} AsmSection;

/**
 * \brief Architecture specific behavior (see the arch_*.c files).
 *
 * Architectures without a descriptor use only the generic behavior.
 */
typedef struct assembler_arch_t {
	const char *arch; ///< RzAsmPlugin.arch value
	const char *comments; ///< extra characters starting a comment (besides `;`, `#` and `//`)
	bool align_in_bytes; ///< .align takes bytes instead of a power of 2 (as GNU as)
	const AssemblerDir *directives; ///< architecture specific directives
	size_t n_directives; ///< number of directives
} AssemblerArch;

static const AssemblerArch *assembler_arch_find(RZ_NULLABLE const char *arch);

typedef struct assembler_state_t {
	char *arch; ///< plugin name
	char *cpu; ///< cpu name
	int bits; ///< bits
	bool big_endian; ///< endianness
	int syntax; ///< syntax
} AssemblerState;

struct assembler_t {
	RzAsm *a; ///< assembler in use
	ut64 pc; ///< address of the first byte of the output
	RzVector /*<AsmStmt>*/ stmts; ///< statements in source order
	HtSP /*<AsmSymbol *>*/ *symbols; ///< symbols by name
	RzPVector /*<AsmSection *>*/ sections; ///< sections in output order
	AssemblerState initial; ///< state of the RzAsm before assembling
	ut32 section; ///< current section during a pass
	const AssemblerArch *parse_arch; ///< architecture used to parse the comments and the directives
	RzPVector /*<char *>*/ files; ///< paths of the included files
	const char *file; ///< file being parsed, NULL for the main source
	ut32 include_depth; ///< number of nested .include being parsed
	HtSP /*<AsmParseSymbol *>*/ *parse_symbols; ///< symbols defined before the statement being parsed
	RzVector /*<AsmCond>*/ conds; ///< open conditional blocks (.if)
	size_t cond_base; ///< first conditional block opened in the file or macro expansion being parsed
	HtSP /*<AsmMacro *>*/ *macros; ///< macros by (lowercase) name
	AsmMacro *macro_def; ///< macro (between .macro and .endm) or repeated block (between .rept, .irp or .irpc and .endr) being recorded
	ut32 macro_depth; ///< number of nested macro expansions being parsed
	ut64 macro_count; ///< number of expanded macros (\@)
	bool macro_exit; ///< true after .exitm, until the end of the expansion
	ut32 line_override; ///< line reported by the statements of a macro expansion (0 when none)
	bool final; ///< true during the encode step
	bool changed; ///< true when a pass changed a symbol or a section base
};

#define ASSEMBLER_MAX_INCLUDE_DEPTH 16

#define assembler_log_error(file, line, fmt, ...) \
	RZ_LOG_ERROR("assembler: %s%sline %u: " fmt "\n", (file) ? (file) : "", (file) ? ": " : "", (line), ##__VA_ARGS__)
#define assembler_error(st, fmt, ...) assembler_log_error((st)->file, (st)->line, fmt, ##__VA_ARGS__)

/**
 * \brief Returns true when the character can start a symbol name.
 */
static inline bool assembler_is_symbol_start(char c) {
	return IS_LOWER(c) || IS_UPPER(c) || c == '_' || c == '.' || c == '$';
}

/**
 * \brief Returns true when the character can be part of a symbol name.
 */
static inline bool assembler_is_symbol_char(char c) {
	return assembler_is_symbol_start(c) || IS_DIGIT(c);
}

/**
 * \brief Parses the character constant at the beginning of \p s, as in GNU as.
 *
 * A character constant is a character or an escape sequence (`\n`, `\t`,
 * `\r`, `\b`, `\f`, `\v`, `\a`, `\e`, `\\`, `\'`, `\"`, `\xHH`, `\NNN` octal)
 * between single quotes, like `'a'` or `'\n'`.
 *
 * \param s     The text
 * \param value Set to the value of the character
 * \return The length of the constant, 0 when \p s does not start with one.
 */
static size_t assembler_char_constant(RZ_NONNULL const char *s, RZ_NONNULL RZ_OUT ut64 *value) {
	if (s[0] != '\'' || !s[1] || s[1] == '\'') {
		return 0;
	} else if (s[1] != '\\') {
		*value = (ut8)s[1];
		return s[2] == '\'' ? 3 : 0;
	}
	size_t n = 3;
	const char c = s[2];
	switch (c) {
	case 'n': *value = '\n'; break;
	case 't': *value = '\t'; break;
	case 'r': *value = '\r'; break;
	case 'b': *value = '\b'; break;
	case 'f': *value = '\f'; break;
	case 'v': *value = '\v'; break;
	case 'a': *value = '\a'; break;
	case 'e': *value = 0x1b; break;
	case '\\':
	case '\'':
	case '"':
		*value = (ut8)c;
		break;
	case 'x':
	case 'X':
		*value = 0;
		while (IS_HEXCHAR(s[n]) && n < 5) {
			*value = (*value << 4) | (IS_DIGIT(s[n]) ? s[n] - '0' : (tolower((ut8)s[n]) - 'a' + 10));
			n++;
		}
		if (n == 3) {
			return 0;
		}
		break;
	default:
		if (c < '0' || c > '7') {
			return 0;
		}
		*value = 0;
		for (n = 2; n < 5 && s[n] >= '0' && s[n] <= '7'; ++n) {
			*value = (*value << 3) | (s[n] - '0');
		}
		if (*value > 0xff) {
			// i.e. '\777' does not fit a byte
			return 0;
		}
		break;
	}
	return s[n] == '\'' ? n + 1 : 0;
}

/**
 * \brief Returns the length of the symbol name at the beginning of \p s (0 when there is none).
 */
static size_t assembler_symbol_length(RZ_NONNULL const char *s) {
	if (!assembler_is_symbol_start(*s)) {
		return 0;
	}
	size_t n = 1;
	while (assembler_is_symbol_char(s[n])) {
		n++;
	}
	return n;
}

/**
 * \brief Frees the content of a statement.
 */
static void assembler_stmt_fini(RZ_NULLABLE void *e, RZ_UNUSED void *user) {
	AsmStmt *st = (AsmStmt *)e;
	if (!st) {
		return;
	}
	free(st->text);
	free(st->symbol);
	free(st->expr);
	free(st->bytes);
}

/**
 * \brief Frees a section.
 */
static void assembler_section_free(RZ_NULLABLE RZ_OWN void *e) {
	AsmSection *sec = (AsmSection *)e;
	if (!sec) {
		return;
	}
	free(sec->name);
	rz_strbuf_fini(&sec->pool);
	free(sec);
}

/**
 * \brief Saves the state of the RzAsm that the directives can change.
 */
static bool assembler_state_save(RZ_NONNULL const RzAsm *a, RZ_NONNULL RZ_OUT AssemblerState *state) {
	state->arch = a->cur ? rz_str_dup(a->cur->name) : NULL;
	state->cpu = rz_str_dup(a->cpu);
	state->bits = a->bits;
	state->big_endian = a->big_endian;
	state->syntax = a->syntax;
	return (!a->cur || state->arch) && (!a->cpu || state->cpu);
}

/**
 * \brief Restores the state of the RzAsm saved by assembler_state_save().
 */
static void assembler_state_restore(RZ_NONNULL RzAsm *a, RZ_NONNULL const AssemblerState *state) {
	const char *current = a->cur ? a->cur->name : NULL;
	if (rz_str_cmp(current, state->arch, -1)) {
		rz_asm_use(a, state->arch);
	}
	if (a->bits != state->bits) {
		rz_asm_set_bits(a, state->bits);
	}
	if (rz_str_cmp(a->cpu, state->cpu, -1)) {
		rz_asm_set_cpu(a, state->cpu);
	}
	if (a->big_endian != state->big_endian) {
		rz_asm_set_big_endian(a, state->big_endian);
	}
	a->syntax = state->syntax;
}

/**
 * \brief Frees the content of an AssemblerState.
 */
static void assembler_state_fini(RZ_NULLABLE AssemblerState *state) {
	if (!state) {
		return;
	}
	free(state->arch);
	free(state->cpu);
}

static void assembler_macro_free(RZ_NULLABLE RZ_OWN void *e);

/**
 * \brief Frees the assembler and restores the RzAsm state.
 */
static void assembler_free(RZ_NULLABLE RZ_OWN Assembler *as) {
	if (!as) {
		return;
	}
	assembler_state_restore(as->a, &as->initial);
	rz_asm_set_pc(as->a, as->pc);
	assembler_state_fini(&as->initial);
	rz_vector_fini(&as->stmts);
	rz_pvector_fini(&as->sections);
	rz_pvector_fini(&as->files);
	rz_vector_fini(&as->conds);
	ht_sp_free(as->parse_symbols);
	ht_sp_free(as->macros);
	assembler_macro_free(as->macro_def);
	ht_sp_free(as->symbols);
	free(as);
}

/**
 * \brief Finds a section by name.
 *
 * \return The index of the section or UT32_MAX when it does not exist.
 */
static ut32 assembler_section_find(RZ_NONNULL const Assembler *as, RZ_NONNULL const char *name) {
	for (ut32 i = 0; i < rz_pvector_len(&as->sections); ++i) {
		const AsmSection *sec = rz_pvector_at(&as->sections, i);
		if (!strcmp(sec->name, name)) {
			return i;
		}
	}
	return UT32_MAX;
}

/**
 * \brief Finds a section by name or creates it.
 *
 * \return The index of the section or UT32_MAX on failure.
 */
static ut32 assembler_section_get(RZ_NONNULL Assembler *as, RZ_NONNULL const char *name) {
	ut32 idx = assembler_section_find(as, name);
	if (idx != UT32_MAX) {
		return idx;
	}
	AsmSection *sec = RZ_NEW0(AsmSection);
	if (!sec) {
		return UT32_MAX;
	}
	rz_strbuf_init(&sec->pool);
	if (!(sec->name = rz_str_dup(name)) || !rz_pvector_push(&as->sections, sec)) {
		assembler_section_free(sec);
		return UT32_MAX;
	}
	return rz_pvector_len(&as->sections) - 1;
}

/**
 * \brief Allocates the assembler and saves the RzAsm state.
 */
static RZ_OWN Assembler *assembler_new(RZ_NONNULL RzAsm *a) {
	Assembler *as = RZ_NEW0(Assembler);
	if (!as) {
		return NULL;
	}
	as->a = a;
	as->pc = a->pc;
	as->parse_arch = assembler_arch_find(a->cur ? a->cur->arch : NULL);
	rz_vector_init(&as->stmts, sizeof(AsmStmt), assembler_stmt_fini, NULL);
	rz_pvector_init(&as->sections, assembler_section_free);
	rz_pvector_init(&as->files, free);
	rz_vector_init(&as->conds, sizeof(AsmCond), NULL, NULL);
	if (!(as->parse_symbols = ht_sp_new(HT_STR_DUP, NULL, free)) ||
		!(as->macros = ht_sp_new(HT_STR_DUP, NULL, assembler_macro_free)) ||
		!assembler_state_save(a, &as->initial) ||
		!(as->symbols = ht_sp_new(HT_STR_DUP, NULL, free)) ||
		assembler_section_get(as, ".text") != 0) {
		assembler_free(as);
		return NULL;
	}
	return as;
}

/**
 * \brief Replaces the symbols in \p text with their values.
 *
 * A symbol that was not defined yet takes the value of the previous pass,
 * or the address of the statement during the first pass. A single `.` is
 * replaced with the address of the statement.
 *
 * \param as         The assembler
 * \param st         The statement being assembled
 * \param text       The text to process
 * \param skip_first When true the first word is not replaced (instruction mnemonic)
 * \param lowercase  When true the result is converted to lowercase (outside quotes)
 * \param external   When true the names not defined in the source are looked up with the symbol lookup of the RzAsm
 * \param unknown    When not NULL, it is set to the first word which is not a symbol (to be freed)
 * \return The new string or NULL on failure.
 */
static RZ_OWN char *assembler_substitute(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *text, bool skip_first, bool lowercase, bool external, RZ_NULLABLE RZ_OUT char **unknown) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *p = text;
	bool first = skip_first;
	while (*p) {
		size_t n = 0;
		ut64 chr = 0;
		if ((n = assembler_char_constant(p, &chr))) {
			// 'c' is the value of the character
			rz_strbuf_appendf(&sb, "0x%" PFMT64x, chr);
		} else if (*p == '"' || (*p == '\'' && (p == text || !assembler_is_symbol_char(p[-1])))) {
			// copy quoted text as is (a ' after a name is a prime, i.e. af' on z80)
			const char quote = *p;
			n = 1;
			while (p[n] && p[n] != quote) {
				n += (p[n] == '\\' && p[n + 1]) ? 2 : 1;
			}
			n += p[n] ? 1 : 0;
			rz_strbuf_append_n(&sb, p, n);
		} else if (IS_DIGIT(*p)) {
			// numbers like 0x10 or 10h
			while (assembler_is_symbol_char(p[n])) {
				n++;
			}
			rz_strbuf_append_n(&sb, p, n);
		} else if (*p == '.' && !first && assembler_symbol_length(p) == 1) {
			// `.` is the address of the statement
			n = 1;
			if ((st64)st->address < 0) {
				rz_strbuf_appendf(&sb, "-0x%" PFMT64x, -st->address);
			} else {
				rz_strbuf_appendf(&sb, "0x%" PFMT64x, st->address);
			}
		} else if ((n = assembler_symbol_length(p))) {
			char *name = rz_str_ndup(p, n);
			AsmSymbol *sym = name && !first ? ht_sp_find(as->symbols, name, NULL) : NULL;
			ut64 value = 0;
			bool found = false;
			if (sym) {
				value = sym->defined || sym->known ? sym->value : st->address;
				found = true;
			} else if (name && !first && external && as->a->symbol_lookup) {
				found = as->a->symbol_lookup(as->a->symbol_lookup_user, name, &value);
			}
			free(name);
			first = false;
			if (found) {
				if ((st64)value < 0) {
					rz_strbuf_appendf(&sb, "-0x%" PFMT64x, -value);
				} else {
					rz_strbuf_appendf(&sb, "0x%" PFMT64x, value);
				}
			} else {
				if (unknown && !*unknown) {
					*unknown = rz_str_ndup(p, n);
				}
				rz_strbuf_append_n(&sb, p, n);
			}
		} else {
			n = 1;
			rz_strbuf_append_n(&sb, p, n);
		}
		p += n;
	}
	char *result = rz_strbuf_drain_nofree(&sb);
	if (result && lowercase) {
		char quote = 0;
		for (char *c = result; *c; ++c) {
			if (quote) {
				if (*c == '\\' && c[1]) {
					// escaped character
					c++;
				} else if (*c == quote) {
					quote = 0;
				}
			} else if (*c == '"' || (*c == '\'' && (c == result || !assembler_is_symbol_char(c[-1])))) {
				quote = *c;
			} else {
				*c = tolower((ut8)*c);
			}
		}
	}
	return result;
}

/**
 * \brief Evaluates an expression made only of numbers and operators.
 *
 * \param st    The statement (for the error messages)
 * \param expr  The original expression (for the error messages)
 * \param text  The expression to evaluate
 * \param quiet When true no error is logged
 * \param value The result (64 bit two's complement)
 */
static bool assembler_eval_numbers(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *expr, RZ_NONNULL const char *text, bool quiet, RZ_NONNULL RZ_OUT ut64 *value) {
	RzNumValue val;
	rz_num_value_init(&val);
	char *err = NULL;
	bool ok = rz_num_math_value(NULL, text, &val, &err);
	if (!ok) {
		if (!quiet) {
			assembler_error(st, "invalid expression '%s'%s%s", expr, err ? ": " : "", err ? err : "");
		}
	} else if (val.kind != RZ_NUM_KIND_UT64) {
		if (!quiet) {
			assembler_error(st, "expression '%s' is not a 64 bit integer", expr);
		}
		ok = false;
	} else {
		*value = rz_num_value_to_ut64(&val);
	}
	rz_num_value_fini(&val);
	free(err);
	return ok;
}

/**
 * \brief Evaluates an expression which can contain symbols.
 *
 * \param as    The assembler
 * \param st    The statement being assembled
 * \param expr  The expression
 * \param value The result (64 bit two's complement)
 * \return true on success, false on failure (an error is logged).
 */
static bool assembler_eval(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *expr, RZ_NONNULL RZ_OUT ut64 *value) {
	if (RZ_STR_ISEMPTY(expr)) {
		assembler_error(st, "missing expression");
		return false;
	}
	char *unknown = NULL;
	char *text = assembler_substitute(as, st, expr, false, false, true, &unknown);
	if (!text || unknown) {
		if (unknown) {
			// the evaluator would read an unknown name as 0
			assembler_error(st, "unknown symbol '%s' in '%s'", unknown, expr);
		}
		free(unknown);
		free(text);
		return false;
	}
	const bool ok = assembler_eval_numbers(st, expr, text, false, value);
	free(text);
	return ok;
}

/**
 * \brief Evaluates an expression while parsing: only the constants defined before can be used.
 *
 * This is how GNU as evaluates the conditions of .if: labels, `.` and the
 * symbols defined later are not constant.
 *
 * \param as    The assembler
 * \param st    The statement being parsed
 * \param expr  The expression
 * \param quiet When true no error is logged
 * \param value The result (64 bit two's complement)
 * \return false when the expression is not a constant.
 */
static bool assembler_parse_eval(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *expr, bool quiet, RZ_NONNULL RZ_OUT ut64 *value) {
	if (RZ_STR_ISEMPTY(expr)) {
		if (!quiet) {
			assembler_error(st, "missing expression");
		}
		return false;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	bool ok = true;
	for (const char *p = expr; ok && *p;) {
		size_t n = 0;
		ut64 chr = 0;
		if ((n = assembler_char_constant(p, &chr))) {
			rz_strbuf_appendf(&sb, "0x%" PFMT64x, chr);
		} else if (IS_DIGIT(*p)) {
			while (assembler_is_symbol_char(p[n])) {
				n++;
			}
			rz_strbuf_append_n(&sb, p, n);
		} else if ((n = assembler_symbol_length(p))) {
			char *name = rz_str_ndup(p, n);
			const AsmParseSymbol *sym = name ? ht_sp_find(as->parse_symbols, name, NULL) : NULL;
			ut64 external = 0;
			if (sym && sym->constant) {
				rz_strbuf_appendf(&sb, "0x%" PFMT64x, sym->value);
			} else if (!sym && name && as->a->symbol_lookup && as->a->symbol_lookup(as->a->symbol_lookup_user, name, &external)) {
				// the names defined outside of the source are constants
				rz_strbuf_appendf(&sb, "0x%" PFMT64x, external);
			} else {
				if (!quiet && n == 1 && *p == '.') {
					assembler_error(st, "'.' is not a constant in '%s'", expr);
				} else if (!quiet && sym) {
					assembler_error(st, "'%s' is not a constant in '%s'", name, expr);
				} else if (!quiet) {
					assembler_error(st, "unknown symbol '%s' in '%s'", name, expr);
				}
				ok = false;
			}
			free(name);
		} else {
			n = 1;
			rz_strbuf_append_n(&sb, p, n);
		}
		p += n;
	}
	ok = ok && assembler_eval_numbers(st, expr, rz_strbuf_get(&sb), quiet, value);
	rz_strbuf_fini(&sb);
	return ok;
}

/**
 * \brief Sets the bytes emitted by a statement (a copy is made).
 */
static bool assembler_emit(RZ_NONNULL AsmStmt *st, RZ_NULLABLE const ut8 *bytes, size_t size) {
	if (!size) {
		return true;
	}
	if (size > ASSEMBLER_MAX_SIZE || (st->size + size) > ASSEMBLER_MAX_SIZE) {
		assembler_error(st, "too many bytes");
		return false;
	}
	ut8 *tmp = realloc(st->bytes, st->size + size);
	if (!tmp) {
		assembler_error(st, "cannot allocate %" PFMTSZu " bytes", size);
		return false;
	}
	if (bytes) {
		memcpy(tmp + st->size, bytes, size);
	} else {
		memset(tmp + st->size, 0, size);
	}
	st->bytes = tmp;
	st->size += size;
	return true;
}

/**
 * \brief Returns the assemble() callback of the selected plugin.
 *
 * When the current plugin does not support assembling, another plugin of the
 * same architecture is used (as rz_asm_assemble_instruction() does).
 */
static Ase assembler_get_assemble(RZ_NONNULL const RzAsm *a) {
	if (!a->cur) {
		return NULL;
	}
	if (a->cur->assemble) {
		return a->cur->assemble;
	}
	if (a->syntax == RZ_ASM_SYNTAX_ATT) {
		return findAssembler(a, ".as");
	}
	Ase ase = findAssembler(a, ".ks");
	if (!ase) {
		ase = findAssembler(a, ".nz");
	}
	return ase ? ase : findAssembler(a, NULL);
}

/**
 * \brief Adds a value to the literal pool of the section and returns the address of its slot.
 *
 * Slots are 4 bytes (8 on 64 bits) and aligned to their size; identical values share the same slot.
 * During the first pass the position of the pool is not known yet, so a temporary
 * address right after the instruction is returned.
 */
static bool assembler_literal_slot(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, ut64 value, RZ_NONNULL RZ_OUT ut64 *address) {
	const RzAsm *a = as->a;
	const size_t size = a->bits >= 64 ? 8 : 4;
	if (size == 4 && value > UT32_MAX && ((st64)value >= 0 || (st64)value < ST32_MIN)) {
		assembler_error(st, "the literal 0x%" PFMT64x " does not fit in 32 bits", value);
		return false;
	}
	ut8 bytes[8];
	rz_write_ble(bytes, value, a->big_endian, size * 8);

	AsmSection *sec = rz_pvector_at(&as->sections, st->section);
	size_t pool_size = rz_strbuf_length(&sec->pool);
	const ut8 *pool = (const ut8 *)rz_strbuf_get(&sec->pool);
	size_t slot = 0;
	while (slot + size <= pool_size && memcmp(pool + slot, bytes, size)) {
		slot += size;
	}
	if (slot + size > pool_size) {
		// pad the pool to the slot alignment
		static const ut8 zero[8] = { 0 };
		slot = (pool_size + size - 1) & ~(size - 1);
		if (!rz_strbuf_append_n(&sec->pool, (const char *)zero, slot - pool_size) ||
			!rz_strbuf_append_n(&sec->pool, (const char *)bytes, size)) {
			return false;
		}
	}
	sec->pool_align = RZ_MAX(sec->pool_align, size);
	if (sec->pool_known) {
		*address = as->pc + sec->base + sec->pool_offset + slot;
	} else {
		*address = ((st->address + 4 + size - 1) & ~(ut64)(size - 1)) + slot;
	}
	return true;
}

/**
 * \brief Replaces each `=expr` operand with the address of a literal pool slot holding expr.
 *
 * The result is the label form (i.e. `ldr r1, =msg` becomes `ldr r1, 0x1c`):
 * the plugin decides if it can encode a load from that address.
 *
 * \param as   The assembler
 * \param st   The statement being assembled
 * \param text Set to the rewritten instruction
 * \return false on failure (an error is logged).
 */
static bool assembler_literal(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL RZ_OUT char **text) {
	*text = NULL;
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *p = st->text;
	// skip the mnemonic
	while (*p && !IS_WHITECHAR(*p)) {
		p++;
	}
	rz_strbuf_append_n(&sb, st->text, p - st->text);
	bool operand_start = true;
	char quote = 0;
	int depth = 0;
	while (*p) {
		if (quote) {
			if (*p == '\\' && p[1]) {
				// copy the escaped character
				rz_strbuf_append_n(&sb, p++, 1);
			} else if (*p == quote) {
				quote = 0;
			}
		} else if (*p == '"' || (*p == '\'' && !assembler_is_symbol_char(p[-1]))) {
			quote = *p;
		} else if (*p == '(' || *p == '[' || *p == '{') {
			depth++;
		} else if ((*p == ')' || *p == ']' || *p == '}') && depth > 0) {
			depth--;
		} else if (*p == ',' && !depth) {
			operand_start = true;
			rz_strbuf_append_n(&sb, p++, 1);
			continue;
		} else if (operand_start && *p == '=' && !depth) {
			// the expression ends at the next operand
			const char *end = p + 1;
			while (*end && *end != ',') {
				end++;
			}
			char *expr = rz_str_ndup(p + 1, end - p - 1);
			ut64 value = 0, address = 0;
			bool ok = expr && assembler_eval(as, st, expr, &value) && assembler_literal_slot(as, st, value, &address);
			free(expr);
			if (!ok) {
				rz_strbuf_fini(&sb);
				return false;
			}
			rz_strbuf_appendf(&sb, "0x%" PFMT64x, address);
			p = end;
			operand_start = false;
			continue;
		}
		if (!IS_WHITECHAR(*p)) {
			operand_start = false;
		}
		rz_strbuf_append_n(&sb, p++, 1);
	}
	*text = rz_strbuf_drain_nofree(&sb);
	return *text != NULL;
}

/**
 * \brief Encodes an instruction through the plugin.
 *
 * During the layout passes errors are not reported and the instruction gets
 * size 0, because the symbols can still have a temporary value.
 *
 * The names which are not defined in the source are replaced with the values
 * of the symbol lookup only when the plugin cannot encode the instruction
 * as written, so a register is never replaced by a symbol with its name.
 *
 * \param as The assembler
 * \param st The instruction
 * \return false on failure.
 */
static bool assembler_instruction(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st) {
	RzAsm *a = as->a;
	Ase assemble = assembler_get_assemble(a);
	if (!assemble) {
		if (as->final) {
			assembler_error(st, "the architecture '%s' does not support assembling", a->cur ? a->cur->name : "none");
		}
		return !as->final;
	}
	char *literal = NULL;
	if (!assembler_literal(as, st, &literal)) {
		return false;
	}
	char *text = assembler_substitute(as, st, literal, true, true, false, NULL);
	if (!text) {
		free(literal);
		return false;
	}
	RzAsmOp op;
	rz_asm_op_init(&op);
	rz_asm_set_pc(a, st->address);
	char *error = NULL;
	RzAsmAssembleStatus status = assemble(a, &op, text, as->final ? &error : NULL);
	if (status != RZ_ASM_ASSEMBLE_OK && a->symbol_lookup) {
		// retry with the values of the names defined outside of the source
		char *external = assembler_substitute(as, st, literal, true, true, true, NULL);
		if (external && strcmp(external, text)) {
			free(error);
			error = NULL;
			rz_asm_op_fini(&op);
			rz_asm_op_init(&op);
			status = assemble(a, &op, external, as->final ? &error : NULL);
			free(text);
			text = external;
		} else {
			free(external);
		}
	}
	free(literal);

	bool ok = true;
	if (status == RZ_ASM_ASSEMBLE_OK && (op.size < 1 || rz_strbuf_length(&op.buf) < op.size)) {
		status = rz_asm_assemble_error(&error, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "the plugin returned an invalid size (%d)", op.size);
	}
	if (status == RZ_ASM_ASSEMBLE_OK) {
		ok = assembler_emit(st, (const ut8 *)rz_strbuf_get(&op.buf), op.size);
	} else if (as->final) {
		assembler_error(st, "cannot assemble '%s': %s", st->text, error ? error : rz_asm_assemble_status_str(status));
		ok = false;
	}
	free(error);
	rz_asm_op_fini(&op);
	free(text);
	return ok;
}

/**
 * \brief Updates the value of a symbol and tracks if it changed since the last pass.
 */
static void assembler_symbol_set(RZ_NONNULL Assembler *as, RZ_NONNULL const char *name, ut64 value) {
	AsmSymbol *sym = ht_sp_find(as->symbols, name, NULL);
	if (!sym) {
		rz_warn_if_reached();
		return;
	}
	if (!sym->known || sym->value != value) {
		as->changed = true;
	}
	sym->value = value;
	sym->known = true;
	sym->defined = true;
}

/**
 * \brief Resets the per pass state of a symbol.
 */
static bool assembler_symbol_reset(RZ_UNUSED void *user, RZ_UNUSED const char *name, const void *value) {
	AsmSymbol *sym = (AsmSymbol *)value;
	sym->defined = false;
	return true;
}

static bool assembler_include(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
static bool assembler_parse(RZ_NONNULL Assembler *as, RZ_NONNULL const char *source);

#include "directives.c"
#include "arch_arm.c"
#include "arch_sh.c"
#include "arch_x86.c"

/**
 * \brief Architectures with a specific behavior.
 *
 * The ones defined here differ from the generic behavior only for .align,
 * which takes the alignment in bytes as in GNU as.
 */
static const AssemblerArch assembler_arch_arc = { .arch = "arc", .align_in_bytes = true };
static const AssemblerArch assembler_arch_hppa = { .arch = "hppa", .align_in_bytes = true };
static const AssemblerArch assembler_arch_m68k = { .arch = "m68k", .align_in_bytes = true };
static const AssemblerArch assembler_arch_or1k = { .arch = "or1k", .align_in_bytes = true };
static const AssemblerArch assembler_arch_sysz = { .arch = "sysz", .align_in_bytes = true }; // s390
static const AssemblerArch assembler_arch_sparc = { .arch = "sparc", .align_in_bytes = true };
static const AssemblerArch assembler_arch_xtensa = { .arch = "xtensa", .align_in_bytes = true };

static const AssemblerArch *assembler_archs[] = {
	&assembler_arch_arc,
	&assembler_arch_arm,
	&assembler_arch_hppa,
	&assembler_arch_m68k,
	&assembler_arch_or1k,
	&assembler_arch_sh,
	&assembler_arch_sparc,
	&assembler_arch_sysz,
	&assembler_arch_x86,
	&assembler_arch_xtensa,
};

/**
 * \brief Finds the specific behavior of an architecture.
 *
 * \param arch The architecture name (RzAsmPlugin.arch)
 * \return The descriptor or NULL when the architecture uses only the generic behavior.
 */
static const AssemblerArch *assembler_arch_find(RZ_NULLABLE const char *arch) {
	for (size_t i = 0; arch && i < RZ_ARRAY_SIZE(assembler_archs); ++i) {
		if (!strcmp(assembler_archs[i]->arch, arch)) {
			return assembler_archs[i];
		}
	}
	return NULL;
}

/**
 * \brief Finds a directive by name (case insensitive) in a table.
 */
static const AssemblerDir *assembler_directive_find_in(RZ_NULLABLE const AssemblerDir *dirs, size_t n_dirs, RZ_NONNULL const char *name, size_t size) {
	for (size_t i = 0; dirs && i < n_dirs; ++i) {
		const AssemblerDir *dir = &dirs[i];
		if (strlen(dir->name) == size && !rz_str_ncasecmp(dir->name, name, size)) {
			return dir;
		}
	}
	return NULL;
}

/**
 * \brief Finds a directive among the generic ones and the ones of the architecture being parsed.
 */
static const AssemblerDir *assembler_directive_find(RZ_NONNULL const Assembler *as, RZ_NONNULL const char *name, size_t size) {
	const AssemblerDir *dir = assembler_directive_find_in(assembler_generic_directives, RZ_ARRAY_SIZE(assembler_generic_directives), name, size);
	if (!dir && as->parse_arch) {
		dir = assembler_directive_find_in(as->parse_arch->directives, as->parse_arch->n_directives, name, size);
	}
	return dir;
}

/**
 * \brief Splits a .equ/.set argument into name and expression.
 *
 * Accepted forms are `name, expr`, `name = expr` and `name expr`.
 */
static bool assembler_parse_constant(RZ_NONNULL AsmStmt *st) {
	const char *args = st->text;
	size_t n = assembler_symbol_length(args);
	if (!n) {
		assembler_error(st, "%s: missing or invalid symbol name", st->dir->name);
		return false;
	}
	const char *p = rz_str_trim_head_ro(args + n);
	if (*p == ',' || *p == '=') {
		p = rz_str_trim_head_ro(p + 1);
	} else if (p == args + n) {
		assembler_error(st, "%s: invalid symbol name '%s'", st->dir->name, args);
		return false;
	}
	if (!*p) {
		assembler_error(st, "%s: missing value for '%.*s'", st->dir->name, (int)n, args);
		return false;
	}
	st->symbol = rz_str_ndup(args, n);
	st->expr = rz_str_dup(p);
	return st->symbol && st->expr;
}

/**
 * \brief Records a label or a constant defined by the statement being parsed (for .if and .ifdef).
 *
 * A constant is known while parsing when its expression uses only the
 * constants defined before it.
 */
static bool assembler_parse_symbol(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	const char *name = st->type == ASM_STMT_LABEL ? st->text : st->symbol;
	AsmParseSymbol *sym = RZ_NEW0(AsmParseSymbol);
	if (!sym) {
		return false;
	}
	if (st->type != ASM_STMT_LABEL) {
		sym->constant = assembler_parse_eval(as, st, st->expr, true, &sym->value);
	}
	if (!ht_sp_update(as->parse_symbols, name, sym)) {
		free(sym);
		return false;
	}
	return true;
}

/**
 * \brief Parses the file named by `.include "path"` in place of the statement.
 *
 * A relative path is searched in the directory of the file containing the
 * `.include` (when it is an included file) and then in the current directory.
 * The statements of the included file report its path in the error messages.
 *
 * \param as The assembler
 * \param st The .include statement
 * \return false when the file cannot be read or parsed.
 */
static bool assembler_include(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
	const char *args = st->text;
	const size_t len = strlen(args);
	if (len < 3 || args[0] != '"' || args[len - 1] != '"' || memchr(args + 1, '"', len - 2)) {
		assembler_error(st, "%s: expected a quoted file name but got '%s'", st->dir->name, args);
		return false;
	} else if (as->include_depth >= ASSEMBLER_MAX_INCLUDE_DEPTH) {
		assembler_error(st, "%s: too many nested includes (max %d)", st->dir->name, ASSEMBLER_MAX_INCLUDE_DEPTH);
		return false;
	}
	char *name = rz_str_ndup(args + 1, len - 2);
	if (!name) {
		return false;
	}
	char *path = NULL;
	if (as->file && !rz_file_is_abspath(name)) {
		char *dir = rz_file_dirname(as->file);
		path = dir ? rz_file_path_join(dir, name) : NULL;
		free(dir);
		if (path && !rz_file_exists(path)) {
			RZ_FREE(path);
		}
	}
	if (!path) {
		path = name;
		name = NULL;
	}
	free(name);
	if (!rz_pvector_push(&as->files, path)) {
		free(path);
		return false;
	}
	char *source = rz_file_is_directory(path) ? NULL : rz_file_slurp(path, NULL);
	if (!source) {
		assembler_error(st, "%s: cannot read '%s'", st->dir->name, path);
		return false;
	}
	const char *parent = as->file;
	as->file = path;
	as->include_depth++;
	const bool ok = assembler_parse(as, source);
	as->include_depth--;
	as->file = parent;
	free(source);
	return ok;
}

/**
 * \brief Appends a statement to the list.
 *
 * \param as    The assembler
 * \param type  The statement type
 * \param line  The source line number
 * \param text  The statement text (label name, directive name + arguments or instruction)
 * \param size  The length of text
 */
static bool assembler_add_stmt(RZ_NONNULL Assembler *as, AsmStmtType type, ut32 line, RZ_NONNULL const char *text, size_t size) {
	AsmStmt st = { 0 };
	st.type = type;
	st.line = line;
	st.file = as->file;
	const bool active = assembler_cond_active(as);
	size_t name = 0;
	AsmMacro *macro = active && type != ASM_STMT_LABEL ? assembler_macro_find(as, text, size, &name) : NULL;
	if (macro) {
		// a macro has precedence over the instructions and the directives
		if (!(st.text = rz_str_ndup(text + name, size - name))) {
			return false;
		}
		rz_str_trim(st.text);
		const bool ok = assembler_macro_expand(as, &st, macro);
		assembler_stmt_fini(&st, NULL);
		return ok;
	}
	if (type == ASM_STMT_DIRECTIVE) {
		size_t n = 1;
		while (n < size && assembler_is_symbol_char(text[n])) {
			n++;
		}
		st.dir = assembler_directive_find(as, text, n);
		if (!active && (!st.dir || !st.dir->conditional)) {
			// within a false conditional block only the conditional directives are parsed
			return true;
		} else if (!st.dir) {
			assembler_error(&st, "unknown directive '%.*s'%s%s", (int)n, text,
				as->parse_arch ? " for " : "", as->parse_arch ? as->parse_arch->arch : "");
			return false;
		}
		if (n < size && !IS_WHITECHAR(text[n])) {
			assembler_error(&st, "invalid directive '%.*s'", (int)size, text);
			return false;
		}
		text += n;
		size -= n;
	} else if (!active) {
		return true;
	}
	if (!(st.text = rz_str_ndup(text, size))) {
		return false;
	}
	rz_str_trim(st.text);
	if (st.dir && st.dir->parse) {
		// handled while parsing (i.e. .include, .if): it is not a statement
		const bool ok = st.dir->parse(as, &st);
		assembler_stmt_fini(&st, NULL);
		return ok;
	}
	if (st.dir && st.dir->defines_symbol && !assembler_parse_constant(&st)) {
		assembler_stmt_fini(&st, NULL);
		return false;
	}
	if ((type == ASM_STMT_LABEL || (st.dir && st.dir->defines_symbol)) && !assembler_parse_symbol(as, &st)) {
		assembler_stmt_fini(&st, NULL);
		return false;
	}
	if (st.dir && st.dir->handler == assembler_dir_arch) {
		// the comments and the directives depend on the architecture
		const RzAsmPlugin *plugin = rz_asm_plugin_find(as->a, st.text);
		if (plugin) {
			as->parse_arch = assembler_arch_find(plugin->arch);
		}
	}
	if (!rz_vector_push(&as->stmts, &st)) {
		assembler_stmt_fini(&st, NULL);
		return false;
	}
	return true;
}

/**
 * \brief Splits a statement into its labels and the following directive or instruction.
 */
static bool assembler_parse_stmt(RZ_NONNULL Assembler *as, ut32 line, RZ_NONNULL const char *s, size_t size) {
	for (;;) {
		while (size > 0 && IS_WHITECHAR(*s)) {
			s++;
			size--;
		}
		while (size > 0 && IS_WHITECHAR(s[size - 1])) {
			size--;
		}
		if (!size) {
			return true;
		}
		size_t n = assembler_symbol_length(s);
		if (!n || n >= size || s[n] != ':' || (n + 1 < size && !IS_WHITECHAR(s[n + 1]))) {
			break;
		}
		// `name:` followed by whitespace or by the end of the statement
		if (!assembler_add_stmt(as, ASM_STMT_LABEL, line, s, n)) {
			return false;
		}
		s += n + 1;
		size -= n + 1;
	}
	size_t n = assembler_symbol_length(s);
	const char *eq = s + n;
	while (n && eq < s + size && IS_WHITECHAR(*eq)) {
		eq++;
	}
	if (n && eq < s + size && *eq == '=' && (eq + 1 == s + size || eq[1] != '=')) {
		// `name = expr` is the same as `.set name, expr`
		char *set = rz_str_newf(".set %.*s", (int)size, s);
		bool ok = set && assembler_add_stmt(as, ASM_STMT_DIRECTIVE, line, set, strlen(set));
		free(set);
		return ok;
	}
	AsmStmtType type = *s == '.' ? ASM_STMT_DIRECTIVE : ASM_STMT_INSTRUCTION;
	return assembler_add_stmt(as, type, line, s, size);
}

/**
 * \brief Parses the statement accumulated in \p stmt and empties it.
 */
static bool assembler_flush_stmt(RZ_NONNULL Assembler *as, RZ_NONNULL RzStrBuf *stmt, ut32 line) {
	bool ok = true;
	if (as->macro_def) {
		// the body of a macro is recorded as text
		ok = assembler_macro_record(as, rz_strbuf_get(stmt), rz_strbuf_length(stmt));
	} else if (!as->macro_exit) {
		ok = assembler_parse_stmt(as, as->line_override ? as->line_override : line, rz_strbuf_get(stmt), rz_strbuf_length(stmt));
	}
	rz_strbuf_set(stmt, "");
	return ok;
}

/**
 * \brief Step 1: splits the source in statements.
 *
 * Statements end with a newline or `;` (i.e. `nop; nop`), as in GNU as.
 *
 * Comments on every architecture:
 * - `//` until the end of the line;
 * - `/\* ... *\/` which can span multiple lines and acts as a space;
 * - `#` until the end of the line, when it is the first character of a
 *   statement or when it is between whitespaces (so `#imm` operands are preserved).
 * Some architectures have more comment characters (AssemblerArch.comments,
 * i.e. `@` on arm and `!` on sh) for the architecture selected before the line.
 * Comment characters within quotes are not considered; a `'` right after a
 * name is not a quote but part of it (i.e. the `af'` register on z80).
 *
 * \param as     The assembler
 * \param source The source code
 */
static bool assembler_parse(RZ_NONNULL Assembler *as, RZ_NONNULL const char *source) {
	const size_t n_conds = rz_vector_len(&as->conds);
	const size_t cond_base = as->cond_base;
	as->cond_base = n_conds;
	const bool defining = as->macro_def != NULL;
	RzStrBuf stmt;
	rz_strbuf_init(&stmt);
	ut32 line = 1, stmt_line = 1, block_line = 0;
	char quote = 0;
	bool comment = false, block = false, has_text = false, ok = true;
	for (const char *p = source; ok; ++p) {
		const char c = *p;
		if (block) {
			if (!c) {
				assembler_log_error(as->file, block_line, "unterminated /* comment");
				ok = false;
			} else if (c == '\n') {
				line++;
			} else if (c == '*' && p[1] == '/') {
				block = false;
				p++;
			}
			continue;
		}
		if (!c || c == '\n') {
			if (quote) {
				assembler_log_error(as->file, line, "missing closing %c", quote);
				ok = false;
				break;
			}
			ok = assembler_flush_stmt(as, &stmt, stmt_line);
			has_text = false;
			comment = false;
			if (!c) {
				break;
			}
			line++;
			continue;
		} else if (comment) {
			continue;
		} else if (quote) {
			rz_strbuf_append_n(&stmt, p, 1);
			if (c == '\\' && p[1] && p[1] != '\n') {
				rz_strbuf_append_n(&stmt, ++p, 1);
			} else if (c == quote) {
				quote = 0;
			}
			continue;
		} else if (c == '/' && p[1] == '*') {
			block = true;
			block_line = line;
			rz_strbuf_append_n(&stmt, " ", 1);
			p++;
			continue;
		}

		if (c == ';') {
			ok = assembler_flush_stmt(as, &stmt, stmt_line);
			has_text = false;
			continue;
		} else if (c == '/' && p[1] == '/') {
			comment = true;
		} else if (c == '#') {
			const size_t len = rz_strbuf_length(&stmt);
			const char prev = len ? rz_strbuf_get(&stmt)[len - 1] : ' ';
			comment = !has_text || (IS_WHITECHAR(prev) && (!p[1] || IS_WHITECHAR(p[1])));
		} else if (as->parse_arch && as->parse_arch->comments) {
			comment = strchr(as->parse_arch->comments, c) != NULL;
		}
		if (comment) {
			continue;
		}
		if (!has_text && !IS_WHITECHAR(c)) {
			has_text = true;
			stmt_line = line;
		}
		if (c == '"' || (c == '\'' && (p == source || !assembler_is_symbol_char(p[-1])))) {
			// a ' after a name is a prime (i.e. af' on z80), not a quote
			quote = c;
		}
		rz_strbuf_append_n(&stmt, p, 1);
	}
	rz_strbuf_fini(&stmt);
	if (ok && as->macro_def && !defining) {
		// every macro definition ends in the file where it starts
		if (as->macro_def->kind == ASM_MACRO_DEFINITION) {
			assembler_log_error(as->macro_def->file, as->macro_def->line, "missing .endm for .macro %s", as->macro_def->name);
		} else {
			assembler_log_error(as->macro_def->file, as->macro_def->line, "missing .endr for %s", as->macro_def->name);
		}
		ok = false;
	}
	if (!defining && as->macro_def) {
		assembler_macro_free(as->macro_def);
		as->macro_def = NULL;
	}
	if (ok && !as->macro_exit && rz_vector_len(&as->conds) > n_conds) {
		// every conditional block ends in the file where it starts
		const AsmCond *cond = rz_vector_tail(&as->conds);
		assembler_log_error(cond->file, cond->line, "missing .endif for %s", cond->dir);
		ok = false;
	}
	while (rz_vector_len(&as->conds) > n_conds) {
		rz_vector_pop(&as->conds, NULL);
	}
	as->cond_base = cond_base;
	return ok;
}

/**
 * \brief Step 2: registers all the labels and constants.
 */
static bool assembler_collect(RZ_NONNULL Assembler *as) {
	AsmStmt *st;
	rz_vector_foreach (&as->stmts, st) {
		const char *name = NULL;
		AsmSymbolType type;
		if (st->type == ASM_STMT_LABEL) {
			name = st->text;
			type = ASM_SYM_LABEL;
		} else if (st->dir && st->dir->defines_symbol) {
			name = st->symbol;
			type = ASM_SYM_CONSTANT;
		} else {
			continue;
		}
		AsmSymbol *prev = ht_sp_find(as->symbols, name, NULL);
		if (prev) {
			assembler_error(st, "symbol '%s' is already defined at line %u", name, prev->line);
			return false;
		}
		AsmSymbol *sym = RZ_NEW0(AsmSymbol);
		if (!sym) {
			return false;
		}
		sym->type = type;
		sym->line = st->line;
		if (!ht_sp_insert(as->symbols, name, sym)) {
			free(sym);
			return false;
		}
	}
	return true;
}

/**
 * \brief Runs a single pass over all the statements (steps 3 and 4).
 */
static bool assembler_pass(RZ_NONNULL Assembler *as, bool final) {
	as->final = final;
	as->changed = false;
	as->section = 0;
	assembler_state_restore(as->a, &as->initial);
	ht_sp_foreach(as->symbols, assembler_symbol_reset, NULL);
	void **it;
	rz_pvector_foreach (&as->sections, it) {
		AsmSection *sec = (AsmSection *)*it;
		sec->cursor = 0;
		rz_strbuf_fini(&sec->pool);
		rz_strbuf_init(&sec->pool);
		sec->pool_align = 1;
	}

	AsmStmt *st;
	rz_vector_foreach (&as->stmts, st) {
		AsmSection *sec = rz_pvector_at(&as->sections, as->section);
		RZ_FREE(st->bytes);
		st->size = 0;
		st->section = as->section;
		st->address = as->pc + sec->base + sec->cursor;

		bool ok = true;
		switch (st->type) {
		case ASM_STMT_LABEL:
			assembler_symbol_set(as, st->text, st->address);
			break;
		case ASM_STMT_DIRECTIVE:
			ok = st->dir->handler(as, st, st->text);
			break;
		case ASM_STMT_INSTRUCTION:
			ok = assembler_instruction(as, st);
			break;
		default:
			rz_warn_if_reached();
			return false;
		}
		if (!ok) {
			return false;
		}
		// the section could be a different one after .section
		sec = rz_pvector_at(&as->sections, st->section);
		if (UT64_ADD_OVFCHK(sec->cursor, st->size) || sec->cursor + st->size > ASSEMBLER_MAX_SIZE) {
			assembler_error(st, "the output is too big");
			return false;
		}
		sec->cursor += st->size;
	}

	// place the sections one after the other, each followed by its literal pool (aligned to its biggest slot)
	ut64 base = 0;
	rz_pvector_foreach (&as->sections, it) {
		AsmSection *sec = (AsmSection *)*it;
		ut64 pool_offset = sec->cursor;
		const size_t pool_size = rz_strbuf_length(&sec->pool);
		if (pool_size) {
			const ut64 end = as->pc + base + sec->cursor;
			const ut64 align = RZ_MAX(sec->pool_align, 1);
			pool_offset += ((end + align - 1) & ~(align - 1)) - end;
		}
		const size_t size = pool_offset + pool_size;
		if (sec->base != base || sec->size != size || sec->pool_offset != pool_offset || !sec->pool_known) {
			as->changed = true;
		}
		sec->base = base;
		sec->size = size;
		sec->pool_offset = pool_offset;
		sec->pool_known = true;
		base += sec->size;
		if (base > ASSEMBLER_MAX_SIZE) {
			RZ_LOG_ERROR("assembler: the output is too big\n");
			return false;
		}
	}
	// the addresses wrap around during the layout passes, but the final output must fit the address space
	if (final && base && as->pc > UT64_MAX - (base - 1)) {
		RZ_LOG_ERROR("assembler: the output (0x%" PFMT64x " bytes at 0x%" PFMT64x ") does not fit the address space\n", base, as->pc);
		return false;
	}
	return true;
}

/**
 * \brief Step 3 and 4: repeats the layout until it converges, then encodes.
 */
static bool assembler_layout_and_encode(RZ_NONNULL Assembler *as) {
	for (ut32 pass = 0;; ++pass) {
		if (pass >= ASSEMBLER_MAX_PASSES) {
			RZ_LOG_ERROR("assembler: cannot resolve the symbols after %u passes\n", pass);
			return false;
		}
		if (!assembler_pass(as, false)) {
			return false;
		}
		if (!as->changed) {
			break;
		}
	}
	if (!assembler_pass(as, true)) {
		return false;
	}
	if (as->changed) {
		RZ_LOG_ERROR("assembler: the symbols changed during the final pass\n");
		return false;
	}
	return true;
}

/**
 * \brief Frees the output of rz_asm_assemble_source().
 *
 * \param output The output to free
 */
RZ_API void rz_assembler_output_free(RZ_NULLABLE RZ_OWN RzAssemblerOutput *output) {
	if (!output) {
		return;
	}
	free(output->bytes);
	free(output->assembly);
	free(output);
}

/**
 * \brief Step 5: concatenates the sections into the output.
 */
static RZ_OWN RzAssemblerOutput *assembler_link(RZ_NONNULL Assembler *as, RZ_NONNULL const char *assembly) {
	size_t total = 0;
	void **it;
	rz_pvector_foreach (&as->sections, it) {
		const size_t size = ((AsmSection *)*it)->size;
		if (SZT_ADD_OVFCHK(total, size) || total + size == SIZE_MAX) {
			RZ_LOG_ERROR("assembler: the output is too big\n");
			return NULL;
		}
		total += size;
	}
	RzAssemblerOutput *output = RZ_NEW0(RzAssemblerOutput);
	if (!output) {
		return NULL;
	}
	// one more byte, so that bytes is never NULL
	output->bytes = calloc(1, total + 1);
	output->assembly = rz_str_dup(assembly);
	if (!output->bytes || !output->assembly) {
		rz_assembler_output_free(output);
		return NULL;
	}
	output->size = total;

	AsmStmt *st;
	rz_vector_foreach (&as->stmts, st) {
		if (!st->size) {
			continue;
		}
		ut64 offset = st->address - as->pc;
		if (offset + st->size > total) {
			rz_warn_if_reached();
			rz_assembler_output_free(output);
			return NULL;
		}
		memcpy(output->bytes + offset, st->bytes, st->size);
	}
	rz_pvector_foreach (&as->sections, it) {
		AsmSection *sec = (AsmSection *)*it;
		const size_t pool_size = rz_strbuf_length(&sec->pool);
		if (pool_size) {
			memcpy(output->bytes + sec->base + sec->pool_offset, rz_strbuf_get(&sec->pool), pool_size);
		}
	}
	return output;
}

/**
 * \brief Assembles a multi-line source (instructions, labels and directives).
 *
 * The output starts at the current pc of \p a. The directives can change the
 * architecture, bits, cpu, endianness and syntax only while assembling: the
 * state of \p a is restored before returning.
 * Use rz_asm_assemble_instruction() to assemble a single instruction.
 *
 * \param a        The RzAsm to use
 * \param assembly The source code, as multi-line text
 * \return The assembled bytes or NULL on failure (the errors are logged).
 */
RZ_API RZ_OWN RzAssemblerOutput *rz_asm_assemble_source(RZ_NONNULL RzAsm *a, RZ_NONNULL const char *assembly) {
	rz_return_val_if_fail(a && assembly, NULL);
	RzAssemblerOutput *output = NULL;
	Assembler *as = assembler_new(a);
	if (!as) {
		return NULL;
	}
	if (assembler_parse(as, assembly) &&
		assembler_collect(as) &&
		assembler_layout_and_encode(as)) {
		output = assembler_link(as, assembly);
	}
	assembler_free(as);
	return output;
}

/**
 * \brief Prints the directives supported by rz_asm_assemble_source(), one per line.
 *
 * The architecture specific ones are followed by the architecture name.
 */
RZ_API void rz_asm_list_directives(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(assembler_generic_directives); ++i) {
		printf("%s\n", assembler_generic_directives[i].name);
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(assembler_archs); ++i) {
		const AssemblerArch *arch = assembler_archs[i];
		for (size_t j = 0; j < arch->n_directives; ++j) {
			printf("%s (%s)\n", arch->directives[j].name, arch->arch);
		}
	}
}
