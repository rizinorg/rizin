// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file assembler_private.h
 * Types and functions shared by the files of the multi-line assembler
 * (rz_asm_assemble_source()). See README.md in this directory.
 */

#ifndef ASSEMBLER_PRIVATE_H
#define ASSEMBLER_PRIVATE_H

#include <rz_types.h>
#include <rz_util.h>
#include <rz_asm.h>
#include "asm_private.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ASSEMBLER_MAX_SIZE ST32_MAX ///< maximum size of the output and of every statement

typedef enum {
	ASM_STMT_LABEL = 0, ///< `name:`
	ASM_STMT_DIRECTIVE, ///< `.directive args`
	ASM_STMT_INSTRUCTION, ///< anything else, encoded by the plugin
} AsmStmtType;

typedef struct assembler_t Assembler;
typedef struct assembler_stmt_t AsmStmt;

/**
 * \brief Directive handler, called at every pass: it can change the state of the assembler or emit data.
 *
 * \param as   The assembler
 * \param st   The directive statement; the emitted bytes are set with assembler_emit()
 * \param args The arguments of the directive (trimmed, can be empty)
 * \return false on failure (an error is logged).
 */
typedef bool (*AsmDirHandler)(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args);

/**
 * \brief Directive handler called while parsing (i.e. .include, .if): the statement is not kept.
 *
 * \param as The assembler
 * \param st The directive statement (AsmStmt.text holds the arguments)
 * \return false on failure (an error is logged).
 */
typedef bool (*AsmDirParse)(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);

/**
 * \brief Descriptor of a directive.
 *
 * Exactly one of handler and parse is set.
 */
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
 * \brief A statement of the source: a label, a directive or an instruction.
 */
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

/**
 * \brief State of the RzAsm that the directives can change, restored at the end.
 */
typedef struct assembler_state_t {
	char *arch; ///< plugin name
	char *cpu; ///< cpu name
	int bits; ///< bits
	bool big_endian; ///< endianness
	int syntax; ///< syntax
} AssemblerState;

typedef enum {
	ASM_MACRO_DEFINITION = 0, ///< .macro ... .endm
	ASM_MACRO_REPT, ///< .rept ... .endr
	ASM_MACRO_IRP, ///< .irp ... .endr
	ASM_MACRO_IRPC, ///< .irpc ... .endr
} AsmMacroKind;

/**
 * \brief A macro or a repeated block (.rept, .irp, .irpc), recorded as text.
 */
typedef struct assembler_macro_t {
	AsmMacroKind kind; ///< macro or repeated block
	char *name; ///< macro name (lowercase) or the directive of a repeated block
	RzPVector /*<AsmMacroParam *>*/ params; ///< parameters (the symbol of .irp and .irpc)
	RzPVector /*<char *>*/ values; ///< values of .irp (the characters of .irpc)
	ut64 count; ///< repetitions of .rept
	RzStrBuf body; ///< body, one statement per line
	const char *file; ///< file of the definition (NULL for the main source)
	ut32 line; ///< line of the definition
	ut32 nesting; ///< nested .macro (or .rept, .irp and .irpc) being recorded in the body
} AsmMacro;

/**
 * \brief State of the multi-line assembler.
 */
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

/**
 * \brief Logs an error located at \p line of \p file (NULL for the main source).
 */
#define assembler_log_error(file, line, fmt, ...) \
	RZ_LOG_ERROR("assembler: %s%sline %u: " fmt "\n", (file) ? (file) : "", (file) ? ": " : "", (line), ##__VA_ARGS__)

/**
 * \brief Logs a warning located at \p line of \p file (NULL for the main source).
 */
#define assembler_log_warn(file, line, fmt, ...) \
	RZ_LOG_WARN("assembler: %s%sline %u: " fmt "\n", (file) ? (file) : "", (file) ? ": " : "", (line), ##__VA_ARGS__)

/**
 * \brief Logs an error located at the statement \p st.
 */
#define assembler_error(st, fmt, ...) assembler_log_error((st)->file, (st)->line, fmt, ##__VA_ARGS__)

/**
 * \brief Logs a warning located at the statement \p st.
 */
#define assembler_warn(st, fmt, ...) assembler_log_warn((st)->file, (st)->line, fmt, ##__VA_ARGS__)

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

/* assembler.c */
RZ_IPI size_t assembler_symbol_length(RZ_NONNULL const char *s);
RZ_IPI bool assembler_eval(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *expr, RZ_NONNULL RZ_OUT ut64 *value);
RZ_IPI bool assembler_parse_eval(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *expr, bool quiet, RZ_NONNULL RZ_OUT ut64 *value);
RZ_IPI bool assembler_emit(RZ_NONNULL AsmStmt *st, RZ_NULLABLE const ut8 *bytes, size_t size);
RZ_IPI void assembler_symbol_set(RZ_NONNULL Assembler *as, RZ_NONNULL const char *name, ut64 value);
RZ_IPI ut32 assembler_section_get(RZ_NONNULL Assembler *as, RZ_NONNULL const char *name);
RZ_IPI const AssemblerArch *assembler_arch_find(RZ_NULLABLE const char *arch);
RZ_IPI bool assembler_parse(RZ_NONNULL Assembler *as, RZ_NONNULL const char *source);

/* directives.c */
RZ_IPI bool assembler_no_args(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args);
RZ_IPI bool assembler_decode_string(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *arg, RZ_NONNULL RZ_OUT RzStrBuf *out);
RZ_IPI bool assembler_dir_arch(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args);
RZ_IPI const AssemblerDir *assembler_directive_find(RZ_NONNULL const Assembler *as, RZ_NONNULL const char *name, size_t size);
RZ_IPI RZ_BORROW const AssemblerDir *assembler_generic_directives(RZ_NONNULL RZ_OUT size_t *count);

/* conditionals.c */
RZ_IPI bool assembler_cond_active(RZ_NONNULL Assembler *as);
RZ_IPI bool assembler_dir_if(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_elseif(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_else(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_endif(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_error(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_err(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_warning(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);

/* macros.c */
RZ_IPI void assembler_macro_free(RZ_NULLABLE RZ_OWN void *e);
RZ_IPI AsmMacro *assembler_macro_find(RZ_NONNULL Assembler *as, RZ_NONNULL const char *text, size_t size, RZ_NONNULL RZ_OUT size_t *name);
RZ_IPI bool assembler_macro_expand(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, RZ_NONNULL AsmMacro *macro);
RZ_IPI bool assembler_macro_record(RZ_NONNULL Assembler *as, RZ_NONNULL const char *text, size_t size);
RZ_IPI bool assembler_dir_macro(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_endm(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_exitm(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_purgem(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_rept(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_irp(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_irpc(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st);
RZ_IPI bool assembler_dir_endr(RZ_UNUSED Assembler *as, RZ_NONNULL const AsmStmt *st);

/* arch_*.c */
RZ_IPI extern const AssemblerArch assembler_arch_arm;
RZ_IPI extern const AssemblerArch assembler_arch_sh;
RZ_IPI extern const AssemblerArch assembler_arch_x86;

#ifdef __cplusplus
}
#endif

#endif // ASSEMBLER_PRIVATE_H
