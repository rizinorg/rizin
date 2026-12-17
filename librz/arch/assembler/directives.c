// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file directives.c
 * Generic directives, supported on every architecture, and the directive lookup.
 * The architecture specific ones are defined in the arch_*.c files, the
 * conditional ones in conditionals.c and the macros in macros.c.
 *
 * Each handler is called at every pass, in source order, so a directive
 * that changes the state (arch, bits, endianness, ...) affects only the
 * statements that follow it. The directives with a parse handler
 * (i.e. .include) are executed once, while parsing.
 */

#include "assembler_private.h"

#define ASSEMBLER_MAX_INCLUDE_DEPTH 16

/**
 * \brief Splits the arguments of a directive by comma.
 *
 * Commas within quotes or parentheses do not split.
 *
 * \param st   The directive (for the error messages)
 * \param args The arguments
 * \return A vector of trimmed strings or NULL on failure (an empty argument is an error).
 */
static RZ_OWN RzPVector /*<char *>*/ *assembler_split_args(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args) {
	RzPVector *vec = rz_pvector_new(free);
	if (!vec) {
		return NULL;
	}
	const char *start = args;
	char quote = 0;
	int depth = 0;
	for (const char *p = args;; ++p) {
		if (quote && *p) {
			if (*p == '\\' && p[1]) {
				p++;
			} else if (*p == quote) {
				quote = 0;
			}
			continue;
		} else if (*p == '"' || (*p == '\'' && (p == args || !assembler_is_symbol_char(p[-1])))) {
			// a ' after a name is a prime (i.e. af' on z80), not a quote
			quote = *p;
			continue;
		} else if (*p == '(') {
			depth++;
			continue;
		} else if (*p == ')') {
			depth--;
			continue;
		} else if (*p && (*p != ',' || depth > 0)) {
			continue;
		}
		char *arg = rz_str_ndup(start, p - start);
		if (!arg || !rz_pvector_push(vec, arg)) {
			free(arg);
			rz_pvector_free(vec);
			return NULL;
		}
		rz_str_trim(arg);
		if (!*arg) {
			assembler_error(st, "%s: empty argument", st->dir->name);
			rz_pvector_free(vec);
			return NULL;
		}
		if (!*p) {
			break;
		}
		start = p + 1;
	}
	return vec;
}

/**
 * \brief Checks that the directive has no arguments.
 *
 * \param st   The directive (for the error message)
 * \param args The arguments
 * \return false when \p args is not empty (an error is logged).
 */
RZ_IPI bool assembler_no_args(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args) {
	if (*args) {
		assembler_error(st, "%s: unexpected argument '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief Checks that the directive has an argument.
 *
 * \param st   The directive (for the error message)
 * \param args The arguments
 * \param what What is missing (for the error message)
 * \return false when \p args is empty (an error is logged).
 */
static bool assembler_need_args(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args, RZ_NONNULL const char *what) {
	if (!*args) {
		assembler_error(st, "%s: missing %s", st->dir->name, what);
		return false;
	}
	return true;
}

/**
 * \brief Sets the endianness, failing when the architecture does not support it.
 *
 * \param as         The assembler
 * \param st         The directive (for the error message)
 * \param big_endian true for big endian
 * \return false when the endianness is not supported (an error is logged).
 */
static bool assembler_set_endian(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st, bool big_endian) {
	// rz_asm_set_big_endian() returns the resulting endianness, not a status
	rz_asm_set_big_endian(as->a, big_endian);
	if (!as->a->big_endian != !big_endian) {
		assembler_error(st, "%s: the architecture does not support %s endian", st->dir->name, big_endian ? "big" : "little");
		return false;
	}
	return true;
}

/**
 * \brief `.equ name, expr` and `.set name, expr`: defines the constant \p name.
 *
 * `name = expr` is the same as `.set name, expr`. The expression can use
 * labels and constants defined later; its value is computed at every pass,
 * so the constant can change during the layout (and is final in the last pass).
 * The name and the expression are split while parsing (AsmStmt.symbol and AsmStmt.expr).
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_set(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_UNUSED const char *args) {
	ut64 value = 0;
	if (!assembler_eval(as, st, st->expr, &value)) {
		return false;
	}
	assembler_symbol_set(as, st->symbol, value);
	return true;
}

/**
 * \brief `.endian big|little|expr`: sets the endianness of the following statements.
 *
 * An expression different from 0 selects big endian. It affects the data
 * directives and the instructions; it fails when the architecture does not
 * support the requested endianness.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_endian(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "endianness")) {
		return false;
	}
	if (!rz_str_casecmp(args, "big")) {
		return assembler_set_endian(as, st, true);
	} else if (!rz_str_casecmp(args, "little")) {
		return assembler_set_endian(as, st, false);
	}
	ut64 value = 0;
	return assembler_eval(as, st, args, &value) && assembler_set_endian(as, st, value != 0);
}

/**
 * \brief `.big_endian`: sets big endian, like `.endian big`.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_big_endian(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_no_args(st, args) && assembler_set_endian(as, st, true);
}

/**
 * \brief `.lil_endian` and `.little_endian`: set little endian, like `.endian little`.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_little_endian(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_no_args(st, args) && assembler_set_endian(as, st, false);
}

/**
 * \brief Decodes a quoted string with C escape sequences.
 *
 * \param st  The statement (for the error messages)
 * \param arg The string, quoted with " or '
 * \param out The buffer the decoded bytes are appended to
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_decode_string(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *arg, RZ_NONNULL RZ_OUT RzStrBuf *out) {
	const size_t len = strlen(arg);
	if (len < 2 || (arg[0] != '"' && arg[0] != '\'') || arg[len - 1] != arg[0]) {
		assembler_error(st, "%s: expected a quoted string but got '%s'", st->dir->name, arg);
		return false;
	}
	RzStrBuf *sb = out;
	bool ok = true;
	for (size_t i = 1; ok && i < len - 1; ++i) {
		char c = arg[i];
		if (c != '\\') {
			rz_strbuf_append_n(sb, &c, 1);
			continue;
		}
		c = arg[++i];
		switch (c) {
		case 'a': c = '\a'; break;
		case 'b': c = '\b'; break;
		case 'e': c = 0x1b; break;
		case 'f': c = '\f'; break;
		case 'n': c = '\n'; break;
		case 'r': c = '\r'; break;
		case 't': c = '\t'; break;
		case 'v': c = '\v'; break;
		case '\\':
		case '\'':
		case '"':
			break;
		case 'x': {
			ut32 value = 0, n = 0;
			for (; n < 2 && IS_HEXCHAR(arg[i + 1]); ++n, ++i) {
				value = (value << 4) | rz_hex_digit_to_byte(arg[i + 1]);
			}
			if (!n) {
				assembler_error(st, "%s: invalid \\x escape sequence", st->dir->name);
				ok = false;
			}
			c = (char)value;
			break;
		}
		default:
			if (c >= '0' && c <= '7') {
				ut32 value = c - '0';
				for (ut32 n = 1; n < 3 && arg[i + 1] >= '0' && arg[i + 1] <= '7'; ++n, ++i) {
					value = (value << 3) | (arg[i + 1] - '0');
				}
				if (value > 0xff) {
					assembler_error(st, "%s: octal escape sequence out of range", st->dir->name);
					ok = false;
				}
				c = (char)value;
				break;
			}
			assembler_error(st, "%s: unknown escape sequence '\\%c'", st->dir->name, c);
			ok = false;
			break;
		}
		rz_strbuf_append_n(sb, &c, 1);
	}
	return ok;
}

/**
 * \brief Decodes a quoted string with C escape sequences and emits it.
 *
 * \param st   The directive
 * \param arg  The quoted string
 * \param zero When true a 0 byte is emitted after the string
 * \return false on failure (an error is logged).
 */
static bool assembler_emit_string(RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *arg, bool zero) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	bool ok = assembler_decode_string(st, arg, &sb);
	if (ok && zero) {
		rz_strbuf_append_n(&sb, "", 1);
	}
	ok = ok && assembler_emit(st, (const ut8 *)rz_strbuf_get(&sb), rz_strbuf_length(&sb));
	rz_strbuf_fini(&sb);
	return ok;
}

/**
 * \brief Emits a comma separated list of quoted strings.
 *
 * \param st   The directive
 * \param args The strings
 * \param zero When true each string is followed by a 0 byte
 * \return false on failure (an error is logged).
 */
static bool assembler_strings(RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args, bool zero) {
	if (!assembler_need_args(st, args, "string")) {
		return false;
	}
	RzPVector *vec = assembler_split_args(st, args);
	if (!vec) {
		return false;
	}
	bool ok = true;
	void **it;
	rz_pvector_foreach (vec, it) {
		if (!(ok = assembler_emit_string(st, (const char *)*it, zero))) {
			break;
		}
	}
	rz_pvector_free(vec);
	return ok;
}

/**
 * \brief `.asciz "str"[, ...]` and `.string "str"[, ...]`: emit zero terminated strings.
 *
 * The strings are quoted with `"` or `'` and can contain the C escape sequences
 * (see assembler_decode_string()).
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_asciz(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_strings(st, args, true);
}

/**
 * \brief `.ascii "str"[, ...]`: emits strings without terminator.
 *
 * The strings are quoted with `"` or `'` and can contain the C escape sequences
 * (see assembler_decode_string()).
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_ascii(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_strings(st, args, false);
}

/**
 * \brief Evaluates from \p min to \p max comma separated expressions.
 *
 * \param as     The assembler
 * \param st     The directive
 * \param args   The expressions
 * \param values Set to the values, it must hold \p max values
 * \param min    The minimum number of expressions
 * \param max    The maximum number of expressions
 * \return The number of values read, or -1 on failure (an error is logged).
 */
static int assembler_eval_args(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args, RZ_NONNULL RZ_OUT ut64 *values, int min, int max) {
	RzPVector *vec = *args ? assembler_split_args(st, args) : rz_pvector_new(free);
	if (!vec) {
		return -1;
	}
	int count = (int)rz_pvector_len(vec);
	if (count < min || count > max) {
		assembler_error(st, "%s: expected %d to %d arguments, got %d", st->dir->name, min, max, count);
		rz_pvector_free(vec);
		return -1;
	}
	for (int i = 0; i < count; ++i) {
		if (!assembler_eval(as, st, rz_pvector_at(vec, i), &values[i])) {
			rz_pvector_free(vec);
			return -1;
		}
	}
	rz_pvector_free(vec);
	return count;
}

/**
 * \brief `.align n[, fill]`: pads with the fill byte (default 0) until the address is aligned.
 *
 * As in GNU as, n is in bytes on the architectures with AssemblerArch.align_in_bytes
 * set (i.e. x86), otherwise the alignment is 2^n (i.e. `.align 2` aligns to 4 bytes).
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_align(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	ut64 values[2] = { 0, 0 };
	if (assembler_eval_args(as, st, args, values, 1, 2) < 0) {
		return false;
	}
	const AssemblerArch *arch = assembler_arch_find(as->a->cur ? as->a->cur->arch : NULL);
	if (!arch || !arch->align_in_bytes) {
		if (values[0] >= 31) {
			assembler_error(st, "%s: invalid alignment 2^%" PFMT64u, st->dir->name, values[0]);
			return false;
		}
		values[0] = 1ull << values[0];
	}
	if (!values[0] || values[0] > ASSEMBLER_MAX_SIZE) {
		assembler_error(st, "%s: invalid alignment %" PFMT64u, st->dir->name, values[0]);
		return false;
	}
	if (values[1] > 0xff) {
		assembler_error(st, "%s: the fill value 0x%" PFMT64x " is not a byte", st->dir->name, values[1]);
		return false;
	}
	const size_t pad = (values[0] - (st->address % values[0])) % values[0];
	if (!pad) {
		return true;
	} else if (!assembler_emit(st, NULL, pad)) {
		return false;
	}
	memset(st->bytes, (int)values[1], pad);
	return true;
}

/**
 * \brief `.arch name`: selects the plugin named \p name for the following statements.
 *
 * It also changes the comment characters and the architecture specific
 * directives accepted by the parser (see AssemblerArch) from the next line.
 * The initial plugin is restored at the end.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
RZ_IPI bool assembler_dir_arch(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "architecture name")) {
		return false;
	}
	if (!rz_asm_use(as->a, args)) {
		assembler_error(st, "%s: unknown architecture '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief `.bits n`: sets the bits of the architecture for the following statements.
 *
 * It fails when the plugin does not support \p n bits.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_bits(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	ut64 bits = 0;
	if (!assembler_need_args(st, args, "bits value") || !assembler_eval(as, st, args, &bits)) {
		return false;
	}
	if (bits < 1 || bits > 64 || !rz_asm_set_bits(as->a, (int)bits)) {
		assembler_error(st, "%s: the architecture does not support %" PFMT64u " bits", st->dir->name, bits);
		return false;
	}
	return true;
}

/**
 * \brief `.fill repeat[, size[, value]]`: emits \p repeat times \p value as a \p size bytes integer.
 *
 * \p size defaults to 1 and is at most 8, \p value defaults to 0 and is written
 * in the current endianness.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_fill(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	ut64 values[3] = { 0, 1, 0 };
	if (assembler_eval_args(as, st, args, values, 1, 3) < 0) {
		return false;
	}
	ut64 repeat = values[0], size = values[1], value = values[2];
	if (size > 8) {
		assembler_error(st, "%s: size %" PFMT64u " is bigger than 8", st->dir->name, size);
		return false;
	}
	if ((st64)repeat < 0 || UT64_MUL_OVFCHK(repeat, size) || repeat * size > ASSEMBLER_MAX_SIZE) {
		assembler_error(st, "%s: invalid repeat count %" PFMT64d, st->dir->name, repeat);
		return false;
	}
	if (!repeat || !size) {
		return true;
	} else if (!assembler_emit(st, NULL, repeat * size)) {
		return false;
	}
	ut8 tmp[8] = { 0 };
	if (size == 1 || size == 2 || size == 4 || size == 8) {
		rz_write_ble(tmp, value, as->a->big_endian, size * 8);
	} else {
		for (ut64 i = 0; i < size; ++i) {
			const ut64 shift = as->a->big_endian ? (size - 1 - i) * 8 : i * 8;
			tmp[i] = (ut8)(value >> shift);
		}
	}
	for (size_t i = 0; i < repeat; ++i) {
		memcpy(st->bytes + i * size, tmp, size);
	}
	return true;
}

/**
 * \brief `.kernel name`: accepted for compatibility, it does not change the output.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_kernel(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "kernel name");
}

/**
 * \brief `.cpu name`: selects the cpu of the plugin for the following statements.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_cpu(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "cpu name")) {
		return false;
	}
	rz_asm_set_cpu(as->a, args);
	return true;
}

/**
 * \brief `.os name`: accepted for compatibility, it does not change the output.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_os(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "os name");
}

/**
 * \brief `.hex bytes`: emits the bytes written as hexadecimal pairs.
 *
 * Whitespaces are ignored (i.e. `.hex 90 90` or `.hex 9090`); the number of
 * digits must be even.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_hex(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "hexadecimal value")) {
		return false;
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	ut8 byte = 0;
	bool high = true;
	for (const char *p = args; *p; ++p) {
		if (IS_WHITECHAR(*p)) {
			continue;
		} else if (!IS_HEXCHAR(*p)) {
			assembler_error(st, "%s: invalid hexadecimal character '%c'", st->dir->name, *p);
			rz_strbuf_fini(&sb);
			return false;
		}
		byte = (byte << 4) | rz_hex_digit_to_byte(*p);
		if (!high) {
			rz_strbuf_append_n(&sb, (const char *)&byte, 1);
			byte = 0;
		}
		high = !high;
	}
	if (!high) {
		assembler_error(st, "%s: odd number of hexadecimal digits", st->dir->name);
		rz_strbuf_fini(&sb);
		return false;
	}
	bool ok = assembler_emit(st, (const ut8 *)rz_strbuf_get(&sb), rz_strbuf_length(&sb));
	rz_strbuf_fini(&sb);
	return ok;
}

/**
 * \brief Emits a list of integers of \p size bytes in the current endianness.
 *
 * Each value must fit the size as signed or unsigned integer.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The comma separated expressions
 * \param size The size of every integer in bytes (1, 2, 4 or 8)
 * \return false on failure (an error is logged).
 */
static bool assembler_integers(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args, ut32 size) {
	if (!assembler_need_args(st, args, "numeric value")) {
		return false;
	}
	RzPVector *vec = assembler_split_args(st, args);
	if (!vec) {
		return false;
	}
	bool ok = true;
	void **it;
	rz_pvector_foreach (vec, it) {
		const char *arg = (const char *)*it;
		ut64 value = 0;
		if (!(ok = assembler_eval(as, st, arg, &value))) {
			break;
		}
		if (size < 8) {
			const ut64 umax = (1ull << (size * 8)) - 1;
			const st64 smin = -(st64)(1ull << (size * 8 - 1));
			const bool fits_unsigned = value <= umax;
			const bool fits_signed = (st64)value < 0 && (st64)value >= smin;
			if (!fits_unsigned && !fits_signed) {
				assembler_error(st, "%s: value '%s' does not fit in %u bytes", st->dir->name, arg, size);
				ok = false;
				break;
			}
		}
		ut8 tmp[8];
		rz_write_ble(tmp, value, as->a->big_endian, size * 8);
		if (!(ok = assembler_emit(st, tmp, size))) {
			break;
		}
	}
	rz_pvector_free(vec);
	return ok;
}

/**
 * \brief `.byte`, `.db` and `.int8 value[, ...]`: emit 8 bit integers.
 *
 * Each value is an expression which must fit in a byte, signed or unsigned.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_int8(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 1);
}

/**
 * \brief `.short` and `.int16 value[, ...]`: emit 16 bit integers in the current endianness.
 *
 * Each value is an expression which must fit in 16 bits, signed or unsigned.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_int16(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 2);
}

/**
 * \brief `.long` and `.int32 value[, ...]`: emit 32 bit integers in the current endianness.
 *
 * Each value is an expression which must fit in 32 bits, signed or unsigned.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_int32(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 4);
}

/**
 * \brief `.quad` and `.int64 value[, ...]`: emit 64 bit integers in the current endianness.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_int64(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 8);
}

/**
 * \brief `.size symbol, expr`: accepted for compatibility, it does not change the output.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_size(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "symbol and size");
}

/**
 * \brief `.section name[, flags]`: places the following statements in the section \p name.
 *
 * The section is created the first time it is named; the flags are ignored.
 * The sections are concatenated in the output: `.text` first, then the others
 * in order of appearance, each followed by its literal pool.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_section(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "section name")) {
		return false;
	}
	size_t n = assembler_symbol_length(args);
	if (!n || (args[n] && args[n] != ',' && !IS_WHITECHAR(args[n]))) {
		assembler_error(st, "%s: invalid section name '%s'", st->dir->name, args);
		return false;
	}
	char *name = rz_str_ndup(args, n);
	ut32 idx = name ? assembler_section_get(as, name) : UT32_MAX;
	free(name);
	if (idx == UT32_MAX) {
		return false;
	}
	as->section = idx;
	return true;
}

/**
 * \brief `.glob`, `.globl` and `.global symbol`: accepted for compatibility.
 *
 * The name is checked, but the output has no symbol table.
 *
 * \param as   The assembler
 * \param st   The directive
 * \param args The arguments of the directive
 * \return false on failure (an error is logged).
 */
static bool assembler_dir_glob(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "symbol name")) {
		return false;
	}
	if (assembler_symbol_length(args) != strlen(args)) {
		assembler_error(st, "%s: invalid symbol name '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief `.include "path"`: parses the named file in place of the directive.
 *
 * A relative path is searched in the directory of the file containing the
 * `.include` (when it is an included file) and then in the current directory.
 * The statements of the included file report its path in the error messages;
 * at most ASSEMBLER_MAX_INCLUDE_DEPTH includes can be nested.
 * Handled while parsing.
 *
 * \param as The assembler
 * \param st The directive (AsmStmt.text holds its arguments)
 * \return false when the file cannot be read or parsed (an error is logged).
 */
static bool assembler_dir_include(RZ_NONNULL Assembler *as, RZ_NONNULL const AsmStmt *st) {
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
 * \brief Directives supported on every architecture, sorted by name.
 *
 * Directives with a parse handler are handled while parsing and are not kept
 * as statements; the conditional ones are parsed also within a false block.
 * Several names can share the same handler (i.e. .byte, .db and .int8).
 */
static const AssemblerDir generic_directives[] = {
	{ ".align", assembler_dir_align, false }, ///< `.align n[, fill]`: pads until the address is aligned
	{ ".arch", assembler_dir_arch, false }, ///< `.arch name`: selects the architecture plugin
	{ ".ascii", assembler_dir_ascii, false }, ///< `.ascii "str"[, ...]`: emits strings without terminator
	{ ".asciz", assembler_dir_asciz, false }, ///< `.asciz "str"[, ...]`: emits zero terminated strings
	{ ".big_endian", assembler_dir_big_endian, false }, ///< `.big_endian`: sets big endian
	{ ".bits", assembler_dir_bits, false }, ///< `.bits n`: sets the bits
	{ ".byte", assembler_dir_int8, false }, ///< `.byte value[, ...]`: emits 8 bit integers
	{ ".cpu", assembler_dir_cpu, false }, ///< `.cpu name`: selects the cpu
	{ ".db", assembler_dir_int8, false }, ///< `.db value[, ...]`: emits 8 bit integers
	{ ".else", NULL, false, assembler_dir_else, true }, ///< `.else`: last branch of a conditional block
	{ ".elseif", NULL, false, assembler_dir_elseif, true }, ///< `.elseif expr`: alternative branch of a conditional block
	{ ".endif", NULL, false, assembler_dir_endif, true }, ///< `.endif`: closes a conditional block
	{ ".endm", NULL, false, assembler_dir_endm, false }, ///< `.endm`: ends a macro definition (an error outside of one)
	{ ".endr", NULL, false, assembler_dir_endr, false }, ///< `.endr`: ends a repeated block (an error outside of one)
	{ ".endian", assembler_dir_endian, false }, ///< `.endian big|little|expr`: sets the endianness
	{ ".equ", assembler_dir_set, true }, ///< `.equ name, expr`: defines a constant
	{ ".err", NULL, false, assembler_dir_err, false }, ///< `.err`: stops with an error
	{ ".error", NULL, false, assembler_dir_error, false }, ///< `.error ["message"]`: stops with an error
	{ ".exitm", NULL, false, assembler_dir_exitm, false }, ///< `.exitm`: stops the expansion of the current macro
	{ ".fill", assembler_dir_fill, false }, ///< `.fill repeat[, size[, value]]`: emits a repeated value
	{ ".glob", assembler_dir_glob, false }, ///< `.glob symbol`: accepted for compatibility
	{ ".global", assembler_dir_glob, false }, ///< `.global symbol`: accepted for compatibility
	{ ".globl", assembler_dir_glob, false }, ///< `.globl symbol`: accepted for compatibility
	{ ".hex", assembler_dir_hex, false }, ///< `.hex bytes`: emits bytes written in hexadecimal
	{ ".if", NULL, false, assembler_dir_if, true }, ///< `.if expr`: assembles the block when expr is not 0
	{ ".ifb", NULL, false, assembler_dir_if, true }, ///< `.ifb text`: assembles the block when text is blank
	{ ".ifc", NULL, false, assembler_dir_if, true }, ///< `.ifc s1, s2`: assembles the block when the strings are equal
	{ ".ifdef", NULL, false, assembler_dir_if, true }, ///< `.ifdef sym`: assembles the block when sym is defined before
	{ ".ifeq", NULL, false, assembler_dir_if, true }, ///< `.ifeq expr`: assembles the block when expr is 0
	{ ".ifeqs", NULL, false, assembler_dir_if, true }, ///< `.ifeqs "s1", "s2"`: assembles the block when the strings are equal
	{ ".ifge", NULL, false, assembler_dir_if, true }, ///< `.ifge expr`: assembles the block when expr >= 0
	{ ".ifgt", NULL, false, assembler_dir_if, true }, ///< `.ifgt expr`: assembles the block when expr > 0
	{ ".ifle", NULL, false, assembler_dir_if, true }, ///< `.ifle expr`: assembles the block when expr <= 0
	{ ".iflt", NULL, false, assembler_dir_if, true }, ///< `.iflt expr`: assembles the block when expr < 0
	{ ".ifnb", NULL, false, assembler_dir_if, true }, ///< `.ifnb text`: assembles the block when text is not blank
	{ ".ifnc", NULL, false, assembler_dir_if, true }, ///< `.ifnc s1, s2`: assembles the block when the strings differ
	{ ".ifndef", NULL, false, assembler_dir_if, true }, ///< `.ifndef sym`: assembles the block when sym is not defined before
	{ ".ifne", NULL, false, assembler_dir_if, true }, ///< `.ifne expr`: assembles the block when expr is not 0
	{ ".ifnes", NULL, false, assembler_dir_if, true }, ///< `.ifnes "s1", "s2"`: assembles the block when the strings differ
	{ ".ifnotdef", NULL, false, assembler_dir_if, true }, ///< `.ifnotdef sym`: same as .ifndef
	{ ".include", NULL, false, assembler_dir_include, false }, ///< `.include "path"`: parses a file in place of the directive
	{ ".irp", NULL, false, assembler_dir_irp, false }, ///< `.irp sym, values...`: repeats the block for each value
	{ ".irpc", NULL, false, assembler_dir_irpc, false }, ///< `.irpc sym, chars`: repeats the block for each character
	{ ".int16", assembler_dir_int16, false }, ///< `.int16 value[, ...]`: emits 16 bit integers
	{ ".int32", assembler_dir_int32, false }, ///< `.int32 value[, ...]`: emits 32 bit integers
	{ ".int64", assembler_dir_int64, false }, ///< `.int64 value[, ...]`: emits 64 bit integers
	{ ".int8", assembler_dir_int8, false }, ///< `.int8 value[, ...]`: emits 8 bit integers
	{ ".kernel", assembler_dir_kernel, false }, ///< `.kernel name`: accepted for compatibility
	{ ".lil_endian", assembler_dir_little_endian, false }, ///< `.lil_endian`: sets little endian
	{ ".little_endian", assembler_dir_little_endian, false }, ///< `.little_endian`: sets little endian
	{ ".long", assembler_dir_int32, false }, ///< `.long value[, ...]`: emits 32 bit integers
	{ ".macro", NULL, false, assembler_dir_macro, false }, ///< `.macro name [params]`: starts a macro definition
	{ ".os", assembler_dir_os, false }, ///< `.os name`: accepted for compatibility
	{ ".purgem", NULL, false, assembler_dir_purgem, false }, ///< `.purgem name`: deletes a macro
	{ ".quad", assembler_dir_int64, false }, ///< `.quad value[, ...]`: emits 64 bit integers
	{ ".rept", NULL, false, assembler_dir_rept, false }, ///< `.rept count`: repeats the block count times
	{ ".section", assembler_dir_section, false }, ///< `.section name[, flags]`: selects the output section
	{ ".set", assembler_dir_set, true }, ///< `.set name, expr`: defines a constant
	{ ".short", assembler_dir_int16, false }, ///< `.short value[, ...]`: emits 16 bit integers
	{ ".size", assembler_dir_size, false }, ///< `.size symbol, expr`: accepted for compatibility
	{ ".string", assembler_dir_asciz, false }, ///< `.string "str"[, ...]`: emits zero terminated strings
	{ ".warning", NULL, false, assembler_dir_warning, false }, ///< `.warning ["message"]`: prints a warning
};

/**
 * \brief Returns the directives supported on every architecture.
 *
 * \param count Set to the number of directives
 * \return The directives, sorted by name.
 */
RZ_IPI RZ_BORROW const AssemblerDir *assembler_generic_directives(RZ_NONNULL RZ_OUT size_t *count) {
	rz_return_val_if_fail(count, NULL);
	*count = RZ_ARRAY_SIZE(generic_directives);
	return generic_directives;
}

/**
 * \brief Finds a directive by name (case insensitive) in a table.
 *
 * \param dirs   The directives (can be NULL when \p n_dirs is 0)
 * \param n_dirs The number of directives
 * \param name   The name, including the leading dot (not NUL terminated)
 * \param size   The length of \p name
 * \return The directive or NULL when it is not in the table.
 */
static const AssemblerDir *directive_find_in(RZ_NULLABLE const AssemblerDir *dirs, size_t n_dirs, RZ_NONNULL const char *name, size_t size) {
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
 *
 * \param as   The assembler (Assembler.parse_arch selects the architecture)
 * \param name The name, including the leading dot (not NUL terminated)
 * \param size The length of \p name
 * \return The directive or NULL when it is unknown.
 */
RZ_IPI const AssemblerDir *assembler_directive_find(RZ_NONNULL const Assembler *as, RZ_NONNULL const char *name, size_t size) {
	const AssemblerDir *dir = directive_find_in(generic_directives, RZ_ARRAY_SIZE(generic_directives), name, size);
	if (!dir && as->parse_arch) {
		dir = directive_find_in(as->parse_arch->directives, as->parse_arch->n_directives, name, size);
	}
	return dir;
}
