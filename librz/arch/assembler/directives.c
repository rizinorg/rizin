// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file directives.c
 * Generic directives, supported on every architecture (included by assembler.c).
 * The architecture specific ones are defined in the arch_*.c files.
 *
 * Each handler is called at every pass, in source order, so a directive
 * that changes the state (arch, bits, endianness, ...) affects only the
 * statements that follow it.
 */

/**
 * \brief Splits the arguments of a directive by comma.
 *
 * Commas within quotes or parentheses do not split.
 *
 * \return A vector of trimmed strings or NULL on failure.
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
 */
static bool assembler_no_args(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *args) {
	if (*args) {
		assembler_error(st, "%s: unexpected argument '%s'", st->dir->name, args);
		return false;
	}
	return true;
}

/**
 * \brief Checks that the directive has an argument.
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
 * \brief .equ/.set name, expr: defines a constant.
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
 * \brief .endian big|little|expr: sets the endianness (a non zero value means big endian).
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
 * \brief .big_endian: sets big endian.
 */
static bool assembler_dir_big_endian(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_no_args(st, args) && assembler_set_endian(as, st, true);
}

/**
 * \brief .lil_endian/.little_endian: sets little endian.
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
static bool assembler_decode_string(RZ_NONNULL const AsmStmt *st, RZ_NONNULL const char *arg, RZ_NONNULL RZ_OUT RzStrBuf *out) {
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
 * \brief Emits a list of strings, optionally zero terminated.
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
 * \brief .asciz/.string "str"[, ...]: emits zero terminated strings.
 */
static bool assembler_dir_asciz(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_strings(st, args, true);
}

/**
 * \brief .ascii "str"[, ...]: emits strings without terminator.
 */
static bool assembler_dir_ascii(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_strings(st, args, false);
}

/**
 * \brief Parses up to \p max comma separated expressions.
 *
 * \return The number of values read, or -1 on failure.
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
 * \brief .align n[, fill]: pads with the fill byte (default 0) until the address is aligned.
 *
 * As in GNU as, n is in bytes on the architectures with AssemblerArch.align_in_bytes
 * set (i.e. x86), otherwise the alignment is 2^n (i.e. `.align 2` aligns to 4 bytes).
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
 * \brief .arch name: selects the architecture plugin.
 */
static bool assembler_dir_arch(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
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
 * \brief .bits n: sets the bits of the architecture.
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
 * \brief .fill repeat[, size[, value]]: emits repeat times the value of size bytes (default 1 and 0).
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
 * \brief .kernel name: accepted for compatibility, it does not change the output.
 */
static bool assembler_dir_kernel(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "kernel name");
}

/**
 * \brief .cpu name: selects the cpu.
 */
static bool assembler_dir_cpu(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	if (!assembler_need_args(st, args, "cpu name")) {
		return false;
	}
	rz_asm_set_cpu(as->a, args);
	return true;
}

/**
 * \brief .os name: accepted for compatibility, it does not change the output.
 */
static bool assembler_dir_os(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "os name");
}

/**
 * \brief .hex bytes: emits the bytes written as hexadecimal pairs (spaces are ignored).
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
 * \brief .int8/.byte/.db value[, ...]: emits bytes.
 */
static bool assembler_dir_int8(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 1);
}

/**
 * \brief .int16/.short value[, ...]: emits 16 bit integers.
 */
static bool assembler_dir_int16(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 2);
}

/**
 * \brief .int32/.long value[, ...]: emits 32 bit integers.
 */
static bool assembler_dir_int32(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 4);
}

/**
 * \brief .int64 value[, ...]: emits 64 bit integers.
 */
static bool assembler_dir_int64(RZ_NONNULL Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_integers(as, st, args, 8);
}

/**
 * \brief .size symbol, expr: accepted for compatibility, it does not change the output.
 */
static bool assembler_dir_size(RZ_UNUSED Assembler *as, RZ_NONNULL AsmStmt *st, RZ_NONNULL const char *args) {
	return assembler_need_args(st, args, "symbol and size");
}

/**
 * \brief .section name[, flags]: the following statements are placed in the named section.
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
 * \brief .glob/.globl/.global symbol: accepted for compatibility, the output has no symbol table.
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

#include "conditionals.c"
#include "macros.c"

/*
 * Directives with a parse handler are handled while parsing and are not kept
 * as statements; the conditional ones are parsed also within a false block.
 */
static const AssemblerDir assembler_generic_directives[] = {
	{ ".align", assembler_dir_align, false },
	{ ".arch", assembler_dir_arch, false },
	{ ".ascii", assembler_dir_ascii, false },
	{ ".asciz", assembler_dir_asciz, false },
	{ ".big_endian", assembler_dir_big_endian, false },
	{ ".bits", assembler_dir_bits, false },
	{ ".byte", assembler_dir_int8, false },
	{ ".cpu", assembler_dir_cpu, false },
	{ ".db", assembler_dir_int8, false },
	{ ".else", NULL, false, assembler_dir_else, true },
	{ ".elseif", NULL, false, assembler_dir_elseif, true },
	{ ".endif", NULL, false, assembler_dir_endif, true },
	{ ".endm", NULL, false, assembler_dir_endm, false },
	{ ".endr", NULL, false, assembler_dir_endr, false },
	{ ".endian", assembler_dir_endian, false },
	{ ".equ", assembler_dir_set, true },
	{ ".err", NULL, false, assembler_dir_err, false },
	{ ".error", NULL, false, assembler_dir_error, false },
	{ ".exitm", NULL, false, assembler_dir_exitm, false },
	{ ".fill", assembler_dir_fill, false },
	{ ".glob", assembler_dir_glob, false },
	{ ".global", assembler_dir_glob, false },
	{ ".globl", assembler_dir_glob, false },
	{ ".hex", assembler_dir_hex, false },
	{ ".if", NULL, false, assembler_dir_if, true },
	{ ".ifb", NULL, false, assembler_dir_if, true },
	{ ".ifc", NULL, false, assembler_dir_if, true },
	{ ".ifdef", NULL, false, assembler_dir_if, true },
	{ ".ifeq", NULL, false, assembler_dir_if, true },
	{ ".ifeqs", NULL, false, assembler_dir_if, true },
	{ ".ifge", NULL, false, assembler_dir_if, true },
	{ ".ifgt", NULL, false, assembler_dir_if, true },
	{ ".ifle", NULL, false, assembler_dir_if, true },
	{ ".iflt", NULL, false, assembler_dir_if, true },
	{ ".ifnb", NULL, false, assembler_dir_if, true },
	{ ".ifnc", NULL, false, assembler_dir_if, true },
	{ ".ifndef", NULL, false, assembler_dir_if, true },
	{ ".ifne", NULL, false, assembler_dir_if, true },
	{ ".ifnes", NULL, false, assembler_dir_if, true },
	{ ".ifnotdef", NULL, false, assembler_dir_if, true },
	{ ".include", NULL, false, assembler_include, false },
	{ ".irp", NULL, false, assembler_dir_irp, false },
	{ ".irpc", NULL, false, assembler_dir_irpc, false },
	{ ".int16", assembler_dir_int16, false },
	{ ".int32", assembler_dir_int32, false },
	{ ".int64", assembler_dir_int64, false },
	{ ".int8", assembler_dir_int8, false },
	{ ".kernel", assembler_dir_kernel, false },
	{ ".lil_endian", assembler_dir_little_endian, false },
	{ ".little_endian", assembler_dir_little_endian, false },
	{ ".long", assembler_dir_int32, false },
	{ ".macro", NULL, false, assembler_dir_macro, false },
	{ ".os", assembler_dir_os, false },
	{ ".purgem", NULL, false, assembler_dir_purgem, false },
	{ ".quad", assembler_dir_int64, false },
	{ ".rept", NULL, false, assembler_dir_rept, false },
	{ ".section", assembler_dir_section, false },
	{ ".set", assembler_dir_set, true },
	{ ".short", assembler_dir_int16, false },
	{ ".size", assembler_dir_size, false },
	{ ".string", assembler_dir_asciz, false },
	{ ".warning", NULL, false, assembler_dir_warning, false },
};
