// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_parse.h>
#include <rz_util.h>
#include <limits.h>
#include "minunit.h"

// Mimic rz_print_colorize_asm_str(): wrap a single token in its own truecolor
// SGR escape, exactly as the disassembler does before the operand is handed to
// rz_parse_filter(). A demangled C++ symbol tokenizes into dozens of such
// tokens, so the colorized operand balloons well past the fixed operand buffer.
static void append_colored_token(RzStrBuf *sb, const char *tok) {
	rz_strbuf_appendf(sb, "\x1b[38;2;204;204;204m%s\x1b[0m", tok);
}

// Return true if `s` (scanned up to `max` bytes, stopping at NUL) contains a CSI
// escape "\x1b[" whose parameter/intermediate bytes are not followed by a final
// byte (0x40-0x7e), i.e. a truncated/garbled escape. Emitting such a fragment is
// what made the terminal answer with a Device-Attributes reply in issue #3831.
static bool has_unterminated_csi(const char *s, size_t max) {
	for (size_t i = 0; i < max && s[i]; i++) {
		if ((unsigned char)s[i] != 0x1b) {
			continue;
		}
		if (i + 1 >= max || s[i + 1] != '[') {
			return true; // lone/unknown ESC
		}
		size_t j = i + 2;
		// CSI parameter (0x30-0x3f) and intermediate (0x20-0x2f) bytes
		while (j < max && s[j] && (unsigned char)s[j] >= 0x20 && (unsigned char)s[j] <= 0x3f) {
			j++;
		}
		if (j >= max || !s[j] || !((unsigned char)s[j] >= 0x40 && (unsigned char)s[j] <= 0x7e)) {
			return true; // no final byte before end -> truncated escape
		}
		i = j;
	}
	return false;
}

// Regression for https://github.com/rizinorg/rizin/issues/3831
// A colored operand longer than the destination buffer must be truncated
// without splitting an ANSI escape and must stay NUL-terminated inside the
// buffer. The plain strncpy() used before neither terminated the buffer (so the
// operand bled into the adjacent strsub[] buffer) nor respected escape
// boundaries (so the cut could land inside "\x1b[38;2;.." and, followed by the
// bled bytes, form a stray "\x1b[..c" Device-Attributes query).
bool test_rz_parse_filter_ansi_truncation_no_partial_escape(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	// No analysis/flags are bound in this isolated test; keep the substitution
	// branches from consulting them so only the final copy path is exercised.
	p->minval = INT_MAX;

	const int len = 1024; // == sizeof(ds->str) in librz/core/disasm.c
	// 1020 filler bytes followed by a fresh color escape, so that the cut at
	// len-1 deterministically lands inside the "\x1b[38;2;.." parameters.
	RzStrBuf *sb = rz_strbuf_new("");
	for (int i = 0; i < 1020; i++) {
		rz_strbuf_append(sb, "A");
	}
	rz_strbuf_append(sb, "\x1b[38;2;204;204;204mTAIL\x1b[0m");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len); // no stale NUL, so a missing terminator is detectable

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_true(strlen(str) <= (size_t)(len - 1), "length stays within the buffer");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Same regression, driven by a realistic colorized libc++ demangled operand
// (the kind `pdf` produces with bin.demangle=true and truecolor).
bool test_rz_parse_filter_ansi_truncation_realistic_symbol(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	static const char *toks[] = {
		"call", "  ", "std", "::", "__1", "::", "vector", "<", "std", "::",
		"__1", "::", "basic_string", "<", "char", ",", " ", "std", "::", "__1",
		"::", "char_traits", "<", "char", ">", ">", ">", "::", "method", "(",
		"std", "::", "__1", "::", "allocator", "<", "char", ">", ")"
	};
	RzStrBuf *sb = rz_strbuf_new("");
	while (rz_strbuf_length(sb) <= (size_t)(len + 64)) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(toks); i++) {
			append_colored_token(sb, toks[i]);
		}
	}
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) > (size_t)len, "precondition: colored operand overflows the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_notnull(memchr(str, 0, len), "filtered string must be NUL-terminated within the buffer");
	mu_assert_false(has_unterminated_csi(str, len), "filtered string must not contain a partial ANSI escape");
	mu_assert_memeq((const ut8 *)str, (const ut8 *)data, strlen(str), "result is a verbatim prefix of the input (no bleed)");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// A colored operand that fits within the buffer must be copied through
// unchanged (and NUL-terminated): the fix must not alter the common case.
bool test_rz_parse_filter_ansi_short_passthrough(void) {
	RzParse *p = rz_parse_new();
	mu_assert_notnull(p, "rz_parse_new");
	p->minval = INT_MAX;

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "call");
	append_colored_token(sb, "  ");
	append_colored_token(sb, "sym.imp.puts");
	char *data = rz_strbuf_drain(sb);
	mu_assert_true(strlen(data) < (size_t)len, "precondition: colored operand fits in the buffer");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(p, 0x1000, NULL, NULL, data, str, len, false);

	mu_assert_streq(str, data, "short colored operand must be copied unchanged");

	free(str);
	free(data);
	rz_parse_free(p);
	mu_end;
}

// Shared setup for the substitution tests: a parser bound to a real (x86)
// analysis and a flag space holding one flag at 0x8000 whose name contains a
// dot (so filter()'s isvalidflag() accepts it).
typedef struct {
	RzAnalysis *analysis;
	RzFlag *flags;
	RzParse *p;
} FilterSubstCtx;

static bool filter_subst_ctx_init(FilterSubstCtx *ctx) {
	ctx->analysis = rz_analysis_new(NULL);
	ctx->flags = rz_flag_new();
	ctx->p = rz_parse_new();
	if (!ctx->analysis || !ctx->flags || !ctx->p) {
		return false;
	}
	rz_analysis_use(ctx->analysis, "x86");
	rz_analysis_set_bits(ctx->analysis, 64);
	rz_analysis_bind(ctx->analysis, &ctx->p->analb);
	ctx->p->flag_get = rz_flag_get_i;
	ctx->p->minval = 0x100;
	rz_parse_use(ctx->p, "x86.pseudo");
	mu_assert_notnull(rz_flag_set(ctx->flags, "loc.sub_8000", 0x8000, 1),
		"set flag at 0x8000");
	return true;
}

static void filter_subst_ctx_fini(FilterSubstCtx *ctx) {
	rz_parse_free(ctx->p);
	rz_flag_free(ctx->flags);
	rz_analysis_free(ctx->analysis);
}

// A genuine standalone number in a colored operand must still be substituted
// with the flag at that address (positive control: the identifier-exclusion
// rule must not disable ansi-mode number matching altogether).
bool test_rz_parse_filter_ansi_number_substituted(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "mov");
	append_colored_token(sb, " ");
	append_colored_token(sb, "eax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "0x8000");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_notnull(strstr(str, "loc.sub_8000"),
		"standalone colored number 0x8000 must be substituted with the flag name");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// The default stack-variable naming scheme produces identifiers like
// "var_78h" or "arg_10h" whose hex-offset tail ("78h") is NOT a numeric
// literal. When the disassembler colorizes such an operand, each of "var",
// "_" and "78h" becomes its own SGR-wrapped segment, so "78h" directly
// follows an escape sequence. Picking it up as a number would both evaluate a
// name fragment (potentially substituting a flag in the middle of the
// identifier) and trigger RzNum's deprecated trailing-'h' suffix warning on
// every colored disassembly line. The hex tail must stay untouched.
bool test_rz_parse_filter_ansi_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	RzStrBuf *sb = rz_strbuf_new("");
	append_colored_token(sb, "lea");
	append_colored_token(sb, "   ");
	append_colored_token(sb, "rax");
	append_colored_token(sb, ", ");
	append_colored_token(sb, "qword");
	append_colored_token(sb, " [");
	append_colored_token(sb, "var");
	append_colored_token(sb, "_");
	append_colored_token(sb, "8000h");
	append_colored_token(sb, "]");
	char *data = rz_strbuf_drain(sb);

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a colored stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Same as above, but for the uncolorized operand: the plain-text regex has
// always excluded numbers preceded by '\w' (see issue #4238), so the var name
// must pass through untouched here as well.
bool test_rz_parse_filter_plain_varname_hex_tail_not_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const int len = 1024;
	char *data = rz_str_dup("lea   rax, qword [var_8000h]");

	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);

	mu_assert_streq(str, data,
		"hex-offset tail of a plain stack var name must not be treated as a number");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_maxflagnamelen_lea_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace::inner::leaf";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;
	ctx.p->maxflagnamelen = 16;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 40;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_streq(str, "lea rax, qword (cxx)::leaf",
		"shortened lea flag strips brackets using actual shortened length");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

bool test_rz_parse_filter_lea_truncated_output_no_oob(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	const char *long_name = "sym.very_long_namespace_symbol_without_delimiters";
	mu_assert_notnull(rz_flag_set(ctx.flags, long_name, 0x9000, 1),
		"set long flag at 0x9000");
	ctx.p->subrel = true;
	ctx.p->subrel_addr = 0x9000;

	char *data = rz_str_dup("lea rax, qword [0x9000]");
	const int len = 24;
	char *str = malloc(len);
	mu_assert_notnull(str, "malloc");
	memset(str, 0xff, len);

	rz_parse_filter(ctx.p, 0x1000, ctx.flags, NULL, data, str, len, false);
	mu_assert_eq(strlen(str), (size_t)(len - 1),
		"truncated lea output stays bounded within buffer");

	free(str);
	free(data);
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Filter `data` with the given parser and compare the result with `expected`.
static bool check_filter(FilterSubstCtx *ctx, const char *parser, const char *data, const char *expected) {
	mu_assert_true(rz_parse_use(ctx->p, parser), "select parser");
	char str[1024];
	memset(str, 0xff, sizeof(str));
	char *in = rz_str_dup(data);
	rz_parse_filter(ctx->p, 0x1000, ctx->flags, NULL, in, str, sizeof(str), true);
	free(in);
	mu_assert_streq(str, expected, data);
	return true;
}

// The prefix "0e" marks a floating-point immediate in M68k assembly, so
// "0e-4096" is -4096.0. It used to be evaluated as 0 * 10^-4096 == 0.
bool test_rz_parse_filter_m68k_float_plain(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	mu_assert_notnull(rz_flag_set(ctx.flags, "loc.zero", 0, 1), "set flag at 0");
	ctx.p->minval = 0;

	static const char *unchanged[] = {
		"fmove.x 0e-4096, fp0",
		"fmove.x 0e4096, fp0",
		"fmove.d 4096.000000, fp0",
		"fmove.x 0e-inf, fp0",
		"fmove.x 0enan, fp0",
		"fmove.p 0e-1.5000000000000000e-999, fp0",
		"fmove.p :32768e000000000000000000, fp0",
		"FMOVE.P :32768E000000000000000000, FP0",
		"FMOVE.X 0E-4096, FP0",
		"ftst.x 0e-4096",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(unchanged); i++) {
		if (!check_filter(&ctx, "m68k.pseudo", unchanged[i], unchanged[i])) {
			return false;
		}
	}
	// Only the literal is skipped, not the operands after it.
	if (!check_filter(&ctx, "m68k.pseudo", "fcmp.x 0e-4096, (0x8000)", "fcmp.x 0e-4096, (loc.sub_8000)")) {
		return false;
	}

	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Append the operands of a colored instruction. The last one is the address 0x8000.
static void append_float_and_address(RzStrBuf *in, RzStrBuf *out, const char *const *float_toks) {
	for (size_t i = 0; float_toks[i]; i++) {
		append_colored_token(in, float_toks[i]);
		append_colored_token(out, float_toks[i]);
	}
	append_colored_token(in, ", ");
	append_colored_token(out, ", ");
	append_colored_token(in, "0x8000");
	append_colored_token(out, "loc.sub_8000");
}

// Colorizing splits floats into several tokens, e.g. "0e-32768" into "0e", "-"
// and "32768". The integer in it used to be replaced with the flag at 32768.
bool test_rz_parse_filter_ansi_float(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	static const struct {
		const char *parser;
		const char *toks[8];
	} tests[] = {
		{ "m68k.pseudo", { "0e", "-", "32768" } },
		{ "m68k.pseudo", { "0e", "-", "1", ".", "5000000000000000e", "+", "32768" } },
		{ "m68k.pseudo", { ":", "32768e000000000000000000" } },
		{ "m68k.pseudo", { "32768", ".", "000000" } },
		{ "x86.pseudo", { "-", "32768", ".", "000000" } },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tests); i++) {
		RzStrBuf in, out;
		rz_strbuf_init(&in);
		rz_strbuf_init(&out);
		append_float_and_address(&in, &out, tests[i].toks);
		if (!check_filter(&ctx, tests[i].parser, rz_strbuf_get(&in), rz_strbuf_get(&out))) {
			return false;
		}
		rz_strbuf_fini(&in);
		rz_strbuf_fini(&out);
	}

	// A point without digits after it does not make a float.
	RzStrBuf in, out;
	rz_strbuf_init(&in);
	rz_strbuf_init(&out);
	append_colored_token(&in, "32768");
	append_colored_token(&out, "loc.sub_8000");
	append_colored_token(&in, ".");
	append_colored_token(&out, ".");
	append_colored_token(&in, "w");
	append_colored_token(&out, "w");
	if (!check_filter(&ctx, "m68k.pseudo", rz_strbuf_get(&in), rz_strbuf_get(&out))) {
		return false;
	}
	rz_strbuf_fini(&in);
	rz_strbuf_fini(&out);

	// An escape code that is cut off ends the literal.
	if (!check_filter(&ctx, "m68k.pseudo", "0e-\x1b[38;2", "0e-\x1b[38;2")) {
		return false;
	}
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Other architectures have no such prefix: "0e8000h" is a number for x86.
bool test_rz_parse_filter_x86_no_float_prefix(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	mu_assert_notnull(rz_flag_set(ctx.flags, "loc.sub_e8000", 0xe8000, 1), "set flag at 0xe8000");
	if (!check_filter(&ctx, "x86.pseudo", "mov eax, 0e8000h", "mov eax, loc.sub_e8000")) {
		return false;
	}
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// Like check_filter(), but with an analysis hint.
static bool check_filter_hint(FilterSubstCtx *ctx, const char *parser, RzAnalysisHint *hint, const char *data, const char *expected) {
	mu_assert_true(rz_parse_use(ctx->p, parser), "select parser");
	char str[1024];
	memset(str, 0xff, sizeof(str));
	char *in = rz_str_dup(data);
	rz_parse_filter(ctx->p, 0x1000, ctx->flags, hint, in, str, sizeof(str), false);
	free(in);
	mu_assert_streq(str, expected, data);
	return true;
}

// Functions with 16 or 32 bits have a hint for each instruction that only
// contains the bits. It used to cut off the text after the first number and to
// end the search for addresses there.
bool test_rz_parse_filter_hint_without_number(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");

	static const struct {
		const char *parser;
		const char *in;
		const char *out;
	} tests[] = {
		{ "x86.pseudo", "call far 0x0033:0x7efd1a98", "call far 0x0033:0x7efd1a98" },
		{ "m68k.pseudo", "move.l 0x100.w, d0", "move.l 0x100.w, d0" },
		{ "luac.pseudo", "return r2, ... ,r[1+1-2]", "return r2, ... ,r[1+1-2]" },
		{ "x86.pseudo", "mov dword [esp + 4], 0x8000", "mov dword [esp + 4], loc.sub_8000" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tests); i++) {
		RzAnalysisHint hint = { .bits = 32 };
		if (!check_filter_hint(&ctx, tests[i].parser, &hint, tests[i].in, tests[i].out)) {
			return false;
		}
	}
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

// "2k" is a constant in Lua assembly. RzNum reads it as 2048.
bool test_rz_parse_filter_unit_suffix(void) {
	FilterSubstCtx ctx;
	mu_assert_true(filter_subst_ctx_init(&ctx), "ctx init");
	mu_assert_notnull(rz_flag_set(ctx.flags, "loc.sub_800", 2048, 1), "set flag at 2048");
	RzAnalysisHint hint = { .immbase = 16 };
	const char *in = "r0 := r0 (self), 2k := r0[2k]";
	if (!check_filter(&ctx, "luac.pseudo", in, in) ||
		!check_filter_hint(&ctx, "luac.pseudo", &hint, in, in) ||
		!check_filter(&ctx, "luac.pseudo", "r0 := 2048", "r0 := loc.sub_800")) {
		return false;
	}
	filter_subst_ctx_fini(&ctx);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_parse_filter_ansi_truncation_no_partial_escape);
	mu_run_test(test_rz_parse_filter_ansi_truncation_realistic_symbol);
	mu_run_test(test_rz_parse_filter_ansi_short_passthrough);
	mu_run_test(test_rz_parse_filter_ansi_number_substituted);
	mu_run_test(test_rz_parse_filter_ansi_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_plain_varname_hex_tail_not_number);
	mu_run_test(test_rz_parse_filter_maxflagnamelen_lea_no_oob);
	mu_run_test(test_rz_parse_filter_lea_truncated_output_no_oob);
	mu_run_test(test_rz_parse_filter_m68k_float_plain);
	mu_run_test(test_rz_parse_filter_ansi_float);
	mu_run_test(test_rz_parse_filter_x86_no_float_prefix);
	mu_run_test(test_rz_parse_filter_hint_without_number);
	mu_run_test(test_rz_parse_filter_unit_suffix);
	return tests_passed != tests_run;
}

mu_main(all_tests)
