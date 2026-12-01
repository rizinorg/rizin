// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include <limits.h>
#include <rz_egg.h>
#include <rz_bin.h>
#include <rz_util/rz_regex.h>
#if HAVE_SIGACTION
#include <signal.h>
#endif

typedef struct egg_c_config {
	const char *triplet; ///< `<os>-<arch>-<bits>`
	const char *exe_compiler; ///< special compiler to override the normal one.
	const char *add_cflags; ///< CFLAGS to append
	const char *add_ldflags; ///< LDFLAGS to append
	const char *asm_text_segment; ///< hardcoded `.text` segment name to use for dumping the compiled code.
	const char *asm_text_header; ///< hardcoded header of the assembly.
} egg_c_config_t;

// compilation environment
typedef struct c_env_s {
	const char *arch; ///< target architecture name (e.g. "x86", "arm").
	const char *os; ///< target OS name (e.g. "linux", "darwin", "ios").
	int bits; ///< target architecture bit width (32 or 64).
	const char *asm_text_segment; ///< hardcoded `.text` segment name to use for dumping the compiled code.
	const char *asm_text_header; ///< hardcoded header of the assembly.
	char *exe_objcopy; ///< objcopy exec
	char *exe_compiler; ///< compiler exec
	RzPVector /*<char *>*/ *cflags; ///< compiler CFLAGS argv
	RzPVector /*<char *>*/ *ldflags; ///< compiler LDFLAGS argv
} c_env_t;

const egg_c_config_t c_configs[] = {
	{
		/* triplet          */ "ios-arm-32",
		/* exe_compiler     */ "xcrun --sdk iphoneos gcc -arch armv7 -miphoneos-version-min=0.0",
		/* add_cflags       */ "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0.__TEXT.__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "ios-arm-64",
		/* exe_compiler     */ "xcrun --sdk iphoneos gcc -arch arm64 -miphoneos-version-min=0.0",
		/* add_cflags       */ "-shared -c -pie -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0.__TEXT.__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "darwin-arm-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-O1 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "b _main\n",
	},
	{
		/* triplet          */ "darwin-x86-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-arch i386 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-arch i386 -shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "jmp _main\n",
	},
	{
		/* triplet          */ "darwin-x86-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-arch x86_64 -fomit-frame-pointer -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-arch x86_64 -shared -c -pie",
		/* asm_text_segment */ "0..__text",
		/* asm_text_header  */ "\n"
				       ".text\n"
				       "jmp _main\n",
	},
	{
		/* triplet          */ "linux-arm-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -nostartfiles",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "b main\n",
	},
	{
		/* triplet          */ "linux-arm-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -nostartfiles -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -nostartfiles",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "b main\n",
	},
	{
		/* triplet          */ "linux-x86-32",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -m32 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -m32",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "jmp main\n",
	},
	{
		/* triplet          */ "linux-x86-64",
		/* exe_compiler     */ NULL,
		/* add_cflags       */ "-pie -fpic -m64 -z execstack -fomit-frame-pointer -finline-functions -fno-zero-initialized-in-bss",
		/* add_ldflags      */ "-pie -fpic -m64",
		/* asm_text_segment */ ".text",
		/* asm_text_header  */ "\n"
				       ".section .text\n"
				       ".globl  main\n"
				       "jmp main\n",
	},
};

static bool argv_push_all(RzPVector /*<char *>*/ *argv, const char *const *items, size_t count) {
	for (size_t i = 0; i < count; i++) {
		char *dup = rz_str_dup(items[i]);
		if (!dup || !rz_pvector_push(argv, dup)) {
			free(dup);
			return false;
		}
	}
	return true;
}

static bool argv_push_split(RzPVector /*<char *>*/ *argv, const char *str) {
	if (RZ_STR_ISEMPTY(str)) {
		return true;
	}
	int argc = 0;
	char **tokens = rz_str_argv(str, &argc);
	if (!tokens) {
		return false;
	}
	bool ok = argv_push_all(argv, (const char *const *)tokens, (size_t)argc);
	rz_str_argv_free(tokens);
	return ok;
}

static char *egg_find_executable(const char *env_name, const char *exes[], const size_t length) {
	char *output = rz_sys_getenv(env_name);
	if (RZ_STR_ISNOTEMPTY(output)) {
		return output;
	}
	free(output);

	for (size_t i = 0; i < length; i++) {
		output = rz_file_path(exes[i]);
		if (!output || RZ_STR_EQ(output, exes[i])) {
			free(output);
			continue;
		}
		return output;
	}
	return NULL;
}

static char *egg_find_compiler(const egg_c_config_t *config) {
	if (config->exe_compiler) {
		return rz_str_dup(config->exe_compiler);
	}

	const char *cc_exes[] = { "llvm-gcc", "clang", "gcc" };
	char *found = egg_find_executable("CC", cc_exes, RZ_ARRAY_SIZE(cc_exes));
	if (found) {
		return found;
	}
	RZ_LOG_ERROR("egg: Couldn't find a compiler! Please, set the 'CC' environment variable.\n");
	return NULL;
}

static char *egg_find_objcopy(void) {
	const char *objcopy_exes[] = { "objcopy", "gobjcopy" };
	char *found = egg_find_executable("OBJCOPY", objcopy_exes, RZ_ARRAY_SIZE(objcopy_exes));
	if (found) {
		return found;
	}
	RZ_LOG_WARN("egg: Couldn't find a objcopy! You can set the 'OBJCOPY' environment variable.\n");
	return NULL;
}

static char *egg_find_sflib(RzPath *sys_path, const char *triplet) {
	char *sflib_path = rz_sys_getenv("SFLIBPATH");
	if (RZ_STR_ISNOTEMPTY(sflib_path)) {
		return sflib_path;
	}
	RZ_FREE(sflib_path);
	char *incdir = rz_path_incdir(sys_path);
	sflib_path = rz_str_newf(RZ_JOIN_4_PATHS("%s", "sflib", "%s", "sflib.h"), incdir, triplet);
	free(incdir);

	return sflib_path;
}

static RzPVector /*<char *>*/ *egg_get_cflags(const egg_c_config_t *config, RzPath *sys_path, const char *triplet) {
	RzPVector /*<char *>*/ *cflags = rz_pvector_new(free);
	if (!cflags) {
		return NULL;
	}
	char *sflib_path = egg_find_sflib(sys_path, triplet);
	char *env_cflags = rz_sys_getenv("CFLAGS");
	const char *base_flags[] = {
		"-fno-stack-protector",
		"-nostdinc",
		"-fPIC",
		"-fPIE",
		"-include",
		rz_str_get(sflib_path),
	};
	bool ok = argv_push_split(cflags, env_cflags) &&
		argv_push_split(cflags, config->add_cflags) &&
		argv_push_all(cflags, base_flags, RZ_ARRAY_SIZE(base_flags));
	free(sflib_path);
	free(env_cflags);
	if (!ok) {
		rz_pvector_free(cflags);
		return NULL;
	}
	return cflags;
}

static RzPVector /*<char *>*/ *egg_get_ldflags(const egg_c_config_t *config, RzPath *sys_path) {
	RzPVector /*<char *>*/ *ldflags = rz_pvector_new(free);
	if (!ldflags) {
		return NULL;
	}
	char *env_ldflags = rz_sys_getenv("LDFLAGS");
	const char *base_flags[] = {
		"-fno-stack-protector",
		"-nostdlib",
		"-fPIC",
		"-fPIE",
	};
	bool ok = argv_push_split(ldflags, env_ldflags) &&
		argv_push_split(ldflags, config->add_ldflags) &&
		argv_push_all(ldflags, base_flags, RZ_ARRAY_SIZE(base_flags));
	free(env_ldflags);
	if (!ok) {
		rz_pvector_free(ldflags);
		return NULL;
	}
	return ldflags;
}

static void egg_c_env_free(c_env_t *env) {
	if (!env) {
		return;
	}

	free(env->exe_objcopy);
	free(env->exe_compiler);
	rz_pvector_free(env->cflags);
	rz_pvector_free(env->ldflags);
	free(env);
}

static c_env_t *egg_c_env_new(RzPath *sys_path, const char *arch, const char *os, int bits) {
	char triplet[256] = { 0 };
	const egg_c_config_t *config = NULL;

	rz_strf(triplet, "%s-%s-%d", os, arch, bits);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(c_configs); ++i) {
		config = &c_configs[i];
		if (RZ_STR_EQ(triplet, config->triplet)) {
			break;
		}
		config = NULL;
	}

	if (!config) {
		return NULL;
	}

	c_env_t *env = RZ_NEW0(c_env_t);
	if (!env) {
		return NULL;
	}

	env->arch = arch;
	env->os = os;
	env->bits = bits;
	env->asm_text_segment = config->asm_text_segment;
	env->asm_text_header = config->asm_text_header;
	// heap allocated below
	env->exe_objcopy = egg_find_objcopy();
	env->exe_compiler = egg_find_compiler(config);
	env->cflags = egg_get_cflags(config, sys_path, triplet);
	env->ldflags = egg_get_ldflags(config, sys_path);

	if (!env->exe_compiler ||
		!env->cflags ||
		!env->ldflags) {
		egg_c_env_free(env);
		return NULL;
	}

	return env;
}

/*
 * Assembly filter rules for GCC/Clang GNU Assembler (GAS) `-S` output.
 *
 * Rules are separated along compiler/assembler, object-format/OS, and
 * architecture boundaries using `(arch, os)` lookup tables:
 *   1. Compiler / assembler layer (GCC/Clang GAS `-S`):
 *      Common GAS label syntax, data-emission directives (`.ascii`, `.asciz`,
 *      `.string*`, `.byte`, ...), metadata directives (`.size`, `.zero`,
 *      `.cfi*`), and `;`-delimited multi-statement lines on ELF and PE/COFF.
 *   2. Object format / OS layer (`os` -> ELF, Mach-O, PE/COFF):
 *      Format-specific read-only/text section directives folded into `.text`,
 *      and whether `;` separates GAS statements (ELF, PE/COFF) or starts a
 *      line comment (Mach-O/Darwin).
 *   3. Architecture layer (`arch` -> x86, ARM32, AArch64):
 *      Per-(arch, object-format) comment syntax (`#`/`//` on x86 ELF/PE,
 *      `@`/`//`/leading `#` on ARM32 ELF/PE, `//`/leading `#` on AArch64
 *      ELF/PE, plus `;` on Mach-O/Darwin), runtime stub call/branch mnemonics
 *      (`___main`, `__alloca`), and x86 PIC thunk rewrites (`get_pc_thunk.bx`).
 */

// Common GCC/Clang GAS patterns:
// Leading label prefix(es) such as `main:` or `l1: l2: `, preserving indentation.
static const char *const EGG_GAS_LABEL_RE =
	"^([ \\t]*(?:[A-Za-z0-9_.$]+:[ \\t]+|[A-Za-z0-9_.$]+:[ \\t]*\\z)+)(.*)\\z";

// Splits GAS code (with comments/unclosed quotes already removed) at `;` outside
// double-quoted strings: group 1 = statement text, group 2 = `;` or end-of-code.
static const char *const EGG_GAS_STMT_RE =
	"\\G((?:\"(?:\\\\.|[^\"\\\\])*\"|[^;\"])*)(;|\\z)";

// Common GAS data-emission directives whose operands must be preserved verbatim.
static const char *const EGG_GAS_DATA_DIR_RE =
	"^\\.(?:ascii|asciz|string(?:8|16|32)?|byte|short|word|hword|long|int|quad|octa|value|[248]byte)(?![A-Za-z0-9_.$])";

// Common GAS metadata/padding directives stripped when building flat shellcode.
static const char *const EGG_GAS_DROP_DIR_RE =
	"^\\.(?:size|zero|cfi[A-Za-z0-9_.$]*)(?![A-Za-z0-9_.$])";

typedef enum {
	EGG_ASM_FORMAT_ELF = 0,
	EGG_ASM_FORMAT_MACHO,
	EGG_ASM_FORMAT_PE,
} EggAsmFormat;

typedef enum {
	EGG_ASM_ARCH_X86 = 0,
	EGG_ASM_ARCH_ARM32,
	EGG_ASM_ARCH_AARCH64,
} EggAsmArch;

typedef struct egg_asm_format_rules_s {
	const char *os; ///< Target OS identifier (e.g. "linux", "darwin", "win32", "windows").
	EggAsmFormat format; ///< Executable object format (ELF/PE use `;` as stmt sep; Mach-O as comment).
	const char *fold_section_re; ///< GAS section directive pattern to redirect to `.text`.
} egg_asm_format_rules_t;

// ELF (Linux/BSD) read-only data and `.text.*` COMDAT/subsections.
#define EGG_ELF_FOLD_SECTION_RE \
	"^(?:\\.rodata(?![A-Za-z0-9_.$])|" \
	"\\.section[ \\t]+(?:\"(?:\\.rodata|rodata|\\.text)(?:[.$][^\"]*)?\"|" \
	"(?:\\.rodata|rodata|\\.text)(?:[.$][^ \\t,;#/]*|(?=[ \\t,;#/]|$))))"

// Mach-O (macOS/iOS) `__TEXT` read-only, literal, and code sections.
#define EGG_MACHO_FOLD_SECTION_RE \
	"^(?:\\.cstring(?![A-Za-z0-9_.$])|" \
	"\\.section[ \\t]+(?:(?:\"__TEXT\"|__TEXT)[ \\t]*,[ \\t]*" \
	"(?:\"(?:__cstring|__const|__text|__literal[0-9]+)\"|" \
	"(?:__cstring|__const|__text|__literal[0-9]+)(?=[ \\t,;#/]|$))|" \
	"(?:\"(?:__cstring|__const|__text|__literal[0-9]+)\"|" \
	"(?:__cstring|__const|__text|__literal[0-9]+)(?=[ \\t,;#/]|$))))"

// PE/COFF (Windows/MinGW) read-only `.rdata` and `.text$` subsections.
#define EGG_PE_FOLD_SECTION_RE \
	"^(?:\\.rdata(?![A-Za-z0-9_.$])|" \
	"\\.section[ \\t]+(?:\"(?:\\.rdata|rdata|\\.text)(?:[.$][^\"]*)?\"|" \
	"(?:\\.rdata|rdata|\\.text)(?:[.$][^ \\t,;#/]*|(?=[ \\t,;#/]|$))))"

static const egg_asm_format_rules_t egg_asm_format_rules[] = {
	{ "linux", EGG_ASM_FORMAT_ELF, EGG_ELF_FOLD_SECTION_RE },
	{ "freebsd", EGG_ASM_FORMAT_ELF, EGG_ELF_FOLD_SECTION_RE },
	{ "darwin", EGG_ASM_FORMAT_MACHO, EGG_MACHO_FOLD_SECTION_RE },
	{ "ios", EGG_ASM_FORMAT_MACHO, EGG_MACHO_FOLD_SECTION_RE },
	{ "osx", EGG_ASM_FORMAT_MACHO, EGG_MACHO_FOLD_SECTION_RE },
	{ "macos", EGG_ASM_FORMAT_MACHO, EGG_MACHO_FOLD_SECTION_RE },
	{ "windows", EGG_ASM_FORMAT_PE, EGG_PE_FOLD_SECTION_RE },
	{ "win32", EGG_ASM_FORMAT_PE, EGG_PE_FOLD_SECTION_RE },
	{ "w32", EGG_ASM_FORMAT_PE, EGG_PE_FOLD_SECTION_RE },
};

typedef struct egg_asm_arch_alias_s {
	const char *name; ///< Architecture name or alias accepted by rz_egg_filter_c_assembly().
	EggAsmArch arch; ///< Canonical architecture rule family.
} egg_asm_arch_alias_t;

static const egg_asm_arch_alias_t egg_asm_arch_aliases[] = {
	{ "x86", EGG_ASM_ARCH_X86 },
	{ "x86_64", EGG_ASM_ARCH_X86 },
	{ "arm", EGG_ASM_ARCH_ARM32 },
	{ "arm32", EGG_ASM_ARCH_ARM32 },
	{ "aarch64", EGG_ASM_ARCH_AARCH64 },
	{ "arm64", EGG_ASM_ARCH_AARCH64 },
};

typedef struct egg_asm_arch_rules_s {
	const char *comment_split_gas_re; ///< ELF/PE GAS line split (`;` is statement separator, not comment).
	const char *comment_split_macho_re; ///< Mach-O/Darwin line split (`;` starts a line comment).
	const char *stub_call_re; ///< Branch/call to runtime startup/probe stubs (`___main`, `__alloca`).
	const char *rewrite_re; ///< Optional token-rewrite pattern (group 1 = token to replace; quoted strings skipped).
	const char *rewrite_replacement; ///< Replacement string for group 1 of `rewrite_re`.
} egg_asm_arch_rules_t;

static const egg_asm_arch_rules_t egg_asm_arch_rules[] = {
	[EGG_ASM_ARCH_X86] = {
		/* GCC/Clang x86-32 & x86-64 GAS AT&T syntax (`#` and `//` comments; `;` comment only on Mach-O; `@` is modifier). */
		.comment_split_gas_re = "^((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"#/]|/(?!/))*)(.*)\\z",
		.comment_split_macho_re = "^((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"#;/]|/(?!/))*)(.*)\\z",
		.stub_call_re = "^(?:call|callq|calll|jmp|jmpq)[ \\t]+(?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"])*?(?<![A-Za-z0-9_.$])(?:___main|__alloca)(?![A-Za-z0-9_.$])",
		.rewrite_re = "\"(?:\\\\.|[^\"\\\\])*\"|(?<![A-Za-z0-9_])(get_pc_thunk\\.bx)(?![A-Za-z0-9_.$])",
		.rewrite_replacement = "__getesp__",
	},
	[EGG_ASM_ARCH_ARM32] = {
		/* GCC/Clang ARM32 GAS syntax (`@`, `//`, and leading `#` comments; `;` comment only on Mach-O). */
		.comment_split_gas_re = "^(?|([ \\t]*)(#.*)|((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"@/]|/(?!/))*)(.*))\\z",
		.comment_split_macho_re = "^(?|([ \\t]*)(#.*)|((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"@;/]|/(?!/))*)(.*))\\z",
		.stub_call_re = "^(?:b|bl|blx)[ \\t]+(?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"])*?(?<![A-Za-z0-9_.$])(?:___main|__alloca)(?![A-Za-z0-9_.$])",
		.rewrite_re = NULL,
		.rewrite_replacement = NULL,
	},
	[EGG_ASM_ARCH_AARCH64] = {
		/* GCC/Clang AArch64 GAS syntax (`//` and leading `#` comments; `;` comment only on Mach-O; `@` is NOT a comment). */
		.comment_split_gas_re = "^(?|([ \\t]*)(#.*)|((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"/]|/(?!/))*)(.*))\\z",
		.comment_split_macho_re = "^(?|([ \\t]*)(#.*)|((?:\"(?:\\\\.|[^\"\\\\])*\"|[^\";/]|/(?!/))*)(.*))\\z",
		.stub_call_re = "^(?:b|bl)[ \\t]+(?:\"(?:\\\\.|[^\"\\\\])*\"|[^\"])*?(?<![A-Za-z0-9_.$])(?:___main|__alloca)(?![A-Za-z0-9_.$])",
		.rewrite_re = NULL,
		.rewrite_replacement = NULL,
	},
};

typedef struct egg_asm_filter_ctx_s {
	RzRegex *comment_split_re;
	RzRegex *stmt_split_re;
	RzRegex *label_re;
	RzRegex *data_dir_re;
	RzRegex *drop_dir_re;
	RzRegex *fold_section_re;
	RzRegex *stub_call_re;
	RzRegex *rewrite_re;
	const char *rewrite_replacement;
} egg_asm_filter_ctx_t;

typedef struct egg_line_state_s {
	bool emitted_any;
	bool need_sep_nl;
	bool last_dropped;
	bool multi_stmt;
} egg_line_state_t;

static const egg_asm_arch_rules_t *egg_find_arch_rules(const char *arch) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(egg_asm_arch_aliases); i++) {
		if (RZ_STR_EQ(egg_asm_arch_aliases[i].name, arch)) {
			return &egg_asm_arch_rules[egg_asm_arch_aliases[i].arch];
		}
	}
	return NULL;
}

static const egg_asm_format_rules_t *egg_find_format_rules(const char *os) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(egg_asm_format_rules); i++) {
		if (RZ_STR_EQ(egg_asm_format_rules[i].os, os)) {
			return &egg_asm_format_rules[i];
		}
	}
	return NULL;
}

static void egg_asm_filter_ctx_fini(egg_asm_filter_ctx_t *ctx) {
	rz_regex_free(ctx->comment_split_re);
	rz_regex_free(ctx->stmt_split_re);
	rz_regex_free(ctx->label_re);
	rz_regex_free(ctx->data_dir_re);
	rz_regex_free(ctx->drop_dir_re);
	rz_regex_free(ctx->fold_section_re);
	rz_regex_free(ctx->stub_call_re);
	rz_regex_free(ctx->rewrite_re);
}

static bool egg_asm_filter_ctx_init(egg_asm_filter_ctx_t *ctx, const char *arch, const char *os) {
	ZERO_FILL(*ctx);
	const egg_asm_arch_rules_t *arch_rules = egg_find_arch_rules(arch);
	if (!arch_rules) {
		RZ_LOG_ERROR("egg: unsupported architecture '%s' for GCC/Clang GAS assembly filtering\n", arch);
		return false;
	}
	const egg_asm_format_rules_t *fmt_rules = egg_find_format_rules(os);
	if (!fmt_rules) {
		RZ_LOG_ERROR("egg: unsupported OS '%s' for GCC/Clang GAS assembly filtering\n", os);
		return false;
	}

	bool semi_is_stmt_sep = (fmt_rules->format != EGG_ASM_FORMAT_MACHO);
	const char *comment_re = semi_is_stmt_sep
		? arch_rules->comment_split_gas_re
		: arch_rules->comment_split_macho_re;
	ctx->comment_split_re = rz_regex_new(comment_re, RZ_REGEX_DOTALL, RZ_REGEX_DEFAULT, NULL);
	if (semi_is_stmt_sep) {
		ctx->stmt_split_re = rz_regex_new(EGG_GAS_STMT_RE, RZ_REGEX_DOTALL, RZ_REGEX_DEFAULT, NULL);
	}
	ctx->label_re = rz_regex_new(EGG_GAS_LABEL_RE, RZ_REGEX_DOTALL, RZ_REGEX_DEFAULT, NULL);
	ctx->data_dir_re = rz_regex_new(EGG_GAS_DATA_DIR_RE, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, NULL);
	ctx->drop_dir_re = rz_regex_new(EGG_GAS_DROP_DIR_RE, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, NULL);
	ctx->fold_section_re = rz_regex_new(fmt_rules->fold_section_re, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, NULL);
	ctx->stub_call_re = rz_regex_new(arch_rules->stub_call_re, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, NULL);
	if (arch_rules->rewrite_re) {
		ctx->rewrite_re = rz_regex_new(arch_rules->rewrite_re, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, NULL);
		ctx->rewrite_replacement = arch_rules->rewrite_replacement;
	}

	if (!ctx->comment_split_re || (semi_is_stmt_sep && !ctx->stmt_split_re) ||
		!ctx->label_re || !ctx->data_dir_re || !ctx->drop_dir_re ||
		!ctx->fold_section_re || !ctx->stub_call_re ||
		(arch_rules->rewrite_re && !ctx->rewrite_re)) {
		egg_asm_filter_ctx_fini(ctx);
		return false;
	}
	return true;
}

static bool append_with_rewrite(RzStrBuf *sb, const egg_asm_filter_ctx_t *ctx, const char *text, size_t len) {
	if (!ctx->rewrite_re || len == 0) {
		return rz_strbuf_append_n(sb, text, len);
	}
	size_t pos = 0;
	while (pos < len) {
		RzPVector /*<RzRegexMatch *>*/ *matches = rz_regex_match_first(
			ctx->rewrite_re, text, len, pos, RZ_REGEX_DEFAULT);
		if (!matches || rz_pvector_empty(matches)) {
			rz_pvector_free(matches);
			return rz_strbuf_append_n(sb, text + pos, len - pos);
		}
		const RzRegexMatch *full = rz_pvector_at(matches, 0);
		const RzRegexMatch *tok = rz_pvector_len(matches) > 1 ? rz_pvector_at(matches, 1) : NULL;
		bool ok = true;
		size_t next_pos;
		if (tok && tok->start != RZ_REGEX_UNSET) {
			ok = rz_strbuf_append_n(sb, text + pos, tok->start - pos) &&
				rz_strbuf_append(sb, ctx->rewrite_replacement);
			next_pos = tok->start + tok->len;
		} else {
			next_pos = full->start + full->len;
			ok = rz_strbuf_append_n(sb, text + pos, next_pos - pos);
		}
		rz_pvector_free(matches);
		if (!ok) {
			return false;
		}
		if (next_pos <= pos) {
			rz_warn_if_reached();
			return false;
		}
		pos = next_pos;
	}
	return true;
}

static void trim_leading_hws(const char **ptr, size_t *len) {
	while (*len > 0 && (**ptr == ' ' || **ptr == '\t')) {
		(*ptr)++;
		(*len)--;
	}
}

static bool append_trimmed_label(RzStrBuf *sb, const egg_asm_filter_ctx_t *ctx,
	const char *label, size_t label_len, bool trim_leading, bool append_nl) {
	if (trim_leading) {
		trim_leading_hws(&label, &label_len);
	}
	while (label_len > 0 && (label[label_len - 1] == ' ' || label[label_len - 1] == '\t')) {
		label_len--;
	}
	if (!append_with_rewrite(sb, ctx, label, label_len)) {
		return false;
	}
	if (append_nl && !rz_strbuf_append_n(sb, "\n", 1)) {
		return false;
	}
	return true;
}

static bool egg_filter_stmt(RzStrBuf *sb, const egg_asm_filter_ctx_t *ctx, egg_line_state_t *st,
	const char *stmt, size_t stmt_len, size_t stmt_idx, bool is_last, size_t comment_len) {
	if (stmt_idx > 0 && (!st->emitted_any || st->need_sep_nl)) {
		trim_leading_hws(&stmt, &stmt_len);
	}

	// Separate optional leading GAS label(s) from the directive/instruction body.
	const char *label = stmt;
	size_t label_len = 0;
	const char *body = stmt;
	size_t body_len = stmt_len;
	if (stmt_len > 0) {
		RzPVector /*<RzRegexMatch *>*/ *lsplit = rz_regex_match_first(
			ctx->label_re, stmt, stmt_len, 0, RZ_REGEX_DEFAULT);
		if (lsplit && rz_pvector_len(lsplit) >= 3) {
			const RzRegexMatch *m_lbl = rz_pvector_at(lsplit, 1);
			const RzRegexMatch *m_body = rz_pvector_at(lsplit, 2);
			label = stmt + m_lbl->start;
			label_len = m_lbl->len;
			body = stmt + m_body->start;
			body_len = m_body->len;
		}
		rz_pvector_free(lsplit);
	}

	const char *body_trim = body;
	size_t body_trim_len = body_len;
	trim_leading_hws(&body_trim, &body_trim_len);

	if (body_trim_len == 0) {
		if (label_len == 0) {
			if (!st->multi_stmt) {
				if (!rz_strbuf_append_n(sb, stmt, stmt_len)) {
					return false;
				}
				st->emitted_any = true;
				st->last_dropped = false;
			} else if (is_last && comment_len > 0 && st->emitted_any && !st->need_sep_nl) {
				if (!rz_strbuf_append_n(sb, ";", 1) || !rz_strbuf_append_n(sb, stmt, stmt_len)) {
					return false;
				}
				st->last_dropped = false;
			}
			return true;
		}
		if (st->multi_stmt) {
			if (st->emitted_any && !rz_strbuf_append_n(sb, "\n", 1)) {
				return false;
			}
			if (!append_trimmed_label(sb, ctx, label, label_len, stmt_idx > 0 && st->emitted_any, false)) {
				return false;
			}
			st->emitted_any = true;
			st->need_sep_nl = true;
			st->last_dropped = false;
			return true;
		}
		if (!append_with_rewrite(sb, ctx, stmt, stmt_len)) {
			return false;
		}
		st->emitted_any = true;
		st->need_sep_nl = false;
		st->last_dropped = false;
		return true;
	}

	if (rz_regex_match(ctx->data_dir_re, body_trim, body_trim_len, 0, RZ_REGEX_DEFAULT) > 0) {
		// Preserve data-emission directive operands verbatim; rewrite only label prefix.
		if (st->emitted_any && !rz_strbuf_append_n(sb, st->need_sep_nl ? "\n" : ";", 1)) {
			return false;
		}
		if (label_len > 0 && !append_with_rewrite(sb, ctx, label, label_len)) {
			return false;
		}
		if (!rz_strbuf_append_n(sb, body, body_len)) {
			return false;
		}
		st->emitted_any = true;
		st->need_sep_nl = false;
		st->last_dropped = false;
		return true;
	}

	if (rz_regex_match(ctx->drop_dir_re, body_trim, body_trim_len, 0, RZ_REGEX_DEFAULT) > 0 ||
		rz_regex_match(ctx->stub_call_re, body_trim, body_trim_len, 0, RZ_REGEX_DEFAULT) > 0) {
		if (label_len > 0) {
			if (st->emitted_any && !rz_strbuf_append_n(sb, "\n", 1)) {
				return false;
			}
			if (!append_trimmed_label(sb, ctx, label, label_len, stmt_idx > 0 && st->emitted_any, false)) {
				return false;
			}
			st->emitted_any = true;
			st->need_sep_nl = true;
		}
		st->last_dropped = true;
		return true;
	}

	if (rz_regex_match(ctx->fold_section_re, body_trim, body_trim_len, 0, RZ_REGEX_DEFAULT) > 0) {
		if (st->emitted_any && !rz_strbuf_append_n(sb, "\n", 1)) {
			return false;
		}
		if (label_len > 0 &&
			!append_trimmed_label(sb, ctx, label, label_len, stmt_idx > 0 && st->emitted_any, true)) {
			return false;
		}
		if (!rz_strbuf_append(sb, "\t.text")) {
			return false;
		}
		st->emitted_any = true;
		st->need_sep_nl = true;
		st->last_dropped = false;
		return true;
	}

	if (st->emitted_any && !rz_strbuf_append_n(sb, st->need_sep_nl ? "\n" : ";", 1)) {
		return false;
	}
	if (!append_with_rewrite(sb, ctx, stmt, stmt_len)) {
		return false;
	}
	st->emitted_any = true;
	st->need_sep_nl = false;
	st->last_dropped = false;
	return true;
}

static bool egg_append_tmp_to_assembly_file(const c_env_t *env, const char *outfile_tmp, const char *assembly_file) {
	char *buffer = rz_file_slurp(outfile_tmp, NULL);
	if (!buffer) {
		RZ_LOG_ERROR("egg: Could not open '%s'.\n", outfile_tmp);
		return false;
	}

	const char *filter_arch = (RZ_STR_EQ(env->arch, "arm") && env->bits == 64) ? "aarch64" : env->arch;
	char *filtered = rz_egg_filter_c_assembly(buffer, filter_arch, env->os);
	free(buffer);
	if (!filtered) {
		RZ_LOG_ERROR("egg: Failed to filter '%s'.\n", outfile_tmp);
		return false;
	}

	size_t filtered_len = strlen(filtered);
	if (filtered_len > INT_MAX) {
		RZ_LOG_ERROR("egg: Filtered assembly '%s' exceeds maximum dump size.\n", outfile_tmp);
		free(filtered);
		return false;
	}

	bool dumped = rz_file_dump(assembly_file, (const ut8 *)filtered, (int)filtered_len, true);
	free(filtered);
	if (!dumped) {
		RZ_LOG_ERROR("egg: Error while opening %s\n", assembly_file);
		return false;
	}
	return true;
}

static bool egg_run_subprocess(const char *executable, const RzPVector /*<char *>*/ *prefix_args, const char *const *extra_args, size_t extra_argc) {
	RzPVector /*<char *>*/ *args = rz_pvector_new(free);
	if (!args) {
		return false;
	}
	char *prog = NULL;
	bool ok = false;
	if (rz_file_exists(executable)) {
		prog = rz_str_dup(executable);
	} else {
		int argc = 0;
		char **tokens = rz_str_argv(executable, &argc);
		if (tokens && argc > 0) {
			prog = rz_str_dup(tokens[0]);
			if (!argv_push_all(args, (const char *const *)(tokens + 1), (size_t)(argc - 1))) {
				RZ_FREE(prog);
			}
		}
		rz_str_argv_free(tokens);
	}
	bool args_ok = prog != NULL;
	if (args_ok && prefix_args) {
		args_ok = argv_push_all(args, (const char *const *)prefix_args->v.a, rz_pvector_len(prefix_args));
	}
	if (args_ok && extra_argc > 0) {
		args_ok = argv_push_all(args, extra_args, extra_argc);
	}
	if (!args_ok) {
		free(prog);
		rz_pvector_free(args);
		return false;
	}
#if HAVE_SIGACTION
	struct sigaction old_sigchld;
	int saved_sigchld = sigaction(SIGCHLD, NULL, &old_sigchld);
#endif
	if (!rz_subprocess_init()) {
#if HAVE_SIGACTION
		if (saved_sigchld == 0) {
			sigaction(SIGCHLD, &old_sigchld, NULL);
		}
#endif
		free(prog);
		rz_pvector_free(args);
		return false;
	}

	RzStrBuf log_sb;
	rz_strbuf_init(&log_sb);
	rz_strbuf_append(&log_sb, prog);
	void **it;
	rz_pvector_foreach (args, it) {
		rz_strbuf_appendf(&log_sb, " %s", (const char *)*it);
	}
	RZ_LOG_INFO("egg: executing command: %s\n", rz_strbuf_get(&log_sb));
	rz_strbuf_fini(&log_sb);

	RzSubprocess *proc = rz_subprocess_start(prog, (const char **)args->v.a, rz_pvector_len(args), NULL, NULL, 0);
	if (proc) {
		RzSubprocessWaitReason wr = rz_subprocess_wait(proc, UT64_MAX);
		if (wr != RZ_SUBPROCESS_DEAD) {
			rz_subprocess_kill(proc);
		}
		RzSubprocessOutput *out = rz_subprocess_drain(proc);
		if (wr == RZ_SUBPROCESS_DEAD && out && out->ret == 0) {
			ok = true;
		} else if (out && out->err && out->err_len > 0) {
			RZ_LOG_ERROR("egg: %.*s\n", out->err_len, (const char *)out->err);
		}
		rz_subprocess_output_free(out);
		rz_subprocess_free(proc);
	}
	rz_subprocess_fini();
#if HAVE_SIGACTION
	if (saved_sigchld == 0) {
		sigaction(SIGCHLD, &old_sigchld, NULL);
	}
#endif
	free(prog);
	rz_pvector_free(args);
	return ok;
}

static bool egg_compile_c_source_to_assembly(const c_env_t *env, const char *infile_C, const char *outfile_tmp) {
	const char *extra[] = { "-o", outfile_tmp, "-S", infile_C };
	return egg_run_subprocess(env->exe_compiler, env->cflags, extra, RZ_ARRAY_SIZE(extra));
}

static bool egg_compile_assembly_to_object(const c_env_t *env, const char *infile_asm, const char *outfile_obj) {
	const char *extra[] = { "-o", outfile_obj, infile_asm };
	return egg_run_subprocess(env->exe_compiler, env->ldflags, extra, RZ_ARRAY_SIZE(extra));
}

/**
 * \brief Writes the bytes of the text section of \p infile_obj to \p outfile_text.
 *
 * \return false when the section is missing, empty or cut short by the end of the file.
 */
static bool egg_link_object_via_rz_bin(const c_env_t *env, const char *infile_obj, const char *outfile_text) {
	bool ok = false;
	RzBin *bin = rz_bin_new();
	RzBuffer *buf = rz_buf_new_slurp(infile_obj);
	if (!bin || !buf) {
		goto end;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = infile_obj;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	const RzPVector *sections = bf ? rz_bin_object_get_sections_all(bf->o) : NULL;
	if (!sections) {
		goto end;
	}
	void **it;
	rz_pvector_foreach (sections, it) {
		RzBinSection *section = *it;
		if (!RZ_STR_EQ(section->name, env->asm_text_segment)) {
			continue;
		}
		RzBuffer *text = rz_buf_new_slice(bf->buf, section->paddr, section->size);
		// A slice ends with the file, so a shorter one means a truncated section
		ok = text && section->size && rz_buf_size(text) == section->size && rz_buf_dump(text, outfile_text);
		rz_buf_free(text);
		break;
	}
end:
	rz_buf_free(buf);
	rz_bin_free(bin);
	return ok;
}

static bool egg_link_object_via_objdump(const c_env_t *env, const char *infile_obj, const char *outfile_text) {
	const char *extra[] = { "-j", ".text", "-O", "binary", infile_obj, outfile_text };
	return egg_run_subprocess(env->exe_objcopy, NULL, extra, RZ_ARRAY_SIZE(extra));
}

static bool egg_link_object(const c_env_t *env, const char *infile_obj, const char *outfile_text) {
	if (egg_link_object_via_rz_bin(env, infile_obj, outfile_text)) {
		return true;
	} else if (RZ_STR_ISEMPTY(env->exe_objcopy)) {
		return false;
	}
	RZ_LOG_WARN("egg: cannot dump the '%s' section of %s, using objcopy instead.\n", env->asm_text_segment, infile_obj);
	return egg_link_object_via_objdump(env, infile_obj, outfile_text);
}

/**
 * \brief Filter GCC/Clang GAS (`-S`) assembly for embedding into a single-section shellcode object.
 *
 * Applies compiler/assembler (GCC/Clang GAS), object-format/OS (\p os), and architecture (\p arch)
 * regex tables indexed by `(arch, os)`:
 * - Architecture rules: \c x86/\c x86_64, \c arm/\c arm32, and \c aarch64/\c arm64 select
 *   comment delimiters (`#`/`//` on x86, `@`/`//`/leading `#` on ARM32, `//`/leading `#` on
 *   AArch64; plus `;` on Mach-O/Darwin), runtime startup/stack-probe call mnemonics
 *   (\c ___main, \c __alloca), and x86 PIC thunk rewrites (\c get_pc_thunk.bx -> \c __getesp__).
 * - Object-format rules: ELF (\c linux/\c freebsd), Mach-O (\c darwin/\c ios/\c osx/\c macos),
 *   and PE/COFF (\c windows/\c win32/\c w32) select section-folding directives redirected to
 *   \c .text and whether `;` acts as a GAS statement separator (ELF, PE/COFF) or a comment
 *   delimiter (Mach-O/Darwin).
 * - Common GAS rules strip metadata directives (\c .size, \c .zero, \c .cfi*) while preserving
 *   quoted string literals, comments, and data-emission directives verbatim.
 *
 * \param asm_str NUL-terminated GCC/Clang GAS assembly source.
 * \param arch Target architecture name (\c "x86", \c "x86_64", \c "arm", \c "arm32", \c "aarch64", \c "arm64").
 * \param os Target operating system name (determines ELF/Mach-O/PE section and comment rules).
 * \return Newly allocated filtered assembly string, or NULL on error/unsupported target.
 */
RZ_API RZ_OWN char *rz_egg_filter_c_assembly(RZ_NONNULL const char *asm_str,
	RZ_NONNULL const char *arch, RZ_NONNULL const char *os) {
	rz_return_val_if_fail(asm_str && arch && os, NULL);

	egg_asm_filter_ctx_t ctx;
	if (!egg_asm_filter_ctx_init(&ctx, arch, os)) {
		return NULL;
	}

	RzStrBuf *sb = rz_strbuf_new("");
	if (!sb) {
		egg_asm_filter_ctx_fini(&ctx);
		return NULL;
	}

	const char *cur = asm_str;
	while (*cur != '\0') {
		const char *nl = strchr(cur, '\n');
		size_t raw_len = nl ? (size_t)(nl - cur) : strlen(cur);
		size_t line_len = (raw_len > 0 && cur[raw_len - 1] == '\r') ? raw_len - 1 : raw_len;
		const char *next_cur = nl ? nl + 1 : cur + raw_len;

		if (line_len == 0) {
			if (nl && !rz_strbuf_append_n(sb, "\n", 1)) {
				goto oom;
			}
			cur = next_cur;
			continue;
		}

		// Split line into code prefix and trailing comment / unclosed quote tail.
		RzPVector /*<RzRegexMatch *>*/ *csplit = rz_regex_match_first(
			ctx.comment_split_re, cur, line_len, 0, RZ_REGEX_DEFAULT);
		if (!csplit || rz_pvector_len(csplit) < 3) {
			rz_pvector_free(csplit);
			goto oom;
		}
		const RzRegexMatch *m_code = rz_pvector_at(csplit, 1);
		const RzRegexMatch *m_comm = rz_pvector_at(csplit, 2);
		const char *code = cur + m_code->start;
		size_t code_len = m_code->len;
		const char *comment = cur + m_comm->start;
		size_t comment_len = m_comm->len;
		rz_pvector_free(csplit);

		egg_line_state_t st = { 0 };
		if (code_len > 0) {
			if (ctx.stmt_split_re && memchr(code, ';', code_len)) {
				st.multi_stmt = true;
				size_t pos = 0;
				size_t stmt_idx = 0;
				while (pos < code_len) {
					RzPVector /*<RzRegexMatch *>*/ *ssplit = rz_regex_match_first(
						ctx.stmt_split_re, code, code_len, pos, RZ_REGEX_DEFAULT);
					if (!ssplit || rz_pvector_len(ssplit) < 3) {
						rz_pvector_free(ssplit);
						goto oom;
					}
					const RzRegexMatch *m_stmt = rz_pvector_at(ssplit, 1);
					const RzRegexMatch *m_sep = rz_pvector_at(ssplit, 2);
					const char *stmt = code + m_stmt->start;
					size_t stmt_len = m_stmt->len;
					size_t next_pos = m_sep->start + m_sep->len;
					bool is_last = (m_sep->len == 0 || next_pos >= code_len);
					rz_pvector_free(ssplit);

					if (!egg_filter_stmt(sb, &ctx, &st, stmt, stmt_len, stmt_idx, is_last, comment_len)) {
						goto oom;
					}
					if (next_pos <= pos) {
						rz_warn_if_reached();
						goto oom;
					}
					pos = next_pos;
					stmt_idx++;
				}
			} else if (!egg_filter_stmt(sb, &ctx, &st, code, code_len, 0, true, comment_len)) {
				goto oom;
			}
		}

		bool suppress_comment = st.last_dropped || st.need_sep_nl;
		bool emit_comment = comment_len > 0 && !suppress_comment;
		if (emit_comment && !rz_strbuf_append_n(sb, comment, comment_len)) {
			goto oom;
		}
		if ((st.emitted_any || emit_comment) && nl && !rz_strbuf_append_n(sb, "\n", 1)) {
			goto oom;
		}
		cur = next_cur;
	}

	egg_asm_filter_ctx_fini(&ctx);
	return rz_strbuf_drain(sb);

oom:
	rz_strbuf_free(sb);
	egg_asm_filter_ctx_fini(&ctx);
	return NULL;
}

/**
 * \brief      Compiles a given C source and returns the file path hexdump of the compiled code.
 *
 * \param[in]  source_file  The file
 * \param[in]  arch         The arch name
 * \param[in]  os           The operating system
 * \param[in]  bits         The arch bits
 * \param      sys_path     The system path
 *
 * \return     { description_of_the_return_value }
 */
RZ_API RZ_OWN char *rz_egg_compile_c_source(RZ_NONNULL const char *source_file, RZ_NONNULL const char *arch, RZ_NONNULL const char *os, int bits, RZ_BORROW RZ_NONNULL RzPath *sys_path) {
	rz_return_val_if_fail(sys_path && source_file && arch && os, NULL);

	bool ok = true;
	c_env_t *env = NULL;
	char *temp_base = NULL;
	char *outfile_tmp = NULL;
	char *outfile_asm = NULL;
	char *outfile_obj = NULL;
	char *outfile_text = NULL;

	if (!(env = egg_c_env_new(sys_path, arch, os, bits))) {
		RZ_LOG_ERROR("egg: failed to initialize C environment for '%s-%s-%d'\n", os, arch, bits);
		ok = false;
		goto fail;
	}

	int temp_fd = rz_file_mkstemp("rz_egg", &temp_base);
	if (temp_fd != -1) {
		close(temp_fd);
	}
	if (temp_fd == -1 || !temp_base) {
		RZ_LOG_ERROR("egg: failed to create temporary file\n");
		ok = false;
		goto fail;
	}

	outfile_tmp = rz_str_newf("%s.tmp", temp_base);
	outfile_asm = rz_str_newf("%s.s", temp_base);
	outfile_obj = rz_str_newf("%s.o", temp_base);
	outfile_text = rz_str_newf("%s.text", temp_base);
	if (!outfile_tmp || !outfile_asm || !outfile_obj || !outfile_text) {
		RZ_LOG_ERROR("egg: failed to allocate memory\n");
		ok = false;
		goto fail;
	}

	// prepare assembly file.
	if (!rz_file_dump(outfile_asm, (const ut8 *)env->asm_text_header, strlen(env->asm_text_header), false)) {
		RZ_LOG_ERROR("egg: Error while opening %s\n", outfile_asm);
		ok = false;
	} else if (!egg_compile_c_source_to_assembly(env, source_file, outfile_tmp)) {
		RZ_LOG_ERROR("egg: failed to compile source file: %s\n", source_file);
		ok = false;
	} else if (!egg_append_tmp_to_assembly_file(env, outfile_tmp, outfile_asm)) {
		RZ_LOG_ERROR("egg: failed to append '%s' to %s\n", outfile_tmp, outfile_asm);
		ok = false;
	} else if (!egg_compile_assembly_to_object(env, outfile_asm, outfile_obj)) {
		RZ_LOG_ERROR("egg: failed to compile to object file: %s\n", outfile_asm);
		ok = false;
	} else if (!egg_link_object(env, outfile_obj, outfile_text)) {
		RZ_LOG_ERROR("egg: failed to link object: %s\n", outfile_obj);
		ok = false;
	}

	// cleanup.
	rz_file_rm(outfile_tmp);
	rz_file_rm(outfile_asm);
	rz_file_rm(outfile_obj);

fail:
	if (temp_base) {
		rz_file_rm(temp_base);
		free(temp_base);
	}
	free(outfile_tmp);
	free(outfile_asm);
	free(outfile_obj);
	if (!ok) {
		if (outfile_text) {
			rz_file_rm(outfile_text);
		}
		RZ_FREE(outfile_text);
	}
	egg_c_env_free(env);

	return outfile_text;
}
