// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_util/rz_iterator.h"
#include <rz_egg.h>
#include <rz_bin.h>
#include <rz_main.h>
#include <rz_util/rz_print.h>
#include <rz_util.h>

static int usage(int v) {
	printf("%s%s%s", Color_CYAN, "Usage: ", Color_RESET);
	printf("rz-gg [-FOlLsrxhvz] [-a arch] [-b bits] [-k os] [-o file] [-I path]\n"
	       "             [-i sc] [-e enc] [-B hex] [-c k=v] [-C file] [-p pad] [-q off]\n"
	       "             [-S string] [-f fmt] [-nN dword] [-dDw off:hex] file|f.asm|-\n");
	if (v) {
		const char *options[] = {
			// clang-format off
			"-a",		"arch"          ,"Select architecture (x86, mips, arm)",
			"-b",		"bits"          ,"Set Register size (32, 64, ..)",
			"-B",		"hexpairs"      ,"Append some hexpair bytes",
			"-c",		"k=v"           ,"Set configuration options",
			"-C",		"file"          ,"Append contents of file",
			"-d",		"off:dword"     ,"Patch dword (4 bytes) at given offset",
			"-D",		"off:qword"     ,"Patch qword (8 bytes) at given offset",
			"-e",		"encoder"       ,"Use specific encoder. see -L",
			"-f",		"format"        ,"Output format (raw, c, json, python, elf, mach0, pe, p9, wasm), see -l",
			"-F",		""              ,"Output native format (osx=mach0, linux=elf, ..)",
			"-h",		""              ,"Show this help",
			"-i",		"shellcode"     ,"Include shellcode plugin, uses options. see -L",
			"-I",		"path"          ,"Add include path",
			"-k",		"kernel"        ,"Operating system's kernel (linux,bsd,osx,w32)",
			"-l",		""              ,"List the output formats with the architectures and operating systems they support",
			"-L",		""              ,"List all plugins (shellcodes and encoders)",
			"-n",		"dword"         ,"Append 32bit number (4 bytes)",
			"-N",		"qword"         ,"Append 64bit number (8 bytes)",
			"-o",		"file"          ,"Output file",
			"-O",		""              ,"Use default output file (filename without extension or a.out)",
			"-p",		"padding"       ,"Add padding after compilation (padding=n10s32)",
			"",			""              ,"ntas : begin nop, trap, 'a', sequence",
			"",			""              ,"NTAS : same as above, but at the end",
			"-P",		"size"          ,"Prepend debruijn sequence of given length",
			"-q",		"fragment"      ,"Debruijn pattern offset",
			"-r",		""              ,"Show raw bytes instead of hexpairs",
			"-s",		""              ,"Show assembler",
			"-S",		"string"        ,"Append a string",
			"-v",		""              ,"Show version information",
			"-V",		""              ,"Increase the verbosity",
			"-w",		"off:hex"       ,"Patch hexpairs at given offset",
			"-x",		""              ,"Execute",
			"-X",		""              ,"Execute rop chain, using the stack provided",
			"-z",		""              ,"Output in C string syntax",
			// clang-format on
		};
		rz_print_colored_help(options, RZ_ARRAY_SIZE(options), false);
	}
	return 1;
}

static void list(RzEgg *egg) {
	printf("shellcodes:\n");
	RzIterator iter = (RzIterator){ 0 };
	if (!ht_sp_as_iter(egg->plugins, &iter)) {
		return;
	}
	RzList *plugin_list = rz_list_new_from_iterator(&iter);
	if (!plugin_list) {
		rz_iterator_fini(&iter);
		return;
	}
	rz_list_sort(plugin_list, (RzListComparator)rz_egg_plugin_cmp, NULL);
	RzListIter *it;
	RzEggPlugin *p;
	rz_list_foreach (plugin_list, it, p) {
		if (p->type == RZ_EGG_PLUGIN_SHELLCODE) {
			printf("%10s : %s\n", p->name, p->desc);
		}
	}

	printf("encoders:\n");
	rz_list_foreach (plugin_list, it, p) {
		if (p->type == RZ_EGG_PLUGIN_ENCODER) {
			printf("%10s : %s\n", p->name, p->desc);
		}
	}
	rz_list_free(plugin_list);
	rz_iterator_fini(&iter);
}

/**
 * \brief The code to output, with the options that change how it is printed
 */
typedef struct {
	const ut8 *code; ///< the assembled code
	ut64 size; ///< size of the code
	const char *arch; ///< the architecture of the code
	int bits; ///< the bits of the architecture
	bool show_str; ///< raw format: print a C string instead of hexpairs
	bool show_hex; ///< raw format: print hexpairs
} GgOutput;

typedef struct gg_format_t GgFormat;

/**
 * \brief Prints or writes the code in one output format
 * \param format The output format
 * \param out The code to output
 * \return false on failure
 */
typedef bool (*GgFormatOutput)(RZ_NONNULL const GgFormat *format, RZ_NONNULL const GgOutput *out);

/**
 * \brief An output format of rz-gg
 */
struct gg_format_t {
	const char *name; ///< name given to -f
	const char *const *archs; ///< supported architectures, NULL terminated; NULL for any
	const char *const *oses; ///< supported operating systems (-k), NULL terminated; NULL for any
	const char *plugin; ///< RzBin plugin that creates the executable, NULL for a text format
	const char *plugin64; ///< RzBin plugin used for 64 bits, NULL when it is plugin
	RzLangByteArrayType byte_array; ///< text formats printed with rz_lang_byte_array()
	GgFormatOutput output; ///< function that outputs the code
};

/**
 * \brief Prints the code as a byte array of a programming language
 * \param format The output format, which gives the language
 * \param out The code to output
 * \return false when the byte array cannot be built
 */
static bool format_output_byte_array(RZ_NONNULL const GgFormat *format, RZ_NONNULL const GgOutput *out) {
	char *code = rz_lang_byte_array(out->code, out->size, format->byte_array);
	if (!code) {
		RZ_LOG_ERROR("rz-gg: cannot print the code as %s\n", format->name);
		return false;
	}
	printf("%s\n", code);
	free(code);
	return true;
}

/**
 * \brief Prints the code as hexpairs, or as a C string with -z
 * \param format The output format
 * \param out The code to output
 * \return true
 */
static bool format_output_raw(RZ_NONNULL const GgFormat *format, RZ_NONNULL const GgOutput *out) {
	if (out->show_str) {
		printf("\"");
		for (ut64 i = 0; i < out->size; i++) {
			printf("\\x%02x", out->code[i]);
		}
		printf("\"\n");
	} else if (out->show_hex) {
		for (ut64 i = 0; i < out->size; i++) {
			printf("%02x", out->code[i]);
		}
		printf("\n");
	}
	return true;
}

/**
 * \brief Creates an executable that runs the code, with the RzBin plugin of the format,
 *        and writes it to the standard output
 * \param format The output format
 * \param out The code to output
 * \return false when the plugin cannot create the executable or the write fails
 */
static bool format_output_executable(RZ_NONNULL const GgFormat *format, RZ_NONNULL const GgOutput *out) {
	const char *plugin = out->bits == 64 && format->plugin64 ? format->plugin64 : format->plugin;
	RzBin *bin = rz_bin_new();
	if (!bin) {
		return false;
	}
	RzBinArchOptions opts;
	rz_bin_arch_options_init(&opts, out->arch, out->bits);
	RzBuffer *b = out->size <= INT_MAX ? rz_bin_create(bin, plugin, out->code, (int)out->size, NULL, 0, &opts) : NULL;
	bool ok = false;
	if (b) {
		ut64 blen;
		const ut8 *tmp = rz_buf_data(b, &blen);
		ok = write(1, tmp, blen) == blen;
		if (!ok) {
			RZ_LOG_ERROR("rz-gg: failed to write buffer\n");
		}
		rz_buf_free(b);
	} else {
		RZ_LOG_ERROR("rz-gg: cannot create the executable (format %s, arch %s, %d bits)\n", format->name, out->arch, out->bits);
	}
	rz_bin_free(bin);
	return ok;
}

static const char *const format_archs_x86_arm[] = { "x86", "arm", NULL };
static const char *const format_archs_wasm[] = { "wasm", NULL };
static const char *const format_oses_elf[] = { "linux", "freebsd", NULL };
static const char *const format_oses_mach0[] = { "darwin", "osx", "macos", "ios", "watchos", NULL };
static const char *const format_oses_pe[] = { "windows", "w32", NULL };
static const char *const format_oses_p9[] = { "plan9", NULL };

static const GgFormat gg_formats[] = {
	// clang-format off
	{ .name = "raw",        .output = format_output_raw },
	{ .name = "c",          .byte_array = RZ_LANG_BYTE_ARRAY_C_CPP_BYTES, .output = format_output_byte_array },
	{ .name = "json",       .byte_array = RZ_LANG_BYTE_ARRAY_JSON,        .output = format_output_byte_array },
	{ .name = "javascript", .byte_array = RZ_LANG_BYTE_ARRAY_JSON,        .output = format_output_byte_array },
	{ .name = "python",     .byte_array = RZ_LANG_BYTE_ARRAY_PYTHON,      .output = format_output_byte_array },
	{ .name = "elf",   .archs = format_archs_x86_arm, .oses = format_oses_elf,   .plugin = "elf",   .plugin64 = "elf64",   .output = format_output_executable },
	{ .name = "mach0", .archs = format_archs_x86_arm, .oses = format_oses_mach0, .plugin = "mach0", .plugin64 = "mach064", .output = format_output_executable },
	{ .name = "pe",    .archs = format_archs_x86_arm, .oses = format_oses_pe,    .plugin = "pe",    .plugin64 = "pe64",    .output = format_output_executable },
	{ .name = "p9",    .archs = format_archs_x86_arm, .oses = format_oses_p9,    .plugin = "p9",                           .output = format_output_executable },
	{ .name = "wasm",  .archs = format_archs_wasm,                               .plugin = "wasm",                         .output = format_output_executable },
	// clang-format on
};

/**
 * \brief Checks whether a name is in a NULL terminated list
 * \param list The list, NULL for any name
 * \param name The name
 * \return true when \p list is NULL or has \p name
 */
static bool format_supports(RZ_NULLABLE const char *const *list, RZ_NONNULL const char *name) {
	if (!list) {
		return true;
	}
	for (size_t i = 0; list[i]; i++) {
		if (!strcmp(list[i], name)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Prints a NULL terminated list, comma separated
 * \param list The list, NULL for any name
 */
static void format_print_list(RZ_NULLABLE const char *const *list) {
	if (!list) {
		printf("any");
		return;
	}
	for (size_t i = 0; list[i]; i++) {
		printf("%s%s", i ? ", " : "", list[i]);
	}
}

/**
 * \brief Finds the output format for the architecture and operating system
 * \param name The name given to -f
 * \param arch The architecture
 * \param os The operating system
 * \return The format, or NULL when it is unknown or does not support \p arch or \p os
 */
static const GgFormat *format_find(RZ_NONNULL const char *name, RZ_NONNULL const char *arch, RZ_NONNULL const char *os) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(gg_formats); i++) {
		const GgFormat *format = &gg_formats[i];
		if (strcmp(format->name, name)) {
			continue;
		}
		if (!format_supports(format->archs, arch)) {
			RZ_LOG_ERROR("rz-gg: the %s format does not support the %s architecture\n", name, arch);
			return NULL;
		}
		if (!format_supports(format->oses, os)) {
			RZ_LOG_ERROR("rz-gg: the %s format does not support the %s operating system (use -k)\n", name, os);
			return NULL;
		}
		return format;
	}
	RZ_LOG_ERROR("rz-gg: unknown output format (%s), see -l\n", name);
	return NULL;
}

/**
 * \brief Prints the output formats with the architectures and operating systems they support
 */
static void format_list(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(gg_formats); i++) {
		const GgFormat *format = &gg_formats[i];
		printf("%-10s  arch: ", format->name);
		format_print_list(format->archs);
		printf("  os: ");
		format_print_list(format->oses);
		printf("\n");
	}
}

static int openfile(const char *f, int x) {
	int fd = open(f, O_RDWR | O_CREAT | O_BINARY, 0644);
	if (fd == -1) {
		fd = open(f, O_RDWR | O_BINARY);
		if (fd == -1) {
			return -1;
		}
	}
#if __UNIX__
	if (x) {
		fchmod(fd, 0755);
	}
#endif
#if _MSC_VER
	int r = _chsize(fd, 0);
#else
	int r = ftruncate(fd, 0);
#endif
	if (r != 0) {
		RZ_LOG_ERROR("rz-gg: could not resize\n");
	}
	close(1);
	dup2(fd, 1);
	return fd;
}
#define ISEXEC (fmt != 'r')

RZ_API int rz_main_rz_gg(int argc, const char **argv) {
	const char *file = NULL;
	const char *padding = NULL;
	const char *pattern = NULL;
	const char *str = NULL;
	char *bytes = NULL;
	const char *contents = NULL;
	const char *arch = RZ_SYS_ARCH;
	const char *os = RZ_EGG_OS_NAME;
	const char *format = "raw";
	bool show_execute = false;
	bool show_execute_rop = false;
	int show_hex = 1;
	int show_asm = 0;
	int show_raw = 0;
	int append = 0;
	int show_str = 0;
	ut64 get_offset = 0;
	const char *shellcode = NULL;
	const char *encoder = NULL;
	char *sequence = NULL;
	int bits = (RZ_SYS_BITS & RZ_SYS_BITS_64) ? 64 : 32;
	int fmt = 0;
	const char *ofile = NULL;
	int ofileauto = 0;
	RzBuffer *b;
	int c, fd = -1;
	RzEgg *egg = rz_egg_new();

	RzGetopt opt;
	rz_getopt_init(&opt, argc, argv, "n:N:he:a:b:f:o:sVxXrk:FOI:Lli:c:p:P:B:C:vd:D:w:zq:S:");
	while ((c = rz_getopt_next(&opt)) != -1) {
		switch (c) {
		case 'a':
			arch = opt.arg;
			if (!strcmp(arch, "trace")) {
				show_asm = 1;
				show_hex = 0;
			}
			break;
		case 'e':
			encoder = opt.arg;
			break;
		case 'b':
			bits = atoi(opt.arg);
			break;
		case 'B':
			bytes = rz_str_append(bytes, opt.arg);
			break;
		case 'C':
			if (RZ_STR_ISEMPTY(opt.arg)) {
				RZ_LOG_ERROR("rz-gg: cannot open empty contents path\n");
				goto fail;
			}
			contents = opt.arg;
			break;
		case 'w': {
			char *arg = rz_str_dup(opt.arg);
			char *p = strchr(arg, ':');
			if (p) {
				int len, off;
				ut8 *b;
				*p++ = 0;
				off = rz_num_math(NULL, arg);
				b = malloc(strlen(opt.arg) + 1);
				len = rz_hex_str2bin(p, b);
				if (len > 0) {
					rz_egg_patch(egg, off, (const ut8 *)b, len);
				} else {
					RZ_LOG_ERROR("rz-gg: invalid hexstr for -w\n");
					goto fail;
				}
				free(b);
			} else {
				RZ_LOG_ERROR("rz-gg: missing colon in -w\n");
				goto fail;
			}
			free(arg);
		} break;
		case 'n':
		case 'N': {
			ut64 n = rz_num_math(NULL, opt.arg);
			// TODO: support big endian too
			// (this is always little because rz_egg_setup is further below)
			if (!rz_egg_patch_num(egg, -1, n, c == 'N' ? 64 : 32)) {
				RZ_LOG_ERROR("rz-gg: error patching num\n");
				goto fail;
			}
			append = 1;
		} break;
		case 'd':
		case 'D': {
			char *p = (char *)strchr(opt.arg, ':');
			if (p) {
				*p = '\0';
				ut64 n, off = rz_num_math(NULL, opt.arg);
				*p = ':';
				n = rz_num_math(NULL, p + 1);
				// TODO: support big endian too
				// (this is always little because rz_egg_setup is further below)
				if (!rz_egg_patch_num(egg, off, n, c == 'D' ? 64 : 32)) {
					RZ_LOG_ERROR("rz-gg: error patching num\n");
					goto fail;
				}
			} else {
				RZ_LOG_ERROR("rz-gg: missing colon in -%c\n", c);
				goto fail;
			}
		} break;
		case 'S':
			str = opt.arg;
			break;
		case 'o':
			ofile = opt.arg;
			break;
		case 'O':
			ofileauto = 1;
			break;
		case 'I':
			if (RZ_STR_ISEMPTY(opt.arg)) {
				RZ_LOG_ERROR("rz-gg: cannot open empty include path\n");
				goto fail;
			}
			rz_egg_lang_include_path(egg, opt.arg);
			break;
		case 'i':
			shellcode = opt.arg;
			break;
		case 'p':
			padding = opt.arg;
			break;
		case 'P':
			pattern = opt.arg;
			break;
		case 'c': {
			char *p = (char *)strchr(opt.arg, '=');
			if (p) {
				*p++ = 0;
				rz_egg_option_set(egg, opt.arg, p);
			} else {
				rz_egg_option_set(egg, opt.arg, "true");
			}
		} break;
		case 'F':
#if __APPLE__
			format = "mach0";
#elif __WINDOWS__
			format = "pe";
#else
			format = "elf";
#endif
			show_asm = 0;
			break;
		case 'f':
			format = opt.arg;
			show_asm = 0;
			break;
		case 's':
			show_asm = 1;
			show_hex = 0;
			break;
		case 'k':
			os = opt.arg;
			break;
		case 'r':
			show_raw = 1;
			break;
		case 'x':
			// execute
			show_execute = true;
			break;
		case 'X':
			// execute rop chain
			show_execute = 1;
			show_execute_rop = 1;
			break;
		case 'L':
			list(egg);
			rz_egg_free(egg);
			free(sequence);
			return 0;
		case 'l':
			format_list();
			rz_egg_free(egg);
			free(sequence);
			return 0;
		case 'h':
			rz_egg_free(egg);
			free(sequence);
			return usage(1);
		case 'v': {
			size_t print_val = rz_main_version_print(egg->sys_path, "rz-gg");
			free(sequence);
			rz_egg_free(egg);
			return print_val;
		}
		case 'V':
			rz_log_set_level(RZ_LOGLVL_DEBUG);
			break;
		case 'z':
			show_str = 1;
			break;
		case 'q':
			get_offset = 1;
			sequence = rz_str_dup(opt.arg);
			break;
		default:
			goto fail;
		}
	}

	if (opt.ind == argc && !shellcode && !bytes && !contents && !encoder && !padding && !pattern && !append && !get_offset && !str) {
		free(sequence);
		rz_egg_free(egg);
		return usage(0);
	} else {
		file = argv[opt.ind];
	}

	const GgFormat *output_format = format_find(format, arch, os);
	if (!output_format) {
		goto fail;
	}

	// catch this first
	if (get_offset) {
		if (strncmp(sequence, "0x", 2)) {
			RZ_LOG_ERROR("rz-gg: need hex value with `0x' prefix e.g. 0x41414142\n");
			goto fail;
		}

		get_offset = rz_num_math(0, sequence);
		printf("Little endian: %d\n", rz_debruijn_offset(0, NULL, get_offset, false));
		printf("Big endian: %d\n", rz_debruijn_offset(0, NULL, get_offset, true));
		free(sequence);
		rz_egg_free(egg);
		return 0;
	}

	// initialize egg
	rz_egg_setup(egg, arch, bits, 0, os);
	if (file) {
		if (RZ_STR_ISEMPTY(file)) {
			RZ_LOG_ERROR("rz-gg: cannot open empty path\n");
			goto fail;
		}
		if (!strcmp(file, "-")) {
			char buf[1024];
			for (;;) {
				if (!fgets(buf, sizeof(buf), stdin)) {
					break;
				}
				if (feof(stdin)) {
					break;
				}
				rz_egg_load(egg, buf, 0);
			}
		} else {
			if (!rz_egg_load_file(egg, file)) {
				RZ_LOG_ERROR("rz-gg: cannot load file \"%s\"\n", file);
				goto fail;
			}
		}
	}

	// compile source code to assembly
	if (!rz_egg_compile(egg)) {
		if (!fmt) {
			RZ_LOG_ERROR("rz-gg: rz_egg_compile: fail\n");
			goto fail;
		}
	}

	// append the provided string
	if (str) {
		int l = strlen(str);
		if (l > 0) {
			if (!rz_egg_raw(egg, (const ut8 *)str, l)) {
				RZ_LOG_ERROR("rz-gg: cannot append string\n");
				goto fail;
			}
		}
	}

	// add raw file
	if (contents) {
		size_t l;
		char *buf = rz_file_slurp(contents, &l);
		if (buf && l > 0) {
			rz_egg_raw(egg, (const ut8 *)buf, (int)l);
		} else {
			RZ_LOG_ERROR("rz-gg: error loading '%s'\n", contents);
			goto fail;
		}
		free(buf);
	}

	// add shellcode
	if (shellcode) {
		if (!rz_egg_shellcode(egg, shellcode)) {
			RZ_LOG_ERROR("rz-gg: unknown shellcode '%s'\n", shellcode);
			goto fail;
		}
	}

	// add raw bytes
	if (bytes) {
		ut8 *b = malloc(strlen(bytes) + 1);
		int len = rz_hex_str2bin(bytes, b);
		if (len > 0) {
			if (!rz_egg_raw(egg, b, len)) {
				RZ_LOG_ERROR("rz-gg: unknown '%s'\n", shellcode);
				free(b);
				goto fail;
			}
		} else {
			RZ_LOG_ERROR("rz-gg: invalid hexpair string for -B\n");
			goto fail;
		}
		free(b);
		free(bytes);
		bytes = NULL;
	}

	/* set output (create output file if needed) */
	if (ofileauto) {
		if (file) {
			char *o, *q, *p = rz_str_dup(file);
			if ((o = strchr(p, '.'))) {
				while ((q = strchr(o + 1, '.'))) {
					o = q;
				}
				*o = 0;
				fd = openfile(p, ISEXEC);
			} else {
				fd = openfile("a.out", ISEXEC);
			}
			free(p);
		} else {
			fd = openfile("a.out", ISEXEC);
		}
		if (fd == -1) {
			RZ_LOG_ERROR("rz-gg: cannot open file '%s'\n", opt.arg);
			goto fail;
		}
		close(fd);
	}
	if (ofile) {
		fd = openfile(ofile, ISEXEC);
		if (fd == -1) {
			RZ_LOG_ERROR("rz-gg: cannot open file '%s'\n", ofile);
			goto fail;
		}
	}

	// assemble to binary
	if (!rz_egg_assemble(egg)) {
		RZ_LOG_ERROR("rz-gg: rz_egg_assemble: invalid assembly\n");
		goto fail;
	}
	if (encoder) {
		if (!rz_egg_encode(egg, encoder)) {
			RZ_LOG_ERROR("rz-gg: invalid encoder '%s'\n", encoder);
			goto fail;
		}
	}

	// add padding
	if (padding) {
		if (!rz_egg_padding(egg, padding)) {
			RZ_LOG_ERROR("rz-gg: cannot add padding\n");
			goto fail;
		}
	}

	// add pattern
	if (pattern) {
		if (!rz_egg_pattern(egg, rz_num_math(NULL, pattern))) {
			RZ_LOG_ERROR("rz-gg: cannot add pattern\n");
			goto fail;
		}
	}

	// apply patches
	if (!egg->bin) {
		egg->bin = rz_buf_new_with_bytes(NULL, 0);
	}
	if (!rz_egg_get_bin(egg)) {
		RZ_LOG_ERROR("rz-gg: rz_egg_get_bin: invalid egg :(\n");
		goto fail;
	}
	rz_egg_finalize(egg);

	if (show_asm) {
		printf("%s\n", rz_egg_get_assembly(egg));
	}

	if (show_raw || show_hex || show_execute) {
		if (show_execute) {
			int r;
			if (show_execute_rop) {
				r = rz_egg_run_rop(egg);
			} else {
				r = rz_egg_run(egg);
			}
			rz_egg_free(egg);
			return r;
		}
		b = rz_egg_get_bin(egg);
		if (show_raw) {
			ut64 blen;
			const ut8 *tmp = rz_buf_data(b, &blen);
			if (write(1, tmp, blen) != blen) {
				RZ_LOG_ERROR("rz-gg: failed to write buffer\n");
				goto fail;
			}
		} else {
			ut64 size = 0;
			const ut8 *code = rz_buf_data(b, &size);
			GgOutput out = {
				.code = code,
				.size = size,
				.arch = arch,
				.bits = bits,
				.show_str = show_str,
				.show_hex = show_hex,
			};
			if (!output_format->output(output_format, &out)) {
				goto fail;
			}
		}
	}
	if (fd != -1) {
		close(fd);
	}
	free(sequence);
	rz_egg_free(egg);
	return 0;
fail:
	if (fd != -1) {
		close(fd);
	}
	free(sequence);
	rz_egg_free(egg);
	return 1;
}
