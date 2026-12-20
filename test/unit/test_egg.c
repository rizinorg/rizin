// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include <rz_bin.h>
#include "minunit.h"

#if defined(__linux__) && defined(__x86_64__)
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <rz_util/rz_subprocess.h>

static bool mem_contains(const char *haystack, size_t hay_len, const char *needle) {
	size_t nlen = strlen(needle);
	return hay_len >= nlen &&
		rz_mem_mem((const ut8 *)haystack, hay_len, (const ut8 *)needle, nlen) != NULL;
}

static bool write_executable_file(const char *path, const ut8 *data, size_t len) {
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
	if (fd < 0) {
		return false;
	}
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, data + off, len - off);
		if (w < 0) {
			if (errno == EINTR) {
				continue;
			}
			close(fd);
			return false;
		}
		off += (size_t)w;
	}
	return close(fd) == 0;
}
#endif

bool test_egg_filter_c_assembly_strings(void) {
	const char *input =
		"\t.file\t\"test.c\"\n"
		"\t.data\n"
		"\t.section\t.rodata.str1.1,\"aMS\",@progbits,1\n"
		".LC0:\n"
		"\t.string\t\"size is 12345678\\n\"\n"
		".LC1:\n"
		"\t.asciz\t\"userdata\\n\"\n"
		".LC2:\n"
		"\t.asciz\t\"rodata_test\\n\"\n"
		".LC3:\n"
		"\t.string\t\"zeroing\\n\"\n"
		".LC4:\n"
		"\t.ascii\t\"escaped \\\"size\\\" cfi section .cstring ___main __alloca\"\n"
		".LC5:\n"
		"\t.asciz\t\"get_pc_thunk.bx\"\n"
		"lbl: .asciz \"size zero\"\n";

	char *out = rz_egg_filter_c_assembly(input, "x86", "linux");
	mu_assert_notnull(out, "filtered assembly must not be NULL");
	const char *expected =
		"\t.file\t\"test.c\"\n"
		"\t.data\n"
		"\t.text\n"
		".LC0:\n"
		"\t.string\t\"size is 12345678\\n\"\n"
		".LC1:\n"
		"\t.asciz\t\"userdata\\n\"\n"
		".LC2:\n"
		"\t.asciz\t\"rodata_test\\n\"\n"
		".LC3:\n"
		"\t.string\t\"zeroing\\n\"\n"
		".LC4:\n"
		"\t.ascii\t\"escaped \\\"size\\\" cfi section .cstring ___main __alloca\"\n"
		".LC5:\n"
		"\t.asciz\t\"get_pc_thunk.bx\"\n"
		"lbl: .asciz \"size zero\"\n";
	mu_assert_streq(out, expected, "string literals must be preserved without corruption");
	free(out);
	mu_end;
}

bool test_egg_filter_c_assembly_x86_elf(void) {
	const char *input =
		"\t.text\n"
		"\t.rodata\n"
		"\t.section\t\".rodata\"\n"
		"\t.section\t\".note.GNU-stack\",\"\",@progbits\n"
		"\t.globl\tmain\n"
		"\t.type\tmain, @function\n"
		"main:\n"
		"\t.cfi_startproc\n"
		"\tcall\t___main\n"
		"\tcallq\t__alloca\n"
		"\tcall\t___main@PLT\n"
		"\tcall\t*___main\n"
		"\tcall\tmy___main\n"
		"\tcall\t__alloca_custom\n"
		"\tcall\t__x86.get_pc_thunk.bx\n"
		"\tcall\tget_pc_thunk.bx\n"
		"\tcall\tmy_get_pc_thunk.bx\n"
		"\tcall\taget_pc_thunk.bx\n"
		"\tcall\tget_pc_thunk.bx2\n"
		"\tleaq\tsize_buf(%rip), %rsi # cfi comment get_pc_thunk.bx\n"
		"\tcall\tfoo # ___main\n"
		"\tcall\tfoo // ___main\n"
		"\tcall\tfoo, \"a\\\"___main\"\n"
		"\t.ident\t\"a\\\"get_pc_thunk.bx\"\n"
		"\t.ident\t\"a\\\\\" get_pc_thunk.bx\n"
		"\tnop // get_pc_thunk.bx\n"
		".zero_label:\n"
		"zeroing:\n"
		"\t.zero\t16\n"
		"\t.cfi_endproc\n"
		"\t.size\tmain, .-main\n";

	char *out = rz_egg_filter_c_assembly(input, "x86", "linux");
	mu_assert_notnull(out, "filtered x86/linux assembly must not be NULL");
	const char *expected =
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.section\t\".note.GNU-stack\",\"\",@progbits\n"
		"\t.globl\tmain\n"
		"\t.type\tmain, @function\n"
		"main:\n"
		"\tcall\tmy___main\n"
		"\tcall\t__alloca_custom\n"
		"\tcall\t__x86.__getesp__\n"
		"\tcall\t__getesp__\n"
		"\tcall\tmy_get_pc_thunk.bx\n"
		"\tcall\taget_pc_thunk.bx\n"
		"\tcall\tget_pc_thunk.bx2\n"
		"\tleaq\tsize_buf(%rip), %rsi # cfi comment get_pc_thunk.bx\n"
		"\tcall\tfoo # ___main\n"
		"\tcall\tfoo // ___main\n"
		"\tcall\tfoo, \"a\\\"___main\"\n"
		"\t.ident\t\"a\\\"get_pc_thunk.bx\"\n"
		"\t.ident\t\"a\\\\\" __getesp__\n"
		"\tnop // get_pc_thunk.bx\n"
		".zero_label:\n"
		"zeroing:\n";
	mu_assert_streq(out, expected, "x86/ELF directives, stubs, and thunks filtered accurately");
	free(out);
	mu_end;
}

bool test_egg_filter_c_assembly_formats_and_arches(void) {
	// Mach-O (darwin) section folding and `;` comment syntax: folds __TEXT/* and .cstring,
	// does NOT fold ELF .rodata, and treats `;` as a comment delimiter.
	const char *macho_in =
		"\t.cstring\n"
		"\t.rodata\n"
		"\t.section\t__TEXT,__cstring,cstring_literals\n"
		"\t.section\t__TEXT,__literal4\n"
		"\t.section\t__TEXT,__literal8,8byte_literals\n"
		"\t.section\t__TEXT,__literal16\n"
		"\t.section\t__TEXT,__text,regular,pure_instructions\n"
		"\t.section\t__TEXT,\"__cstring\"\n"
		"\t.section\t__TEXT , __cstring\n"
		"\t.section\t__TEXT,__cstring#comment\n"
		"\t.section\t__TEXT,__const;comment\n"
		"\t.section\t__TEXT,__text//comment\n"
		"\t.section\t__literal8\n"
		"\t.section\t\".foo\\\\\",__cstring\n"
		"\t.section\t__TEXT,__literal_foo\n"
		"\t.section\t__TEXT,__literal\n"
		"\t.section\t__TEXT\n"
		"\t.section\t__TEXT foo\n"
		"\tcall\tfoo ; ___main\n"
		"\tnop ; get_pc_thunk.bx\n"
		"; semi .zero 4\n"
		"lbl_s: ; .zero 4\n";
	char *macho_out = rz_egg_filter_c_assembly(macho_in, "x86", "darwin");
	mu_assert_notnull(macho_out, "x86/darwin output must not be NULL");
	const char *macho_expected =
		"\t.text\n"
		"\t.rodata\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.text\n"
		"\t.section\t\".foo\\\\\",__cstring\n"
		"\t.section\t__TEXT,__literal_foo\n"
		"\t.section\t__TEXT,__literal\n"
		"\t.section\t__TEXT\n"
		"\t.section\t__TEXT foo\n"
		"\tcall\tfoo ; ___main\n"
		"\tnop ; get_pc_thunk.bx\n"
		"; semi .zero 4\n"
		"lbl_s: ; .zero 4\n";
	mu_assert_streq(macho_out, macho_expected, "Mach-O section and comment rules applied strictly");
	free(macho_out);

	// PE/COFF (windows / win32 / w32) section folding and `;` GAS statement separation.
	const char *pe_in =
		"\t.rdata\n"
		"\t.rodata\n"
		"\t.section\t.rdata,\"dr\"\n"
		"bar: .section .rdata$zzz\n"
		"\t.section\t.text$foo\n"
		"\tnop; call ___main\n"
		"baz: .rdata; .asciz \"hi\"\n";
	const char *pe_expected =
		"\t.text\n"
		"\t.rodata\n"
		"\t.text\n"
		"bar:\n"
		"\t.text\n"
		"\t.text\n"
		"\tnop\n"
		"baz:\n"
		"\t.text\n"
		".asciz \"hi\"\n";
	const char *pe_oses[] = { "windows", "win32", "w32" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pe_oses); i++) {
		char *pe_out = rz_egg_filter_c_assembly(pe_in, i == 1 ? "x86_64" : "x86", pe_oses[i]);
		mu_assert_notnull(pe_out, "PE/COFF output must not be NULL");
		mu_assert_streq(pe_out, pe_expected, "PE/COFF section rules applied strictly");
		free(pe_out);
	}

	// ARM32 ELF (linux): `@`, `//`, leading `#` comments; `;` is GAS statement separator;
	// `b`/`bl`/`blx` stubs; no x86 `call` stripping or `get_pc_thunk.bx` rewrite.
	const char *arm_in =
		"\t.section\t.rodata.str1.1,\"aMS\",%progbits,1\n"
		"main:\n"
		"\tmov\tr0, #1 @ immediate #1 preserved\n"
		"\tbl\t___main\n"
		"\tb\t__alloca\n"
		"\tblx\t___main\n"
		"\tbl\thelper @ calls ___main\n"
		"\tbl\thelper // calls ___main\n"
		"\tmov\tr0, #1; bl ___main\n"
		"foo: .rodata; .asciz \"hi\"\n"
		"\tcall\t___main\n"
		"\tbl\tget_pc_thunk.bx\n"
		"@ arm call ___main\n"
		"lbl_a: @ call ___main\n"
		"# line-start preprocessor comment\n";
	const char *arm_expected =
		"\t.text\n"
		"main:\n"
		"\tmov\tr0, #1 @ immediate #1 preserved\n"
		"\tbl\thelper @ calls ___main\n"
		"\tbl\thelper // calls ___main\n"
		"\tmov\tr0, #1\n"
		"foo:\n"
		"\t.text\n"
		".asciz \"hi\"\n"
		"\tcall\t___main\n"
		"\tbl\tget_pc_thunk.bx\n"
		"@ arm call ___main\n"
		"lbl_a: @ call ___main\n"
		"# line-start preprocessor comment\n";
	const char *arm32_arches[] = { "arm", "arm32" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arm32_arches); i++) {
		char *arm_out = rz_egg_filter_c_assembly(arm_in, arm32_arches[i], "linux");
		mu_assert_notnull(arm_out, "arm32/linux output must not be NULL");
		mu_assert_streq(arm_out, arm_expected, "ARM32/ELF rules stay isolated from x86 and AArch64");
		free(arm_out);
	}

	// ARM32 Mach-O (ios): `;` and `@` and `//` and leading `#` are comments.
	const char *arm_macho_in =
		"\t.section\t__TEXT,__cstring;comment\n"
		"\tbl\thelper ; calls ___main\n"
		"\tbl\thelper @ calls ___main\n"
		"\tblx\t___main\n";
	char *arm_macho_out = rz_egg_filter_c_assembly(arm_macho_in, "arm", "ios");
	mu_assert_notnull(arm_macho_out, "arm/ios output must not be NULL");
	const char *arm_macho_expected =
		"\t.text\n"
		"\tbl\thelper ; calls ___main\n"
		"\tbl\thelper @ calls ___main\n";
	mu_assert_streq(arm_macho_out, arm_macho_expected, "ARM32/Mach-O treats ';' and '@' as comments");
	free(arm_macho_out);

	// AArch64 ELF (linux): `//` and leading `#` comments, `@` is NOT a comment, `;` separates statements,
	// `b`/`bl` stubs stripped (`blx` does not exist on AArch64).
	const char *a64_elf_in =
		"\t.section\t.rodata.str1.1,\"aMS\",@progbits,1\n"
		"\t.type\tmain, @function\n"
		"main:\n"
		"\tmov\tw0, #1 // immediate #1 preserved\n"
		"\tbl\t___main\n"
		"\tbl\t___main@PLT\n"
		"\tb\t__alloca\n"
		"\tblx\t___main\n"
		"\tbl\thelper // calls ___main\n"
		"\tmov\tx0, #1; bl ___main\n"
		"foo: .rodata; .asciz \"hi\"\n"
		"# line-start comment\n";
	const char *a64_elf_expected =
		"\t.text\n"
		"\t.type\tmain, @function\n"
		"main:\n"
		"\tmov\tw0, #1 // immediate #1 preserved\n"
		"\tblx\t___main\n"
		"\tbl\thelper // calls ___main\n"
		"\tmov\tx0, #1\n"
		"foo:\n"
		"\t.text\n"
		".asciz \"hi\"\n"
		"# line-start comment\n";
	const char *a64_arches[] = { "aarch64", "arm64" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(a64_arches); i++) {
		char *a64_out = rz_egg_filter_c_assembly(a64_elf_in, a64_arches[i], "linux");
		mu_assert_notnull(a64_out, "aarch64/linux output must not be NULL");
		mu_assert_streq(a64_out, a64_elf_expected, "AArch64/ELF rules separate '//' and ';' from ARM32");
		free(a64_out);
	}

	// AArch64 Mach-O (darwin): `;`, `//`, and leading `#` are comments; `@` is NOT a comment.
	const char *a64_macho_in =
		"\t.section\t__TEXT,__cstring;comment\n"
		"\tadrp\tx0, _str@PAGE ; page addr\n"
		"\tbl\thelper ; calls ___main\n"
		"\tbl\thelper // calls ___main\n"
		"\tbl\t___main\n"
		"# line-start comment\n";
	char *a64_macho_out = rz_egg_filter_c_assembly(a64_macho_in, "arm64", "darwin");
	mu_assert_notnull(a64_macho_out, "arm64/darwin output must not be NULL");
	const char *a64_macho_expected =
		"\t.text\n"
		"\tadrp\tx0, _str@PAGE ; page addr\n"
		"\tbl\thelper ; calls ___main\n"
		"\tbl\thelper // calls ___main\n"
		"# line-start comment\n";
	mu_assert_streq(a64_macho_out, a64_macho_expected, "AArch64/Mach-O treats ';' and '//' as comments");
	free(a64_macho_out);

	// Unsupported architecture or OS fails cleanly with NULL.
	mu_assert_null(rz_egg_filter_c_assembly("\tnop\n", "mips", "linux"), "unsupported arch returns NULL");
	mu_assert_null(rz_egg_filter_c_assembly("\tnop\n", "x86", "plan9"), "unsupported os returns NULL");
	mu_end;
}

bool test_egg_filter_c_assembly_thunk_comdat_and_crlf(void) {
	const char *comdat_input =
		"\t.text\n"
		"main:\n"
		"\tcall\t__x86.get_pc_thunk.bx\n"
		"\tret\n"
		"\t.section\t.text.__x86.get_pc_thunk.bx,\"axG\",@progbits,"
		"__x86.get_pc_thunk.bx,comdat\n"
		"\t.globl\t__x86.get_pc_thunk.bx\n"
		"\t.hidden\t__x86.get_pc_thunk.bx\n"
		"\t.type\t__x86.get_pc_thunk.bx, @function\n"
		"__x86.get_pc_thunk.bx:\n"
		".LFB1:\n"
		"\t.cfi_startproc\n"
		"\tmovl\t(%esp), %ebx\n"
		"\tret\n"
		"\t.cfi_endproc\n"
		".LFE1:\n"
		"get_pc_thunk.bx: .byte 0xc3\n"
		"__x86.get_pc_thunk.bx: # get_pc_thunk.bx in comment\n";

	char *comdat_out = rz_egg_filter_c_assembly(comdat_input, "x86", "linux");
	mu_assert_notnull(comdat_out, "comdat filtered assembly must not be NULL");
	const char *comdat_expected =
		"\t.text\n"
		"main:\n"
		"\tcall\t__x86.__getesp__\n"
		"\tret\n"
		"\t.text\n"
		"\t.globl\t__x86.__getesp__\n"
		"\t.hidden\t__x86.__getesp__\n"
		"\t.type\t__x86.__getesp__, @function\n"
		"__x86.__getesp__:\n"
		".LFB1:\n"
		"\tmovl\t(%esp), %ebx\n"
		"\tret\n"
		".LFE1:\n"
		"__getesp__: .byte 0xc3\n"
		"__x86.__getesp__: # get_pc_thunk.bx in comment\n";
	mu_assert_streq(comdat_out, comdat_expected,
		"COMDAT thunk definition, label prefix, and call must stay consistent");
	free(comdat_out);

	const char *crlf_input =
		"\t.rodata\r\n"
		".LC0:\r\n"
		"\t.string\t\"hello\\r\\n\"\r\n"
		"__x86.get_pc_thunk.bx:\r\n"
		"\tcall\t__x86.get_pc_thunk.bx\r\n"
		"\t.size\tmain, .-main\r\n";

	char *crlf_out = rz_egg_filter_c_assembly(crlf_input, "x86", "linux");
	mu_assert_notnull(crlf_out, "crlf filtered assembly must not be NULL");
	const char *crlf_expected =
		"\t.text\n"
		".LC0:\n"
		"\t.string\t\"hello\\r\\n\"\n"
		"__x86.__getesp__:\n"
		"\tcall\t__x86.__getesp__\n";
	mu_assert_streq(crlf_out, crlf_expected,
		"CRLF line endings must normalize cleanly without breaking directives or labels");
	free(crlf_out);
	mu_end;
}

bool test_egg_filter_c_assembly_labels_and_edge_lines(void) {
	const char *input =
		"buf: .zero 16\n"
		"lbl$1: .zero 4\n"
		"l1: l2: .size main, .-main\n"
		"__x86.get_pc_thunk.bx: .cfi_startproc\n"
		"foo: .rodata\n"
		"lbl: call ___main\n"
		"lbl2: call my_func\n"
		"\t.section\n"
		"\t.section # comment\n"
		"\t.section ,.rodata\n"
		"\t.section\t\".rodata\n"
		"\t.section\t\"\n"
		"\t.section\t.rodata_extra\n"
		"lbl_ws:   \n"
		"\tcall   \n"
		"foo:bar\n"
		"\t.section   \n"
		"\t.section\tfoo/\n"
		"\t.section\tfoo/bar\n"
		"\tcall\tfoo/\n"
		"\tcall\tfoo/bar\n"
		"\tnop\t/\n"
		"\tnop\ta/b\n"
		"/\n"
		"/foo\n"
		"lbl_slash: /\n"
		"lbl_slash2: /foo\n"
		"\t.a\n"
		"\t.a,1\n"
		"\t.a#c\n"
		"\t.a;c\n";

	char *out = rz_egg_filter_c_assembly(input, "x86", "linux");
	mu_assert_notnull(out, "filtered assembly must not be NULL");
	const char *expected =
		"buf:\n"
		"lbl$1:\n"
		"l1: l2:\n"
		"__x86.__getesp__:\n"
		"foo:\n"
		"\t.text\n"
		"lbl:\n"
		"lbl2: call my_func\n"
		"\t.section\n"
		"\t.section # comment\n"
		"\t.section ,.rodata\n"
		"\t.section\t\".rodata\n"
		"\t.section\t\"\n"
		"\t.section\t.rodata_extra\n"
		"lbl_ws:   \n"
		"\tcall   \n"
		"foo:bar\n"
		"\t.section   \n"
		"\t.section\tfoo/\n"
		"\t.section\tfoo/bar\n"
		"\tcall\tfoo/\n"
		"\tcall\tfoo/bar\n"
		"\tnop\t/\n"
		"\tnop\ta/b\n"
		"/\n"
		"/foo\n"
		"lbl_slash: /\n"
		"lbl_slash2: /foo\n"
		"\t.a\n"
		"\t.a,1\n"
		"\t.a#c\n"
		"\t.a;c\n";
	mu_assert_streq(out, expected,
		"label-prefixed directives/stubs and malformed sections must filter accurately");
	free(out);

	char *empty_out = rz_egg_filter_c_assembly("", "x86", "linux");
	mu_assert_notnull(empty_out, "empty input must not return NULL");
	mu_assert_streq(empty_out, "", "empty input must stay empty");
	free(empty_out);

	const char *blanks_and_comments =
		"\n"
		"   \n"
		"\t\n"
		"# hash get_pc_thunk.bx\n"
		"// slash .rodata\n"
		"lbl_c: // .rodata\n";
	char *bc_out = rz_egg_filter_c_assembly(blanks_and_comments, "x86", "linux");
	mu_assert_notnull(bc_out, "blanks and comments output must not be NULL");
	mu_assert_streq(bc_out, blanks_and_comments, "blank and comment-only lines must be preserved verbatim");
	free(bc_out);

	// ELF GAS `;` multi-statement lines (statement separator, not comment).
	const char *semi_input =
		"nop; call ___main\n"
		"call ___main; nop\n"
		"foo: .rodata; .asciz \"hi\"\n"
		"foo: .section .rodata; .asciz \"a;b\" # keep\n"
		"\t.asciz\t\"a;b\"\n"
		"lbl: .zero 16; nop\n"
		"lbl_s: ; .zero 4\n"
		"; .zero 4\n"
		"nop; call __x86.get_pc_thunk.bx\n"
		"nop; .rodata\n"
		"nop; lbl: .rodata\n"
		"nop; lbl2: .zero 8\n"
		"nop; lbl_end:\n"
		"nop; # trailing comment\n"
		"call ___main; .size main, .-main\n";
	char *semi_out = rz_egg_filter_c_assembly(semi_input, "x86", "linux");
	mu_assert_notnull(semi_out, "ELF semicolon multi-statement output must not be NULL");
	const char *semi_expected =
		"nop\n"
		"nop\n"
		"foo:\n"
		"\t.text\n"
		".asciz \"hi\"\n"
		"foo:\n"
		"\t.text\n"
		".asciz \"a;b\" # keep\n"
		"\t.asciz\t\"a;b\"\n"
		"lbl:\n"
		"nop\n"
		"lbl_s:\n"
		"nop; call __x86.__getesp__\n"
		"nop\n"
		"\t.text\n"
		"nop\n"
		"lbl:\n"
		"\t.text\n"
		"nop\n"
		"lbl2:\n"
		"nop\n"
		"lbl_end:\n"
		"nop; # trailing comment\n";
	mu_assert_streq(semi_out, semi_expected,
		"ELF GAS ';' must split statements rather than act as a comment delimiter");
	free(semi_out);

	const char *cases[][2] = {
		{ "\t.rodata", "\t.text" },
		{ "buf: .zero 16", "buf:" },
		{ "foo: .rodata", "foo:\n\t.text" },
		{ "lbl: call ___main", "lbl:" },
		{ "\tcall\t__x86.get_pc_thunk.bx", "\tcall\t__x86.__getesp__" },
		{ "nop; call ___main", "nop" },
		{ "foo: .rodata; .asciz \"hi\"", "foo:\n\t.text\n.asciz \"hi\"" },
		{ "nop; .asciz \"hi\"", "nop; .asciz \"hi\"" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *no_nl_out = rz_egg_filter_c_assembly(cases[i][0], "x86", "linux");
		mu_assert_notnull(no_nl_out, "no-trailing-newline output must not be NULL");
		mu_assert_streq(no_nl_out, cases[i][1], "input without trailing newline must filter cleanly");
		free(no_nl_out);
	}
	mu_end;
}

bool test_egg_compile_c_source_strings(void) {
#if defined(__linux__) && defined(__x86_64__)
	const char *rel_sflib = "../librz/include/sflib/linux-x86-64/sflib.h";
	if (!rz_file_exists(rel_sflib)) {
		mu_end;
	}
	char *abs_sflib = rz_file_abspath(rel_sflib);
	mu_assert_notnull(abs_sflib, "abspath sflib");

	char *prev_sflib = rz_sys_getenv("SFLIBPATH");
	char *prev_cflags = rz_sys_getenv("CFLAGS");
	char *prev_ldflags = rz_sys_getenv("LDFLAGS");
	rz_sys_setenv("SFLIBPATH", abs_sflib);
	rz_sys_setenv("CFLAGS", NULL);
	rz_sys_setenv("LDFLAGS", NULL);

	char *tmp_base = rz_file_temp("egg_test");
	mu_assert_notnull(tmp_base, "temp base path");
	char *tmp_c = rz_str_newf("%s.c", tmp_base);
	mu_assert_notnull(tmp_c, "temp c path");
	const char *src =
		"int main() {\n"
		"  write(1, \"size is 12345678\\n\", 17);\n"
		"  write(1, \"userdata\\n\", 9);\n"
		"  write(1, \"zeroing\\n\", 8);\n"
		"  write(1, \"rodata section .cstring cfi ___main __alloca\\n\", 45);\n"
		"  exit(0);\n"
		"}\n";
	mu_assert_true(rz_file_dump(tmp_c, (const ut8 *)src, strlen(src), false), "write temp c");

	RzPath *sys_path = rz_path_new();
	mu_assert_notnull(sys_path, "sys_path");
	char *text_file = rz_egg_compile_c_source(tmp_c, "x86", "linux", 64, sys_path);
	rz_path_free(sys_path);

	rz_sys_setenv("SFLIBPATH", prev_sflib);
	rz_sys_setenv("CFLAGS", prev_cflags);
	rz_sys_setenv("LDFLAGS", prev_ldflags);
	free(prev_sflib);
	free(prev_cflags);
	free(prev_ldflags);
	rz_file_rm(tmp_c);
	rz_file_rm(tmp_base);
	free(tmp_c);
	free(tmp_base);
	free(abs_sflib);

	mu_assert_notnull(text_file, "rz_egg_compile_c_source output");
	size_t out_len = 0;
	char *bin = rz_file_slurp(text_file, &out_len);
	rz_file_rm(text_file);
	free(text_file);

	mu_assert_notnull(bin, "slurp compiled text binary");
	mu_assert_true(out_len > 0, "compiled text must be non-empty");
	mu_assert_true(mem_contains(bin, out_len, "size is 12345678"), "preserve size string");
	mu_assert_true(mem_contains(bin, out_len, "userdata"), "preserve userdata string");
	mu_assert_true(mem_contains(bin, out_len, "zeroing"), "preserve zeroing string");
	mu_assert_true(mem_contains(bin, out_len, "rodata section .cstring cfi ___main __alloca"),
		"preserve all legacy filter keywords in string literal");
	mu_assert_false(mem_contains(bin, out_len, "usetext"), "no rdata/text string corruption");

	// Package compiled shellcode into an ELF64 executable (matching `rz-gg -F`) and run it.
	RzBin *rbin = rz_bin_new();
	mu_assert_notnull(rbin, "rz_bin_new");
	RzBinArchOptions opts;
	rz_bin_arch_options_init(&opts, "x86", 64);
	RzBuffer *elf_buf = rz_bin_create(rbin, "elf64", (const ut8 *)bin, (int)out_len, NULL, 0, &opts);
	free(bin);
	mu_assert_notnull(elf_buf, "rz_bin_create elf64");

	ut64 elf_len = 0;
	const ut8 *elf_data = rz_buf_get_whole_hot_paths(elf_buf, &elf_len);
	mu_assert_notnull(elf_data, "elf64 data");
	static const ut8 elf_magic[4] = { 0x7f, 'E', 'L', 'F' };
	mu_assert_true(elf_len > 4 && !memcmp(elf_data, elf_magic, 4), "valid elf64 magic");

	char *exe_base = rz_file_temp("egg_exec");
	mu_assert_notnull(exe_base, "temp exe base");
	char *exe_path = rz_str_newf("%s.elf", exe_base);
	mu_assert_notnull(exe_path, "temp exe path");
	rz_file_rm(exe_base);
	free(exe_base);
	bool wrote_exe = write_executable_file(exe_path, elf_data, (size_t)elf_len);
	rz_buf_free(elf_buf);
	rz_bin_free(rbin);
	mu_assert_true(wrote_exe, "write executable elf64");

	mu_assert_true(rz_subprocess_init(), "subprocess init");
	RzSubprocess *proc = rz_subprocess_start(exe_path, NULL, 0, NULL, NULL, 0);
	mu_assert_notnull(proc, "start compiled egg elf64");
	RzSubprocessWaitReason wr = rz_subprocess_wait(proc, 5000);
	RzSubprocessOutput *out = rz_subprocess_drain(proc);
	rz_subprocess_free(proc);
	rz_subprocess_fini();
	rz_sys_signal(SIGCHLD, SIG_DFL);
	rz_file_rm(exe_path);
	free(exe_path);

	mu_assert_eq(wr, RZ_SUBPROCESS_DEAD, "compiled egg elf64 exited cleanly");
	mu_assert_notnull(out, "compiled egg elf64 output");
	mu_assert_eq(out->ret, 0, "compiled egg elf64 exit code");
	const char *expected_stdout =
		"size is 12345678\n"
		"userdata\n"
		"zeroing\n"
		"rodata section .cstring cfi ___main __alloca\n";
	size_t expected_len = strlen(expected_stdout);
	mu_assert_eq((size_t)out->out_len, expected_len, "compiled egg elf64 stdout length");
	mu_assert_memeq(out->out, (const ut8 *)expected_stdout, expected_len,
		"compiled egg elf64 stdout preserves all strings at runtime");
	rz_subprocess_output_free(out);

	// Compiler succeeding without producing assembly hits missing-tmp error path.
	char *true_exe = rz_file_path("true");
	if (true_exe && !RZ_STR_EQ(true_exe, "true")) {
		char *prev_cc = rz_sys_getenv("CC");
		rz_sys_setenv("CC", true_exe);
		char *fail_base = rz_file_temp("egg_fail");
		mu_assert_notnull(fail_base, "temp fail base path");
		char *fail_c = rz_str_newf("%s.c", fail_base);
		mu_assert_notnull(fail_c, "temp fail c path");
		const char *fail_src = "int main(){return 0;}\n";
		mu_assert_true(rz_file_dump(fail_c, (const ut8 *)fail_src, strlen(fail_src), false), "write fail c");
		RzPath *fail_path = rz_path_new();
		mu_assert_notnull(fail_path, "fail sys_path");
		char *fail_out = rz_egg_compile_c_source(fail_c, "x86", "linux", 64, fail_path);
		mu_assert_null(fail_out, "missing compiler output must fail cleanly");
		rz_path_free(fail_path);
		rz_sys_setenv("CC", prev_cc);
		free(prev_cc);
		rz_file_rm(fail_c);
		rz_file_rm(fail_base);
		free(fail_c);
		free(fail_base);
	}
	free(true_exe);
#endif
	mu_end;
}

bool test_egg_core_apis(void) {
	RzEgg *egg = rz_egg_new();
	mu_assert_notnull(egg, "rz_egg_new");
	mu_assert_false(rz_egg_setup(egg, "nonexistent", 64, 0, "linux"), "invalid arch rejected");
	mu_assert_true(rz_egg_setup(egg, "x86", 64, 0, "linux"), "setup x86-64 linux");

	// Options and XOR encoder
	rz_egg_option_set(egg, "key", "0x22");
	char *opt_val = rz_egg_option_get(egg, "key");
	mu_assert_streq_free(opt_val, "0x22", "option roundtrip");
	mu_assert_true(rz_egg_raw(egg, (const ut8 *)"ABCD", 4), "append raw bytes");
	mu_assert_true(rz_egg_assemble(egg), "assemble raw bytes");
	mu_assert_false(rz_egg_encode(egg, "nonexistent"), "unknown encoder fails");
	mu_assert_true(rz_egg_encode(egg, "xor"), "xor encode succeeds");
	ut64 enc_len = 0;
	const ut8 *enc_data = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &enc_len);
	mu_assert_eq(enc_len, 28, "xor encoded x86-64 length");
	static const ut8 expected_tail[4] = { 0x63, 0x60, 0x61, 0x66 };
	mu_assert_memeq(enc_data + enc_len - 4, expected_tail, 4, "xor encoded payload bytes");

	// Padding, patching, and finalize
	rz_egg_reset(egg);
	mu_assert_false(rz_egg_padding(egg, "z4"), "invalid padding char fails");
	mu_assert_false(rz_egg_padding(egg, "a0"), "zero padding length fails");
	mu_assert_true(rz_egg_padding(egg, "n2A4T1"), "valid padding n2A4T1");
	mu_assert_true(rz_egg_patch(egg, 2, (const ut8 *)"\xde\xad", 2), "patch bytes");
	mu_assert_true(rz_egg_patch_num(egg, 4, 0x1122, 16), "patch u16");
	rz_egg_finalize(egg);
	ut64 pad_len = 0;
	const ut8 *pad_data = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &pad_len);
	static const ut8 expected_pad[7] = { 0x90, 0x90, 0xde, 0xad, 0x22, 0x11, 0xcc };
	mu_assert_eq(pad_len, sizeof(expected_pad), "padded+patched length");
	mu_assert_memeq(pad_data, expected_pad, sizeof(expected_pad), "padded+patched bytes");

	// De Bruijn pattern
	rz_egg_reset(egg);
	mu_assert_true(rz_egg_pattern(egg, 8), "prepend debruijn pattern");
	ut64 pat_len = 0;
	const ut8 *pat_data = rz_buf_get_whole_hot_paths(rz_egg_get_bin(egg), &pat_len);
	mu_assert_eq(pat_len, 8, "debruijn pattern length");
	mu_assert_memeq(pat_data, (const ut8 *)"AAABAACA", 8, "debruijn pattern bytes");

	// Unknown shellcode rejected cleanly
	rz_egg_reset(egg);
	mu_assert_false(rz_egg_shellcode(egg, "nonexistent"), "unknown shellcode fails");

	rz_egg_free(egg);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_egg_filter_c_assembly_strings);
	mu_run_test(test_egg_filter_c_assembly_x86_elf);
	mu_run_test(test_egg_filter_c_assembly_formats_and_arches);
	mu_run_test(test_egg_filter_c_assembly_thunk_comdat_and_crlf);
	mu_run_test(test_egg_filter_c_assembly_labels_and_edge_lines);
	mu_run_test(test_egg_compile_c_source_strings);
	mu_run_test(test_egg_core_apis);
	return tests_passed != tests_run;
}

mu_main(all_tests)
