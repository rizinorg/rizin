// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_util.h>
#include "minunit.h"
#include "test_config.h"

/**
 * \brief A source to assemble, for x86 32 bits little endian unless set otherwise.
 */
typedef struct {
	const char *name; ///< test name
	const char *source; ///< assembly source
	const char *bytes; ///< expected bytes in hex, NULL when the assembly must fail
	const char *log; ///< expected error or warning (NULL when there is none)
	const char *arch; ///< architecture (NULL for x86)
	int bits; ///< bits (0 for 32)
	ut64 pc; ///< address of the output
	bool big_endian; ///< true for big endian
} AssemblerTest;

static RzStrBuf logs;

static void log_cb(const char *output, RZ_UNUSED const char *funcname, RZ_UNUSED const char *filename,
	RZ_UNUSED ut32 lineno, RZ_UNUSED RzLogLevel level, RZ_UNUSED const char *tag, RZ_UNUSED const char *fmtstr, ...) {
	rz_strbuf_append(&logs, output);
}

/**
 * \brief Assembles \p test->source and checks the bytes and the logs.
 */
static bool check_assembler(const AssemblerTest *test) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_setup(a, test->arch ? test->arch : "x86", test->bits ? test->bits : 32, test->big_endian), test->name);
	rz_asm_set_pc(a, test->pc);
	rz_strbuf_init(&logs);

	RzAssemblerOutput *out = rz_asm_assemble_source(a, test->source);
	char *hex = out ? rz_hex_bin2strdup(out->bytes, (int)out->size) : NULL;
	char *log = rz_strbuf_drain_nofree(&logs);
	rz_str_trim(log);
	rz_assembler_output_free(out);
	rz_asm_free(a);

	if (test->bytes) {
		mu_assert_notnull(hex, test->name);
		mu_assert_streq(hex, test->bytes, test->name);
	} else {
		mu_assert_null(hex, test->name);
	}
	mu_assert_streq(log, test->log ? test->log : "", test->name);
	free(hex);
	free(log);
	return true;
}

static bool check_assembler_tests(const AssemblerTest *tests, size_t n_tests) {
	for (size_t i = 0; i < n_tests; ++i) {
		if (!check_assembler(&tests[i])) {
			return false;
		}
	}
	return true;
}

/*
 * Complete programs, as they would be written in a file.
 */
static const char simple_x86_32[] = ""
				    ".arch x86\n"
				    ".bits 32\n"
				    "\n"
				    "mov eax,1 # system call number (sys_exit)\n"
				    "mov ebx, 0 # exit status\n"
				    "int 0x80 # call kernel\n";

static const char single_label_x86_32[] = ""
					  ".arch x86\n"
					  ".bits 32\n"
					  "\n"
					  "\tmov ecx, 5 # ecx ≔ 5\n"
					  "head:\n"
					  "\t # the code here would be executed 5 times\n"
					  "\tloop head\n"
					  "\tmov eax, 1 # system call number (sys_exit)\n"
					  "\tmov ebx, 0 # exit status\n"
					  "\tint 0x80   # call kernel\n";

static const char single_label2_x86_32[] = ""
					   ".arch x86\n"
					   ".bits 32\n"
					   "\n"
					   "head:\n"
					   "\tmov ecx, 5 # ecx ≔ 5\n"
					   "\t # the code here would be executed 5 times\n"
					   "\tmov eax, 1 # system call number (sys_exit)\n"
					   "\tmov ebx, 0 # exit status\n"
					   "\tloop head\n"
					   "\tint 0x80   # call kernel\n"
					   "\tret\n";

static const char hello_world_x86_32[] = ""
					 "#\n"
					 "# This program runs in 32-bit protected mode.\n"
					 "# build: nasm -f elf -F stabs name.asm\n"
					 "# link:  ld -o name name.o\n"
					 "#\n"
					 "# In 64-bit long mode you can use 64-bit registers (e.g. rax instead of eax, rbx instead of ebx, etc.)\n"
					 "# Also change \"-f elf \" for \"-f elf64\" in build command.\n"
					 "#\n"
					 ".section .data                   # section for initialized data\n"
					 "str:\n"
					 "         .asciz 'Hello world!\\n' # message string with new-line char at the end (10 decimal)\n"
					 "str_len:\n"
					 "         .int32 13               # calcs length of string (bytes) by subtracting the str's start address\n"
					 "# from this address ($ symbol)\n"
					 "\n"
					 ".section .text                   # this is the code section\n"
					 ".global _start                   # _start is the entry point and needs global scope to be 'seen' by the\n"
					 "# linker --equivalent to main() in C/C++\n"
					 "_start:                          # definition of _start procedure begins here\n"
					 "    mov eax, 4                   # specify the sys_write function code (from OS vector table)\n"
					 "    mov ebx, 1                   # specify file descriptor stdout --in gnu/linux, everything's treated as a file,\n"
					 "# even hardware devices\n"
					 "    mov ecx, str                 # move start _address_ of string message to ecx register\n"
					 "    mov edx, str_len             # move length of message (in bytes)\n"
					 "    int 0x80                     # interrupt kernel to perform the system call we just set up -\n"
					 "# in gnu/linux services are requested through the kernel\n"
					 "    mov eax, 1                   # specify sys_exit function code (from OS vector table)\n"
					 "    mov ebx, 0                   # specify return code for OS (zero tells OS everything went fine)\n"
					 "    int 0x80                     # interrupt kernel to perform system call (to exit)\n";

static const char hello_world_arm_16[] = ""
					 ".syntax unified          @ Use unified ARM/Thumb syntax\n"
					 ".thumb                   @ Assemble in Thumb mode\n"
					 ".global _start           @ Entry point for the linker\n"
					 "\n"
					 ".section .data\n"
					 "msg:\n"
					 "    .ascii \"Hello, World!\\n\"\n"
					 "    len = . - msg        @ Calculate string length automatically\n"
					 "\n"
					 ".section .text\n"
					 ".thumb_func              @ Mark _start as a Thumb function (sets bit 0 of address)\n"
					 "_start:\n"
					 "    @ sys_write(int fd, const void *buf, size_t count)\n"
					 "    movs r0, #1          @ File descriptor 1 = stdout\n"
					 "    ldr  r1, =msg        @ Pointer to the string\n"
					 "    movs r2, #len        @ Length of the string\n"
					 "    movs r7, #4          @ Linux syscall 4 = sys_write\n"
					 "    svc  #0              @ Trigger supervisor call (syscall)\n"
					 "\n"
					 "    @ sys_exit(int status)\n"
					 "    movs r0, #0          @ Exit status 0\n"
					 "    movs r7, #1          @ Linux syscall 1 = sys_exit\n"
					 "    svc  #0              @ Trigger syscall";

static const char hello_world_arm_64[] = ""
					 ".global _start           // Entry point for the linker\n"
					 "\n"
					 ".section .data\n"
					 "msg:\n"
					 "    .ascii \"Hello, World!\\n\"\n"
					 "    len = . - msg        // Calculate string length automatically\n"
					 "\n"
					 ".section .text\n"
					 "_start:\n"
					 "    // sys_write(int fd, const void *buf, size_t count)\n"
					 "    mov x0, #1           // File descriptor 1 = stdout\n"
					 "    ldr x1, =msg         // Pointer to the string\n"
					 "    mov x2, #len         // Length of the string\n"
					 "    mov x8, #64          // Linux AArch64 syscall 64 = sys_write\n"
					 "    svc #0               // Trigger supervisor call (syscall)\n"
					 "\n"
					 "    // sys_exit(int status)\n"
					 "    mov x0, #0           // Exit status 0\n"
					 "    mov x8, #93          // Linux AArch64 syscall 93 = sys_exit\n"
					 "    svc #0               // Trigger syscall";

static const char hello_world_mips_64[] = ""
					  ".global __start\n"
					  "\n"
					  ".section .data\n"
					  "msg:\n"
					  "    .ascii \"Hello, World!\\n\"\n"
					  "    len = . - msg\n"
					  "\n"
					  ".section .text\n"
					  "__start:\n"
					  "    # sys_write(int fd, const void *buf, size_t count)\n"
					  "    li  $a0, 1           # $a0 = 1 (stdout)\n"
					  "    la  $a1, msg         # $a1 = 32-bit address of msg\n"
					  "    li  $a2, len         # $a2 = length of string\n"
					  "    li  $v0, 6001        # $v0 = 6001 (Linux MIPS N32 sys_write)\n"
					  "    syscall\n"
					  "\n"
					  "    # sys_exit(int status)\n"
					  "    li  $a0, 0           # $a0 = 0 (exit status)\n"
					  "    li  $v0, 6058        # $v0 = 6058 (Linux MIPS N32 sys_exit)\n"
					  "    syscall\n";

static const char hello_world_mips32r2_32[] = ""
					      ".global __start           # Default entry point for GNU MIPS ld\n"
					      "\n"
					      ".section .data\n"
					      "msg:\n"
					      "    .ascii \"Hello, World!\\n\"\n"
					      "    len = . - msg        # Calculate string length automatically\n"
					      "\n"
					      ".section .text\n"
					      "__start:\n"
					      "    # sys_write(int fd, const void *buf, size_t count)\n"
					      "    li  $a0, 1           # $a0 ($4) = 1 (stdout)\n"
					      "    dla $a1, msg         # $a1 ($5) = 64-bit address of msg (MIPS III pseudo-op)\n"
					      "    li  $a2, len         # $a2 ($6) = length of string\n"
					      "    li  $v0, 5001        # $v0 ($2) = 5001 (Linux MIPS N64 sys_write)\n"
					      "    syscall              # Trigger system call\n"
					      "\n"
					      "    # sys_exit(int status)\n"
					      "    li  $a0, 0           # $a0 ($4) = 0 (exit status)\n"
					      "    li  $v0, 5058        # $v0 ($2) = 5058 (Linux MIPS N64 sys_exit)\n"
					      "    syscall              # Trigger system call";

static const char hello_world_sh4_32[] = ""
					 ".global _start           ! Entry point for the linker\n"
					 "\n"
					 ".section .data\n"
					 "msg:\n"
					 "    .ascii \"Hello, World!\\n\"\n"
					 "    len = . - msg        ! Calculate string length automatically\n"
					 "\n"
					 ".section .text\n"
					 ".align 2\n"
					 "_start:\n"
					 "    ! sys_write(int fd, const void *buf, size_t count)\n"
					 "    mov   #1, r4         ! r4 = 1 (stdout - 1st argument)\n"
					 "    mov.l msg_addr, r5   ! r5 = pointer to msg (2nd argument, loaded from literal pool)\n"
					 "    mov   #len, r6       ! r6 = length of string (3rd argument)\n"
					 "    mov   #4, r3         ! r3 = 4 (Linux SH syscall number for sys_write)\n"
					 "    trapa #0x13          ! Trap 0x13 = 3-argument Linux syscall on SuperH\n"
					 "\n"
					 "    ! sys_exit(int status)\n"
					 "    mov   #0, r4         ! r4 = 0 (exit status - 1st argument)\n"
					 "    mov   #1, r3         ! r3 = 1 (Linux SH syscall number for sys_exit)\n"
					 "    trapa #0x11          ! Trap 0x11 = 1-argument Linux syscall on SuperH\n"
					 "\n"
					 ".align 4                 ! 32-bit values in the literal pool must be 4-byte aligned\n"
					 "msg_addr:\n"
					 "    .long msg\n";

static const char multiline_prefix[] = ""
				       "label:\n"
				       "nop\n"
				       "nop\n"
				       "labelA:\n"
				       "call labelA\n";

static const char nest[] = ""
			   ".arch x86\n"
			   ".bits 32\n"
			   "\n"
			   ".set yes, 1\n"
			   ".set no, 0\n"
			   "\n"
			   ".if yes == 1\n"
			   "  add ecx, 0x2\n"
			   "  .if no\n"
			   "    nop\n"
			   "  .endif\n"
			   ".endif\n"
			   "\n"
			   ".if no\n"
			   "  add ecx, 0x5\n"
			   ".else\n"
			   "  .warning \"WARN\"\n"
			   "  sub ecx, 0x5\n"
			   ".endif\n"
			   "\n"
			   "add ebx, 1\n"
			   "\n"
			   "mov ecx, 2\n"
			   "nop";

static const char inc_test[] = ""
			       ".arch x86\n"
			       ".bits 32\n"
			       "\n"
			       "nop\n"
			       "sub eax, 0x3\n"
			       "inc ecx";

static const char include_fmt[] = ""
				  ".arch x86\n"
				  ".bits 32\n"
				  ".include \"%s/inc_test.asm\"\n"
				  "\n"
				  "mov ebx, 0\n"
				  "int 0x80\n"
				  "ret\n";

static const AssemblerTest syntax_tests[] = {
	{ ".quad little endian", ".quad 0x0102030405060708, -1", "0807060504030201ffffffffffffffff", NULL },
	{ ".quad big endian", ".quad 0x0102030405060708", "0102030405060708", NULL, "arm", 32, 0, true },
	{ "thumb cmp unencodable immediate", "cmp r0, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'cmp r0, 0x101': invalid instruction", "arm", 16 },
	{ "thumb movs unencodable immediate", "movs r0, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'movs r0, 0x101': invalid instruction", "arm", 16 },
	{ "thumb adds unencodable immediate", "adds r0, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'adds r0, 0x101': invalid instruction", "arm", 16 },
	{ "thumb and unencodable immediate", "and r0, r1, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'and r0, r1, 0x101': invalid instruction", "arm", 16 },
	{ "thumb encodable immediates", "add r0, r1, 0x101; adc r0, r1, 1; and r0, r1, 1; bic r0, r1, 1; cmn r0, 1; cmp r0, 0x100; mov r0, 0x101; mov.w r0, 1; sub r0, r1, 0x101", "01f2011041f1010001f0010021f0010010f1010fb0f5807f40f201104ff00100a1f20110", NULL, "arm", 16 },
	{ "thumb add unencodable immediate in addw", "add r0, r1, 0x1001", NULL, "ERROR: assembler: line 1: cannot assemble 'add r0, r1, 0x1001': invalid instruction", "arm", 16 },
	{ "thumb adc unencodable immediate", "adc r0, r1, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'adc r0, r1, 0x101': invalid instruction", "arm", 16 },
	{ "thumb bic unencodable immediate", "bic r0, r1, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'bic r0, r1, 0x101': invalid instruction", "arm", 16 },
	{ "thumb cmn unencodable immediate", "cmn r0, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'cmn r0, 0x101': invalid instruction", "arm", 16 },
	{ "thumb mov unencodable immediate", "mov r0, 0x12345", NULL, "ERROR: assembler: line 1: cannot assemble 'mov r0, 0x12345': invalid instruction", "arm", 16 },
	{ "thumb subs unencodable immediate", "subs r0, 0x101", NULL, "ERROR: assembler: line 1: cannot assemble 'subs r0, 0x101': invalid instruction", "arm", 16 },
	{ "thumb sub unencodable immediate in subw", "sub r0, r1, 0x1001", NULL, "ERROR: assembler: line 1: cannot assemble 'sub r0, r1, 0x1001': invalid instruction", "arm", 16 },
	{ "; separates statements", "nop; int3\n", "90cc", NULL },
	{ "; in a comment", "nop\nint3 # comment; still a comment\n", "90cc", NULL },
	{ "; in a multi-line source", "a: nop; b: int3\n\tjmp a; jmp b\n", "90ccebfcebfb", NULL },
	{ "; in strings and char constants", ".ascii \"a;b\"\n.byte ';'; nop\n", "613b623b90", NULL },
	{ "; in a macro body", ".macro M\n\tnop; int3\n.endm\nM; M\n", "90cc90cc", NULL },
	{ "lone quote after a name", ".byte a', 1", NULL, "ERROR: assembler: line 1: unknown symbol 'a' in 'a''" },
	{ "escaped quote in an instruction", "push \"A\\\"B\"", "6841224200", NULL },
	{ "literal too big for 32 bits", "ldr r0, =0x100000000", NULL, "ERROR: assembler: line 1: the literal 0x100000000 does not fit in 32 bits", "arm", 32 },
	{ "negative 32-bit literal", "ldr r0, =-0x80000000", "04001fe500000080", NULL, "arm", 32 },
	{ "conditional literal load", "ldreq r0, =0x1234; ldrhs r2, =0x10", "00009f0500209f253412000010000000", NULL, "arm", 32 },
};

bool test_assembler_syntax(void) {
	mu_assert_true(check_assembler_tests(syntax_tests, RZ_ARRAY_SIZE(syntax_tests)), "syntax");
	mu_end;
}

static const AssemblerTest conditionals_tests[] = {
	{ "multiline", ".set A, 1\n.if A\n\tnop\n.else\n\tint3\n.endif\n", "90", NULL },
	{ ".if error line", "nop\n.if 1\nnop\n", NULL, "ERROR: assembler: line 2: missing .endif for .if" },
	{ ".if .else .endif nested", ".set yes, 1; .set no, 0; .if yes == 1; add ecx, 2; .if no; nop; .endif; .endif; .if no; add ecx, 5; .else; sub ecx, 5; .endif", "83c10283e905", NULL },
	{ ".elseif", ".set A, 2; .if A == 1; nop; .elseif A == 2; int3; .elseif A == 2; ret; .else; hlt; .endif", "cc", NULL },
	{ ".ifeq .ifne .ifgt .ifge .iflt .ifle", ".set A, -1; .ifeq A + 1; nop; .endif; .ifne A; int3; .endif; .ifgt A; hlt; .endif; .ifge A; hlt; .endif; .iflt A; ret; .endif; .ifle A; leave; .endif", "90ccc3c9", NULL },
	{ ".ifdef .ifndef .ifnotdef", "lab: .ifdef lab; nop; .endif; .ifndef nolab; int3; .endif; .ifnotdef lab; ret; .endif; .ifdef later; hlt; .endif; later:", "90cc", NULL },
	{ ".ifb .ifnb .ifc .ifnc .ifeqs .ifnes", ".ifb ; nop; .endif; .ifnb x; int3; .endif; .ifc 'a b','a b'; ret; .endif; .ifnc abc,ABC; leave; .endif; .ifeqs \"a\\x41\",\"aA\"; hlt; .endif; .ifnes \"a\",\"a\"; int3; .endif", "90ccc3c9f4", NULL },
	{ "false block is not parsed", ".if 0; .unknown; bogus instruction; .include \"missing.inc\"; .error \"no\"; .endif; nop", "90", NULL },
	{ ".if with a label", "lab: .if lab; nop; .endif", NULL, "ERROR: assembler: line 1: 'lab' is not a constant in 'lab'" },
	{ ".if without .endif", ".if 1; nop", NULL, "ERROR: assembler: line 1: missing .endif for .if" },
	{ ".endif without .if", "nop; .endif", NULL, "ERROR: assembler: line 1: .endif without .if" },
	{ ".else twice", ".if 1; .else; .else; .endif", NULL, "ERROR: assembler: line 1: duplicate .else" },
	{ ".error", ".error \"stop here\"; nop", NULL, "ERROR: assembler: line 1: stop here" },
	{ ".err", ".err", NULL, "ERROR: assembler: line 1: .err encountered" },
	{ ".warning", ".warning \"careful\"; nop", "90", "WARNING: assembler: line 1: careful" },
};

bool test_assembler_conditionals(void) {
	mu_assert_true(check_assembler_tests(conditionals_tests, RZ_ARRAY_SIZE(conditionals_tests)), "conditionals");
	mu_end;
}

static const AssemblerTest macros_tests[] = {
	{ "label before .endm", ".macro M; nop; x: .endm; M; jmp x", "90ebfe", NULL },
	{ "macro error line", ".macro M\n\tbogus\n.endm\nnop\nM\n", NULL, "ERROR: assembler: line 5: cannot assemble 'bogus': invalid instruction" },
	{ ".macro parameters and defaults", ".macro sys nr, arg1=0; mov eax, \\nr; mov ebx, \\arg1; int 0x80; .endm; sys 4, 1; sys nr=1", "b804000000bb01000000cd80b801000000bb00000000cd80", NULL },
	{ ".macro space separated and case insensitive", ".MACRO M a b; mov eax, \\a; mov ebx, \\b; .ENDM; m 1 2", "b801000000bb02000000", NULL },
	{ ".macro \\@ unique labels", ".macro delay; loop\\@: dec ecx; jnz loop\\@; .endm; delay; delay", "4975fd4975fd", NULL },
	{ ".macro \\() and quoted argument", ".macro M a, t; .byte \\a\\()0; .asciz \"\\t\"; .endm; M 3, \"hi, you\"", "1e68692c20796f7500", NULL },
	{ ".macro vararg", ".macro M a, r:vararg; .byte \\a, \\r; .endm; M 1, 2, 3, 4", "01020304", NULL },
	{ ".macro recursion and .exitm", ".macro sum from=0, to=3; .byte \\from; .if \\to - \\from; sum \"(\\from+1)\", \\to; .exitm; .endif; .byte 0xff; .endm; sum", "00010203ff", NULL },
	{ ".macro overrides an instruction", ".macro nop; int3; .endm; nop", "cc", NULL },
	{ ".purgem", ".macro M; nop; .endm; M; .purgem M; M", NULL, "ERROR: assembler: line 1: cannot assemble 'M': invalid instruction" },
	{ ".macro missing required argument", ".macro M a, b:req; mov eax, \\b; .endm; M 1", NULL, "ERROR: assembler: line 1: m: missing value for the required parameter 'b'" },
	{ ".macro without .endm", ".macro M; nop", NULL, "ERROR: assembler: line 1: missing .endm for .macro m" },
	{ ".endm without .macro", ".endm", NULL, "ERROR: assembler: line 1: .endm without .macro" },
	{ ".macro infinite recursion", ".macro R; R; .endm; R", NULL, "ERROR: assembler: line 1: r: macros nested too deeply (max 100)" },
};

bool test_assembler_macros(void) {
	mu_assert_true(check_assembler_tests(macros_tests, RZ_ARRAY_SIZE(macros_tests)), "macros");
	mu_end;
}

static const AssemblerTest repeats_tests[] = {
	{ ".rept maximum count", ".rept 0xffff; .endr; nop", "90", NULL },
	{ ".rept count too big", ".rept 0x10000; nop; .endr", NULL, "ERROR: assembler: line 1: .rept: the count 65536 is bigger than 65535" },
	{ "labels before .endr", ".rept 2; nop; a\\+: b\\+: .endr; jmp b1", "9090ebfe", NULL },
	{ "multiline", ".irp r, eax, ebx\n\tpush \\r\n.endr\n.rept 2\n\tnop\n.endr\n", "50539090", NULL },
	{ ".rept", ".set N, 2; .rept N * 2; .byte \\+; .endr; .rept 0; int3; .endr", "00010203", NULL },
	{ ".rept nested", ".rept 2; .rept 3; nop; .endr; int3; .endr", "909090cc909090cc", NULL },
	{ ".rept negative count", ".rept -1; nop; .endr; int3", "cc", "WARNING: assembler: line 1: negative count for .rept, the block is ignored" },
	{ ".irp", ".irp r, eax, ebx, ecx; push \\r; .endr; .irp r eax ebx; pop \\r; .endr", "505351585b", NULL },
	{ ".irp nested with \\+ and \\()", ".irp n, 1, 2; .irp m, 3, 4; .byte \\n\\m, \\n\\()0, \\+; .endr; .endr", "0d0a000e0a00171401181401", NULL },
	{ ".irp with conditionals", ".irp n, 0, 1, 2; .if \\n == 1; int3; .else; nop; .endif; .endr", "90cc90", NULL },
	{ ".rept and .irp in a macro", ".macro M c; .rept \\c; nop; .endr; .irp x, 1, 2; .byte \\c, \\x; .endr; .exitm; int3; .endm; M 2", "909002010202", NULL },
	{ ".rept without .endr", ".rept 2; nop", NULL, "ERROR: assembler: line 1: missing .endr for .rept" },
	{ ".endr without .rept", ".endr", NULL, "ERROR: assembler: line 1: .endr without .rept, .irp or .irpc" },
	{ ".irpc", ".irpc c, 123; .byte \\c, \\+; .endr", "010002010302", NULL },
	{ ".irpc quoted", ".irpc c \"a b\"; .ascii \"\\c\"; .endr", "612062", NULL },
	{ ".irpc without characters", ".irpc c; .byte 1\\c; .endr", "01", NULL },
	{ ".irpc nested with .irp", ".irp r, 1, 2; .irpc c, 34; .byte \\r\\c; .endr; .endr", "0d0e1718", NULL },
	{ ".irpc in a macro", ".macro M s; .irpc c, \\s; .byte \\c; .endr; .endm; M 579", "050709", NULL },
	{ ".irpc missing closing quote", ".irpc c, \"ab; .endr", NULL, "ERROR: assembler: line 1: missing closing \"" },
	{ ".irpc extra characters", ".irpc c, ab cd; .endr", NULL, "ERROR: assembler: line 1: .irpc: unexpected 'cd' after the characters" },
	{ ".irpc without .endr", ".irpc c, ab", NULL, "ERROR: assembler: line 1: missing .endr for .irpc" },
};

bool test_assembler_repeats(void) {
	mu_assert_true(check_assembler_tests(repeats_tests, RZ_ARRAY_SIZE(repeats_tests)), "repeats");
	mu_end;
}

/**
 * \brief Writes \p content to \p dir/\p name.
 */
static bool write_file(const char *dir, const char *name, const char *content) {
	char *path = rz_str_newf("%s/%s", dir, name);
	bool ok = path && rz_file_dump(path, (const ut8 *)content, (int)strlen(content), false);
	free(path);
	return ok;
}

/**
 * \brief Removes \p dir/\p name.
 */
static void remove_file(const char *dir, const char *name) {
	char *path = rz_str_newf("%s/%s", dir, name);
	rz_file_rm(path);
	free(path);
}

/**
 * The included files are written in a temporary directory.
 */
bool test_assembler_include(void) {
	char *tmp = rz_file_tmpdir();
	char *dir = rz_str_newf("%s" RZ_SYS_DIR "rz-asm-include-%d", tmp, rz_sys_getpid());
	free(tmp);
	mu_assert_notnull(dir, "temporary directory name");
	char *sub = rz_str_newf("%s/sub", dir);
	mu_assert_true(sub && rz_sys_mkdirp(sub), "temporary directory");
	mu_assert_true(write_file(dir, "simple.S", simple_x86_32) &&
			write_file(dir, "label.S", single_label_x86_32) &&
			write_file(dir, "arm.S", hello_world_arm_16) &&
			write_file(dir, "inc_test.asm", inc_test) &&
			write_file(dir, "outer.S", ".include \"sub/inner.S\"\nint3\n") &&
			write_file(dir, "sub/inner.S", "nop\n"),
		"included files");

	char *simple = rz_str_newf("nop; .include \"%s/simple.S\"; nop", dir);
	char *label = rz_str_newf(".include \"%s/label.S\"; jmp head", dir);
	char *arm = rz_str_newf(".include \"%s/arm.S\"", dir);
	char *arm_log = rz_str_newf("ERROR: assembler: %s/arm.S: line 1: unknown directive '.syntax' for x86", dir);
	char *missing = rz_str_newf(".include \"%s/missing.S\"", dir);
	char *missing_log = rz_str_newf("ERROR: assembler: line 1: .include: cannot read '%s/missing.S'", dir);
	char *outer = rz_str_newf(".include \"%s/outer.S\"", dir);
	char *program = rz_str_newf(include_fmt, dir);
	const AssemblerTest tests[] = {
		{ .name = ".include", .source = simple, .bytes = "90b801000000bb00000000cd8090" },
		{ .name = ".include label", .source = label, .bytes = "b905000000e2feb801000000bb00000000cd80ebf0" },
		{ .name = ".include error in the included file", .source = arm, .log = arm_log },
		{ .name = ".include missing file", .source = missing, .log = missing_log },
		{ .name = ".include unquoted", .source = ".include simple.S", .log = "ERROR: assembler: line 1: .include: expected a quoted file name but got 'simple.S'" },
		{ .name = ".include relative to the included file", .source = outer, .bytes = "90cc" },
		{ .name = "include.asm", .source = program, .bytes = "9083e80341bb00000000cd80c3" },
	};
	const bool ok = check_assembler_tests(tests, RZ_ARRAY_SIZE(tests));

	free(simple);
	free(label);
	free(arm);
	free(arm_log);
	free(missing);
	free(missing_log);
	free(outer);
	free(program);
	remove_file(dir, "simple.S");
	remove_file(dir, "label.S");
	remove_file(dir, "arm.S");
	remove_file(dir, "inc_test.asm");
	remove_file(dir, "outer.S");
	remove_file(dir, "sub/inner.S");
	rz_file_rm(sub);
	rz_file_rm(dir);
	free(sub);
	free(dir);
	mu_assert_true(ok, "include");
	mu_end;
}

static const AssemblerTest char_tests[] = {
	{ "char constants", ".byte 'a', 'A', '0', ';', '#', ' ', ','", "614130"
								       "3b23202c",
		NULL },
	{ "char escapes", ".byte '\\n', '\\t', '\\\\', '\\'', '\\\"', '\\0', '\\101', '\\x41'", "0a095c2722004141", NULL },
	{ "char expressions", ".short 'a' + 1, 'a' << 8 | 'b'", "62006261", NULL },
	{ "char in .set and .if", ".set C, 'z'; .if C == 'z'; nop; .endif", "90", NULL },
	{ "char in .irpc", ".irpc c, abc; .byte '\\c'; .endr", "616263", NULL },
	{ "char in an instruction", "mov al, 'a'; cmp byte [eax], ' '", "b061803820", NULL },
	{ "quote inside a string", ".ascii \"it's\"; .byte 'x'", "6974277378", NULL },
	{ "char constant too long", ".byte 'ab'", NULL, "ERROR: assembler: line 1: invalid expression ''ab'': syntax error at line 1 column 1" },
	{ "char octal escape out of range", ".byte '\\777'", NULL, "ERROR: assembler: line 1: invalid expression ''\\777'': syntax error at line 1 column 1" },
	{ "char constant unterminated", ".byte 'a", NULL, "ERROR: assembler: line 1: missing closing '" },
#if WITH_GPL
	{ "quote after a name is a prime", "ex af, af'; nop", "0800", NULL, "z80", 8 },
#endif
};

static const AssemblerTest address_tests[] = {
	{ "output at the end of the address space", "nop; nop", "9090", NULL, NULL, 0, 0xfffffffffffffffeull },
	{ "output past the end of the address space", "nop; nop; nop", NULL, "ERROR: assembler: the output (0x3 bytes at 0xfffffffffffffffe) does not fit the address space", NULL, 0, 0xfffffffffffffffeull },
	{ "literal pool past the end of the address space", "ldr x0, =1", NULL, "ERROR: assembler: the output (0x10 bytes at 0xfffffffffffffff8) does not fit the address space", "arm", 64, 0xfffffffffffffff8ull },
};

bool test_assembler_address_space(void) {
	mu_assert_true(check_assembler_tests(address_tests, RZ_ARRAY_SIZE(address_tests)), "address space");
	mu_end;
}

#if WITH_GPL
static const char program_z80[] = ""
				  "start:\n"
				  "\tld hl, msg\n"
				  "\tld b, 2\n"
				  "\tcall print\n"
				  "\tjp start\n"
				  "print:\n"
				  "\tld a, [hl]\n"
				  "\tout [0x10], a\n"
				  "\tinc hl\n"
				  "\tdjnz 0xfa\n"
				  "\tret\n"
				  "msg:\n"
				  "\tdb \"hi\", 0\n"
				  "\tdw start\n";
#endif

static const AssemblerTest program_tests[] = {
	{ .name = "simple.x86.32.S", .source = simple_x86_32, .bytes = "b801000000bb00000000cd80", .arch = "x86", .bits = 32 },
	{ .name = "single_label.x86.32.S", .source = single_label_x86_32, .bytes = "b905000000e2feb801000000bb00000000cd80", .arch = "x86", .bits = 32 },
	{ .name = "single_label2.x86.32.S", .source = single_label2_x86_32, .bytes = "b905000000b801000000bb00000000e2efcd80c3", .arch = "x86", .bits = 32 },
	{ .name = "hello_world.x86.32.S", .source = hello_world_x86_32, .bytes = "b804000000bb01000000b922000000ba30000000cd80b801000000bb00000000cd8048656c6c6f20776f726c64210a000d000000", .arch = "x86", .bits = 32 },
	{ .name = "hello_world.arm.16.S", .source = hello_world_arm_16, .bytes = "012003490e22042700df0020012700df1400000048656c6c6f2c20576f726c64210a", .arch = "arm", .bits = 16 },
	{ .name = "hello_world.arm.64.S", .source = hello_world_arm_64, .bytes = "200080d2e1000058c20180d2080880d2010000d4000080d2a80b80d2010000d4280000000000000048656c6c6f2c20576f726c64210a", .arch = "arm", .bits = 64 },
	{ .name = "hello_world.mips.64.S", .source = hello_world_mips_64, .bytes = "01000424200005240e000624711702240c00000000000424aa1702240c00000048656c6c6f2c20576f726c64210a", .arch = "mips", .bits = 64 },
	{ .name = "hello_world.mips.64.S big endian", .source = hello_world_mips_64, .bytes = "24040001240500202406000e240217710000000c24040000240217aa0000000c48656c6c6f2c20576f726c64210a", .arch = "mips", .bits = 64, .big_endian = true },
	{ .name = "hello_world.mips32r2.32.S", .source = hello_world_mips32r2_32, .bytes = "01000424200005240e000624891302240c00000000000424c21302240c00000048656c6c6f2c20576f726c64210a", .arch = "mips", .bits = 32 },
	{ .name = "hello_world.mips32r2.32.S big endian", .source = hello_world_mips32r2_32, .bytes = "24040001240500202406000e240213890000000c24040000240213c20000000c48656c6c6f2c20576f726c64210a", .arch = "mips", .bits = 32, .big_endian = true },
#if WITH_GPL
	{ .name = "program.z80.asm", .source = program_z80, .bytes = "2112000602cd0b00c300007ed3102310fac96869000000", .arch = "z80", .bits = 8 },
#endif
	{ .name = "hello_world.sh4.32.S", .source = hello_world_sh4_32, .bytes = "01e403d50ee604e313c300e401e311c31400000048656c6c6f2c20576f726c64210a", .arch = "sh", .bits = 32 },
	{ .name = "multiline_prefix.asm", .source = multiline_prefix, .bytes = "9090e8fbffffff" },
	{ .name = "nest.asm", .source = nest, .bytes = "83c10283e90583c301b90200000090", .log = "WARNING: assembler: line 17: WARN" },
};

bool test_assembler_programs(void) {
	mu_assert_true(check_assembler_tests(program_tests, RZ_ARRAY_SIZE(program_tests)), "programs");
	mu_end;
}

bool test_assembler_char_constants(void) {
	mu_assert_true(check_assembler_tests(char_tests, RZ_ARRAY_SIZE(char_tests)), "char constants");
	mu_end;
}

/**
 * \brief An instruction that must assemble back to its bytes from its disassembly.
 */
typedef struct {
	const char *bytes; ///< the encoding in hex
	ut64 pc; ///< the address of the instruction
} RoundTripTest;

/**
 * \brief Disassembles each instruction of \p tests, assembles the text at the
 * same address and checks that the bytes are the same.
 *
 * The bytes are little endian: with \p big_endian each 32 bit word is reversed
 * (only for architectures whose instructions are 32 bit wide).
 */
static bool check_round_trip(const char *arch, int bits, bool big_endian, const RoundTripTest *tests, size_t n_tests) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_setup(a, arch, bits, big_endian), "rz_asm_setup");
	for (size_t i = 0; i < n_tests; i++) {
		ut8 buf[16];
		int size = rz_hex_str2bin(tests[i].bytes, buf);
		mu_assert_true(size > 0 && (!big_endian || !(size % 4)), tests[i].bytes);
		for (int w = 0; big_endian && w < size; w += 4) {
			rz_write_be32(buf + w, rz_read_le32(buf + w));
		}
		char *expected = rz_hex_bin2strdup(buf, size);
		RzAsmOp op = { 0 };
		rz_asm_op_init(&op);
		rz_asm_set_pc(a, tests[i].pc);
		mu_assert_eq(rz_asm_disassemble(a, &op, buf, size), size, tests[i].bytes);
		char *text = rz_str_dup(rz_asm_op_get_asm(&op));
		rz_asm_op_fini(&op);

		rz_strbuf_init(&logs);
		RzAssemblerOutput *out = rz_asm_assemble_source(a, text);
		char *hex = out ? rz_hex_bin2strdup(out->bytes, (int)out->size) : NULL;
		rz_assembler_output_free(out);
		char *log = rz_strbuf_drain_nofree(&logs);
		char *msg = rz_str_newf("%s (%s at 0x%" PFMT64x "%s): %s", text, expected, tests[i].pc, big_endian ? ", big endian" : "", log);
		mu_assert_notnull(hex, msg);
		mu_assert_streq(hex, expected, msg);
		free(msg);
		free(expected);
		free(log);
		free(hex);
		free(text);
	}
	rz_asm_free(a);
	return true;
}

/**
 * The encodings of the disassembly tests of test/db/asm/arm_32, except
 * `cpsid aif` (c00f0cf1), which sets bits that should be zero: its
 * canonical encoding is c0010cf1.
 */
static const RoundTripTest round_trip_arm_32[] = {
	{ "06005711", 0 }, // cmpne r7, r6
	{ "930402e0", 0 }, // mul r2, r3, r4
	{ "960206e0", 0 }, // mul r6, r6, r2
	{ "910210e0", 0 }, // muls r0, r1, r2
	{ "0420c3e7", 0 }, // strb r2, [r3, r4]
	{ "0620c3e5", 0 }, // strb r2, [r3, 6]
	{ "b45082e1", 0 }, // strh r5, [r2, r4]
	{ "00108100", 0 }, // addeq r1, r1, r0
	{ "02118100", 0 }, // addeq r1, r1, r2, lsl 2
	{ "0c108110", 0 }, // addne r1, r1, ip
	{ "00118110", 0 }, // addne r1, r1, r0, lsl 2
	{ "2a00a1e2", 0 }, // adc r0, r1, 0x2a
	{ "2a00b1e2", 0 }, // adcs r0, r1, 0x2a
	{ "2a0091e2", 0 }, // adds r0, r1, 0x2a
	{ "30ca8ce2", 0 }, // add ip, ip, 48, 20
	{ "30208fe2", 0x2000 }, // add r2, pc, 0x30
	{ "1cd04de2", 0 }, // sub sp, sp, 0x1c
	{ "056047e0", 0 }, // sub r6, r7, r5
	{ "056057e0", 0 }, // subs r6, r7, r5
	{ "27504fe2", 0x1000 }, // sub r5, pc, 0x27
	{ "06504fe0", 0x1000 }, // sub r5, pc, r6
	{ "06508fe0", 0x1000 }, // add r5, pc, r6
	{ "0c6066e2", 0 }, // rsb r6, r6, 0xc
	{ "056067e0", 0 }, // rsb r6, r7, r5
	{ "056077e0", 0 }, // rsbs r6, r7, r5
	{ "0c60e6e2", 0 }, // rsc r6, r6, 0xc
	{ "0560e7e0", 0 }, // rsc r6, r7, r5
	{ "0560f7e0", 0 }, // rscs r6, r7, r5
	{ "0c60c6e2", 0 }, // sbc r6, r6, 0xc
	{ "0560c7e0", 0 }, // sbc r6, r7, r5
	{ "0560d7e0", 0 }, // sbcs r6, r7, r5
	{ "01000002", 0 }, // andeq r0, r0, 1
	{ "02310502", 0 }, // andeq r3, r5, -0x80000000
	{ "02300310", 0 }, // andne r3, r3, r2
	{ "07c00c10", 0 }, // andne ip, ip, r7
	{ "cc0fa001", 0 }, // asreq r0, ip, 31
	{ "c40fa011", 0 }, // asrne r0, r4, 31
	{ "0000000a", 0 }, // beq 8
	{ "0730c303", 0 }, // biceq r3, r3, 7
	{ "3e06001b", 0 }, // blne 0x1900
	{ "3e0600eb", 0 }, // bl 0x1900
	{ "3e0600ea", 0 }, // b 0x1900
	{ "3e0600ea", 0x1000 }, // b 0x2900
	{ "3e06000a", 0 }, // beq 0x1900
	{ "3e06001a", 0 }, // bne 0x1900
	{ "3e06002a", 0 }, // bhs 0x1900
	{ "3e06003a", 0 }, // blo 0x1900
	{ "3e06004a", 0 }, // bmi 0x1900
	{ "3e06005a", 0 }, // bpl 0x1900
	{ "3e06006a", 0 }, // bvs 0x1900
	{ "3e06007a", 0 }, // bvc 0x1900
	{ "3e06008a", 0 }, // bhi 0x1900
	{ "3e06009a", 0 }, // bls 0x1900
	{ "3e0600aa", 0 }, // bge 0x1900
	{ "3e0600ba", 0 }, // blt 0x1900
	{ "3e0600ca", 0 }, // bgt 0x1900
	{ "3e0600da", 0 }, // ble 0x1900
	{ "1eff2f01", 0 }, // bxeq lr
	{ "1eff2f11", 0 }, // bxne lr
	{ "1a5f6f11", 0 }, // clzne r5, sl
	{ "40005a01", 0 }, // cmpeq sl, r0, asr 32
	{ "01202202", 0 }, // eoreq r2, r2, 1
	{ "03002010", 0 }, // eorne r0, r0, r3
	{ "230c2010", 0 }, // eorne r0, r0, r3, lsr 24
	{ "03001209", 0 }, // ldmdbeq r2, {r0, r1}
	{ "0f009308", 0 }, // ldmeq r3, {r0, r1, r2, r3}
	{ "07009508", 0 }, // ldmeq r5, {r0, r1, r2}
	{ "03009608", 0 }, // ldmeq r6, {r0, r1}
	{ "01505705", 0 }, // ldrbeq r5, [r7, -1]
	{ "dc208311", 0 }, // ldrdne r2, r3, [r3, ip]
	{ "b4001b05", 0 }, // ldreq r0, [fp, -0xb4]
	{ "b0009301", 0 }, // ldrheq r0, [r3, r0]
	{ "0111a011", 0 }, // lslne r1, r1, 2
	{ "2008a001", 0 }, // lsreq r0, r0, 16
	{ "a004a011", 0 }, // lsrne r0, r0, 9
	{ "95072700", 0 }, // mlaeq r7, r5, r7, r0
	{ "91232310", 0 }, // mlane r3, r1, r3, r2
	{ "0a00a001", 0 }, // moveq r0, sl
	{ "0900a011", 0 }, // movne r0, sb
	{ "93000310", 0 }, // mulne r3, r3, r0
	{ "1500e003", 0 }, // mvneq r0, 0x15
	{ "0201e003", 0 }, // mvneq r0, -0x80000000
	{ "03508501", 0 }, // orreq r5, r5, r3
	{ "a2608601", 0 }, // orreq r6, r6, r2, lsr 1
	{ "02318303", 0 }, // orreq r3, r3, -0x80000000
	{ "110c8011", 0 }, // orrne r0, r0, r1, lsl ip
	{ "03108111", 0 }, // orrne r1, r1, r3
	{ "04f09d04", 0 }, // popeq {pc}
	{ "1080bd08", 0 }, // popeq {r4, pc}
	{ "3080bd08", 0 }, // popeq {r4, r5, pc}
	{ "3880bd08", 0 }, // popeq {r3, r4, r5, pc}
	{ "f080bd08", 0 }, // popeq {r4, r5, r6, r7, pc}
	{ "f880bd08", 0 }, // popeq {r3, r4, r5, r6, r7, pc}
	{ "f885bd08", 0 }, // popeq {r3, r4, r5, r6, r7, r8, sl, pc}
	{ "f88fbd08", 0 }, // popeq {r3, r4, r5, r6, r7, r8, sb, sl, fp, pc}
	{ "333fbf06", 0 }, // reveq r3, r3
	{ "07c06100", 0 }, // rsbeq ip, r1, r7
	{ "06606010", 0 }, // rsbne r6, r0, r6
	{ "0c008008", 0 }, // stmeq r0, {r2, r3}
	{ "07008c08", 0 }, // stmeq ip, {r0, r1, r2}
	{ "0f008c08", 0 }, // stmeq ip, {r0, r1, r2, r3}
	{ "01c04205", 0 }, // strbeq ip, [r2, -1]
	{ "0030c505", 0 }, // strbeq r3, [r5]
	{ "f020c401", 0 }, // strdeq r2, r3, [r4]
	{ "f045c801", 0 }, // strdeq r4, r5, [r8, 0x50]
	{ "04300505", 0 }, // streq r3, [r5, -4]
	{ "30110b05", 0 }, // streq r1, [fp, -0x130]
	{ "b2334b11", 0 }, // strhne r3, [fp, -0x32]
	{ "b8334b01", 0 }, // strheq r3, [fp, -0x38]
	{ "b010c001", 0 }, // strheq r1, [r0]
	{ "b3108211", 0 }, // strhne r1, [r2, r3]
	{ "20c04002", 0 }, // subeq ip, r0, 0x20
	{ "c6604310", 0 }, // subne r6, r3, r6, asr 1
	{ "03504510", 0 }, // subne r5, r5, r3
	{ "0000000f", 0 }, // svceq 0
	{ "9347a510", 0 }, // umlalne r4, r5, r3, r7
	{ "7010ef06", 0 }, // uxtbeq r1, r0
	{ "7000ff06", 0 }, // uxtheq r0, r0
	{ "000b800d", 0 }, // vstreq d0, [r0]
	{ "8374211b", 0xff7a46ec }, // blne 0x1900
	{ "2a00a0e3", 0 }, // mov r0, 0x2a
	{ "0010b0e3", 0 }, // movs r1, 0
	{ "0011b0e3", 0 }, // movs r1, 0, 2
	{ "011fb0e3", 0 }, // movs r1, 1, 30
	{ "0410b0e3", 0 }, // movs r1, 4
	{ "0111b0e3", 0 }, // movs r1, 0x40000000
	{ "0211b0e3", 0 }, // movs r1, -0x80000000
	{ "2a00b0e3", 0 }, // movs r0, 0x2a
	{ "2af0a0e3", 0 }, // mov pc, 0x2a
	{ "2af0b0e3", 0 }, // movs pc, 0x2a
	{ "0610a0e1", 0 }, // mov r1, r6
	{ "0610b0e1", 0 }, // movs r1, r6
	{ "343001e3", 0 }, // movw r3, 0x1034
	{ "023040e3", 0 }, // movt r3, 2
	{ "040033e1", 0 }, // teq r3, r4
	{ "000080e5", 0 }, // str r0, [r0]
	{ "001082e5", 0 }, // str r1, [r2]
	{ "0c201be5", 0x200 }, // ldr r2, [fp, -0xc]
	{ "001097e5", 0x200 }, // ldr r1, [r7]
	{ "00f098e5", 0x200 }, // ldr pc, [r8]
	{ "031092e7", 0x200 }, // ldr r1, [r2, r3]
	{ "031292e7", 0x200 }, // ldr r1, [r2, r3, lsl 4]
	{ "a40291e7", 0 }, // ldr r0, [r1, r4, lsr 5]
	{ "c40291e7", 0 }, // ldr r0, [r1, r4, asr 5]
	{ "e40291e7", 0 }, // ldr r0, [r1, r4, ror 5]
	{ "640091e7", 0 }, // ldr r0, [r1, r4, rrx]
	{ "0020d3e5", 0 }, // ldrb r2, [r3]
	{ "d020d3e1", 0 }, // ldrsb r2, [r3]
	{ "d020f3e0", 0 }, // ldrsbt r2, [r3], 0
	{ "b000d1e1", 0 }, // ldrh r0, [r1]
	{ "f040d2e1", 0 }, // ldrsh r4, [r2]
	{ "f040f2e0", 0 }, // ldrsht r4, [r2], 0
	{ "48609fe5", 0x10660 }, // ldr r6, [pc, 0x48]
	{ "10201fe5", 0x1000 }, // ldr r2, [pc, -0x10]
	{ "03909fe7", 0x1000 }, // ldr sb, [pc, r3]
	{ "10203be5", 0 }, // ldr r2, [fp, -0x10]!
	{ "040091e4", 0 }, // ldr r0, [r1], 4
	{ "0000b1e4", 0 }, // ldrt r0, [r1], 0
	{ "0400b1e4", 0 }, // ldrt r0, [r1], 4
	{ "0400f1e4", 0 }, // ldrbt r0, [r1], 4
	{ "b400f1e0", 0 }, // ldrht r0, [r1], 4
	{ "b40071e0", 0 }, // ldrht r0, [r1], -4
	{ "04f091e4", 0 }, // ldr pc, [r1], 4
	{ "04f011e4", 0 }, // ldr pc, [r1], -4
	{ "04f091e5", 0 }, // ldr pc, [r1, 4]
	{ "04f0b1e5", 0 }, // ldr pc, [r1, 4]!
	{ "08f011e5", 0 }, // ldr pc, [r1, -8]
	{ "08f031e5", 0 }, // ldr pc, [r1, -8]!
	{ "921f83e1", 0 }, // strex r1, r2, [r3]
	{ "921fc3e1", 0 }, // strexb r1, r2, [r3]
	{ "921fa3e1", 0 }, // strexd r1, r2, r3, [r3]
	{ "921fe3e1", 0 }, // strexh r1, r2, [r3]
	{ "9f3f95e1", 0 }, // ldrex r3, [r5]
	{ "d020cbe1", 0 }, // ldrd r2, r3, [fp]
	{ "9f2fbbe1", 0 }, // ldrexd r2, r3, [fp]
	{ "04b02de5", 0 }, // str fp, [sp, -4]!
	{ "04b08de4", 0 }, // str fp, [sp], 4
	{ "04b00de4", 0 }, // str fp, [sp], -4
	{ "04b02de4", 0 }, // strt fp, [sp], -4
	{ "04b0ade4", 0 }, // strt fp, [sp], 4
	{ "04b0ede4", 0 }, // strbt fp, [sp], 4
	{ "b4b0ede0", 0 }, // strht fp, [sp], 4
	{ "f040c2e1", 0 }, // strd r4, r5, [r2]
	{ "024023e0", 0 }, // eor r4, r3, r2
	{ "034023e2", 0 }, // eor r4, r3, 3
	{ "034033e2", 0 }, // eors r4, r3, 3
	{ "034833e2", 0 }, // eors r4, r3, 0x30000
	{ "033833e2", 0 }, // eors r3, r3, 0x30000
	{ "023133e2", 0 }, // eors r3, r3, -0x80000000
	{ "020001e0", 0 }, // and r0, r1, r2
	{ "020111e2", 0 }, // ands r0, r1, -0x80000000
	{ "020110e2", 0 }, // ands r0, r0, -0x80000000
	{ "420011e2", 0 }, // ands r0, r1, 0x42
	{ "420081e3", 0 }, // orr r0, r1, 0x42
	{ "420091e3", 0 }, // orrs r0, r1, 0x42
	{ "0240c3e1", 0 }, // bic r4, r3, r2
	{ "0240d3e1", 0 }, // bics r4, r3, r2
	{ "7310efe6", 0 }, // uxtb r1, r3
	{ "7314efe6", 0 }, // uxtb r1, r3, ror 8
	{ "7310ffe6", 0 }, // uxth r1, r3
	{ "7314ffe6", 0 }, // uxth r1, r3, ror 8
	{ "7310e2e6", 0 }, // uxtab r1, r2, r3
	{ "7314e2e6", 0 }, // uxtab r1, r2, r3, ror 8
	{ "7310f2e6", 0 }, // uxtah r1, r2, r3
	{ "7314f2e6", 0 }, // uxtah r1, r2, r3, ror 8
	{ "7310afe6", 0 }, // sxtb r1, r3
	{ "7314afe6", 0 }, // sxtb r1, r3, ror 8
	{ "7310bfe6", 0 }, // sxth r1, r3
	{ "7310a2e6", 0 }, // sxtab r1, r2, r3
	{ "7310b2e6", 0 }, // sxtah r1, r2, r3
	{ "7310cfe6", 0 }, // uxtb16 r1, r3
	{ "7314cfe6", 0 }, // uxtb16 r1, r3, ror 8
	{ "7310c2e6", 0 }, // uxtab16 r1, r2, r3
	{ "7314c2e6", 0 }, // uxtab16 r1, r2, r3, ror 8
	{ "73108fe6", 0 }, // sxtb16 r1, r3
	{ "73148fe6", 0 }, // sxtb16 r1, r3, ror 8
	{ "731082e6", 0 }, // sxtab16 r1, r2, r3
	{ "420051e3", 0 }, // cmp r1, 0x42
	{ "420071e3", 0 }, // cmn r1, 0x42
	{ "030051e1", 0 }, // cmp r1, r3
	{ "030071e1", 0 }, // cmn r1, r3
	{ "630451e1", 0 }, // cmp r1, r3, ror 8
	{ "630471e1", 0 }, // cmn r1, r3, ror 8
	{ "04f02de5", 0x200 }, // str pc, [sp, -4]!
	{ "04302de5", 0 }, // str r3, [sp, -4]!
	{ "00482de9", 0 }, // push {fp, lr}
	{ "f0472de9", 0 }, // push {r4, r5, r6, r7, r8, sb, sl, lr}
	{ "1a0080e8", 0 }, // stm r0, {r1, r3, r4}
	{ "1a00a0e8", 0 }, // stm r0!, {r1, r3, r4}
	{ "1a0000e8", 0 }, // stmda r0, {r1, r3, r4}
	{ "1a0020e8", 0 }, // stmda r0!, {r1, r3, r4}
	{ "1a0080e9", 0 }, // stmib r0, {r1, r3, r4}
	{ "1a00a0e9", 0 }, // stmib r0!, {r1, r3, r4}
	{ "1a0000e9", 0 }, // stmdb r0, {r1, r3, r4}
	{ "1a0020e9", 0 }, // stmdb r0!, {r1, r3, r4}
	{ "04b09de4", 0 }, // pop {fp}
	{ "0880bde8", 0 }, // pop {r3, pc}
	{ "1a0090e8", 0 }, // ldm r0, {r1, r3, r4}
	{ "1a00b0e8", 0 }, // ldm r0!, {r1, r3, r4}
	{ "1a0010e8", 0 }, // ldmda r0, {r1, r3, r4}
	{ "1a0030e8", 0 }, // ldmda r0!, {r1, r3, r4}
	{ "1a0010e9", 0 }, // ldmdb r0, {r1, r3, r4}
	{ "1a0030e9", 0 }, // ldmdb r0!, {r1, r3, r4}
	{ "1a0090e9", 0 }, // ldmib r0, {r1, r3, r4}
	{ "1a00b0e9", 0 }, // ldmib r0!, {r1, r3, r4}
	{ "1eff2fe1", 0 }, // bx lr
	{ "25ff2fe1", 0 }, // bxj r5
	{ "33ff2fe1", 0x100 }, // blx r3
	{ "3eff2fe1", 0x100 }, // blx lr
	{ "0ef0a0e1", 0 }, // mov pc, lr
	{ "01f080e0", 0 }, // add pc, r0, r1
	{ "01f000e0", 0 }, // and pc, r0, r1
	{ "000000fb", 0 }, // blx 0xa
	{ "3e0000eb", 0 }, // bl 0x100
	{ "3103a0e1", 0 }, // lsr r0, r1, r3
	{ "1825a0e1", 0 }, // lsl r2, r8, r5
	{ "1228a0e1", 0 }, // lsl r2, r2, r8
	{ "1228b0e1", 0 }, // lsls r2, r2, r8
	{ "3328b0e1", 0 }, // lsrs r2, r3, r8
	{ "5723a0e1", 0 }, // asr r2, r7, r3
	{ "5723b0e1", 0 }, // asrs r2, r7, r3
	{ "7723a0e1", 0 }, // ror r2, r7, r3
	{ "7723b0e1", 0 }, // rors r2, r7, r3
	{ "6320a0e1", 0 }, // rrx r2, r3
	{ "6320b0e1", 0 }, // rrxs r2, r3
	{ "a31fa0e1", 0 }, // lsr r1, r3, 31
	{ "0912e0e3", 0 }, // mvn r1, -0x70000000
	{ "0912f0e3", 0 }, // mvns r1, -0x70000000
	{ "020011e1", 0 }, // tst r1, r2
	{ "03001ce1", 0 }, // tst ip, r3
	{ "610810e1", 0 }, // tst r0, r1, ror 16
	{ "020031e1", 0 }, // teq r1, r2
	{ "020131e3", 0 }, // teq r1, -0x80000000
	{ "123f6fe1", 0 }, // clz r3, r2
	{ "000000ef", 0 }, // svc 0
	{ "9f31c7e7", 0 }, // bfc r3, 3, 5
	{ "1f30dfe7", 0 }, // bfc r3, 0, 0x20
	{ "9f8fdfe7", 0 }, // bfc r8, 0x1f, 1
	{ "1480dfe7", 0 }, // bfi r8, r4, 0, 0x20
	{ "1e22c7e7", 0 }, // bfi r2, lr, 4, 4
	{ "f3f020e3", 0 }, // dbg 3
	{ "730040e1", 0 }, // hvc 3
	{ "924321e0", 0 }, // mla r1, r2, r3, r4
	{ "924331e0", 0 }, // mlas r1, r2, r3, r4
	{ "924361e0", 0 }, // mls r1, r2, r3, r4
	{ "00200fe1", 0 }, // mrs r2, apsr
	{ "00204fe1", 0 }, // mrs r2, spsr
	{ "02f028e1", 0 }, // msr apsr_nzcvq, r2
	{ "03f029e1", 0 }, // msr cpsr_fc, r3
	{ "03f06be1", 0 }, // msr spsr_fxc, r3
	{ "03f024e1", 0 }, // msr apsr_g, r3
	{ "03f02ce1", 0 }, // msr apsr_nzcvqg, r3
	{ "03f064e1", 0 }, // msr spsr_s, r3
	{ "03f06ce1", 0 }, // msr spsr_fs, r3
	{ "03f06ee1", 0 }, // msr spsr_fsx, r3
	{ "03f026e1", 0 }, // msr cpsr_sx, r3
	{ "800008f1", 0 }, // cpsie i
	{ "110080e6", 0 }, // pkhbt r0, r0, r1
	{ "910182e6", 0 }, // pkhbt r0, r2, r1, lsl 3
	{ "d10182e6", 0 }, // pkhtb r0, r2, r1, asr 3
	{ "533004e1", 0 }, // qadd r3, r3, r4
	{ "554026e1", 0 }, // qsub r4, r5, r6
	{ "164f25e6", 0 }, // qadd16 r4, r5, r6
	{ "764f25e6", 0 }, // qsub16 r4, r5, r6
	{ "164f65e6", 0 }, // uqadd16 r4, r5, r6
	{ "764f65e6", 0 }, // uqsub16 r4, r5, r6
	{ "964f25e6", 0 }, // qadd8 r4, r5, r6
	{ "f64f25e6", 0 }, // qsub8 r4, r5, r6
	{ "964f65e6", 0 }, // uqadd8 r4, r5, r6
	{ "f64f65e6", 0 }, // uqsub8 r4, r5, r6
	{ "364f25e6", 0 }, // qasx r4, r5, r6
	{ "564f25e6", 0 }, // qsax r4, r5, r6
	{ "364f65e6", 0 }, // uqasx r4, r5, r6
	{ "564f65e6", 0 }, // uqsax r4, r5, r6
	{ "554046e1", 0 }, // qdadd r4, r5, r6
	{ "554066e1", 0 }, // qdsub r4, r5, r6
	{ "343fffe6", 0 }, // rbit r3, r4
	{ "343fbfe6", 0 }, // rev r3, r4
	{ "b43fbfe6", 0 }, // rev16 r3, r4
	{ "b43fffe6", 0 }, // revsh r3, r4
	{ "000a13f8", 0 }, // rfeda r3
	{ "000a33f8", 0 }, // rfeda r3!
	{ "000a13f9", 0 }, // rfedb r3
	{ "000a33f9", 0 }, // rfedb r3!
	{ "000a93f8", 0 }, // rfeia r3
	{ "000ab3f8", 0 }, // rfeia r3!
	{ "000a93f9", 0 }, // rfeib r3
	{ "000ab3f9", 0 }, // rfeib r3!
	{ "120f11e6", 0 }, // sadd16 r0, r1, r2
	{ "121f11e6", 0 }, // sadd16 r1, r1, r2
	{ "121f31e6", 0 }, // shadd16 r1, r1, r2
	{ "121f33e6", 0 }, // shadd16 r1, r3, r2
	{ "331f12e6", 0 }, // sasx r1, r2, r3
	{ "531f12e6", 0 }, // ssax r1, r2, r3
	{ "321f31e6", 0 }, // shasx r1, r1, r2
	{ "521f31e6", 0 }, // shsax r1, r1, r2
	{ "731f11e6", 0 }, // ssub16 r1, r1, r3
	{ "731f31e6", 0 }, // shsub16 r1, r1, r3
	{ "120f51e6", 0 }, // uadd16 r0, r1, r2
	{ "121f51e6", 0 }, // uadd16 r1, r1, r2
	{ "121f71e6", 0 }, // uhadd16 r1, r1, r2
	{ "121f73e6", 0 }, // uhadd16 r1, r3, r2
	{ "331f52e6", 0 }, // uasx r1, r2, r3
	{ "531f52e6", 0 }, // usax r1, r2, r3
	{ "321f71e6", 0 }, // uhasx r1, r1, r2
	{ "521f71e6", 0 }, // uhsax r1, r1, r2
	{ "731f51e6", 0 }, // usub16 r1, r1, r3
	{ "731f71e6", 0 }, // uhsub16 r1, r1, r3
	{ "931f12e6", 0 }, // sadd8 r1, r2, r3
	{ "921f31e6", 0 }, // shadd8 r1, r1, r2
	{ "921f33e6", 0 }, // shadd8 r1, r3, r2
	{ "f31f11e6", 0 }, // ssub8 r1, r1, r3
	{ "f31f31e6", 0 }, // shsub8 r1, r1, r3
	{ "931f52e6", 0 }, // uadd8 r1, r2, r3
	{ "931f72e6", 0 }, // uhadd8 r1, r2, r3
	{ "f31f52e6", 0 }, // usub8 r1, r2, r3
	{ "f31f72e6", 0 }, // uhsub8 r1, r2, r3
	{ "d431a4e7", 0 }, // sbfx r3, r4, 3, 5
	{ "d431e4e7", 0 }, // ubfx r3, r4, 3, 5
	{ "10f110e7", 0 }, // sdiv r0, r0, r1
	{ "12f311e7", 0 }, // sdiv r1, r2, r3
	{ "12f331e7", 0 }, // udiv r1, r2, r3
	{ "b21f81e6", 0 }, // sel r1, r1, r2
	{ "b23f81e6", 0 }, // sel r3, r1, r2
	{ "813200e1", 0 }, // smlabb r0, r1, r2, r3
	{ "c03200e1", 0 }, // smlabt r0, r0, r2, r3
	{ "a13200e1", 0 }, // smlatb r0, r1, r2, r3
	{ "e13200e1", 0 }, // smlatt r0, r1, r2, r3
	{ "113200e7", 0 }, // smlad r0, r1, r2, r3
	{ "313200e7", 0 }, // smladx r0, r1, r2, r3
	{ "9203e1e0", 0 }, // smlal r0, r1, r2, r3
	{ "9203f1e0", 0 }, // smlals r0, r1, r2, r3
	{ "820341e1", 0 }, // smlalbb r0, r1, r2, r3
	{ "c20341e1", 0 }, // smlalbt r0, r1, r2, r3
	{ "a20341e1", 0 }, // smlaltb r0, r1, r2, r3
	{ "e20341e1", 0 }, // smlaltt r0, r1, r2, r3
	{ "120341e7", 0 }, // smlald r0, r1, r2, r3
	{ "320341e7", 0 }, // smlaldx r0, r1, r2, r3
	{ "813220e1", 0 }, // smlawb r0, r1, r2, r3
	{ "c13220e1", 0 }, // smlawt r0, r1, r2, r3
	{ "513200e7", 0 }, // smlsd r0, r1, r2, r3
	{ "713200e7", 0 }, // smlsdx r0, r1, r2, r3
	{ "520341e7", 0 }, // smlsld r0, r1, r2, r3
	{ "720341e7", 0 }, // smlsldx r0, r1, r2, r3
	{ "113250e7", 0 }, // smmla r0, r1, r2, r3
	{ "313250e7", 0 }, // smmlar r0, r1, r2, r3
	{ "d13250e7", 0 }, // smmls r0, r1, r2, r3
	{ "f13250e7", 0 }, // smmlsr r0, r1, r2, r3
	{ "11f250e7", 0 }, // smmul r0, r1, r2
	{ "31f250e7", 0 }, // smmulr r0, r1, r2
	{ "11f200e7", 0 }, // smuad r0, r1, r2
	{ "31f200e7", 0 }, // smuadx r0, r1, r2
	{ "810260e1", 0 }, // smulbb r0, r1, r2
	{ "c10260e1", 0 }, // smulbt r0, r1, r2
	{ "a10260e1", 0 }, // smultb r0, r1, r2
	{ "e10260e1", 0 }, // smultt r0, r1, r2
	{ "51f200e7", 0 }, // smusd r0, r1, r2
	{ "71f200e7", 0 }, // smusdx r0, r1, r2
	{ "1520ace6", 0 }, // ssat r2, 0xd, r5
	{ "d521bfe6", 0 }, // ssat r2, 0x20, r5, asr 3
	{ "352fabe6", 0 }, // ssat16 r2, 0xc, r5
	{ "1520ede6", 0 }, // usat r2, 0xd, r5
	{ "d521ffe6", 0 }, // usat r2, 0x1f, r5, asr 3
	{ "352fece6", 0 }, // usat16 r2, 0xc, r5
	{ "931442e0", 0 }, // umaal r1, r2, r3, r4
	{ "9314a2e0", 0 }, // umlal r1, r2, r3, r4
	{ "9314b2e0", 0 }, // umlals r1, r2, r3, r4
	{ "931482e0", 0 }, // umull r1, r2, r3, r4
	{ "931492e0", 0 }, // umulls r1, r2, r3, r4
	{ "12f381e7", 0 }, // usad8 r1, r2, r3
	{ "11f381e7", 0 }, // usad8 r1, r1, r3
	{ "124381e7", 0 }, // usada8 r1, r2, r3, r4
	{ "c21101e0", 0 }, // and r1, r1, r2, asr 3
	{ "821101e0", 0 }, // and r1, r1, r2, lsl 3
	{ "a21101e0", 0 }, // and r1, r1, r2, lsr 3
	{ "e21101e0", 0 }, // and r1, r1, r2, ror 3
	{ "621001e0", 0 }, // and r1, r1, r2, rrx
	{ "521301e0", 0 }, // and r1, r1, r2, asr r3
	{ "121301e0", 0 }, // and r1, r1, r2, lsl r3
	{ "321301e0", 0 }, // and r1, r1, r2, lsr r3
	{ "721301e0", 0 }, // and r1, r1, r2, ror r3
	{ "022a82ec", 0 }, // vstmia r2, {s4, s5}
	{ "022aa2ec", 0 }, // vstmia r2!, {s4, s5}
	{ "022a8dec", 0 }, // vstmia sp, {s4, s5}
	{ "022aadec", 0 }, // vstmia sp!, {s4, s5}
	{ "040a8cec", 0 }, // vstmia ip, {s0, s1, s2, s3}
	{ "042b8cec", 0 }, // vstmia ip, {d2, d3}
	{ "020a2ced", 0 }, // vstmdb ip!, {s0, s1}
	{ "020a2ded", 0 }, // vpush {s0, s1}
	{ "020a92ec", 0 }, // vldmia r2, {s0, s1}
	{ "020ab2ec", 0 }, // vldmia r2!, {s0, s1}
	{ "020a32ed", 0 }, // vldmdb r2!, {s0, s1}
	{ "020abdec", 0 }, // vpop {s0, s1}
	{ "042bbdec", 0 }, // vpop {d2, d3}
	{ "102a12ee", 0 }, // vmov r2, s4
	{ "104a01ee", 0 }, // vmov s2, r4
	{ "621af0ee", 0 }, // vmov.f32 s3, s5
	{ "900a10ee", 0 }, // vmov r0, s1
	{ "101a00ee", 0 }, // vmov s0, r1
	{ "110b51ec", 0 }, // vmov r0, r1, d1
	{ "101b42ec", 0 }, // vmov d0, r1, r2
	{ "100a41ec", 0 }, // vmov s0, s1, r0, r1
	{ "100a51ec", 0 }, // vmov r0, r1, s0, s1
	{ "000ab6ee", 0 }, // vmov.f32 s0, 5.000000e-01
	{ "040bb7ee", 0 }, // vmov.f64 d0, 1.250000e+00
	{ "600ab0ee", 0 }, // vmov.f32 s0, s1
	{ "110121f2", 0 }, // vorr d0, d1, d1
	{ "100af1ee", 0 }, // vmrs r0, fpscr
	{ "100ae1ee", 0 }, // vmsr fpscr, r0
	{ "540102f2", 0 }, // vand q0, q1, q2
	{ "120101f2", 0 }, // vand d0, d1, d2
	{ "110100f2", 0 }, // vand d0, d0, d1
	{ "540102f3", 0 }, // veor q0, q1, q2
	{ "120101f3", 0 }, // veor d0, d1, d2
	{ "110100f3", 0 }, // veor d0, d0, d1
	{ "540132f2", 0 }, // vorn q0, q1, q2
	{ "120131f2", 0 }, // vorn d0, d1, d2
	{ "110130f2", 0 }, // vorn d0, d0, d1
	{ "540112f2", 0 }, // vbic q0, q1, q2
	{ "120111f2", 0 }, // vbic d0, d1, d2
	{ "110110f2", 0 }, // vbic d0, d0, d1
	{ "320981f2", 0 }, // vbic.i16 d0, 0x12
	{ "320384f2", 0 }, // vbic.i32 d0, 0x4200
	{ "540122f2", 0 }, // vorr q0, q1, q2
	{ "120121f2", 0 }, // vorr d0, d1, d2
	{ "110120f2", 0 }, // vorr d0, d0, d1
	{ "120b81f2", 0 }, // vorr.i16 d0, 0x1200
	{ "120184f2", 0 }, // vorr.i32 d0, 0x42
	{ "120121f3", 0 }, // vbit d0, d1, d2
	{ "540122f3", 0 }, // vbit q0, q1, q2
	{ "120120f3", 0 }, // vbit d0, d0, d2
	{ "120131f3", 0 }, // vbif d0, d1, d2
	{ "540132f3", 0 }, // vbif q0, q1, q2
	{ "120111f3", 0 }, // vbsl d0, d1, d2
	{ "540112f3", 0 }, // vbsl q0, q1, q2
	{ "8105b0f3", 0 }, // vmvn d0, d1
	{ "c205b0f3", 0 }, // vmvn q0, q1
	{ "120e01f3", 0 }, // vacge.f32 d0, d1, d2
	{ "110e00f3", 0 }, // vacge.f32 d0, d0, d1
	{ "540e02f3", 0 }, // vacge.f32 q0, q1, q2
	{ "120e21f3", 0 }, // vacgt.f32 d0, d1, d2
	{ "540e22f3", 0 }, // vacgt.f32 q0, q1, q2
	{ "120801f3", 0 }, // vceq.i8 d0, d1, d2
	{ "120811f3", 0 }, // vceq.i16 d0, d1, d2
	{ "120821f3", 0 }, // vceq.i32 d0, d1, d2
	{ "020e01f2", 0 }, // vceq.f32 d0, d1, d2
	{ "120301f2", 0 }, // vcge.s8 d0, d1, d2
	{ "120311f2", 0 }, // vcge.s16 d0, d1, d2
	{ "120321f2", 0 }, // vcge.s32 d0, d1, d2
	{ "120301f3", 0 }, // vcge.u8 d0, d1, d2
	{ "120311f3", 0 }, // vcge.u16 d0, d1, d2
	{ "120321f3", 0 }, // vcge.u32 d0, d1, d2
	{ "020e01f3", 0 }, // vcge.f32 d0, d1, d2
	{ "8100b5f3", 0 }, // vcge.s16 d0, d1, 0
	{ "8104b9f3", 0 }, // vcge.f32 d0, d1, 0
	{ "020301f2", 0 }, // vcgt.s8 d0, d1, d2
	{ "020311f2", 0 }, // vcgt.s16 d0, d1, d2
	{ "020321f2", 0 }, // vcgt.s32 d0, d1, d2
	{ "020301f3", 0 }, // vcgt.u8 d0, d1, d2
	{ "020311f3", 0 }, // vcgt.u16 d0, d1, d2
	{ "020321f3", 0 }, // vcgt.u32 d0, d1, d2
	{ "020e21f3", 0 }, // vcgt.f32 d0, d1, d2
	{ "0100b5f3", 0 }, // vcgt.s16 d0, d1, 0
	{ "0104b9f3", 0 }, // vcgt.f32 d0, d1, 0
	{ "110302f2", 0 }, // vcge.s8 d0, d2, d1
	{ "110312f2", 0 }, // vcge.s16 d0, d2, d1
	{ "110322f2", 0 }, // vcge.s32 d0, d2, d1
	{ "110302f3", 0 }, // vcge.u8 d0, d2, d1
	{ "110312f3", 0 }, // vcge.u16 d0, d2, d1
	{ "110322f3", 0 }, // vcge.u32 d0, d2, d1
	{ "010e02f3", 0 }, // vcge.f32 d0, d2, d1
	{ "8101b5f3", 0 }, // vcle.s16 d0, d1, 0
	{ "8105b9f3", 0 }, // vcle.f32 d0, d1, 0
	{ "010302f2", 0 }, // vcgt.s8 d0, d2, d1
	{ "010312f2", 0 }, // vcgt.s16 d0, d2, d1
	{ "010322f2", 0 }, // vcgt.s32 d0, d2, d1
	{ "010302f3", 0 }, // vcgt.u8 d0, d2, d1
	{ "010312f3", 0 }, // vcgt.u16 d0, d2, d1
	{ "010322f3", 0 }, // vcgt.u32 d0, d2, d1
	{ "010e22f3", 0 }, // vcgt.f32 d0, d2, d1
	{ "0102b5f3", 0 }, // vclt.s16 d0, d1, 0
	{ "0106b9f3", 0 }, // vclt.f32 d0, d1, 0
	{ "120801f2", 0 }, // vtst.8 d0, d1, d2
	{ "120811f2", 0 }, // vtst.16 d0, d1, d2
	{ "120821f2", 0 }, // vtst.32 d0, d1, d2
	{ "101bc0ee", 0 }, // vdup.8 d0, r1
	{ "100be0ee", 0 }, // vdup.8 q0, r0
	{ "020cb7f3", 0 }, // vdup.8 d0, d2[3]
	{ "440cb3f3", 0 }, // vdup.8 q0, d4[1]
	{ "302b81ee", 0 }, // vdup.16 d1, r2
	{ "107b85ee", 0 }, // vdup.32 d5, r7
	{ "023cbcf3", 0 }, // vdup.32 d3, d2[1]
	{ "020801f2", 0 }, // vadd.i8 d0, d1, d2
	{ "020811f2", 0 }, // vadd.i16 d0, d1, d2
	{ "020821f2", 0 }, // vadd.i32 d0, d1, d2
	{ "020831f2", 0 }, // vadd.i64 d0, d1, d2
	{ "020d01f2", 0 }, // vadd.f32 d0, d1, d2
	{ "440d02f2", 0 }, // vadd.f32 q0, q1, q2
	{ "a10a30ee", 0 }, // vadd.f32 s0, s1, s3
	{ "020b31ee", 0 }, // vadd.f64 d0, d1, d2
	{ "020801f3", 0 }, // vsub.i8 d0, d1, d2
	{ "020811f3", 0 }, // vsub.i16 d0, d1, d2
	{ "020821f3", 0 }, // vsub.i32 d0, d1, d2
	{ "020831f3", 0 }, // vsub.i64 d0, d1, d2
	{ "020d21f2", 0 }, // vsub.f32 d0, d1, d2
	{ "440d22f2", 0 }, // vsub.f32 q0, q1, q2
	{ "c10a30ee", 0 }, // vsub.f32 s0, s1, s2
	{ "420b31ee", 0 }, // vsub.f64 d0, d1, d2
	{ "262a26ee", 0 }, // vmul.f32 s4, s12, s13
	{ "050a1bed", 0 }, // vldr s0, [fp, -0x14]
	{ "0c0acbed", 0 }, // vstr s1, [fp, 0x30]
	{ "020a9ded", 0 }, // vldr s0, [sp, 8]
	{ "000b92ed", 0 }, // vldr d0, [r2]
	{ "e70ab0ee", 0 }, // vabs.f32 s0, s15
	{ "c81bb0ee", 0 }, // vabs.f64 d1, d8
	{ "0100b2f3", 0 }, // vswp d0, d1
	{ "4640b2f3", 0 }, // vswp q2, q3
	{ "8101b2f3", 0 }, // vzip.8 d0, d1
	{ "c201b2f3", 0 }, // vzip.8 q0, q1
	{ "8321b6f3", 0 }, // vzip.16 d2, d3
	{ "0101b2f3", 0 }, // vuzp.8 d0, d1
	{ "4201b2f3", 0 }, // vuzp.8 q0, q1
	{ "0421b6f3", 0 }, // vuzp.16 d2, d4
	{ "000721f4", 0 }, // vld1.8 {d0}, [r1], r0
	{ "4d1727f4", 0 }, // vld1.16 {d1}, [r7]!
	{ "4f1727f4", 0 }, // vld1.16 {d1}, [r7]
	{ "8f1727f4", 0 }, // vld1.32 {d1}, [r7]
	{ "0f0ca1f4", 0 }, // vld1.8 {d0[]}, [r1]
	{ "2f00a1f4", 0 }, // vld1.8 {d0[1]}, [r1]
	{ "2f0da7f4", 0 }, // vld2.8 {d0[], d2[]}, [r7]
	{ "4f0da8f4", 0 }, // vld2.16 {d0[], d1[]}, [r8]
	{ "0f02a1f4", 0 }, // vld3.8 {d0[0], d1[0], d2[0]}, [r1]
	{ "2f0ea2f4", 0 }, // vld3.8 {d0[], d2[], d4[]}, [r2]
	{ "4f0aa1f4", 0 }, // vld3.32 {d0[0], d2[0], d4[0]}, [r1]
	{ "0f03a2f4", 0 }, // vld4.8 {d0[0], d1[0], d2[0], d3[0]}, [r2]
	{ "af07a2f4", 0 }, // vld4.16 {d0[2], d2[2], d4[2], d6[2]}, [r2]
	{ "0f0620f4", 0 }, // vld1.8 {d0, d1, d2}, [r0]
	{ "0f0920f4", 0 }, // vld2.8 {d0, d2}, [r0]
	{ "0f0420f4", 0 }, // vld3.8 {d0, d1, d2}, [r0]
	{ "0f0020f4", 0 }, // vld4.8 {d0, d1, d2, d3}, [r0]
	{ "000701f4", 0 }, // vst1.8 {d0}, [r1], r0
	{ "4d1707f4", 0 }, // vst1.16 {d1}, [r7]!
	{ "4f1707f4", 0 }, // vst1.16 {d1}, [r7]
	{ "8f1707f4", 0 }, // vst1.32 {d1}, [r7]
	{ "2f0081f4", 0 }, // vst1.8 {d0[1]}, [r1]
	{ "0f0281f4", 0 }, // vst3.8 {d0[0], d1[0], d2[0]}, [r1]
	{ "4f0a81f4", 0 }, // vst3.32 {d0[0], d2[0], d4[0]}, [r1]
	{ "0f0382f4", 0 }, // vst4.8 {d0[0], d1[0], d2[0], d3[0]}, [r2]
	{ "af0782f4", 0 }, // vst4.16 {d0[2], d2[2], d4[2], d6[2]}, [r2]
	{ "0f0600f4", 0 }, // vst1.8 {d0, d1, d2}, [r0]
	{ "0f0900f4", 0 }, // vst2.8 {d0, d2}, [r0]
	{ "0f0400f4", 0 }, // vst3.8 {d0, d1, d2}, [r0]
	{ "0f0000f4", 0 }, // vst4.8 {d0, d1, d2, d3}, [r0]
	{ "01008022", 0 }, // addhs r0, r0, 1
	{ "01008032", 0 }, // addlo r0, r0, 1
	{ "00209f25", 0 }, // ldrhs r2, [pc]
	{ "3e00009a", 0 }, // bls 0x100
	{ "33ff2f11", 0 }, // blxne r3
};

bool test_assembler_round_trip_arm_32(void) {
	return check_round_trip("arm", 32, false, round_trip_arm_32, RZ_ARRAY_SIZE(round_trip_arm_32)) &&
		check_round_trip("arm", 32, true, round_trip_arm_32, RZ_ARRAY_SIZE(round_trip_arm_32));
}

/**
 * The encodings of the disassembly tests of test/db/asm/arm_64 (in little
 * endian), except the ones marked as broken.
 */
static const RoundTripTest round_trip_arm_64[] = {
	{ "41044092", 0 }, // and x1, x2, 3
	{ "e07fff90", 0x12345678 }, // adrp x0, 0x11341000
	{ "e0ff02d0", 0x12345678 }, // adrp x0, 0x18343000
	{ "ef0500f9", 0 }, // str x15, [x15, 8]
	{ "8f000010", 0 }, // adr x15, 0x10
	{ "e0fe7f54", 0 }, // b.eq 0xfffdc
	{ "e2fe7f54", 0 }, // b.hs 0xfffdc
	{ "01010058", 0x1000 }, // ldr x1, 0x1020
	{ "01010018", 0x1000 }, // ldr w1, 0x1020
	{ "81ffff58", 0x1000 }, // ldr x1, 0xff0
	{ "e26c5f38", 0 }, // ldrb w2, [x7, -0xa]!
	{ "e2bc5738", 0 }, // ldrb w2, [x7, -0x85]!
	{ "e20c5038", 0 }, // ldrb w2, [x7, -0x100]!
	{ "e21c4738", 0 }, // ldrb w2, [x7, 0x71]!
	{ "e2cc4e38", 0 }, // ldrb w2, [x7, 0xec]!
	{ "026d5f38", 0 }, // ldrb w2, [x8, -0xa]!
	{ "02bd5738", 0 }, // ldrb w2, [x8, -0x85]!
	{ "020d5038", 0 }, // ldrb w2, [x8, -0x100]!
	{ "02054738", 0 }, // ldrb w2, [x8], 0x70
	{ "02c54e38", 0 }, // ldrb w2, [x8], 0xec
	{ "e36c5f38", 0 }, // ldrb w3, [x7, -0xa]!
	{ "e4bc5738", 0 }, // ldrb w4, [x7, -0x85]!
	{ "e50c5038", 0 }, // ldrb w5, [x7, -0x100]!
	{ "e6144738", 0 }, // ldrb w6, [x7], 0x71
	{ "e7004039", 0 }, // ldrb w7, [x7]
	{ "e7fc7f39", 0 }, // ldrb w7, [x7, 0xfff]
	{ "c86f5f38", 0 }, // ldrb w8, [lr, -0xa]!
	{ "a9bf5738", 0 }, // ldrb w9, [fp, -0x85]!
	{ "8a0f5038", 0 }, // ldrb w10, [x28, -0x100]!
	{ "6bc74139", 0 }, // ldrb w11, [x27, 0x71]
	{ "4cc74e38", 0 }, // ldrb w12, [x26], 0xec
	{ "2d6b6238", 0 }, // ldrb w13, [x25, x2]
	{ "057b6038", 0 }, // ldrb w5, [x24, x0, lsl 0]
	{ "e26e5f78", 0 }, // ldrh w2, [x23, -0xa]!
	{ "c2be5778", 0 }, // ldrh w2, [x22, -0x85]!
	{ "a20e5078", 0 }, // ldrh w2, [x21, -0x100]!
	{ "52034079", 0 }, // ldrh w18, [x26]
	{ "821e4778", 0 }, // ldrh w2, [x20, 0x71]!
	{ "62c64e78", 0 }, // ldrh w2, [x19], 0xec
	{ "426e5f78", 0 }, // ldrh w2, [x18, -0xa]!
	{ "22be5778", 0 }, // ldrh w2, [x17, -0x85]!
	{ "020e5078", 0 }, // ldrh w2, [x16, -0x100]!
	{ "e21d4778", 0 }, // ldrh w2, [x15, 0x71]!
	{ "c2115e79", 0 }, // ldrh w2, [x14, 0xf08]
	{ "a36d5f78", 0 }, // ldrh w3, [x13, -0xa]!
	{ "83bd5778", 0 }, // ldrh w3, [x12, -0x85]!
	{ "03696678", 0 }, // ldrh w3, [x8, x6]
	{ "03796678", 0 }, // ldrh w3, [x8, x6, lsl 1]
	{ "e26cdf38", 0 }, // ldrsb w2, [x7, -0xa]!
	{ "02bc9738", 0 }, // ldrsb x2, [x0, -0x85]!
	{ "220cd038", 0 }, // ldrsb w2, [x1, -0x100]!
	{ "e21f8738", 0 }, // ldrsb x2, [sp, 0x71]!
	{ "62ccce38", 0 }, // ldrsb w2, [x3, 0xec]!
	{ "826c9f38", 0 }, // ldrsb x2, [x4, -0xa]!
	{ "a2bcd738", 0 }, // ldrsb w2, [x5, -0x85]!
	{ "c20c9038", 0 }, // ldrsb x2, [x6, -0x100]!
	{ "8b01c039", 0 }, // ldrsb w11, [x12]
	{ "e2fcff39", 0 }, // ldrsb w2, [x7, 0xfff]
	{ "02058f38", 0 }, // ldrsb x2, [x8], 0xf0
	{ "236ddf38", 0 }, // ldrsb w3, [x9, -0xa]!
	{ "43bd9738", 0 }, // ldrsb x3, [x10, -0x85]!
	{ "630dd038", 0 }, // ldrsb w3, [x11, -0x100]!
	{ "83058738", 0 }, // ldrsb x3, [x12], 0x70
	{ "a059ee38", 0 }, // ldrsb w0, [x13, w14, uxtw 0]
	{ "e079f038", 0 }, // ldrsb w0, [x15, x16, lsl 0]
	{ "20caf238", 0 }, // ldrsb w0, [x17, w18, sxtw]
	{ "60faf438", 0 }, // ldrsb w0, [x19, x20, sxtx 0]
	{ "a06af638", 0 }, // ldrsb w0, [x21, x22]
	{ "e26cdf78", 0 }, // ldrsh w2, [x7, -0xa]!
	{ "e2bc9778", 0 }, // ldrsh x2, [x7, -0x85]!
	{ "e20cd078", 0 }, // ldrsh w2, [x7, -0x100]!
	{ "e21cc778", 0 }, // ldrsh w2, [x7, 0x71]!
	{ "e2cc8e78", 0 }, // ldrsh x2, [x7, 0xec]!
	{ "026d9f78", 0 }, // ldrsh x2, [x8, -0xa]!
	{ "0215c778", 0 }, // ldrsh w2, [x8], 0x71
	{ "02c58e78", 0 }, // ldrsh x2, [x8], 0xec
	{ "20008079", 0 }, // ldrsh x0, [x1]
	{ "e3e4c079", 0 }, // ldrsh w3, [x7, 0x72]
	{ "e3fcbf79", 0 }, // ldrsh x3, [x7, 0x1ffe]
	{ "0369e378", 0 }, // ldrsh w3, [x8, x3]
	{ "4158e378", 0 }, // ldrsh w1, [x2, w3, uxtw 1]
	{ "ef4f9fb8", 0 }, // ldrsw x15, [sp, -0xc]!
	{ "efcf80b8", 0 }, // ldrsw x15, [sp, 0xc]!
	{ "200080b9", 0 }, // ldrsw x0, [x1]
	{ "ef0f80b9", 0 }, // ldrsw x15, [sp, 0xc]
	{ "efc780b8", 0 }, // ldrsw x15, [sp], 0xc
	{ "efffbfb9", 0 }, // ldrsw x15, [sp, 0x3ffc]
	{ "8869a9b8", 0 }, // ldrsw x8, [x12, x9]
	{ "8849a9b8", 0 }, // ldrsw x8, [x12, w9, uxtw]
	{ "8879a9b8", 0 }, // ldrsw x8, [x12, x9, lsl 2]
	{ "88f9a9b8", 0 }, // ldrsw x8, [x12, x9, sxtx 2]
	{ "e5ff7f98", 0 }, // ldrsw x5, 0xffffc
	{ "05008098", 0 }, // ldrsw x5, 0xfffffffffff00000
	{ "f40300aa", 0 }, // mov x20, x0
	{ "e2030011", 0 }, // mov w2, wsp
	{ "9f020091", 0 }, // mov sp, x20
	{ "e503122a", 0 }, // mov w5, w18
	{ "f70304aa", 0 }, // mov x23, x4
	{ "3be4e6d2", 0 }, // mov x27, 0x3721000000000000
	{ "f00180f2", 0 }, // movk x16, 0xf
	{ "edffbf72", 0 }, // movk w13, 0xffff, lsl 16
	{ "0700a092", 0 }, // movn x7, 0, lsl 16
	{ "0900a012", 0 }, // movn w9, 0, lsl 16
	{ "0a00a052", 0 }, // movz w10, 0, lsl 16
	{ "0b00c0d2", 0 }, // movz x11, 0, lsl 32
	{ "e26c1f38", 0 }, // strb w2, [x7, -0xa]!
	{ "e2bc1738", 0 }, // strb w2, [x7, -0x85]!
	{ "e20c1038", 0 }, // strb w2, [x7, -0x100]!
	{ "e21c0738", 0 }, // strb w2, [x7, 0x71]!
	{ "f8020039", 0 }, // strb w24, [x23]
	{ "e2fc3f39", 0 }, // strb w2, [x7, 0xfff]
	{ "02f50f38", 0 }, // strb w2, [x8], 0xff
	{ "03692438", 0 }, // strb w3, [x8, x4]
	{ "ea4b2f38", 0 }, // strb w10, [sp, w15, uxtw]
	{ "977b3138", 0 }, // strb w23, [x28, x17, lsl 0]
	{ "62d82138", 0 }, // strb w2, [x3, w1, sxtw 0]
	{ "a4e82638", 0 }, // strb w4, [x5, x6, sxtx]
	{ "e26c1f78", 0 }, // strh w2, [x7, -0xa]!
	{ "e20c1078", 0 }, // strh w2, [x7, -0x100]!
	{ "e2fc0f78", 0 }, // strh w2, [x7, 0xff]!
	{ "c5010079", 0 }, // strh w5, [x14]
	{ "e2fc3f79", 0 }, // strh w2, [x7, 0x1ffe]
	{ "03692278", 0 }, // strh w3, [x8, x2]
	{ "f44b3378", 0 }, // strh w20, [sp, w19, uxtw]
	{ "fc7b3a78", 0 }, // strh w28, [sp, x26, lsl 1]
	{ "d2cb2078", 0 }, // strh w18, [lr, w0, sxtw]
	{ "30fb2578", 0 }, // strh w16, [x25, x5, sxtx 1]
	{ "a3feff35", 0 }, // cbnz w3, 0xffffffffffffffd4
	{ "43ffffb4", 0 }, // cbz x3, 0xffffffffffffffe8
	{ "e0138891", 0 }, // addg x0, sp, 0x80, 4
#if !TEST_CAPSTONE_V4
	// capstone v4 prints the offset as 0x0
	{ "0c09a091", 0 }, // addg x12, x8, 0x200, 2
#endif
	{ "e03f82d1", 0 }, // subg x0, sp, 0x20, 0xf
	{ "1f10df9a", 0 }, // irg sp, x0
	{ "6d10c79a", 0 }, // irg x13, x3, x7
	{ "ed00df9a", 0 }, // subp x13, x7, sp
	{ "6d14c79a", 0 }, // gmi x13, x3, x7
	{ "6d00c7ba", 0 }, // subps x13, x3, x7
	{ "ff03cdba", 0 }, // subps xzr, sp, x13
	{ "6d0420d9", 0 }, // stg x13, [x3], 0
	{ "6d1820d9", 0 }, // stg x13, [x3, 0x10]
	{ "6d1c20d9", 0 }, // stg x13, [x3, 0x10]!
	{ "0c0020d9", 0 }, // stzgm x12, [x0]
	{ "6d1060d9", 0 }, // ldg x13, [x3, 0x10]
	{ "6d0060d9", 0 }, // ldg x13, [x3]
	{ "6d1460d9", 0 }, // stzg x13, [x3], 0x10
	{ "6d0860d9", 0 }, // stzg x13, [x3]
	{ "6d0c60d9", 0 }, // stzg x13, [x3, 0]!
	{ "ff27a0d9", 0 }, // st2g sp, [sp], 0x20
	{ "2000a0d9", 0 }, // stgm x0, [x1]
	{ "ff57e0d9", 0 }, // stz2g sp, [sp], 0x50
	{ "0a00e0d9", 0 }, // ldgm x10, [x0]
	{ "618c8368", 0 }, // stgp x1, x3, [x3], 0x70
	{ "1f2403d5", 0 }, // bti
	{ "5f2403d5", 0 }, // bti c
	{ "9f2403d5", 0 }, // bti j
	{ "df2403d5", 0 }, // bti jc
	{ "a4000113", 0 }, // sbfiz w4, w5, 0x1f, 1
	{ "e6f87f93", 0 }, // sbfiz x6, x7, 1, 0x3f
	{ "28391f53", 0 }, // ubfiz w8, w9, 1, 0xf
	{ "6a497ad3", 0 }, // ubfiz x10, x11, 6, 0x13
	{ "ac790f13", 0 }, // sbfx w12, w13, 0xf, 0x10
	{ "eeed6193", 0 }, // sbfx x14, x15, 0x21, 0x1b
	{ "307a1d53", 0 }, // ubfx w16, w17, 0x1d, 2
	{ "72ea42d3", 0 }, // ubfx x18, x19, 2, 0x39
	{ "00040091", 0 }, // add x0, x0, 1
	{ "41080191", 0 }, // add x1, x2, 0x42
	{ "4100038b", 0 }, // add x1, x2, x3
	{ "ff63258b", 0 }, // add sp, sp, x5
	{ "6200040b", 0 }, // add w2, w3, w4
	{ "ff43240b", 0 }, // add wsp, wsp, w4
	{ "e6080191", 0 }, // add x6, x7, 0x42
	{ "e6080111", 0 }, // add w6, w7, 0x42
	{ "e60008ab", 0 }, // adds x6, x7, x8
	{ "28010a2b", 0 }, // adds w8, w9, w10
	{ "49010bcb", 0 }, // sub x9, x10, x11
	{ "ac010eeb", 0 }, // subs x12, x13, x14
	{ "8b010d4b", 0 }, // sub w11, w12, w13
	{ "612240d1", 0 }, // sub x1, x19, 8, lsl 12
	{ "0f02119a", 0 }, // adc x15, x16, x17
	{ "ee01101a", 0 }, // adc w14, w15, w16
	{ "720214da", 0 }, // sbc x18, x19, x20
	{ "d50217fa", 0 }, // sbcs x21, x22, x23
	{ "5102137a", 0 }, // sbcs w17, w18, w19
	{ "38031aba", 0 }, // adcs x24, x25, x26
	{ "b402163a", 0 }, // adcs w20, w21, w22
	{ "9b033d8b", 0 }, // add x27, x28, w29, uxtb
	{ "9b0f3d8b", 0 }, // add x27, x28, w29, uxtb 3
	{ "9b233d8b", 0 }, // add x27, x28, w29, uxth
	{ "9b433d8b", 0 }, // add x27, x28, w29, uxtw
	{ "9b633d8b", 0 }, // add x27, x28, fp, uxtx
	{ "9b6b3d8b", 0 }, // add x27, x28, fp, uxtx 2
	{ "4180238b", 0 }, // add x1, x2, w3, sxtb
	{ "4184238b", 0 }, // add x1, x2, w3, sxtb 1
	{ "41a0238b", 0 }, // add x1, x2, w3, sxth
	{ "41c0238b", 0 }, // add x1, x2, w3, sxtw
	{ "41e0238b", 0 }, // add x1, x2, x3, sxtx
	{ "41f0238b", 0 }, // add x1, x2, x3, sxtx 4
	{ "e16b238b", 0 }, // add x1, sp, x3, lsl 2
	{ "e163238b", 0 }, // add x1, sp, x3
	{ "9b033d0b", 0 }, // add w27, w28, w29, uxtb
	{ "9b0b3d0b", 0 }, // add w27, w28, w29, uxtb 2
	{ "9b233d0b", 0 }, // add w27, w28, w29, uxth
	{ "9b433d0b", 0 }, // add w27, w28, w29, uxtw
	{ "9b473d0b", 0 }, // add w27, w28, w29, uxtw 1
	{ "9b633d0b", 0 }, // add w27, w28, w29, uxtx
	{ "3e80220b", 0 }, // add w30, w1, w2, sxtb
	{ "3ea0220b", 0 }, // add w30, w1, w2, sxth
	{ "3ec0220b", 0 }, // add w30, w1, w2, sxtw
	{ "3ee0220b", 0 }, // add w30, w1, w2, sxtx
	{ "3eac220b", 0 }, // add w30, w1, w2, sxth 3
	{ "4160028b", 0 }, // add x1, x2, x2, lsl 24
	{ "4134428b", 0 }, // add x1, x2, x2, lsr 13
	{ "413c828b", 0 }, // add x1, x2, x2, asr 15
	{ "4128020b", 0 }, // add w1, w2, w2, lsl 10
	{ "4130420b", 0 }, // add w1, w2, w2, lsr 12
	{ "417c820b", 0 }, // add w1, w2, w2, asr 31
	{ "02020050", 0x10000 }, // adr x2, 0x10042
	{ "020000b0", 0x3210 }, // adrp x2, 0x4000
	{ "4100038a", 0 }, // and x1, x2, x3
	{ "4100030a", 0 }, // and w1, w2, w3
	{ "410003ea", 0 }, // ands x1, x2, x3
	{ "4100036a", 0 }, // ands w1, w2, w3
	{ "4128c39a", 0 }, // asr x1, x2, x3
	{ "4128c31a", 0 }, // asr w1, w2, w3
	{ "417c0313", 0 }, // asr w1, w2, 3
	{ "4120c39a", 0 }, // lsl x1, x2, x3
	{ "4120c31a", 0 }, // lsl w1, w2, w3
	{ "41000153", 0 }, // lsl w1, w2, 31
	{ "4124c39a", 0 }, // lsr x1, x2, x3
	{ "4124c31a", 0 }, // lsr w1, w2, w3
	{ "41fc4dd3", 0 }, // lsr x1, x2, 13
	{ "41a8c293", 0 }, // ror x1, x2, 0x2a
	{ "412cc39a", 0 }, // ror x1, x2, x3
	{ "f83f3014", 0x1000000 }, // b 0x1c0ffe0
	{ "60003fd6", 0 }, // blr x3
	{ "a0910054", 0x10000 }, // b.eq 0x11234
	{ "a1910054", 0x10000 }, // b.ne 0x11234
	{ "a2910054", 0x10000 }, // b.hs 0x11234
	{ "a3910054", 0x10000 }, // b.lo 0x11234
	{ "a4910054", 0x10000 }, // b.mi 0x11234
	{ "a5910054", 0x10000 }, // b.pl 0x11234
	{ "a6910054", 0x10000 }, // b.vs 0x11234
	{ "a7910054", 0x10000 }, // b.vc 0x11234
	{ "a8910054", 0x10000 }, // b.hi 0x11234
	{ "a9910054", 0x10000 }, // b.ls 0x11234
	{ "aa910054", 0x10000 }, // b.ge 0x11234
	{ "ab910054", 0x10000 }, // b.lt 0x11234
	{ "ac910054", 0x10000 }, // b.gt 0x11234
	{ "ad910054", 0x10000 }, // b.le 0x11234
	{ "ae910054", 0x10000 }, // b.al 0x11234
	{ "af910054", 0x10000 }, // b.nv 0x11234
	{ "41346ab3", 0 }, // bfi x1, x2, 22, 14
	{ "41341633", 0 }, // bfi w1, w2, 10, 14
	{ "41a84db3", 0 }, // bfxil x1, x2, 13, 30
	{ "41580d33", 0 }, // bfxil w1, w2, 13, 10
	{ "2000228a", 0 }, // bic x0, x1, x2
	{ "0000228a", 0 }, // bic x0, x0, x2
	{ "2000220a", 0 }, // bic w0, w1, w2
	{ "200022ea", 0 }, // bics x0, x1, x2
	{ "2000226a", 0 }, // bics w0, w1, w2
	{ "5f0023ea", 0 }, // bics xzr, x2, x3
	{ "1f00356a", 0 }, // bics wzr, w0, w21
	{ "b0feff97", 0x10000 }, // bl 0xfac0
	{ "40003fd6", 0x10000 }, // blr x2
	{ "010800b4", 0x1000 }, // cbz x1, 0x1100
	{ "01080034", 0x1000 }, // cbz w1, 0x1100
	{ "010800b5", 0x1000 }, // cbnz x1, 0x1100
	{ "01080035", 0x1000 }, // cbnz w1, 0x1100
	{ "3f0002eb", 0 }, // cmp x1, x2
	{ "3f00026b", 0 }, // cmp w1, w2
	{ "3f0002ab", 0 }, // cmn x1, x2
	{ "3f00022b", 0 }, // cmn w1, w2
	{ "210042fa", 0 }, // ccmp x1, x2, 1, eq
	{ "2210427a", 0 }, // ccmp w1, w2, 2, ne
	{ "248042ba", 0 }, // ccmn x1, x2, 4, hi
	{ "2430423a", 0 }, // ccmn w1, w2, 4, lo
	{ "2014819a", 0 }, // cinc x0, x1, eq
	{ "2004829a", 0 }, // csinc x0, x1, x2, eq
	{ "20e4829a", 0 }, // csinc x0, x1, x2, al
	{ "2014821a", 0 }, // csinc w0, w1, w2, ne
	{ "2004811a", 0 }, // cinc w0, w1, ne
	{ "205081da", 0 }, // cinv x0, x1, mi
	{ "204082da", 0 }, // csinv x0, x1, x2, mi
	{ "2050825a", 0 }, // csinv w0, w1, w2, pl
	{ "2064825a", 0 }, // csneg w0, w1, w2, vs
	{ "206481da", 0 }, // cneg x0, x1, vc
	{ "6214c0da", 0 }, // cls x2, x3
	{ "6214c05a", 0 }, // cls w2, w3
	{ "6210c0da", 0 }, // clz x2, x3
	{ "6210c05a", 0 }, // clz w2, w3
	{ "2000829a", 0 }, // csel x0, x1, x2, eq
	{ "20e0821a", 0 }, // csel w0, w1, w2, al
	{ "e1179f9a", 0 }, // cset x1, eq
	{ "e1179f1a", 0 }, // cset w1, eq
	{ "e1539fda", 0 }, // csetm x1, mi
	{ "e1539f5a", 0 }, // csetm w1, mi
	{ "200002ca", 0 }, // eor x0, x1, x2
	{ "2000024a", 0 }, // eor w0, w1, w2
	{ "000002ca", 0 }, // eor x0, x0, x2
	{ "000802ca", 0 }, // eor x0, x0, x2, lsl 2
	{ "200022ca", 0 }, // eon x0, x1, x2
	{ "2000224a", 0 }, // eon w0, w1, w2
	{ "410023aa", 0 }, // orn x1, x2, x3
	{ "4100232a", 0 }, // orn w1, w2, w3
	{ "410003aa", 0 }, // orr x1, x2, x3
	{ "4100032a", 0 }, // orr w1, w2, w3
	{ "2014c293", 0 }, // extr x0, x1, x2, 5
	{ "20148213", 0 }, // extr w0, w1, w2, 5
	{ "420800d4", 0 }, // hvc 0x42
	{ "410800d4", 0 }, // svc 0x42
	{ "410040f9", 0 }, // ldr x1, [x2]
	{ "410040b9", 0 }, // ldr w1, [x2]
	{ "410c40f9", 0 }, // ldr x1, [x2, 0x18]
	{ "418c41f8", 0 }, // ldr x1, [x2, 0x18]!
	{ "418c5ef8", 0 }, // ldr x1, [x2, -0x18]!
	{ "418441f8", 0 }, // ldr x1, [x2], 0x18
	{ "41845ef8", 0 }, // ldr x1, [x2], -0x18
	{ "41010058", 0x1000 }, // ldr x1, 0x1028
	{ "21020018", 0x1000 }, // ldr w1, 0x1044
	{ "41004039", 0 }, // ldrb w1, [x2]
	{ "41004079", 0 }, // ldrh w1, [x2]
	{ "41344038", 0 }, // ldrb w1, [x2], 3
	{ "41d05ff8", 0 }, // ldur x1, [x2, -3]
	{ "41d05fb8", 0 }, // ldur w1, [x2, -3]
	{ "41d05f38", 0 }, // ldurb w1, [x2, -3]
	{ "41d05f78", 0 }, // ldurh w1, [x2, -3]
	{ "286b68f8", 0 }, // ldr x8, [x25, x8]
	{ "287b68f8", 0 }, // ldr x8, [x25, x8, lsl 3]
	{ "204862f8", 0 }, // ldr x0, [x1, w2, uxtw]
	{ "20c862f8", 0 }, // ldr x0, [x1, w2, sxtw]
	{ "20d862f8", 0 }, // ldr x0, [x1, w2, sxtw 3]
	{ "20e862f8", 0 }, // ldr x0, [x1, x2, sxtx]
	{ "20008039", 0 }, // ldrsb x0, [x1]
	{ "2000c039", 0 }, // ldrsb w0, [x1]
	{ "2000c079", 0 }, // ldrsh w0, [x1]
	{ "20008038", 0 }, // ldursb x0, [x1]
	{ "20008078", 0 }, // ldursh x0, [x1]
	{ "200080b8", 0 }, // ldursw x0, [x1]
	{ "2000c038", 0 }, // ldursb w0, [x1]
	{ "2000c078", 0 }, // ldursh w0, [x1]
	{ "20fcdfc8", 0 }, // ldar x0, [x1]
	{ "20fcdf88", 0 }, // ldar w0, [x1]
	{ "20fcdf08", 0 }, // ldarb w0, [x1]
	{ "20fcdf48", 0 }, // ldarh w0, [x1]
	{ "40847fc8", 0 }, // ldaxp x0, x1, [x2]
	{ "40847f88", 0 }, // ldaxp w0, w1, [x2]
	{ "40047fc8", 0 }, // ldxp x0, x1, [x2]
	{ "40047f88", 0 }, // ldxp w0, w1, [x2]
	{ "20fc5fc8", 0 }, // ldaxr x0, [x1]
	{ "20fc5f88", 0 }, // ldaxr w0, [x1]
	{ "20fc5f08", 0 }, // ldaxrb w0, [x1]
	{ "20fc5f48", 0 }, // ldaxrh w0, [x1]
	{ "400440a9", 0 }, // ldp x0, x1, [x2]
	{ "40044029", 0 }, // ldp w0, w1, [x2]
	{ "400440a8", 0 }, // ldnp x0, x1, [x2]
	{ "40044028", 0 }, // ldnp w0, w1, [x2]
	{ "40044069", 0 }, // ldpsw x0, x1, [x2]
	{ "200840f8", 0 }, // ldtr x0, [x1]
	{ "200840b8", 0 }, // ldtr w0, [x1]
	{ "20084038", 0 }, // ldtrb w0, [x1]
	{ "20084078", 0 }, // ldtrh w0, [x1]
	{ "200880b8", 0 }, // ldtrsw x0, [x1]
	{ "20088038", 0 }, // ldtrsb x0, [x1]
	{ "20088078", 0 }, // ldtrsh x0, [x1]
	{ "2008c038", 0 }, // ldtrsb w0, [x1]
	{ "2008c078", 0 }, // ldtrsh w0, [x1]
	{ "207c5fc8", 0 }, // ldxr x0, [x1]
	{ "207c5f88", 0 }, // ldxr w0, [x1]
	{ "207c5f08", 0 }, // ldxrb w0, [x1]
	{ "207c5f48", 0 }, // ldxrh w0, [x1]
	{ "4110039b", 0 }, // madd x1, x2, x3, x4
	{ "4110031b", 0 }, // madd w1, w2, w3, w4
	{ "e113031b", 0 }, // madd w1, wzr, w3, w4
	{ "417c039b", 0 }, // mul x1, x2, x3
	{ "417c031b", 0 }, // mul w1, w2, w3
	{ "4190039b", 0 }, // msub x1, x2, x3, x4
	{ "4190031b", 0 }, // msub w1, w2, w3, w4
	{ "41fc039b", 0 }, // mneg x1, x2, x3
	{ "41fc031b", 0 }, // mneg w1, w2, w3
	{ "5f000091", 0 }, // mov sp, x2
	{ "bf000011", 0 }, // mov wsp, w5
	{ "e1030091", 0 }, // mov x1, sp
	{ "e3030011", 0 }, // mov w3, wsp
	{ "61008092", 0 }, // mov x1, -4
	{ "61248012", 0 }, // mov w1, -0x124
	{ "6124c092", 0 }, // mov x1, -0x12300000001
	{ "6124a012", 0 }, // mov w1, -0x1230001
	{ "410580d2", 0 }, // mov x1, 0x2a
	{ "41058052", 0 }, // mov w1, 0x2a
	{ "210180d2", 0 }, // mov x1, 9
	{ "490180d2", 0 }, // mov x9, 0xa
	{ "21018052", 0 }, // mov w1, 9
	{ "49018052", 0 }, // mov w9, 0xa
	{ "2101a0d2", 0 }, // mov x1, 0x90000
	{ "4101a0d2", 0 }, // mov x1, 0xa0000
	{ "e20303aa", 0 }, // mov x2, x3
	{ "e203032a", 0 }, // mov w2, w3
	{ "c05f99f2", 0 }, // movk x0, 0xcafe
	{ "c05fb9f2", 0 }, // movk x0, 0xcafe, lsl 16
	{ "c05fd9f2", 0 }, // movk x0, 0xcafe, lsl 32
	{ "c05ff9f2", 0 }, // movk x0, 0xcafe, lsl 48
	{ "c05f9972", 0 }, // movk w0, 0xcafe
	{ "c05fb972", 0 }, // movk w0, 0xcafe, lsl 16
	{ "0000a092", 0 }, // movn x0, 0, lsl 16
	{ "0000a012", 0 }, // movn w0, 0, lsl 16
	{ "0000a0d2", 0 }, // movz x0, 0, lsl 16
	{ "0000a052", 0 }, // movz w0, 0, lsl 16
	{ "01421bd5", 0 }, // msr NZCV, x1
	{ "01423bd5", 0 }, // mrs x1, NZCV
	{ "e10322aa", 0 }, // mvn x1, x2
	{ "e103222a", 0 }, // mvn w1, w2
	{ "e10f22aa", 0 }, // mvn x1, x2, lsl 3
	{ "e10302cb", 0 }, // neg x1, x2
	{ "e103024b", 0 }, // neg w1, w2
	{ "e10302eb", 0 }, // negs x1, x2
	{ "e103026b", 0 }, // negs w1, w2
	{ "e10302da", 0 }, // ngc x1, x2
	{ "e103025a", 0 }, // ngc w1, w2
	{ "e10302fa", 0 }, // ngcs x1, x2
	{ "e103027a", 0 }, // ngcs w1, w2
	{ "1f2003d5", 0 }, // nop
	{ "4100c0da", 0 }, // rbit x1, x2
	{ "4100c05a", 0 }, // rbit w1, w2
	{ "40005fd6", 0 }, // ret x2
	{ "c0035fd6", 0 }, // ret
	{ "200cc0da", 0 }, // rev x0, x1
	{ "2008c05a", 0 }, // rev w0, w1
	{ "2008c0da", 0 }, // rev32 x0, x1
	{ "2004c0da", 0 }, // rev16 x0, x1
	{ "2004c05a", 0 }, // rev16 w0, w1
	{ "41347b93", 0 }, // sbfiz x1, x2, 5, 0xe
	{ "41344093", 0 }, // sbfx x1, x2, 0, 0xe
	{ "41644c93", 0 }, // sbfx x1, x2, 0xc, 0xe
	{ "41347bd3", 0 }, // ubfiz x1, x2, 5, 0xe
	{ "413440d3", 0 }, // ubfx x1, x2, 0, 0xe
	{ "200cc29a", 0 }, // sdiv x0, x1, x2
	{ "200cc21a", 0 }, // sdiv w0, w1, w2
	{ "2008c29a", 0 }, // udiv x0, x1, x2
	{ "2008c21a", 0 }, // udiv w0, w1, w2
	{ "4110239b", 0 }, // smaddl x1, w2, w3, x4
	{ "4190239b", 0 }, // smsubl x1, w2, w3, x4
	{ "417c239b", 0 }, // smull x1, w2, w3
	{ "41fc239b", 0 }, // smnegl x1, w2, w3
	{ "417c439b", 0 }, // smulh x1, x2, x3
	{ "4110a39b", 0 }, // umaddl x1, w2, w3, x4
	{ "4190a39b", 0 }, // umsubl x1, w2, w3, x4
	{ "417ca39b", 0 }, // umull x1, w2, w3
	{ "41fca39b", 0 }, // umnegl x1, w2, w3
	{ "417cc39b", 0 }, // umulh x1, x2, x3
	{ "410000f9", 0 }, // str x1, [x2]
	{ "410400f9", 0 }, // str x1, [x2, 8]
	{ "413000f8", 0 }, // stur x1, [x2, 3]
	{ "418c00f8", 0 }, // str x1, [x2, 8]!
	{ "413c00f8", 0 }, // str x1, [x2, 3]!
	{ "418400f8", 0 }, // str x1, [x2], 8
	{ "413400f8", 0 }, // str x1, [x2], 3
	{ "410000b9", 0 }, // str w1, [x2]
	{ "410800b9", 0 }, // str w1, [x2, 8]
	{ "413000b8", 0 }, // stur w1, [x2, 3]
	{ "418c00b8", 0 }, // str w1, [x2, 8]!
	{ "413c00b8", 0 }, // str w1, [x2, 3]!
	{ "418400b8", 0 }, // str w1, [x2], 8
	{ "413400b8", 0 }, // str w1, [x2], 3
	{ "417823f8", 0 }, // str x1, [x2, x3, lsl 3]
	{ "214822f8", 0 }, // str x1, [x1, w2, uxtw]
	{ "41000039", 0 }, // strb w1, [x2]
	{ "41300038", 0 }, // sturb w1, [x2, 3]
	{ "41000079", 0 }, // strh w1, [x2]
	{ "41300078", 0 }, // sturh w1, [x2, 3]
	{ "41fc9fc8", 0 }, // stlr x1, [x2]
	{ "41fc9f88", 0 }, // stlr w1, [x2]
	{ "41fc9f08", 0 }, // stlrb w1, [x2]
	{ "41fc9f48", 0 }, // stlrh w1, [x2]
	{ "610800a9", 0 }, // stp x1, x2, [x3]
	{ "61080029", 0 }, // stp w1, w2, [x3]
	{ "e10b0229", 0 }, // stp w1, w2, [sp, 0x10]
	{ "e10b8229", 0 }, // stp w1, w2, [sp, 0x10]!
	{ "610800a8", 0 }, // stnp x1, x2, [x3]
	{ "61080028", 0 }, // stnp w1, w2, [x3]
	{ "827c01c8", 0 }, // stxr w1, x2, [x4]
	{ "827c0188", 0 }, // stxr w1, w2, [x4]
	{ "827c0108", 0 }, // stxrb w1, w2, [x4]
	{ "827c0148", 0 }, // stxrh w1, w2, [x4]
	{ "820c21c8", 0 }, // stxp w1, x2, x3, [x4]
	{ "820c2188", 0 }, // stxp w1, w2, w3, [x4]
	{ "82fc01c8", 0 }, // stlxr w1, x2, [x4]
	{ "82fc0188", 0 }, // stlxr w1, w2, [x4]
	{ "82fc0108", 0 }, // stlxrb w1, w2, [x4]
	{ "82fc0148", 0 }, // stlxrh w1, w2, [x4]
	{ "828c21c8", 0 }, // stlxp w1, x2, x3, [x4]
	{ "828c2188", 0 }, // stlxp w1, w2, w3, [x4]
	{ "200800f8", 0 }, // sttr x0, [x1]
	{ "200800b8", 0 }, // sttr w0, [x1]
	{ "20080038", 0 }, // sttrb w0, [x1]
	{ "20080078", 0 }, // sttrh w0, [x1]
	{ "411c4093", 0 }, // sxtb x1, w2
	{ "411c0013", 0 }, // sxtb w1, w2
	{ "413c4093", 0 }, // sxth x1, w2
	{ "413c0013", 0 }, // sxth w1, w2
	{ "417c4093", 0 }, // sxtw x1, w2
	{ "411c0053", 0 }, // uxtb w1, w2
	{ "413c0053", 0 }, // uxth w1, w2
	{ "01086836", 0x100000 }, // tbz w1, 0xd, 0x100100
	{ "010850b6", 0x100000 }, // tbz x1, 0x2a, 0x100100
	{ "01086837", 0x100000 }, // tbnz w1, 0xd, 0x100100
	{ "010850b7", 0x100000 }, // tbnz x1, 0x2a, 0x100100
	{ "1f047ff2", 0 }, // tst x0, 6
	{ "1f041f72", 0 }, // tst w0, 6
	{ "3f0002ea", 0 }, // tst x1, x2
	{ "3f00026a", 0 }, // tst w1, w2
};

bool test_assembler_round_trip_arm_64(void) {
	return check_round_trip("arm", 64, false, round_trip_arm_64, RZ_ARRAY_SIZE(round_trip_arm_64)) &&
		check_round_trip("arm", 64, true, round_trip_arm_64, RZ_ARRAY_SIZE(round_trip_arm_64));
}

/**
 * The encodings of the disassembly tests of test/db/asm/x86_16, x86_32 and
 * x86_64, except the ones marked as broken and the ones that are not the
 * encoding chosen by the assembler (GNU as): redundant prefixes (i.e. 66 or
 * 67 that do not change the printed text, REX.W on call), alias opcodes (82,
 * the /1 form of test, mov cr/dr with mod != 3), and longer forms (81 and 69
 * with a small immediate, near jcc to a close target, SIB without base in 32
 * bit mode). The assembler encodes them with a shorter encoding which is
 * disassembled to the same text.
 */
static const RoundTripTest round_trip_x86_16[] = {
	{ "37", 0 }, // aaa
	{ "d50a", 0 }, // aad 0x0a
	{ "d542", 0 }, // aad 0x42
	{ "d40a", 0 }, // aam 0x0a
	{ "d442", 0 }, // aam 0x42
	{ "3f", 0 }, // aas
	{ "98", 0 }, // cbw
	{ "e8fdff", 0 }, // call 0x0
	{ "c8080000", 0 }, // enter 0x08, 0x00
	{ "e95bec", 0x1ffff2 }, // jmp 0xec50
	{ "e95bec", 0xfff2 }, // jmp 0xec50
	{ "c9", 0 }, // leave
	{ "e290", 0 }, // loop 0xff92
	{ "9d", 0 }, // popf
	{ "50", 0 }, // push ax
	{ "9c", 0 }, // pushf
};

bool test_assembler_round_trip_x86_16(void) {
	return check_round_trip("x86", 16, false, round_trip_x86_16, RZ_ARRAY_SIZE(round_trip_x86_16));
}

static const RoundTripTest round_trip_x86_32[] = {
	{ "8d154b2c0000", 0 }, // lea edx, dword [0x2c4b]
	{ "37", 0 }, // aaa
	{ "d50a", 0 }, // aad 0x0a
	{ "d569", 0 }, // aad 0x69
	{ "d40a", 0 }, // aam 0x0a
	{ "d442", 0 }, // aam 0x42
	{ "3f", 0 }, // aas
	{ "1400", 0 }, // adc al, 0x00
	{ "1200", 0 }, // adc al, byte [eax]
	{ "1000", 0 }, // adc byte [eax], al
	{ "1100", 0 }, // adc dword [eax], eax
	{ "1300", 0 }, // adc eax, dword [eax]
	{ "0400", 0 }, // add al, 0x00
	{ "0200", 0 }, // add al, byte [eax]
	{ "670000", 0 }, // add byte [bx+si*1], al
	{ "800000", 0 }, // add byte [eax], 0x00
	{ "0000", 0 }, // add byte [eax], al
	{ "830000", 0 }, // add dword [eax], 0x00
	{ "0100", 0 }, // add dword [eax], eax
	{ "0300", 0 }, // add eax, dword [eax]
	{ "f20f5800", 0 }, // addsd xmm0, qword [eax]
	{ "f30f5800", 0 }, // addss xmm0, dword [eax]
	{ "660fd000", 0 }, // addsubpd xmm0, xmmword [eax]
	{ "f20fd000", 0 }, // addsubps xmm0, xmmword [eax]
	{ "2400", 0 }, // and al, 0x00
	{ "2200", 0 }, // and al, byte [eax]
	{ "2000", 0 }, // and byte [eax], al
	{ "2100", 0 }, // and dword [eax], eax
	{ "2300", 0 }, // and eax, dword [eax]
	{ "6300", 0 }, // arpl word [eax], ax
	{ "6200", 0 }, // bound eax, qword [eax]
	{ "0fbc00", 0 }, // bsf eax, dword [eax]
	{ "0fbd00", 0 }, // bsr eax, dword [eax]
	{ "0fc8", 0 }, // bswap eax
	{ "0fcd", 0 }, // bswap ebp
	{ "0fcb", 0 }, // bswap ebx
	{ "0fc9", 0 }, // bswap ecx
	{ "0fcf", 0 }, // bswap edi
	{ "0fca", 0 }, // bswap edx
	{ "0fce", 0 }, // bswap esi
	{ "0fcc", 0 }, // bswap esp
	{ "0fa300", 0 }, // bt dword [eax], eax
	{ "0fbb00", 0 }, // btc dword [eax], eax
	{ "0fb300", 0 }, // btr dword [eax], eax
	{ "0fab00", 0 }, // bts dword [eax], eax
	{ "e800000000", 0 }, // call 0x5
	{ "ff10", 0 }, // call dword [eax]
	{ "6698", 0 }, // cbw
	{ "99", 0 }, // cdq
	{ "f8", 0 }, // clc
	{ "fc", 0 }, // cld
	{ "0fae38", 0 }, // clflush zmmword [eax]
	{ "0f01dd", 0 }, // clgi
	{ "fa", 0 }, // cli
	{ "0f06", 0 }, // clts
	{ "f5", 0 }, // cmc
	{ "0f4700", 0 }, // cmovnbe eax, dword [eax]
	{ "0f4300", 0 }, // cmovnb eax, dword [eax]
	{ "0f4200", 0 }, // cmovb eax, dword [eax]
	{ "0f4600", 0 }, // cmovbe eax, dword [eax]
	{ "0f4400", 0 }, // cmovz eax, dword [eax]
	{ "0f4f00", 0 }, // cmovnle eax, dword [eax]
	{ "0f4d00", 0 }, // cmovnl eax, dword [eax]
	{ "0f4c00", 0 }, // cmovl eax, dword [eax]
	{ "0f4e00", 0 }, // cmovle eax, dword [eax]
	{ "0f4500", 0 }, // cmovnz eax, dword [eax]
	{ "0f4100", 0 }, // cmovno eax, dword [eax]
	{ "0f4b00", 0 }, // cmovnp eax, dword [eax]
	{ "0f4900", 0 }, // cmovns eax, dword [eax]
	{ "0f4000", 0 }, // cmovo eax, dword [eax]
	{ "0f4a00", 0 }, // cmovp eax, dword [eax]
	{ "0f4800", 0 }, // cmovs eax, dword [eax]
	{ "3c00", 0 }, // cmp al, 0x00
	{ "3a00", 0 }, // cmp al, byte [eax]
	{ "3800", 0 }, // cmp byte [eax], al
	{ "3900", 0 }, // cmp dword [eax], eax
	{ "3b00", 0 }, // cmp eax, dword [eax]
	{ "660fc20000", 0 }, // cmppd xmm0, xmmword [eax], 0x00
	{ "0fc20000", 0 }, // cmpps xmm0, xmmword [eax], 0x00
	{ "f20fc20000", 0 }, // cmpsd xmm0, qword [eax], 0x00
	{ "f30fc20000", 0 }, // cmpss xmm0, dword [eax], 0x00
	{ "660fc20002", 0 }, // cmppd xmm0, xmmword [eax], 0x02
	{ "0fc20002", 0 }, // cmpps xmm0, xmmword [eax], 0x02
	{ "f20fc20002", 0 }, // cmpsd xmm0, qword [eax], 0x02
	{ "f30fc20002", 0 }, // cmpss xmm0, dword [eax], 0x02
	{ "660fc20001", 0 }, // cmppd xmm0, xmmword [eax], 0x01
	{ "0fc20001", 0 }, // cmpps xmm0, xmmword [eax], 0x01
	{ "f20fc20001", 0 }, // cmpsd xmm0, qword [eax], 0x01
	{ "f30fc20001", 0 }, // cmpss xmm0, dword [eax], 0x01
	{ "660fc20004", 0 }, // cmppd xmm0, xmmword [eax], 0x04
	{ "0fc20004", 0 }, // cmpps xmm0, xmmword [eax], 0x04
	{ "f20fc20004", 0 }, // cmpsd xmm0, qword [eax], 0x04
	{ "f30fc20004", 0 }, // cmpss xmm0, dword [eax], 0x04
	{ "660fc20006", 0 }, // cmppd xmm0, xmmword [eax], 0x06
	{ "0fc20006", 0 }, // cmpps xmm0, xmmword [eax], 0x06
	{ "f20fc20006", 0 }, // cmpsd xmm0, qword [eax], 0x06
	{ "f30fc20006", 0 }, // cmpss xmm0, dword [eax], 0x06
	{ "660fc20005", 0 }, // cmppd xmm0, xmmword [eax], 0x05
	{ "0fc20005", 0 }, // cmpps xmm0, xmmword [eax], 0x05
	{ "f20fc20005", 0 }, // cmpsd xmm0, qword [eax], 0x05
	{ "f30fc20005", 0 }, // cmpss xmm0, dword [eax], 0x05
	{ "660fc20007", 0 }, // cmppd xmm0, xmmword [eax], 0x07
	{ "0fc20007", 0 }, // cmpps xmm0, xmmword [eax], 0x07
	{ "f20fc20007", 0 }, // cmpsd xmm0, qword [eax], 0x07
	{ "f30fc20007", 0 }, // cmpss xmm0, dword [eax], 0x07
	{ "660fc20003", 0 }, // cmppd xmm0, xmmword [eax], 0x03
	{ "0fc20003", 0 }, // cmpps xmm0, xmmword [eax], 0x03
	{ "f20fc20003", 0 }, // cmpsd xmm0, qword [eax], 0x03
	{ "f30fc20003", 0 }, // cmpss xmm0, dword [eax], 0x03
	{ "0fb000", 0 }, // cmpxchg byte [eax], al
	{ "0fb100", 0 }, // cmpxchg dword [eax], eax
	{ "0fa2", 0 }, // cpuid
	{ "f20f38f000", 0 }, // crc32 eax, byte [eax]
	{ "f20f38f100", 0 }, // crc32 eax, dword [eax]
	{ "6699", 0 }, // cwd
	{ "98", 0 }, // cwde
	{ "27", 0 }, // daa
	{ "2f", 0 }, // das
	{ "fe08", 0 }, // dec byte [eax]
	{ "ff08", 0 }, // dec dword [eax]
	{ "48", 0 }, // dec eax
	{ "4d", 0 }, // dec ebp
	{ "4b", 0 }, // dec ebx
	{ "49", 0 }, // dec ecx
	{ "4f", 0 }, // dec edi
	{ "4a", 0 }, // dec edx
	{ "4e", 0 }, // dec esi
	{ "4c", 0 }, // dec esp
	{ "f630", 0 }, // div byte [eax]
	{ "66f7f0", 0 }, // div ax
	{ "f7f0", 0 }, // div eax
	{ "f20f5e00", 0 }, // divsd xmm0, qword [eax]
	{ "f30f5e00", 0 }, // divss xmm0, dword [eax]
	{ "0f77", 0 }, // emms
	{ "f30f1efb", 0 }, // endbr32
	{ "c8020000", 0 }, // enter 0x02, 0x00
	{ "0f0e", 0 }, // femms
	{ "0fae08", 0 }, // fxrstor [eax]
	{ "0fae00", 0 }, // fxsave [eax]
	{ "0f37", 0 }, // getsec
	{ "660f7c00", 0 }, // haddpd xmm0, xmmword [eax]
	{ "f20f7c00", 0 }, // haddps xmm0, xmmword [eax]
	{ "f4", 0 }, // hlt
	{ "660f7d00", 0 }, // hsubpd xmm0, xmmword [eax]
	{ "f20f7d00", 0 }, // hsubps xmm0, xmmword [eax]
	{ "f638", 0 }, // idiv byte [eax]
	{ "66f7f8", 0 }, // idiv ax
	{ "f7f8", 0 }, // idiv eax
	{ "f628", 0 }, // imul byte [eax]
	{ "0faf00", 0 }, // imul eax, dword [eax]
	{ "6b0000", 0 }, // imul eax, dword [eax], 0x00
	{ "66f7e8", 0 }, // imul ax
	{ "e400", 0 }, // in al, 0x00
	{ "ec", 0 }, // in al, dx
	{ "e500", 0 }, // in eax, 0x00
	{ "e58c", 0 }, // in eax, 0x8c
	{ "ed", 0 }, // in eax, dx
	{ "fe00", 0 }, // inc byte [eax]
	{ "ff00", 0 }, // inc dword [eax]
	{ "40", 0 }, // inc eax
	{ "45", 0 }, // inc ebp
	{ "43", 0 }, // inc ebx
	{ "41", 0 }, // inc ecx
	{ "47", 0 }, // inc edi
	{ "42", 0 }, // inc edx
	{ "46", 0 }, // inc esi
	{ "44", 0 }, // inc esp
	{ "6c", 0 }, // insb
	{ "6d", 0 }, // insd
	{ "cd01", 0 }, // int 0x01
	{ "cd03", 0 }, // int 0x03
	{ "f1", 0 }, // int1
	{ "cc", 0 }, // int3
	{ "ce", 0 }, // into
	{ "0f08", 0 }, // invd
	{ "0f0138", 0 }, // invlpg byte [eax]
	{ "66cf", 0 }, // iret
	{ "cf", 0 }, // iretd
	{ "7700", 0 }, // jnbe 0x2
	{ "7300", 0 }, // jnb 0x2
	{ "7200", 0 }, // jb 0x2
	{ "7600", 0 }, // jbe 0x2
	{ "7400", 0 }, // jz 0x2
	{ "7f00", 0 }, // jnle 0x2
	{ "7d00", 0 }, // jnl 0x2
	{ "7c00", 0 }, // jl 0x2
	{ "7e00", 0 }, // jle 0x2
	{ "7500", 0 }, // jnz 0x2
	{ "7100", 0 }, // jno 0x2
	{ "7b00", 0 }, // jnp 0x2
	{ "7900", 0 }, // jns 0x2
	{ "7000", 0 }, // jo 0x2
	{ "7a00", 0 }, // jp 0x2
	{ "7800", 0 }, // js 0x2
	{ "e308", 0x68 }, // jecxz 0x72
	{ "67e308", 0x42 }, // jcxz 0x4d
	{ "9f", 0 }, // lahf
	{ "0f0200", 0 }, // lar eax, word [eax]
	{ "ff18", 0 }, // call far fword [eax]
	{ "f20ff000", 0 }, // lddqu xmm0, xmmword [eax]
	{ "0fae10", 0 }, // ldmxcsr dword [eax]
	{ "c500", 0 }, // lds eax, fword [eax]
	{ "8d00", 0 }, // lea eax, dword [eax]
	{ "c9", 0 }, // leave
	{ "c400", 0 }, // les eax, fword [eax]
	{ "0faee8", 0 }, // lfence
	{ "0f0110", 0 }, // lgdt fword [eax]
	{ "0f0118", 0 }, // lidt fword [eax]
	{ "0f00d0", 0 }, // lldt ax
	{ "0f0010", 0 }, // lldt word [eax]
	{ "0f01f0", 0 }, // lmsw ax
	{ "0f0130", 0 }, // lmsw word [eax]
	{ "646766f02130", 0 }, // lock and word fs:[bx+si*1], si
	{ "ac", 0 }, // lodsb
	{ "ad", 0 }, // lodsd
	{ "0f0300", 0 }, // lsl eax, word [eax]
	{ "0f00d8", 0 }, // ltr ax
	{ "0f0018", 0 }, // ltr word [eax]
	{ "f30fbd00", 0 }, // lzcnt eax, dword [eax]
	{ "0faef0", 0 }, // mfence
	{ "0f01c8", 0 }, // monitor
	{ "b400", 0 }, // mov ah, 0x00
	{ "b000", 0 }, // mov al, 0x00
	{ "a000000000", 0 }, // mov al, byte [0x0]
	{ "8a00", 0 }, // mov al, byte [eax]
	{ "b700", 0 }, // mov bh, 0x00
	{ "b300", 0 }, // mov bl, 0x00
	{ "a200000000", 0 }, // mov byte [0x0], al
	{ "c60000", 0 }, // mov byte [eax], 0x00
	{ "8800", 0 }, // mov byte [eax], al
	{ "b500", 0 }, // mov ch, 0x00
	{ "b100", 0 }, // mov cl, 0x00
	{ "b600", 0 }, // mov dh, 0x00
	{ "b200", 0 }, // mov dl, 0x00
	{ "a300000000", 0 }, // mov dword [0x0], eax
	{ "c70000000000", 0 }, // mov dword [eax], 0x00
	{ "8900", 0 }, // mov dword [eax], eax
	{ "2e8900", 0 }, // mov dword cs:[eax], eax
	{ "3e8900", 0 }, // mov dword ds:[eax], eax
	{ "268900", 0 }, // mov dword es:[eax], eax
	{ "648900", 0 }, // mov dword fs:[eax], eax
	{ "658900", 0 }, // mov dword gs:[eax], eax
	{ "368900", 0 }, // mov dword ss:[eax], eax
	{ "b800000000", 0 }, // mov eax, 0x00
	{ "a100000000", 0 }, // mov eax, dword [0x0]
	{ "8b00", 0 }, // mov eax, dword [eax]
	{ "8b4500", 0 }, // mov eax, dword [ebp]
	{ "8b0424", 0 }, // mov eax, dword [esp]
	{ "648b4500", 0 }, // mov eax, dword fs:[ebp]
	{ "bd00000000", 0 }, // mov ebp, 0x00
	{ "bb00000000", 0 }, // mov ebx, 0x00
	{ "b900000000", 0 }, // mov ecx, 0x00
	{ "bf00000000", 0 }, // mov edi, 0x00
	{ "ba00000000", 0 }, // mov edx, 0x00
	{ "8e00", 0 }, // mov es, word [eax]
	{ "be00000000", 0 }, // mov esi, 0x00
	{ "bc00000000", 0 }, // mov esp, 0x00
	{ "8c00", 0 }, // mov word [eax], es
	{ "660f2800", 0 }, // movapd xmm0, xmmword [eax]
	{ "660f2900", 0 }, // movapd xmmword [eax], xmm0
	{ "660f1700", 0 }, // movhpd qword [eax], xmm0
	{ "660f1600", 0 }, // movhpd xmm0, qword [eax]
	{ "660f1300", 0 }, // movlpd qword [eax], xmm0
	{ "660f1200", 0 }, // movlpd xmm0, qword [eax]
	{ "660fe700", 0 }, // movntdq xmmword [eax], xmm0
	{ "0fc300", 0 }, // movnti dword [eax], eax
	{ "0fe700", 0 }, // movntq qword [eax], mm0
	{ "660fd600", 0 }, // movq qword [eax], xmm0
	{ "a4", 0 }, // movsb
	{ "a5", 0 }, // movsd
	{ "f30f1600", 0 }, // movshdup xmm0, xmmword [eax]
	{ "f30f1200", 0 }, // movsldup xmm0, xmmword [eax]
	{ "f30f1100", 0 }, // movss dword [eax], xmm0
	{ "f30f1000", 0 }, // movss xmm0, dword [eax]
	{ "0fbe00", 0 }, // movsx eax, byte [eax]
	{ "0fbf00", 0 }, // movsx eax, word [eax]
	{ "660f1000", 0 }, // movupd xmm0, xmmword [eax]
	{ "660f1100", 0 }, // movupd xmmword [eax], xmm0
	{ "0fb600", 0 }, // movzx eax, byte [eax]
	{ "0fb700", 0 }, // movzx eax, word [eax]
	{ "c644040f00", 0 }, // mov byte [esp+eax*1+0x0f], 0x00
	{ "c644080f00", 0 }, // mov byte [eax+ecx*1+0x0f], 0x00
	{ "c6440a0204", 0 }, // mov byte [edx+ecx*1+0x02], 0x04
	{ "f20f5900", 0 }, // mulsd xmm0, qword [eax]
	{ "f30f5900", 0 }, // mulss xmm0, dword [eax]
	{ "0f01c9", 0 }, // mwait
	{ "9b", 0 }, // fwait
	{ "f618", 0 }, // neg byte [eax]
	{ "f7d8", 0 }, // neg eax
	{ "90", 0 }, // nop
	{ "f610", 0 }, // not byte [eax]
	{ "f6d0", 0 }, // not al
	{ "0c00", 0 }, // or al, 0x00
	{ "0800", 0 }, // or byte [eax], al
	{ "0900", 0 }, // or dword [eax], eax
	{ "0b00", 0 }, // or eax, dword [eax]
	{ "e600", 0 }, // out 0x00, al
	{ "e700", 0 }, // out 0x00, eax
	{ "e784", 0 }, // out 0x84, eax
	{ "ee", 0 }, // out dx, al
	{ "ef", 0 }, // out dx, eax
	{ "6e", 0 }, // outsb
	{ "6f", 0 }, // outsd
	{ "660fd400", 0 }, // paddq xmm0, xmmword [eax]
	{ "0fec00", 0 }, // paddsb mm0, qword [eax]
	{ "0fed00", 0 }, // paddsw mm0, qword [eax]
	{ "0fdc00", 0 }, // paddusb mm0, qword [eax]
	{ "0fdd00", 0 }, // paddusw mm0, qword [eax]
	{ "0fdb00", 0 }, // pand mm0, qword [eax]
	{ "0fdf00", 0 }, // pandn mm0, qword [eax]
	{ "f390", 0 }, // pause
	{ "0fe000", 0 }, // pavgb mm0, qword [eax]
	{ "0fe300", 0 }, // pavgw mm0, qword [eax]
	{ "660f3a14c000", 0 }, // pextrb eax, xmm0, 0x00
	{ "660f3a16c000", 0 }, // pextrd eax, xmm0, 0x00
	{ "0fc5c000", 0 }, // pextrw eax, mm0, 0x00
	{ "660fc5c000", 0 }, // pextrw eax, xmm0, 0x00
	{ "660f3a220000", 0 }, // pinsrd xmm0, dword [eax], 0x00
	{ "0fc40000", 0 }, // pinsrw mm0, word [eax], 0x00
	{ "660fc40000", 0 }, // pinsrw xmm0, word [eax], 0x00
	{ "0fee00", 0 }, // pmaxsw mm0, qword [eax]
	{ "0fde00", 0 }, // pmaxub mm0, qword [eax]
	{ "0fea00", 0 }, // pminsw mm0, qword [eax]
	{ "0fda00", 0 }, // pminub mm0, qword [eax]
	{ "1f", 0 }, // pop ds
	{ "8f00", 0 }, // pop dword [eax]
	{ "58", 0 }, // pop eax
	{ "5d", 0 }, // pop ebp
	{ "5b", 0 }, // pop ebx
	{ "59", 0 }, // pop ecx
	{ "5f", 0 }, // pop edi
	{ "5a", 0 }, // pop edx
	{ "07", 0 }, // pop es
	{ "5e", 0 }, // pop esi
	{ "5c", 0 }, // pop esp
	{ "0fa1", 0 }, // pop fs
	{ "0fa9", 0 }, // pop gs
	{ "17", 0 }, // pop ss
	{ "61", 0 }, // popad
	{ "6661", 0 }, // popa
	{ "9d", 0 }, // popfd
	{ "0feb00", 0 }, // por mm0, qword [eax]
	{ "0f1800", 0 }, // prefetchnta byte [eax]
	{ "0f1808", 0 }, // prefetcht0 byte [eax]
	{ "0f1810", 0 }, // prefetcht1 byte [eax]
	{ "0f1818", 0 }, // prefetcht2 byte [eax]
	{ "0f72e000", 0 }, // psrad mm0, 0x00
	{ "0fe200", 0 }, // psrad mm0, qword [eax]
	{ "660f72e000", 0 }, // psrad xmm0, 0x00
	{ "660fe200", 0 }, // psrad xmm0, xmmword [eax]
	{ "0f71e000", 0 }, // psraw mm0, 0x00
	{ "0fe100", 0 }, // psraw mm0, qword [eax]
	{ "660f71e000", 0 }, // psraw xmm0, 0x00
	{ "660fe100", 0 }, // psraw xmm0, xmmword [eax]
	{ "0fe800", 0 }, // psubsb mm0, qword [eax]
	{ "0fe900", 0 }, // psubsw mm0, qword [eax]
	{ "0fd800", 0 }, // psubusb mm0, qword [eax]
	{ "0fd900", 0 }, // psubusw mm0, qword [eax]
	{ "660f6d00", 0 }, // punpckhqdq xmm0, xmmword [eax]
	{ "660f6c00", 0 }, // punpcklqdq xmm0, xmmword [eax]
	{ "6a00", 0 }, // push 0x00
	{ "0e", 0 }, // push cs
	{ "1e", 0 }, // push ds
	{ "ff30", 0 }, // push dword [eax]
	{ "50", 0 }, // push eax
	{ "55", 0 }, // push ebp
	{ "53", 0 }, // push ebx
	{ "51", 0 }, // push ecx
	{ "57", 0 }, // push edi
	{ "52", 0 }, // push edx
	{ "06", 0 }, // push es
	{ "56", 0 }, // push esi
	{ "54", 0 }, // push esp
	{ "0fa0", 0 }, // push fs
	{ "0fa8", 0 }, // push gs
	{ "16", 0 }, // push ss
	{ "9c", 0 }, // pushfd
	{ "0fef00", 0 }, // pxor mm0, qword [eax]
	{ "0f32", 0 }, // rdmsr
	{ "0f33", 0 }, // rdpmc
	{ "0f31", 0 }, // rdtsc
	{ "0f01f9", 0 }, // rdtscp
	{ "f2a4", 0 }, // repne movsb
	{ "c3", 0 }, // ret
	{ "ca0000", 0 }, // ret far 0x00
	{ "cb", 0 }, // ret far
	{ "c00000", 0 }, // rol byte [eax], 0x00
	{ "d000", 0 }, // rol byte [eax], 0x01
	{ "d200", 0 }, // rol byte [eax], cl
	{ "c10000", 0 }, // rol dword [eax], 0x00
	{ "d100", 0 }, // rol dword [eax], 0x01
	{ "d300", 0 }, // rol dword [eax], cl
	{ "0faa", 0 }, // rsm
	{ "9e", 0 }, // sahf
	{ "d6", 0 }, // salc
	{ "1c00", 0 }, // sbb al, 0x00
	{ "1a00", 0 }, // sbb al, byte [eax]
	{ "1800", 0 }, // sbb byte [eax], al
	{ "1900", 0 }, // sbb dword [eax], eax
	{ "1b00", 0 }, // sbb eax, dword [eax]
	{ "ae", 0 }, // scasb
	{ "af", 0 }, // scasd
	{ "0faef8", 0 }, // sfence
	{ "0f0100", 0 }, // sgdt fword [eax]
	{ "0fa40000", 0 }, // shld dword [eax], eax, 0x00
	{ "0fa500", 0 }, // shld dword [eax], eax, cl
	{ "0fac0000", 0 }, // shrd dword [eax], eax, 0x00
	{ "0fad00", 0 }, // shrd dword [eax], eax, cl
	{ "660fc60000", 0 }, // shufpd xmm0, xmmword [eax], 0x00
	{ "0fc60000", 0 }, // shufps xmm0, xmmword [eax], 0x00
	{ "0f0108", 0 }, // sidt fword [eax]
	{ "0f0000", 0 }, // sldt word [eax]
	{ "660f01e0", 0 }, // smsw ax
	{ "0f01e0", 0 }, // smsw eax
	{ "0f0120", 0 }, // smsw word [eax]
	{ "0f01cb", 0 }, // stac
	{ "f9", 0 }, // stc
	{ "fd", 0 }, // std
	{ "0f01dc", 0 }, // stgi
	{ "fb", 0 }, // sti
	{ "0fae18", 0 }, // stmxcsr dword [eax]
	{ "aa", 0 }, // stosb
	{ "ab", 0 }, // stosd
	{ "0f0008", 0 }, // str word [eax]
	{ "2c00", 0 }, // sub al, 0x00
	{ "2a00", 0 }, // sub al, byte [eax]
	{ "2800", 0 }, // sub byte [eax], al
	{ "2900", 0 }, // sub dword [eax], eax
	{ "2b00", 0 }, // sub eax, dword [eax]
	{ "f20f5c00", 0 }, // subsd xmm0, qword [eax]
	{ "f30f5c00", 0 }, // subss xmm0, dword [eax]
	{ "0f05", 0 }, // syscall
	{ "0f34", 0 }, // sysenter
	{ "0f35", 0 }, // sysexit
	{ "0f07", 0 }, // sysret
	{ "a800", 0 }, // test al, 0x00
	{ "f60000", 0 }, // test byte [eax], 0x00
	{ "8400", 0 }, // test byte [eax], al
	{ "f70000000000", 0 }, // test dword [eax], 0x00
	{ "8500", 0 }, // test dword [eax], eax
	{ "a900000000", 0 }, // test eax, 0x00
	{ "0f0b", 0 }, // ud2
	{ "660f1500", 0 }, // unpckhpd xmm0, xmmword [eax]
	{ "660f1400", 0 }, // unpcklpd xmm0, xmmword [eax]
	{ "0f00e0", 0 }, // verr ax
	{ "0f0020", 0 }, // verr word [eax]
	{ "0f00e8", 0 }, // verw ax
	{ "0f0028", 0 }, // verw word [eax]
	{ "0f01c1", 0 }, // vmcall
	{ "660fc730", 0 }, // vmclear qword [eax]
	{ "0f01c2", 0 }, // vmlaunch
	{ "0f01d9", 0 }, // vmmcall
	{ "0fc730", 0 }, // vmptrld qword [eax]
	{ "0fc738", 0 }, // vmptrst qword [eax]
	{ "0f01c3", 0 }, // vmresume
	{ "0f01c4", 0 }, // vmxoff
	{ "f30fc730", 0 }, // vmxon qword [eax]
	{ "c5fc77", 0 }, // vzeroall
	{ "c5f877", 0 }, // vzeroupper
	{ "0f09", 0 }, // wbinvd
	{ "0f30", 0 }, // wrmsr
	{ "0fc000", 0 }, // xadd byte [eax], al
	{ "0fc100", 0 }, // xadd dword [eax], eax
	{ "8600", 0 }, // xchg byte [eax], al
	{ "8700", 0 }, // xchg dword [eax], eax
	{ "0f01d0", 0 }, // xgetbv
	{ "d7", 0 }, // xlat
	{ "3400", 0 }, // xor al, 0x00
	{ "3200", 0 }, // xor al, byte [eax]
	{ "3000", 0 }, // xor byte [eax], al
	{ "8030ff", 0 }, // xor byte [eax], 0xff
	{ "3100", 0 }, // xor dword [eax], eax
	{ "3300", 0 }, // xor eax, dword [eax]
	{ "0fae28", 0 }, // xrstor [eax]
	{ "0fae20", 0 }, // xsave [eax]
	{ "0f01d1", 0 }, // xsetbv
	{ "0fc729", 0 }, // xsaves [ecx]
	{ "0fae31", 0 }, // xsaveopt [ecx]
	{ "0fc719", 0 }, // xrstors [ecx]
	{ "0f0d00", 0 }, // prefetch byte [eax]
	{ "f3a4", 0 }, // rep movsb
	{ "c5fd58c0", 0 }, // vaddpd ymm0, ymm0, ymm0
	{ "660f38dec0", 0 }, // aesdec xmm0, xmm0
	{ "660f38dfc0", 0 }, // aesdeclast xmm0, xmm0
	{ "660f38dcc0", 0 }, // aesenc xmm0, xmm0
	{ "660f38ddc0", 0 }, // aesenclast xmm0, xmm0
	{ "660f38dbc0", 0 }, // aesimc xmm0, xmm0
	{ "660f3adfc000", 0 }, // aeskeygenassist xmm0, xmm0, 0x00
	{ "c4e279dec0", 0 }, // vaesdec xmm0, xmm0, xmm0
	{ "c4e279dfc0", 0 }, // vaesdeclast xmm0, xmm0, xmm0
	{ "c4e279dcc0", 0 }, // vaesenc xmm0, xmm0, xmm0
	{ "c4e279ddc0", 0 }, // vaesenclast xmm0, xmm0, xmm0
	{ "c4e279dbc0", 0 }, // vaesimc xmm0, xmm0
	{ "c4e379dfc000", 0 }, // vaeskeygenassist xmm0, xmm0, 0x00
	{ "c4e37d19c000", 0 }, // vextractf128 xmm0, ymm0, 0x00
	{ "c4e27d1a0500000000", 0 }, // vbroadcastf128 ymm0, xmmword [0x0]
	{ "c4e27d190500000000", 0 }, // vbroadcastsd ymm0, qword [0x0]
	{ "c4e37d18c000", 0 }, // vinsertf128 ymm0, ymm0, xmm0, 0x00
	{ "c4e37d06c000", 0 }, // vperm2f128 ymm0, ymm0, ymm0, 0x00
	{ "c4e27d0d0500000000", 0 }, // vpermilpd ymm0, ymm0, ymmword [0x0]
	{ "c4e27d0c0500000000", 0 }, // vpermilps ymm0, ymm0, ymmword [0x0]
	{ "c4e2f998c0", 0 }, // vfmadd132pd xmm0, xmm0, xmm0
	{ "c4e2f9a8c0", 0 }, // vfmadd213pd xmm0, xmm0, xmm0
	{ "c4e2f9b8c0", 0 }, // vfmadd231pd xmm0, xmm0, xmm0
	{ "660f5800", 0 }, // addpd xmm0, xmmword [eax]
	{ "c4e27d1800", 0 }, // vbroadcastss ymm0, dword [eax]
	{ "c4e27d2c0500000000", 0 }, // vmaskmovps ymm0, ymm0, ymmword [0x0]
	{ "c4e27d2d0500000000", 0 }, // vmaskmovpd ymm0, ymm0, ymmword [0x0]
	{ "660f3a44c000", 0 }, // pclmulqdq xmm0, xmm0, 0x00
	{ "c4e27d0ec0", 0 }, // vtestps ymm0, ymm0
	{ "c4e27d0fc0", 0 }, // vtestpd ymm0, ymm0
	{ "660f380000", 0 }, // pshufb xmm0, xmmword [eax]
	{ "660f380100", 0 }, // phaddw xmm0, xmmword [eax]
	{ "660f380200", 0 }, // phaddd xmm0, xmmword [eax]
	{ "660f380300", 0 }, // phaddsw xmm0, xmmword [eax]
	{ "660f380400", 0 }, // pmaddubsw xmm0, xmmword [eax]
	{ "660f380500", 0 }, // phsubw xmm0, xmmword [eax]
	{ "660f380600", 0 }, // phsubd xmm0, xmmword [eax]
	{ "660f380700", 0 }, // phsubsw xmm0, xmmword [eax]
	{ "660f3810c0", 0 }, // pblendvb xmm0, xmm0
	{ "660f3814c0", 0 }, // blendvps xmm0, xmm0
	{ "660f3815c0", 0 }, // blendvpd xmm0, xmm0
	{ "660f3817c0", 0 }, // ptest xmm0, xmm0
	{ "660f3837c0", 0 }, // pcmpgtq xmm0, xmm0
	{ "660f3840c0", 0 }, // pmulld xmm0, xmm0
	{ "660f3841c0", 0 }, // phminposuw xmm0, xmm0
	{ "0f38f100", 0 }, // movbe dword [eax], eax
	{ "0f38f000", 0 }, // movbe eax, dword [eax]
	{ "660f59ff", 0 }, // mulpd xmm7, xmm7
	{ "0f59ff", 0 }, // mulps xmm7, xmm7
	{ "660f3a42c000", 0 }, // mpsadbw xmm0, xmm0, 0x00
	{ "660f3a60c000", 0 }, // pcmpestrm xmm0, xmm0, 0x00
	{ "660f3a61c000", 0 }, // pcmpestri xmm0, xmm0, 0x00
	{ "660f3a62c000", 0 }, // pcmpistrm xmm0, xmm0, 0x00
	{ "660f3a63c000", 0 }, // pcmpistri xmm0, xmm0, 0x00
	{ "660f3a08c000", 0 }, // roundps xmm0, xmm0, 0x00
	{ "660f3a09c000", 0 }, // roundpd xmm0, xmm0, 0x00
	{ "660f3a0ac000", 0 }, // roundss xmm0, xmm0, 0x00
	{ "660f3a0bc000", 0 }, // roundsd xmm0, xmm0, 0x00
	{ "660f3a0cc000", 0 }, // blendps xmm0, xmm0, 0x00
	{ "660f3a0dc000", 0 }, // blendpd xmm0, xmm0, 0x00
	{ "660f3a0ec000", 0 }, // pblendw xmm0, xmm0, 0x00
	{ "660f3a0fc000", 0 }, // palignr xmm0, xmm0, 0x00
	{ "0f3a0fc000", 0 }, // palignr mm0, mm0, 0x00
	{ "0f71d000", 0 }, // psrlw mm0, 0x00
	{ "0f72d000", 0 }, // psrld mm0, 0x00
	{ "0f73d000", 0 }, // psrlq mm0, 0x00
	{ "0f71f000", 0 }, // psllw mm0, 0x00
	{ "0f73f000", 0 }, // psllq mm0, 0x00
	{ "660f71d000", 0 }, // psrlw xmm0, 0x00
	{ "660f72d000", 0 }, // psrld xmm0, 0x00
	{ "660f73d000", 0 }, // psrlq xmm0, 0x00
	{ "660f71f000", 0 }, // psllw xmm0, 0x00
	{ "660f72f000", 0 }, // pslld xmm0, 0x00
	{ "660f73f000", 0 }, // psllq xmm0, 0x00
	{ "660f73d800", 0 }, // psrldq xmm0, 0x00
	{ "660f73f800", 0 }, // pslldq xmm0, 0x00
	{ "0f5100", 0 }, // sqrtps xmm0, xmmword [eax]
	{ "660f5100", 0 }, // sqrtpd xmm0, xmmword [eax]
	{ "f20f5100", 0 }, // sqrtsd xmm0, qword [eax]
	{ "f30f5100", 0 }, // sqrtss xmm0, dword [eax]
	{ "0f5200", 0 }, // rsqrtps xmm0, xmmword [eax]
	{ "f30f5200", 0 }, // rsqrtss xmm0, dword [eax]
	{ "0f5300", 0 }, // rcpps xmm0, xmmword [eax]
	{ "f30f5300", 0 }, // rcpss xmm0, dword [eax]
	{ "0f5400", 0 }, // andps xmm0, xmmword [eax]
	{ "0f5500", 0 }, // andnps xmm0, xmmword [eax]
	{ "660f5400", 0 }, // andpd xmm0, xmmword [eax]
	{ "660f5500", 0 }, // andnpd xmm0, xmmword [eax]
	{ "0f5600", 0 }, // orps xmm0, xmmword [eax]
	{ "0f5700", 0 }, // xorps xmm0, xmmword [eax]
	{ "660f5600", 0 }, // orpd xmm0, xmmword [eax]
	{ "660f5700", 0 }, // xorpd xmm0, xmmword [eax]
	{ "0f5800", 0 }, // addps xmm0, xmmword [eax]
	{ "0f5c00", 0 }, // subps xmm0, xmmword [eax]
	{ "0f5900", 0 }, // mulps xmm0, xmmword [eax]
	{ "0f5e00", 0 }, // divps xmm0, xmmword [eax]
	{ "660f5c00", 0 }, // subpd xmm0, xmmword [eax]
	{ "660f5900", 0 }, // mulpd xmm0, xmmword [eax]
	{ "660f5e00", 0 }, // divpd xmm0, xmmword [eax]
	{ "0f5d00", 0 }, // minps xmm0, xmmword [eax]
	{ "0f5f00", 0 }, // maxps xmm0, xmmword [eax]
	{ "660f5d00", 0 }, // minpd xmm0, xmmword [eax]
	{ "660f5f00", 0 }, // maxpd xmm0, xmmword [eax]
	{ "f20f5d00", 0 }, // minsd xmm0, qword [eax]
	{ "f20f5f00", 0 }, // maxsd xmm0, qword [eax]
	{ "f30f5d00", 0 }, // minss xmm0, dword [eax]
	{ "f30f5f00", 0 }, // maxss xmm0, dword [eax]
	{ "0f6000", 0 }, // punpcklbw mm0, dword [eax]
	{ "0f6100", 0 }, // punpcklwd mm0, dword [eax]
	{ "0f6200", 0 }, // punpckldq mm0, dword [eax]
	{ "660f6000", 0 }, // punpcklbw xmm0, xmmword [eax]
	{ "660f6100", 0 }, // punpcklwd xmm0, xmmword [eax]
	{ "660f6200", 0 }, // punpckldq xmm0, xmmword [eax]
	{ "0f6300", 0 }, // packsswb mm0, qword [eax]
	{ "0f6700", 0 }, // packuswb mm0, qword [eax]
	{ "660f6300", 0 }, // packsswb xmm0, xmmword [eax]
	{ "660f6700", 0 }, // packuswb xmm0, xmmword [eax]
	{ "0f6400", 0 }, // pcmpgtb mm0, qword [eax]
	{ "0f6500", 0 }, // pcmpgtw mm0, qword [eax]
	{ "0f6600", 0 }, // pcmpgtd mm0, qword [eax]
	{ "660f6400", 0 }, // pcmpgtb xmm0, xmmword [eax]
	{ "660f6500", 0 }, // pcmpgtw xmm0, xmmword [eax]
	{ "660f6600", 0 }, // pcmpgtd xmm0, xmmword [eax]
	{ "0f6800", 0 }, // punpckhbw mm0, qword [eax]
	{ "0f6900", 0 }, // punpckhwd mm0, qword [eax]
	{ "0f6a00", 0 }, // punpckhdq mm0, qword [eax]
	{ "660f6800", 0 }, // punpckhbw xmm0, xmmword [eax]
	{ "660f6900", 0 }, // punpckhwd xmm0, xmmword [eax]
	{ "660f6a00", 0 }, // punpckhdq xmm0, xmmword [eax]
	{ "0f6b00", 0 }, // packssdw mm0, qword [eax]
	{ "660f6b00", 0 }, // packssdw xmm0, xmmword [eax]
	{ "0f380000", 0 }, // pshufb mm0, qword [eax]
	{ "0f700000", 0 }, // pshufw mm0, qword [eax], 0x00
	{ "660f700000", 0 }, // pshufd xmm0, xmmword [eax], 0x00
	{ "f20f700000", 0 }, // pshuflw xmm0, xmmword [eax], 0x00
	{ "f30f700000", 0 }, // pshufhw xmm0, xmmword [eax], 0x00
	{ "0f7400", 0 }, // pcmpeqb mm0, qword [eax]
	{ "0f7500", 0 }, // pcmpeqw mm0, qword [eax]
	{ "0f7600", 0 }, // pcmpeqd mm0, qword [eax]
	{ "660f7400", 0 }, // pcmpeqb xmm0, xmmword [eax]
	{ "660f7500", 0 }, // pcmpeqw xmm0, xmmword [eax]
	{ "660f7600", 0 }, // pcmpeqd xmm0, xmmword [eax]
	{ "0f6e00", 0 }, // movd mm0, dword [eax]
	{ "0f6f00", 0 }, // movq mm0, qword [eax]
	{ "0f7e00", 0 }, // movd dword [eax], mm0
	{ "0f7f00", 0 }, // movq qword [eax], mm0
	{ "660f6e00", 0 }, // movd xmm0, dword [eax]
	{ "660f6f00", 0 }, // movdqa xmm0, xmmword [eax]
	{ "660f7e00", 0 }, // movd dword [eax], xmm0
	{ "660f7f00", 0 }, // movdqa xmmword [eax], xmm0
	{ "f30f6f00", 0 }, // movdqu xmm0, xmmword [eax]
	{ "f30f7e00", 0 }, // movq xmm0, qword [eax]
	{ "f30f7f00", 0 }, // movdqu xmmword [eax], xmm0
	{ "660f3820c0", 0 }, // pmovsxbw xmm0, xmm0
	{ "660f3821c0", 0 }, // pmovsxbd xmm0, xmm0
	{ "660f3822c0", 0 }, // pmovsxbq xmm0, xmm0
	{ "660f3823c0", 0 }, // pmovsxwd xmm0, xmm0
	{ "660f3824c0", 0 }, // pmovsxwq xmm0, xmm0
	{ "660f3825c0", 0 }, // pmovsxdq xmm0, xmm0
	{ "660f3830c0", 0 }, // pmovzxbw xmm0, xmm0
	{ "660f3831c0", 0 }, // pmovzxbd xmm0, xmm0
	{ "660f3832c0", 0 }, // pmovzxbq xmm0, xmm0
	{ "660f3833c0", 0 }, // pmovzxwd xmm0, xmm0
	{ "660f3834c0", 0 }, // pmovzxwq xmm0, xmm0
	{ "660f3835c0", 0 }, // pmovzxdq xmm0, xmm0
	{ "660f3838c0", 0 }, // pminsb xmm0, xmm0
	{ "660f3839c0", 0 }, // pminsd xmm0, xmm0
	{ "660f383ac0", 0 }, // pminuw xmm0, xmm0
	{ "660f383bc0", 0 }, // pminud xmm0, xmm0
	{ "660f383cc0", 0 }, // pmaxsb xmm0, xmm0
	{ "660f383dc0", 0 }, // pmaxsd xmm0, xmm0
	{ "660f383ec0", 0 }, // pmaxuw xmm0, xmm0
	{ "660f383fc0", 0 }, // pmaxud xmm0, xmm0
	{ "660f3808c0", 0 }, // psignb xmm0, xmm0
	{ "660f3809c0", 0 }, // psignw xmm0, xmm0
	{ "660f380ac0", 0 }, // psignd xmm0, xmm0
	{ "660f380bc0", 0 }, // pmulhrsw xmm0, xmm0
	{ "660f381cc0", 0 }, // pabsb xmm0, xmm0
	{ "660f381dc0", 0 }, // pabsw xmm0, xmm0
	{ "660f381ec0", 0 }, // pabsd xmm0, xmm0
	{ "660f3828c0", 0 }, // pmuldq xmm0, xmm0
	{ "660f3829c0", 0 }, // pcmpeqq xmm0, xmm0
	{ "660f382a00", 0 }, // movntdqa xmm0, xmmword [eax]
	{ "660f382bc0", 0 }, // packusdw xmm0, xmm0
	{ "660f3a17c000", 0 }, // extractps eax, xmm0, 0x00
	{ "660f3a20c000", 0 }, // pinsrb xmm0, eax, 0x00
	{ "660f3a21c000", 0 }, // insertps xmm0, xmm0, 0x00
	{ "660f3a40c000", 0 }, // dpps xmm0, xmm0, 0x00
	{ "660f3a41c000", 0 }, // dppd xmm0, xmm0, 0x00
	{ "0f72f000", 0 }, // pslld mm0, 0x00
	{ "0f1000", 0 }, // movups xmm0, xmmword [eax]
	{ "0f1100", 0 }, // movups xmmword [eax], xmm0
	{ "0f1400", 0 }, // unpcklps xmm0, xmmword [eax]
	{ "0f1500", 0 }, // unpckhps xmm0, xmmword [eax]
	{ "0f1200", 0 }, // movlps xmm0, qword [eax]
	{ "0f1300", 0 }, // movlps qword [eax], xmm0
	{ "0f1600", 0 }, // movhps xmm0, qword [eax]
	{ "0f1700", 0 }, // movhps qword [eax], xmm0
	{ "0f50c0", 0 }, // movmskps eax, xmm0
	{ "660f50c0", 0 }, // movmskpd eax, xmm0
	{ "c4e3796dc000", 0 }, // vfmsubpd xmm0, xmm0, xmm0, xmm0
	{ "c4e3796cc000", 0 }, // vfmsubps xmm0, xmm0, xmm0, xmm0
	{ "c4e3796fc000", 0 }, // vfmsubsd xmm0, xmm0, xmm0, xmm0
	{ "c4e3796ec000", 0 }, // vfmsubss xmm0, xmm0, xmm0, xmm0
	{ "c4e37979c000", 0 }, // vfnmaddpd xmm0, xmm0, xmm0, xmm0
	{ "c4e37978c000", 0 }, // vfnmaddps xmm0, xmm0, xmm0, xmm0
	{ "c4e3797bc000", 0 }, // vfnmaddsd xmm0, xmm0, xmm0, xmm0
	{ "c4e3797ac000", 0 }, // vfnmaddss xmm0, xmm0, xmm0, xmm0
	{ "c4e37d79c000", 0 }, // vfnmaddpd ymm0, ymm0, ymm0, ymm0
	{ "c4e37d78c000", 0 }, // vfnmaddps ymm0, ymm0, ymm0, ymm0
	{ "c4e3797dc000", 0 }, // vfnmsubpd xmm0, xmm0, xmm0, xmm0
	{ "c4e3797cc000", 0 }, // vfnmsubps xmm0, xmm0, xmm0, xmm0
	{ "c4e3797fc000", 0 }, // vfnmsubsd xmm0, xmm0, xmm0, xmm0
	{ "c4e3797ec000", 0 }, // vfnmsubss xmm0, xmm0, xmm0, xmm0
	{ "c4e37d7dc000", 0 }, // vfnmsubpd ymm0, ymm0, ymm0, ymm0
	{ "c4e37d7cc000", 0 }, // vfnmsubps ymm0, ymm0, ymm0, ymm0
	{ "f20f1000", 0 }, // movsd xmm0, qword [eax]
	{ "f20f1100", 0 }, // movsd qword [eax], xmm0
	{ "f20f1200", 0 }, // movddup xmm0, qword [eax]
	{ "0f5a00", 0 }, // cvtps2pd xmm0, qword [eax]
	{ "660f5a00", 0 }, // cvtpd2ps xmm0, xmmword [eax]
	{ "f20f5a00", 0 }, // cvtsd2ss xmm0, qword [eax]
	{ "f30f5a00", 0 }, // cvtss2sd xmm0, dword [eax]
	{ "0f5b00", 0 }, // cvtdq2ps xmm0, xmmword [eax]
	{ "660f5b00", 0 }, // cvtps2dq xmm0, xmmword [eax]
	{ "f30f5b00", 0 }, // cvttps2dq xmm0, xmmword [eax]
	{ "660fe600", 0 }, // cvttpd2dq xmm0, xmmword [eax]
	{ "f20fe600", 0 }, // cvtpd2dq xmm0, xmmword [eax]
	{ "f30fe600", 0 }, // cvtdq2pd xmm0, qword [eax]
	{ "0f2c00", 0 }, // cvttps2pi mm0, qword [eax]
	{ "660f2c00", 0 }, // cvttpd2pi mm0, xmmword [eax]
	{ "f20f2c00", 0 }, // cvttsd2si eax, qword [eax]
	{ "f30f2c00", 0 }, // cvttss2si eax, dword [eax]
	{ "0f2a00", 0 }, // cvtpi2ps xmm0, qword [eax]
	{ "660f2a00", 0 }, // cvtpi2pd xmm0, qword [eax]
	{ "f20f2a00", 0 }, // cvtsi2sd xmm0, dword [eax]
	{ "f30f2a00", 0 }, // cvtsi2ss xmm0, dword [eax]
	{ "0f2d00", 0 }, // cvtps2pi mm0, qword [eax]
	{ "f20f2d00", 0 }, // cvtsd2si eax, qword [eax]
	{ "f30f2d00", 0 }, // cvtss2si eax, dword [eax]
	{ "660f2d00", 0 }, // cvtpd2pi mm0, xmmword [eax]
	{ "0f2800", 0 }, // movaps xmm0, xmmword [eax]
	{ "0f2900", 0 }, // movaps xmmword [eax], xmm0
	{ "0f2b00", 0 }, // movntps xmmword [eax], xmm0
	{ "660f2b00", 0 }, // movntpd xmmword [eax], xmm0
	{ "0f2e00", 0 }, // ucomiss xmm0, dword [eax]
	{ "0f2f00", 0 }, // comiss xmm0, dword [eax]
	{ "660f2e00", 0 }, // ucomisd xmm0, qword [eax]
	{ "660f2f00", 0 }, // comisd xmm0, qword [eax]
	{ "0ff800", 0 }, // psubb mm0, qword [eax]
	{ "0ff900", 0 }, // psubw mm0, qword [eax]
	{ "0ffa00", 0 }, // psubd mm0, qword [eax]
	{ "0ffb00", 0 }, // psubq mm0, qword [eax]
	{ "0ffc00", 0 }, // paddb mm0, qword [eax]
	{ "0ffd00", 0 }, // paddw mm0, qword [eax]
	{ "0ffe00", 0 }, // paddd mm0, qword [eax]
	{ "0fd100", 0 }, // psrlw mm0, qword [eax]
	{ "0fd200", 0 }, // psrld mm0, qword [eax]
	{ "0fd300", 0 }, // psrlq mm0, qword [eax]
	{ "660fd100", 0 }, // psrlw xmm0, xmmword [eax]
	{ "660fd200", 0 }, // psrld xmm0, xmmword [eax]
	{ "660fd300", 0 }, // psrlq xmm0, xmmword [eax]
	{ "0ff100", 0 }, // psllw mm0, qword [eax]
	{ "0ff200", 0 }, // pslld mm0, qword [eax]
	{ "0ff300", 0 }, // psllq mm0, qword [eax]
	{ "660ff100", 0 }, // psllw xmm0, xmmword [eax]
	{ "660ff200", 0 }, // pslld xmm0, xmmword [eax]
	{ "660ff300", 0 }, // psllq xmm0, xmmword [eax]
	{ "0fd500", 0 }, // pmullw mm0, qword [eax]
	{ "660fd500", 0 }, // pmullw xmm0, xmmword [eax]
	{ "0fe400", 0 }, // pmulhuw mm0, qword [eax]
	{ "660fe400", 0 }, // pmulhuw xmm0, xmmword [eax]
	{ "0fe500", 0 }, // pmulhw mm0, qword [eax]
	{ "660fe500", 0 }, // pmulhw xmm0, xmmword [eax]
	{ "0ff400", 0 }, // pmuludq mm0, qword [eax]
	{ "660ff400", 0 }, // pmuludq xmm0, xmmword [eax]
	{ "0ff500", 0 }, // pmaddwd mm0, qword [eax]
	{ "660ff500", 0 }, // pmaddwd xmm0, xmmword [eax]
	{ "0ff600", 0 }, // psadbw mm0, qword [eax]
	{ "660ff600", 0 }, // psadbw xmm0, xmmword [eax]
	{ "660fd800", 0 }, // psubusb xmm0, xmmword [eax]
	{ "660fd900", 0 }, // psubusw xmm0, xmmword [eax]
	{ "660fda00", 0 }, // pminub xmm0, xmmword [eax]
	{ "660fde00", 0 }, // pmaxub xmm0, xmmword [eax]
	{ "660fdb00", 0 }, // pand xmm0, xmmword [eax]
	{ "660fdf00", 0 }, // pandn xmm0, xmmword [eax]
	{ "660fdc00", 0 }, // paddusb xmm0, xmmword [eax]
	{ "660fdd00", 0 }, // paddusw xmm0, xmmword [eax]
	{ "660fe000", 0 }, // pavgb xmm0, xmmword [eax]
	{ "660fe300", 0 }, // pavgw xmm0, xmmword [eax]
	{ "660fe800", 0 }, // psubsb xmm0, xmmword [eax]
	{ "660fe900", 0 }, // psubsw xmm0, xmmword [eax]
	{ "660fea00", 0 }, // pminsw xmm0, xmmword [eax]
	{ "660fee00", 0 }, // pmaxsw xmm0, xmmword [eax]
	{ "660feb00", 0 }, // por xmm0, xmmword [eax]
	{ "660fec00", 0 }, // paddsb xmm0, xmmword [eax]
	{ "660fed00", 0 }, // paddsw xmm0, xmmword [eax]
	{ "660fef00", 0 }, // pxor xmm0, xmmword [eax]
	{ "660ff800", 0 }, // psubb xmm0, xmmword [eax]
	{ "660ff900", 0 }, // psubw xmm0, xmmword [eax]
	{ "660ffa00", 0 }, // psubd xmm0, xmmword [eax]
	{ "660ffb00", 0 }, // psubq xmm0, xmmword [eax]
	{ "660ffc00", 0 }, // paddb xmm0, xmmword [eax]
	{ "660ffd00", 0 }, // paddw xmm0, xmmword [eax]
	{ "660ffe00", 0 }, // paddd xmm0, xmmword [eax]
	{ "8fe878a6c000", 0 }, // vpmadcsswd xmm0, xmm0, xmm0, xmm0
	{ "8fe97881c0", 0 }, // vfrczpd xmm0, xmm0
	{ "8fe97880c0", 0 }, // vfrczps xmm0, xmm0
	{ "8fe97883c0", 0 }, // vfrczsd xmm0, xmm0
	{ "8fe97882c0", 0 }, // vfrczss xmm0, xmm0
	{ "8fe978c2c0", 0 }, // vphaddbd xmm0, xmm0
	{ "8fe978c3c0", 0 }, // vphaddbq xmm0, xmm0
	{ "8fe978c1c0", 0 }, // vphaddbw xmm0, xmm0
	{ "8fe978cbc0", 0 }, // vphadddq xmm0, xmm0
	{ "8fe978c6c0", 0 }, // vphaddwd xmm0, xmm0
	{ "8fe978c7c0", 0 }, // vphaddwq xmm0, xmm0
	{ "8fe978e1c0", 0 }, // vphsubbw xmm0, xmm0
	{ "8fe978e3c0", 0 }, // vphsubdq xmm0, xmm0
	{ "8fe978e2c0", 0 }, // vphsubwd xmm0, xmm0
	{ "c4e37969c000", 0 }, // vfmaddpd xmm0, xmm0, xmm0, xmm0
	{ "c4e37968c000", 0 }, // vfmaddps xmm0, xmm0, xmm0, xmm0
	{ "c4e3796bc000", 0 }, // vfmaddsd xmm0, xmm0, xmm0, xmm0
	{ "c4e3796ac000", 0 }, // vfmaddss xmm0, xmm0, xmm0, xmm0
	{ "c4e37d69c000", 0 }, // vfmaddpd ymm0, ymm0, ymm0, ymm0
	{ "c4e37d68c000", 0 }, // vfmaddps ymm0, ymm0, ymm0, ymm0
	{ "c4e37d6dc000", 0 }, // vfmsubpd ymm0, ymm0, ymm0, ymm0
	{ "c4e37d6cc000", 0 }, // vfmsubps ymm0, ymm0, ymm0, ymm0
	{ "c4e3795dc000", 0 }, // vfmaddsubpd xmm0, xmm0, xmm0, xmm0
	{ "c4e3795cc000", 0 }, // vfmaddsubps xmm0, xmm0, xmm0, xmm0
	{ "c4e3795fc000", 0 }, // vfmsubaddpd xmm0, xmm0, xmm0, xmm0
	{ "c4e3795ec000", 0 }, // vfmsubaddps xmm0, xmm0, xmm0, xmm0
	{ "c4e37d5dc000", 0 }, // vfmaddsubpd ymm0, ymm0, ymm0, ymm0
	{ "c4e37d5cc000", 0 }, // vfmaddsubps ymm0, ymm0, ymm0, ymm0
	{ "c4e37d5ec000", 0 }, // vfmsubaddps ymm0, ymm0, ymm0, ymm0
	{ "c4e37d5fc000", 0 }, // vfmsubaddpd ymm0, ymm0, ymm0, ymm0
	{ "8fe878a2c000", 0 }, // vpcmov xmm0, xmm0, xmm0, xmm0
	{ "8fe878ccc000", 0 }, // vpcomb xmm0, xmm0, xmm0, 0x00
	{ "8fe878cec000", 0 }, // vpcomd xmm0, xmm0, xmm0, 0x00
	{ "8fe878cfc000", 0 }, // vpcomq xmm0, xmm0, xmm0, 0x00
	{ "8fe878ecc000", 0 }, // vpcomub xmm0, xmm0, xmm0, 0x00
	{ "8fe878eec000", 0 }, // vpcomud xmm0, xmm0, xmm0, 0x00
	{ "8fe878efc000", 0 }, // vpcomuq xmm0, xmm0, xmm0, 0x00
	{ "8fe878edc000", 0 }, // vpcomuw xmm0, xmm0, xmm0, 0x00
	{ "8fe878cdc000", 0 }, // vpcomw xmm0, xmm0, xmm0, 0x00
	{ "8fe8789ec000", 0 }, // vpmacsdd xmm0, xmm0, xmm0, xmm0
	{ "8fe8789fc000", 0 }, // vpmacsdqh xmm0, xmm0, xmm0, xmm0
	{ "8fe87897c000", 0 }, // vpmacsdql xmm0, xmm0, xmm0, xmm0
	{ "8fe8788ec000", 0 }, // vpmacssdd xmm0, xmm0, xmm0, xmm0
	{ "8fe8788fc000", 0 }, // vpmacssdqh xmm0, xmm0, xmm0, xmm0
	{ "8fe87887c000", 0 }, // vpmacssdql xmm0, xmm0, xmm0, xmm0
	{ "8fe87886c000", 0 }, // vpmacsswd xmm0, xmm0, xmm0, xmm0
	{ "8fe87885c000", 0 }, // vpmacssww xmm0, xmm0, xmm0, xmm0
	{ "8fe87896c000", 0 }, // vpmacswd xmm0, xmm0, xmm0, xmm0
	{ "8fe87895c000", 0 }, // vpmacsww xmm0, xmm0, xmm0, xmm0
	{ "8fe878b6c000", 0 }, // vpmadcswd xmm0, xmm0, xmm0, xmm0
	{ "8fe878a3c000", 0 }, // vpperm xmm0, xmm0, xmm0, xmm0
	{ "8fe97890c0", 0 }, // vprotb xmm0, xmm0, xmm0
	{ "8fe97892c0", 0 }, // vprotd xmm0, xmm0, xmm0
	{ "8fe97893c0", 0 }, // vprotq xmm0, xmm0, xmm0
	{ "8fe97891c0", 0 }, // vprotw xmm0, xmm0, xmm0
	{ "8fe97898c0", 0 }, // vpshab xmm0, xmm0, xmm0
	{ "8fe9789ac0", 0 }, // vpshad xmm0, xmm0, xmm0
	{ "8fe9789bc0", 0 }, // vpshaq xmm0, xmm0, xmm0
	{ "8fe97899c0", 0 }, // vpshaw xmm0, xmm0, xmm0
	{ "8fe97894c0", 0 }, // vpshlb xmm0, xmm0, xmm0
	{ "8fe97896c0", 0 }, // vpshld xmm0, xmm0, xmm0
	{ "8fe97897c0", 0 }, // vpshlq xmm0, xmm0, xmm0
	{ "8fe97895c0", 0 }, // vpshlw xmm0, xmm0, xmm0
	{ "8fe978d2c0", 0 }, // vphaddubd xmm0, xmm0
	{ "8fe978d3c0", 0 }, // vphaddubq xmm0, xmm0
	{ "8fe978d1c0", 0 }, // vphaddubw xmm0, xmm0
	{ "8fe978dbc0", 0 }, // vphaddudq xmm0, xmm0
	{ "8fe978d6c0", 0 }, // vphadduwd xmm0, xmm0
	{ "8fe978d7c0", 0 }, // vphadduwq xmm0, xmm0
	{ "a6", 0 }, // cmpsb
	{ "a7", 0 }, // cmpsd
	{ "f620", 0 }, // mul byte [eax]
	{ "66f720", 0 }, // mul word [eax]
	{ "f720", 0 }, // mul dword [eax]
	{ "c2ff00", 0 }, // ret 0xff
	{ "d210", 0 }, // rcl byte [eax], cl
	{ "d010", 0 }, // rcl byte [eax], 0x01
	{ "d310", 0 }, // rcl dword [eax], cl
	{ "d110", 0 }, // rcl dword [eax], 0x01
	{ "d218", 0 }, // rcr byte [eax], cl
	{ "d018", 0 }, // rcr byte [eax], 0x01
	{ "d318", 0 }, // rcr dword [eax], cl
	{ "d118", 0 }, // rcr dword [eax], 0x01
	{ "c00800", 0 }, // ror byte [eax], 0x00
	{ "d008", 0 }, // ror byte [eax], 0x01
	{ "d208", 0 }, // ror byte [eax], cl
	{ "c10800", 0 }, // ror dword [eax], 0x00
	{ "d108", 0 }, // ror dword [eax], 0x01
	{ "d308", 0 }, // ror dword [eax], cl
	{ "c1fa05", 0 }, // sar edx, 0x05
	{ "c1e205", 0 }, // shl edx, 0x05
	{ "c1ea05", 0 }, // shr edx, 0x05
	{ "86d0", 0 }, // xchg al, dl
	{ "86c2", 0 }, // xchg dl, al
	{ "6692", 0 }, // xchg dx, ax
	{ "86f4", 0 }, // xchg ah, dh
	{ "86e6", 0 }, // xchg dh, ah
	{ "95", 0 }, // xchg ebp, eax
	{ "93", 0 }, // xchg ebx, eax
	{ "91", 0 }, // xchg ecx, eax
	{ "97", 0 }, // xchg edi, eax
	{ "92", 0 }, // xchg edx, eax
	{ "96", 0 }, // xchg esi, eax
	{ "94", 0 }, // xchg esp, eax
	{ "87cb", 0 }, // xchg ebx, ecx
	{ "87e9", 0 }, // xchg ecx, ebp
	{ "87d9", 0 }, // xchg ecx, ebx
	{ "87c9", 0 }, // xchg ecx, ecx
	{ "0f94c0", 0 }, // setz al
	{ "f20f58c1", 0 }, // addsd xmm0, xmm1
	{ "f30f58c1", 0 }, // addss xmm0, xmm1
	{ "f20f5cc1", 0 }, // subsd xmm0, xmm1
	{ "f30f5cc1", 0 }, // subss xmm0, xmm1
	{ "f20f59c1", 0 }, // mulsd xmm0, xmm1
	{ "f30f59c1", 0 }, // mulss xmm0, xmm1
	{ "f20f5ec1", 0 }, // divsd xmm0, xmm1
	{ "f30f5ec1", 0 }, // divss xmm0, xmm1
	{ "f20f2ac0", 0 }, // cvtsi2sd xmm0, eax
	{ "f30f2ac0", 0 }, // cvtsi2ss xmm0, eax
	{ "f20f2dc0", 0 }, // cvtsd2si eax, xmm0
	{ "f30f2dc0", 0 }, // cvtss2si eax, xmm0
	{ "f20f2cc0", 0 }, // cvttsd2si eax, xmm0
	{ "f30f2cc0", 0 }, // cvttss2si eax, xmm0
	{ "f20f5ac1", 0 }, // cvtsd2ss xmm0, xmm1
	{ "f30f5ac1", 0 }, // cvtss2sd xmm0, xmm1
};

bool test_assembler_round_trip_x86_32(void) {
	return check_round_trip("x86", 32, false, round_trip_x86_32, RZ_ARRAY_SIZE(round_trip_x86_32));
}

static const RoundTripTest round_trip_x86_64[] = {
	{ "488d05f90f0000", 0 }, // lea rax, qword [rip+0xff9]
	{ "c9", 0 }, // leave
	{ "90", 0 }, // nop
	{ "c3", 0 }, // ret
	{ "4983c003", 0 }, // add r8, 0x03
	{ "4983c204", 0 }, // add r10, 0x04
	{ "0f01f8", 0 }, // swapgs
	{ "48833821", 0 }, // cmp qword [rax], 0x21
	{ "48f7e0", 0 }, // mul rax
	{ "48f7f0", 0 }, // div rax
	{ "48f7f8", 0 }, // idiv rax
	{ "48f7e8", 0 }, // imul rax
	{ "e303", 0x34 }, // jrcxz 0x39
	{ "67e303", 0x44 }, // jecxz 0x4a
	{ "8d00", 0 }, // lea eax, qword [rax]
	{ "b800000000", 0 }, // mov eax, 0x00
	{ "b9ffffff7f", 0 }, // mov ecx, 0x7fffffff
	{ "be00000080", 0 }, // mov esi, 0x80000000
	{ "bfffffffff", 0 }, // mov edi, 0xffffffff
	{ "48c7c0ffffff7f", 0 }, // mov rax, 0x7fffffff
	{ "48b80000008000000000", 0 }, // mov rax, 0x80000000
	{ "48b8efbeadde00000000", 0 }, // mov rax, 0xdeadbeef
	{ "48b8ffffffff00000000", 0 }, // mov rax, 0xffffffff
	{ "48b80000000001000000", 0 }, // mov rax, 0x100000000
	{ "48c7c000000000", 0 }, // mov rax, 0x00
	{ "48c7c0ffffffff", 0 }, // mov rax, 0xffffffffffffffff
	{ "48c7c0feffffff", 0 }, // mov rax, 0xfffffffffffffffe
	{ "48c7c000000080", 0 }, // mov rax, 0xffffffff80000000
	{ "48b8ffffff7fffffffff", 0 }, // mov rax, 0xffffffff7fffffff
	{ "49c7c1ffffff7f", 0 }, // mov r9, 0x7fffffff
	{ "49ba0000008000000000", 0 }, // mov r10, 0x80000000
	{ "49bb0000000001000000", 0 }, // mov r11, 0x100000000
	{ "49c7c600000080", 0 }, // mov r14, 0xffffffff80000000
	{ "49bfffffff7fffffffff", 0 }, // mov r15, 0xffffffff7fffffff
	{ "4158", 0 }, // pop r8
	{ "415f", 0 }, // pop r15
	{ "9d", 0 }, // popfq
	{ "9c", 0 }, // pushfq
	{ "4150", 0 }, // push r8
	{ "4151", 0 }, // push r9
	{ "4152", 0 }, // push r10
	{ "4153", 0 }, // push r11
	{ "4154", 0 }, // push r12
	{ "4155", 0 }, // push r13
	{ "4156", 0 }, // push r14
	{ "4157", 0 }, // push r15
	{ "41ffd0", 0 }, // call r8
	{ "41ffd1", 0 }, // call r9
	{ "41ffd2", 0 }, // call r10
	{ "41ffd3", 0 }, // call r11
	{ "41ffd4", 0 }, // call r12
	{ "41ffd5", 0 }, // call r13
	{ "41ffd6", 0 }, // call r14
	{ "41ffd7", 0 }, // call r15
	{ "49c7c401000000", 0 }, // mov r12, 0x01
	{ "f30f1efa", 0 }, // endbr64
	{ "c8080000", 0 }, // enter 0x08, 0x00
	{ "4190", 0 }, // xchg r8d, eax
	{ "4892", 0 }, // xchg rdx, rax
	{ "4990", 0 }, // xchg r8, rax
	{ "4887da", 0 }, // xchg rdx, rbx
	{ "4887d3", 0 }, // xchg rbx, rdx
	{ "4d87f8", 0 }, // xchg r8, r15
	{ "4d87c7", 0 }, // xchg r15, r8
	{ "4587f8", 0 }, // xchg r8d, r15d
	{ "4587c7", 0 }, // xchg r15d, r8d
	{ "4c87c2", 0 }, // xchg rdx, r8
	{ "4987d7", 0 }, // xchg r15, rdx
	{ "d9e8", 0 }, // fld1
	{ "d9ee", 0 }, // fldz
	{ "d9e9", 0 }, // fldl2t
	{ "d9ea", 0 }, // fldl2e
	{ "d9eb", 0 }, // fldpi
	{ "d9ec", 0 }, // fldlg2
	{ "d9ed", 0 }, // fldln2
	{ "f20f58c1", 0 }, // addsd xmm0, xmm1
	{ "f30f58c1", 0 }, // addss xmm0, xmm1
	{ "f20f5cc1", 0 }, // subsd xmm0, xmm1
	{ "f30f5cc1", 0 }, // subss xmm0, xmm1
	{ "f20f59c1", 0 }, // mulsd xmm0, xmm1
	{ "f30f59c1", 0 }, // mulss xmm0, xmm1
	{ "f20f5ec1", 0 }, // divsd xmm0, xmm1
	{ "f30f5ec1", 0 }, // divss xmm0, xmm1
	{ "f2480f2ac0", 0 }, // cvtsi2sd xmm0, rax
	{ "f20f2ac0", 0 }, // cvtsi2sd xmm0, eax
	{ "f3480f2ac0", 0 }, // cvtsi2ss xmm0, rax
	{ "f30f2ac0", 0 }, // cvtsi2ss xmm0, eax
	{ "f2480f2dc0", 0 }, // cvtsd2si rax, xmm0
	{ "f20f2dc0", 0 }, // cvtsd2si eax, xmm0
	{ "f3480f2dc0", 0 }, // cvtss2si rax, xmm0
	{ "f30f2dc0", 0 }, // cvtss2si eax, xmm0
	{ "f2480f2cc0", 0 }, // cvttsd2si rax, xmm0
	{ "f20f2cc0", 0 }, // cvttsd2si eax, xmm0
	{ "f3480f2cc0", 0 }, // cvttss2si rax, xmm0
	{ "f30f2cc0", 0 }, // cvttss2si eax, xmm0
	{ "f20f5ac1", 0 }, // cvtsd2ss xmm0, xmm1
	{ "f30f5ac1", 0 }, // cvtss2sd xmm0, xmm1
	{ "4883e1f0", 0 }, // and rcx, 0xfffffffffffffff0
	{ "4183c801", 0 }, // or r8d, 0x01
	{ "83d600", 0 }, // adc esi, 0x00
	{ "48835c2430ff", 0 }, // sbb qword [rsp+0x30], 0xffffffffffffffff
};

bool test_assembler_round_trip_x86_64(void) {
	return check_round_trip("x86", 64, false, round_trip_x86_64, RZ_ARRAY_SIZE(round_trip_x86_64));
}

#if WITH_GPL
/**
 * The encodings of the disassembly tests of test/db/asm/z80.
 */
static const RoundTripTest round_trip_z80[] = {
	{ "ce00", 0 }, // adc a, 0x00
	{ "8e", 0 }, // adc a, [hl]
	{ "dd8e00", 0 }, // adc a, [ix+0x00]
	{ "fd8e00", 0 }, // adc a, [iy+0x00]
	{ "8f", 0 }, // adc a, a
	{ "88", 0 }, // adc a, b
	{ "89", 0 }, // adc a, c
	{ "8a", 0 }, // adc a, d
	{ "8b", 0 }, // adc a, e
	{ "8c", 0 }, // adc a, h
	{ "dd8c", 0 }, // adc a, ixh
	{ "dd8d", 0 }, // adc a, ixl
	{ "fd8c", 0 }, // adc a, iyh
	{ "fd8d", 0 }, // adc a, iyl
	{ "8d", 0 }, // adc a, l
	{ "ed4a", 0 }, // adc hl, bc
	{ "ed5a", 0 }, // adc hl, de
	{ "ed6a", 0 }, // adc hl, hl
	{ "ed7a", 0 }, // adc hl, sp
	{ "c600", 0 }, // add a, 0x00
	{ "86", 0 }, // add a, [hl]
	{ "dd8600", 0 }, // add a, [ix+0x00]
	{ "fd8600", 0 }, // add a, [iy+0x00]
	{ "87", 0 }, // add a, a
	{ "80", 0 }, // add a, b
	{ "81", 0 }, // add a, c
	{ "82", 0 }, // add a, d
	{ "83", 0 }, // add a, e
	{ "84", 0 }, // add a, h
	{ "dd84", 0 }, // add a, ixh
	{ "dd85", 0 }, // add a, ixl
	{ "fd84", 0 }, // add a, iyh
	{ "fd85", 0 }, // add a, iyl
	{ "85", 0 }, // add a, l
	{ "09", 0 }, // add hl, bc
	{ "19", 0 }, // add hl, de
	{ "29", 0 }, // add hl, hl
	{ "39", 0 }, // add hl, sp
	{ "dd09", 0 }, // add ix, bc
	{ "dd19", 0 }, // add ix, de
	{ "dd29", 0 }, // add ix, ix
	{ "dd39", 0 }, // add ix, sp
	{ "fd09", 0 }, // add iy, bc
	{ "fd19", 0 }, // add iy, de
	{ "fd29", 0 }, // add iy, iy
	{ "fd39", 0 }, // add iy, sp
	{ "e600", 0 }, // and 0x00
	{ "a6", 0 }, // and [hl]
	{ "dda600", 0 }, // and [ix+0x00]
	{ "fda600", 0 }, // and [iy+0x00]
	{ "a7", 0 }, // and a
	{ "a0", 0 }, // and b
	{ "a1", 0 }, // and c
	{ "a2", 0 }, // and d
	{ "a3", 0 }, // and e
	{ "a4", 0 }, // and h
	{ "dda4", 0 }, // and ixh
	{ "dda5", 0 }, // and ixl
	{ "fda4", 0 }, // and iyh
	{ "fda5", 0 }, // and iyl
	{ "a5", 0 }, // and l
	{ "cb46", 0 }, // bit 0, [hl]
	{ "ddcb0046", 0 }, // bit 0, [ix+0x00]
	{ "fdcb0046", 0 }, // bit 0, [iy+0x00]
	{ "cb47", 0 }, // bit 0, a
	{ "cb40", 0 }, // bit 0, b
	{ "cb41", 0 }, // bit 0, c
	{ "cb42", 0 }, // bit 0, d
	{ "cb43", 0 }, // bit 0, e
	{ "cb44", 0 }, // bit 0, h
	{ "cb45", 0 }, // bit 0, l
	{ "cb4e", 0 }, // bit 1, [hl]
	{ "ddcb004e", 0 }, // bit 1, [ix+0x00]
	{ "fdcb004e", 0 }, // bit 1, [iy+0x00]
	{ "cb4f", 0 }, // bit 1, a
	{ "cb48", 0 }, // bit 1, b
	{ "cb49", 0 }, // bit 1, c
	{ "cb4a", 0 }, // bit 1, d
	{ "cb4b", 0 }, // bit 1, e
	{ "cb4c", 0 }, // bit 1, h
	{ "cb4d", 0 }, // bit 1, l
	{ "cb56", 0 }, // bit 2, [hl]
	{ "ddcb0056", 0 }, // bit 2, [ix+0x00]
	{ "fdcb0056", 0 }, // bit 2, [iy+0x00]
	{ "cb57", 0 }, // bit 2, a
	{ "cb50", 0 }, // bit 2, b
	{ "cb51", 0 }, // bit 2, c
	{ "cb52", 0 }, // bit 2, d
	{ "cb53", 0 }, // bit 2, e
	{ "cb54", 0 }, // bit 2, h
	{ "cb55", 0 }, // bit 2, l
	{ "cb5e", 0 }, // bit 3, [hl]
	{ "ddcb005e", 0 }, // bit 3, [ix+0x00]
	{ "fdcb005e", 0 }, // bit 3, [iy+0x00]
	{ "cb5f", 0 }, // bit 3, a
	{ "cb58", 0 }, // bit 3, b
	{ "cb59", 0 }, // bit 3, c
	{ "cb5a", 0 }, // bit 3, d
	{ "cb5b", 0 }, // bit 3, e
	{ "cb5c", 0 }, // bit 3, h
	{ "cb5d", 0 }, // bit 3, l
	{ "cb66", 0 }, // bit 4, [hl]
	{ "ddcb0066", 0 }, // bit 4, [ix+0x00]
	{ "fdcb0066", 0 }, // bit 4, [iy+0x00]
	{ "cb67", 0 }, // bit 4, a
	{ "cb60", 0 }, // bit 4, b
	{ "cb61", 0 }, // bit 4, c
	{ "cb62", 0 }, // bit 4, d
	{ "cb63", 0 }, // bit 4, e
	{ "cb64", 0 }, // bit 4, h
	{ "cb65", 0 }, // bit 4, l
	{ "cb6e", 0 }, // bit 5, [hl]
	{ "ddcb006e", 0 }, // bit 5, [ix+0x00]
	{ "fdcb006e", 0 }, // bit 5, [iy+0x00]
	{ "cb6f", 0 }, // bit 5, a
	{ "cb68", 0 }, // bit 5, b
	{ "cb69", 0 }, // bit 5, c
	{ "cb6a", 0 }, // bit 5, d
	{ "cb6b", 0 }, // bit 5, e
	{ "cb6c", 0 }, // bit 5, h
	{ "cb6d", 0 }, // bit 5, l
	{ "cb76", 0 }, // bit 6, [hl]
	{ "ddcb0076", 0 }, // bit 6, [ix+0x00]
	{ "fdcb0076", 0 }, // bit 6, [iy+0x00]
	{ "cb77", 0 }, // bit 6, a
	{ "cb70", 0 }, // bit 6, b
	{ "cb71", 0 }, // bit 6, c
	{ "cb72", 0 }, // bit 6, d
	{ "cb73", 0 }, // bit 6, e
	{ "cb74", 0 }, // bit 6, h
	{ "cb75", 0 }, // bit 6, l
	{ "cb7e", 0 }, // bit 7, [hl]
	{ "ddcb007e", 0 }, // bit 7, [ix+0x00]
	{ "fdcb007e", 0 }, // bit 7, [iy+0x00]
	{ "cb7f", 0 }, // bit 7, a
	{ "cb78", 0 }, // bit 7, b
	{ "cb79", 0 }, // bit 7, c
	{ "cb7a", 0 }, // bit 7, d
	{ "cb7b", 0 }, // bit 7, e
	{ "cb7c", 0 }, // bit 7, h
	{ "cb7d", 0 }, // bit 7, l
	{ "cd0000", 0 }, // call 0x0000
	{ "dc0000", 0 }, // call c, 0x0000
	{ "fc0000", 0 }, // call m, 0x0000
	{ "d40000", 0 }, // call nc, 0x0000
	{ "c40000", 0 }, // call nz, 0x0000
	{ "f40000", 0 }, // call p, 0x0000
	{ "ec0000", 0 }, // call pe, 0x0000
	{ "e40000", 0 }, // call po, 0x0000
	{ "cc0000", 0 }, // call z, 0x0000
	{ "3f", 0 }, // ccf
	{ "fe00", 0 }, // cp 0x00
	{ "be", 0 }, // cp [hl]
	{ "ddbe00", 0 }, // cp [ix+0x00]
	{ "fdbe00", 0 }, // cp [iy+0x00]
	{ "bf", 0 }, // cp a
	{ "b8", 0 }, // cp b
	{ "b9", 0 }, // cp c
	{ "ba", 0 }, // cp d
	{ "bb", 0 }, // cp e
	{ "bc", 0 }, // cp h
	{ "ddbc", 0 }, // cp ixh
	{ "ddbd", 0 }, // cp ixl
	{ "fdbc", 0 }, // cp iyh
	{ "fdbd", 0 }, // cp iyl
	{ "bd", 0 }, // cp l
	{ "eda9", 0 }, // cpd
	{ "edb9", 0 }, // cpdr
	{ "eda1", 0 }, // cpi
	{ "edb1", 0 }, // cpir
	{ "2f", 0 }, // cpl
	{ "27", 0 }, // daa
	{ "35", 0 }, // dec [hl]
	{ "dd3500", 0 }, // dec [ix+0x00]
	{ "fd3500", 0 }, // dec [iy+0x00]
	{ "3d", 0 }, // dec a
	{ "05", 0 }, // dec b
	{ "0b", 0 }, // dec bc
	{ "0d", 0 }, // dec c
	{ "15", 0 }, // dec d
	{ "1b", 0 }, // dec de
	{ "1d", 0 }, // dec e
	{ "25", 0 }, // dec h
	{ "2b", 0 }, // dec hl
	{ "dd2b", 0 }, // dec ix
	{ "dd25", 0 }, // dec ixh
	{ "dd2d", 0 }, // dec ixl
	{ "fd2b", 0 }, // dec iy
	{ "fd25", 0 }, // dec iyh
	{ "fd2d", 0 }, // dec iyl
	{ "2d", 0 }, // dec l
	{ "3b", 0 }, // dec sp
	{ "f3", 0 }, // di
	{ "10fe", 0 }, // djnz 0xfe
	{ "fb", 0 }, // ei
	{ "e3", 0 }, // ex [sp], hl
	{ "dde3", 0 }, // ex [sp], ix
	{ "fde3", 0 }, // ex [sp], iy
	{ "08", 0 }, // ex af, af'
	{ "eb", 0 }, // ex de, hl
	{ "d9", 0 }, // exx
	{ "76", 0 }, // halt
	{ "ed46", 0 }, // im 0
	{ "ed56", 0 }, // im 1
	{ "ed5e", 0 }, // im 2
	{ "ed70", 0 }, // in [c]
	{ "db00", 0 }, // in a, [0x00]
	{ "ed78", 0 }, // in a, [c]
	{ "ed40", 0 }, // in b, [c]
	{ "ed48", 0 }, // in c, [c]
	{ "ed50", 0 }, // in d, [c]
	{ "ed58", 0 }, // in e, [c]
	{ "ed60", 0 }, // in h, [c]
	{ "ed68", 0 }, // in l, [c]
	{ "34", 0 }, // inc [hl]
	{ "dd3400", 0 }, // inc [ix+0x00]
	{ "fd3400", 0 }, // inc [iy+0x00]
	{ "3c", 0 }, // inc a
	{ "04", 0 }, // inc b
	{ "03", 0 }, // inc bc
	{ "0c", 0 }, // inc c
	{ "14", 0 }, // inc d
	{ "13", 0 }, // inc de
	{ "1c", 0 }, // inc e
	{ "24", 0 }, // inc h
	{ "23", 0 }, // inc hl
	{ "dd23", 0 }, // inc ix
	{ "dd24", 0 }, // inc ixh
	{ "dd2c", 0 }, // inc ixl
	{ "fd23", 0 }, // inc iy
	{ "fd24", 0 }, // inc iyh
	{ "fd2c", 0 }, // inc iyl
	{ "2c", 0 }, // inc l
	{ "33", 0 }, // inc sp
	{ "edaa", 0 }, // ind
	{ "edba", 0 }, // indr
	{ "eda2", 0 }, // ini
	{ "edb2", 0 }, // inir
	{ "c30000", 0 }, // jp 0x0000
	{ "e9", 0 }, // jp [hl]
	{ "dde9", 0 }, // jp [ix]
	{ "fde9", 0 }, // jp [iy]
	{ "da0000", 0 }, // jp c, 0x0000
	{ "fa0000", 0 }, // jp m, 0x0000
	{ "d20000", 0 }, // jp nc, 0x0000
	{ "c20000", 0 }, // jp nz, 0x0000
	{ "f20000", 0 }, // jp p, 0x0000
	{ "ea0000", 0 }, // jp pe, 0x0000
	{ "e20000", 0 }, // jp po, 0x0000
	{ "ca0000", 0 }, // jp z, 0x0000
	{ "18fe", 0 }, // jr 0xfe
	{ "38fe", 0 }, // jr c, 0xfe
	{ "30fe", 0 }, // jr nc, 0xfe
	{ "20fe", 0 }, // jr nz, 0xfe
	{ "28fe", 0 }, // jr z, 0xfe
	{ "320000", 0 }, // ld [0x0000], a
	{ "ed430000", 0 }, // ld [0x0000], bc
	{ "ed530000", 0 }, // ld [0x0000], de
	{ "220000", 0 }, // ld [0x0000], hl
	{ "dd220000", 0 }, // ld [0x0000], ix
	{ "fd220000", 0 }, // ld [0x0000], iy
	{ "ed730000", 0 }, // ld [0x0000], sp
	{ "02", 0 }, // ld [bc], a
	{ "12", 0 }, // ld [de], a
	{ "3600", 0 }, // ld [hl], 0x00
	{ "77", 0 }, // ld [hl], a
	{ "70", 0 }, // ld [hl], b
	{ "71", 0 }, // ld [hl], c
	{ "72", 0 }, // ld [hl], d
	{ "73", 0 }, // ld [hl], e
	{ "74", 0 }, // ld [hl], h
	{ "75", 0 }, // ld [hl], l
	{ "dd360000", 0 }, // ld [ix+0x00], 0x00
	{ "dd7700", 0 }, // ld [ix+0x00], a
	{ "dd7000", 0 }, // ld [ix+0x00], b
	{ "dd7100", 0 }, // ld [ix+0x00], c
	{ "dd7200", 0 }, // ld [ix+0x00], d
	{ "dd7300", 0 }, // ld [ix+0x00], e
	{ "dd7400", 0 }, // ld [ix+0x00], h
	{ "dd7500", 0 }, // ld [ix+0x00], l
	{ "fd360000", 0 }, // ld [iy+0x00], 0x00
	{ "fd7700", 0 }, // ld [iy+0x00], a
	{ "fd7000", 0 }, // ld [iy+0x00], b
	{ "fd7100", 0 }, // ld [iy+0x00], c
	{ "fd7200", 0 }, // ld [iy+0x00], d
	{ "fd7300", 0 }, // ld [iy+0x00], e
	{ "fd7400", 0 }, // ld [iy+0x00], h
	{ "fd7500", 0 }, // ld [iy+0x00], l
	{ "3e00", 0 }, // ld a, 0x00
	{ "3a0000", 0 }, // ld a, [0x0000]
	{ "0a", 0 }, // ld a, [bc]
	{ "1a", 0 }, // ld a, [de]
	{ "7e", 0 }, // ld a, [hl]
	{ "dd7e00", 0 }, // ld a, [ix+0x00]
	{ "fd7e00", 0 }, // ld a, [iy+0x00]
	{ "7f", 0 }, // ld a, a
	{ "78", 0 }, // ld a, b
	{ "79", 0 }, // ld a, c
	{ "7a", 0 }, // ld a, d
	{ "7b", 0 }, // ld a, e
	{ "7c", 0 }, // ld a, h
	{ "ed57", 0 }, // ld a, i
	{ "dd7c", 0 }, // ld a, ixh
	{ "dd7d", 0 }, // ld a, ixl
	{ "fd7c", 0 }, // ld a, iyh
	{ "fd7d", 0 }, // ld a, iyl
	{ "7d", 0 }, // ld a, l
	{ "ed5f", 0 }, // ld a, r
	{ "0600", 0 }, // ld b, 0x00
	{ "46", 0 }, // ld b, [hl]
	{ "dd4600", 0 }, // ld b, [ix+0x00]
	{ "fd4600", 0 }, // ld b, [iy+0x00]
	{ "47", 0 }, // ld b, a
	{ "40", 0 }, // ld b, b
	{ "41", 0 }, // ld b, c
	{ "42", 0 }, // ld b, d
	{ "43", 0 }, // ld b, e
	{ "44", 0 }, // ld b, h
	{ "dd44", 0 }, // ld b, ixh
	{ "dd45", 0 }, // ld b, ixl
	{ "fd44", 0 }, // ld b, iyh
	{ "fd45", 0 }, // ld b, iyl
	{ "45", 0 }, // ld b, l
	{ "010000", 0 }, // ld bc, 0x0000
	{ "ed4b0000", 0 }, // ld bc, [0x0000]
	{ "0e00", 0 }, // ld c, 0x00
	{ "4e", 0 }, // ld c, [hl]
	{ "dd4e00", 0 }, // ld c, [ix+0x00]
	{ "fd4e00", 0 }, // ld c, [iy+0x00]
	{ "4f", 0 }, // ld c, a
	{ "48", 0 }, // ld c, b
	{ "49", 0 }, // ld c, c
	{ "4a", 0 }, // ld c, d
	{ "4b", 0 }, // ld c, e
	{ "4c", 0 }, // ld c, h
	{ "dd4c", 0 }, // ld c, ixh
	{ "dd4d", 0 }, // ld c, ixl
	{ "fd4c", 0 }, // ld c, iyh
	{ "fd4d", 0 }, // ld c, iyl
	{ "4d", 0 }, // ld c, l
	{ "1600", 0 }, // ld d, 0x00
	{ "56", 0 }, // ld d, [hl]
	{ "dd5600", 0 }, // ld d, [ix+0x00]
	{ "fd5600", 0 }, // ld d, [iy+0x00]
	{ "57", 0 }, // ld d, a
	{ "50", 0 }, // ld d, b
	{ "51", 0 }, // ld d, c
	{ "52", 0 }, // ld d, d
	{ "53", 0 }, // ld d, e
	{ "54", 0 }, // ld d, h
	{ "dd54", 0 }, // ld d, ixh
	{ "dd55", 0 }, // ld d, ixl
	{ "fd54", 0 }, // ld d, iyh
	{ "fd55", 0 }, // ld d, iyl
	{ "55", 0 }, // ld d, l
	{ "110000", 0 }, // ld de, 0x0000
	{ "ed5b0000", 0 }, // ld de, [0x0000]
	{ "1e00", 0 }, // ld e, 0x00
	{ "5e", 0 }, // ld e, [hl]
	{ "dd5e00", 0 }, // ld e, [ix+0x00]
	{ "fd5e00", 0 }, // ld e, [iy+0x00]
	{ "5f", 0 }, // ld e, a
	{ "58", 0 }, // ld e, b
	{ "59", 0 }, // ld e, c
	{ "5a", 0 }, // ld e, d
	{ "5b", 0 }, // ld e, e
	{ "5c", 0 }, // ld e, h
	{ "dd5c", 0 }, // ld e, ixh
	{ "dd5d", 0 }, // ld e, ixl
	{ "fd5c", 0 }, // ld e, iyh
	{ "fd5d", 0 }, // ld e, iyl
	{ "5d", 0 }, // ld e, l
	{ "2600", 0 }, // ld h, 0x00
	{ "66", 0 }, // ld h, [hl]
	{ "dd6600", 0 }, // ld h, [ix+0x00]
	{ "fd6600", 0 }, // ld h, [iy+0x00]
	{ "67", 0 }, // ld h, a
	{ "60", 0 }, // ld h, b
	{ "61", 0 }, // ld h, c
	{ "62", 0 }, // ld h, d
	{ "63", 0 }, // ld h, e
	{ "64", 0 }, // ld h, h
	{ "65", 0 }, // ld h, l
	{ "210000", 0 }, // ld hl, 0x0000
	{ "2a0000", 0 }, // ld hl, [0x0000]
	{ "ed47", 0 }, // ld i, a
	{ "dd210000", 0 }, // ld ix, 0x0000
	{ "dd2a0000", 0 }, // ld ix, [0x0000]
	{ "dd2600", 0 }, // ld ixh, 0x00
	{ "dd67", 0 }, // ld ixh, a
	{ "dd60", 0 }, // ld ixh, b
	{ "dd61", 0 }, // ld ixh, c
	{ "dd62", 0 }, // ld ixh, d
	{ "dd63", 0 }, // ld ixh, e
	{ "dd64", 0 }, // ld ixh, ixh
	{ "dd65", 0 }, // ld ixh, ixl
	{ "dd2e00", 0 }, // ld ixl, 0x00
	{ "dd6f", 0 }, // ld ixl, a
	{ "dd68", 0 }, // ld ixl, b
	{ "dd69", 0 }, // ld ixl, c
	{ "dd6a", 0 }, // ld ixl, d
	{ "dd6b", 0 }, // ld ixl, e
	{ "dd6c", 0 }, // ld ixl, ixh
	{ "dd6d", 0 }, // ld ixl, ixl
	{ "fd210000", 0 }, // ld iy, 0x0000
	{ "fd2a0000", 0 }, // ld iy, [0x0000]
	{ "fd2600", 0 }, // ld iyh, 0x00
	{ "fd67", 0 }, // ld iyh, a
	{ "fd60", 0 }, // ld iyh, b
	{ "fd61", 0 }, // ld iyh, c
	{ "fd62", 0 }, // ld iyh, d
	{ "fd63", 0 }, // ld iyh, e
	{ "fd64", 0 }, // ld iyh, iyh
	{ "fd65", 0 }, // ld iyh, iyl
	{ "fd2e00", 0 }, // ld iyl, 0x00
	{ "fd6f", 0 }, // ld iyl, a
	{ "fd68", 0 }, // ld iyl, b
	{ "fd69", 0 }, // ld iyl, c
	{ "fd6a", 0 }, // ld iyl, d
	{ "fd6b", 0 }, // ld iyl, e
	{ "fd6c", 0 }, // ld iyl, iyh
	{ "fd6d", 0 }, // ld iyl, iyl
	{ "2e00", 0 }, // ld l, 0x00
	{ "6e", 0 }, // ld l, [hl]
	{ "dd6e00", 0 }, // ld l, [ix+0x00]
	{ "fd6e00", 0 }, // ld l, [iy+0x00]
	{ "6f", 0 }, // ld l, a
	{ "68", 0 }, // ld l, b
	{ "69", 0 }, // ld l, c
	{ "6a", 0 }, // ld l, d
	{ "6b", 0 }, // ld l, e
	{ "6c", 0 }, // ld l, h
	{ "6d", 0 }, // ld l, l
	{ "ed4f", 0 }, // ld r, a
	{ "310000", 0 }, // ld sp, 0x0000
	{ "ed7b0000", 0 }, // ld sp, [0x0000]
	{ "f9", 0 }, // ld sp, hl
	{ "ddf9", 0 }, // ld sp, ix
	{ "fdf9", 0 }, // ld sp, iy
	{ "eda8", 0 }, // ldd
	{ "edb8", 0 }, // lddr
	{ "eda0", 0 }, // ldi
	{ "edb0", 0 }, // ldir
	{ "ed44", 0 }, // neg
	{ "00", 0 }, // nop
	{ "f600", 0 }, // or 0x00
	{ "b6", 0 }, // or [hl]
	{ "ddb600", 0 }, // or [ix+0x00]
	{ "fdb600", 0 }, // or [iy+0x00]
	{ "b7", 0 }, // or a
	{ "b0", 0 }, // or b
	{ "b1", 0 }, // or c
	{ "b2", 0 }, // or d
	{ "b3", 0 }, // or e
	{ "b4", 0 }, // or h
	{ "ddb4", 0 }, // or ixh
	{ "ddb5", 0 }, // or ixl
	{ "fdb4", 0 }, // or iyh
	{ "fdb5", 0 }, // or iyl
	{ "b5", 0 }, // or l
	{ "edbb", 0 }, // otdr
	{ "edb3", 0 }, // otir
	{ "d300", 0 }, // out [0x00], a
	{ "ed71", 0 }, // out [c], 0
	{ "ed79", 0 }, // out [c], a
	{ "ed41", 0 }, // out [c], b
	{ "ed49", 0 }, // out [c], c
	{ "ed51", 0 }, // out [c], d
	{ "ed59", 0 }, // out [c], e
	{ "ed61", 0 }, // out [c], h
	{ "ed69", 0 }, // out [c], l
	{ "edab", 0 }, // outd
	{ "eda3", 0 }, // outi
	{ "f1", 0 }, // pop af
	{ "c1", 0 }, // pop bc
	{ "d1", 0 }, // pop de
	{ "e1", 0 }, // pop hl
	{ "dde1", 0 }, // pop ix
	{ "fde1", 0 }, // pop iy
	{ "f5", 0 }, // push af
	{ "c5", 0 }, // push bc
	{ "d5", 0 }, // push de
	{ "e5", 0 }, // push hl
	{ "dde5", 0 }, // push ix
	{ "fde5", 0 }, // push iy
	{ "cb86", 0 }, // res 0, [hl]
	{ "ddcb0086", 0 }, // res 0, [ix+0x00]
	{ "ddcb0087", 0 }, // res 0, [ix+0x00], a
	{ "ddcb0080", 0 }, // res 0, [ix+0x00], b
	{ "ddcb0081", 0 }, // res 0, [ix+0x00], c
	{ "ddcb0082", 0 }, // res 0, [ix+0x00], d
	{ "ddcb0083", 0 }, // res 0, [ix+0x00], e
	{ "ddcb0084", 0 }, // res 0, [ix+0x00], h
	{ "ddcb0085", 0 }, // res 0, [ix+0x00], l
	{ "fdcb0086", 0 }, // res 0, [iy+0x00]
	{ "fdcb0087", 0 }, // res 0, [iy+0x00], a
	{ "fdcb0080", 0 }, // res 0, [iy+0x00], b
	{ "fdcb0081", 0 }, // res 0, [iy+0x00], c
	{ "fdcb0082", 0 }, // res 0, [iy+0x00], d
	{ "fdcb0083", 0 }, // res 0, [iy+0x00], e
	{ "fdcb0084", 0 }, // res 0, [iy+0x00], h
	{ "fdcb0085", 0 }, // res 0, [iy+0x00], l
	{ "cb87", 0 }, // res 0, a
	{ "cb80", 0 }, // res 0, b
	{ "cb81", 0 }, // res 0, c
	{ "cb82", 0 }, // res 0, d
	{ "cb83", 0 }, // res 0, e
	{ "cb84", 0 }, // res 0, h
	{ "cb85", 0 }, // res 0, l
	{ "cb8e", 0 }, // res 1, [hl]
	{ "ddcb008e", 0 }, // res 1, [ix+0x00]
	{ "ddcb008f", 0 }, // res 1, [ix+0x00], a
	{ "ddcb0088", 0 }, // res 1, [ix+0x00], b
	{ "ddcb0089", 0 }, // res 1, [ix+0x00], c
	{ "ddcb008a", 0 }, // res 1, [ix+0x00], d
	{ "ddcb008b", 0 }, // res 1, [ix+0x00], e
	{ "ddcb008c", 0 }, // res 1, [ix+0x00], h
	{ "ddcb008d", 0 }, // res 1, [ix+0x00], l
	{ "fdcb008e", 0 }, // res 1, [iy+0x00]
	{ "fdcb008f", 0 }, // res 1, [iy+0x00], a
	{ "fdcb0088", 0 }, // res 1, [iy+0x00], b
	{ "fdcb0089", 0 }, // res 1, [iy+0x00], c
	{ "fdcb008a", 0 }, // res 1, [iy+0x00], d
	{ "fdcb008b", 0 }, // res 1, [iy+0x00], e
	{ "fdcb008c", 0 }, // res 1, [iy+0x00], h
	{ "fdcb008d", 0 }, // res 1, [iy+0x00], l
	{ "cb8f", 0 }, // res 1, a
	{ "cb88", 0 }, // res 1, b
	{ "cb89", 0 }, // res 1, c
	{ "cb8a", 0 }, // res 1, d
	{ "cb8b", 0 }, // res 1, e
	{ "cb8c", 0 }, // res 1, h
	{ "cb8d", 0 }, // res 1, l
	{ "cb96", 0 }, // res 2, [hl]
	{ "ddcb0096", 0 }, // res 2, [ix+0x00]
	{ "ddcb0097", 0 }, // res 2, [ix+0x00], a
	{ "ddcb0090", 0 }, // res 2, [ix+0x00], b
	{ "ddcb0091", 0 }, // res 2, [ix+0x00], c
	{ "ddcb0092", 0 }, // res 2, [ix+0x00], d
	{ "ddcb0093", 0 }, // res 2, [ix+0x00], e
	{ "ddcb0094", 0 }, // res 2, [ix+0x00], h
	{ "ddcb0095", 0 }, // res 2, [ix+0x00], l
	{ "fdcb0096", 0 }, // res 2, [iy+0x00]
	{ "fdcb0097", 0 }, // res 2, [iy+0x00], a
	{ "fdcb0090", 0 }, // res 2, [iy+0x00], b
	{ "fdcb0091", 0 }, // res 2, [iy+0x00], c
	{ "fdcb0092", 0 }, // res 2, [iy+0x00], d
	{ "fdcb0093", 0 }, // res 2, [iy+0x00], e
	{ "fdcb0094", 0 }, // res 2, [iy+0x00], h
	{ "fdcb0095", 0 }, // res 2, [iy+0x00], l
	{ "cb97", 0 }, // res 2, a
	{ "cb90", 0 }, // res 2, b
	{ "cb91", 0 }, // res 2, c
	{ "cb92", 0 }, // res 2, d
	{ "cb93", 0 }, // res 2, e
	{ "cb94", 0 }, // res 2, h
	{ "cb95", 0 }, // res 2, l
	{ "cb9e", 0 }, // res 3, [hl]
	{ "ddcb009e", 0 }, // res 3, [ix+0x00]
	{ "ddcb009f", 0 }, // res 3, [ix+0x00], a
	{ "ddcb0098", 0 }, // res 3, [ix+0x00], b
	{ "ddcb0099", 0 }, // res 3, [ix+0x00], c
	{ "ddcb009a", 0 }, // res 3, [ix+0x00], d
	{ "ddcb009b", 0 }, // res 3, [ix+0x00], e
	{ "ddcb009c", 0 }, // res 3, [ix+0x00], h
	{ "ddcb009d", 0 }, // res 3, [ix+0x00], l
	{ "fdcb009e", 0 }, // res 3, [iy+0x00]
	{ "fdcb009f", 0 }, // res 3, [iy+0x00], a
	{ "fdcb0098", 0 }, // res 3, [iy+0x00], b
	{ "fdcb0099", 0 }, // res 3, [iy+0x00], c
	{ "fdcb009a", 0 }, // res 3, [iy+0x00], d
	{ "fdcb009b", 0 }, // res 3, [iy+0x00], e
	{ "fdcb009c", 0 }, // res 3, [iy+0x00], h
	{ "fdcb009d", 0 }, // res 3, [iy+0x00], l
	{ "cb9f", 0 }, // res 3, a
	{ "cb98", 0 }, // res 3, b
	{ "cb99", 0 }, // res 3, c
	{ "cb9a", 0 }, // res 3, d
	{ "cb9b", 0 }, // res 3, e
	{ "cb9c", 0 }, // res 3, h
	{ "cb9d", 0 }, // res 3, l
	{ "cba6", 0 }, // res 4, [hl]
	{ "ddcb00a6", 0 }, // res 4, [ix+0x00]
	{ "ddcb00a7", 0 }, // res 4, [ix+0x00], a
	{ "ddcb00a0", 0 }, // res 4, [ix+0x00], b
	{ "ddcb00a1", 0 }, // res 4, [ix+0x00], c
	{ "ddcb00a2", 0 }, // res 4, [ix+0x00], d
	{ "ddcb00a3", 0 }, // res 4, [ix+0x00], e
	{ "ddcb00a4", 0 }, // res 4, [ix+0x00], h
	{ "ddcb00a5", 0 }, // res 4, [ix+0x00], l
	{ "fdcb00a6", 0 }, // res 4, [iy+0x00]
	{ "fdcb00a7", 0 }, // res 4, [iy+0x00], a
	{ "fdcb00a0", 0 }, // res 4, [iy+0x00], b
	{ "fdcb00a1", 0 }, // res 4, [iy+0x00], c
	{ "fdcb00a2", 0 }, // res 4, [iy+0x00], d
	{ "fdcb00a3", 0 }, // res 4, [iy+0x00], e
	{ "fdcb00a4", 0 }, // res 4, [iy+0x00], h
	{ "fdcb00a5", 0 }, // res 4, [iy+0x00], l
	{ "cba7", 0 }, // res 4, a
	{ "cba0", 0 }, // res 4, b
	{ "cba1", 0 }, // res 4, c
	{ "cba2", 0 }, // res 4, d
	{ "cba3", 0 }, // res 4, e
	{ "cba4", 0 }, // res 4, h
	{ "cba5", 0 }, // res 4, l
	{ "cbae", 0 }, // res 5, [hl]
	{ "ddcb00ae", 0 }, // res 5, [ix+0x00]
	{ "ddcb00af", 0 }, // res 5, [ix+0x00], a
	{ "ddcb00a8", 0 }, // res 5, [ix+0x00], b
	{ "ddcb00a9", 0 }, // res 5, [ix+0x00], c
	{ "ddcb00aa", 0 }, // res 5, [ix+0x00], d
	{ "ddcb00ab", 0 }, // res 5, [ix+0x00], e
	{ "ddcb00ac", 0 }, // res 5, [ix+0x00], h
	{ "ddcb00ad", 0 }, // res 5, [ix+0x00], l
	{ "fdcb00ae", 0 }, // res 5, [iy+0x00]
	{ "fdcb00af", 0 }, // res 5, [iy+0x00], a
	{ "fdcb00a8", 0 }, // res 5, [iy+0x00], b
	{ "fdcb00a9", 0 }, // res 5, [iy+0x00], c
	{ "fdcb00aa", 0 }, // res 5, [iy+0x00], d
	{ "fdcb00ab", 0 }, // res 5, [iy+0x00], e
	{ "fdcb00ac", 0 }, // res 5, [iy+0x00], h
	{ "fdcb00ad", 0 }, // res 5, [iy+0x00], l
	{ "cbaf", 0 }, // res 5, a
	{ "cba8", 0 }, // res 5, b
	{ "cba9", 0 }, // res 5, c
	{ "cbaa", 0 }, // res 5, d
	{ "cbab", 0 }, // res 5, e
	{ "cbac", 0 }, // res 5, h
	{ "cbad", 0 }, // res 5, l
	{ "cbb6", 0 }, // res 6, [hl]
	{ "ddcb00b6", 0 }, // res 6, [ix+0x00]
	{ "ddcb00b7", 0 }, // res 6, [ix+0x00], a
	{ "ddcb00b0", 0 }, // res 6, [ix+0x00], b
	{ "ddcb00b1", 0 }, // res 6, [ix+0x00], c
	{ "ddcb00b2", 0 }, // res 6, [ix+0x00], d
	{ "ddcb00b3", 0 }, // res 6, [ix+0x00], e
	{ "ddcb00b4", 0 }, // res 6, [ix+0x00], h
	{ "ddcb00b5", 0 }, // res 6, [ix+0x00], l
	{ "fdcb00b6", 0 }, // res 6, [iy+0x00]
	{ "fdcb00b7", 0 }, // res 6, [iy+0x00], a
	{ "fdcb00b0", 0 }, // res 6, [iy+0x00], b
	{ "fdcb00b1", 0 }, // res 6, [iy+0x00], c
	{ "fdcb00b2", 0 }, // res 6, [iy+0x00], d
	{ "fdcb00b3", 0 }, // res 6, [iy+0x00], e
	{ "fdcb00b4", 0 }, // res 6, [iy+0x00], h
	{ "fdcb00b5", 0 }, // res 6, [iy+0x00], l
	{ "cbb7", 0 }, // res 6, a
	{ "cbb0", 0 }, // res 6, b
	{ "cbb1", 0 }, // res 6, c
	{ "cbb2", 0 }, // res 6, d
	{ "cbb3", 0 }, // res 6, e
	{ "cbb4", 0 }, // res 6, h
	{ "cbb5", 0 }, // res 6, l
	{ "cbbe", 0 }, // res 7, [hl]
	{ "ddcb00be", 0 }, // res 7, [ix+0x00]
	{ "ddcb00bf", 0 }, // res 7, [ix+0x00], a
	{ "ddcb00b8", 0 }, // res 7, [ix+0x00], b
	{ "ddcb00b9", 0 }, // res 7, [ix+0x00], c
	{ "ddcb00ba", 0 }, // res 7, [ix+0x00], d
	{ "ddcb00bb", 0 }, // res 7, [ix+0x00], e
	{ "ddcb00bc", 0 }, // res 7, [ix+0x00], h
	{ "ddcb00bd", 0 }, // res 7, [ix+0x00], l
	{ "fdcb00be", 0 }, // res 7, [iy+0x00]
	{ "fdcb00bf", 0 }, // res 7, [iy+0x00], a
	{ "fdcb00b8", 0 }, // res 7, [iy+0x00], b
	{ "fdcb00b9", 0 }, // res 7, [iy+0x00], c
	{ "fdcb00ba", 0 }, // res 7, [iy+0x00], d
	{ "fdcb00bb", 0 }, // res 7, [iy+0x00], e
	{ "fdcb00bc", 0 }, // res 7, [iy+0x00], h
	{ "fdcb00bd", 0 }, // res 7, [iy+0x00], l
	{ "cbbf", 0 }, // res 7, a
	{ "cbb8", 0 }, // res 7, b
	{ "cbb9", 0 }, // res 7, c
	{ "cbba", 0 }, // res 7, d
	{ "cbbb", 0 }, // res 7, e
	{ "cbbc", 0 }, // res 7, h
	{ "cbbd", 0 }, // res 7, l
	{ "d8", 0 }, // ret c
	{ "f8", 0 }, // ret m
	{ "d0", 0 }, // ret nc
	{ "c0", 0 }, // ret nz
	{ "f0", 0 }, // ret p
	{ "e8", 0 }, // ret pe
	{ "e0", 0 }, // ret po
	{ "c8", 0 }, // ret z
	{ "c9", 0 }, // ret
	{ "ed4d", 0 }, // reti
	{ "ed45", 0 }, // retn
	{ "cb16", 0 }, // rl [hl]
	{ "ddcb0016", 0 }, // rl [ix+0x00]
	{ "ddcb0017", 0 }, // rl [ix+0x00], a
	{ "ddcb0010", 0 }, // rl [ix+0x00], b
	{ "ddcb0011", 0 }, // rl [ix+0x00], c
	{ "ddcb0012", 0 }, // rl [ix+0x00], d
	{ "ddcb0013", 0 }, // rl [ix+0x00], e
	{ "ddcb0014", 0 }, // rl [ix+0x00], h
	{ "ddcb0015", 0 }, // rl [ix+0x00], l
	{ "fdcb0016", 0 }, // rl [iy+0x00]
	{ "cb17", 0 }, // rl a
	{ "fdcb0017", 0 }, // rl a, [iy+0x00]
	{ "cb10", 0 }, // rl b
	{ "fdcb0010", 0 }, // rl b, [iy+0x00]
	{ "cb11", 0 }, // rl c
	{ "fdcb0011", 0 }, // rl c, [iy+0x00]
	{ "cb12", 0 }, // rl d
	{ "fdcb0012", 0 }, // rl d, [iy+0x00]
	{ "cb13", 0 }, // rl e
	{ "fdcb0013", 0 }, // rl e, [iy+0x00]
	{ "cb14", 0 }, // rl h
	{ "fdcb0014", 0 }, // rl h, [iy+0x00]
	{ "cb15", 0 }, // rl l
	{ "fdcb0015", 0 }, // rl l, [iy+0x00]
	{ "17", 0 }, // rla
	{ "cb06", 0 }, // rlc [hl]
	{ "ddcb0006", 0 }, // rlc [ix+0x00]
	{ "ddcb0007", 0 }, // rlc [ix+0x00], a
	{ "ddcb0000", 0 }, // rlc [ix+0x00], b
	{ "ddcb0001", 0 }, // rlc [ix+0x00], c
	{ "ddcb0002", 0 }, // rlc [ix+0x00], d
	{ "ddcb0003", 0 }, // rlc [ix+0x00], e
	{ "ddcb0004", 0 }, // rlc [ix+0x00], h
	{ "ddcb0005", 0 }, // rlc [ix+0x00], l
	{ "fdcb0006", 0 }, // rlc [iy+0x00]
	{ "cb07", 0 }, // rlc a
	{ "fdcb0007", 0 }, // rlc a, [iy+0x00]
	{ "cb00", 0 }, // rlc b
	{ "fdcb0000", 0 }, // rlc b, [iy+0x00]
	{ "cb01", 0 }, // rlc c
	{ "fdcb0001", 0 }, // rlc c, [iy+0x00]
	{ "cb02", 0 }, // rlc d
	{ "fdcb0002", 0 }, // rlc d, [iy+0x00]
	{ "cb03", 0 }, // rlc e
	{ "fdcb0003", 0 }, // rlc e, [iy+0x00]
	{ "cb04", 0 }, // rlc h
	{ "fdcb0004", 0 }, // rlc h, [iy+0x00]
	{ "cb05", 0 }, // rlc l
	{ "fdcb0005", 0 }, // rlc l, [iy+0x00]
	{ "07", 0 }, // rlca
	{ "ed6f", 0 }, // rld
	{ "cb1e", 0 }, // rr [hl]
	{ "ddcb001e", 0 }, // rr [ix+0x00]
	{ "ddcb001f", 0 }, // rr [ix+0x00], a
	{ "ddcb0018", 0 }, // rr [ix+0x00], b
	{ "ddcb0019", 0 }, // rr [ix+0x00], c
	{ "ddcb001a", 0 }, // rr [ix+0x00], d
	{ "ddcb001b", 0 }, // rr [ix+0x00], e
	{ "ddcb001c", 0 }, // rr [ix+0x00], h
	{ "ddcb001d", 0 }, // rr [ix+0x00], l
	{ "fdcb001e", 0 }, // rr [iy+0x00]
	{ "cb1f", 0 }, // rr a
	{ "fdcb001f", 0 }, // rr a, [iy+0x00]
	{ "cb18", 0 }, // rr b
	{ "fdcb0018", 0 }, // rr b, [iy+0x00]
	{ "cb19", 0 }, // rr c
	{ "fdcb0019", 0 }, // rr c, [iy+0x00]
	{ "cb1a", 0 }, // rr d
	{ "fdcb001a", 0 }, // rr d, [iy+0x00]
	{ "cb1b", 0 }, // rr e
	{ "fdcb001b", 0 }, // rr e, [iy+0x00]
	{ "cb1c", 0 }, // rr h
	{ "fdcb001c", 0 }, // rr h, [iy+0x00]
	{ "cb1d", 0 }, // rr l
	{ "fdcb001d", 0 }, // rr l, [iy+0x00]
	{ "1f", 0 }, // rra
	{ "cb0e", 0 }, // rrc [hl]
	{ "ddcb000e", 0 }, // rrc [ix+0x00]
	{ "ddcb000f", 0 }, // rrc [ix+0x00], a
	{ "ddcb0008", 0 }, // rrc [ix+0x00], b
	{ "ddcb0009", 0 }, // rrc [ix+0x00], c
	{ "ddcb000a", 0 }, // rrc [ix+0x00], d
	{ "ddcb000b", 0 }, // rrc [ix+0x00], e
	{ "ddcb000c", 0 }, // rrc [ix+0x00], h
	{ "ddcb000d", 0 }, // rrc [ix+0x00], l
	{ "fdcb000e", 0 }, // rrc [iy+0x00]
	{ "cb0f", 0 }, // rrc a
	{ "fdcb000f", 0 }, // rrc a, [iy+0x00]
	{ "cb08", 0 }, // rrc b
	{ "fdcb0008", 0 }, // rrc b, [iy+0x00]
	{ "cb09", 0 }, // rrc c
	{ "fdcb0009", 0 }, // rrc c, [iy+0x00]
	{ "cb0a", 0 }, // rrc d
	{ "fdcb000a", 0 }, // rrc d, [iy+0x00]
	{ "cb0b", 0 }, // rrc e
	{ "fdcb000b", 0 }, // rrc e, [iy+0x00]
	{ "cb0c", 0 }, // rrc h
	{ "fdcb000c", 0 }, // rrc h, [iy+0x00]
	{ "cb0d", 0 }, // rrc l
	{ "fdcb000d", 0 }, // rrc l, [iy+0x00]
	{ "0f", 0 }, // rrca
	{ "ed67", 0 }, // rrd
	{ "c7", 0 }, // rst 0x00
	{ "cf", 0 }, // rst 0x08
	{ "d7", 0 }, // rst 0x10
	{ "df", 0 }, // rst 0x18
	{ "e7", 0 }, // rst 0x20
	{ "ef", 0 }, // rst 0x28
	{ "f7", 0 }, // rst 0x30
	{ "ff", 0 }, // rst 0x38
	{ "de00", 0 }, // sbc a, 0x00
	{ "9e", 0 }, // sbc a, [hl]
	{ "dd9e00", 0 }, // sbc a, [ix+0x00]
	{ "fd9e00", 0 }, // sbc a, [iy+0x00]
	{ "9f", 0 }, // sbc a, a
	{ "98", 0 }, // sbc a, b
	{ "99", 0 }, // sbc a, c
	{ "9a", 0 }, // sbc a, d
	{ "9b", 0 }, // sbc a, e
	{ "9c", 0 }, // sbc a, h
	{ "dd9c", 0 }, // sbc a, ixh
	{ "dd9d", 0 }, // sbc a, ixl
	{ "fd9c", 0 }, // sbc a, iyh
	{ "fd9d", 0 }, // sbc a, iyl
	{ "9d", 0 }, // sbc a, l
	{ "ed42", 0 }, // sbc hl, bc
	{ "ed52", 0 }, // sbc hl, de
	{ "ed62", 0 }, // sbc hl, hl
	{ "ed72", 0 }, // sbc hl, sp
	{ "37", 0 }, // scf
	{ "cbc6", 0 }, // set 0, [hl]
	{ "ddcb00c6", 0 }, // set 0, [ix+0x00]
	{ "ddcb00c7", 0 }, // set 0, [ix+0x00], a
	{ "ddcb00c0", 0 }, // set 0, [ix+0x00], b
	{ "ddcb00c1", 0 }, // set 0, [ix+0x00], c
	{ "ddcb00c2", 0 }, // set 0, [ix+0x00], d
	{ "ddcb00c3", 0 }, // set 0, [ix+0x00], e
	{ "ddcb00c4", 0 }, // set 0, [ix+0x00], h
	{ "ddcb00c5", 0 }, // set 0, [ix+0x00], l
	{ "fdcb00c6", 0 }, // set 0, [iy+0x00]
	{ "fdcb00c7", 0 }, // set 0, [iy+0x00], a
	{ "fdcb00c0", 0 }, // set 0, [iy+0x00], b
	{ "fdcb00c1", 0 }, // set 0, [iy+0x00], c
	{ "fdcb00c2", 0 }, // set 0, [iy+0x00], d
	{ "fdcb00c3", 0 }, // set 0, [iy+0x00], e
	{ "fdcb00c4", 0 }, // set 0, [iy+0x00], h
	{ "fdcb00c5", 0 }, // set 0, [iy+0x00], l
	{ "cbc7", 0 }, // set 0, a
	{ "cbc0", 0 }, // set 0, b
	{ "cbc1", 0 }, // set 0, c
	{ "cbc2", 0 }, // set 0, d
	{ "cbc3", 0 }, // set 0, e
	{ "cbc4", 0 }, // set 0, h
	{ "cbc5", 0 }, // set 0, l
	{ "cbce", 0 }, // set 1, [hl]
	{ "ddcb00ce", 0 }, // set 1, [ix+0x00]
	{ "ddcb00cf", 0 }, // set 1, [ix+0x00], a
	{ "ddcb00c8", 0 }, // set 1, [ix+0x00], b
	{ "ddcb00c9", 0 }, // set 1, [ix+0x00], c
	{ "ddcb00ca", 0 }, // set 1, [ix+0x00], d
	{ "ddcb00cb", 0 }, // set 1, [ix+0x00], e
	{ "ddcb00cc", 0 }, // set 1, [ix+0x00], h
	{ "ddcb00cd", 0 }, // set 1, [ix+0x00], l
	{ "fdcb00ce", 0 }, // set 1, [iy+0x00]
	{ "fdcb00cf", 0 }, // set 1, [iy+0x00], a
	{ "fdcb00c8", 0 }, // set 1, [iy+0x00], b
	{ "fdcb00c9", 0 }, // set 1, [iy+0x00], c
	{ "fdcb00ca", 0 }, // set 1, [iy+0x00], d
	{ "fdcb00cb", 0 }, // set 1, [iy+0x00], e
	{ "fdcb00cc", 0 }, // set 1, [iy+0x00], h
	{ "fdcb00cd", 0 }, // set 1, [iy+0x00], l
	{ "cbcf", 0 }, // set 1, a
	{ "cbc8", 0 }, // set 1, b
	{ "cbc9", 0 }, // set 1, c
	{ "cbca", 0 }, // set 1, d
	{ "cbcb", 0 }, // set 1, e
	{ "cbcc", 0 }, // set 1, h
	{ "cbcd", 0 }, // set 1, l
	{ "cbd6", 0 }, // set 2, [hl]
	{ "ddcb00d6", 0 }, // set 2, [ix+0x00]
	{ "ddcb00d7", 0 }, // set 2, [ix+0x00], a
	{ "ddcb00d0", 0 }, // set 2, [ix+0x00], b
	{ "ddcb00d1", 0 }, // set 2, [ix+0x00], c
	{ "ddcb00d2", 0 }, // set 2, [ix+0x00], d
	{ "ddcb00d3", 0 }, // set 2, [ix+0x00], e
	{ "ddcb00d4", 0 }, // set 2, [ix+0x00], h
	{ "ddcb00d5", 0 }, // set 2, [ix+0x00], l
	{ "fdcb00d6", 0 }, // set 2, [iy+0x00]
	{ "fdcb00d7", 0 }, // set 2, [iy+0x00], a
	{ "fdcb00d0", 0 }, // set 2, [iy+0x00], b
	{ "fdcb00d1", 0 }, // set 2, [iy+0x00], c
	{ "fdcb00d2", 0 }, // set 2, [iy+0x00], d
	{ "fdcb00d3", 0 }, // set 2, [iy+0x00], e
	{ "fdcb00d4", 0 }, // set 2, [iy+0x00], h
	{ "fdcb00d5", 0 }, // set 2, [iy+0x00], l
	{ "cbd7", 0 }, // set 2, a
	{ "cbd0", 0 }, // set 2, b
	{ "cbd1", 0 }, // set 2, c
	{ "cbd2", 0 }, // set 2, d
	{ "cbd3", 0 }, // set 2, e
	{ "cbd4", 0 }, // set 2, h
	{ "cbd5", 0 }, // set 2, l
	{ "cbde", 0 }, // set 3, [hl]
	{ "ddcb00de", 0 }, // set 3, [ix+0x00]
	{ "ddcb00df", 0 }, // set 3, [ix+0x00], a
	{ "ddcb00d8", 0 }, // set 3, [ix+0x00], b
	{ "ddcb00d9", 0 }, // set 3, [ix+0x00], c
	{ "ddcb00da", 0 }, // set 3, [ix+0x00], d
	{ "ddcb00db", 0 }, // set 3, [ix+0x00], e
	{ "ddcb00dc", 0 }, // set 3, [ix+0x00], h
	{ "ddcb00dd", 0 }, // set 3, [ix+0x00], l
	{ "fdcb00de", 0 }, // set 3, [iy+0x00]
	{ "fdcb00df", 0 }, // set 3, [iy+0x00], a
	{ "fdcb00d8", 0 }, // set 3, [iy+0x00], b
	{ "fdcb00d9", 0 }, // set 3, [iy+0x00], c
	{ "fdcb00da", 0 }, // set 3, [iy+0x00], d
	{ "fdcb00db", 0 }, // set 3, [iy+0x00], e
	{ "fdcb00dc", 0 }, // set 3, [iy+0x00], h
	{ "fdcb00dd", 0 }, // set 3, [iy+0x00], l
	{ "cbdf", 0 }, // set 3, a
	{ "cbd8", 0 }, // set 3, b
	{ "cbd9", 0 }, // set 3, c
	{ "cbda", 0 }, // set 3, d
	{ "cbdb", 0 }, // set 3, e
	{ "cbdc", 0 }, // set 3, h
	{ "cbdd", 0 }, // set 3, l
	{ "cbe6", 0 }, // set 4, [hl]
	{ "ddcb00e6", 0 }, // set 4, [ix+0x00]
	{ "ddcb00e7", 0 }, // set 4, [ix+0x00], a
	{ "ddcb00e0", 0 }, // set 4, [ix+0x00], b
	{ "ddcb00e1", 0 }, // set 4, [ix+0x00], c
	{ "ddcb00e2", 0 }, // set 4, [ix+0x00], d
	{ "ddcb00e3", 0 }, // set 4, [ix+0x00], e
	{ "ddcb00e4", 0 }, // set 4, [ix+0x00], h
	{ "ddcb00e5", 0 }, // set 4, [ix+0x00], l
	{ "fdcb00e6", 0 }, // set 4, [iy+0x00]
	{ "fdcb00e7", 0 }, // set 4, [iy+0x00], a
	{ "fdcb00e0", 0 }, // set 4, [iy+0x00], b
	{ "fdcb00e1", 0 }, // set 4, [iy+0x00], c
	{ "fdcb00e2", 0 }, // set 4, [iy+0x00], d
	{ "fdcb00e3", 0 }, // set 4, [iy+0x00], e
	{ "fdcb00e4", 0 }, // set 4, [iy+0x00], h
	{ "fdcb00e5", 0 }, // set 4, [iy+0x00], l
	{ "cbe7", 0 }, // set 4, a
	{ "cbe0", 0 }, // set 4, b
	{ "cbe1", 0 }, // set 4, c
	{ "cbe2", 0 }, // set 4, d
	{ "cbe3", 0 }, // set 4, e
	{ "cbe4", 0 }, // set 4, h
	{ "cbe5", 0 }, // set 4, l
	{ "cbee", 0 }, // set 5, [hl]
	{ "ddcb00ee", 0 }, // set 5, [ix+0x00]
	{ "ddcb00ef", 0 }, // set 5, [ix+0x00], a
	{ "ddcb00e8", 0 }, // set 5, [ix+0x00], b
	{ "ddcb00e9", 0 }, // set 5, [ix+0x00], c
	{ "ddcb00ea", 0 }, // set 5, [ix+0x00], d
	{ "ddcb00eb", 0 }, // set 5, [ix+0x00], e
	{ "ddcb00ec", 0 }, // set 5, [ix+0x00], h
	{ "ddcb00ed", 0 }, // set 5, [ix+0x00], l
	{ "fdcb00ee", 0 }, // set 5, [iy+0x00]
	{ "fdcb00ef", 0 }, // set 5, [iy+0x00], a
	{ "fdcb00e8", 0 }, // set 5, [iy+0x00], b
	{ "fdcb00e9", 0 }, // set 5, [iy+0x00], c
	{ "fdcb00ea", 0 }, // set 5, [iy+0x00], d
	{ "fdcb00eb", 0 }, // set 5, [iy+0x00], e
	{ "fdcb00ec", 0 }, // set 5, [iy+0x00], h
	{ "fdcb00ed", 0 }, // set 5, [iy+0x00], l
	{ "cbef", 0 }, // set 5, a
	{ "cbe8", 0 }, // set 5, b
	{ "cbe9", 0 }, // set 5, c
	{ "cbea", 0 }, // set 5, d
	{ "cbeb", 0 }, // set 5, e
	{ "cbec", 0 }, // set 5, h
	{ "cbed", 0 }, // set 5, l
	{ "cbf6", 0 }, // set 6, [hl]
	{ "ddcb00f6", 0 }, // set 6, [ix+0x00]
	{ "ddcb00f7", 0 }, // set 6, [ix+0x00], a
	{ "ddcb00f0", 0 }, // set 6, [ix+0x00], b
	{ "ddcb00f1", 0 }, // set 6, [ix+0x00], c
	{ "ddcb00f2", 0 }, // set 6, [ix+0x00], d
	{ "ddcb00f3", 0 }, // set 6, [ix+0x00], e
	{ "ddcb00f4", 0 }, // set 6, [ix+0x00], h
	{ "ddcb00f5", 0 }, // set 6, [ix+0x00], l
	{ "fdcb00f6", 0 }, // set 6, [iy+0x00]
	{ "fdcb00f7", 0 }, // set 6, [iy+0x00], a
	{ "fdcb00f0", 0 }, // set 6, [iy+0x00], b
	{ "fdcb00f1", 0 }, // set 6, [iy+0x00], c
	{ "fdcb00f2", 0 }, // set 6, [iy+0x00], d
	{ "fdcb00f3", 0 }, // set 6, [iy+0x00], e
	{ "fdcb00f4", 0 }, // set 6, [iy+0x00], h
	{ "fdcb00f5", 0 }, // set 6, [iy+0x00], l
	{ "cbf7", 0 }, // set 6, a
	{ "cbf0", 0 }, // set 6, b
	{ "cbf1", 0 }, // set 6, c
	{ "cbf2", 0 }, // set 6, d
	{ "cbf3", 0 }, // set 6, e
	{ "cbf4", 0 }, // set 6, h
	{ "cbf5", 0 }, // set 6, l
	{ "cbfe", 0 }, // set 7, [hl]
	{ "ddcb00fe", 0 }, // set 7, [ix+0x00]
	{ "ddcb00ff", 0 }, // set 7, [ix+0x00], a
	{ "ddcb00f8", 0 }, // set 7, [ix+0x00], b
	{ "ddcb00f9", 0 }, // set 7, [ix+0x00], c
	{ "ddcb00fa", 0 }, // set 7, [ix+0x00], d
	{ "ddcb00fb", 0 }, // set 7, [ix+0x00], e
	{ "ddcb00fc", 0 }, // set 7, [ix+0x00], h
	{ "ddcb00fd", 0 }, // set 7, [ix+0x00], l
	{ "fdcb00fe", 0 }, // set 7, [iy+0x00]
	{ "fdcb00ff", 0 }, // set 7, [iy+0x00], a
	{ "fdcb00f8", 0 }, // set 7, [iy+0x00], b
	{ "fdcb00f9", 0 }, // set 7, [iy+0x00], c
	{ "fdcb00fa", 0 }, // set 7, [iy+0x00], d
	{ "fdcb00fb", 0 }, // set 7, [iy+0x00], e
	{ "fdcb00fc", 0 }, // set 7, [iy+0x00], h
	{ "fdcb00fd", 0 }, // set 7, [iy+0x00], l
	{ "cbff", 0 }, // set 7, a
	{ "cbf8", 0 }, // set 7, b
	{ "cbf9", 0 }, // set 7, c
	{ "cbfa", 0 }, // set 7, d
	{ "cbfb", 0 }, // set 7, e
	{ "cbfc", 0 }, // set 7, h
	{ "cbfd", 0 }, // set 7, l
	{ "cb26", 0 }, // sla [hl]
	{ "ddcb0026", 0 }, // sla [ix+0x00]
	{ "ddcb0027", 0 }, // sla [ix+0x00], a
	{ "ddcb0020", 0 }, // sla [ix+0x00], b
	{ "ddcb0021", 0 }, // sla [ix+0x00], c
	{ "ddcb0022", 0 }, // sla [ix+0x00], d
	{ "ddcb0023", 0 }, // sla [ix+0x00], e
	{ "ddcb0024", 0 }, // sla [ix+0x00], h
	{ "ddcb0025", 0 }, // sla [ix+0x00], l
	{ "fdcb0026", 0 }, // sla [iy+0x00]
	{ "cb27", 0 }, // sla a
	{ "fdcb0027", 0 }, // sla a, [iy+0x00]
	{ "cb20", 0 }, // sla b
	{ "fdcb0020", 0 }, // sla b, [iy+0x00]
	{ "cb21", 0 }, // sla c
	{ "fdcb0021", 0 }, // sla c, [iy+0x00]
	{ "cb22", 0 }, // sla d
	{ "fdcb0022", 0 }, // sla d, [iy+0x00]
	{ "cb23", 0 }, // sla e
	{ "fdcb0023", 0 }, // sla e, [iy+0x00]
	{ "cb24", 0 }, // sla h
	{ "fdcb0024", 0 }, // sla h, [iy+0x00]
	{ "cb25", 0 }, // sla l
	{ "fdcb0025", 0 }, // sla l, [iy+0x00]
	{ "cb36", 0 }, // sll [hl]
	{ "ddcb0036", 0 }, // sll [ix+0x00]
	{ "ddcb0037", 0 }, // sll [ix+0x00], a
	{ "ddcb0030", 0 }, // sll [ix+0x00], b
	{ "ddcb0031", 0 }, // sll [ix+0x00], c
	{ "ddcb0032", 0 }, // sll [ix+0x00], d
	{ "ddcb0033", 0 }, // sll [ix+0x00], e
	{ "ddcb0034", 0 }, // sll [ix+0x00], h
	{ "ddcb0035", 0 }, // sll [ix+0x00], l
	{ "fdcb0036", 0 }, // sll [iy+0x00]
	{ "cb37", 0 }, // sll a
	{ "fdcb0037", 0 }, // sll a, [iy+0x00]
	{ "cb30", 0 }, // sll b
	{ "fdcb0030", 0 }, // sll b, [iy+0x00]
	{ "cb31", 0 }, // sll c
	{ "fdcb0031", 0 }, // sll c, [iy+0x00]
	{ "cb32", 0 }, // sll d
	{ "fdcb0032", 0 }, // sll d, [iy+0x00]
	{ "cb33", 0 }, // sll e
	{ "fdcb0033", 0 }, // sll e, [iy+0x00]
	{ "cb34", 0 }, // sll h
	{ "fdcb0034", 0 }, // sll h, [iy+0x00]
	{ "cb35", 0 }, // sll l
	{ "fdcb0035", 0 }, // sll l, [iy+0x00]
	{ "cb2e", 0 }, // sra [hl]
	{ "ddcb002e", 0 }, // sra [ix+0x00]
	{ "ddcb002f", 0 }, // sra [ix+0x00], a
	{ "ddcb0028", 0 }, // sra [ix+0x00], b
	{ "ddcb0029", 0 }, // sra [ix+0x00], c
	{ "ddcb002a", 0 }, // sra [ix+0x00], d
	{ "ddcb002b", 0 }, // sra [ix+0x00], e
	{ "ddcb002c", 0 }, // sra [ix+0x00], h
	{ "ddcb002d", 0 }, // sra [ix+0x00], l
	{ "fdcb002e", 0 }, // sra [iy+0x00]
	{ "cb2f", 0 }, // sra a
	{ "fdcb002f", 0 }, // sra a, [iy+0x00]
	{ "cb28", 0 }, // sra b
	{ "fdcb0028", 0 }, // sra b, [iy+0x00]
	{ "cb29", 0 }, // sra c
	{ "fdcb0029", 0 }, // sra c, [iy+0x00]
	{ "cb2a", 0 }, // sra d
	{ "fdcb002a", 0 }, // sra d, [iy+0x00]
	{ "cb2b", 0 }, // sra e
	{ "fdcb002b", 0 }, // sra e, [iy+0x00]
	{ "cb2c", 0 }, // sra h
	{ "fdcb002c", 0 }, // sra h, [iy+0x00]
	{ "cb2d", 0 }, // sra l
	{ "fdcb002d", 0 }, // sra l, [iy+0x00]
	{ "cb3e", 0 }, // srl [hl]
	{ "ddcb003e", 0 }, // srl [ix+0x00]
	{ "ddcb003f", 0 }, // srl [ix+0x00], a
	{ "ddcb0038", 0 }, // srl [ix+0x00], b
	{ "ddcb0039", 0 }, // srl [ix+0x00], c
	{ "ddcb003a", 0 }, // srl [ix+0x00], d
	{ "ddcb003b", 0 }, // srl [ix+0x00], e
	{ "ddcb003c", 0 }, // srl [ix+0x00], h
	{ "ddcb003d", 0 }, // srl [ix+0x00], l
	{ "fdcb003e", 0 }, // srl [iy+0x00]
	{ "cb3f", 0 }, // srl a
	{ "fdcb003f", 0 }, // srl a, [iy+0x00]
	{ "cb38", 0 }, // srl b
	{ "fdcb0038", 0 }, // srl b, [iy+0x00]
	{ "cb39", 0 }, // srl c
	{ "fdcb0039", 0 }, // srl c, [iy+0x00]
	{ "cb3a", 0 }, // srl d
	{ "fdcb003a", 0 }, // srl d, [iy+0x00]
	{ "cb3b", 0 }, // srl e
	{ "fdcb003b", 0 }, // srl e, [iy+0x00]
	{ "cb3c", 0 }, // srl h
	{ "fdcb003c", 0 }, // srl h, [iy+0x00]
	{ "cb3d", 0 }, // srl l
	{ "fdcb003d", 0 }, // srl l, [iy+0x00]
	{ "d600", 0 }, // sub 0x00
	{ "96", 0 }, // sub [hl]
	{ "dd9600", 0 }, // sub [ix+0x00]
	{ "fd9600", 0 }, // sub [iy+0x00]
	{ "97", 0 }, // sub a
	{ "dd94", 0 }, // sub a, ixh
	{ "dd95", 0 }, // sub a, ixl
	{ "90", 0 }, // sub b
	{ "91", 0 }, // sub c
	{ "92", 0 }, // sub d
	{ "93", 0 }, // sub e
	{ "94", 0 }, // sub h
	{ "fd94", 0 }, // sub iyh
	{ "fd95", 0 }, // sub iyl
	{ "95", 0 }, // sub l
	{ "ee00", 0 }, // xor 0x00
	{ "ae", 0 }, // xor [hl]
	{ "ddae00", 0 }, // xor [ix+0x00]
	{ "fdae00", 0 }, // xor [iy+0x00]
	{ "fdae1f", 0 }, // xor [iy+0x1f]
	{ "af", 0 }, // xor a
	{ "a8", 0 }, // xor b
	{ "a9", 0 }, // xor c
	{ "aa", 0 }, // xor d
	{ "ab", 0 }, // xor e
	{ "ac", 0 }, // xor h
	{ "ddac", 0 }, // xor ixh
	{ "ddad", 0 }, // xor ixl
	{ "fdac", 0 }, // xor iyh
	{ "fdad", 0 }, // xor iyl
	{ "ad", 0 }, // xor l
};

bool test_assembler_round_trip_z80(void) {
	return check_round_trip("z80", 8, false, round_trip_z80, RZ_ARRAY_SIZE(round_trip_z80));
}

/**
 * The z80 operands which cannot be encoded.
 */
static const AssemblerTest z80_tests[] = {
	{ "byte out of range", "ld a, 0x100", NULL, "ERROR: assembler: line 1: cannot assemble 'ld a, 0x100': invalid instruction", "z80", 8 },
	{ "word out of range", "jp 0x10000", NULL, "ERROR: assembler: line 1: cannot assemble 'jp 0x10000': invalid instruction", "z80", 8 },
	{ "displacement out of range", "jr 0x100", NULL, "ERROR: assembler: line 1: cannot assemble 'jr 0x100': invalid instruction", "z80", 8 },
	{ "invalid rst", "rst 0x09", NULL, "ERROR: assembler: line 1: cannot assemble 'rst 0x09': invalid instruction", "z80", 8 },
	{ "unknown name", "call nowhere", NULL, "ERROR: assembler: line 1: cannot assemble 'call nowhere': invalid instruction", "z80", 8 },
	{ "text after the operands", "ld a, b, c", NULL, "ERROR: assembler: line 1: cannot assemble 'ld a, b, c': invalid instruction", "z80", 8 },
	{ "copy register on (hl)", "rl (hl), a", NULL, "ERROR: assembler: line 1: cannot assemble 'rl (hl), a': invalid instruction", "z80", 8 },
	{ "longer than the plugin buffer", "ds 64", NULL, "ERROR: assembler: line 1: cannot assemble 'ds 64': invalid instruction", "z80", 8 },
	{ "unterminated string", "db \"abc", NULL, "ERROR: assembler: line 1: missing closing \"", "z80", 8 },
	{ "string after a number", "db 1, \"AB\"", "014142", NULL, "z80", 8 },
	{ "$ is the address", "jp $", "c33412", NULL, "z80", 8, 0x1234 },
	{ "parentheses", "ld (ix+5), 0x80; ld a, (0x1234)", "dd3605803a3412", NULL, "z80", 8 },
};

bool test_assembler_z80(void) {
	mu_assert_true(check_assembler_tests(z80_tests, RZ_ARRAY_SIZE(z80_tests)), "z80");
	mu_end;
}
#endif

/**
 * \brief Symbol lookup of the tests: knows `sym` and a symbol named like the keyword `dword`.
 */
static bool lookup_test_symbol(RZ_NULLABLE void *user, RZ_NONNULL const char *name, RZ_NONNULL RZ_OUT ut64 *value) {
	int *calls = user;
	(*calls)++;
	if (!strcmp(name, "sym")) {
		*value = 0x1234;
		return true;
	}
	if (!strcmp(name, "dword")) {
		*value = 0x50;
		return true;
	}
	return false;
}

/**
 * \brief Assembles \p source with the test symbol lookup and returns the bytes in hex.
 */
static char *assemble_with_lookup(RZ_NONNULL const char *source, RZ_NULLABLE int *calls) {
	RzAsm *a = rz_asm_new();
	if (!a || !rz_asm_setup(a, "x86", 32, false)) {
		rz_asm_free(a);
		return NULL;
	}
	rz_asm_set_symbol_lookup(a, lookup_test_symbol, calls);
	RzAssemblerOutput *out = rz_asm_assemble_source(a, source);
	char *hex = out ? rz_hex_bin2strdup(out->bytes, (int)out->size) : NULL;
	rz_assembler_output_free(out);
	rz_asm_free(a);
	return hex;
}

bool test_assembler_symbol_lookup(void) {
	static const struct {
		const char *source;
		const char *bytes;
	} tests[] = {
		{ "call sym", "e82f120000" },
		{ "mov eax, sym", "b834120000" },
		{ "mov eax, [sym+4]", "a138120000" },
		{ "mov dword [eax], 1", "c70001000000" }, // encoded as written: dword is not replaced
		{ ".long sym, dword", "3412000050000000" }, // in data dword is only a symbol
		{ ".equ X, sym + 1\nmov ecx, X", "b935120000" },
		{ ".if sym == 0x1234\nnop\n.endif", "90" },
		{ "lbl: jmp lbl", "ebfe" }, // the labels of the source come first
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tests); i++) {
		int calls = 0;
		rz_strbuf_init(&logs);
		char *hex = assemble_with_lookup(tests[i].source, &calls);
		char *log = rz_strbuf_drain_nofree(&logs);
		mu_assert_streq_free(hex, tests[i].bytes, tests[i].source);
		mu_assert_streq(log, "", tests[i].source);
		free(log);
	}
	int calls = 0;
	rz_strbuf_init(&logs);
	char *hex = assemble_with_lookup("call nowhere", &calls);
	free(rz_strbuf_drain_nofree(&logs));
	mu_assert_null(hex, "unknown names are still errors");
	mu_assert_true(calls > 0, "the lookup is called for unknown names");

	calls = 0;
	rz_strbuf_init(&logs);
	hex = assemble_with_lookup("nop; mov eax, 1", &calls);
	free(rz_strbuf_drain_nofree(&logs));
	mu_assert_streq_free(hex, "90b801000000", "no lookup");
	mu_assert_eq(calls, 0, "the lookup is not called when the instruction is encoded as written");
	mu_end;
}

bool test_assembler_instruction(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_setup(a, "x86", 32, false), "x86 setup");
	rz_strbuf_init(&logs);

	RzAsmOp op = { 0 };
	char *error = NULL;
	RzAsmAssembleStatus status = rz_asm_assemble_instruction(a, &op, "MOV EAX, 1", &error);
	mu_assert_eq(status, RZ_ASM_ASSEMBLE_OK, "mov is assembled");
	mu_assert_null(error, "no error on success");
	mu_assert_eq(op.size, 5, "mov size");
	char *hex = rz_hex_bin2strdup((const ut8 *)rz_strbuf_get(&op.buf), op.size);
	mu_assert_streq_free(hex, "b801000000", "mov bytes");
	mu_assert_streq(rz_strbuf_get(&op.buf_asm), "mov eax, 1", "the assembly is lowercase");
	rz_asm_op_fini(&op);

	status = rz_asm_assemble_instruction(a, &op, "nop", NULL);
	mu_assert_eq(status, RZ_ASM_ASSEMBLE_OK, "nop without error message");
	mu_assert_eq(op.size, 1, "nop size");
	rz_asm_op_fini(&op);

	status = rz_asm_assemble_instruction(a, &op, "notaninstruction eax", &error);
	mu_assert_neq(status, RZ_ASM_ASSEMBLE_OK, "invalid instruction fails");
	mu_assert_eq(op.size, 0, "no bytes on failure");
	mu_assert_eq(rz_strbuf_length(&op.buf), 0, "empty buffer on failure");
	free(error);
	error = NULL;
	rz_asm_op_fini(&op);

	char *log = rz_strbuf_drain_nofree(&logs);
	mu_assert_streq_free(log, "", "rz_asm_assemble_instruction() does not log");
	rz_asm_free(a);
	mu_end;
}

int all_tests() {
	rz_log_set_level(RZ_LOGLVL_WARN);
	rz_log_add_callback((RzLogCallback)log_cb);
	mu_run_test(test_assembler_syntax);
	mu_run_test(test_assembler_conditionals);
	mu_run_test(test_assembler_macros);
	mu_run_test(test_assembler_repeats);
	mu_run_test(test_assembler_include);
	mu_run_test(test_assembler_char_constants);
	mu_run_test(test_assembler_address_space);
	mu_run_test(test_assembler_programs);
	mu_run_test(test_assembler_round_trip_arm_32);
	mu_run_test(test_assembler_round_trip_arm_64);
	mu_run_test(test_assembler_round_trip_x86_16);
	mu_run_test(test_assembler_round_trip_x86_32);
	mu_run_test(test_assembler_round_trip_x86_64);
#if WITH_GPL
	mu_run_test(test_assembler_round_trip_z80);
	mu_run_test(test_assembler_z80);
#endif
	mu_run_test(test_assembler_symbol_lookup);
	mu_run_test(test_assembler_instruction);
	return tests_passed != tests_run;
}

mu_main(all_tests)
