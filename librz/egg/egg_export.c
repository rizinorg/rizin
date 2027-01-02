// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>
#include <rz_util/rz_subprocess.h>
#include <ctype.h>
#include <limits.h>
#if HAVE_SIGACTION
#include <signal.h>
#endif
#include <string.h>

#define EGG_EXPORT_ARM32_REG_SIZE   4
#define EGG_EXPORT_ARM64_REG_SIZE   8
#define EGG_EXPORT_ARM64_X17_INDEX  17
#define EGG_EXPORT_ASM_BYTES_PER_LN 16

typedef enum {
	EGG_ARCH_X86_64 = 0,
	EGG_ARCH_X86_32,
	EGG_ARCH_ARM_32,
	EGG_ARCH_ARM_THUMB,
	EGG_ARCH_ARM_64,
	EGG_ARCH_S390X,
	EGG_ARCH_HEXAGON,
} EggExportArch;

typedef struct egg_export_arch_spec_t {
	EggExportArch id;
	const char *name;
	int bits;
	const char *word_ctype;
	const char *printf_fmt;
	int word_size;
	int code_align;
	const char *const *regs;
	size_t n_regs;
} EggExportArchSpec;

static const char *const x86_64_regs[] = {
	"rax", "rbx", "rcx", "rdx", "rsi", "rdi",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

static const char *const x86_32_regs[] = {
	"eax", "ebx", "ecx", "edx", "esi", "edi"
};

static const char *const arm_32_regs[] = {
	"r0", "r1", "r2", "r3", "r4", "r5",
	"r6", "r7", "r8", "r9", "r10", "r11"
};

static const char *const arm_64_regs[] = {
	"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
	"x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
	"x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24",
	"x25", "x26", "x27", "x28"
};

static const char *const s390x_regs[] = {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6",
	"r7", "r8", "r9", "r10", "r11", "r12", "r13"
};

static const char *const hexagon_regs[] = {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	"r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
	"r24", "r25", "r26", "r27"
};

static const EggExportArchSpec arch_specs[] = {
	[EGG_ARCH_X86_64] = {
		.id = EGG_ARCH_X86_64,
		.name = "x86-64",
		.bits = 64,
		.word_ctype = "uint64_t",
		.printf_fmt = "PRIx64",
		.word_size = 8,
		.code_align = 16,
		.regs = x86_64_regs,
		.n_regs = RZ_ARRAY_SIZE(x86_64_regs),
	},
	[EGG_ARCH_X86_32] = {
		.id = EGG_ARCH_X86_32,
		.name = "x86",
		.bits = 32,
		.word_ctype = "uint32_t",
		.printf_fmt = "PRIx32",
		.word_size = 4,
		.code_align = 16,
		.regs = x86_32_regs,
		.n_regs = RZ_ARRAY_SIZE(x86_32_regs),
	},
	[EGG_ARCH_ARM_32] = {
		.id = EGG_ARCH_ARM_32,
		.name = "arm32",
		.bits = 32,
		.word_ctype = "uint32_t",
		.printf_fmt = "PRIx32",
		.word_size = 4,
		.code_align = 4,
		.regs = arm_32_regs,
		.n_regs = RZ_ARRAY_SIZE(arm_32_regs),
	},
	[EGG_ARCH_ARM_THUMB] = {
		.id = EGG_ARCH_ARM_THUMB,
		.name = "arm-thumb",
		.bits = 16,
		.word_ctype = "uint32_t",
		.printf_fmt = "PRIx32",
		.word_size = 4,
		.code_align = 2,
		.regs = arm_32_regs,
		.n_regs = RZ_ARRAY_SIZE(arm_32_regs),
	},
	[EGG_ARCH_ARM_64] = {
		.id = EGG_ARCH_ARM_64,
		.name = "arm64",
		.bits = 64,
		.word_ctype = "uint64_t",
		.printf_fmt = "PRIx64",
		.word_size = 8,
		.code_align = 4,
		.regs = arm_64_regs,
		.n_regs = RZ_ARRAY_SIZE(arm_64_regs),
	},
	[EGG_ARCH_S390X] = {
		.id = EGG_ARCH_S390X,
		.name = "s390x",
		.bits = 64,
		.word_ctype = "uint64_t",
		.printf_fmt = "PRIx64",
		.word_size = 8,
		.code_align = 4,
		.regs = s390x_regs,
		.n_regs = RZ_ARRAY_SIZE(s390x_regs),
	},
	[EGG_ARCH_HEXAGON] = {
		.id = EGG_ARCH_HEXAGON,
		.name = "hexagon",
		.bits = 32,
		.word_ctype = "uint32_t",
		.printf_fmt = "PRIx32",
		.word_size = 4,
		.code_align = 4,
		.regs = hexagon_regs,
		.n_regs = RZ_ARRAY_SIZE(hexagon_regs),
	},
};

static const EggExportArchSpec *egg_resolve_arch(const char *arch, int bits) {
	if (RZ_STR_ISEMPTY(arch)) {
		return NULL;
	}
	if (!rz_str_casecmp(arch, "x86") || !rz_str_casecmp(arch, "x86_64") ||
		!rz_str_casecmp(arch, "x64") || !rz_str_casecmp(arch, "amd64") ||
		!rz_str_casecmp(arch, "i386")) {
		if (!rz_str_casecmp(arch, "i386") || bits == 32) {
			return &arch_specs[EGG_ARCH_X86_32];
		}
		if (bits == 64 || bits == 0) {
			return &arch_specs[EGG_ARCH_X86_64];
		}
		return NULL;
	}
	if (!rz_str_casecmp(arch, "arm64") || !rz_str_casecmp(arch, "aarch64")) {
		return &arch_specs[EGG_ARCH_ARM_64];
	}
	if (!rz_str_casecmp(arch, "arm")) {
		if (bits == 64) {
			return &arch_specs[EGG_ARCH_ARM_64];
		}
		if (bits == 16) {
			return &arch_specs[EGG_ARCH_ARM_THUMB];
		}
		if (bits == 32 || bits == 0) {
			return &arch_specs[EGG_ARCH_ARM_32];
		}
		return NULL;
	}
	if (!rz_str_casecmp(arch, "sysz") || !rz_str_casecmp(arch, "s390x") || !rz_str_casecmp(arch, "s390")) {
		if (bits == 64 || bits == 0) {
			return &arch_specs[EGG_ARCH_S390X];
		}
		return NULL;
	}
	if (!rz_str_casecmp(arch, "hexagon")) {
		if (bits == 32 || bits == 0) {
			return &arch_specs[EGG_ARCH_HEXAGON];
		}
		return NULL;
	}
	return NULL;
}

static bool is_valid_ident(const char *s, size_t len) {
	if (!s || len == 0 || (!IS_ALPHA(s[0]) && s[0] != '_')) {
		return false;
	}
	for (size_t i = 1; i < len; i++) {
		if (!IS_ALPHANUM(s[i]) && s[i] != '_') {
			return false;
		}
	}
	return true;
}

static bool egg_parse_signature(const char *sig, const EggExportArchSpec *spec, char **out_symbol, char **out_decl, size_t *out_sym_off) {
	if (RZ_STR_ISEMPTY(sig)) {
		return false;
	}
	for (const char *p = sig; *p; p++) {
		if (*p == '\n' || *p == '\r' || *p == ';') {
			return false;
		}
	}
	char *trimmed = rz_str_trim_dup(sig);
	if (RZ_STR_ISEMPTY(trimmed)) {
		free(trimmed);
		return false;
	}
	const char *lparen = strchr(trimmed, '(');
	if (!lparen) {
		size_t len = strlen(trimmed);
		if (!is_valid_ident(trimmed, len)) {
			free(trimmed);
			return false;
		}
		*out_symbol = trimmed;
		*out_decl = rz_str_newf("%s %s(void)", spec->word_ctype, trimmed);
		if (!*out_decl) {
			RZ_FREE(*out_symbol);
			return false;
		}
		*out_sym_off = strlen(spec->word_ctype) + 1;
		return true;
	}
	const char *decl_start = trimmed;
	const size_t extern_len = sizeof("extern") - 1;
	while (rz_str_startswith(decl_start, "extern") && IS_WHITECHAR(decl_start[extern_len])) {
		decl_start = rz_str_trim_head_ro(decl_start + extern_len);
	}
	if (decl_start != trimmed) {
		memmove(trimmed, decl_start, strlen(decl_start) + 1);
		lparen = strchr(trimmed, '(');
	}
	const char *rparen = strrchr(trimmed, ')');
	if (!rparen || rparen < lparen || rparen[1] != '\0' || strchr(lparen + 1, '(')) {
		free(trimmed);
		return false;
	}
	const char *end = lparen;
	while (end > trimmed && IS_WHITECHAR(end[-1])) {
		end--;
	}
	const char *start = end;
	while (start > trimmed && (IS_ALPHANUM(start[-1]) || start[-1] == '_')) {
		start--;
	}
	size_t sym_len = (size_t)(end - start);
	if (!is_valid_ident(start, sym_len) || start == trimmed) {
		free(trimmed);
		return false;
	}
	*out_symbol = rz_str_ndup(start, sym_len);
	*out_decl = trimmed;
	if (!*out_symbol) {
		RZ_FREE(*out_decl);
		return false;
	}
	*out_sym_off = (size_t)(start - trimmed);
	return true;
}

static int egg_find_reg_index(const EggExportArchSpec *spec, const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return -1;
	}
	if (*name == '%') {
		name++;
	}
	for (size_t i = 0; i < spec->n_regs; i++) {
		if (!rz_str_casecmp(spec->regs[i], name)) {
			return (int)i;
		}
	}
	return -1;
}

typedef enum {
	EGG_ABI_DEFAULT = 0,
	EGG_ABI_MS,
	EGG_ABI_SYSV,
	EGG_ABI_STDCALL,
	EGG_ABI_FASTCALL,
	EGG_ABI_INVALID,
} EggExportAbi;

typedef struct egg_export_layout_t {
	size_t *order;
	size_t entry_pos;
	size_t entry_off;
} EggExportLayout;

#define RZ_EGG_EXPORT_MAX_GAP_TOTAL (16ULL * 1024 * 1024)

static EggExportAbi egg_resolve_abi(const EggExportArchSpec *spec, const char *abi) {
	if (RZ_STR_ISEMPTY(abi) || !rz_str_casecmp(abi, "default")) {
		return EGG_ABI_DEFAULT;
	}
	if (!rz_str_casecmp(abi, "ms") || !rz_str_casecmp(abi, "win64")) {
		return spec->id == EGG_ARCH_X86_64 ? EGG_ABI_MS : EGG_ABI_INVALID;
	}
	if (!rz_str_casecmp(abi, "sysv")) {
		return spec->id == EGG_ARCH_X86_64 ? EGG_ABI_SYSV : EGG_ABI_INVALID;
	}
	if (!rz_str_casecmp(abi, "cdecl")) {
		return spec->id == EGG_ARCH_X86_32 ? EGG_ABI_DEFAULT : EGG_ABI_INVALID;
	}
	if (!rz_str_casecmp(abi, "stdcall")) {
		return spec->id == EGG_ARCH_X86_32 ? EGG_ABI_STDCALL : EGG_ABI_INVALID;
	}
	if (!rz_str_casecmp(abi, "fastcall")) {
		return spec->id == EGG_ARCH_X86_32 ? EGG_ABI_FASTCALL : EGG_ABI_INVALID;
	}
	return EGG_ABI_INVALID;
}

static bool egg_build_layout(const RzEggExportConfig *cfg, EggExportLayout *layout) {
	layout->order = RZ_NEWS(size_t, cfg->n_chunks);
	if (!layout->order) {
		return false;
	}
	for (size_t i = 0; i < cfg->n_chunks; i++) {
		layout->order[i] = i;
	}
	if (cfg->preserve_offsets) {
		for (size_t i = 1; i < cfg->n_chunks; i++) {
			size_t key = layout->order[i];
			size_t j = i;
			while (j > 0 && cfg->chunks[layout->order[j - 1]].addr > cfg->chunks[key].addr) {
				layout->order[j] = layout->order[j - 1];
				j--;
			}
			layout->order[j] = key;
		}
		ut64 total_gap = 0;
		for (size_t i = 0; i < cfg->n_chunks; i++) {
			const RzEggExportChunk *cur = &cfg->chunks[layout->order[i]];
			if (cur->size > UT64_MAX - cur->addr) {
				RZ_LOG_ERROR("egg: chunk at 0x%" PFMT64x " overflows address space\n", cur->addr);
				RZ_FREE(layout->order);
				return false;
			}
			if (i == 0) {
				continue;
			}
			const RzEggExportChunk *prev = &cfg->chunks[layout->order[i - 1]];
			ut64 prev_end = prev->addr + prev->size;
			if (cur->addr < prev_end) {
				RZ_LOG_ERROR("egg: overlapping chunks at 0x%" PFMT64x " and 0x%" PFMT64x "\n",
					prev->addr, cur->addr);
				RZ_FREE(layout->order);
				return false;
			}
			ut64 gap = cur->addr - prev_end;
			if (gap > RZ_EGG_EXPORT_MAX_GAP_TOTAL - total_gap) {
				RZ_LOG_ERROR("egg: total preserved gap exceeds %" PFMT64u " bytes\n",
					(ut64)RZ_EGG_EXPORT_MAX_GAP_TOTAL);
				RZ_FREE(layout->order);
				return false;
			}
			total_gap += gap;
		}
	}

	if (cfg->has_entry) {
		bool found = false;
		for (size_t i = 0; i < cfg->n_chunks; i++) {
			const RzEggExportChunk *ch = &cfg->chunks[layout->order[i]];
			if (cfg->entry_addr >= ch->addr && (cfg->entry_addr - ch->addr) < ch->size) {
				layout->entry_pos = i;
				layout->entry_off = (size_t)(cfg->entry_addr - ch->addr);
				found = true;
				break;
			}
		}
		if (!found) {
			RZ_LOG_ERROR("egg: entry address 0x%" PFMT64x " is outside exported chunks\n", cfg->entry_addr);
			RZ_FREE(layout->order);
			return false;
		}
	} else {
		layout->entry_pos = 0;
		layout->entry_off = 0;
		for (size_t i = 0; i < cfg->n_chunks; i++) {
			if (layout->order[i] == 0) {
				layout->entry_pos = i;
				break;
			}
		}
	}
	return true;
}

static bool write_strbuf_to_file(const char *path, RzStrBuf *sb) {
	const char *data = rz_strbuf_get(sb);
	size_t len = rz_strbuf_length(sb);
	if (len > INT_MAX) {
		RZ_LOG_ERROR("egg: generated output for '%s' exceeds maximum file size\n", path);
		return false;
	}
	return rz_file_dump(path, (const ut8 *)data, (int)len, false);
}

static void emit_trampoline_x86_64(RzStrBuf *sb, const char *sym) {
	rz_strbuf_appendf(sb,
		"#if defined(_WIN64)\n"
		"  pushq %%rbp\n"
		"  pushq %%rbx\n"
		"  pushq %%rdi\n"
		"  pushq %%rsi\n"
		"  pushq %%r12\n"
		"  pushq %%r13\n"
		"  pushq %%r14\n"
		"  pushq %%r15\n"
		"  subq $40, %%rsp\n"
		"  movq 0(%%rcx), %%rax\n"
		"  movq 8(%%rcx), %%rbx\n"
		"  movq 24(%%rcx), %%rdx\n"
		"  movq 32(%%rcx), %%rsi\n"
		"  movq 40(%%rcx), %%rdi\n"
		"  movq 48(%%rcx), %%r8\n"
		"  movq 56(%%rcx), %%r9\n"
		"  movq 64(%%rcx), %%r10\n"
		"  movq 72(%%rcx), %%r11\n"
		"  movq 80(%%rcx), %%r12\n"
		"  movq 88(%%rcx), %%r13\n"
		"  movq 96(%%rcx), %%r14\n"
		"  movq 104(%%rcx), %%r15\n"
		"  movq 16(%%rcx), %%rcx\n"
		"  call RZ_SYM(%s)\n"
		"  addq $40, %%rsp\n"
		"  popq %%r15\n"
		"  popq %%r14\n"
		"  popq %%r13\n"
		"  popq %%r12\n"
		"  popq %%rsi\n"
		"  popq %%rdi\n"
		"  popq %%rbx\n"
		"  popq %%rbp\n"
		"  ret\n"
		"#else\n"
		"  pushq %%rbp\n"
		"  pushq %%rbx\n"
		"  pushq %%r12\n"
		"  pushq %%r13\n"
		"  pushq %%r14\n"
		"  pushq %%r15\n"
		"  subq $40, %%rsp\n"
		"  movq 0(%%rdi), %%rax\n"
		"  movq 8(%%rdi), %%rbx\n"
		"  movq 16(%%rdi), %%rcx\n"
		"  movq 24(%%rdi), %%rdx\n"
		"  movq 32(%%rdi), %%rsi\n"
		"  movq 48(%%rdi), %%r8\n"
		"  movq 56(%%rdi), %%r9\n"
		"  movq 64(%%rdi), %%r10\n"
		"  movq 72(%%rdi), %%r11\n"
		"  movq 80(%%rdi), %%r12\n"
		"  movq 88(%%rdi), %%r13\n"
		"  movq 96(%%rdi), %%r14\n"
		"  movq 104(%%rdi), %%r15\n"
		"  movq 40(%%rdi), %%rdi\n"
		"  call RZ_SYM(%s)\n"
		"  addq $40, %%rsp\n"
		"  popq %%r15\n"
		"  popq %%r14\n"
		"  popq %%r13\n"
		"  popq %%r12\n"
		"  popq %%rbx\n"
		"  popq %%rbp\n"
		"  ret\n"
		"#endif\n",
		sym, sym);
}

static void emit_trampoline_x86_32(RzStrBuf *sb, const char *sym) {
	rz_strbuf_appendf(sb,
		"  pushl %%ebp\n"
		"  movl %%esp, %%ebp\n"
		"  pushl %%ebx\n"
		"  pushl %%esi\n"
		"  pushl %%edi\n"
		"  subl $12, %%esp\n"
		"  movl 8(%%ebp), %%eax\n"
		"  movl 4(%%eax), %%ebx\n"
		"  movl 8(%%eax), %%ecx\n"
		"  movl 12(%%eax), %%edx\n"
		"  movl 16(%%eax), %%esi\n"
		"  movl 20(%%eax), %%edi\n"
		"  movl 0(%%eax), %%eax\n"
		"  call RZ_SYM(%s)\n"
		"  movl -12(%%ebp), %%edi\n"
		"  movl -8(%%ebp), %%esi\n"
		"  movl -4(%%ebp), %%ebx\n"
		"  movl %%ebp, %%esp\n"
		"  popl %%ebp\n"
		"  ret\n",
		sym);
}

static void emit_trampoline_arm32(RzStrBuf *sb, const char *sym) {
	rz_strbuf_append(sb,
		"  push {r3, r4-r11, lr}\n"
		"  mov r12, r0\n");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arm_32_regs); i++) {
		rz_strbuf_appendf(sb, "  ldr %s, [r12, #%" PFMTSZu "]\n", arm_32_regs[i], i * EGG_EXPORT_ARM32_REG_SIZE);
	}
	rz_strbuf_appendf(sb,
		"  bl RZ_SYM(%s)\n"
		"  pop {r3, r4-r11, pc}\n",
		sym);
}

static void emit_trampoline_arm64(RzStrBuf *sb, const char *sym) {
	rz_strbuf_append(sb,
		"  stp x29, x30, [sp, #-96]!\n"
		"  mov x29, sp\n"
		"  stp x19, x20, [sp, #16]\n"
		"  stp x21, x22, [sp, #32]\n"
		"  stp x23, x24, [sp, #48]\n"
		"  stp x25, x26, [sp, #64]\n"
		"  stp x27, x28, [sp, #80]\n"
		"  mov x17, x0\n");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arm_64_regs); i++) {
		if (RZ_STR_EQ(arm_64_regs[i], "x17")) {
			continue;
		}
		rz_strbuf_appendf(sb, "  ldr %s, [x17, #%" PFMTSZu "]\n", arm_64_regs[i], i * EGG_EXPORT_ARM64_REG_SIZE);
	}
	rz_strbuf_appendf(sb,
		"  ldr x17, [x17, #%" PFMTSZu "]\n"
		"  bl RZ_SYM(%s)\n"
		"  ldp x27, x28, [sp, #80]\n"
		"  ldp x25, x26, [sp, #64]\n"
		"  ldp x23, x24, [sp, #48]\n"
		"  ldp x21, x22, [sp, #32]\n"
		"  ldp x19, x20, [sp, #16]\n"
		"  ldp x29, x30, [sp], #96\n"
		"  ret\n",
		(size_t)EGG_EXPORT_ARM64_X17_INDEX * EGG_EXPORT_ARM64_REG_SIZE, sym);
}

static void emit_trampoline_s390x(RzStrBuf *sb, const char *sym) {
	rz_strbuf_append(sb,
		"  stmg %r6, %r15, 48(%r15)\n"
		"  aghi %r15, -160\n"
		"  lgr %r1, %r2\n");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(s390x_regs); i++) {
		if (i == 1) {
			continue;
		}
		rz_strbuf_appendf(sb, "  lg %%%s, %" PFMTSZu "(%%r1)\n", s390x_regs[i], i * 8);
	}
	rz_strbuf_appendf(sb,
		"  lg %%r1, 8(%%r1)\n"
		"  brasl %%r14, RZ_SYM(%s)\n"
		"  lmg %%r6, %%r15, 208(%%r15)\n"
		"  br %%r14\n",
		sym);
}

static void emit_trampoline_hexagon(RzStrBuf *sb, const char *sym) {
	rz_strbuf_append(sb,
		"  allocframe(#48)\n"
		"  memd(r29+#0) = r17:16\n"
		"  memd(r29+#8) = r19:18\n"
		"  memd(r29+#16) = r21:20\n"
		"  memd(r29+#24) = r23:22\n"
		"  memd(r29+#32) = r25:24\n"
		"  memd(r29+#40) = r27:26\n"
		"  r28 = r0\n");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(hexagon_regs); i++) {
		rz_strbuf_appendf(sb, "  %s = memw(r28+#%" PFMTSZu ")\n", hexagon_regs[i], i * 4);
	}
	rz_strbuf_appendf(sb,
		"  call RZ_SYM(%s)\n"
		"  r17:16 = memd(r29+#0)\n"
		"  r19:18 = memd(r29+#8)\n"
		"  r21:20 = memd(r29+#16)\n"
		"  r23:22 = memd(r29+#24)\n"
		"  r25:24 = memd(r29+#32)\n"
		"  r27:26 = memd(r29+#40)\n"
		"  dealloc_return\n",
		sym);
}

static void emit_raw_bytes(RzStrBuf *sb, const ut8 *bytes, size_t size) {
	for (size_t off = 0; off < size; off += 16) {
		size_t line_len = RZ_MIN((size_t)16, size - off);
		rz_strbuf_append(sb, "  .byte ");
		for (size_t j = 0; j < line_len; j++) {
			rz_strbuf_appendf(sb, "%s0x%02x", j ? ", " : "", bytes[off + j]);
		}
		rz_strbuf_append(sb, "\n");
	}
}

static void emit_sym_label(RzStrBuf *sb, const EggExportArchSpec *spec, const char *sym) {
	rz_strbuf_appendf(sb,
		".globl RZ_SYM(%s)\n"
		"RZ_FUNC_TYPE(RZ_SYM(%s))\n",
		sym, sym);
	if (spec->id == EGG_ARCH_ARM_THUMB) {
		rz_strbuf_append(sb, ".thumb_func\n");
	}
	rz_strbuf_appendf(sb, "RZ_SYM(%s):\n", sym);
}

static bool egg_emit_asm(const RzEggExportConfig *cfg, const EggExportArchSpec *spec, const EggExportLayout *layout, const char *sym, const char *path) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);

	rz_strbuf_appendf(&sb,
		"/* Generated by Rizin RzEgg runnable exporter (%s, %s-endian) */\n"
		"#if defined(__APPLE__) || (defined(_WIN32) && !defined(_WIN64) && (defined(__i386__) || defined(_M_IX86)))\n"
		"#define RZ_SYM(x) _##x\n"
		"#define RZ_FUNC_TYPE(x)\n"
		"#elif defined(_WIN32)\n"
		"#define RZ_SYM(x) x\n"
		"#define RZ_FUNC_TYPE(x)\n"
		"#else\n"
		"#define RZ_SYM(x) x\n"
		"#define RZ_FUNC_TYPE(x) .type x, %%function\n"
		"#endif\n\n",
		spec->name, cfg->big_endian ? "big" : "little");

	if (cfg->writable) {
		rz_strbuf_append(&sb,
			"#if defined(__APPLE__)\n"
			".section __DATA,__rz_egg_rwx\n"
			"#elif defined(_WIN32)\n"
			".section .rz_egg_rwx,\"rwx\"\n"
			"#else\n"
			".section .rz_egg_rwx,\"awx\",%progbits\n"
			"#endif\n");
	} else {
		rz_strbuf_append(&sb, ".text\n");
	}

	if (spec->id == EGG_ARCH_ARM_32) {
		rz_strbuf_append(&sb, ".syntax unified\n.arm\n");
	} else if (spec->id == EGG_ARCH_ARM_THUMB) {
		rz_strbuf_append(&sb, ".syntax unified\n.thumb\n");
	}

	rz_strbuf_appendf(&sb, ".balign %d\n", spec->code_align);
	if (cfg->writable) {
		rz_strbuf_appendf(&sb,
			".globl RZ_SYM(__rz_egg_rwx_start_%s)\n"
			"RZ_SYM(__rz_egg_rwx_start_%s):\n",
			sym, sym);
	}

	for (size_t i = 0; i < cfg->n_chunks; i++) {
		size_t orig_idx = layout->order[i];
		const RzEggExportChunk *ch = &cfg->chunks[orig_idx];
		if (cfg->preserve_offsets && i > 0) {
			const RzEggExportChunk *prev = &cfg->chunks[layout->order[i - 1]];
			ut64 gap = ch->addr - (prev->addr + prev->size);
			if (gap > 0) {
				rz_strbuf_appendf(&sb, "  /* gap: 0x%" PFMT64x "..0x%" PFMT64x " (%" PFMT64u " bytes) */\n",
					prev->addr + prev->size, ch->addr, gap);
				rz_strbuf_appendf(&sb, "  .zero %" PFMT64u "\n", gap);
			}
		}
		if (i == layout->entry_pos) {
			if (layout->entry_off > 0) {
				rz_strbuf_appendf(&sb, "  /* chunk %" PFMTSZu ": 0x%" PFMT64x " (%" PFMTSZu " bytes before entry) */\n",
					orig_idx, ch->addr, layout->entry_off);
				emit_raw_bytes(&sb, ch->bytes, layout->entry_off);
				emit_sym_label(&sb, spec, sym);
				rz_strbuf_appendf(&sb, "  /* chunk %" PFMTSZu " entry: 0x%" PFMT64x " (%" PFMTSZu " bytes) */\n",
					orig_idx, ch->addr + layout->entry_off, ch->size - layout->entry_off);
				emit_raw_bytes(&sb, ch->bytes + layout->entry_off, ch->size - layout->entry_off);
			} else {
				emit_sym_label(&sb, spec, sym);
				rz_strbuf_appendf(&sb, "  /* chunk %" PFMTSZu ": 0x%" PFMT64x " (%" PFMTSZu " bytes) */\n",
					orig_idx, ch->addr, ch->size);
				emit_raw_bytes(&sb, ch->bytes, ch->size);
			}
		} else {
			rz_strbuf_appendf(&sb, "  /* chunk %" PFMTSZu ": 0x%" PFMT64x " (%" PFMTSZu " bytes) */\n",
				orig_idx, ch->addr, ch->size);
			emit_raw_bytes(&sb, ch->bytes, ch->size);
		}
	}

	if (cfg->writable) {
		rz_strbuf_appendf(&sb,
			".globl RZ_SYM(__rz_egg_rwx_end_%s)\n"
			"RZ_SYM(__rz_egg_rwx_end_%s):\n"
			"\n.text\n",
			sym, sym);
	}
	rz_strbuf_appendf(&sb,
		"\n.balign %d\n"
		".globl RZ_SYM(__rz_egg_trampoline_%s)\n"
		"RZ_FUNC_TYPE(RZ_SYM(__rz_egg_trampoline_%s))\n",
		spec->code_align, sym, sym);
	if (spec->id == EGG_ARCH_ARM_THUMB) {
		rz_strbuf_append(&sb, ".thumb_func\n");
	}
	rz_strbuf_appendf(&sb, "RZ_SYM(__rz_egg_trampoline_%s):\n", sym);

	switch (spec->id) {
	case EGG_ARCH_X86_64:
		emit_trampoline_x86_64(&sb, sym);
		break;
	case EGG_ARCH_X86_32:
		emit_trampoline_x86_32(&sb, sym);
		break;
	case EGG_ARCH_ARM_32:
	case EGG_ARCH_ARM_THUMB:
		emit_trampoline_arm32(&sb, sym);
		break;
	case EGG_ARCH_ARM_64:
		emit_trampoline_arm64(&sb, sym);
		break;
	case EGG_ARCH_S390X:
		emit_trampoline_s390x(&sb, sym);
		break;
	case EGG_ARCH_HEXAGON:
		emit_trampoline_hexagon(&sb, sym);
		break;
	}

	rz_strbuf_append(&sb,
		"\n#if defined(__linux__) && defined(__ELF__)\n"
		".section .note.GNU-stack,\"\",%progbits\n"
		"#endif\n");

	bool ok = write_strbuf_to_file(path, &sb);
	rz_strbuf_fini(&sb);
	return ok;
}

static bool egg_emit_header(const EggExportArchSpec *spec, EggExportAbi abi, const char *sym, const char *decl, const char *path) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);

	rz_strbuf_appendf(&sb,
		"/* Generated by Rizin RzEgg runnable exporter (%s) */\n"
		"#ifndef RZ_EGG_EXPORT_%s_H\n"
		"#define RZ_EGG_EXPORT_%s_H\n\n"
		"#include <stdbool.h>\n"
		"#include <stddef.h>\n"
		"#include <stdint.h>\n\n"
		"#ifdef __cplusplus\n"
		"extern \"C\" {\n"
		"#endif\n\n"
		"#define RZ_EGG_EXPORT_NUM_REGS %" PFMTSZu "\n\n"
		"typedef struct rz_egg_reg_state_t {\n"
		"\t%s gpr[RZ_EGG_EXPORT_NUM_REGS];\n"
		"} RzEggRegState;\n\n",
		spec->name, sym, sym, spec->n_regs, spec->word_ctype);

	switch (abi) {
	case EGG_ABI_MS:
		rz_strbuf_appendf(&sb,
			"#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__) && !defined(_WIN64)\n"
			"#define RZ_EGG_EXPORT_ABI __attribute__((ms_abi))\n"
			"#else\n"
			"#define RZ_EGG_EXPORT_ABI\n"
			"#endif\n"
			"extern %s RZ_EGG_EXPORT_ABI;\n"
			"#undef RZ_EGG_EXPORT_ABI\n",
			decl);
		break;
	case EGG_ABI_SYSV:
		rz_strbuf_appendf(&sb,
			"#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__) && defined(_WIN64)\n"
			"#define RZ_EGG_EXPORT_ABI __attribute__((sysv_abi))\n"
			"#else\n"
			"#define RZ_EGG_EXPORT_ABI\n"
			"#endif\n"
			"extern %s RZ_EGG_EXPORT_ABI;\n"
			"#undef RZ_EGG_EXPORT_ABI\n",
			decl);
		break;
	case EGG_ABI_STDCALL:
		rz_strbuf_appendf(&sb,
			"#if (defined(__GNUC__) || defined(__clang__)) && defined(__i386__)\n"
			"#if defined(_WIN32)\n"
			"extern %s __asm__(\"_%s\") __attribute__((stdcall));\n"
			"#else\n"
			"extern %s __attribute__((stdcall));\n"
			"#endif\n"
			"#else\n"
			"extern %s;\n"
			"#endif\n",
			decl, sym, decl, decl);
		break;
	case EGG_ABI_FASTCALL:
		rz_strbuf_appendf(&sb,
			"#if (defined(__GNUC__) || defined(__clang__)) && defined(__i386__)\n"
			"#if defined(_WIN32)\n"
			"extern %s __asm__(\"_%s\") __attribute__((fastcall));\n"
			"#else\n"
			"extern %s __attribute__((fastcall));\n"
			"#endif\n"
			"#else\n"
			"extern %s;\n"
			"#endif\n",
			decl, sym, decl, decl);
		break;
	default:
		rz_strbuf_appendf(&sb, "extern %s;\n", decl);
		break;
	}

	rz_strbuf_appendf(&sb,
		"extern %s __rz_egg_trampoline_%s(const RzEggRegState *state);\n\n"
		"#ifdef __cplusplus\n"
		"}\n"
		"#endif\n\n"
		"#endif\n",
		spec->word_ctype, sym);

	bool ok = write_strbuf_to_file(path, &sb);
	rz_strbuf_fini(&sb);
	return ok;
}

static void append_c_escaped_string(RzStrBuf *sb, const char *s) {
	rz_strbuf_append(sb, "\"");
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;
		switch (c) {
		case '\\':
		case '"':
			rz_strbuf_appendf(sb, "\\%c", c);
			break;
		case '\n':
			rz_strbuf_append(sb, "\\n");
			break;
		case '\r':
			rz_strbuf_append(sb, "\\r");
			break;
		case '\t':
			rz_strbuf_append(sb, "\\t");
			break;
		default:
			if (!IS_PRINTABLE(c)) {
				rz_strbuf_appendf(sb, "\\%03o", c);
			} else {
				rz_strbuf_append_n(sb, p, 1);
			}
			break;
		}
	}
	rz_strbuf_append(sb, "\"");
}

static bool egg_emit_main(const RzEggExportConfig *cfg, const EggExportArchSpec *spec, const char *sym, const ut64 *reg_vals, const char *path) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);

	rz_strbuf_appendf(&sb,
		"/* Generated by Rizin RzEgg runnable exporter (%s) */\n"
		"#include <ctype.h>\n"
		"#include <inttypes.h>\n"
		"#include <stdio.h>\n"
		"#include <stdlib.h>\n"
		"#include <string.h>\n"
		"#include \"%s.h\"\n\n",
		spec->name, sym);
	if (cfg->writable) {
		rz_strbuf_appendf(&sb,
			"#if defined(__APPLE__)\n"
			"#include <mach/mach.h>\n"
			"#include <unistd.h>\n"
			"extern char __rz_egg_rwx_start_%s[];\n"
			"extern char __rz_egg_rwx_end_%s[];\n"
			"static int rz_egg_make_rwx(void) {\n"
			"\tuintptr_t start = (uintptr_t)__rz_egg_rwx_start_%s;\n"
			"\tuintptr_t end = (uintptr_t)__rz_egg_rwx_end_%s;\n"
			"\tlong ps = sysconf(_SC_PAGESIZE);\n"
			"\tif (ps <= 0) {\n"
			"\t\treturn -1;\n"
			"\t}\n"
			"\tuintptr_t page = (uintptr_t)ps;\n"
			"\tuintptr_t base = start & ~(page - 1);\n"
			"\tvm_size_t len = (vm_size_t)(((end - base) + page - 1) & ~(page - 1));\n"
			"\tkern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)base, len, FALSE,\n"
			"\t\tVM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);\n"
			"\tif (kr != KERN_SUCCESS) {\n"
			"\t\tkr = vm_protect(mach_task_self(), (vm_address_t)base, len, FALSE,\n"
			"\t\t\tVM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE | VM_PROT_COPY);\n"
			"\t}\n"
			"\treturn kr == KERN_SUCCESS ? 0 : -1;\n"
			"}\n"
			"#endif\n\n",
			sym, sym, sym, sym);
	}
	rz_strbuf_append(&sb, "static const char *const reg_names[RZ_EGG_EXPORT_NUM_REGS] = {\n");

	for (size_t i = 0; i < spec->n_regs; i++) {
		rz_strbuf_appendf(&sb, "\t\"%s\"%s\n", spec->regs[i], (i + 1 < spec->n_regs) ? "," : "");
	}

	rz_strbuf_appendf(&sb,
		"};\n\n"
		"static int reg_name_eq(const char *a, const char *b) {\n"
		"\twhile (*a && *b) {\n"
		"\t\tif (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {\n"
		"\t\t\treturn 0;\n"
		"\t\t}\n"
		"\t\ta++;\n"
		"\t\tb++;\n"
		"\t}\n"
		"\treturn *a == '\\0' && *b == '\\0';\n"
		"}\n\n"
		"static int load_reg_file_text(const char *path, RzEggRegState *state) {\n"
		"\tFILE *fp = fopen(path, \"r\");\n"
		"\tif (!fp) {\n"
		"\t\tperror(path);\n"
		"\t\treturn -1;\n"
		"\t}\n"
		"\tchar line[256];\n"
		"\twhile (fgets(line, sizeof(line), fp)) {\n"
		"\t\tchar *p = line;\n"
		"\t\twhile (*p && isspace((unsigned char)*p)) {\n"
		"\t\t\tp++;\n"
		"\t\t}\n"
		"\t\tif (!*p || *p == '#') {\n"
		"\t\t\tcontinue;\n"
		"\t\t}\n"
		"\t\tif (*p == '%%') {\n"
		"\t\t\tp++;\n"
		"\t\t}\n"
		"\t\tchar *eq = strchr(p, '=');\n"
		"\t\tif (!eq) {\n"
		"\t\t\tcontinue;\n"
		"\t\t}\n"
		"\t\t*eq = '\\0';\n"
		"\t\tchar *end = eq;\n"
		"\t\twhile (end > p && isspace((unsigned char)end[-1])) {\n"
		"\t\t\t*--end = '\\0';\n"
		"\t\t}\n"
		"\t\tunsigned long long val = strtoull(eq + 1, NULL, 0);\n"
		"\t\tfor (size_t i = 0; i < RZ_EGG_EXPORT_NUM_REGS; i++) {\n"
		"\t\t\tif (reg_name_eq(reg_names[i], p)) {\n"
		"\t\t\t\tstate->gpr[i] = (%s)val;\n"
		"\t\t\t\tbreak;\n"
		"\t\t\t}\n"
		"\t\t}\n"
		"\t}\n"
		"\tfclose(fp);\n"
		"\treturn 0;\n"
		"}\n\n"
		"static int load_reg_file_raw(const char *path, RzEggRegState *state) {\n"
		"\tFILE *fp = fopen(path, \"rb\");\n"
		"\tif (!fp) {\n"
		"\t\tperror(path);\n"
		"\t\treturn -1;\n"
		"\t}\n"
		"\tmemset(state, 0, sizeof(*state));\n"
		"\t(void)fread(state, 1, sizeof(*state), fp);\n"
		"\tfclose(fp);\n"
		"\treturn 0;\n"
		"}\n\n"
		"int main(int argc, char **argv) {\n"
		"\tRzEggRegState state = { {\n",
		spec->word_ctype);

	for (size_t i = 0; i < spec->n_regs; i++) {
		ut64 val = spec->word_size == sizeof(ut32) ? (reg_vals[i] & UT32_MAX) : reg_vals[i];
		rz_strbuf_appendf(&sb, "\t\t(%s)0x%" PFMT64x "ULL%s /* %s */\n",
			spec->word_ctype, val, (i + 1 < spec->n_regs) ? "," : "", spec->regs[i]);
	}

	rz_strbuf_append(&sb, "\t} };\n");

	if (RZ_STR_ISNOTEMPTY(cfg->reg_file)) {
		rz_strbuf_append(&sb, "\tconst char *default_reg_file = ");
		append_c_escaped_string(&sb, cfg->reg_file);
		rz_strbuf_append(&sb, ";\n");
	} else {
		rz_strbuf_append(&sb, "\tconst char *default_reg_file = NULL;\n");
	}

	rz_strbuf_appendf(&sb,
		"\tif (argc > 2 && !strcmp(argv[1], \"--raw\")) {\n"
		"\t\tif (load_reg_file_raw(argv[2], &state) != 0) {\n"
		"\t\t\treturn 1;\n"
		"\t\t}\n"
		"\t} else if (argc > 1) {\n"
		"\t\tif (load_reg_file_text(argv[1], &state) != 0) {\n"
		"\t\t\treturn 1;\n"
		"\t\t}\n"
		"\t} else if (default_reg_file) {\n"
		"\t\tif (load_reg_file_text(default_reg_file, &state) != 0) {\n"
		"\t\t\treturn 1;\n"
		"\t\t}\n"
		"\t}\n");
	if (cfg->writable) {
		rz_strbuf_append(&sb,
			"#if defined(__APPLE__)\n"
			"\tif (rz_egg_make_rwx() != 0) {\n"
			"\t\tfprintf(stderr, \"vm_protect RWX failed\\n\");\n"
			"\t\treturn 1;\n"
			"\t}\n"
			"#endif\n");
	}
	rz_strbuf_appendf(&sb,
		"\t%s result = __rz_egg_trampoline_%s(&state);\n"
		"\tprintf(\"0x%%\" %s \"\\n\", result);\n"
		"\treturn 0;\n"
		"}\n",
		spec->word_ctype, sym, spec->printf_fmt);

	bool ok = write_strbuf_to_file(path, &sb);
	rz_strbuf_fini(&sb);
	return ok;
}

static bool argv_push_dup(RzPVector /*<char *>*/ *vec, const char *s) {
	char *dup = rz_str_dup(s);
	if (!dup || !rz_pvector_push(vec, dup)) {
		free(dup);
		return false;
	}
	return true;
}

static bool argv_push_split(RzPVector /*<char *>*/ *vec, const char *str) {
	if (RZ_STR_ISEMPTY(str)) {
		return true;
	}
	int argc = 0;
	char **parts = rz_str_argv(str, &argc);
	if (!parts) {
		return false;
	}
	bool ok = true;
	for (int i = 0; i < argc; i++) {
		if (!argv_push_dup(vec, parts[i])) {
			ok = false;
			break;
		}
	}
	rz_str_argv_free(parts);
	return ok;
}

static bool egg_run_tool(const char *exe, const char *const *extra, size_t n_extra, const char *cflags) {
	RzPVector /*<char *>*/ *argv = rz_pvector_new(free);
	if (!argv) {
		return false;
	}
	if (!argv_push_split(argv, exe) || rz_pvector_empty(argv)) {
		RZ_LOG_ERROR("egg: empty tool command '%s'\n", rz_str_get(exe));
		rz_pvector_free(argv);
		return false;
	}
	if (!argv_push_split(argv, cflags)) {
		rz_pvector_free(argv);
		return false;
	}
	for (size_t i = 0; i < n_extra; i++) {
		if (!argv_push_dup(argv, extra[i])) {
			rz_pvector_free(argv);
			return false;
		}
	}
	const char *tool = (const char *)rz_pvector_at(argv, 0);
	size_t c_argc = rz_pvector_len(argv) - 1;
	const char **c_args = c_argc ? ((const char **)rz_pvector_data(argv) + 1) : NULL;
	RzSubprocess *proc = rz_subprocess_start(tool, c_args, c_argc, NULL, NULL, 0);
	if (!proc) {
		RZ_LOG_ERROR("egg: failed to start '%s'\n", tool);
		rz_pvector_free(argv);
		return false;
	}
	rz_subprocess_wait(proc, UT64_MAX);
	RzSubprocessOutput *out = rz_subprocess_drain(proc);
	bool ok = out && out->ret == 0;
	if (!ok && out && out->err && out->err_len > 0) {
		RZ_LOG_ERROR("egg: '%s' failed (exit %d): %.*s\n", tool, out->ret, out->err_len, (const char *)out->err);
	}
	rz_subprocess_output_free(out);
	rz_subprocess_free(proc);
	rz_pvector_free(argv);
	return ok;
}

static char *resolve_tool_name(const char *override, const char *env_var, const char *fallback) {
	if (RZ_STR_ISNOTEMPTY(override)) {
		return rz_str_dup(override);
	}
	char *env = rz_sys_getenv(env_var);
	if (RZ_STR_ISNOTEMPTY(env)) {
		return env;
	}
	free(env);
	return rz_str_dup(fallback);
}

static bool egg_compile_artifacts(const RzEggExportConfig *cfg, RzEggExportResult *res) {
	char *cc = resolve_tool_name(cfg->cc, "CC", "cc");
	char *ar = resolve_tool_name(cfg->ar, "AR", "ar");
	if (!cc || !ar) {
		free(cc);
		free(ar);
		return false;
	}

	res->object_path = rz_str_newf("%s" RZ_SYS_DIR "%s_code.o", cfg->out_dir, res->symbol);
	res->library_path = rz_str_newf("%s" RZ_SYS_DIR "lib%s.a", cfg->out_dir, res->symbol);
#ifdef __WINDOWS__
	res->binary_path = rz_str_newf("%s" RZ_SYS_DIR "%s.exe", cfg->out_dir, res->symbol);
#else
	res->binary_path = rz_str_newf("%s" RZ_SYS_DIR "%s", cfg->out_dir, res->symbol);
#endif
	if (!res->object_path || !res->library_path || !res->binary_path) {
		free(cc);
		free(ar);
		return false;
	}

	const char *asm_args[] = { "-c", res->asm_path, "-o", res->object_path };
	const char *ar_args[] = { "rcs", res->library_path, res->object_path };
	const char *link_args[] = { "-I", cfg->out_dir, res->main_path, res->library_path, "-o", res->binary_path };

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
		free(cc);
		free(ar);
		return false;
	}
	bool ok = egg_run_tool(cc, asm_args, RZ_ARRAY_SIZE(asm_args), cfg->cflags) &&
		egg_run_tool(ar, ar_args, RZ_ARRAY_SIZE(ar_args), NULL) &&
		egg_run_tool(cc, link_args, RZ_ARRAY_SIZE(link_args), cfg->cflags);
	rz_subprocess_fini();
#if HAVE_SIGACTION
	if (saved_sigchld == 0) {
		sigaction(SIGCHLD, &old_sigchld, NULL);
	}
#endif

	free(cc);
	free(ar);
	return ok;
}

/**
 * \brief Free an RzEggExportResult returned by rz_egg_export_runnable().
 */
RZ_API void rz_egg_export_result_free(RZ_NULLABLE RzEggExportResult *res) {
	if (!res) {
		return;
	}
	free(res->symbol);
	free(res->asm_path);
	free(res->header_path);
	free(res->main_path);
	free(res->object_path);
	free(res->library_path);
	free(res->binary_path);
	free(res);
}

/**
 * \brief Export raw instruction chunks as a static library and runnable harness binary.
 *
 * Emits an architecture-aware assembly file (`<symbol>_code.S`) containing the exported
 * instruction chunks and a register-initializing ABI trampoline, a public header
 * (`<symbol>.h`) declaring the requested C function signature, and a standalone C harness
 * (`<symbol>_main.c`) supporting inline register defaults and runtime register-state files.
 * When \p cfg->compile is true, assembles the object file, archives `lib<symbol>.a`, and
 * links the runnable binary using \p cfg->cc and \p cfg->ar without shell interpolation.
 */
RZ_API RZ_OWN RzEggExportResult *rz_egg_export_runnable(RZ_NONNULL const RzEggExportConfig *cfg) {
	rz_return_val_if_fail(cfg, NULL);
	if (RZ_STR_ISEMPTY(cfg->out_dir) || !cfg->chunks || cfg->n_chunks == 0) {
		RZ_LOG_ERROR("egg: output directory and at least one instruction chunk are required\n");
		return NULL;
	}
	if (cfg->n_regs > 0 && !cfg->regs) {
		RZ_LOG_ERROR("egg: register array is NULL with non-zero count\n");
		return NULL;
	}
	const EggExportArchSpec *spec = egg_resolve_arch(cfg->arch, cfg->bits);
	if (!spec) {
		RZ_LOG_ERROR("egg: unsupported export architecture '%s' (%d bits)\n",
			rz_str_get(cfg->arch), cfg->bits);
		return NULL;
	}
	EggExportAbi abi = egg_resolve_abi(spec, cfg->abi);
	if (abi == EGG_ABI_INVALID) {
		RZ_LOG_ERROR("egg: unsupported calling convention '%s' for architecture '%s'\n",
			rz_str_get(cfg->abi), spec->name);
		return NULL;
	}

	size_t total_bytes = 0;
	for (size_t i = 0; i < cfg->n_chunks; i++) {
		if (!cfg->chunks[i].bytes || cfg->chunks[i].size == 0) {
			RZ_LOG_ERROR("egg: instruction chunk %" PFMTSZu " is empty\n", i);
			return NULL;
		}
		if (SZT_ADD_OVFCHK(total_bytes, cfg->chunks[i].size)) {
			RZ_LOG_ERROR("egg: total instruction chunk size overflow\n");
			return NULL;
		}
		total_bytes += cfg->chunks[i].size;
	}

	EggExportLayout layout = { 0 };
	if (!egg_build_layout(cfg, &layout)) {
		return NULL;
	}

	char *sym = NULL;
	char *decl = NULL;
	size_t sym_off = 0;
	if (!egg_parse_signature(cfg->signature, spec, &sym, &decl, &sym_off)) {
		RZ_LOG_ERROR("egg: invalid function signature '%s'\n", rz_str_get(cfg->signature));
		free(layout.order);
		return NULL;
	}

	ut64 *reg_vals = RZ_NEWS0(ut64, spec->n_regs);
	if (!reg_vals) {
		free(layout.order);
		free(sym);
		free(decl);
		return NULL;
	}
	for (size_t i = 0; i < cfg->n_regs; i++) {
		int idx = egg_find_reg_index(spec, cfg->regs[i].name);
		if (idx < 0) {
			RZ_LOG_ERROR("egg: unknown register '%s' for architecture '%s'\n",
				rz_str_get(cfg->regs[i].name), spec->name);
			free(layout.order);
			free(reg_vals);
			free(sym);
			free(decl);
			return NULL;
		}
		reg_vals[idx] = cfg->regs[i].value;
	}

	if (!rz_sys_mkdirp(cfg->out_dir)) {
		RZ_LOG_ERROR("egg: cannot create output directory '%s'\n", cfg->out_dir);
		free(layout.order);
		free(reg_vals);
		free(sym);
		free(decl);
		return NULL;
	}

	RzEggExportResult *res = RZ_NEW0(RzEggExportResult);
	if (!res) {
		free(layout.order);
		free(reg_vals);
		free(sym);
		free(decl);
		return NULL;
	}
	res->symbol = sym;
	res->arch = spec->name;
	res->bits = spec->bits;
	res->total_bytes = total_bytes;
	res->asm_path = rz_str_newf("%s" RZ_SYS_DIR "%s_code.S", cfg->out_dir, sym);
	res->header_path = rz_str_newf("%s" RZ_SYS_DIR "%s.h", cfg->out_dir, sym);
	res->main_path = rz_str_newf("%s" RZ_SYS_DIR "%s_main.c", cfg->out_dir, sym);

	bool ok = res->asm_path && res->header_path && res->main_path &&
		egg_emit_asm(cfg, spec, &layout, sym, res->asm_path) &&
		egg_emit_header(spec, abi, sym, decl, res->header_path) &&
		egg_emit_main(cfg, spec, sym, reg_vals, res->main_path);

	free(layout.order);
	free(reg_vals);
	free(decl);

	if (ok && cfg->compile) {
		ok = egg_compile_artifacts(cfg, res);
	}
	if (!ok) {
		rz_egg_export_result_free(res);
		return NULL;
	}
	return res;
}
