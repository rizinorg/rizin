// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_egg.h>

#define EMIT_NAME emit_arm64
#define RZ_ARCH   "arm64"
#define RZ_SZ     8
#define RZ_SP     "sp"
#define RZ_BP     "x29"
#define RZ_TMP0   "x9"
#define RZ_TMP1   "x10"
#define RZ_TMP2   "x11"
#define RZ_TMP3   "x12"

static const char *regs[] = { "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" };
#define RZ_NGP RZ_ARRAY_SIZE(regs)

static const char *arm64_reg_at(int idx) {
	if (idx < 0) {
		return regs[0];
	}
	return regs[(size_t)idx % RZ_NGP];
}

typedef struct emit_arm64_ctx {
	int lastarg;
	int frame_size;
} EmitArm64Ctx;

static bool is_mem_operand(const char *s) {
	return s && s[0] == '[';
}

static bool is_reg_operand(const char *s) {
	if (RZ_STR_ISEMPTY(s)) {
		return false;
	}
	if (RZ_STR_EQ(s, "sp") || RZ_STR_EQ(s, "fp") || RZ_STR_EQ(s, "lr") || RZ_STR_EQ(s, "xzr")) {
		return true;
	}
	return s[0] == 'x' && IS_DIGIT(s[1]);
}

static void emit_load_imm64(RzEgg *egg, const char *reg, ut64 val) {
	rz_egg_printf(egg, "  mov %s, 0x%x\n", reg, (unsigned int)(val & 0xffff));
	for (int shift = 16; shift < 64; shift += 16) {
		ut16 part = (ut16)((val >> shift) & 0xffff);
		if (part != 0) {
			rz_egg_printf(egg, "  movk %s, 0x%x, lsl %d\n", reg, (unsigned int)part, shift);
		}
	}
}

static void parse_mem_base_off(const char *mem, char *base, size_t base_sz, int *out_off) {
	rz_str_ncpy(base, RZ_BP, base_sz);
	*out_off = 0;
	if (!mem) {
		return;
	}
	if (mem[0] == '[') {
		const char *p = mem + 1;
		while (*p == ' ') {
			p++;
		}
		const char *comma = strchr(p, ',');
		const char *end = comma ? comma : strchr(p, ']');
		if (end && end > p) {
			size_t len = (size_t)(end - p);
			while (len > 0 && p[len - 1] == ' ') {
				len--;
			}
			if (len > 0 && len < base_sz) {
				memcpy(base, p, len);
				base[len] = '\0';
			}
		}
		if (comma) {
			*out_off = atoi(comma + 1);
		}
	} else {
		*out_off = atoi(mem);
	}
}

static bool is_direct_ldst_offset(int off) {
	// armass64.c reglsop() caps direct ldr/str immediate offsets to [-256, 256]
	return off >= -256 && off <= 255;
}

static void emit_addr_mem(RzEgg *egg, const char *dst_reg, const char *base, int off) {
	if (off == 0) {
		if (RZ_STR_NE(dst_reg, base)) {
			rz_egg_printf(egg, "  mov %s, %s\n", dst_reg, base);
		}
	} else if (off > 0 && off <= 4095) {
		rz_egg_printf(egg, "  add %s, %s, %d\n", dst_reg, base, off);
	} else if (off < 0 && off >= -4095) {
		rz_egg_printf(egg, "  sub %s, %s, %d\n", dst_reg, base, -off);
	} else {
		emit_load_imm64(egg, RZ_TMP2, (ut64)(st64)off);
		if (RZ_STR_EQ(base, RZ_SP)) {
			// armass64.c encodes Rn=31 as XZR in register-shifted ADD; copy SP first.
			rz_egg_printf(egg, "  mov " RZ_TMP3 ", " RZ_SP "\n");
			rz_egg_printf(egg, "  add %s, " RZ_TMP3 ", " RZ_TMP2 "\n", dst_reg);
		} else {
			rz_egg_printf(egg, "  add %s, %s, " RZ_TMP2 "\n", dst_reg, base);
		}
	}
}

static void emit_load_mem(RzEgg *egg, const char *reg, const char *mem) {
	char base[16];
	int off = 0;
	parse_mem_base_off(mem, base, sizeof(base), &off);
	if (is_direct_ldst_offset(off)) {
		rz_egg_printf(egg, "  ldr %s, %s\n", reg, mem);
	} else {
		emit_addr_mem(egg, RZ_TMP2, base, off);
		rz_egg_printf(egg, "  ldr %s, [" RZ_TMP2 "]\n", reg);
	}
}

static void emit_store_mem(RzEgg *egg, const char *reg, const char *mem) {
	char base[16];
	int off = 0;
	parse_mem_base_off(mem, base, sizeof(base), &off);
	if (is_direct_ldst_offset(off)) {
		rz_egg_printf(egg, "  str %s, %s\n", reg, mem);
	} else {
		emit_addr_mem(egg, RZ_TMP2, base, off);
		rz_egg_printf(egg, "  str %s, [" RZ_TMP2 "]\n", reg);
	}
}

static bool parse_arm64_imm64(const char *src, ut64 *out) {
	RzNum num = { 0 };
	RzNumValue nv;
	rz_num_value_init(&nv);
	bool ok = rz_num_math_value(&num, src, &nv, NULL) && nv.err == RZ_NUM_ERR_OK && !num.nc.errors;
	if (ok) {
		*out = rz_num_value_to_ut64(&nv);
	}
	rz_num_value_fini(&nv);
	return ok;
}

static void emit_load_val(RzEgg *egg, const char *reg, const char *src) {
	if (RZ_STR_ISEMPTY(src)) {
		return;
	}
	if (is_mem_operand(src)) {
		emit_load_mem(egg, reg, src);
	} else if (is_reg_operand(src)) {
		if (RZ_STR_NE(reg, src)) {
			rz_egg_printf(egg, "  mov %s, %s\n", reg, src);
		}
	} else {
		if (*src == '$') {
			src++;
		}
		ut64 val = 0;
		if (parse_arm64_imm64(src, &val)) {
			emit_load_imm64(egg, reg, val);
		} else {
			rz_egg_printf(egg, "  mov %s, %s\n", reg, src);
		}
	}
}

static void emit_begin(RzEgg *egg) {
	rz_egg_printf(egg, "  mov " RZ_BP ", " RZ_SP "\n");
}

static void emit_init(RzEgg *egg, void **context) {
	*context = RZ_NEW0(EmitArm64Ctx);
}

static void emit_fini(RzEgg *egg, void *context) {
	free(context);
}

static char *emit_syscall(RzEgg *egg, int num) {
	int svc = 0;
	const char *sc_reg = "x8";
	switch (egg->os) {
	case RZ_EGG_OS_DARWIN:
	case RZ_EGG_OS_OSX:
	case RZ_EGG_OS_IOS:
	case RZ_EGG_OS_MACOS:
		sc_reg = "x16";
		svc = 0x80;
		break;
	case RZ_EGG_OS_WATCHOS:
		sc_reg = "x16";
		svc = 0x8000;
		break;
	case RZ_EGG_OS_LINUX:
	default:
		sc_reg = "x8";
		svc = 0;
		break;
	}
	return rz_str_newf(": mov %s, `.arg`\n: svc 0x%x\n", sc_reg, svc);
}

static void emit_sp_adj(RzEgg *egg, const char *src_reg, int delta) {
	if (delta == 0) {
		if (RZ_STR_NE(src_reg, RZ_SP)) {
			rz_egg_printf(egg, "  mov " RZ_SP ", %s\n", src_reg);
		}
	} else if (delta < 0 && delta >= -4095 && RZ_STR_EQ(src_reg, RZ_SP)) {
		rz_egg_printf(egg, "  sub " RZ_SP ", " RZ_SP ", %d\n", -delta);
	} else if (delta > 0 && delta <= 4095) {
		rz_egg_printf(egg,
			"  add " RZ_TMP2 ", %s, %d\n"
			"  mov " RZ_SP ", " RZ_TMP2 "\n",
			src_reg, delta);
	} else {
		rz_egg_printf(egg, "  mov " RZ_TMP2 ", %s\n", src_reg);
		if (delta > 0) {
			emit_load_imm64(egg, RZ_TMP1, (ut64)delta);
			rz_egg_printf(egg, "  add " RZ_TMP2 ", " RZ_TMP2 ", " RZ_TMP1 "\n");
		} else {
			emit_load_imm64(egg, RZ_TMP1, (ut64)(-(st64)delta));
			rz_egg_printf(egg, "  sub " RZ_TMP2 ", " RZ_TMP2 ", " RZ_TMP1 "\n");
		}
		rz_egg_printf(egg, "  mov " RZ_SP ", " RZ_TMP2 "\n");
	}
}

static void emit_frame(RzEgg *egg, int sz) {
	if (sz < 1) {
		return;
	}
	EmitArm64Ctx *ctx = egg->emit_context;
	int aligned = (sz + 15) & ~15;
	if (ctx) {
		ctx->frame_size = aligned;
	}
	rz_egg_printf(egg,
		"  sub " RZ_SP ", " RZ_SP ", 16\n"
		"  str " RZ_BP ", [" RZ_SP "]\n"
		"  str x30, [" RZ_SP ", 8]\n");
	emit_sp_adj(egg, RZ_SP, -aligned);
	rz_egg_printf(egg, "  mov " RZ_BP ", " RZ_SP "\n");
}

static void emit_frame_end(RzEgg *egg, int sz, int ctx) {
	EmitArm64Ctx *ectx = egg->emit_context;
	bool had_frame = ectx ? ectx->frame_size > 0 : sz > 0;
	int aligned = (ectx && ectx->frame_size > 0)
		? ectx->frame_size
		: (sz > 0 ? ((sz + 15) & ~15) : 0);
	if (ectx) {
		ectx->frame_size = 0;
	}
	if (had_frame) {
		emit_sp_adj(egg, RZ_BP, aligned);
		rz_egg_printf(egg,
			"  ldr " RZ_BP ", [" RZ_SP "]\n"
			"  ldr x30, [" RZ_SP ", 8]\n"
			"  add " RZ_TMP2 ", " RZ_SP ", 16\n"
			"  mov " RZ_SP ", " RZ_TMP2 "\n");
	}
	if (ctx > 0) {
		rz_egg_printf(egg, "  ret\n");
	}
}

static void emit_comment(RzEgg *egg, const char *fmt, ...) {
	va_list ap;
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	va_start(ap, fmt);
	if (rz_strbuf_vappendf(&sb, fmt, ap)) {
		rz_egg_printf(egg, "# %s\n", rz_strbuf_get(&sb));
	}
	va_end(ap);
	rz_strbuf_fini(&sb);
}

static void emit_equ(RzEgg *egg, const char *key, const char *value) {
	rz_egg_printf(egg, ".equ %s %s\n", key, value);
}

static void emit_syscall_args(RzEgg *egg, int nargs) {
	EmitArm64Ctx *ctx = egg->emit_context;
	for (int j = 0; j < nargs && j < 6; j++) {
		rz_egg_printf(egg, "  ldr %s, [" RZ_SP ", %d]\n", regs[j], j * 16);
	}
	if (ctx) {
		ctx->lastarg = 0;
	}
}

static void emit_set_string(RzEgg *egg, const char *dstvar, const char *str, int j) {
	size_t len = strlen(str);
	size_t padded = ((len + 8) / 8) * 8;
	ut8 *buf = calloc(1, padded);
	if (!buf) {
		return;
	}
	memcpy(buf, str, len);

	char tmp[64];
	char base[16];
	int base_off = 0;
	rz_str_ncpy(base, RZ_BP, sizeof(base));
	for (size_t off = 0; off < padded; off += 8) {
		ut64 chunk = rz_read_ble64(buf + off, egg->endian);
		char *slot = rz_egg_lang_mkvar(egg, tmp, dstvar, (int)(off + RZ_SZ));
		if (slot) {
			if (off == 0) {
				parse_mem_base_off(slot, base, sizeof(base), &base_off);
			}
			emit_load_imm64(egg, RZ_TMP0, chunk);
			emit_store_mem(egg, RZ_TMP0, slot);
			free(slot);
		}
	}
	char *var_slot = rz_egg_lang_mkvar(egg, tmp, dstvar, 0);
	if (var_slot) {
		emit_addr_mem(egg, RZ_TMP0, base, base_off);
		emit_store_mem(egg, RZ_TMP0, var_slot);
		free(var_slot);
	}
	free(buf);
}

static void emit_jmp(RzEgg *egg, const char *str, int atr) {
	if (!str) {
		return;
	}
	if (atr) {
		emit_load_val(egg, RZ_TMP0, str);
		rz_egg_printf(egg, "  br " RZ_TMP0 "\n");
	} else {
		rz_egg_printf(egg, "  b %s\n", str);
	}
}

static void emit_call(RzEgg *egg, const char *str, int atr) {
	EmitArm64Ctx *ctx = egg->emit_context;
	int nargs = ctx ? ctx->lastarg : 0;
	for (int i = 0; i < nargs && (size_t)i < RZ_NGP; i++) {
		rz_egg_printf(egg, "  ldr %s, [" RZ_SP ", %d]\n", regs[i], i * 16);
	}
	if (ctx) {
		ctx->lastarg = 0;
	}
	if (atr) {
		emit_load_val(egg, RZ_TMP0, str);
		rz_egg_printf(egg, "  blr " RZ_TMP0 "\n");
	} else {
		rz_egg_printf(egg, "  bl %s\n", str);
	}
}

static void emit_arg(RzEgg *egg, int xs, int num, const char *str) {
	EmitArm64Ctx *ctx = egg->emit_context;
	if (!str) {
		return;
	}
	if (*str == '$') {
		str++;
	}
	switch (xs) {
	case 0:
		emit_load_val(egg, RZ_TMP0, str);
		break;
	case '*':
		emit_load_val(egg, RZ_TMP0, str);
		rz_egg_printf(egg, "  ldr " RZ_TMP0 ", [" RZ_TMP0 "]\n");
		break;
	case '&': {
		char base[16];
		int off = 0;
		parse_mem_base_off(str, base, sizeof(base), &off);
		emit_addr_mem(egg, RZ_TMP0, base, off);
		break;
	}
	default:
		return;
	}
	if (ctx) {
		ctx->lastarg = num;
	}
	rz_egg_printf(egg,
		"  sub " RZ_SP ", " RZ_SP ", 16\n"
		"  str " RZ_TMP0 ", [" RZ_SP "]\n");
}

static void emit_get_result(RzEgg *egg, const char *ocn) {
	if (is_mem_operand(ocn)) {
		emit_store_mem(egg, "x0", ocn);
	} else if (RZ_STR_NE(ocn, "x0")) {
		rz_egg_printf(egg, "  mov %s, x0\n", ocn);
	}
}

static void emit_restore_stack(RzEgg *egg, int size) {
	EmitArm64Ctx *ctx = egg->emit_context;
	if (ctx) {
		ctx->lastarg = 0;
	}
	if (size <= 0) {
		return;
	}
	// Each pushed arg occupies 16 bytes (2 * RZ_SZ) to keep SP 16-byte aligned.
	emit_sp_adj(egg, RZ_SP, size * 2);
}

static void emit_get_while_end(RzEgg *egg, char *str, const char *ctxpush, const char *label) {
	if (!ctxpush || !label) {
		str[0] = '\0';
		return;
	}
	if (is_mem_operand(ctxpush)) {
		char base[16];
		int off = 0;
		parse_mem_base_off(ctxpush, base, sizeof(base), &off);
		if (is_direct_ldst_offset(off)) {
			snprintf(str, 256, "  ldr " RZ_TMP0 ", %s\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
				ctxpush, label);
		} else if (off > 0 && off <= 4095) {
			snprintf(str, 256, "  add " RZ_TMP2 ", %s, %d\n  ldr " RZ_TMP0 ", [" RZ_TMP2 "]\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
				base, off, label);
		} else if (off < 0 && off >= -4095) {
			snprintf(str, 256, "  sub " RZ_TMP2 ", %s, %d\n  ldr " RZ_TMP0 ", [" RZ_TMP2 "]\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
				base, -off, label);
		} else {
			ut64 uoff = (ut64)(st64)off;
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			rz_strbuf_appendf(&sb, "  mov " RZ_TMP2 ", 0x%x\n", (unsigned int)(uoff & 0xffff));
			for (int shift = 16; shift < 64; shift += 16) {
				ut16 part = (ut16)((uoff >> shift) & 0xffff);
				if (part != 0) {
					rz_strbuf_appendf(&sb, "  movk " RZ_TMP2 ", 0x%x, lsl %d\n", (unsigned int)part, shift);
				}
			}
			if (RZ_STR_EQ(base, RZ_SP)) {
				rz_strbuf_append(&sb, "  mov " RZ_TMP3 ", " RZ_SP "\n  add " RZ_TMP2 ", " RZ_TMP3 ", " RZ_TMP2 "\n");
			} else {
				rz_strbuf_appendf(&sb, "  add " RZ_TMP2 ", %s, " RZ_TMP2 "\n", base);
			}
			rz_strbuf_appendf(&sb, "  ldr " RZ_TMP0 ", [" RZ_TMP2 "]\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
				label);
			rz_str_ncpy(str, rz_strbuf_get(&sb), 256);
			rz_strbuf_fini(&sb);
		}
	} else if (is_reg_operand(ctxpush)) {
		snprintf(str, 256, "  mov " RZ_TMP0 ", %s\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
			ctxpush, label);
	} else {
		const char *imm_str = (*ctxpush == '$') ? ctxpush + 1 : ctxpush;
		ut64 val = 0;
		if (parse_arm64_imm64(imm_str, &val)) {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			rz_strbuf_appendf(&sb, "  mov " RZ_TMP0 ", 0x%x\n", (unsigned int)(val & 0xffff));
			for (int shift = 16; shift < 64; shift += 16) {
				ut16 part = (ut16)((val >> shift) & 0xffff);
				if (part != 0) {
					rz_strbuf_appendf(&sb, "  movk " RZ_TMP0 ", 0x%x, lsl %d\n", (unsigned int)part, shift);
				}
			}
			rz_strbuf_appendf(&sb, "  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n", label);
			rz_str_ncpy(str, rz_strbuf_get(&sb), 256);
			rz_strbuf_fini(&sb);
		} else {
			snprintf(str, 256, "  mov " RZ_TMP0 ", %s\n  sub " RZ_SP ", " RZ_SP ", 16\n  str " RZ_TMP0 ", [" RZ_SP "]\n  b %s\n",
				imm_str, label);
		}
	}
}

static void emit_while_end(RzEgg *egg, const char *labelback) {
	EmitArm64Ctx *ctx = egg->emit_context;
	if (ctx) {
		ctx->lastarg = 0;
	}
	rz_egg_printf(egg,
		"  ldr " RZ_TMP0 ", [" RZ_SP "]\n"
		"  add " RZ_TMP2 ", " RZ_SP ", 16\n"
		"  mov " RZ_SP ", " RZ_TMP2 "\n"
		"  mov " RZ_TMP1 ", 0\n"
		"  cmp " RZ_TMP0 ", " RZ_TMP1 "\n"
		"  b.ne %s\n",
		labelback);
}

static void emit_get_var(RzEgg *egg, int type, char *out, int idx) {
	EmitArm64Ctx *ctx = egg->emit_context;
	int frame_size = ctx ? ctx->frame_size : 0;
	switch (type) {
	case 0: { /* local variable (.varN) or fixed stack slot (.fixN) */
		int off = idx;
		if (off < 0 && frame_size > 0) {
			off = frame_size + off;
		}
		snprintf(out, 32, "[" RZ_BP ", %d]", off);
		break;
	}
	case 1: /* register / naked argument */
		snprintf(out, 32, "%s", arm64_reg_at(idx));
		break;
	case 2: { /* frame argument (.argN) above saved x29/x30 */
		int arg_off = idx - egg->lang.stackfixed - RZ_SZ - 4;
		if (arg_off < 0) {
			arg_off = 0;
		}
		int off = frame_size + 16 + arg_off * 2;
		snprintf(out, 32, "[" RZ_BP ", %d]", off);
		break;
	}
	}
}

static void emit_get_ar(RzEgg *egg, char *out, int idx) {
	snprintf(out, 32, "%s", arm64_reg_at(idx));
}

static void emit_trap(RzEgg *egg) {
	rz_egg_printf(egg, "  brk 0\n");
}

static void emit_load_ptr(RzEgg *egg, const char *dst) {
	char base[16];
	int off = 0;
	parse_mem_base_off(dst, base, sizeof(base), &off);
	emit_addr_mem(egg, "x0", base, off);
}

static void emit_branch(RzEgg *egg, char *b, char *g, char *e, char *n, int sz, const char *dst) {
	char str[64];
	const char *arg = NULL;
	const char *op = "b.eq";
	if (b) {
		*b = '\0';
		op = e ? "b.gt" : "b.ge";
		arg = b + 1;
	} else if (g) {
		*g = '\0';
		op = e ? "b.lt" : "b.le";
		arg = g + 1;
	}
	if (!arg) {
		if (e) {
			arg = e + 1;
			op = n ? "b.eq" : "b.ne";
		} else {
			arg = "0";
			op = n ? "b.ne" : "b.eq";
		}
	}
	if (*arg == '=') {
		arg++;
	}
	char *p = rz_egg_lang_mkvar(egg, str, arg, 0);
	EmitArm64Ctx *ectx = egg->emit_context;
	if (ectx) {
		ectx->lastarg = 0;
	}
	rz_egg_printf(egg,
		"  ldr " RZ_TMP0 ", [" RZ_SP "]\n"
		"  add " RZ_TMP2 ", " RZ_SP ", 16\n"
		"  mov " RZ_SP ", " RZ_TMP2 "\n");
	emit_load_val(egg, RZ_TMP1, p);
	free(p);
	rz_egg_printf(egg,
		"  cmp " RZ_TMP0 ", " RZ_TMP1 "\n"
		"  %s %s\n",
		op, dst);
}

static void emit_load(RzEgg *egg, const char *dst, int sz) {
	emit_load_val(egg, "x0", dst);
	if (sz == 'b') {
		rz_egg_printf(egg, "  ldrb w0, [x0]\n");
	} else {
		rz_egg_printf(egg, "  ldr x0, [x0]\n");
	}
}

static void emit_mathop(RzEgg *egg, int ch, int vs, int type, const char *eq, const char *p) {
	const char *op = NULL;
	switch (ch) {
	case '=': op = NULL; break;
	case '^': op = "eor"; break;
	case '&': op = "and"; break;
	case '|': op = "orr"; break;
	case '-': op = "sub"; break;
	case '+': op = "add"; break;
	default:
		RZ_LOG_ERROR("egg: arm64 emitter does not support operator '%c'\n", ch);
		return;
	}
	if (!eq) {
		eq = "x0";
	}
	if (!p) {
		p = "x0";
	}

	emit_load_val(egg, RZ_TMP0, eq);
	if (!op) {
		if (is_mem_operand(p)) {
			emit_store_mem(egg, RZ_TMP0, p);
		} else {
			rz_egg_printf(egg, "  mov %s, " RZ_TMP0 "\n", p);
		}
	} else if (is_mem_operand(p)) {
		emit_load_mem(egg, RZ_TMP1, p);
		rz_egg_printf(egg, "  %s " RZ_TMP1 ", " RZ_TMP1 ", " RZ_TMP0 "\n", op);
		emit_store_mem(egg, RZ_TMP1, p);
	} else {
		rz_egg_printf(egg, "  %s %s, %s, " RZ_TMP0 "\n", op, p, p);
	}
}

static const char *emit_regs(RzEgg *egg, int idx) {
	return arm64_reg_at(idx);
}

RzEggEmit EMIT_NAME = {
	.arch = RZ_ARCH,
	.size = RZ_SZ,
	.retvar = "x0",
	.jmp = emit_jmp,
	.call = emit_call,
	.init = emit_init,
	.begin = emit_begin,
	.fini = emit_fini,
	.equ = emit_equ,
	.regs = emit_regs,
	.trap = emit_trap,
	.frame = emit_frame,
	.frame_end = emit_frame_end,
	.comment = emit_comment,
	.push_arg = emit_arg,
	.restore_stack = emit_restore_stack,
	.get_result = emit_get_result,
	.syscall_args = emit_syscall_args,
	.set_string = emit_set_string,
	.get_var = emit_get_var,
	.get_ar = emit_get_ar,
	.while_end = emit_while_end,
	.get_while_end = emit_get_while_end,
	.branch = emit_branch,
	.load = emit_load,
	.load_ptr = emit_load_ptr,
	.mathop = emit_mathop,
	.syscall = emit_syscall,
};
