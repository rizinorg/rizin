// SPDX-FileCopyrightText: 2014-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "asm_private.h"
#include <rz_lib.h>
#include "cs_helper.h"

CAPSTONE_DEFINE_PLUGIN_FUNCTIONS(sparc_asm);

/**
 * \brief Prints the negative displacements with their sign (fp+0x1ff8 => fp-8).
 * Capstone prints the simm13 field of the memory operands as an unsigned value.
 * \param op The operation which contains the text to fix.
 */
static void print_negative_displacement(RZ_NONNULL RZ_INOUT RzAsmOp *op) {
	const char *text = rz_asm_op_get_asm(op);
	const char *plus = text ? strstr(text, "+0x1") : NULL;
	if (!plus) {
		return;
	}
	char *end = NULL;
	ut64 value = strtoull(plus + 1, &end, 16);
	if (value < 0x1000 || value > 0x1fff) {
		return;
	}
	ut32 disp = 0x2000 - (ut32)value;
	// capstone limits the mnemonic to 32 bytes and the operands to 160 bytes.
	char fixed[256];
	rz_strf(fixed, disp > 9 ? "%.*s-0x%" PFMT32x "%s" : "%.*s-%" PFMT32u "%s", (int)(plus - text), text, disp, end);
	rz_asm_op_set_asm(op, fixed);
}

static int sparc_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	CapstoneContext *ctx = (CapstoneContext *)a->plugin_data;

	cs_insn *insn;
	int n = -1, ret = -1;
	int mode = 0;
	if (a->big_endian) {
		mode = CS_MODE_BIG_ENDIAN;
	}
	if (a->cpu && *a->cpu) {
		if (RZ_STR_EQ(a->cpu, "v9")) {
			mode |= CS_MODE_V9;
		}
		if (a->bits == 64) {
			mode |= CS_MODE_64;
		} else {
			mode |= CS_MODE_32;
		}
	}
	if (op) {
		memset(op, 0, sizeof(RzAsmOp));
		op->size = 4;
	}
	if (ctx->omode != mode) {
		cs_close(&ctx->handle);
		ctx->omode = -1;
	}
	if (!ctx->handle) {
		ret = cs_open(CS_ARCH_SPARC, mode, &ctx->handle);
		if (ret) {
			goto fin;
		}
		ctx->omode = mode;
		cs_option(ctx->handle, CS_OPT_DETAIL, CS_OPT_OFF);
	}
	if (!op) {
		return 0;
	}
	if (a->big_endian) {
		n = cs_disasm(ctx->handle, buf, len, a->pc, 1, &insn);
	}
	if (n < 1) {
		rz_asm_op_set_asm(op, "invalid");
		op->size = 4;
		ret = -1;
		goto fin;
	} else {
		ret = 4;
	}
	if (insn->size < 1) {
		goto fin;
	}
	op->size = insn->size;
	rz_asm_op_setf_asm(op, "%s%s%s",
		insn->mnemonic, insn->op_str[0] ? " " : "",
		insn->op_str);
	char *buf_asm = rz_asm_op_get_asm(op);
	if (buf_asm) {
		rz_str_replace_char(buf_asm, '%', 0);
		// TODO: remove the '$'<registername> in the string
	}
	print_negative_displacement(op);
	cs_free(insn, n);
fin:
	return ret;
}

static char **sparc_cpu_descriptions() {
	static char *cpu_desc[] = {
		"v9", "SPARC V9: 64-bit RISC architecture specification",
		NULL
	};
	return cpu_desc;
}

RzAsmPlugin rz_asm_plugin_sparc_cs = {
	.name = "sparc",
	.desc = "Sun SPARC Capstone-based disassembler",
	.license = "BSD",
	.arch = "sparc",
	.cpus = "v9,v8",
	.bits = 32 | 64,
	.endian = RZ_SYS_ENDIAN_BIG | RZ_SYS_ENDIAN_LITTLE,
	.init = sparc_asm_init,
	.fini = sparc_asm_fini,
	.disassemble = &sparc_disassemble,
	.mnemonics = sparc_asm_mnemonics,
	.get_cpu_desc = sparc_cpu_descriptions,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ASM,
	.data = &rz_asm_plugin_sparc_cs,
	.version = RZ_VERSION
};
#endif
