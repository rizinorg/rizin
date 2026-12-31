// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "asm_private.h"
#include "vb6/vb6.h"

static int vb6_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	Vb6Instruction insn;
	if (vb6_decode(&insn, a->binb.bin, a->pc, buf, len) < 0) {
		op->size = 0;
		return -1;
	}
	vb6_format(&insn, &op->buf_asm);
	return op->size = insn.size;
}

static RzAsmAssembleStatus vb6_asm_assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RZ_OUT RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
	RzStrBuf encoded;
	rz_strbuf_init(&encoded);
	RzAsmAssembleStatus st = vb6_assemble(a->binb.bin, a->pc, buf, &encoded, error);
	if (st != RZ_ASM_ASSEMBLE_OK) {
		rz_strbuf_fini(&encoded);
		return st;
	}
	size_t len = 0;
	const ut8 *bytes = rz_strbuf_getbin(&encoded, &len);
	if (!len || len > INT_MAX || !bytes) {
		rz_strbuf_fini(&encoded);
		return RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
	}
	rz_asm_op_set_buf(op, bytes, (int)len);
	op->size = (int)len;
	rz_strbuf_fini(&encoded);
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_vb6 = {
	.name = "vb6",
	.arch = "vb6",
	.desc = "Visual Basic 6 P-code disassembler",
	.author = "xvilka",
	.license = "LGPL3",
	.bits = 32,
	.disassemble = vb6_disassemble,
	.assemble = vb6_asm_assemble,
};
