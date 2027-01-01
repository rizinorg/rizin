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

RzAsmPlugin rz_asm_plugin_vb6 = {
	.name = "vb6",
	.arch = "vb6",
	.desc = "Visual Basic 6 P-code disassembler",
	.author = "xvilka",
	.license = "LGPL3",
	.bits = 32,
	.disassemble = vb6_disassemble,
};
