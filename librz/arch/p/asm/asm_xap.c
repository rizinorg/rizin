// SPDX-FileCopyrightText: 2009-2014 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <rz_asm.h>
#include "asm_private.h"

static int arch_xap_disasm(RzStrBuf *asm_buf, const unsigned char *buf, ut64 addr) {
	xap_state_t s = { 0 };
	xap_directive_t d = { 0 };
	s.s_buf = buf;
	s.s_off = addr;
	d.d_asm = asm_buf;
	if (xap_read_instruction(&s, &d) > 0) {
		xap_decode(&s, &d);
	}

	return 0;
}
static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	if (!buf || len < 2) {
		op->size = -1;
		rz_asm_op_set_asm(op, "invalid");
		return -1;
	}
	arch_xap_disasm(&op->buf_asm, buf, a->pc);
	return (op->size = 2);
}

RzAsmPlugin rz_asm_plugin_xap = {
	.name = "xap",
	.arch = "xap",
	.license = "PD",
	.bits = 16,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.desc = "Cambridge Consultants XAP4 RISC (CSR) disassembler",
	.disassemble = &disassemble
};
