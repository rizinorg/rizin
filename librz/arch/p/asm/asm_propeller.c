// SPDX-FileCopyrightText: 2014 fedor.sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"

#include <propeller/propeller_disas.h>

static int propeller_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	rz_return_val_if_fail(a && op && buf, -1);
	if (len < 4) {
		op->size = -1;
		rz_asm_op_set_asm(op, "invalid");
		return -1;
	}
	struct propeller_cmd cmd = { 0 };
	int ret = propeller_decode_command(buf, &cmd);
	if (ret < 0) {
		op->size = 4;
		rz_asm_op_set_asm(op, "invalid");
		return 4;
	}
	if (cmd.prefix[0] && cmd.operands[0]) {
		rz_asm_op_setf_asm(op, "%s %s %s", cmd.prefix, cmd.instr, cmd.operands);
	} else if (cmd.operands[0]) {
		rz_asm_op_setf_asm(op, "%s %s", cmd.instr, cmd.operands);
	} else {
		rz_asm_op_set_asm(op, cmd.instr);
	}
	op->size = 4;
	return ret;
}

RzAsmPlugin rz_asm_plugin_propeller = {
	.name = "propeller",
	.license = "LGPL3",
	.desc = "Parallax Propeller disassembler",
	.arch = "propeller",
	.bits = 32,
	.endian = RZ_SYS_ENDIAN_BIG,
	.disassemble = &propeller_disassemble
};
