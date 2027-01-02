// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "xap2/xap2.h"

static int xap2_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	Xap2Insn insn;
	if (len < XAP2_WORD_SIZE || !xap2_decode(&insn, buf, len, a->pc)) {
		rz_asm_op_set_asm(op, "invalid");
		op->size = len > 0 ? len : 1;
		return -1;
	}
	xap2_insn_to_string(&insn, &op->buf_asm);
	op->size = insn.size;
	return op->size;
}

/**
 * \brief Assembles one XAP2 instruction; branch targets are byte addresses.
 *
 * \param a     The RzAsm in use
 * \param op    The output op (op->buf and op->size are set on success)
 * \param buf   The instruction
 * \param error Set to the failure reason, when not NULL
 * \return The assemble status.
 */
static RzAsmAssembleStatus xap2_assemble_op(RZ_NONNULL const RzAsm *a, RZ_NONNULL RZ_OUT RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
	ut8 bytes[XAP2_INSN_MAX_SIZE] = { 0 };
	size_t size = 0;
	RzAsmAssembleStatus status = xap2_assemble(buf, a->pc, bytes, &size, error);
	if (status != RZ_ASM_ASSEMBLE_OK) {
		return status;
	}
	rz_asm_op_set_buf(op, bytes, (int)size);
	op->size = (int)size;
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_xap2 = {
	.name = "xap2",
	.arch = "xap2",
	.license = "LGPL3",
	.bits = 16,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.cpus = "large,small", // memory model of the compiled code, see xap2_il.h
	.desc = "XAP2 disassembler",
	.disassemble = &xap2_disassemble,
	.assemble = &xap2_assemble_op,
};
