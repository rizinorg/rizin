// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"
#include <dcpu16/dcpu16.h>

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	Dcpu16Instruction insn = { 0 };
	int size = dcpu16_decode(&insn, buf, len);
	if (size < 0) {
		op->size = RZ_MIN(len, DCPU16_WORD_BYTES);
		rz_strbuf_set(&op->buf_asm, "invalid");
		return -1;
	}
	dcpu16_format(&op->buf_asm, &insn);
	op->size = size;
	return size;
}

/**
 * \brief Assembles one instruction.
 *
 * \param a     The RzAsm in use
 * \param op    The output op (op->buf and op->size are set on success)
 * \param buf   The instruction
 * \param error Set to the failure reason, when not NULL
 * \return The assemble status.
 */
static RzAsmAssembleStatus assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
	ut8 buffer[DCPU16_MAX_SIZE] = { 0 };
	int len = dcpu16_assemble(buffer, buf);
	if (len < 1) {
		return RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION;
	}
	rz_strbuf_setbin(&op->buf, buffer, len);
	op->size = len;
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_dcpu16 = {
	.name = "dcpu16",
	.arch = "dcpu16",
	.bits = 16,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.desc = "Mojang's DCPU-16 disassembler",
	.license = "PD",
	.disassemble = &disassemble,
	.assemble = &assemble
};
