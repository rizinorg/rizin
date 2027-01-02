// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_asm.h>

static int z80_gnu_disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	return op->size = z80Disass(op, buf, len);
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
static RzAsmAssembleStatus z80_gnu_assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
	ut8 buffer[32] = { 0 };
	int len = z80asm(buffer, sizeof(buffer), buf, a->pc);
	if (len < 1) {
		return RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION;
	}
	rz_strbuf_setbin(&op->buf, buffer, len);
	op->size = len;
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_z80_gnu = {
	.name = "z80",
	.desc = "Zilog Z80 disassembler",
	.license = "GPL3",
	.author = "condret",
	.arch = "z80",
	.bits = 8,
	.endian = RZ_SYS_ENDIAN_NONE,
	.disassemble = &z80_gnu_disassemble,
	.assemble = &z80_gnu_assemble,
};
