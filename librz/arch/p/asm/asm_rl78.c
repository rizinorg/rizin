// SPDX-FileCopyrightText: 2023 Bastian Engel <bastian.engel00@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"

#include "rl78/rl78.h"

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
	return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_UNSUPPORTED, "rl78: the assembler is not implemented");
}

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	RL78Instr instr = { 0 };
	size_t bytes_read = 0;
	if (!rl78_dis(&instr, &bytes_read, buf, len)) {
		rz_strbuf_set(&op->buf_asm, "(invalid)");
		return bytes_read;
	}

	RzStrBuf *instr_strbuf = rz_strbuf_new("");
	if (rl78_instr_to_string(instr_strbuf, &instr)) {
		rz_strbuf_copy(&op->buf_asm, instr_strbuf);
	} else {
		rz_strbuf_set(&op->buf_asm, "(invalid)");
	}

	rz_strbuf_free(instr_strbuf);

	op->size = bytes_read;
	return bytes_read;
}

RzAsmPlugin rz_asm_plugin_rl78 = {
	.name = "rl78",
	.arch = "rl78",
	.desc = "Renesas RL78 disassembler",
	.author = "Bastian Engel",
	.license = "LGPL3",
	.bits = 32,
	.endian = RZ_SYS_ENDIAN_LITTLE | RZ_SYS_ENDIAN_BIG,
	.assemble = &assemble,
	.disassemble = &disassemble
};
