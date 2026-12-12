// SPDX-FileCopyrightText: 2017-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017-2018 cgvwzq
// SPDX-License-Identifier: LGPL-3.0-only

// http://webassembly.org/docs/binary-encoding/#module-structure

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"

#include <wasm/wasm.h>

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	WasmOp wop = { { 0 } };
	int ret = wasm_dis(&wop, buf, len);
	rz_asm_op_set_asm(op, wop.txt);
	free(wop.txt);
	op->size = ret;
	return op->size;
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
	ut8 buffer[32] = { 0 };
	int len = wasm_asm(buf, buffer, sizeof(buffer));
	if (len < 1) {
		return RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION;
	}
	rz_strbuf_setbin(&op->buf, buffer, len);
	op->size = len;
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_wasm = {
	.name = "wasm",
	.author = "cgvwzq",
	.version = "0.1.0",
	.arch = "wasm",
	.license = "MIT",
	.bits = 32,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.desc = "WebAssembly disassembler",
	.disassemble = &disassemble,
	.assemble = &assemble
};
