// SPDX-FileCopyrightText: 2010-2011 eloi <limited-entropy.com>
// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_util.h>
#include <rz_asm.h>
#include "asm_private.h"
#include "sh/disassembler.h"
#include "sh/assembler.h"

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	SHCpu cpu = sh_cpu_by_name(a->cpu);
	SHOp *dis_op = sh_disassembler(rz_read_ble16(buf, a->big_endian), cpu);
	op->size = 2;
	if (!dis_op) {
		rz_strbuf_set(&op->buf_asm, "invalid");
	} else {
		char *disasm = sh_op_to_str(dis_op, a->pc);
		rz_strbuf_set(&op->buf_asm, disasm);
		free(disasm);
	}
	RZ_FREE(dis_op);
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
	ut16 opcode = 0;
	RzAsmAssembleStatus status = sh_assembler(buf, a->pc, sh_cpu_by_name(a->cpu), &opcode, error);
	if (status != RZ_ASM_ASSEMBLE_OK) {
		return status;
	}

	ut8 buffer[2];
	rz_write_ble16(buffer, opcode, a->big_endian);
	rz_strbuf_setbin(&op->buf, buffer, 2);
	op->size = 2;
	return RZ_ASM_ASSEMBLE_OK;
}

static bool sh_sw_breakpoint(const RzAsm *a, ut64 addr, const RzAsmOp *original, RzAsmOp *breakpoint) {
	// 	{ 32, 2, 1, "\xc3\x20" }, // Big endian
	// 	{ 32, 2, 0, "\x20\xc3" }, // Little endian
	rz_asm_op_set_buf(breakpoint, a->big_endian ? (const ut8 *)"\xc3\x20" : (const ut8 *)"\x20\xc3", 2);
	return true;
}

RzAsmPlugin rz_asm_plugin_sh = {
	.name = "sh",
	.arch = "sh",
	.author = "DMaroo",
	.license = "LGPL3",
	.bits = 32,
	.endian = RZ_SYS_ENDIAN_LITTLE | RZ_SYS_ENDIAN_BIG,
	.cpus = "sh4,sh3",
	.desc = "Hitachi/Renesas SuperH-4/SuperH-3 disassembler",
	.disassemble = &disassemble,
	.assemble = &assemble,
	.sw_breakpoint = sh_sw_breakpoint,
};
