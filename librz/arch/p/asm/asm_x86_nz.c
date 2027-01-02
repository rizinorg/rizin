// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "asm_private.h"
#include <rz_lib.h>
#include "x86/x86_assembler.h"

/**
 * \brief Assembles one instruction.
 *
 * \param a     The RzAsm in use
 * \param ao    The output op (ao->buf and ao->size are set on success)
 * \param str   The instruction
 * \param error Set to the failure reason, when not NULL
 * \return The assemble status.
 */
static RzAsmAssembleStatus assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *ao, RZ_NONNULL const char *str, RZ_NULLABLE RZ_OUT char **error) {
	ut8 buf[X86_MAX_INSN_SIZE];
	size_t size = 0;
	if (!x86_assemble(str, a->pc, a->bits, buf, &size)) {
		return RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION;
	}
	rz_strbuf_setbin(&ao->buf, buf, size);
	ao->size = (int)size;
	return RZ_ASM_ASSEMBLE_OK;
}

RzAsmPlugin rz_asm_plugin_x86_nz = {
	.name = "x86.nz",
	.desc = "x86 handmade assembler",
	.license = "LGPL3",
	.arch = "x86",
	.bits = 16 | 32 | 64,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.assemble = &assemble
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ASM,
	.data = &rz_asm_plugin_x86_nz,
	.version = RZ_VERSION
};
#endif
