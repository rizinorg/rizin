// SPDX-FileCopyrightText: 2020 eagleoflqj <liumeo@pku.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include "asm_private.h"
#include "../binutils_as.h"

#define ASSEMBLER "RZ_PPC_AS"

/**
 * \brief Assembles one instruction with GNU as.
 *
 * \param a     The RzAsm in use
 * \param op    The output op (op->buf and op->size are set on success)
 * \param buf   The instruction
 * \param error Set to the failure reason, when not NULL
 * \return The assemble status.
 */
static RzAsmAssembleStatus assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
#if __powerpc__
	char *as = "as";
#else
	char *as = "";
#endif
	char cmd_opt[4096];
	snprintf(cmd_opt, sizeof(cmd_opt), "-mregnames -a%d %s",
		a->bits, a->big_endian ? "-be" : "-le");
	return binutils_assemble(a, op, buf,
		as, ASSEMBLER, "", cmd_opt, error);
}

RzAsmPlugin rz_asm_plugin_ppc_as = {
	.name = "ppc.as",
	.desc = "as PPC Assembler (use " ASSEMBLER " environment)",
	.arch = "ppc",
	.author = "eagleoflqj",
	.license = "LGPL3",
	.bits = 32 | 64,
	.endian = RZ_SYS_ENDIAN_LITTLE | RZ_SYS_ENDIAN_BIG,
	.assemble = &assemble,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ASM,
	.data = &rz_asm_plugin_ppc_as,
	.version = RZ_VERSION
};
#endif
