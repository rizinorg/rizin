// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_asm.h>
#include "asm_private.h"

/**
 * \brief Assembles one instruction with nasm.
 *
 * \param a     The RzAsm in use
 * \param op    The output op (op->buf and op->size are set on success)
 * \param buf   The instruction
 * \param error Set to the failure reason, when not NULL
 * \return The assemble status.
 */
static RzAsmAssembleStatus assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NULLABLE RZ_OUT char **error) {
	char *ipath, *opath;
	if (a->syntax != RZ_ASM_SYNTAX_INTEL) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_UNSUPPORTED, "x86.nasm: the assembler does not support non-intel syntax");
	}

	int ifd = rz_file_mkstemp("rz_nasm", &ipath);
	if (ifd == -1) {
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "x86.nasm: cannot create a temporary file");
	}

	int ofd = rz_file_mkstemp("rz_nasm", &opath);
	if (ofd == -1) {
		close(ifd);
		unlink(ipath);
		free(ipath);
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "x86.nasm: cannot create a temporary file");
	}

	char *asm_buf = rz_str_newf("[BITS %i]\nORG 0x%" PFMT64x "\n%s\n", a->bits, a->pc, buf);
	if (asm_buf) {
		rz_xwrite(ifd, asm_buf, strlen(asm_buf));
		free(asm_buf);
	}

	close(ifd);

	RzAsmAssembleStatus status = RZ_ASM_ASSEMBLE_OK;
	if (!rz_sys_cmdf("nasm %s -o %s", ipath, opath)) {
		ut8 obuf[512]; // TODO: remove limits
		ssize_t size = read(ofd, obuf, sizeof(obuf));
		if (size > 0) {
			rz_strbuf_setbin(&op->buf, obuf, size);
			op->size = (int)size;
		} else {
			status = RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION;
		}
	} else {
		status = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_EXTERNAL_FAILURE, "x86.nasm: failed to run command 'nasm %s -o %s'", ipath, opath);
	}

	close(ofd);
	unlink(ipath);
	unlink(opath);
	free(ipath);
	free(opath);

	return status;
}

RzAsmPlugin rz_asm_plugin_x86_nasm = {
	.name = "x86.nasm",
	.desc = "X86 nasm assembler",
	.license = "LGPL3",
	.arch = "x86",
	// NOTE: 64bits is not supported on OSX's nasm :(
	.bits = 16 | 32 | 64,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.assemble = &assemble
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ASM,
	.data = &rz_asm_plugin_x86_nasm,
	.version = RZ_VERSION
};
#endif
