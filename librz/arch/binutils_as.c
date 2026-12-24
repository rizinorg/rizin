// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 eagleoflqj <liumeo@pku.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

#include "binutils_as.h"
#include "asm_private.h"

/**
 * \brief Assembles an instruction by running an external GNU as.
 *
 * \param a       The RzAsm in use
 * \param op      The output op
 * \param buf     The instruction
 * \param as      Default assembler program (can be empty)
 * \param env     Environment variable that overrides \p as
 * \param header  Text placed before the instruction
 * \param cmd_opt Options passed to the assembler
 * \param error   Set to the failure reason, when not NULL
 * \return The assemble status.
 */
RZ_IPI RzAsmAssembleStatus binutils_assemble(RZ_NONNULL const RzAsm *a, RZ_NONNULL RzAsmOp *op, RZ_NONNULL const char *buf, RZ_NONNULL const char *as, RZ_NONNULL const char *env, RZ_NONNULL const char *header, RZ_NONNULL const char *cmd_opt, RZ_NULLABLE RZ_OUT char **error) {
	rz_return_val_if_fail(a && op && buf && as && env && header && cmd_opt, RZ_ASM_ASSEMBLE_INTERNAL_ERROR);
	char *user_as = rz_sys_getenv(env);
	if (user_as) {
		as = user_as;
	}
	if (RZ_STR_ISEMPTY(as)) {
		free(user_as);
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_EXTERNAL_FAILURE,
			"please set '%s' env to define a '%s' assembler program", env, a->cur ? a->cur->arch : "");
	}

	char *ipath, *opath;
	int ifd = rz_file_mkstemp("rz_as", &ipath);
	if (ifd == -1) {
		free(user_as);
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "cannot create a temporary file");
	}
	int ofd = rz_file_mkstemp("rz_as", &opath);
	if (ofd == -1) {
		free(user_as);
		free(ipath);
		close(ifd);
		return rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INTERNAL_ERROR, "cannot create a temporary file");
	}

	RzAsmAssembleStatus res = RZ_ASM_ASSEMBLE_INTERNAL_ERROR;
	char *asm_buf = rz_str_newf("%s"
				    ".ascii \"   BEGINMARK\"\n" // 4 bit align
				    "%s\n"
				    ".ascii \"ENDMARK\"\n",
		header, buf);
	if (!asm_buf) {
		goto beach;
	}
	const size_t asm_buf_len = strlen(asm_buf);
	const bool success = write(ifd, asm_buf, asm_buf_len) == asm_buf_len;
	free(asm_buf);
	if (!success) {
		rz_asm_assemble_error(error, res, "cannot write the temporary file");
		goto beach;
	}

	char cmd[4096];
	snprintf(cmd, sizeof(cmd), "%s %s %s -o %s", as, cmd_opt, ipath, opath);
	if (rz_sys_system(cmd)) {
		res = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_EXTERNAL_FAILURE, "failed to run command: '%s'", cmd);
		goto beach;
	}
	close(ofd);
	ofd = rz_sys_open(opath, O_BINARY | O_RDONLY, 0644);
	if (ofd < 0) {
		rz_asm_assemble_error(error, res, "cannot open the output of '%s'", cmd);
		goto skip_ofd;
	}
	ut8 obuf[4096];
	int len = read(ofd, obuf, sizeof(obuf));
	const ut8 *begin = len > 0 ? rz_mem_mem(obuf, len, (const ut8 *)"BEGINMARK", 9) : NULL;
	const ut8 *end = len > 0 ? rz_mem_mem(obuf, len, (const ut8 *)"ENDMARK", 7) : NULL;
	if (!begin || !end) {
		res = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_EXTERNAL_FAILURE, "cannot find the water marks BEGINMARK or/and ENDMARK");
		goto beach;
	}
	len = (int)(size_t)(end - begin - 9);
	if (len < 1) {
		res = rz_asm_assemble_error(error, RZ_ASM_ASSEMBLE_INVALID_INSTRUCTION, "the assembler produced no bytes");
		goto beach;
	}
	rz_strbuf_setbin(&op->buf, begin + 9, len);
	op->size = len;
	res = RZ_ASM_ASSEMBLE_OK;

beach:
	close(ofd);
skip_ofd:
	close(ifd);

	unlink(ipath);
	unlink(opath);

	free(ipath);
	free(opath);
	free(user_as);

	return res;
}
