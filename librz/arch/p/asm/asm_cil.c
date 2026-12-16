// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "asm_private.h"
#include "cil/cil_dis.h"

/**
 * \brief Maps a metadata table to the type character of the RZ_ASM_GET_NAME callback
 *
 * \param table Table of a metadata token
 * \return The type character to pass to RZ_ASM_GET_NAME, or 0 when tokens of this table have no name
 */
static char cil_token_type(ut8 table) {
	switch (table) {
	case 0x01: // TypeRef
		return 't';
	case 0x02: // TypeDef
		return 'c';
	case 0x04: // Field
		return 'f';
	case 0x06: // MethodDef
		return 'd';
	case 0x0A: // MemberRef
		return 'm';
	case 0x1B: // TypeSpec
		return 'T';
	case 0x2B: // MethodSpec
		return 'M';
	case CIL_TOKEN_USER_STRING:
		return 's';
	default:
		return 0;
	}
}

/**
 * \brief Replaces the metadata token of an instruction with the name of what it refers to
 *
 * \param a The disassembler
 * \param cilop The instruction; its text is not changed when the token has no name
 */
static void cil_name_token(RZ_NONNULL const RzAsm *a, RZ_NONNULL RZ_INOUT CILOp *cilop) {
	char type = cil_token_type((ut8)(cilop->tok >> CIL_TOKEN_TABLE_SHIFT));
	ut32 rid = cilop->tok & CIL_TOKEN_RID_MASK;
	if (!type || !rid) {
		return;
	}
	char *name = RZ_ASM_GET_NAME(a, type, rid);
	if (RZ_STR_ISEMPTY(name)) {
		free(name);
		return;
	}
	// the token is the last word of the text
	const char *text = rz_strbuf_get(&cilop->strbuf);
	const char *space = strrchr(text, ' ');
	if (space) {
		rz_strbuf_slice(&cilop->strbuf, 0, (size_t)(space - text));
		rz_strbuf_appendf(&cilop->strbuf, " %s", name);
	}
	free(name);
}

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	CILOp cilop = { { { 0 } } };
	if (cil_dis(&cilop, buf, len)) {
		return 0;
	}
	if (cilop.has_tok) {
		cil_name_token(a, &cilop);
	}
	rz_strbuf_copy(&op->buf_asm, &cilop.strbuf);
	rz_strbuf_fini(&cilop.strbuf);
	return op->size = cilop.size;
}

RzAsmPlugin rz_asm_plugin_cil = {
	.name = "cil",
	.arch = "cil",
	.desc = ".NET CIL/MSIL (Common Intermediate Language) bytecode disassembler",
	.license = "LGPL3",
	.bits = 16 | 32 | 64,
	.disassemble = &disassemble,
};
