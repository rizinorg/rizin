// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include "asm_private.h"
#include "cil/cil_dis.h"

#define CIL_TOKEN_TABLE_SHIFT 24
#define CIL_TOKEN_RID_MASK    0x00FFFFFFu

static int cil_token_type_char(ut8 table) {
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
	case 0x70: // UserString (#US)
		return 's';
	default:
		return 0;
	}
}

static int disassemble(const RzAsm *a, RzAsmOp *op, const ut8 *buf, int len) {
	CILOp cilop = { { { 0 } } };
	if (cil_dis(&cilop, buf, len)) {
		return 0;
	}
	if (cilop.has_tok) {
		int type = cil_token_type_char((ut8)(cilop.tok >> CIL_TOKEN_TABLE_SHIFT));
		ut32 rid = cilop.tok & CIL_TOKEN_RID_MASK;
		if (type && rid > 0) {
			char *resolved = RZ_ASM_GET_NAME(a, type, (int)rid);
			if (RZ_STR_ISNOTEMPTY(resolved)) {
				const char *s = rz_strbuf_get(&cilop.strbuf);
				const char *sp = strrchr(s, ' ');
				if (sp) {
					rz_strbuf_slice(&cilop.strbuf, 0, (size_t)(sp - s));
					rz_strbuf_appendf(&cilop.strbuf, " %s", resolved);
				}
			}
			free(resolved);
		}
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
