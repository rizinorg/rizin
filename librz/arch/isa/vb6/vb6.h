// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_VB6_H
#define RZ_VB6_H

#include <rz_analysis.h>

typedef struct {
	const char *name;
	ut32 type;
	char format[6];
} Vb6Opcode;

typedef struct {
	const Vb6Opcode *opcode;
	ut16 id;
	int size;
	ut64 args[4];
	const ut8 *list;
	ut16 count;
	ut64 base;
	ut32 extent;
	ut64 ptr;
	ut64 callee;
} Vb6Instruction;

RZ_IPI int vb6_decode(Vb6Instruction *insn, RZ_NULLABLE RzBin *bin, ut64 addr, const ut8 *buf, int len);
RZ_IPI ut64 vb6_branch_target(const Vb6Instruction *insn, char kind, ut16 offset);
RZ_IPI void vb6_format(const Vb6Instruction *insn, RzStrBuf *out);

#endif
