// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_VB6_H
#define RZ_VB6_H

#include <rz_analysis.h>
#include <rz_asm.h>

/// Lead bytes 0xfb to 0xff select the dispatch tables after the primary one.
#define VB6_LEAD_FIRST  0xfb
#define VB6_TABLE_COUNT 6
#define VB6_TABLE_SIZE  256
/// Fixed fields and the trailing list of the longest operand format.
#define VB6_MAX_FIELDS 5
/// `Resume Next` and `On Error Resume Next` instead of a label.
#define VB6_LABEL_RESUME_NEXT 0xffff
/// `Resume` and `On Error GoTo 0` instead of a label.
#define VB6_LABEL_RESUME 0xfffe

typedef struct {
	const char *name;
	ut32 type; ///< RzAnalysisOpType
	char format[VB6_MAX_FIELDS + 1];
} Vb6Opcode;

typedef struct {
	const Vb6Opcode *opcode;
	ut16 id; ///< Opcode byte, preceded by its lead byte outside the primary table
	int size;
	ut64 args[VB6_MAX_FIELDS];
	const ut8 *list; ///< Trailing list of a counted record, NULL if there is none
	ut16 list_offset; ///< Offset of the list in the instruction
	ut16 count; ///< Entries in the list
	ut64 base; ///< Address that labels are relative to
	ut32 extent; ///< Bytes that labels can address
	ut64 ptr; ///< Constant pool entry, UT64_MAX if unknown
	ut64 callee; ///< P-code procedure the constant pool entry calls, UT64_MAX if unknown
} Vb6Instruction;

RZ_IPI int vb6_decode(RZ_NONNULL RZ_OUT Vb6Instruction *insn, RZ_NULLABLE RzBin *bin, ut64 addr, RZ_NONNULL const ut8 *buf, int len);
RZ_IPI ut64 vb6_branch_target(RZ_NONNULL const Vb6Instruction *insn, char kind, ut16 offset);
RZ_IPI void vb6_format(RZ_NONNULL const Vb6Instruction *insn, RZ_NONNULL RZ_OUT RzStrBuf *out);
RZ_IPI RzAsmAssembleStatus vb6_assemble(RZ_NULLABLE RzBin *bin, ut64 addr, RZ_NONNULL const char *text, RZ_NONNULL RZ_OUT RzStrBuf *out, RZ_NULLABLE RZ_OUT char **error);

#endif
