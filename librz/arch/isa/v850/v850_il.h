// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RIZIN_V850_IL_H
#define RIZIN_V850_IL_H

#include <rz_analysis.h>
#include "v850_disas.h"

enum {
	C_BGT = 0xf,
	C_BGE = 0xe,
	C_BLT = 0x6,
	C_BLE = 0x7,

	C_BH = 0xb,
	C_BNL = 0x9,
	C_BL = 0x1,
	C_BNH = 0x3,

	C_BE = 0x2,
	C_BNE = 0xa,

	C_BV = 0x0,
	C_BNV = 0x8,
	C_BN = 0x4,
	C_BP = 0xc,
	C_BC = 0x1,
	C_BNC = 0x9,
	C_BZ = 0x2,
	C_BNZ = 0xa,
	C_BR = 0x5,
	C_NOP = 0xd,
};

typedef struct {
	RzAnalysis *a;
	V850_Inst *x;
} V850AnalysisContext;

RzAnalysisILConfig *v850_il_config(RzAnalysis *a);
RzAnalysisLiftedILOp v850_il_op(const V850AnalysisContext *ctx);

#endif // RIZIN_V850_IL_H
