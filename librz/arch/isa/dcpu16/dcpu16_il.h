// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_DCPU16_IL_H
#define RZ_DCPU16_IL_H

#include <rz_analysis.h>
#include "dcpu16.h"

RZ_IPI RZ_OWN RzILOpEffect *dcpu16_lift(RZ_NONNULL const Dcpu16Instruction *insn,
	RZ_NONNULL const RzAnalysisOp *op);

#endif
