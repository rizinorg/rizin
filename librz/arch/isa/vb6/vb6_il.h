// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_VB6_IL_H
#define RZ_VB6_IL_H

#include <rz_analysis.h>
#include "vb6.h"

RZ_IPI RZ_OWN RzAnalysisILConfig *vb6_il_config(RZ_BORROW RZ_NONNULL RzAnalysis *analysis);
RZ_IPI RZ_OWN RzILOpEffect *vb6_il_lift(RZ_NONNULL const Vb6Instruction *insn, ut64 addr);

#endif
