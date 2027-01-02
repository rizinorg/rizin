// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef CIL_IL_H
#define CIL_IL_H

#include <rz_analysis.h>
#include <cil/cil_dis.h>

RZ_IPI RZ_NULLABLE RZ_OWN RzILOpEffect *rz_cil_il_lift(RZ_NONNULL const CILOp *cilop, ut64 addr, RZ_NONNULL const ut8 *buf, int len);
RZ_IPI RZ_NULLABLE RZ_OWN RzAnalysisILConfig *rz_cil_il_config(RZ_NONNULL RzAnalysis *analysis);
RZ_IPI RZ_NULLABLE RZ_OWN char *rz_cil_get_reg_profile(RZ_NONNULL RzAnalysis *analysis);

#endif /* CIL_IL_H */
