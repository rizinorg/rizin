// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2014 montekki <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef ANALYSIS_C55X_H
#define ANALYSIS_C55X_H

#include <rz_analysis.h>
#include <tms320/c55_ir.h>

/// The TMS320C55x arch descriptor: drives the shared c55_ir engine/consumers.
extern const C55ArchDesc c55x_arch_desc;

int tms320_c55x_op_byte(RZ_NULLABLE RzAnalysis *analysis, RZ_NULLABLE RzAnalysisOp *op, ut64 addr,
	RZ_NULLABLE const ut8 *buf, int len, RzAnalysisOpMask mask, RZ_NULLABLE HtUP *repeats);

#endif /* ANALYSIS_C55X_H */
