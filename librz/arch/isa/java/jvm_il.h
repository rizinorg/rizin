// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_ARCH_JAVA_JVM_IL_H
#define RZ_ARCH_JAVA_JVM_IL_H

#include <rz_analysis.h>
#include "bytecode.h"

RZ_IPI RZ_NULLABLE RZ_OWN RzILOpEffect *rz_java_il_op(RZ_NONNULL const Bytecode *bc);
RZ_IPI RZ_NULLABLE RZ_OWN RzAnalysisILConfig *rz_java_il_config(RZ_NONNULL RzAnalysis *analysis);

#endif /* RZ_ARCH_JAVA_JVM_IL_H */
