// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file xap2_il.h
 * RzIL lifter of the Cambridge Consultants XAP2 (CSR BlueCore) instruction set.
 *
 * XAP2 is a Harvard machine. Code words have 24-bit addresses and are mapped at
 * byte address `word * 2`, like the disassembler shows them. Data words have
 * 16-bit addresses and are mapped at byte address `XAP2_IL_DATA_BASE + word * 2`,
 * so that data and code never overlap.
 */

#ifndef XAP2_IL_H
#define XAP2_IL_H

#include <rz_analysis.h>
#include "xap2.h"

#define XAP2_IL_ADDR_BITS 32 ///< size of the IL addresses and of PC
#define XAP2_IL_DATA_BASE 0x2000000 ///< byte address of data word 0, just after the 24-bit word code space

/**
 * \brief Memory model of the compiled code, chosen with asm.cpu.
 *
 * XAP2+ code reads and writes registers through data addresses at H'ffe0, and
 * the two models of CSR's compiler place them differently.
 */
typedef enum {
	XAP2_MODEL_LARGE = 0, ///< H'ffe0 AH, H'ffe1 AL, H'ffe2 XH, H'ffe3 X, H'ffe4 Y (CSR debug register map)
	XAP2_MODEL_SMALL, ///< H'ffe0 AH, H'ffe1 AL, H'ffe2 X, H'ffe3 Y (BlueLab 4.1 small applications)
} Xap2MemoryModel;

RZ_IPI Xap2MemoryModel xap2_memory_model_from_cpu(RZ_NULLABLE const char *cpu);
RZ_IPI Xap2Register xap2_window_register(st32 address, Xap2MemoryModel model);
RZ_IPI RZ_OWN RzILOpEffect *xap2_il_op(RZ_NONNULL const Xap2Insn *insn, ut64 addr, Xap2MemoryModel model);
RZ_IPI RZ_OWN RzAnalysisILConfig *xap2_il_config(RZ_NONNULL RzAnalysis *analysis);

#endif /* XAP2_IL_H */
