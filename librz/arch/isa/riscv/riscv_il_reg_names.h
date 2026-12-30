// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#ifndef RISCV_IL_REG_NAMES_H
#define RISCV_IL_REG_NAMES_H

#include <capstone/riscv.h>
#include <stdint.h>

#define RISCV_INTEGER_REG_COUNT 32
#define RISCV_FREG_COUNT        32
#define RISCV_FREG_NAMES_OFFSET RISCV_INTEGER_REG_COUNT

/**
 * NULL-terminated list of the ABI names of every register bound as an IL global:
 * x0..x31, then f0..f31, then fcsr, then the vector CSRs, then v0..v31.
 * "zero" (x0) is hardwired and not part of the profile, so the IL reg bindings
 * start at index 1 (see rz_riscv_il_config()).
 */
static const char *riscv_reg_names[] = {
	/* x0  */ "zero",
	/* x1  */ "ra",
	/* x2  */ "sp",
	/* x3  */ "gp",
	/* x4  */ "tp",
	/* x5  */ "t0",
	/* x6  */ "t1",
	/* x7  */ "t2",
	/* x8  */ "s0",
	/* x9  */ "s1",
	/* x10 */ "a0",
	/* x11 */ "a1",
	/* x12 */ "a2",
	/* x13 */ "a3",
	/* x14 */ "a4",
	/* x15 */ "a5",
	/* x16 */ "a6",
	/* x17 */ "a7",
	/* x18 */ "s2",
	/* x19 */ "s3",
	/* x20 */ "s4",
	/* x21 */ "s5",
	/* x22 */ "s6",
	/* x23 */ "s7",
	/* x24 */ "s8",
	/* x25 */ "s9",
	/* x26 */ "s10",
	/* x27 */ "s11",
	/* x28 */ "t3",
	/* x29 */ "t4",
	/* x30 */ "t5",
	/* x31 */ "t6",

	/* floating-point registers */
	/* f0  */ "ft0",
	/* f1  */ "ft1",
	/* f2  */ "ft2",
	/* f3  */ "ft3",
	/* f4  */ "ft4",
	/* f5  */ "ft5",
	/* f6  */ "ft6",
	/* f7  */ "ft7",
	/* f8  */ "fs0",
	/* f9  */ "fs1",
	/* f10 */ "fa0",
	/* f11 */ "fa1",
	/* f12 */ "fa2",
	/* f13 */ "fa3",
	/* f14 */ "fa4",
	/* f15 */ "fa5",
	/* f16 */ "fa6",
	/* f17 */ "fa7",
	/* f18 */ "fs2",
	/* f19 */ "fs3",
	/* f20 */ "fs4",
	/* f21 */ "fs5",
	/* f22 */ "fs6",
	/* f23 */ "fs7",
	/* f24 */ "fs8",
	/* f25 */ "fs9",
	/* f26 */ "fs10",
	/* f27 */ "fs11",
	/* f28 */ "ft8",
	/* f29 */ "ft9",
	/* f30 */ "ft10",
	/* f31 */ "ft11",

	/* floating-point control and status register */
	"fcsr",

	/* vector control and status registers */
	"vl",
	"vtype",
	"vstart",
	"vcsr",

	/* vector registers */
	"v0",
	"v1",
	"v2",
	"v3",
	"v4",
	"v5",
	"v6",
	"v7",
	"v8",
	"v9",
	"v10",
	"v11",
	"v12",
	"v13",
	"v14",
	"v15",
	"v16",
	"v17",
	"v18",
	"v19",
	"v20",
	"v21",
	"v22",
	"v23",
	"v24",
	"v25",
	"v26",
	"v27",
	"v28",
	"v29",
	"v30",
	"v31",
	NULL,
};

static inline const char *riscv_integer_reg_name(uint32_t reg) {
	int idx = (int)reg - RISCV_REG_X0;
	if (idx < 0 || idx >= RISCV_INTEGER_REG_COUNT) {
		RZ_LOG_ERROR("Invalid RISC-V integer register index %d, returning empty str\n", idx);
		return "";
	}
	return riscv_reg_names[idx];
}

// Resolve any RISC-V FP register enum value (F or D variant) to its ABI name.
// Both capstone ranges (RISCV_REG_F0_D.., RISCV_REG_F0_F..) are 32 wide and
// map physical register index n to riscv_reg_names[RISCV_FREG_NAMES_OFFSET + n].
static inline const char *riscv_freg_name(uint32_t reg) {
	if (reg >= RISCV_REG_F0_D && reg <= RISCV_REG_F31_D) {
		return riscv_reg_names[RISCV_FREG_NAMES_OFFSET + reg - RISCV_REG_F0_D];
	}
	if (reg >= RISCV_REG_F0_F && reg <= RISCV_REG_F31_F) {
		return riscv_reg_names[RISCV_FREG_NAMES_OFFSET + reg - RISCV_REG_F0_F];
	}
	return "<invalid_fp_reg>";
}

#endif // RISCV_IL_REG_NAMES_H
