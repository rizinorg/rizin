// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef HPPA_DWARF_REGNUM_TABLE_H
#define HPPA_DWARF_REGNUM_TABLE_H

#include "hppa_registers.h"

/**
 * \brief Map GCC's PA-RISC DWARF register numbers to the analysis profile.
 *
 * From 72 onwards, each floating-point register is followed by its right
 * half. The even number denotes its left half in 32-bit code.
 */
static const char *hppa_dwarf_reg(ut32 reg_num, bool wide) {
	if (reg_num < RZ_ARRAY_SIZE(hppa_gpr_names)) {
		return hppa_gpr_names[reg_num];
	}
	if (reg_num >= 72 && reg_num < 128) {
		const HppaFloatRegNames *fp = &hppa_fpr_names[4 + (reg_num - 72) / 2];
		if (reg_num & 1) {
			return fp->right;
		}
		return wide ? fp->full : fp->left;
	}
	rz_warn_if_reached();
	return "unsupported_reg";
}

static const char *map_dwarf_reg_to_hppa_reg(ut32 reg_num) {
	return hppa_dwarf_reg(reg_num, false);
}

static const char *map_dwarf_reg_to_hppa64_reg(ut32 reg_num) {
	return hppa_dwarf_reg(reg_num, true);
}

#endif // HPPA_DWARF_REGNUM_TABLE_H
