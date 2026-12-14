// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_HPPA_REGISTERS_H
#define RZ_HPPA_REGISTERS_H

#include <rz_types.h>

typedef struct {
	const char *full;
	const char *left;
	const char *right;
} HppaFloatRegNames;

extern const char *const hppa_gpr_names[32];
extern const HppaFloatRegNames hppa_fpr_names[32];

#endif // RZ_HPPA_REGISTERS_H
