// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "hppa_registers.h"

RZ_IPI const char *const hppa_gpr_names[32] = {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	"r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
	"r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31"
};

RZ_IPI const HppaFloatRegNames hppa_fpr_names[32] = {
	{ "fr0", "fpsr", "fpe1" },
	{ "fr1", "fpe2", "fpe3" },
	{ "fr2", "fpe4", "fpe5" },
	{ "fr3", "fpe6", "fpe7" },
	{ "fr4", "fr4L", "fr4R" },
	{ "fr5", "fr5L", "fr5R" },
	{ "fr6", "fr6L", "fr6R" },
	{ "fr7", "fr7L", "fr7R" },
	{ "fr8", "fr8L", "fr8R" },
	{ "fr9", "fr9L", "fr9R" },
	{ "fr10", "fr10L", "fr10R" },
	{ "fr11", "fr11L", "fr11R" },
	{ "fr12", "fr12L", "fr12R" },
	{ "fr13", "fr13L", "fr13R" },
	{ "fr14", "fr14L", "fr14R" },
	{ "fr15", "fr15L", "fr15R" },
	{ "fr16", "fr16L", "fr16R" },
	{ "fr17", "fr17L", "fr17R" },
	{ "fr18", "fr18L", "fr18R" },
	{ "fr19", "fr19L", "fr19R" },
	{ "fr20", "fr20L", "fr20R" },
	{ "fr21", "fr21L", "fr21R" },
	{ "fr22", "fr22L", "fr22R" },
	{ "fr23", "fr23L", "fr23R" },
	{ "fr24", "fr24L", "fr24R" },
	{ "fr25", "fr25L", "fr25R" },
	{ "fr26", "fr26L", "fr26R" },
	{ "fr27", "fr27L", "fr27R" },
	{ "fr28", "fr28L", "fr28R" },
	{ "fr29", "fr29L", "fr29R" },
	{ "fr30", "fr30L", "fr30R" },
	{ "fr31", "fr31L", "fr31R" },
};
