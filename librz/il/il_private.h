// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_IL_PRIVATE_H
#define RZ_IL_PRIVATE_H

#include <rz_il/rz_il_vm.h>

RZ_IPI void rz_il_vm_raise_exception(RZ_NONNULL RzILVM *vm, RzILEventException exc);

#endif /* RZ_IL_PRIVATE_H */
