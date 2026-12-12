// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_VB6_H
#define RZ_BIN_VB6_H

#include "pe.h"

typedef struct {
	ut32 vaddr;
	ut32 class_va;
	ut16 size;
	ut16 constants;
	ut64 paddr;
	ut64 pool;
	char *name;
} Vb6Procedure;

typedef struct rz_bin_vb6_t {
	RzVector /*<Vb6Procedure>*/ procedures;
	ut32 header;
	ut32 project;
	ut32 table;
	ut16 objects;
	ut16 build;
	ut32 main_desc;
	char *name;
} RzBinVB6;

// The module thunk loads a ProcDscInfo pointer and tail-calls ProcCallEngine.
static inline ut32 vb6_thunk_descriptor(const ut8 *stub) {
	return stub[0] == 0xba && stub[5] == 0xb9 && stub[10] == 0xff && stub[11] == 0xe1
		? rz_read_at_le32(stub, 1)
		: 0;
}

static inline int vb6_compare_address(ut64 address, const void *elem) {
	const Vb6Procedure *proc = elem;
	return RZ_NUM_CMP(address, proc->vaddr);
}

/** \brief Procedures are sorted at load time so seeks do not depend on prior instructions. */
static inline const Vb6Procedure *vb6_find_procedure(const RzBinVB6 *vb, ut64 va) {
	size_t i;
	rz_vector_upper_bound(&vb->procedures, va, i, vb6_compare_address);
	if (!i) {
		return NULL;
	}
	const Vb6Procedure *proc = rz_vector_index_ptr(&vb->procedures, i - 1);
	return va - proc->vaddr < proc->size ? proc : NULL;
}

RZ_IPI RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_vb6_strings(RZ_NONNULL RzBinPEObj *pe);
RZ_IPI RZ_OWN RzBinVB6 *rz_bin_vb6_new(RZ_NONNULL RzBinPEObj *pe);
RZ_IPI void rz_bin_vb6_free(RZ_NULLABLE RzBinVB6 *vb);

#endif
