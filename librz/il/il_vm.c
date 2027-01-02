// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * RzIL Virtual Machine Setup and Management
 * For the actual evaluation (emulation), see il_vm_eval.c
 */

#include <rz_il/rz_il_vm.h>

extern RZ_IPI RzILOpPureHandler rz_il_op_handler_pure_table_default[RZ_IL_OP_PURE_MAX];
extern RZ_IPI RzILOpEffectHandler rz_il_op_handler_effect_table_default[RZ_IL_OP_EFFECT_MAX];

/**
 * initiate an empty VM
 * \param vm Pointer to an empty VM
 * \param start_addr Initial pc address
 * \param addr_size Size of the address in the VM
 * \param big_endian True if the VM memory is big endian
 * \param halt_exc The exceptions the VM should halt for if encountered.
 */
RZ_API bool rz_il_vm_init(RzILVM *vm, ut64 start_addr, ut32 addr_size, bool big_endian, RzILEventException halt_exc) {
	rz_return_val_if_fail(vm, false);

	if (!rz_il_var_set_init(&vm->global_vars)) {
		rz_il_vm_fini(vm);
		return false;
	}
	if (!rz_il_var_set_init(&vm->local_vars)) {
		rz_il_vm_fini(vm);
		return false;
	}
	if (!rz_il_var_set_init(&vm->local_pure_vars)) {
		rz_il_vm_fini(vm);
		return false;
	}
	rz_pvector_init(&vm->vm_memory, (RzPVectorFree)rz_il_mem_free);

	vm->vm_global_label_table = ht_sp_new(HT_STR_DUP, NULL, (HtSPFreeValue)rz_il_effect_label_free);
	if (!vm->vm_global_label_table) {
		RZ_LOG_ERROR("RzIL: cannot allocate VM label hashmap\n");
		rz_il_vm_fini(vm);
		return false;
	}

	vm->pc = rz_bv_new_from_ut64(addr_size, start_addr);
	if (!vm->pc) {
		RZ_LOG_ERROR("RzIL: cannot allocate VM program counter\n");
		rz_il_vm_fini(vm);
		return false;
	}

	// init jump table of labels
	vm->op_handler_pure_table = RZ_NEWS0(RzILOpPureHandler, RZ_IL_OP_PURE_MAX);
	memcpy(vm->op_handler_pure_table, rz_il_op_handler_pure_table_default, sizeof(RzILOpPureHandler) * RZ_IL_OP_PURE_MAX);
	vm->op_handler_effect_table = RZ_NEWS0(RzILOpEffectHandler, RZ_IL_OP_EFFECT_MAX);
	memcpy(vm->op_handler_effect_table, rz_il_op_handler_effect_table_default, sizeof(RzILOpEffectHandler) * RZ_IL_OP_EFFECT_MAX);

	vm->lab_count = 0;
	vm->val_count = 0;
	vm->addr_size = addr_size;
	vm->big_endian = big_endian;
	vm->halt_exceptions = halt_exc;
	vm->halt = false;

	vm->events = rz_pvector_new((RzPVectorFree)rz_il_event_free);
	if (!vm->events) {
		RZ_LOG_ERROR("RzIL: cannot allocate VM event list\n");
		rz_il_vm_fini(vm);
		return false;
	}
	return true;
}

/**
 * Close and clean vm
 * \param vm RzILVM* pointer to VM
 */
RZ_API void rz_il_vm_fini(RzILVM *vm) {
	rz_il_var_set_fini(&vm->global_vars);
	rz_il_var_set_fini(&vm->local_vars);
	rz_il_var_set_fini(&vm->local_pure_vars);

	rz_pvector_fini(&vm->vm_memory);

	ht_sp_free(vm->vm_global_label_table);
	vm->vm_global_label_table = NULL;

	free(vm->op_handler_pure_table);
	vm->op_handler_pure_table = NULL;
	free(vm->op_handler_effect_table);
	vm->op_handler_effect_table = NULL;

	rz_bv_free(vm->pc);
	vm->pc = NULL;

	rz_pvector_free(vm->events);
	vm->events = NULL;
}

/**
 * Create a new empty VM
 * \param start_addr Initial pc address
 * \param addr_size Size of the address in the VM
 * \param big_endian True if the VM memory is big endian
 * \param halt_exc The exceptions the VM should halt for if encountered.
 */
RZ_API RzILVM *rz_il_vm_new(ut64 start_addr, ut32 addr_size, bool big_endian, RzILEventException halt_exc) {
	RzILVM *vm = RZ_NEW0(RzILVM);
	if (!vm) {
		return NULL;
	}
	rz_il_vm_init(vm, start_addr, addr_size, big_endian, halt_exc);
	return vm;
}

/**
 * Close, clean and free vm
 * \param vm RzILVM* pointer to VM
 */
RZ_API void rz_il_vm_free(RzILVM *vm) {
	if (!vm) {
		return;
	}
	rz_il_vm_fini(vm);
	free(vm);
}

/**
 * Get the number of bits of the program counter bitvector
 */
RZ_API ut32 rz_il_vm_get_pc_len(RzILVM *vm) {
	return rz_bv_len(vm->pc);
}

/**
 * Add a memory to VM at the given index.
 * Ownership of the memory is transferred to the VM.
 */
RZ_API void rz_il_vm_add_mem(RzILVM *vm, RzILMemIndex index, RZ_OWN RzILMem *mem) {
	if (index < rz_pvector_len(&vm->vm_memory)) {
		rz_il_mem_free(rz_pvector_at(&vm->vm_memory, index));
	}
	rz_pvector_reserve(&vm->vm_memory, index + 1);
	// Fill up with NULLs until the given index
	while (rz_pvector_len(&vm->vm_memory) < index + 1) {
		rz_pvector_push(&vm->vm_memory, NULL);
	}
	rz_pvector_set(&vm->vm_memory, index, mem);
}

RZ_API RzILMem *rz_il_vm_get_mem(RzILVM *vm, RzILMemIndex index) {
	if (index >= rz_pvector_len(&vm->vm_memory)) {
		return NULL;
	}
	return rz_pvector_at(&vm->vm_memory, index);
}

/**
 * Create a new global variable of the given sort and assign it to all-zero/false
 */
RZ_API RZ_BORROW RzILVar *rz_il_vm_create_global_var(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RzILSortPure sort) {
	rz_return_val_if_fail(vm && name, NULL);
	RzILVar *var = rz_il_var_set_create_var(&vm->global_vars, name, sort);
	if (!var) {
		return NULL;
	}
	RzILVal *val = rz_il_value_new_zero_of(sort);
	if (!val) {
		return NULL;
	}
	rz_il_var_set_bind(&vm->global_vars, name, val);
	return var;
}

/**
 * Set the value of a global variable to the given value.
 * The variable must already exist.
 */
RZ_API void rz_il_vm_set_global_var(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RZ_OWN RzILVal *val) {
	rz_return_if_fail(vm && name && val);
	rz_il_var_set_bind(&vm->global_vars, name, val);
}

/**
 * Set the value of a local variable to the given value.
 * The variable is created with the sort of \p val if it does not already exist.
 */
RZ_API void rz_il_vm_set_local_var(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RZ_OWN RzILVal *val) {
	rz_return_if_fail(vm && name && val);
	rz_il_var_set_create_var(&vm->local_vars, name, rz_il_value_get_sort(val));
	rz_il_var_set_bind(&vm->local_vars, name, val);
}

/**
 * \brief Create and assign a new local let binding.
 *
 * This is meant to be called right before evaluating the body of a let expression. Inside the body, \p name will then be bound to \p val.
 * Because there might already exist an outer binding of the same name shadowing this one, the previous value is returned.
 * After evaluating the body, call rz_il_vm_pop_local_pure_var(), passing this value.
 */
RZ_API RzILLocalPurePrev rz_il_vm_push_local_pure_var(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RzILVal *val) {
	rz_return_val_if_fail(vm && name && val, NULL);
	RzILVal *r = rz_il_var_set_remove_var(&vm->local_pure_vars, name);
	rz_il_var_set_create_var(&vm->local_pure_vars, name, rz_il_value_get_sort(val));
	rz_il_var_set_bind(&vm->local_pure_vars, name, val);
	return r;
}

/**
 * \brief Remove a local let binding and restore the state for the outer context.
 * \param vm Pointer to the VM
 * \param name Name of the local variable to unbind
 * \param prev pass here the return value of rz_il_vm_push_local_pure_var()
 */
RZ_API void rz_il_vm_pop_local_pure_var(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RzILLocalPurePrev prev) {
	rz_return_if_fail(vm && name);
	RzILVal *r = rz_il_var_set_remove_var(&vm->local_pure_vars, name);
	rz_warn_if_fail(r); // the var should always be bound when calling this function
	rz_il_value_free(r);
	if (prev) {
		rz_il_var_set_create_var(&vm->local_pure_vars, name, rz_il_value_get_sort(prev));
		rz_il_var_set_bind(&vm->local_pure_vars, name, prev);
	}
}

static RzILVarSet *var_set_of_kind(RzILVM *vm, RzILVarKind kind) {
	switch (kind) {
	case RZ_IL_VAR_KIND_GLOBAL:
		return &vm->global_vars;
	case RZ_IL_VAR_KIND_LOCAL:
		return &vm->local_vars;
	case RZ_IL_VAR_KIND_LOCAL_PURE:
		return &vm->local_pure_vars;
	}
	rz_warn_if_reached();
	return NULL;
}

RZ_API RZ_BORROW RzILVar *rz_il_vm_get_var(RZ_NONNULL RzILVM *vm, RzILVarKind kind, const char *name) {
	rz_return_val_if_fail(vm && name, NULL);
	return rz_il_var_set_get(var_set_of_kind(vm, kind), name);
}

RZ_API RZ_OWN RzPVector /*<RzILVar *>*/ *rz_il_vm_get_all_vars(RZ_NONNULL RzILVM *vm, RzILVarKind kind) {
	rz_return_val_if_fail(vm, NULL);
	return rz_il_var_set_get_all(var_set_of_kind(vm, kind));
}

/**
 * Get the current value of the variable identified by its \p name and \p kind.
 */
RZ_API RZ_BORROW RzILVal *rz_il_vm_get_var_value(RZ_NONNULL RzILVM *vm, RzILVarKind kind, const char *name) {
	rz_return_val_if_fail(vm && name, NULL);
	return rz_il_var_set_get_value(var_set_of_kind(vm, kind), name);
}

/**
 * Find the bitvector address by given name
 * \param vm RzILVM* vm, pointer to VM
 * \param lbl_name string, the name of label
 * \return addr RzBitVector, address which has RzBitVector type
 */
RZ_API RZ_BORROW RzBitVector *rz_il_hash_find_addr_by_lblname(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *lbl_name) {
	rz_return_val_if_fail(vm && lbl_name, NULL);
	bool found = false;
	RzILEffectLabel *label = ht_sp_find(vm->vm_global_label_table, lbl_name, &found);
	if (!found) {
		return NULL;
	}
	return label->addr;
}

/**
 * Find the label instance by name
 * \param vm RzILVM, pointer to VM
 * \param lbl_name string, the name of label
 * \return lbl RzILEffectLabel, pointer to label instance
 */
RZ_API RZ_BORROW RzILEffectLabel *rz_il_vm_find_label_by_name(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *lbl_name) {
	rz_return_val_if_fail(vm && lbl_name, NULL);
	return ht_sp_find(vm->vm_global_label_table, lbl_name, NULL);
}

RZ_API void rz_il_vm_add_label(RZ_NONNULL RzILVM *vm, RZ_NONNULL RzILEffectLabel *label) {
	rz_return_if_fail(vm && label);
	ht_sp_update(vm->vm_global_label_table, label->label_id, label);
}

/**
 * Create a label in VM
 * \param vm RzILVM, pointer to VM
 * \param name string, name of label
 * \param addr RzBitVector, label address
 * \return lbl RzILEffectLabel, pointer to label instance
 */
RZ_API RZ_BORROW RzILEffectLabel *rz_il_vm_create_label(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name, RZ_NONNULL RZ_BORROW RzBitVector *addr) {
	rz_return_val_if_fail(vm && name && addr, NULL);
	RzILEffectLabel *lbl = rz_il_effect_label_new(name, EFFECT_LABEL_ADDR);
	lbl->addr = rz_bv_dup(addr);
	rz_il_vm_add_label(vm, lbl);
	return lbl;
}

/**
 * Create a label without address, use rz_il_vm_update_label to update address for it
 * \param vm RzILVM, pointer to VM
 * \param name string, name of this label
 * \return lbl RzILEffectLabel, pointer to label instance
 */
RZ_API RZ_BORROW RzILEffectLabel *rz_il_vm_create_label_lazy(RZ_NONNULL RzILVM *vm, RZ_NONNULL const char *name) {
	rz_return_val_if_fail(vm && name, NULL);
	RzILEffectLabel *lbl = rz_il_effect_label_new(name, EFFECT_LABEL_ADDR);
	lbl->addr = NULL;
	rz_il_vm_add_label(vm, lbl);
	return lbl;
}

/**
 * Update the address info of a label
 * \param vm Pointer to the VM
 * \param name Name of this label
 * \param addr New address of the label
 * \return Pointer to the label instance
 */
RZ_API RZ_BORROW RzILEffectLabel *rz_il_vm_update_label(RZ_NONNULL RzILVM *vm, RZ_NONNULL char *name, RZ_NONNULL RZ_BORROW RzBitVector *addr) {
	rz_return_val_if_fail(vm && name && addr, NULL);
	RzILEffectLabel *lbl = ht_sp_find(vm->vm_global_label_table, name, NULL);
	if (lbl->addr) {
		rz_bv_free(lbl->addr);
	}
	lbl->addr = rz_bv_dup(addr);
	return lbl;
}

typedef struct rz_il_vm_snapshot_var_t {
	char *name;
	RzILSortPure sort;
	RzILVal *val;
} RzILVMSnapshotVar;

struct rz_il_vm_snapshot_t {
	ut32 addr_size;
	bool halt;
	RzBitVector *pc;
	RzVector /*<RzILVMSnapshotVar>*/ global_vars;
};

static void snapshot_var_fini(void *e, RZ_UNUSED void *user) {
	RzILVMSnapshotVar *v = e;
	free(v->name);
	rz_il_value_free(v->val);
}

typedef struct snapshot_collect_ctx_t {
	RzILVarSet *src;
	RzVector /*<RzILVMSnapshotVar>*/ *dst;
	bool ok;
} SnapshotCollectCtx;

static bool snapshot_collect_var_cb(void *user, RZ_UNUSED const char *k, const void *v) {
	SnapshotCollectCtx *ctx = user;
	const RzILVar *var = v;
	RzILVMSnapshotVar entry = {
		.name = rz_str_dup(var->name),
		.sort = var->sort,
	};
	RzILVal *val = rz_il_var_set_get_value(ctx->src, var->name);
	entry.val = val ? rz_il_value_dup(val) : NULL;
	if (!entry.name || (val && !entry.val) || !rz_vector_push(ctx->dst, &entry)) {
		snapshot_var_fini(&entry, NULL);
		ctx->ok = false;
		return false;
	}
	return true;
}

/**
 * \brief Capture a checkpoint snapshot of \p vm's PC, global variables, and halt state.
 *
 * Cloning runs in O(global_vars) and does not snapshot attached RzILMem buffers or
 * `vm_global_label_table` (arch hooks/labels are treated as static VM configuration).
 * The returned snapshot can be restored multiple times via rz_il_vm_snapshot_restore().
 */
RZ_API RZ_OWN RzILVMSnapshot *rz_il_vm_snapshot_new(RZ_NONNULL RzILVM *vm) {
	rz_return_val_if_fail(vm && vm->pc, NULL);
	RzILVMSnapshot *snap = RZ_NEW0(RzILVMSnapshot);
	if (!snap) {
		return NULL;
	}
	snap->addr_size = vm->addr_size;
	snap->halt = vm->halt;
	snap->pc = rz_bv_dup(vm->pc);
	rz_vector_init(&snap->global_vars, sizeof(RzILVMSnapshotVar), snapshot_var_fini, NULL);
	bool ok = snap->pc != NULL;
	if (ok && vm->global_vars.vars && vm->global_vars.vars->size) {
		ok = rz_vector_reserve(&snap->global_vars, vm->global_vars.vars->size) != NULL;
	}
	SnapshotCollectCtx ctx = {
		.src = &vm->global_vars,
		.dst = &snap->global_vars,
		.ok = ok,
	};
	if (ctx.ok && vm->global_vars.vars) {
		ht_sp_foreach(vm->global_vars.vars, snapshot_collect_var_cb, &ctx);
	}
	if (!ctx.ok) {
		rz_il_vm_snapshot_free(snap);
		return NULL;
	}
	return snap;
}

typedef enum {
	IL_SNAP_INPLACE_OK,
	IL_SNAP_INPLACE_FALLBACK,
	IL_SNAP_INPLACE_OOM,
} ILSnapInplaceStatus;

static ILSnapInplaceStatus il_vm_snapshot_restore_inplace(RzILVM *vm, const RzILVMSnapshot *snap, RzBitVector *new_pc) {
	size_t n = rz_vector_len(&snap->global_vars);
	if (!vm->global_vars.vars || !vm->global_vars.contents || vm->global_vars.vars->size != n) {
		return IL_SNAP_INPLACE_FALLBACK;
	}
	if (!n) {
		ht_sp_clear(vm->global_vars.contents);
		rz_il_var_set_reset(&vm->local_vars);
		rz_il_var_set_reset(&vm->local_pure_vars);
		rz_bv_free(vm->pc);
		vm->pc = new_pc;
		vm->halt = snap->halt;
		rz_il_vm_clear_events(vm);
		return IL_SNAP_INPLACE_OK;
	}
	HtSPKv **kvs = RZ_NEWS0(HtSPKv *, n);
	RzILVal **new_vals = RZ_NEWS0(RzILVal *, n);
	if (!kvs || !new_vals) {
		free(kvs);
		free(new_vals);
		return IL_SNAP_INPLACE_OOM;
	}
	bool has_unbound = false;
	for (size_t i = 0; i < n; i++) {
		const RzILVMSnapshotVar *entry = rz_vector_index_ptr(&snap->global_vars, i);
		RzILVar *var = ht_sp_find(vm->global_vars.vars, entry->name, NULL);
		if (!var || !rz_il_sort_pure_eq(var->sort, entry->sort)) {
			free(kvs);
			free(new_vals);
			return IL_SNAP_INPLACE_FALLBACK;
		}
		if (entry->val) {
			HtSPKv *kv = ht_sp_find_kv(vm->global_vars.contents, entry->name, NULL);
			if (!kv) {
				free(kvs);
				free(new_vals);
				return IL_SNAP_INPLACE_FALLBACK;
			}
			kvs[i] = kv;
		} else {
			has_unbound = true;
		}
	}
	for (size_t i = 0; i < n; i++) {
		const RzILVMSnapshotVar *entry = rz_vector_index_ptr(&snap->global_vars, i);
		if (entry->val) {
			new_vals[i] = rz_il_value_dup(entry->val);
			if (!new_vals[i]) {
				for (size_t j = 0; j < i; j++) {
					rz_il_value_free(new_vals[j]);
				}
				free(kvs);
				free(new_vals);
				return IL_SNAP_INPLACE_OOM;
			}
		}
	}
	// Pass 1: swap all bound values in-place before any ht_sp_delete() so kvs[] stays valid.
	for (size_t i = 0; i < n; i++) {
		if (kvs[i]) {
			rz_il_value_free(kvs[i]->value);
			kvs[i]->value = new_vals[i];
		}
	}
	if (has_unbound) {
		for (size_t i = 0; i < n; i++) {
			const RzILVMSnapshotVar *entry = rz_vector_index_ptr(&snap->global_vars, i);
			if (!entry->val) {
				ht_sp_delete(vm->global_vars.contents, entry->name);
			}
		}
	}
	free(kvs);
	free(new_vals);
	rz_il_var_set_reset(&vm->local_vars);
	rz_il_var_set_reset(&vm->local_pure_vars);
	rz_bv_free(vm->pc);
	vm->pc = new_pc;
	vm->halt = snap->halt;
	rz_il_vm_clear_events(vm);
	return IL_SNAP_INPLACE_OK;
}

/**
 * \brief Restore \p vm's PC, global variables, and halt state from \p snap.
 *
 * Updates values in place when \p vm's global variable set matches \p snap, or
 * rebuilds the global variable set before mutating \p vm so failures leave \p vm
 * unchanged. Local variable sets and recorded step events are cleared on success.
 * Attached RzILMem buffers and `vm_global_label_table` are not modified.
 */
RZ_API bool rz_il_vm_snapshot_restore(RZ_NONNULL RzILVM *vm, RZ_NONNULL const RzILVMSnapshot *snap) {
	rz_return_val_if_fail(vm && vm->pc && snap && snap->pc, false);
	if (vm->addr_size != snap->addr_size || rz_bv_len(vm->pc) != rz_bv_len(snap->pc)) {
		return false;
	}
	RzBitVector *new_pc = rz_bv_dup(snap->pc);
	if (!new_pc) {
		return false;
	}
	ILSnapInplaceStatus inplace = il_vm_snapshot_restore_inplace(vm, snap, new_pc);
	if (inplace == IL_SNAP_INPLACE_OK) {
		return true;
	}
	if (inplace == IL_SNAP_INPLACE_OOM) {
		rz_bv_free(new_pc);
		return false;
	}
	RzILVarSet new_globals = { 0 };
	if (!rz_il_var_set_init(&new_globals)) {
		goto err;
	}
	RzILVMSnapshotVar *entry;
	rz_vector_foreach (&snap->global_vars, entry) {
		if (!rz_il_var_set_create_var(&new_globals, entry->name, entry->sort)) {
			goto err;
		}
		if (entry->val) {
			RzILVal *dup = rz_il_value_dup(entry->val);
			if (!dup || !rz_il_var_set_bind(&new_globals, entry->name, dup)) {
				goto err;
			}
		}
	}
	rz_il_var_set_fini(&vm->global_vars);
	vm->global_vars = new_globals;
	rz_il_var_set_reset(&vm->local_vars);
	rz_il_var_set_reset(&vm->local_pure_vars);
	rz_bv_free(vm->pc);
	vm->pc = new_pc;
	vm->halt = snap->halt;
	rz_il_vm_clear_events(vm);
	return true;
err:
	rz_il_var_set_fini(&new_globals);
	rz_bv_free(new_pc);
	return false;
}

/**
 * \brief Free an RzILVMSnapshot created by rz_il_vm_snapshot_new().
 */
RZ_API void rz_il_vm_snapshot_free(RZ_NULLABLE RzILVMSnapshot *snap) {
	if (!snap) {
		return;
	}
	rz_bv_free(snap->pc);
	rz_vector_fini(&snap->global_vars);
	free(snap);
}
