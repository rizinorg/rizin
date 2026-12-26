// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

HEAPTYPE(ut64);

RZ_API ut64 rz_analysis_function_get_label(RzAnalysisFunction *fcn, const char *name) {
	rz_return_val_if_fail(fcn, UT64_MAX);
	if (!fcn->label_addrs) {
		return UT64_MAX;
	}
	ut64 *addr = ht_sp_find(fcn->label_addrs, name, NULL);
	return addr ? *addr : UT64_MAX;
}

RZ_API const char *rz_analysis_function_get_label_at(RzAnalysisFunction *fcn, ut64 addr) {
	rz_return_val_if_fail(fcn, NULL);
	if (!fcn->labels) {
		return NULL;
	}
	return ht_up_find(fcn->labels, addr, NULL);
}

RZ_API bool rz_analysis_function_set_label(RzAnalysisFunction *fcn, const char *name, ut64 addr) {
	rz_return_val_if_fail(fcn && name, false);
	if (fcn->label_addrs && ht_sp_find(fcn->label_addrs, name, NULL)) {
		return false;
	}
	if (!fcn->labels) {
		fcn->labels = ht_up_new(NULL, free);
	}
	if (!fcn->label_addrs) {
		fcn->label_addrs = ht_sp_new(HT_STR_DUP, NULL, free);
	}
	if (!fcn->labels || !fcn->label_addrs) {
		return false;
	}
	char *n = rz_str_dup(name);
	if (!n || !ht_up_insert(fcn->labels, addr, n)) {
		free(n);
		return false;
	}
	ut64 *addr_copy = ut64_new(addr);
	if (!addr_copy || !ht_sp_insert(fcn->label_addrs, name, addr_copy)) {
		free(addr_copy);
		ht_up_delete(fcn->labels, addr);
		return false;
	}
	return true;
}

RZ_API bool rz_analysis_function_delete_label(RzAnalysisFunction *fcn, const char *name) {
	rz_return_val_if_fail(fcn && name, false);
	if (!fcn->label_addrs || !fcn->labels) {
		return false;
	}
	ut64 *addr = ht_sp_find(fcn->label_addrs, name, NULL);
	if (!addr) {
		return false;
	}
	ht_up_delete(fcn->labels, *addr);
	ht_sp_delete(fcn->label_addrs, name);
	return true;
}

RZ_API bool rz_analysis_function_delete_label_at(RzAnalysisFunction *fcn, ut64 addr) {
	rz_return_val_if_fail(fcn, false);
	if (!fcn->labels || !fcn->label_addrs) {
		return false;
	}
	char *name = ht_up_find(fcn->labels, addr, NULL);
	if (!name) {
		return false;
	}
	ht_sp_delete(fcn->label_addrs, name);
	ht_up_delete(fcn->labels, addr);
	return true;
}
