// SPDX-FileCopyrightText: 2019 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <rz_flag.h>
#include <rz_analysis.h>
#include <rz_parse.h>

static RZ_OWN char *get_fcn_name(RzAnalysis *analysis, ut32 fcn_id) {
	if (!analysis || !analysis->binb.bin || !analysis->binb.get_name) {
		return NULL;
	}
	char *name = analysis->binb.get_name(analysis->binb.bin, 'f', fcn_id);
	if (!name) {
		return NULL;
	}
	// The name comes from the file and can hold control characters
	const RzStrEscOptions opt = {
		.esc_bslash = true,
		.keep_printable = true,
	};
	char *escaped = rz_str_escape_utf8(name, &opt);
	free(name);
	return escaped;
}

static bool subvar(RzParse *p, RzAnalysisFunction *f, RzAnalysisOp *op, char *data, char *str, int len) {
	char *fcn_name = NULL;
	str[0] = 0;
	if (!strncmp(data, "call ", 5)) {
		ut32 fcn_id = (ut32)rz_num_get(NULL, data + 5);
		if (!(fcn_name = get_fcn_name(p->analb.analysis, fcn_id))) {
			return false;
		}
		snprintf(str, len, "call sym.%s", fcn_name);
		free(fcn_name);
		return true;
	}
	return false;
}

RzParsePlugin rz_parse_plugin_wasm_pseudo = {
	.name = "wasm.pseudo",
	.desc = "WASM pseudo syntax",
	.subvar = &subvar,
};
