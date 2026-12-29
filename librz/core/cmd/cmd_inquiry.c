// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../core_private.h"

RZ_IPI RzCmdStatus rz_inquiry_analyze_function_handler(RzCore *core, int argc, const char **argv) {
	rz_return_val_if_fail(core->analysis && core->io && core->bin->cur && core->bin->cur->o, RZ_CMD_STATUS_ERROR);
	return bool2status(rz_core_inquiry_analyze_at(core, core->offset));
}

RZ_IPI RzCmdStatus rz_inquiry_analyze_all_handler(RzCore *core, int argc, const char **argv) {
	rz_return_val_if_fail(core->analysis && core->io && core->bin->cur && core->bin->cur->o, RZ_CMD_STATUS_ERROR);
	return bool2status(rz_core_inquiry_analyze_all(core));
}

static RzCmdStatus inquiry_slice_handler(RzCore *core, int argc, const char **argv, bool backward, RzCmdStateOutput *state) {
	rz_return_val_if_fail(core && core->analysis && core->io && state, RZ_CMD_STATUS_ERROR);
	ut64 entry = UT64_MAX;
	if (argc >= 3) {
		RzNumValue v;
		char *err = NULL;
		if (!rz_num_math_value(core->num, argv[2], &v, &err)) {
			RZ_LOG_ERROR("core: inquiry slice: invalid entry '%s': %s\n", argv[2], err ? err : "unknown error");
			free(err);
			rz_num_value_fini(&v);
			return RZ_CMD_STATUS_ERROR;
		}
		entry = rz_num_value_to_ut64(&v);
		free(err);
		rz_num_value_fini(&v);
	}
	return bool2status(rz_core_inquiry_slice(core, entry, core->offset, argv[1], backward, state));
}

RZ_IPI RzCmdStatus rz_inquiry_slice_backward_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return inquiry_slice_handler(core, argc, argv, true, state);
}

RZ_IPI RzCmdStatus rz_inquiry_slice_forward_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	return inquiry_slice_handler(core, argc, argv, false, state);
}
