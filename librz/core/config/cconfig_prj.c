// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

static bool core_config_init_prj(RzCore *core) {
	RzConfig *cfg = core->config;

	return rz_config_add_string(cfg, "prj.file", "Path of the currently opened project", "") &&
		rz_config_add_bool(cfg, "prj.compress", "Compress the project file while saving", false);
}
