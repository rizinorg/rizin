// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

static bool cconfig_time_fmt_get(void *user, void *data) {
	const char **value = data;
	RzCore *core = user;
	*value = core->print->datefmt;
	return true;
}

static bool cconfig_time_fmt_set(void *user, const void *data) {
	const char *value = data;
	RzCore *core = user;
	snprintf(core->print->datefmt, sizeof(core->print->datefmt), "%s", value);
	return true;
}

static bool cconfig_time_zone_get(void *user, void *data) {
	ut64 *value = data;
	RzCore *core = user;
	*value = (ut64)core->print->datezone;
	return true;
}

static bool cconfig_time_zone_set(void *user, const void *data) {
	const ut64 *value = data;
	RzCore *core = user;
	core->print->datezone = (int)*value;
	return true;
}

static bool core_config_init_time(RzCore *core) {
	RzConfig *cfg = core->config;

	return rz_config_add_string_bind(cfg, "time.fmt", "Date format (%Y-%m-%d %H:%M:%S %z)", cconfig_time_fmt_get, cconfig_time_fmt_set, NULL, core) &&
		rz_config_add_integer_bind(cfg, "time.zone", "Time zone, in hours relative to GMT: +2, -1,..", cconfig_time_zone_get, cconfig_time_zone_set, NULL, core);
}
