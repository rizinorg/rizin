// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

static bool cconfig_zoom_byte_get(void *user, void *data) {
	const char **value = data;
	RzCore *core = user;
	switch (core->print->zoom->mode) {
	case 'p':
		*value = "p";
		break;
	case 'f':
		*value = "f";
		break;
	case 's':
		*value = "s";
		break;
	case '0':
		*value = "0";
		break;
	case 'F':
		*value = "F";
		break;
	case 'e':
		*value = "e";
		break;
	case 'h':
		*value = "h";
		break;
	default:
		*value = "";
		break;
	}
	return true;
}

static bool cconfig_zoom_byte_set(void *user, const void *data) {
	const char *value = rz_str_get(data);
	RzCore *core = user;
	switch (*value) {
	case 'p':
	case 'f':
	case 's':
	case '0':
	case 'F':
	case 'e':
	case 'h':
		core->print->zoom->mode = *value;
		break;
	default:
		RZ_LOG_ERROR("core: invalid zoom.byte value. See pz? for help\n");
		rz_cons_printf(core->cons, "pzp\npzf\npzs\npz0\npzF\npze\npzh\n");
		return false;
	}
	return true;
}

static bool cconfig_zoom_in_get(void *user, void *data) {
	const char **value = data;
	RzCore *core = user;
	*value = core->print->zoom->in ? core->print->zoom->in : "io.map";
	return true;
}

static bool cconfig_zoom_in_set(void *user, const void *data) {
	const char *value = rz_str_get(data);
	RzCore *core = user;
	if (RZ_STR_EQ(value, "?")) {
		rz_cons_printf(core->cons, "Valid values for zoom.in (depends on .from/.to and io.va):\n");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(search_in_opts); ++i) {
			rz_cons_printf(core->cons, "%-18s - %s\n", search_in_opts[i].option, search_in_opts[i].description);
		}
		return false;
	}
	free(core->print->zoom->in);
	core->print->zoom->in = strdup(value);
	return true;
}

static bool core_config_init_zoom(RzCore *core) {
	RzConfig *cfg = core->config;

	return rz_config_add_string_bind(cfg, "zoom.byte", "Zoom callback to calculate each byte (See pz? for help)", cconfig_zoom_byte_get, cconfig_zoom_byte_set, NULL, core) &&
		rz_config_add_integer(cfg, "zoom.from", "Zoom start address", 0) &&
		rz_config_add_integer(cfg, "zoom.maxsz", "Zoom max size of block", 512) &&
		rz_config_add_integer(cfg, "zoom.to", "Zoom end address", 0) &&
		rz_config_add_string_bind(cfg, "zoom.in", "Specify  boundaries for zoom", cconfig_zoom_in_get, cconfig_zoom_in_set, NULL, core) &&

		/* string evars with options are validated at set time, so the
		 * list must cover every mode supported by rz_core_get_boundaries */
		rz_config_set_options2(cfg, "zoom.in",
			"raw", "file", "block", "range", "code",
			"bin.segment", "bin.section",
			"bin.segments", "bin.segments.rwx", "bin.segments.r", "bin.segments.rw", "bin.segments.rx", "bin.segments.wx", "bin.segments.x",
			"bin.sections", "bin.sections.rwx", "bin.sections.r", "bin.sections.rw", "bin.sections.rx", "bin.sections.wx", "bin.sections.x",
			"io.map", "io.maps", "io.maps.rwx", "io.maps.r", "io.maps.rw", "io.maps.rx", "io.maps.wx", "io.maps.x",
			"io.sky", "io.sky.rwx", "io.sky.r", "io.sky.rw", "io.sky.rx", "io.sky.wx", "io.sky.x",
			"dbg.stack", "dbg.heap", "dbg.program",
			"dbg.map", "dbg.maps", "dbg.maps.rwx", "dbg.maps.r", "dbg.maps.rw", "dbg.maps.rx", "dbg.maps.wx", "dbg.maps.x",
			"analysis.fcn", "analysis.bb", NULL) &&

		/* apply the default zoom.byte through its setter */
		rz_config_set_string(cfg, "zoom.byte", "h");
}
