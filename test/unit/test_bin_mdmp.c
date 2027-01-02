// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include "../../librz/bin/format/mdmp/mdmp.h"
#include "minunit.h"

static bool test_mdmp_memory_info_stream_bounds(void) {
	RzBuffer *buf = rz_buf_new_file("bins/mdmp/memory_info_bounds.dmp", O_RDONLY, 0644);
	mu_assert_notnull(buf, "malformed MDMP fixture");

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "bin");

	RzBinOptions opt;
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.pluginname = "mdmp";
	opt.filename = "mdmp_memory_info_bounds";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "MDMP file loaded");
	mu_assert_notnull(bf->o, "MDMP object loaded");

	MiniDmpObj *obj = (MiniDmpObj *)bf->o->bin_obj;
	mu_assert_notnull(obj, "MDMP internal object");

	mu_assert_eq(rz_list_length(obj->streams.memory_infos), 0,
		"record outside declared stream must not be parsed");

	rz_bin_free(bin);
	rz_buf_free(buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_mdmp_memory_info_stream_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
