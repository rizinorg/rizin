// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_endian.h>
#include "../../librz/bin/format/mdmp/mdmp.h"
#include "minunit.h"

static bool test_mdmp_memory_info_stream_bounds(void) {
        ut8 raw[108] = { 0 };
        memcpy(raw, MDMP_MAGIC, 6);

        rz_write_le32(raw + 8, 1);
        rz_write_le32(raw + 12, 32);

        rz_write_le32(raw + 32, MEMORY_INFO_LIST_STREAM);
        rz_write_le32(raw + 36, 16);
        rz_write_le32(raw + 40, 44);

        rz_write_le32(raw + 44, 16);
        rz_write_le32(raw + 48, 48);
        rz_write_le64(raw + 52, 1);

        // A complete record exists outside the declared stream boundary.
        rz_write_le64(raw + 60, 0x1000);
        rz_write_le64(raw + 68, 0x1000);
        rz_write_le32(raw + 76, 0);
        rz_write_le32(raw + 80, 0);
        rz_write_le64(raw + 84, 0x1000);
        rz_write_le32(raw + 92, 0x1000);
        rz_write_le32(raw + 96, 0x20);
        rz_write_le32(raw + 100, 0);
        rz_write_le32(raw + 104, 0);

        RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
        mu_assert_notnull(buf, "malformed MDMP buffer");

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
