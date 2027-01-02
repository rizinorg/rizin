// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include "minunit.h"

#define DELPHI_TEST_MEM_SIZE   0x2000
#define DELPHI_TEST_CODE_VA    0x1000
#define DELPHI_TEST_CODE_SIZE  0x400
#define DELPHI_TEST_VMT_BASE   0x1000
#define DELPHI_TEST_D2_SLOTS   19
#define DELPHI_TEST_WORD_SIZE  4
#define DELPHI_TEST_VMT_ADDR   (DELPHI_TEST_VMT_BASE + DELPHI_TEST_D2_SLOTS * DELPHI_TEST_WORD_SIZE)
#define DELPHI_TEST_NAME_ADDR  0x1080
#define DELPHI_TEST_FTAB_ADDR  0x1100
#define DELPHI_TEST_CTAB_ADDR  0x1150
#define DELPHI_TEST_PCLS_ADDR  0x1160
#define DELPHI_TEST_MTAB_ADDR  0x1180
#define DELPHI_TEST_DESTROY_VA 0x1200
#define DELPHI_TEST_METHOD_VA  0x1210
#define DELPHI_TEST_INST_SIZE  16

static size_t write_short_str(ut8 *dst, const char *s) {
	size_t len = strlen(s);
	dst[0] = (ut8)len;
	memcpy(dst + 1, s, len);
	return len + 1;
}

static bool test_delphi_self_referential_fields_and_comma_method(void) {
	ut8 *mem = calloc(1, DELPHI_TEST_MEM_SIZE);
	if (!mem) {
		mu_fail("calloc mem");
		return false;
	}

	/* 32-bit Delphi 2-2007 VMT header (19 slots) for self-referential class TNode */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 0 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_VMT_ADDR); /* vmtSelfPtr */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 5 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_FTAB_ADDR); /* vmtFieldTable */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 6 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_MTAB_ADDR); /* vmtMethodTable */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 8 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_NAME_ADDR); /* vmtClassName */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 9 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_INST_SIZE); /* vmtInstanceSize */
	rz_write_le32(mem + DELPHI_TEST_VMT_BASE + 18 * DELPHI_TEST_WORD_SIZE, DELPHI_TEST_DESTROY_VA); /* vmtDestroy */

	write_short_str(mem + DELPHI_TEST_NAME_ADDR, "TNode");

	/* ClassTab: count=1, entry[0] = &vmt_addr (points back to TNode itself) */
	rz_write_le16(mem + DELPHI_TEST_CTAB_ADDR, 1);
	rz_write_le32(mem + DELPHI_TEST_CTAB_ADDR + 2, DELPHI_TEST_PCLS_ADDR);
	rz_write_le32(mem + DELPHI_TEST_PCLS_ADDR, DELPHI_TEST_VMT_ADDR);

	/* FieldTable: count=2 (Next: TNode, Prev: TNode), triggering recursive self-ref stub */
	ut8 *fp = mem + DELPHI_TEST_FTAB_ADDR;
	rz_write_le16(fp, 2);
	fp += 2;
	rz_write_le32(fp, DELPHI_TEST_CTAB_ADDR);
	fp += 4;
	rz_write_le32(fp, 4); /* offset of Next */
	fp += 4;
	rz_write_le16(fp, 0); /* class_idx -> TNode */
	fp += 2;
	fp += write_short_str(fp, "Next");
	rz_write_le32(fp, 8); /* offset of Prev */
	fp += 4;
	rz_write_le16(fp, 0); /* class_idx -> TNode */
	fp += 2;
	write_short_str(fp, "Prev");

	/* MethodTable: published method with comma in generic name to test SDB escaping */
	const char *generic_method = "Add<string,int>";
	ut8 *mp = mem + DELPHI_TEST_MTAB_ADDR;
	rz_write_le16(mp, 1);
	mp += 2;
	rz_write_le16(mp, (ut16)(2 + 4 + 1 + strlen(generic_method)));
	mp += 2;
	rz_write_le32(mp, DELPHI_TEST_METHOD_VA);
	mp += 4;
	write_short_str(mp, generic_method);

	mem[DELPHI_TEST_DESTROY_VA] = 0xc3; /* ret */
	mem[DELPHI_TEST_METHOD_VA] = 0xc3; /* ret */

	RzCore *core = rz_core_new();
	if (!core) {
		free(mem);
		mu_fail("rz_core_new");
		return false;
	}
	rz_config_set_bool(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://8192", RZ_PERM_RWX, 0);
	if (!cf) {
		free(mem);
		rz_core_free(core);
		mu_fail("open malloc");
		return false;
	}
	rz_core_bin_load(core, "malloc://8192", 0);
	rz_io_write_at(core->io, 0, mem, DELPHI_TEST_MEM_SIZE);
	free(mem);

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_delphi";
		rz_bin_open_io(bin, &opt);
		bf = rz_bin_cur(bin);
	}
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 32);
	rz_config_set_string(core->config, "analysis.arch", "x86");
	rz_analysis_set_bits(core->analysis, 32);
	mu_assert_notnull(bf, "bf");
	mu_assert_notnull(bf->o, "bf->o");

	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	RzBinSection *code = RZ_NEW0(RzBinSection);
	if (!bf->o->sections || !code) {
		rz_bin_section_free(code);
		rz_core_free(core);
		mu_fail("alloc section");
		return false;
	}
	code->name = rz_str_dup("CODE");
	code->vaddr = DELPHI_TEST_CODE_VA;
	code->paddr = DELPHI_TEST_CODE_VA;
	code->vsize = DELPHI_TEST_CODE_SIZE;
	code->size = DELPHI_TEST_CODE_SIZE;
	code->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, code);

	rz_analysis_rtti_delphi(core->analysis);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "TNode"), "TNode class recovered");

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *bt = rz_type_db_get_base_type(typedb, "TNode");
	mu_assert_notnull(bt, "TNode struct registered in typedb");
	mu_assert_eq(bt->kind, RZ_BASE_TYPE_KIND_STRUCT, "TNode is a struct");
	mu_assert_eq(rz_vector_len(&bt->struct_data.members), 2, "self-referential TNode kept all 2 published fields");
	const RzTypeStructMember *m0 = rz_vector_index_ptr(&bt->struct_data.members, 0);
	const RzTypeStructMember *m1 = rz_vector_index_ptr(&bt->struct_data.members, 1);
	mu_assert_streq(m0->name, "Next", "first member is Next");
	mu_assert_eq(m0->offset, 4, "Next offset is 4");
	mu_assert_eq(m0->type->kind, RZ_TYPE_KIND_POINTER, "Next is pointer type");
	mu_assert_streq(m1->name, "Prev", "second member is Prev");
	mu_assert_eq(m1->offset, 8, "Prev offset is 8");

	RzVector *methods = rz_analysis_class_method_get_all(core->analysis, "TNode");
	mu_assert_notnull(methods, "TNode methods retrieved");
	bool found_comma_method = false;
	RzAnalysisMethod *meth;
	rz_vector_foreach (methods, meth) {
		if (meth->addr == DELPHI_TEST_METHOD_VA && meth->real_name && RZ_STR_EQ(meth->real_name, generic_method)) {
			found_comma_method = true;
		}
	}
	rz_vector_free(methods);
	mu_assert_true(found_comma_method, "generic Delphi method with comma round-tripped through SDB");

	rz_core_free(core);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_delphi_self_referential_fields_and_comma_method);
	return tests_passed != tests_run;
}

mu_main(all_tests)
