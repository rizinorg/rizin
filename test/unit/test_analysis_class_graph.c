// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_analysis.h>
#include <rz_endian.h>
#include <rz_util.h>
#include <rz_util/rz_graph_drawable.h>
#include "minunit.h"

bool test_inherit_graph_creation() {
	RzCore *core = rz_core_new();
	rz_core_cmd0(core, "ac A");
	rz_core_cmd0(core, "ac B");
	rz_core_cmd0(core, "ac C");
	rz_core_cmd0(core, "ac D");
	rz_core_cmd0(core, "acb B A");
	rz_core_cmd0(core, "acb C A");
	rz_core_cmd0(core, "acb D B");
	rz_core_cmd0(core, "acb D C");
	RzGraph *graph = rz_analysis_class_get_inheritance_graph(core->analysis);
	mu_assert_notnull(graph, "Couldn't create the graph");
	mu_assert_eq(rz_graph_count_nodes(graph), 4, "Wrong node count");

	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_graph_get_nodes(graph, &iter), "get_nodes iterator");
	RzGraphNode *node;
	int i = 0;
	rz_iterator_foreach(&iter, node) {
		const RzGraphNodeInfo *info = rz_graph_node_get_data(node);
		switch (i++) {
		case 0:
			mu_assert_streq(info->def.title, "A", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 2, "Wrong node out-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter A");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "B", "Wrong node name");
						break;
					case 1:
						mu_assert_streq(out_info->def.title, "C", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 1:
			mu_assert_streq(info->def.title, "B", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter B");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 2:
			mu_assert_streq(info->def.title, "C", "Wrong node name");
			mu_assert_eq(rz_graph_out_degree(graph, node), 1, "Wrong node out-nodes");
			mu_assert_eq(rz_graph_in_degree(graph, node), 1, "Wrong node in-nodes");
			{
				RzIterator out_iter = (RzIterator){ 0 };
				mu_assert_true(rz_graph_out_neighbors(graph, node, &out_iter), "out_neighbors iter C");
				RzGraphNode *out_node;
				int j = 0;
				rz_iterator_foreach(&out_iter, out_node) {
					const RzGraphNodeInfo *out_info = rz_graph_node_get_data(out_node);
					switch (j++) {
					case 0:
						mu_assert_streq(out_info->def.title, "D", "Wrong node name");
						break;
					}
				}
				rz_iterator_fini(&out_iter);
			}
			break;
		case 3:
			mu_assert_streq(info->def.title, "D", "Wrong node name");
			mu_assert_eq(rz_graph_in_degree(graph, node), 2, "Wrong node in-nodes");
			break;
		default:
			break;
		}
	}
	rz_iterator_fini(&iter);

	rz_core_free(core);
	rz_graph_free(graph);
	mu_end;
}

#define TEST_RTTI_BASE      0x1000
#define TEST_RTTI_CODE_SIZE 0x800
#define TEST_RTTI_DATA_BASE 0x1800
#define TEST_RTTI_DATA_SIZE 0x800
#define TEST_RTTI_IMG_SIZE  (TEST_RTTI_CODE_SIZE + TEST_RTTI_DATA_SIZE)
#define TEST_DELPHI_D2009   22
#define TEST_DELPHI_XE64    25
#define TEST_DELPHI_TK_CLS  7

static RzBinObject *attach_test_sections(RzCore *core, RzBinSection *sec0, RzBinSection *sec1) {
	RzBinFile *bf = RZ_NEW0(RzBinFile);
	RzBinObject *obj = RZ_NEW0(RzBinObject);
	if (!bf || !obj) {
		free(bf);
		free(obj);
		return NULL;
	}
	obj->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	rz_pvector_push(obj->sections, sec0);
	rz_pvector_push(obj->sections, sec1);
	bf->o = obj;
	bf->rbin = core->bin;
	core->bin->cur = bf;
	rz_list_append(core->bin->binfiles, bf);
	return obj;
}

static void write_short_str(ut8 *img, size_t off, const char *s) {
	size_t len = strlen(s);
	img[off] = (ut8)len;
	memcpy(img + off + 1, s, len);
}

bool test_rtti_delphi_32_and_64(void) {
	// 32-bit Delphi 2009+ VMT: TObject (parent) and TForm (child + published method + virtual)
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core 32");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RWX, TEST_RTTI_BASE);
	mu_assert_notnull(cf, "open malloc");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, TEST_RTTI_BASE, TEST_RTTI_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 32);

	RzBinSection *s_code = RZ_NEW0(RzBinSection);
	s_code->name = rz_str_dup("CODE");
	s_code->vaddr = TEST_RTTI_BASE;
	s_code->vsize = TEST_RTTI_CODE_SIZE;
	s_code->perm = RZ_PERM_RX;

	RzBinSection *s_rsrc = RZ_NEW0(RzBinSection);
	s_rsrc->name = rz_str_dup(".rsrc");
	s_rsrc->vaddr = TEST_RTTI_DATA_BASE;
	s_rsrc->vsize = TEST_RTTI_DATA_SIZE;
	s_rsrc->perm = RZ_PERM_R;
	mu_assert_notnull(attach_test_sections(core, s_code, s_rsrc), "attach sections 32");

	ut8 img[TEST_RTTI_IMG_SIZE];
	memset(img, 0, sizeof(img));

	// Code targets inside CODE
	const ut64 addr_destroy = TEST_RTTI_BASE + 0x010;
	const ut64 addr_vmethod0 = TEST_RTTI_BASE + 0x020;
	const ut64 addr_pub_click = TEST_RTTI_BASE + 0x030;
	img[0x010] = 0xc3;
	img[0x020] = 0xc3;
	img[0x030] = 0xc3;

	// Strings & TTypeInfo
	const size_t off_str_tobj = 0x080;
	const size_t off_str_tform = 0x0a0;
	const size_t off_ti_tform = 0x0c0;
	const size_t off_parent_ptr = 0x0f0;
	const size_t off_mtab_tform = 0x100;
	write_short_str(img, off_str_tobj, "TObject");
	write_short_str(img, off_str_tform, "TForm");
	img[off_ti_tform] = TEST_DELPHI_TK_CLS;
	write_short_str(img, off_ti_tform + 1, "TForm");

	// TObject VMT header at 0x1200 (self_ptr -> 0x1200 + 22*4 = 0x1258)
	const size_t off_tobj = 0x200;
	const ut64 vmt_tobj = TEST_RTTI_BASE + off_tobj + TEST_DELPHI_D2009 * 4;
	rz_write_at_le32(img, (ut32)vmt_tobj, off_tobj + 0 * 4);
	rz_write_at_le32(img, (ut32)(TEST_RTTI_BASE + off_str_tobj), off_tobj + 8 * 4);
	rz_write_at_le32(img, 4, off_tobj + 9 * 4);
	rz_write_at_le32(img, (ut32)addr_destroy, off_tobj + (TEST_DELPHI_D2009 - 1) * 4);

	// Parent pointer indirection slot holding vmt_tobj
	rz_write_at_le32(img, (ut32)vmt_tobj, off_parent_ptr);

	// Published method table for TForm: count=1, entry(size, code_addr, ShortString "Button1Click")
	const char *pub_name = "Button1Click";
	const ut16 entry_sz = (ut16)(2 + 4 + 1 + strlen(pub_name));
	rz_write_at_le16(img, 1, off_mtab_tform);
	rz_write_at_le16(img, entry_sz, off_mtab_tform + 2);
	rz_write_at_le32(img, (ut32)addr_pub_click, off_mtab_tform + 4);
	write_short_str(img, off_mtab_tform + 8, pub_name);

	// TForm VMT header at 0x1300 (self_ptr -> 0x1300 + 22*4 = 0x1358)
	const size_t off_tform = 0x300;
	const ut64 vmt_tform = TEST_RTTI_BASE + off_tform + TEST_DELPHI_D2009 * 4;
	rz_write_at_le32(img, (ut32)vmt_tform, off_tform + 0 * 4);
	rz_write_at_le32(img, (ut32)(TEST_RTTI_BASE + off_ti_tform), off_tform + 4 * 4);
	rz_write_at_le32(img, (ut32)(TEST_RTTI_BASE + off_mtab_tform), off_tform + 6 * 4);
	rz_write_at_le32(img, (ut32)(TEST_RTTI_BASE + off_str_tform), off_tform + 8 * 4);
	rz_write_at_le32(img, 0x40, off_tform + 9 * 4);
	rz_write_at_le32(img, (ut32)(TEST_RTTI_BASE + off_parent_ptr), off_tform + 10 * 4);
	rz_write_at_le32(img, (ut32)addr_destroy, off_tform + (TEST_DELPHI_D2009 - 1) * 4);
	rz_write_at_le32(img, (ut32)addr_vmethod0, off_tform + TEST_DELPHI_D2009 * 4);

	mu_assert_true(rz_io_write_at(core->io, TEST_RTTI_BASE, img, sizeof(img)), "write delphi 32");
	rz_analysis_rtti_recover_all(core->analysis);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "TObject"), "TObject recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TForm"), "TForm recovered");
	mu_assert_true(rz_analysis_class_method_exists_by_addr(core->analysis, "TForm", addr_pub_click),
		"published method Button1Click recovered");
	mu_assert_true(rz_analysis_class_method_exists_by_addr(core->analysis, "TForm", addr_vmethod0),
		"virtual method vmethod_0 recovered");

	RzVector /*<RzAnalysisBaseClass>*/ *bases = rz_analysis_class_base_get_all(core->analysis, "TForm");
	mu_assert_notnull(bases, "TForm bases");
	mu_assert_eq(rz_vector_len(bases), 1, "TForm has 1 parent");
	RzAnalysisBaseClass *base0 = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(base0->class_name, "TObject", "TForm inherits from TObject");
	rz_vector_free(bases);

	rz_core_free(core);

	// 64-bit Delphi XE2+ VMT test
	core = rz_core_new();
	mu_assert_notnull(core, "core 64");
	cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RWX, TEST_RTTI_BASE);
	mu_assert_notnull(cf, "open malloc 64");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, TEST_RTTI_BASE, TEST_RTTI_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	RzBinSection *s_code64 = RZ_NEW0(RzBinSection);
	s_code64->name = rz_str_dup(".text");
	s_code64->vaddr = TEST_RTTI_BASE;
	s_code64->vsize = TEST_RTTI_CODE_SIZE;
	s_code64->perm = RZ_PERM_RX;

	RzBinSection *s_data64 = RZ_NEW0(RzBinSection);
	s_data64->name = rz_str_dup(".itext");
	s_data64->vaddr = TEST_RTTI_DATA_BASE;
	s_data64->vsize = TEST_RTTI_DATA_SIZE;
	s_data64->perm = RZ_PERM_R;
	mu_assert_notnull(attach_test_sections(core, s_code64, s_data64), "attach sections 64");

	memset(img, 0, sizeof(img));
	img[0x010] = 0xc3;
	const size_t off_str64 = 0x080;
	write_short_str(img, off_str64, "TLoader64");
	const size_t off_vmt64 = 0x100;
	const ut64 vmt64_addr = TEST_RTTI_BASE + off_vmt64 + TEST_DELPHI_XE64 * 8;
	rz_write_at_le64(img, vmt64_addr, off_vmt64 + 0 * 8);
	rz_write_at_le64(img, TEST_RTTI_BASE + off_str64, off_vmt64 + 8 * 8);
	rz_write_at_le64(img, 0x20, off_vmt64 + 9 * 8);
	rz_write_at_le64(img, TEST_RTTI_BASE + 0x010, off_vmt64 + (TEST_DELPHI_XE64 - 1) * 8);

	mu_assert_true(rz_io_write_at(core->io, TEST_RTTI_BASE, img, sizeof(img)), "write delphi 64");
	rz_analysis_rtti_delphi(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TLoader64"), "64-bit TLoader64 recovered");

	rz_core_free(core);
	mu_end;
}

bool test_msvc_vtable_non_rdata_sections(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core msvc");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RWX, TEST_RTTI_BASE);
	mu_assert_notnull(cf, "open malloc msvc");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, TEST_RTTI_BASE, TEST_RTTI_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 32);
	rz_config_set_string(core->config, "analysis.cpp.abi", "msvc");

	RzBinSection *s_text = RZ_NEW0(RzBinSection);
	s_text->name = rz_str_dup(".text");
	s_text->vaddr = TEST_RTTI_BASE;
	s_text->vsize = TEST_RTTI_CODE_SIZE;
	s_text->perm = RZ_PERM_RX;

	RzBinSection *s_custom = RZ_NEW0(RzBinSection);
	s_custom->name = rz_str_dup(".const");
	s_custom->vaddr = TEST_RTTI_DATA_BASE;
	s_custom->vsize = TEST_RTTI_DATA_SIZE;
	s_custom->perm = RZ_PERM_R;
	s_custom->is_data = true;
	mu_assert_notnull(attach_test_sections(core, s_text, s_custom), "attach sections msvc");

	ut8 img[TEST_RTTI_IMG_SIZE];
	memset(img, 0, sizeof(img));
	// 0x1010: mov eax, 0x1820 (vtable address in .const)
	img[0x010] = 0xb8;
	rz_write_at_le32(img, TEST_RTTI_DATA_BASE + 0x20, 0x011);
	img[0x015] = 0xc3;
	// 0x1040: virtual method target in .text
	img[0x040] = 0xc3;
	// 0x1820: vtable entry pointing to 0x1040
	rz_write_at_le32(img, TEST_RTTI_BASE + 0x040, TEST_RTTI_CODE_SIZE + 0x20);

	mu_assert_true(rz_io_write_at(core->io, TEST_RTTI_BASE, img, sizeof(img)), "write msvc img");
	rz_analysis_xrefs_set(core->analysis, TEST_RTTI_BASE + 0x010, TEST_RTTI_DATA_BASE + 0x20, RZ_ANALYSIS_XREF_TYPE_DATA);

	RVTableContext ctx;
	mu_assert_true(rz_analysis_vtable_begin(core->analysis, &ctx), "vtable begin");
	RzList /*<RVTableInfo *>*/ *vtables = rz_analysis_vtable_search(&ctx);
	mu_assert_notnull(vtables, "vtable found in custom .const section");
	mu_assert_eq(rz_list_length(vtables), 1, "exactly 1 vtable");
	RVTableInfo *vt = rz_list_first_val(vtables);
	mu_assert_eq(vt->saddr, TEST_RTTI_DATA_BASE + 0x20, "vtable address matches");
	rz_list_free(vtables);

	rz_core_free(core);
	mu_end;
}

#undef TEST_RTTI_BASE
#undef TEST_RTTI_CODE_SIZE
#undef TEST_RTTI_DATA_BASE
#undef TEST_RTTI_DATA_SIZE
#undef TEST_RTTI_IMG_SIZE
#undef TEST_DELPHI_D2009
#undef TEST_DELPHI_XE64
#undef TEST_DELPHI_TK_CLS

int all_tests() {
	mu_run_test(test_inherit_graph_creation);
	mu_run_test(test_rtti_delphi_32_and_64);
	mu_run_test(test_msvc_vtable_non_rdata_sections);
	return tests_passed != tests_run;
}

mu_main(all_tests)
