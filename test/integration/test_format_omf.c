// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_core.h>
#include <rz_analysis.h>
#include <omf/omf_common.h>
#include <omf/omf96.h>
#include <omf/omf166.h>
#include <omf/omf51.h>
#include "../unit/minunit.h"

RZ_API bool rz_core_bin_apply_omf_debug(RZ_BORROW const RzCore *core,
	RZ_BORROW const RzBinFile *binfile);

/**
 * @brief Tests correct parsing of abbreviations and line information of DWARF3 C binary
 */
bool test_omf_get_idx(void) {
	const ut8 buf0[2] = { 0xfd, 0xff };
	const ut8 buf1[2] = { 0x40, 0xff };
	const ut8 buf2[3] = { 0xfc, 0x11, 0xff };
	const ut8 buf3[3] = { 0x7c, 0x11, 0xff };
	size_t offset0 = 0;
	size_t offset1 = 0;
	size_t offset2 = 0;
	size_t offset3 = 0;
	const ut16 x0 = omf_get_idx_offset(&buf0, sizeof(buf0), &offset0);
	mu_assert_eq(x0, 0, "Incorrect return");
	mu_assert_eq(offset0, 0, "Incorrect offset");
	const ut16 x1 = omf_get_idx_offset(&buf1, sizeof(buf1), &offset1);
	mu_assert_eq(x1, 0x40, "Incorrect return");
	mu_assert_eq(offset1, 1, "Incorrect offset");
	const ut16 x2 = omf_get_idx_offset(&buf2, sizeof(buf2), &offset2);
	mu_assert_eq(x2, 0x7c11, "Incorrect return");
	mu_assert_eq(offset2, 2, "Incorrect offset");
	const ut16 x3 = omf_get_idx_offset(&buf3, sizeof(buf3), &offset3);
	mu_assert_eq(x3, 0x7c, "Incorrect return");
	mu_assert_eq(offset3, 1, "Incorrect offset");
	mu_end;
}

/** Verify segment ordering and offsets whose difference cannot fit in int. */
bool test_omf_sort(void) {
	int retval = MU_PASSED;
	OMF_pes low = { .seg_idx = 1, .paddr = 0 };
	OMF_pes high = { .seg_idx = 1, .paddr = UT32_MAX };
	OMF_pes other = { .seg_idx = 2, .paddr = 0 };
	RzPVector *blocks = rz_pvector_new(NULL);
	mu_assert_notnull(blocks, "blocks vector");

	if (omf_cmp_pes(&low, &high, NULL) >= 0) {
		mu_cleanup_fail(cleanup, "low before high");
	}
	if (omf_cmp_pes(&high, &low, NULL) <= 0) {
		mu_cleanup_fail(cleanup, "high after low");
	}
	if (omf_cmp_pes(&low, &low, NULL) != 0) {
		mu_cleanup_fail(cleanup, "equal blocks");
	}

	rz_pvector_push(blocks, &other);
	rz_pvector_push(blocks, &high);
	rz_pvector_push(blocks, &low);
	rz_pvector_sort(blocks, omf_cmp_pes, NULL);

	if (rz_pvector_at(blocks, 0) != &low) {
		mu_cleanup_fail(cleanup, "first offset");
	}
	if (rz_pvector_at(blocks, 1) != &high) {
		mu_cleanup_fail(cleanup, "last offset in segment");
	}
	if (rz_pvector_at(blocks, 2) != &other) {
		mu_cleanup_fail(cleanup, "next segment");
	}
cleanup:
	rz_pvector_free(blocks);
	mu_cleanup_end;
}

/** Verify map cleanup when a data block references a missing OMF96 section.
 * Run under a leak checker to detect maps lost on this error path.
 */
bool test_omf96_maps_missing_section(void) {
	int retval = MU_PASSED;
	OMF1_1_sections section = { .vaddr = 0x1000 };
	OMF_lnames name = { .name = "DATA" };
	OMF_pes first = { .seg_idx = 1, .paddr = 0x20, .offset = 4, .size = 8 };
	OMF_pes last = { .seg_idx = 1, .paddr = 0x30, .offset = 16, .size = 4 };
	rz_bin_omf96_obj obj = { 0 };
	RzPVector *maps = NULL;
	obj.sections_vec = rz_pvector_new(NULL);
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.pe_vec = rz_pvector_new(NULL);
	if (!obj.sections_vec || !obj.lnames_vec || !obj.pe_vec) {
		mu_cleanup_fail(cleanup, "OMF96 vectors");
	}
	if (!rz_pvector_push(obj.sections_vec, &section) ||
		!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.pe_vec, &first) ||
		!rz_pvector_push(obj.pe_vec, &last)) {
		mu_cleanup_fail(cleanup, "populate OMF96 vectors");
	}

	maps = omf96_maps(&obj);
	if (!maps || rz_pvector_len(maps) != 2) {
		mu_cleanup_fail(cleanup, "maps for valid sections");
	}
	const RzBinMap *map = rz_pvector_at(maps, 0);
	if (!map || map->paddr != first.paddr || map->vaddr != section.vaddr + first.offset ||
		map->psize != first.size) {
		mu_cleanup_fail(cleanup, "first map contents");
	}
	rz_pvector_free(maps);

	// The second block has no section; the first map must also be freed.
	last.seg_idx = 2;
	maps = omf96_maps(&obj);
	if (maps) {
		mu_cleanup_fail(cleanup, "reject missing section");
	}

cleanup:
	rz_pvector_free(maps);
	rz_pvector_free(obj.pe_vec);
	rz_pvector_free(obj.lnames_vec);
	rz_pvector_free(obj.sections_vec);
	mu_cleanup_end;
}

/** Verify rejection and cleanup of a GRPDEF record with a zero name index.
 * Run under a leak checker to detect the group lost on this error path.
 */
bool test_omf96_grpdef_zero_index(void) {
	int retval = MU_PASSED;
	OMF_lnames name = { .name = "DGROUP" };
	OMF1_1_sections section = { .seg_name_idx = 0 };
	const ut8 valid[] = { OMF_GRPDEF, 4, 0, 1, 0xFF, 1, 0x61 };
	const ut8 invalid[] = { OMF_GRPDEF, 4, 0, 0, 0xFF, 1, 0x62 };
	OMF_record record = { .type = OMF_GRPDEF, .size = 4, .checksum = 0x61 };
	rz_bin_omf96_obj obj = { 0 };
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	obj.groups_vec = rz_pvector_new(free);
	if (!obj.lnames_vec || !obj.sections_vec || !obj.groups_vec) {
		mu_cleanup_fail(cleanup, "OMF96 vectors");
	}
	if (!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.sections_vec, &section)) {
		mu_cleanup_fail(cleanup, "populate OMF96 vectors");
	}
	if (!rz_bin_format_omf96_load_omf_content(&obj, &record, valid, 0, sizeof(valid)) ||
		rz_pvector_len(obj.groups_vec) != 1) {
		mu_cleanup_fail(cleanup, "load valid group");
	}
	const OMF_group *group = rz_pvector_at(obj.groups_vec, 0);
	if (!group || group->index != 1 || group->count != 1 || group->sections[0] != 1) {
		mu_cleanup_fail(cleanup, "valid group contents");
	}

	record.checksum = 0x62;
	if (rz_bin_format_omf96_load_omf_content(&obj, &record, invalid, 0, sizeof(invalid))) {
		mu_cleanup_fail(cleanup, "reject zero group index");
	}
	if (rz_pvector_len(obj.groups_vec) != 1 || rz_pvector_at(obj.groups_vec, 0) != group) {
		mu_cleanup_fail(cleanup, "preserve previously loaded group");
	}

cleanup:
	rz_pvector_free(obj.groups_vec);
	rz_pvector_free(obj.sections_vec);
	rz_pvector_free(obj.lnames_vec);
	mu_cleanup_end;
}

/** Verify OMF166 structure contents and release the returned tree. */
bool test_omf166_structure(void) {
	int retval = MU_PASSED;
	OMF_lnames name = { .name = "DATA" };
	OMF_sections first = { .SegmentNumber8 = 1, .offset = 16, .Seclen = 8, .Type = 1 };
	OMF_sections second = { .SegmentNumber8 = 2, .offset = 32, .Seclen = 4, .Type = 2 };
	rz_bin_omf166_obj obj = { .bits = 16, .cpu = CPU_C166 };
	RzStructuredData *info = NULL;
	char *text = NULL;
	RzJson *json = NULL;
	obj.interrupts = rz_vector_new(sizeof(ut64), NULL, NULL);
	obj.lnames_vec = rz_pvector_new(NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	if (!obj.interrupts || !obj.lnames_vec || !obj.sections_vec) {
		mu_cleanup_fail(cleanup, "OMF166 vectors");
	}
	if (!rz_pvector_push(obj.lnames_vec, &name) ||
		!rz_pvector_push(obj.sections_vec, &first) ||
		!rz_pvector_push(obj.sections_vec, &second)) {
		mu_cleanup_fail(cleanup, "populate OMF166 vectors");
	}
	info = omf166_structure(&obj);
	if (!info) {
		mu_cleanup_fail(cleanup, "OMF166 structure");
	}
	text = rz_structured_data_to_json(info);
	if (!text || !(json = rz_json_parse(text))) {
		mu_cleanup_fail(cleanup, "serialize OMF166 structure");
	}
	const RzJson *cpu = rz_json_get(json, "cpu");
	const RzJson *bits = rz_json_get(json, "bits");
	const RzJson *count = rz_json_get_path(json, ".omf166.num_sections");
	const RzJson *sections = rz_json_get_path(json, ".omf166.sections");
	if (!cpu || cpu->type != RZ_JSON_STRING || strcmp(cpu->str_value, "c166-generic") != 0 ||
		!bits || bits->type != RZ_JSON_INTEGER || bits->num.u_value != 16 ||
		!count || count->type != RZ_JSON_INTEGER || count->num.u_value != 2 ||
		!sections || sections->type != RZ_JSON_ARRAY || sections->children.count != 2) {
		mu_cleanup_fail(cleanup, "OMF166 metadata");
	}
	const RzJson *first_addr = rz_json_get_path(json, ".omf166.sections[0].vaddr");
	const RzJson *second_addr = rz_json_get_path(json, ".omf166.sections[1].vaddr");
	const RzJson *first_type = rz_json_get_path(json, ".omf166.sections[0].type");
	const RzJson *second_type = rz_json_get_path(json, ".omf166.sections[1].type");
	const RzJson *section_name = rz_json_get_path(json, ".omf166.sections[0].name");
	if (!first_addr || first_addr->type != RZ_JSON_INTEGER || first_addr->num.u_value != 0x10010 ||
		!second_addr || second_addr->type != RZ_JSON_INTEGER || second_addr->num.u_value != 0x20020 ||
		!first_type || first_type->type != RZ_JSON_STRING || strcmp(first_type->str_value, "DATA") ||
		!second_type || second_type->type != RZ_JSON_STRING || strcmp(second_type->str_value, "CODE") ||
		!section_name || section_name->type != RZ_JSON_STRING || strcmp(section_name->str_value, "DATA_DATA")) {
		mu_cleanup_fail(cleanup, "OMF166 section contents");
	}

cleanup:
	rz_json_free(json);
	free(text);
	rz_structured_data_free(info);
	rz_pvector_free(obj.sections_vec);
	rz_pvector_free(obj.lnames_vec);
	rz_vector_free(obj.interrupts);
	mu_cleanup_end;
}

/** Verify that OMF166 types with missing component lists are skipped.
 * Run under a leak checker to detect discarded struct and union base types.
 */
bool test_omf166_types_missing_components(void) {
	int retval = MU_PASSED;
	OMF_type components = { .index = 1, .descr_type = COMPONENT_LIST_DESCRIPTOR };
	OMF_type valid = {
		.index = 2,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = true,
			.tagname = "omf_valid",
			.member_ti = 1,
		},
	};
	OMF_type missing_struct = {
		.index = 3,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = true,
			.tagname = "omf_missing_struct",
			.member_ti = 0xFF,
		},
	};
	OMF_type missing_union = {
		.index = 4,
		.descr_type = STRUCT_UNION_DESCRIPTOR,
		.descriptor.struct_union = {
			.is_struct = false,
			.tagname = "omf_missing_union",
			.member_ti = 0xFF,
		},
	};
	rz_bin_omf166_obj obj = { .bits = 16, .modinfo = 1 };
	rz_bin_omf_base_obj base = {
		.target_obj = &obj,
		.get_bits = rz_bin_omf166_get_bits,
	};
	RzBinInfo info = { .rclass = "OMF166" };
	RzBinSourceLineInfo lines = { 0 };
	RzBinObject binobj = { .bin_obj = &base, .info = &info, .lines = &lines };
	RzBinFile binfile = { .o = &binobj };
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzBinFile *previous = core->bin->cur;
	obj.ht_types = ht_up_new(NULL, NULL);
	obj.sections_vec = rz_pvector_new(NULL);
	obj.blocks_vec = rz_pvector_new(NULL);
	if (!obj.ht_types || !obj.sections_vec || !obj.blocks_vec) {
		mu_cleanup_fail(cleanup, "OMF166 storage");
	}
	if (!ht_up_insert(obj.ht_types, components.index, &components) ||
		!ht_up_insert(obj.ht_types, valid.index, &valid) ||
		!ht_up_insert(obj.ht_types, missing_struct.index, &missing_struct) ||
		!ht_up_insert(obj.ht_types, missing_union.index, &missing_union)) {
		mu_cleanup_fail(cleanup, "populate OMF166 types");
	}
	if (!rz_config_set(core->config, "asm.arch", "c166")) {
		mu_cleanup_fail(cleanup, "select C166 architecture");
	}
	core->bin->cur = &binfile;
	if (!rz_core_bin_apply_omf_debug(core, &binfile)) {
		mu_cleanup_fail(cleanup, "apply OMF166 debug types");
	}
	const RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	const RzBaseType *loaded = rz_type_db_get_base_type(typedb, "omf_valid");
	if (!loaded || loaded->kind != RZ_BASE_TYPE_KIND_STRUCT) {
		mu_cleanup_fail(cleanup, "import type with a valid component list");
	}
	if (rz_type_db_get_base_type(typedb, "omf_missing_struct") ||
		rz_type_db_get_base_type(typedb, "omf_missing_union")) {
		mu_cleanup_fail(cleanup, "skip struct and union with missing component lists");
	}

cleanup:
	core->bin->cur = previous;
	ht_up_free(obj.ht_types);
	rz_pvector_free(obj.blocks_vec);
	rz_pvector_free(obj.sections_vec);
	rz_core_free(core);
	mu_cleanup_end;
}

/** Verify symbol lookup for segment addresses with bit 31 set. */
bool test_omf51_high_frame_address(void) {
	int retval = MU_PASSED;
	void **it;
	OMF_blocks block = {
		.FrameNumber = 0x8000,
		.BlockOffset16 = 0x1234,
		.BlockLength16 = 16,
	};
	OMF_symbol symbol = { .seg_idx = 0x8000, .offset = 0x1234 };
	const ut64 addr = 0x80001234;
	const ut64 next = 0x80001235;
	const ut64 previous = 0x80001233;
	const ut64 above_32_bits = 0x180001234;
	mu_assert_eq(find_symbol_by_vaddr(&addr, &symbol, NULL), 0, "matching address");
	mu_assert("next address", find_symbol_by_vaddr(&next, &symbol, NULL) > 0);
	mu_assert("previous address", find_symbol_by_vaddr(&previous, &symbol, NULL) < 0);
	mu_assert("full 64-bit address", find_symbol_by_vaddr(&above_32_bits, &symbol, NULL) > 0);

	rz_bin_omf51_obj obj = { 0 };
	obj.linnums_vec = rz_pvector_new(NULL);
	obj.blocks_vec = rz_pvector_new(NULL);
	obj.symbols_vec = rz_pvector_new(NULL);
	if (!obj.linnums_vec || !obj.blocks_vec || !obj.symbols_vec) {
		mu_cleanup_fail(cleanup, "OMF51 vectors");
	}
	if (!rz_pvector_push(obj.blocks_vec, &block) ||
		!rz_pvector_push(obj.symbols_vec, &symbol)) {
		mu_cleanup_fail(cleanup, "populate OMF51 vectors");
	}
	if (!rz_bin_format_omf51_post_init(&obj)) {
		mu_cleanup_fail(cleanup, "OMF51 post init");
	}
	if (rz_pvector_len(obj.symbols_vec) != 1 ||
		rz_pvector_at(obj.symbols_vec, 0) != &symbol || symbol.size != block.BlockLength16) {
		mu_cleanup_fail(cleanup, "update existing symbol at a high frame address");
	}

cleanup:
	// A failed lookup can append an allocated symbol; the original is on the stack.
	rz_pvector_foreach (obj.symbols_vec, it) {
		if (*it != &symbol) {
			free(*it);
		}
	}
	rz_pvector_free(obj.symbols_vec);
	rz_pvector_free(obj.blocks_vec);
	rz_pvector_free(obj.linnums_vec);
	mu_cleanup_end;
}

bool all_tests() {
	srand(time(0));
	mu_run_test(test_omf_get_idx);
	mu_run_test(test_omf_sort);
	mu_run_test(test_omf96_maps_missing_section);
	mu_run_test(test_omf96_grpdef_zero_index);
	mu_run_test(test_omf166_structure);
	mu_run_test(test_omf166_types_missing_components);
	mu_run_test(test_omf51_high_frame_address);
	return tests_passed != tests_run;
}

mu_main(all_tests)
