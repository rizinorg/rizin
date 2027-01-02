// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool has_base(RzAnalysis *analysis, const char *cls, const char *base_name, ut64 expected_offset) {
	RzVector *bases = rz_analysis_class_base_get_all(analysis, cls);
	if (!bases) {
		return false;
	}
	bool found = false;
	RzAnalysisBaseClass *b;
	rz_vector_foreach (bases, b) {
		if (b->class_name && !strcmp(b->class_name, base_name) && b->offset == expected_offset) {
			found = true;
			break;
		}
	}
	rz_vector_free(bases);
	return found;
}

static bool has_method(RzAnalysis *analysis, const char *cls, ut64 addr, const char *name_substr) {
	RzVector *methods = rz_analysis_class_method_get_all(analysis, cls);
	if (!methods) {
		return false;
	}
	bool found = false;
	RzAnalysisMethod *m;
	rz_vector_foreach (methods, m) {
		if (m->addr == addr && (!name_substr || (m->name && strstr(m->name, name_substr)))) {
			found = true;
			break;
		}
	}
	rz_vector_free(methods);
	return found;
}

static bool has_method_with_offset(RzAnalysis *analysis, const char *cls, ut64 addr, st64 expected_offset) {
	RzVector *methods = rz_analysis_class_method_get_all(analysis, cls);
	if (!methods) {
		return false;
	}
	bool found = false;
	RzAnalysisMethod *m;
	rz_vector_foreach (methods, m) {
		if (m->addr == addr && m->vtable_offset == expected_offset) {
			found = true;
			break;
		}
	}
	rz_vector_free(methods);
	return found;
}

static bool has_vtable_size(RzAnalysis *analysis, const char *cls, ut64 addr, ut64 expected_size) {
	RzVector *vts = rz_analysis_class_vtable_get_all(analysis, cls);
	if (!vts) {
		return false;
	}
	bool found = false;
	RzAnalysisVTable *vt;
	rz_vector_foreach (vts, vt) {
		if (vt->addr == addr && vt->size == expected_size) {
			found = true;
			break;
		}
	}
	rz_vector_free(vts);
	return found;
}

static bool test_fpc_stripped_class_pascal(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/class_pascal", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open bins/elf/analysis/class_pascal");
	mu_assert_true(rz_core_bin_load(core, "bins/elf/analysis/class_pascal", UT64_MAX), "bin_load");

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	mu_assert_eq(obj->lang, RZ_BIN_LANGUAGE_PASCAL, "stripped FPC ELF detected as pascal via .fpcdata");

	rz_analysis_rtti_recover_all(core->analysis);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "TObject"), "TObject recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Polygon"), "Polygon recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Rectangle"), "Rectangle recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Triangle"), "Triangle recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TInterfacedObject"), "TInterfacedObject recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IUnknown"), "IUnknown interface recovered");

	mu_assert_true(has_base(core->analysis, "Polygon", "TObject", 0), "Polygon inherits TObject");
	mu_assert_true(has_base(core->analysis, "Rectangle", "Polygon", 0), "Rectangle inherits Polygon");
	mu_assert_true(has_base(core->analysis, "Triangle", "Polygon", 0), "Triangle inherits Polygon");
	mu_assert_true(has_base(core->analysis, "TInterfacedObject", "TObject", 0), "TInterfacedObject inherits TObject");
	mu_assert_true(has_base(core->analysis, "TInterfacedObject", "IUnknown", 0x10), "TInterfacedObject implements IUnknown @ +0x10");

	// Verify virtual method overrides for Polygon/Rectangle/Triangle
	mu_assert_true(has_method(core->analysis, "Polygon", 0x412e20, "Destroy"), "Polygon Destroy");
	mu_assert_true(has_method(core->analysis, "Polygon", 0x401200, "vmethod_0x68"), "Polygon::area");
	mu_assert_true(has_method(core->analysis, "Polygon", 0x401250, "vmethod_0x70"), "Polygon::sides");
	mu_assert_true(has_method(core->analysis, "Rectangle", 0x4012a0, "vmethod_0x68"), "Rectangle::area");
	mu_assert_true(has_method(core->analysis, "Rectangle", 0x401300, "vmethod_0x70"), "Rectangle::sides");
	mu_assert_true(has_method(core->analysis, "Triangle", 0x401350, "vmethod_0x68"), "Triangle::area");
	mu_assert_true(has_method(core->analysis, "Triangle", 0x4013d0, "vmethod_0x70"), "Triangle::sides");

	// Verify TInterfacedObject IUnknown interface thunk vtable + methods
	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, "TInterfacedObject");
	mu_assert_notnull(vts, "TInterfacedObject vtables");
	mu_assert_eq(rz_vector_len(vts), 2, "primary VMT + IUnknown interface vtable");
	rz_vector_free(vts);
	mu_assert_true(has_method(core->analysis, "TInterfacedObject", 0x423980, "IUnknown_QueryInterface"), "IUnknown QueryInterface thunk");

	rz_core_free(core);
	mu_end;
}

static bool test_fpc_unstripped_dwarf(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/efi/freepascal_test_dwarf", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open bins/efi/freepascal_test_dwarf");
	mu_assert_true(rz_core_bin_load(core, "bins/efi/freepascal_test_dwarf", UT64_MAX), "bin_load");

	rz_analysis_rtti_recover_all(core->analysis);

	mu_assert_true(rz_analysis_class_exists(core->analysis, "TObject"), "TObject recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TInterfacedObject"), "TInterfacedObject recovered");
	mu_assert_true(has_base(core->analysis, "TInterfacedObject", "IUnknown", 0x10), "TInterfacedObject implements IUnknown");

	rz_core_free(core);
	mu_end;
}

static bool test_fpc_interface_delegation_and_published_methods(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/class_pascal", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open class_pascal");
	mu_assert_true(rz_core_bin_load(core, "bins/elf/analysis/class_pascal", UT64_MAX), "bin_load");
	rz_config_set_b(core->config, "io.cache", true);

	// Patch Polygon VMT (0x426530) in cached .data to also exercise:
	// - published TMethodNameTable
	// - TInterfaceTable with etFieldValue (CORBA name), etStaticMethodResult (IDispatch GUID),
	//   etVirtualMethodResult (custom GUID), and direct FPC 2.x PVmt parent pointer on Rectangle.
	const ut64 scratch = 0x42f000;
	ut8 zero_block[512] = { 0 };
	mu_assert_true(rz_io_write_at(core->io, scratch, zero_block, sizeof(zero_block)), "clear scratch");

	// Published method table at scratch + 0x00: count=1, {name_ptr -> scratch+0x20, addr -> 0x401000}
	ut8 pub_tbl[20] = { 0 };
	rz_write_le32(pub_tbl, 1);
	rz_write_le64(pub_tbl + 4, scratch + 0x20);
	rz_write_le64(pub_tbl + 12, 0x401000);
	mu_assert_true(rz_io_write_at(core->io, scratch, pub_tbl, sizeof(pub_tbl)), "write pub_tbl");
	const ut8 pub_name[] = "\x09OnClicked";
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x20, pub_name, sizeof(pub_name) - 1), "write pub_name");

	// Interface strings / GUIDs
	const ut8 corba_str[] = "\x0bICorbaDummy";
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x40, corba_str, sizeof(corba_str) - 1), "write corba str");
	ut8 ptr_buf[8];
	rz_write_le64(ptr_buf, scratch + 0x40);
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x58, ptr_buf, 8), "write corba str ref");

	// IDispatch GUID at scratch + 0x60, ref at scratch + 0x70
	const ut8 idisp_guid[16] = {
		0x00, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
	};
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x60, idisp_guid, 16), "write idisp guid");
	rz_write_le64(ptr_buf, scratch + 0x60);
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x70, ptr_buf, 8), "write idisp guid ref");

	// Custom GUID at scratch + 0x80, ref at scratch + 0x90
	const ut8 custom_guid[16] = {
		0x78, 0x56, 0x34, 0x12, 0xcd, 0xab, 0xef, 0xbe,
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
	};
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x80, custom_guid, 16), "write custom guid");
	rz_write_le64(ptr_buf, scratch + 0x80);
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x90, ptr_buf, 8), "write custom guid ref");

	// TInterfaceTable at scratch + 0xa0: EntryCount = 6
	// Entry 0: etFieldValue (1) with non-zero upper 32-bit padding, IOffset = 0x18, IIDStrRef = scratch + 0x58 (ICorbaDummy)
	// Entry 1: etStaticMethodResult (3), IGetter = 0x401010, IIDRef = scratch + 0x70 (IDispatch)
	// Entry 2: etVirtualMethodResult (2), IGetter = 0xc8 (VMT slot 13 -> 0x401200), IIDRef = scratch + 0x90 (custom GUID)
	// Entry 3: self-named interface ("Polygon") -> must not create self-inheritance base
	// Entry 4: etStandard at scratch + 0x1e0 (2 slots, directly followed by Entry 5's vtable with no null separator)
	// Entry 5: etStandard at scratch + 0x1f0 (1 slot)
	const ut8 self_str[] = "\x07Polygon";
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x1b0, self_str, sizeof(self_str) - 1), "write self str");
	const ut8 adj_str1[] = "\x05IAdj1";
	const ut8 adj_str2[] = "\x05IAdj2";
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x1c0, adj_str1, sizeof(adj_str1) - 1), "write adj str 1");
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x1d0, adj_str2, sizeof(adj_str2) - 1), "write adj str 2");
	ut64 adj_vtables[4] = { 0x401020, 0x401030, 0x401040, 0 };
	ut8 adj_bytes[sizeof(adj_vtables)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(adj_vtables); i++) {
		rz_write_le64(adj_bytes + i * 8, adj_vtables[i]);
	}
	mu_assert_true(rz_io_write_at(core->io, scratch + 0x1e0, adj_bytes, sizeof(adj_bytes)), "write adjacent vtables");

	ut64 itbl[1 + 6 * 5] = {
		6,
		0,
		0,
		0x18,
		scratch + 0x58,
		1ULL | (0xdeadbeefULL << 32),
		scratch + 0x70,
		0,
		0x401010,
		0,
		3,
		scratch + 0x90,
		0,
		0xc8,
		0,
		2,
		0,
		0,
		0xc9, // unaligned virtual getter -> ignored
		scratch + 0x1b0,
		2,
		0,
		scratch + 0x1e0,
		0x20,
		scratch + 0x1c0,
		0,
		0,
		scratch + 0x1f0,
		0x28,
		scratch + 0x1d0,
		0,
	};
	ut8 itbl_bytes[sizeof(itbl)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(itbl); i++) {
		rz_write_le64(itbl_bytes + i * 8, itbl[i]);
	}
	mu_assert_true(rz_io_write_at(core->io, scratch + 0xa0, itbl_bytes, sizeof(itbl_bytes)), "write intf table");

	// Patch Polygon VMT vMethodTable (+0x28) and vIntfTable (+0x50), and Rectangle vParent (+0x10) to direct PVmt 0x426530
	rz_write_le64(ptr_buf, scratch);
	mu_assert_true(rz_io_write_at(core->io, 0x426530 + 0x28, ptr_buf, 8), "patch Polygon vMethodTable");
	rz_write_le64(ptr_buf, scratch + 0xa0);
	mu_assert_true(rz_io_write_at(core->io, 0x426530 + 0x50, ptr_buf, 8), "patch Polygon vIntfTable");
	rz_write_le64(ptr_buf, 0x426530);
	mu_assert_true(rz_io_write_at(core->io, 0x426620 + 0x10, ptr_buf, 8), "patch Rectangle direct PVmt");

	rz_analysis_rtti_pascal(core->analysis);

	mu_assert_true(has_base(core->analysis, "Rectangle", "Polygon", 0), "direct FPC 2.x PVmt parent resolved");
	mu_assert_true(has_method(core->analysis, "Polygon", 0x401000, "OnClicked"), "published method OnClicked recovered");
	mu_assert_true(has_base(core->analysis, "Polygon", "ICorbaDummy", 0x18), "etFieldValue CORBA delegation offset");
	mu_assert_true(has_base(core->analysis, "Polygon", "IDispatch", 0), "etStaticMethodResult IDispatch base");
	mu_assert_true(has_method(core->analysis, "Polygon", 0x401010, "IDispatch_delegate_getter"), "static interface delegation getter recovered");
	mu_assert_true(has_base(core->analysis, "Polygon", "Interface_12345678_abcd_beef", 0), "etVirtualMethodResult custom GUID base");
	mu_assert_true(has_method(core->analysis, "Interface_12345678_abcd_beef", 0x401200, "Interface_12345678_abcd_beef_delegate_getter"), "virtual interface delegation getter recovered");
	mu_assert_true(has_method_with_offset(core->analysis, "Interface_12345678_abcd_beef", 0x401200, 0x68), "virtual delegation vtable_offset relative to vtable_addr");
	mu_assert_false(has_base(core->analysis, "Polygon", "Polygon", 0), "self-inheritance cycle skipped");
	mu_assert_true(has_vtable_size(core->analysis, "Polygon", scratch + 0x1e0, 16), "first adjacent etStandard vtable stops at second");
	mu_assert_true(has_vtable_size(core->analysis, "Polygon", scratch + 0x1f0, 8), "second adjacent etStandard vtable has 1 slot");

	rz_core_free(core);
	mu_end;
}

static bool test_fpc_scan_bounds_and_word_size(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/class_pascal", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open class_pascal");
	mu_assert_true(rz_core_bin_load(core, "bins/elf/analysis/class_pascal", UT64_MAX), "bin_load");

	// 16-bit target is gated out without scanning or recovering classes
	rz_config_set_i(core->config, "asm.bits", 16);
	rz_analysis_rtti_pascal(core->analysis);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "TObject"), "16-bit word_size rejected");
	rz_config_set_i(core->config, "asm.bits", 64);

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *sections = obj->sections;
	mu_assert_notnull(sections, "sections");

	// Map 0xfff bytes ending at UT64_MAX so the scan loop exercises the top-of-address-space boundary
	mu_assert_notnull(rz_io_map_add(core->io, fh->fd, RZ_PERM_R, 0, 0xfffffffffffff000ULL, 0xfff), "map high section");
	RzBinSection *high = RZ_NEW0(RzBinSection);
	mu_assert_notnull(high, "alloc high section");
	high->name = rz_str_dup(".high");
	high->perm = RZ_PERM_R;
	high->vaddr = 0xfffffffffffff000ULL;
	high->size = 0xfff;
	high->vsize = 0xfff;
	rz_pvector_push(sections, high);

	RzBinSection *ovf = RZ_NEW0(RzBinSection);
	mu_assert_notnull(ovf, "alloc ovf section");
	ovf->name = rz_str_dup(".ovf");
	ovf->perm = RZ_PERM_R;
	ovf->vaddr = 0xfffffffffffff000ULL;
	ovf->size = 0x1000;
	ovf->vsize = 0x1000;
	rz_pvector_push(sections, ovf);

	RzBinSection *huge_bss = RZ_NEW0(RzBinSection);
	mu_assert_notnull(huge_bss, "alloc huge bss section");
	huge_bss->name = rz_str_dup(".huge_bss");
	huge_bss->perm = RZ_PERM_R;
	huge_bss->vaddr = 0x10000000ULL;
	huge_bss->size = 0;
	huge_bss->vsize = 1ULL << 40;
	rz_pvector_push(sections, huge_bss);

	rz_analysis_rtti_pascal(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TObject"), "normal classes still recovered");

	rz_core_free(core);
	mu_end;
}

static bool test_fpc_multichunk_boundary_vmt(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/elf/analysis/class_pascal", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open class_pascal");
	mu_assert_true(rz_core_bin_load(core, "bins/elf/analysis/class_pascal", UT64_MAX), "bin_load");

	// Map a 128 KiB readable section with a TVmt straddling the 64 KiB chunk boundary
	const ut64 base = 0x500000;
	const ut64 sec_sz = 128 * 1024;
	RzIODesc *mdesc = rz_io_open_at(core->io, "malloc://131072", RZ_PERM_RW, 0, base, NULL);
	mu_assert_notnull(mdesc, "map 128 KiB buffer");
	ut8 fill[4096];
	memset(fill, 0x33, sizeof(fill));
	for (ut64 off = 0; off < sec_sz; off += sizeof(fill)) {
		mu_assert_true(rz_io_write_at(core->io, base + off, fill, sizeof(fill)), "fill chunk");
	}
	const ut64 name_addr = base + 65536 + 0x200;
	const ut8 cls_name[] = "\x0cTBoundaryObj";
	mu_assert_true(rz_io_write_at(core->io, name_addr, cls_name, sizeof(cls_name) - 1), "write short string");

	const ut64 vmt_addr = base + 65536 - 16;
	ut8 vmt[14 * 8] = { 0 };
	rz_write_le64(vmt + 0 * 8, 0x20); // InstanceSize
	rz_write_le64(vmt + 1 * 8, (ut64)(-(st64)0x20)); // -InstanceSize
	rz_write_le64(vmt + 3 * 8, name_addr); // ClassName
	rz_write_le64(vmt + 12 * 8, 0x412e20); // Destroy (executable .text in class_pascal)
	rz_write_le64(vmt + 13 * 8, 0); // terminator
	mu_assert_true(rz_io_write_at(core->io, vmt_addr, vmt, sizeof(vmt)), "write boundary TVmt");

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *sections = obj->sections;
	mu_assert_notnull(sections, "sections");

	RzBinSection *big = RZ_NEW0(RzBinSection);
	mu_assert_notnull(big, "alloc big section");
	big->name = rz_str_dup(".fpc_big");
	big->perm = RZ_PERM_R;
	big->vaddr = base;
	big->size = sec_sz;
	big->vsize = sec_sz;
	rz_pvector_push(sections, big);

	rz_analysis_rtti_pascal(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "TBoundaryObj"), "boundary TVmt class recovered");
	mu_assert_true(has_method(core->analysis, "TBoundaryObj", 0x412e20, "Destroy"), "boundary TVmt Destroy method recovered");

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_fpc_stripped_class_pascal);
	mu_run_test(test_fpc_unstripped_dwarf);
	mu_run_test(test_fpc_interface_delegation_and_published_methods);
	mu_run_test(test_fpc_scan_bounds_and_word_size);
	mu_run_test(test_fpc_multichunk_boundary_vmt);
	return tests_passed != tests_run;
}

mu_main(all_tests)
