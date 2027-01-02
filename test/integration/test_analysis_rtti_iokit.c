// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "../unit/minunit.h"

static bool has_base(RzAnalysis *analysis, const char *cls, const char *base_name) {
	RzVector *bases = rz_analysis_class_base_get_all(analysis, cls);
	if (!bases) {
		return false;
	}
	bool found = false;
	RzAnalysisBaseClass *b;
	rz_vector_foreach (bases, b) {
		if (b->class_name && !strcmp(b->class_name, base_name)) {
			found = true;
			break;
		}
	}
	rz_vector_free(bases);
	return found;
}

static bool has_method(RzAnalysis *analysis, const char *cls, ut64 addr, const char *substr) {
	RzVector *methods = rz_analysis_class_method_get_all(analysis, cls);
	if (!methods) {
		return false;
	}
	bool found = false;
	RzAnalysisMethod *m;
	rz_vector_foreach (methods, m) {
		if (m->addr == addr && (!substr || (m->name && strstr(m->name, substr)))) {
			found = true;
			break;
		}
	}
	rz_vector_free(methods);
	return found;
}

static bool verify_iokit_kext(const char *path, ut64 expected_vt, ut64 expected_getmc, ut64 expected_mcvt) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, path, RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open IOKitTest kext");
	mu_assert_true(rz_core_bin_load(core, path, UT64_MAX), "bin_load");

	rz_analysis_rtti_recover_all(core->analysis);

	const char *cls = "com_MyCompany_driver_MyDriver";
	const char *mc_cls = "com_MyCompany_driver_MyDriver::MetaClass";
	mu_assert_true(rz_analysis_class_exists(core->analysis, cls), "driver class recovered");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IOService"), "IOService superclass created");
	mu_assert_true(has_base(core->analysis, cls, "IOService"), "driver inherits IOService");

	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, cls);
	mu_assert_notnull(vts, "driver vtables");
	mu_assert_eq(rz_vector_len(vts), 1, "driver has 1 primary vtable");
	RzAnalysisVTable *vt = rz_vector_index_ptr(vts, 0);
	mu_assert_eq(vt->addr, expected_vt, "driver vtable address");
	mu_assert_true(vt->size >= 8 * 8, "driver vtable spans inherited + local slots");
	rz_vector_free(vts);

	mu_assert_true(has_method(core->analysis, cls, expected_getmc, "getMetaClass"), "getMetaClass method recovered");

	mu_assert_true(rz_analysis_class_exists(core->analysis, mc_cls), "MetaClass class recovered");
	mu_assert_true(has_base(core->analysis, mc_cls, "OSMetaClass"), "MetaClass inherits OSMetaClass");
	RzVector *mcvts = rz_analysis_class_vtable_get_all(core->analysis, mc_cls);
	mu_assert_notnull(mcvts, "MetaClass vtables");
	mu_assert_eq(rz_vector_len(mcvts), 1, "MetaClass has 1 vtable");
	RzAnalysisVTable *mcvt = rz_vector_index_ptr(mcvts, 0);
	mu_assert_eq(mcvt->addr, expected_mcvt, "MetaClass vtable address");
	rz_vector_free(mcvts);

	rz_core_free(core);
	return true;
}

static bool test_iokit_x86_64(void) {
	mu_assert_true(verify_iokit_kext("bins/mach0/IOKitTest-x86_64.kext/Contents/MacOS/IOKitTest",
			       0x1040, 0xc00, 0x18a8),
		"IOKitTest-x86_64 recovery");
	mu_end;
}

static bool test_iokit_arm64(void) {
	mu_assert_true(verify_iokit_kext("bins/mach0/IOKitTest-arm64.kext/Contents/MacOS/IOKitTest",
			       0xc080, 0x41f8, 0xc918),
		"IOKitTest-arm64 recovery");
	mu_end;
}

static bool test_iokit_arm64e(void) {
	mu_assert_true(verify_iokit_kext("bins/mach0/IOKitTest-arm64e.kext/Contents/MacOS/IOKitTest",
			       0xc080, 0x422c, 0xc918),
		"IOKitTest-arm64e recovery");
	mu_end;
}

static bool test_iokit_non_iokit_macho_noop(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/mach0/mach0-x86-64", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open non-IOKit mach0");
	mu_assert_true(rz_core_bin_load(core, "bins/mach0/mach0-x86-64", UT64_MAX), "bin_load");
	mu_assert_false(rz_analysis_rtti_iokit(core->analysis), "non-IOKit mach0 returns false");
	rz_core_free(core);
	mu_end;
}

static bool test_iokit_userland_cpp_itanium_preserved(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *fh = rz_core_file_open(core, "bins/mach0/arm64-class-inherit", RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open userland C++ mach0");
	mu_assert_true(rz_core_bin_load(core, "bins/mach0/arm64-class-inherit", UT64_MAX), "bin_load");
	mu_assert_false(rz_analysis_rtti_iokit(core->analysis), "userland C++ mach0 returns false");
	rz_analysis_rtti_recover_all(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Mammal"), "Itanium RTTI Mammal preserved");
	mu_assert_true(has_base(core->analysis, "Cat", "Mammal"), "Itanium RTTI Cat: Mammal preserved");
	rz_core_free(core);
	mu_end;
}

static bool test_iokit_io_ff_false(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	core->io->ff = false;
	const char *path = "bins/mach0/IOKitTest-x86_64.kext/Contents/MacOS/IOKitTest";
	RzCoreFile *fh = rz_core_file_open(core, path, RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open IOKitTest kext");
	mu_assert_true(rz_core_bin_load(core, path, UT64_MAX), "bin_load");
	mu_assert_true(rz_analysis_rtti_iokit(core->analysis), "recovery succeeds with io->ff = false");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "com_MyCompany_driver_MyDriver"), "driver recovered");
	rz_core_free(core);
	mu_end;
}

static bool test_iokit_padding_and_overflow_bounds(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	const char *path = "bins/mach0/IOKitTest-x86_64.kext/Contents/MacOS/IOKitTest";
	RzCoreFile *fh = rz_core_file_open(core, path, RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open IOKitTest kext");
	mu_assert_true(rz_core_bin_load(core, path, UT64_MAX), "bin_load");

	// Zero 16 bytes immediately before the vtable header at 0x1030 so 0x1020..0x103f are all zero
	rz_config_set_b(core->config, "io.cache", true);
	ut8 zeros[16] = { 0 };
	mu_assert_true(rz_io_write_at(core->io, 0x1020, zeros, sizeof(zeros)), "write zero padding");
	ut8 check[16] = { 0 };
	memset(check, 0xaa, sizeof(check));
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x1020, check, sizeof(check)), "read back zero padding");
	mu_assert_eq(memcmp(check, zeros, sizeof(zeros)), 0, "zero padding active in IO cache");

	// Inject a near-UT64_MAX section and a huge zerofill section to verify overflow and scan-bound safety
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *sections = (RzPVector *)rz_bin_object_get_sections_all(obj);
	mu_assert_notnull(sections, "sections");

	RzBinSection *wrap_sec = rz_bin_section_new("9.__DATA.__const");
	mu_assert_notnull(wrap_sec, "wrap_sec");
	wrap_sec->vaddr = UT64_MAX - 0x7f;
	wrap_sec->vsize = 0x7f;
	wrap_sec->size = 0x7f;
	wrap_sec->perm = RZ_PERM_R;
	rz_pvector_insert(sections, 0, wrap_sec);

	RzBinSection *bss_sec = rz_bin_section_new("10.__DATA.__const");
	mu_assert_notnull(bss_sec, "bss_sec");
	bss_sec->vaddr = 0x100000;
	bss_sec->vsize = UT64_MAX - 0x200000;
	bss_sec->size = 0;
	bss_sec->perm = RZ_PERM_R | RZ_PERM_W;
	rz_pvector_insert(sections, 0, bss_sec);

	mu_assert_true(rz_analysis_rtti_iokit(core->analysis), "recovery terminates and succeeds");
	rz_pvector_remove_at(sections, 0);
	rz_pvector_remove_at(sections, 0);
	rz_bin_section_free(bss_sec);
	rz_bin_section_free(wrap_sec);
	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, "com_MyCompany_driver_MyDriver");
	mu_assert_notnull(vts, "driver vtables");
	mu_assert_eq(rz_vector_len(vts), 1, "driver has 1 primary vtable");
	RzAnalysisVTable *vt = rz_vector_index_ptr(vts, 0);
	mu_assert_eq(vt->addr, 0x1040, "vtable address not shifted by leading zero padding");
	rz_vector_free(vts);

	rz_core_free(core);
	mu_end;
}

static bool test_iokit_multichunk_boundary_scan(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	const char *path = "bins/mach0/IOKitTest-x86_64.kext/Contents/MacOS/IOKitTest";
	RzCoreFile *fh = rz_core_file_open(core, path, RZ_PERM_R, 0);
	mu_assert_notnull(fh, "open IOKitTest kext");
	mu_assert_true(rz_core_bin_load(core, path, UT64_MAX), "bin_load");

	// Map a 128 KiB synthetic __const section before existing sections with a valid
	// vtable straddling the 64 KiB chunk boundary (w0/w1 in chunk 0, slots in chunk 1).
	const ut64 base = 0x200000;
	const ut64 sec_sz = 128 * 1024;
	RzIODesc *mdesc = rz_io_open_at(core->io, "malloc://131072", RZ_PERM_RW, 0, base, NULL);
	mu_assert_notnull(mdesc, "map 128 KiB buffer");
	ut8 fill[4096];
	memset(fill, 0x11, sizeof(fill));
	for (ut64 off = 0; off < sec_sz; off += sizeof(fill)) {
		mu_assert_true(rz_io_write_at(core->io, base + off, fill, sizeof(fill)), "fill chunk");
	}
	const ut64 hdr_addr = base + 65536 - 16;
	const ut64 expected_vt = base + 65536;
	ut8 vt_buf[12 * 8] = { 0 };
	for (size_t i = 2; i < 12; i++) {
		rz_write_le64(vt_buf + i * 8, 0xc00); // IOKitTest x86_64 getMetaClass()
	}
	mu_assert_true(rz_io_write_at(core->io, hdr_addr, vt_buf, sizeof(vt_buf)), "write boundary vtable");

	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzPVector *sections = (RzPVector *)rz_bin_object_get_sections_all(obj);
	mu_assert_notnull(sections, "sections");

	RzBinSection *big_sec = rz_bin_section_new("0.__DATA.__const");
	mu_assert_notnull(big_sec, "big_sec");
	big_sec->vaddr = base;
	big_sec->vsize = sec_sz;
	big_sec->size = sec_sz;
	big_sec->perm = RZ_PERM_R;
	rz_pvector_insert(sections, 0, big_sec);

	mu_assert_true(rz_analysis_rtti_iokit(core->analysis), "multichunk recovery succeeds");
	rz_pvector_remove_at(sections, 0);
	rz_bin_section_free(big_sec);

	RzVector *vts = rz_analysis_class_vtable_get_all(core->analysis, "com_MyCompany_driver_MyDriver");
	mu_assert_notnull(vts, "driver vtables");
	mu_assert_eq(rz_vector_len(vts), 1, "driver has 1 primary vtable");
	RzAnalysisVTable *vt = rz_vector_index_ptr(vts, 0);
	mu_assert_eq(vt->addr, expected_vt, "vtable straddling 64 KiB boundary recovered");
	rz_vector_free(vts);

	rz_core_free(core);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_iokit_x86_64);
	mu_run_test(test_iokit_arm64);
	mu_run_test(test_iokit_arm64e);
	mu_run_test(test_iokit_non_iokit_macho_noop);
	mu_run_test(test_iokit_userland_cpp_itanium_preserved);
	mu_run_test(test_iokit_io_ff_false);
	mu_run_test(test_iokit_padding_and_overflow_bounds);
	mu_run_test(test_iokit_multichunk_boundary_scan);
	return tests_passed != tests_run;
}

mu_main(all_tests)
