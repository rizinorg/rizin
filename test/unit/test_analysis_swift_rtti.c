// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_endian.h>
#include "minunit.h"

static bool test_swift5_metadata_parsing_and_rtti(void) {
	// Construct a minimal in-memory Swift 5+ binary layout:
	// 0x1000: .text (entry @ 0x1000, vtable method @ 0x1020, override @ 0x1040)
	// 0x2000: __swift5_types (2 entries: Base class @ 0x2100, Child class @ 0x2160)
	// 0x2020: __swift5_protos (1 entry: Proto @ 0x2200)
	// 0x2030: __swift5_proto (1 conformance: Child : Proto @ 0x2240)
	// 0x2040: __swift5_entry (rel32 -> 0x1000)
	// 0x2080: ModuleContextDescriptor ("Demo")
	// 0x2100: Base ClassDescriptor (HasVTable, 1 method @ 0x1020, 1 field "token")
	// 0x2160: Child ClassDescriptor (HasOverrideTable, 1 override -> Base @ 0x2100, impl 0x1040)
	// 0x2200: ProtocolDescriptor ("Runner", 2 reqs)
	// 0x2240: ConformanceDescriptor (Proto=0x2200, Type=0x2160, Witness=0x2280)
	// 0x2300: FieldDescriptor for Base (1 field "token" of type "SS")
	// 0x2400: strings
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const ut64 str_mod = 0x2400;
	const ut64 str_base = 0x2410;
	const ut64 str_child = 0x2420;
	const ut64 str_proto = 0x2430;
	const ut64 str_field = 0x2440;
	const ut64 str_tref = 0x2450;
	strcpy((char *)(mem + str_mod), "Demo");
	strcpy((char *)(mem + str_base), "Base");
	strcpy((char *)(mem + str_child), "Child");
	strcpy((char *)(mem + str_proto), "Runner");
	strcpy((char *)(mem + str_field), "token");
	strcpy((char *)(mem + str_tref), "SS");

	// Module descriptor @ 0x2080: flags=0 (module), parent=0, name=str_mod
	rz_write_le32(mem + 0x2080, 0x00000000);
	rz_write_le32(mem + 0x2084, 0);
	rz_write_le32(mem + 0x2088, (ut32)(str_mod - 0x2088));

	// FieldDescriptor for Base @ 0x2300
	rz_write_le16(mem + 0x2300 + 10, 12); // FieldRecordSize
	rz_write_le32(mem + 0x2300 + 12, 1); // NumFields
	rz_write_le32(mem + 0x2300 + 16, 0x2); // is_var = true
	rz_write_le32(mem + 0x2300 + 20, (ut32)(str_tref - (0x2300 + 20)));
	rz_write_le32(mem + 0x2300 + 24, (ut32)(str_field - (0x2300 + 24)));

	// Base ClassDescriptor @ 0x2100: flags = kind=16 | HasVTable (0x80000050)
	rz_write_le32(mem + 0x2100, 0x80000050U);
	rz_write_le32(mem + 0x2104, (ut32)(0x2080 - 0x2104)); // parent = Demo
	rz_write_le32(mem + 0x2108, (ut32)(str_base - 0x2108)); // name = Base
	rz_write_le32(mem + 0x210c, (ut32)(0x1010 - 0x210c)); // access_fn
	rz_write_le32(mem + 0x2110, (ut32)(0x2300 - 0x2110)); // fields
	// VTableDescriptorHeader @ 0x2100 + 44 = 0x212c: offset=10, size=1
	rz_write_le32(mem + 0x212c, 10);
	rz_write_le32(mem + 0x2130, 1);
	// MethodDescriptor[0] @ 0x2134: flags=0x40 (async method), impl=0x1020
	rz_write_le32(mem + 0x2134, 0x40);
	rz_write_le32(mem + 0x2138, (ut32)(0x1020 - 0x2138));

	// Child ClassDescriptor @ 0x2160: flags = kind=16 | HasOverrideTable (0x40000050)
	rz_write_le32(mem + 0x2160, 0x40000050U);
	rz_write_le32(mem + 0x2164, (ut32)(0x2080 - 0x2164)); // parent = Demo
	rz_write_le32(mem + 0x2168, (ut32)(str_child - 0x2168)); // name = Child
	// OverrideTableHeader @ 0x2160 + 44 = 0x218c: count=1
	rz_write_le32(mem + 0x218c, 1);
	// Override[0] @ 0x2190: base_class=0x2100, base_method=0x2134, impl=0x1040
	rz_write_le32(mem + 0x2190, (ut32)(0x2100 - 0x2190));
	rz_write_le32(mem + 0x2194, (ut32)(0x2134 - 0x2194));
	rz_write_le32(mem + 0x2198, (ut32)(0x1040 - 0x2198));

	// ProtocolDescriptor @ 0x2200: kind=3, parent=Demo, name="Runner", num_reqs=2
	rz_write_le32(mem + 0x2200, 0x00000043U);
	rz_write_le32(mem + 0x2204, (ut32)(0x2080 - 0x2204));
	rz_write_le32(mem + 0x2208, (ut32)(str_proto - 0x2208));
	rz_write_le32(mem + 0x220c, 1);
	rz_write_le32(mem + 0x2210, 2);

	// ProtocolConformanceDescriptor @ 0x2240: proto=0x2200, type=0x2160 (direct), witness=0x2280, flags=0
	rz_write_le32(mem + 0x2240, (ut32)(0x2200 - 0x2240));
	rz_write_le32(mem + 0x2244, (ut32)(0x2160 - 0x2244));
	rz_write_le32(mem + 0x2248, (ut32)(0x2280 - 0x2248));
	rz_write_le32(mem + 0x224c, 0);

	// Section entries
	rz_write_le32(mem + 0x2000, (ut32)(0x2100 - 0x2000));
	rz_write_le32(mem + 0x2004, (ut32)(0x2160 - 0x2004));
	rz_write_le32(mem + 0x2020, (ut32)(0x2200 - 0x2020));
	rz_write_le32(mem + 0x2030, (ut32)(0x2240 - 0x2030));
	rz_write_le32(mem + 0x2040, (ut32)(0x1000 - 0x2040));

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core created");
	rz_config_set_bool(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x3000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x3000", 0);
	rz_io_write_at(core->io, 0, mem, sizeof(mem));

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "swift5_synthetic";
		rz_bin_open_io(bin, &opt);
		bf = rz_bin_cur(bin);
	}
	mu_assert_notnull(bf, "bin file");
	mu_assert_notnull(bf->o, "bin object");
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	const struct {
		const char *name;
		ut64 va;
		ut64 sz;
	} secs[] = {
		{ "0.__TEXT.__swift5_types", 0x2000, 8 },
		{ "1.__TEXT.__swift5_protos", 0x2020, 4 },
		{ "2.__TEXT.__swift5_proto", 0x2030, 4 },
		{ "3.__TEXT.__swift5_entry", 0x2040, 4 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(secs); i++) {
		RzBinSection *s = RZ_NEW0(RzBinSection);
		s->name = rz_str_dup(secs[i].name);
		s->vaddr = secs[i].va;
		s->paddr = secs[i].va;
		s->vsize = secs[i].sz;
		s->size = secs[i].sz;
		s->perm = RZ_PERM_R;
		rz_pvector_push(bf->o->sections, s);
	}

	RzAnalysisSwiftMetadata *meta = rz_analysis_swift_parse_metadata(core->analysis);
	mu_assert_notnull(meta, "swift metadata parsed");
	mu_assert_eq(meta->entry_addr, 0x1000, "swift entry point recovered");
	mu_assert_eq(rz_pvector_len(meta->types), 2, "2 Swift 5+ types recovered");
	mu_assert_eq(rz_pvector_len(meta->protocols), 1, "1 Swift 5+ protocol recovered");
	mu_assert_eq(rz_pvector_len(meta->conformances), 1, "1 Swift 5+ conformance recovered");

	const RzAnalysisSwiftType *t0 = rz_pvector_at(meta->types, 0);
	mu_assert_streq(t0->full_name, "Demo.Base", "qualified Base name");
	mu_assert_eq(rz_pvector_len(t0->fields), 1, "Base has 1 field");
	const RzAnalysisSwiftField *f0 = rz_pvector_at(t0->fields, 0);
	mu_assert_streq(f0->name, "token", "field name");
	mu_assert_streq(f0->type_ref, "SS", "field type_ref");
	mu_assert_true(f0->is_var, "field is_var");
	mu_assert_eq(rz_pvector_len(t0->methods), 1, "Base has 1 vtable method");
	const RzAnalysisSwiftMethod *m0 = rz_pvector_at(t0->methods, 0);
	mu_assert_eq(m0->impl_addr, 0x1020, "vtable impl addr");
	mu_assert_eq(m0->vtable_offset, 10 * 8, "vtable byte offset");
	mu_assert_true(m0->is_async, "async flag parsed");

	const RzAnalysisSwiftType *t1 = rz_pvector_at(meta->types, 1);
	mu_assert_streq(t1->full_name, "Demo.Child", "qualified Child name");
	mu_assert_eq(rz_pvector_len(t1->methods), 1, "Child has 1 override");
	const RzAnalysisSwiftMethod *ov0 = rz_pvector_at(t1->methods, 0);
	mu_assert_true(ov0->is_override, "override flag");
	mu_assert_eq(ov0->base_class_addr, 0x2100, "override base class addr");
	mu_assert_eq(ov0->impl_addr, 0x1040, "override impl addr");

	const RzAnalysisSwiftType *p0 = rz_pvector_at(meta->protocols, 0);
	mu_assert_streq(p0->full_name, "Demo.Runner", "qualified protocol name");
	mu_assert_eq(p0->num_requirements, 2, "protocol requirements count");

	const RzAnalysisSwiftConformance *c0 = rz_pvector_at(meta->conformances, 0);
	mu_assert_streq(c0->protocol_name, "Demo.Runner", "conformance protocol name");
	mu_assert_streq(c0->type_name, "Demo.Child", "conformance type name");
	mu_assert_eq(c0->witness_table_addr, 0x2280, "conformance witness table");

	// Verify rz_analysis_rtti_swift populates analysis classes, inheritance, and vtable methods
	rz_analysis_rtti_swift(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Demo.Base"), "Demo.Base class created");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "Demo.Child"), "Demo.Child class created");
	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "Demo.Child");
	mu_assert_notnull(bases, "Child bases");
	mu_assert_eq(rz_vector_len(bases), 1, "Child inherits Demo.Base via override table");
	rz_vector_free(bases);

	// Verify aals / aalsj commands succeed
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aals"), RZ_CMD_STATUS_OK, "aals succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aalsj"), RZ_CMD_STATUS_OK, "aalsj succeeds");
	mu_assert_notnull(rz_flag_get(core->flags, "sym.swift.main"), "sym.swift.main flag set");

	rz_analysis_swift_metadata_free(meta);
	rz_analysis_swift_metadata_free(NULL);
	rz_core_free(core);
	mu_end;
}

static bool test_swift5_generic_resilient_indirect_and_rebase(void) {
	// Layout loaded at rebased VA 0x10000 (section vaddrs remain un-rebased 0x2000..):
	// +0x2000: __swift5_types (Child @ +0x2100 precedes Base @ +0x2200)
	// +0x2020: __swift5_entry (rel32 -> +0x1000)
	// +0x2080: ModuleContextDescriptor ("Demo")
	// +0x2100: Child ClassDescriptor: generic (1 param, 1 req), resilient superclass (bit 29),
	//          negative immediate members (bit 28), vtable (1 method), override (2 overrides),
	//          indirect 0x02 superclass ref at even offset +0x2500 (rel32 at odd +0x2501 -> GOT +0x2520)
	// +0x2200: Base ClassDescriptor (with unmapped indirect 0x02 superclass ref @ +0x2510)
	// +0x2520: GOT slot pointing to Base VA (0x12200)
	const ut64 base = 0x10000;
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const ut64 str_mod = 0x2400;
	const ut64 str_base = 0x2410;
	const ut64 str_child = 0x2420;
	const ut64 tref_child_super = 0x2500;
	const ut64 tref_bad_super = 0x2510;
	const ut64 got_base = 0x2520;
	strcpy((char *)(mem + str_mod), "Demo");
	strcpy((char *)(mem + str_base), "Base");
	strcpy((char *)(mem + str_child), "Child");

	// Module descriptor @ +0x2080
	rz_write_le32(mem + 0x2080, 0);
	rz_write_le32(mem + 0x2088, (ut32)(str_mod - 0x2088));

	// Indirect 0x02 symbolic ref @ +0x2500 -> odd rel32 at +0x2501 targeting aligned GOT +0x2520
	mem[tref_child_super] = 0x02;
	rz_write_le32(mem + tref_child_super + 1, (ut32)(got_base - (tref_child_super + 1)));
	rz_write_le64(mem + got_base, base + 0x2200);

	// Indirect 0x02 symbolic ref @ +0x2510 pointing to unmapped GOT slot -> must return NULL
	mem[tref_bad_super] = 0x02;
	rz_write_le32(mem + tref_bad_super + 1, (ut32)0x00100000);

	// Child ClassDescriptor @ +0x2100
	// kind=16 | generic(1<<7) | neg_imm(1<<28) | resilient(1<<29) | override(1<<30) | vtable(1<<31)
	const ut32 child_flags = 16U | (1U << 7) | (1U << 28) | (1U << 29) | (1U << 30) | (1U << 31);
	rz_write_le32(mem + 0x2100, child_flags);
	rz_write_le32(mem + 0x2104, (ut32)(0x2080 - 0x2104)); // parent = Demo
	rz_write_le32(mem + 0x2108, (ut32)(str_child - 0x2108)); // name = Child
	rz_write_le32(mem + 0x2114, (ut32)(tref_child_super - 0x2114)); // superclass_type

	// TargetTypeGenericContextDescriptorHeader @ +0x2100 + 44 = +0x212c (16 bytes)
	ut64 cur = 0x2100 + 44;
	rz_write_le32(mem + cur, 0x12345678); // InstantiationCache (non-zero, > 256)
	rz_write_le32(mem + cur + 4, 0x87654321); // DefaultInstantiationPattern
	rz_write_le16(mem + cur + 8, 1); // NumParams
	rz_write_le16(mem + cur + 10, 1); // NumRequirements
	rz_write_le16(mem + cur + 12, 0); // NumKeyArguments
	rz_write_le16(mem + cur + 14, 0); // NumExtraArguments
	cur += 16 + 4 + 12; // header + padded 1 param + 1 requirement (12B)

	// TargetResilientSuperclass (4 bytes)
	rz_write_le32(mem + cur, 0xdeadbeef);
	cur += 4;

	// VTableDescriptorHeader (1 method)
	const ut64 child_vt_off = cur;
	rz_write_le32(mem + cur, 12); // offset
	rz_write_le32(mem + cur + 4, 1); // size
	rz_write_le32(mem + cur + 8, 0); // method flags
	rz_write_le32(mem + cur + 12, (ut32)(0x1060 - (cur + 12))); // impl
	cur += 16;

	// OverrideTableHeader (2 overrides)
	rz_write_le32(mem + cur, 2);
	rz_write_le32(mem + cur + 4, (ut32)(0x2200 - (cur + 4)));
	rz_write_le32(mem + cur + 8, (ut32)(0x2240 - (cur + 8)));
	rz_write_le32(mem + cur + 12, (ut32)(0x1080 - (cur + 12)));
	rz_write_le32(mem + cur + 16, (ut32)(0x2200 - (cur + 16)));
	rz_write_le32(mem + cur + 20, (ut32)(0x2248 - (cur + 20)));
	rz_write_le32(mem + cur + 24, (ut32)(0x10a0 - (cur + 24)));

	// Base ClassDescriptor @ +0x2200 (listed after Child)
	rz_write_le32(mem + 0x2200, 16U);
	rz_write_le32(mem + 0x2204, (ut32)(0x2080 - 0x2204));
	rz_write_le32(mem + 0x2208, (ut32)(str_base - 0x2208));
	rz_write_le32(mem + 0x2214, (ut32)(tref_bad_super - 0x2214));

	// Section entries (Child before Base)
	rz_write_le32(mem + 0x2000, (ut32)(0x2100 - 0x2000));
	rz_write_le32(mem + 0x2004, (ut32)(0x2200 - 0x2004));
	rz_write_le32(mem + 0x2020, (ut32)(0x1000 - 0x2020));

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core created");
	rz_config_set_bool(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x3000", RZ_PERM_RWX, base);
	mu_assert_notnull(cf, "open malloc at rebase");
	rz_core_bin_load(core, "malloc://0x3000", base);
	rz_io_write_at(core->io, base, mem, sizeof(mem));

	RzBin *bin = rz_core_get_bin(core);
	RzBinFile *bf = rz_bin_cur(bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, base, 0, false);
		opt.filename = "swift5_rebased";
		rz_bin_open_io(bin, &opt);
		bf = rz_bin_cur(bin);
	}
	mu_assert_notnull(bf, "bin file");
	mu_assert_notnull(bf->o, "bin object");
	bf->o->opts.baseaddr = base;
	bf->o->baddr_shift = (st64)base;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	const struct {
		const char *name;
		ut64 va;
		ut64 sz;
	} secs[] = {
		{ "0.__TEXT.__swift5_types", 0x2000, 8 },
		{ "1.__TEXT.__swift5_entry", 0x2020, 4 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(secs); i++) {
		RzBinSection *s = RZ_NEW0(RzBinSection);
		s->name = rz_str_dup(secs[i].name);
		s->vaddr = secs[i].va;
		s->paddr = secs[i].va;
		s->vsize = secs[i].sz;
		s->size = secs[i].sz;
		s->perm = RZ_PERM_R;
		rz_pvector_push(bf->o->sections, s);
	}

	RzAnalysisSwiftMetadata *meta = rz_analysis_swift_parse_metadata(core->analysis);
	mu_assert_notnull(meta, "rebased metadata parsed");
	mu_assert_eq(meta->entry_addr, base + 0x1000, "rebased entry addr");
	mu_assert_eq(rz_pvector_len(meta->types), 2, "2 rebased types");

	const RzAnalysisSwiftType *child = rz_pvector_at(meta->types, 0);
	mu_assert_streq(child->full_name, "Demo.Child", "child name");
	mu_assert_streq(child->superclass_name, "Demo.Base", "odd-aligned 0x02 indirect superclass ref");
	mu_assert_eq(child->vtable_desc_addr, base + child_vt_off, "vtable addr after generic + resilient header");
	mu_assert_eq(rz_pvector_len(child->methods), 3, "1 vtable + 2 override methods");
	const RzAnalysisSwiftMethod *cm0 = rz_pvector_at(child->methods, 0);
	mu_assert_false(cm0->is_override, "first method is vtable slot");
	mu_assert_eq(cm0->impl_addr, base + 0x1060, "vtable impl addr");
	const RzAnalysisSwiftMethod *cm1 = rz_pvector_at(child->methods, 1);
	mu_assert_true(cm1->is_override, "second method is override");
	mu_assert_eq(cm1->impl_addr, base + 0x1080, "override 0 impl addr");
	const RzAnalysisSwiftMethod *cm2 = rz_pvector_at(child->methods, 2);
	mu_assert_true(cm2->is_override, "third method is override");
	mu_assert_eq(cm2->impl_addr, base + 0x10a0, "override 1 impl addr");

	const RzAnalysisSwiftType *base_t = rz_pvector_at(meta->types, 1);
	mu_assert_streq(base_t->full_name, "Demo.Base", "base name");
	mu_assert_null(base_t->superclass_name, "unmapped 0x02 indirect ref returns NULL");

	// Verify NULL iob.io guard does not crash
	RzIOBind *iob = rz_analysis_get_io_bind(core->analysis);
	RzIO *saved_io = iob->io;
	iob->io = NULL;
	rz_analysis_rtti_swift(core->analysis);
	iob->io = saved_io;

	// Verify two-pass class creation links Child -> Base even when Child precedes Base,
	// and vtable size covers only 8-byte header + 1 vtable slot (not the 2 overrides).
	// Also exercise rz_analysis_rtti_swift_with_metadata() directly with pre-parsed meta and NULL.
	rz_analysis_rtti_swift_with_metadata(core->analysis, NULL);
	rz_analysis_rtti_swift_with_metadata(core->analysis, meta);
	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "Demo.Child");
	mu_assert_notnull(bases, "Child bases");
	mu_assert_eq(rz_vector_len(bases), 1, "Child inherits Demo.Base despite appearing first");
	rz_vector_free(bases);

	RzVector *vtables = rz_analysis_class_vtable_get_all(core->analysis, "Demo.Child");
	mu_assert_notnull(vtables, "Child vtables");
	mu_assert_eq(rz_vector_len(vtables), 1, "Child has 1 vtable");
	const RzAnalysisVTable *vt = rz_vector_index_ptr(vtables, 0);
	mu_assert_eq(vt->addr, base + child_vt_off, "vtable descriptor addr");
	mu_assert_eq(vt->size, 16, "vtable size excludes overrides and includes 8-byte header");
	rz_vector_free(vtables);

	rz_analysis_swift_metadata_free(meta);
	rz_core_free(core);
	mu_end;
}

static bool test_swift_rtti_null_guards_and_leaks(void) {
	// Standalone RzAnalysis with NULL binb.bin and iob.io must not crash
	RzAnalysis *bare = rz_analysis_new(NULL);
	mu_assert_notnull(bare, "rz_analysis_new");
	rz_analysis_rtti_swift(bare);
	rz_analysis_free(bare);

	// RzCore with two Swift classes (Child -> Base), NULL class entry, NULL field name,
	// and non-Mach-O base address 0x400000 (verifies no hardcoded +0x100000000 and no leaks).
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	const ut64 base = 0x400000;
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x1000", RZ_PERM_RW, base);
	mu_assert_notnull(cf, "open malloc");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RW, 0, base, 0x1000);
	mu_assert_true(rz_core_bin_load(core, "malloc://0x1000", base), "bin load");
	rz_config_set_i(core->config, "asm.bits", 64);

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "binfile");
	mu_assert_notnull(bf->o, "binobj");
	if (!bf->o->classes) {
		bf->o->classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	}

	const ut64 base_meta = base + 0x100;
	const ut64 child_meta = base + 0x200;
	ut8 ptr_bytes[8];
	rz_write_le64(ptr_bytes, base_meta);
	mu_assert_true(rz_io_write_at(core->io, child_meta + 8, ptr_bytes, sizeof(ptr_bytes)), "write superclass ptr");

	RzBinClass *cls_base = RZ_NEW0(RzBinClass);
	cls_base->name = rz_str_dup("Base");
	cls_base->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
	RzBinClassField *f_base = RZ_NEW0(RzBinClassField);
	f_base->name = rz_str_dup("type metadata for Base");
	f_base->vaddr = 0x100;
	rz_list_append(cls_base->fields, f_base);
	RzBinClassField *f_noname = RZ_NEW0(RzBinClassField);
	f_noname->vaddr = 0x300;
	rz_list_append(cls_base->fields, f_noname);
	rz_pvector_push(bf->o->classes, cls_base);

	// NULL class entry and class with NULL fields must not crash
	rz_pvector_push(bf->o->classes, NULL);
	RzBinClass *cls_empty = RZ_NEW0(RzBinClass);
	cls_empty->name = rz_str_dup("Empty");
	rz_pvector_push(bf->o->classes, cls_empty);

	RzBinClass *cls_child = RZ_NEW0(RzBinClass);
	cls_child->name = rz_str_dup("Child");
	cls_child->fields = rz_list_newf((RzListFree)rz_bin_class_field_free);
	RzBinClassField *f_child = RZ_NEW0(RzBinClassField);
	f_child->name = rz_str_dup("type metadata for Child");
	f_child->vaddr = 0x200;
	rz_list_append(cls_child->fields, f_child);
	rz_pvector_push(bf->o->classes, cls_child);

	rz_analysis_class_create(core->analysis, "Base");
	rz_analysis_class_create(core->analysis, "Child");
	RzAnalysisMethod m_init = {
		.name = "Child_init",
		.real_name = "Child_init",
		.addr = base + 0x400,
		.vtable_offset = -1,
		.method_type = RZ_ANALYSIS_CLASS_METHOD_DEFAULT,
	};
	rz_analysis_class_method_set(core->analysis, "Child", &m_init);

	// NULL iob.io guard
	RzIOBind *iob = rz_analysis_get_io_bind(core->analysis);
	RzIO *saved_io = iob->io;
	iob->io = NULL;
	rz_analysis_rtti_swift(core->analysis);
	iob->io = saved_io;

	// Normal run must link Child -> Base, tag init as constructor, and not leak or double-free
	rz_analysis_rtti_swift(core->analysis);

	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "Child");
	mu_assert_notnull(bases, "Child bases");
	mu_assert_eq(rz_vector_len(bases), 1, "Child has 1 base");
	const RzAnalysisBaseClass *b0 = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(b0->class_name, "Base", "Child inherits Base");
	rz_vector_free(bases);

	RzAnalysisMethod got = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "Child", "Child_init", &got),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "get Child_init");
	mu_assert_eq(got.method_type, RZ_ANALYSIS_CLASS_METHOD_CONSTRUCTOR, "Child_init is constructor");
	rz_analysis_class_method_fini(&got);

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_swift_rtti_null_guards_and_leaks);
	mu_run_test(test_swift5_metadata_parsing_and_rtti);
	mu_run_test(test_swift5_generic_resilient_indirect_and_rebase);
	return tests_passed != tests_run;
}

mu_main(all_tests)
