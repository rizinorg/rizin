// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include "../unit/minunit.h"

bool test_rz_bin(void) {
	RzBin *bin = rz_bin_new();
	const char *default_algos[] = { "md5", "sha1", "sha256", "crc32", "entropy" };
	bin->default_hashes = rz_list_new_from_array((const void **)default_algos, RZ_ARRAY_SIZE(default_algos));
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert_notnull(bf, "crackme0x00 binary could not be opened");
	mu_assert_notnull(bf->o, "bin object");

	RzBinObject *obj = rz_bin_cur_object(bin);

	RzPVector *sections = rz_bin_object_get_sections(obj);
	mu_assert_eq(rz_pvector_len(sections), 29, "rz_bin_object_get_sections");
	rz_pvector_free(sections);

	RzPVector *segments = rz_bin_object_get_segments(obj);
	mu_assert_eq(rz_pvector_len(segments), 10, "rz_bin_object_get_segments");
	rz_pvector_free(segments);

	const RzPVector *entries = rz_bin_object_get_entries(obj);
	mu_assert_eq(rz_pvector_len(entries), 1, "rz_bin_object_get_entries");
	RzBinAddr *entry = (RzBinAddr *)rz_pvector_at(entries, 0);
	mu_assert_eq(entry->vaddr, 0x8048360, "entry virtual address");
	mu_assert_eq(entry->paddr, 0x360, "entry file offset");

	const RzPVector *imports = rz_bin_object_get_imports(obj);
	mu_assert_eq(rz_pvector_len(imports), 5, "rz_bin_object_get_imports");
	const char *import_names[] = { "__libc_start_main", "printf", "scanf", "strcmp", "__gmon_start__" };
	bool has_import_names[sizeof(import_names)] = { 0 };
	RzBinImport *import;
	void **it;
	void **vec_it;
	rz_pvector_foreach (imports, vec_it) {
		import = *vec_it;
		for (int i = 0; i < RZ_ARRAY_SIZE(import_names); ++i) {
			if (!strcmp(import->name, import_names[i])) {
				has_import_names[i] = true;
				break;
			}
		}
	}
	for (int i = 0; i < RZ_ARRAY_SIZE(import_names); ++i) {
		mu_assert_true(has_import_names[i], "Import name was not found");
	}

	const RzPVector *strings = rz_bin_object_get_strings(obj);
	mu_assert_eq(rz_pvector_len(strings), 13, "rz_bin_object_get_strings");
	const char *exp_strings[] = {
		// .dynstr is mapped (SHF_ALLOC) so its strings are now reported
		"__gmon_start__",
		"libc.so.6",
		"printf",
		"strcmp",
		"scanf",
		"_IO_stdin_used",
		"__libc_start_main",
		"GLIBC_2.0",
		"IOLI Crackme Level 0x00\n",
		"Password: ",
		// "%s", // This is not automatically recognized because too short
		"250382",
		"Invalid Password!\n",
		"Password OK :)\n",
	};
	RzBinString *s;
	int i = 0;
	rz_pvector_foreach (strings, it) {
		s = *it;
		mu_assert_streq(s->string, exp_strings[i], "String not found");
		mu_assert_true(rz_bin_object_get_string_at(obj, s->vaddr, true) != NULL, "is_string (virt) should be true");
		mu_assert_false(rz_bin_object_get_string_at(obj, s->vaddr, false) != NULL, "is_string (phys) should be false");
		mu_assert_true(rz_bin_object_get_string_at(obj, s->paddr, false) != NULL, "is_string (virt) should be false");
		mu_assert_false(rz_bin_object_get_string_at(obj, s->paddr, true) != NULL, "is_string (phys) should be true");
		i++;
	}

	RzPVector *hashes = rz_bin_file_compute_hashes(bin, bf, UT64_MAX);
	mu_assert_eq(rz_pvector_len(hashes), 5, "rz_bin_file_get_hashes");
	const char *hash_names[] = { "md5", "sha1", "sha256", "crc32", "entropy" };
	const char *hash_hexes[] = { "99327411dd72a11d7198b54298648adf", "f2bf1c7758c7b1e22bdea1d7681882783b658705", "3aed9a3821134a2ab1d69cb455e5e9d80bb651a1c97af04cdba4f3bb0adaa37b", "cf8cb28a", "3.484857" };
	RzBinFileHash *hash;
	i = 0;
	void **v_it;
	rz_pvector_foreach (hashes, v_it) {
		hash = *v_it;
		mu_assert_streq(hash->type, hash_names[i], "hash name is wrong");
		mu_assert_streq(hash->hex, hash_hexes[i], "hash digest is wrong");
		i++;
	}
	rz_pvector_free(hashes);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinReloc *add_reloc(RzPVector *l, ut64 paddr, ut64 vaddr, ut64 target_vaddr) {
	RzBinReloc *reloc = RZ_NEW0(RzBinReloc);
	reloc->type = RZ_BIN_RELOC_8;
	reloc->paddr = paddr;
	reloc->vaddr = vaddr;
	reloc->target_vaddr = target_vaddr;
	rz_pvector_push(l, reloc);
	return reloc;
}

bool test_rz_bin_reloc_storage(void) {
	RzPVector *l = rz_pvector_new(free);
	RzBinReloc *r0 = add_reloc(l, 0x108, 0x1000, 0x2004);
	mu_assert_notnull(r0, "reloc");
	RzBinReloc *r1 = add_reloc(l, 0x2002, 0x1003, 0x2008);
	mu_assert_notnull(r1, "reloc");
	RzBinReloc *rz = add_reloc(l, 0x1001, 0x1004, UT64_MAX);
	mu_assert_notnull(rz, "reloc");
	RzBinReloc *r3 = add_reloc(l, 0x1003, 0x1006, 0x200c);
	mu_assert_notnull(r3, "reloc");
	RzBinRelocStorage *relocs = rz_bin_reloc_storage_new(l);

	RzBinReloc *r = rz_bin_reloc_storage_get_reloc_in(relocs, 0xfff, 1);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0xfff, 2);
	mu_assert_ptreq(r, r0, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1000, 1);
	mu_assert_ptreq(r, r0, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1002, 1);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1002, 10);
	mu_assert_ptreq(r, r1, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1003, 10);
	mu_assert_ptreq(r, r1, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1006, 8);
	mu_assert_ptreq(r, r3, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x1007, 8);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x2004, 8);
	mu_assert_null(r, "reloc in");
	r = rz_bin_reloc_storage_get_reloc_in(relocs, 0x108, 8);
	mu_assert_null(r, "reloc in");

	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x1000);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x108);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2003);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2004);
	mu_assert_ptreq(r, r0, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2005);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2007);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2008);
	mu_assert_ptreq(r, r1, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x2009);
	mu_assert_null(r, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x200c);
	mu_assert_ptreq(r, r3, "reloc to");
	r = rz_bin_reloc_storage_get_reloc_to(relocs, 0x200d);
	mu_assert_null(r, "reloc to");

	rz_bin_reloc_storage_free(relocs);
	mu_end;
}

typedef struct {
	RzList /*<RzBinFile>*/ *expect; /// things whose delete events are expected now
	bool failed_unexpected;
} DelTracker;

static void event_file_del_cb(RzEvent *ev, int type, void *user, void *data) {
	DelTracker *tracker = user;
	if (type != RZ_EVENT_BIN_FILE_DEL) {
		tracker->failed_unexpected = true;
		return;
	}
	RzEventBinFileDel *bev = data;
	RzListIter *it = rz_list_find_val(tracker->expect, bev->bf);
	if (!it) {
		tracker->failed_unexpected = true;
		return;
	}
	rz_list_delete(tracker->expect, it);
}

bool test_rz_bin_file_delete(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	DelTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(bin->event, RZ_EVENT_BIN_FILE_DEL, event_file_del_cb, &tracker);

	RzBinOptions opt = { 0 };
	RzBinFile *f0 = rz_bin_open(bin, "hex://42424242424242", &opt);
	mu_assert_notnull(f0, "open file");

	RzBinFile *f1 = rz_bin_open(bin, "malloc://1024", &opt);
	mu_assert_notnull(f1, "open file");
	mu_assert_ptrneq(f1, f0, "unique files");

	mu_assert_eq(rz_list_length(bin->binfiles), 2, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f0), "f0 in list");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_push(tracker.expect, f0);
	rz_bin_file_delete(bin, f0);
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");

	mu_assert_eq(rz_list_length(bin->binfiles), 1, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	rz_bin_free(bin);
	rz_io_free(io);

	// free should not send del events for remaining files
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");

	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_bin_file_delete_all(void) {
	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	DelTracker tracker = {
		.expect = rz_list_new(),
		.failed_unexpected = false
	};
	rz_event_hook(bin->event, RZ_EVENT_BIN_FILE_DEL, event_file_del_cb, &tracker);

	RzBinOptions opt = { 0 };
	RzBinFile *f0 = rz_bin_open(bin, "hex://42424242424242", &opt);
	mu_assert_notnull(f0, "open file");

	RzBinFile *f1 = rz_bin_open(bin, "malloc://1024", &opt);
	mu_assert_notnull(f1, "open file");
	mu_assert_ptrneq(f1, f0, "unique files");

	mu_assert_eq(rz_list_length(bin->binfiles), 2, "files count");
	mu_assert_true(rz_list_contains(bin->binfiles, f0), "f0 in list");
	mu_assert_true(rz_list_contains(bin->binfiles, f1), "f1 in list");

	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	rz_list_push(tracker.expect, f0);
	rz_list_push(tracker.expect, f1);
	rz_bin_file_delete_all(bin);
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");
	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");

	mu_assert_eq(rz_list_length(bin->binfiles), 0, "files count");

	rz_bin_free(bin);
	rz_io_free(io);

	mu_assert_true(rz_list_empty(tracker.expect), "missing del event");
	mu_assert_false(tracker.failed_unexpected, "unexpected del event");

	rz_list_free(tracker.expect);
	mu_end;
}

bool test_rz_bin_sections_mapping(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert_notnull(bf, "crackme0x00 binary could not be opened");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_streq(bf->file, "bins/elf/ioli/crackme0x00", "filename should be right");

	RzBinObject *o = bf->o;
	RzVector *maps = rz_bin_object_sections_mapping_list(o);
	mu_assert_eq(rz_vector_len(maps), 10, "there should be 10 maps, because 10 are the segments");

	RzBinSectionMap *map0 = rz_vector_index_ptr(maps, 0);
	mu_assert_streq(map0->segment->name, "PHDR", "first map is for PHDR");
	mu_assert_eq(rz_pvector_len(&map0->sections), 0, "no sections in PHDR");
	RzBinSectionMap *map1 = rz_vector_index_ptr(maps, 1);
	mu_assert_streq(map1->segment->name, "INTERP", "second map is for INTERP");
	mu_assert_eq(rz_pvector_len(&map1->sections), 1, "just .interp in INTERP");
	RzBinSection *sec1_0 = rz_pvector_at(&map1->sections, 0);
	mu_assert_streq(sec1_0->name, ".interp", "section is .interp");
	RzBinSectionMap *map7 = rz_vector_index_ptr(maps, 7);
	mu_assert_streq(map7->segment->name, "GNU_RELRO", "seventh map is for GNURELRO");
	mu_assert_eq(rz_pvector_len(&map7->sections), 5, "5 elements in GNURELRO");
	RzBinSection *sec7_0 = rz_pvector_at(&map7->sections, 0);
	mu_assert_streq(sec7_0->name, ".ctors", "section is .ctors");
	RzBinSection *sec7_1 = rz_pvector_at(&map7->sections, 1);
	mu_assert_streq(sec7_1->name, ".dtors", "section is .dtors");

	rz_vector_free(maps);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_p2v2p(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/ls", &opt);
	mu_assert_notnull(bf, "ls binary could not be opened");

	RzBinObject *o = bf->o;
	mu_assert_eq(rz_bin_object_p2v(o, 0x0001c0f8), 0x0001c0f8, "xstrtoumax string p2v");
	mu_assert_eq(rz_bin_object_v2p(o, 0x0001c0f8), 0x0001c0f8, "xstrtoumax string v2p");
	mu_assert_eq(rz_bin_object_p2v(o, 0x00021260), 0x00022260, "obstack_alloc_failed_handler symbol p2v");
	mu_assert_eq(rz_bin_object_v2p(o, 0x00022260), 0x00021260, "obstack_alloc_failed_handler symbol v2p");

	mu_assert_eq(rz_bin_object_v2p(o, 0xcafebabe), UT64_MAX, "non existing vaddr");
	mu_assert_eq(rz_bin_object_p2v(o, 0xcafebabe), UT64_MAX, "non existing paddr");

	RzVector *v = rz_bin_object_p2v_all(o, 0xcafebabe);
	mu_assert_eq(rz_vector_len(v), 0, "non existing paddr should have 0 elements in vector");
	rz_vector_free(v);

	v = rz_bin_object_p2v_all(o, 0x21260);
	mu_assert_eq(rz_vector_len(v), 1, "p2v_all of obstack_alloc_failed_handler paddr should have 1 element");
	mu_assert_eq(*(ut64 *)rz_vector_head(v), 0x22260, "obstack_alloc_failed_handler symbol p2v_all");
	rz_vector_free(v);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_plugin_destroy_and_sections(void) {
	static const struct {
		const char *path;
		const char *plugin;
		bool check_structure;
		bool check_fields;
	} cases[] = {
		{ "bins/pebble/pebble-app.bin", "pebble", false, false },
		{ "bins/nro/appstore.nro", "nro", false, false },
		{ "bins/fuzzed/CVE-2022-0139", "te", false, false },
		{ "bins/fuzzed/hang_1.dms", "te", false, false },
		{ "bins/dol/sqrxz4-gc.dol", "dol", false, false },
		{ "bins/pef/Test1", "pef", false, false },
		{ "bins/snes/speed_test_v51.sfc", "sfc", false, false },
		{ "bins/zimg/arm32", "zimg", true, false },
		{ "bins/xbe/default.xbe", "xbe", true, false },
		{ "bins/bootimg/empty.img", "bootimg", false, false },
		{ "bins/menuet/dosbox", "menuet", false, false },
		{ "bins/nes/Pong.nes", "nes", false, false },
		{ "bins/firmware/luma3ds_boot.firm", "nin3ds", false, false },
		{ "bins/psx/HITPSX.EXE", "psxexe", false, false },
		{ "bins/spc700/bin.spc", "spc700", false, false },
		{ "bins/pe/pemixed.exe", "pe", false, true },
	};

	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_bin_options_init(&opt, 0, 0, 0, false);
		RzBinFile *bf = rz_bin_open(bin, cases[i].path, &opt);
		mu_assert_notnull(bf, cases[i].path);
		mu_assert_notnull(bf->o, "bin object");
		mu_assert_streq(bf->o->plugin->name, cases[i].plugin, "expected bin plugin");
		if (cases[i].check_structure && bf->o->plugin->bin_structure) {
			RzStructuredData *sd = bf->o->plugin->bin_structure(bf);
			mu_assert_notnull(sd, "bin_structure");
			rz_structured_data_free(sd);
		}
		if (cases[i].check_fields && bf->o->plugin->fields) {
			RzPVector /*<RzBinField *>*/ *fields = bf->o->plugin->fields(bf);
			mu_assert_notnull(fields, "bin fields");
			rz_pvector_free(fields);
		}
		rz_bin_file_delete(bin, bf);
	}

	// Patch NRO mod_memoffset on a copy of bins/nro/appstore.nro to trigger
	// ut32 wraparound on mod0 + 8 < bufsz and verify mod0sz error-path cleanup.
	size_t nro_sz = 0;
	ut8 *nro_data = (ut8 *)rz_file_slurp("bins/nro/appstore.nro", &nro_sz);
	mu_assert_notnull(nro_data, "slurp appstore.nro");
	mu_assert_true(nro_sz >= 0x80, "appstore.nro size");
	rz_write_le32(nro_data + 0x04, 0xfffffff9U);
	RzBuffer *nbad = rz_buf_new_with_bytes(nro_data, nro_sz);
	free(nro_data);
	mu_assert_notnull(nbad, "patched nro buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/nro/appstore.nro";
	RzBinFile *nbad_bf = rz_bin_open_buf(bin, nbad, &opt);
	mu_assert_notnull(nbad_bf, "open patched nro");
	mu_assert_streq(nbad_bf->o->plugin->name, "nro", "nro plugin for patched appstore.nro");

	// Slice real NRO buffer to 0 bytes to verify NRO_OFFSET_MODMEMOFF read failure cleanup.
	RzBuffer *orig_buf = nbad_bf->buf;
	RzBuffer *empty_slice = rz_buf_new_slice(nbad, 0, 0);
	mu_assert_notnull(empty_slice, "empty nro slice");
	nbad_bf->buf = empty_slice;
	mu_assert_null(nbad_bf->o->plugin->sections(nbad_bf), "nro sections NULL on empty slice");
	nbad_bf->buf = orig_buf;
	rz_buf_free(empty_slice);
	rz_bin_file_delete(bin, nbad_bf);
	rz_buf_free(nbad);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_golang_buildinfo_chunk_offset(void) {
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-windows-amd64-go121.exe", &size);
	mu_assert_notnull(data, "failed to read go-re-sample-windows-amd64-go121.exe");
	const size_t bi_off = 0x13ce00;
	const size_t bi_len = 416;
	const size_t shifted_off = bi_off + 0x1000;
	mu_assert_true(size > shifted_off + bi_len, "binary size too small for shifted buildinfo");

	// Move Go 1.21 inline buildinfo past the 0x1000 rz_buf_fwd_scan chunk boundary
	// and plant a corrupt magic header at offset 0 of .data.
	memcpy(data + shifted_off, data + bi_off, bi_len);
	memset(data + bi_off, 0, bi_len);
	memcpy(data + bi_off, "\xff Go buildinf:\x00\x00", 16);

	RzIO *io = rz_io_new();
	char *uri = rz_str_newf("malloc://%" PFMTSZu, size);
	RzIODesc *desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "failed to open malloc:// io desc");
	mu_assert_true(rz_io_pwrite_at(io, 0, data, (int)size), "failed to write patched binary into io");
	free(data);

	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	RzBinFile *bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "failed to open shifted Go PE via io");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_notnull(bf->o->info, "bin info");
	mu_assert_notnull(bf->o->info->compiler, "compiler info");
	mu_assert_notnull(strstr(bf->o->info->compiler, "go1.21.3"), "expected go1.21.3 compiler past 0x1000 chunk");

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pe_obfuscated_go_pclntab(void) {
	size_t pe_sz = 0;
	ut8 *pe_data = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-windows-amd64-go121.exe", &pe_sz);
	mu_assert_notnull(pe_data, "slurp go-re-sample-windows-amd64-go121.exe");
	mu_assert_true(pe_sz > 0x000d18c8, "pe size");

	// Overwrite the 4-byte Go 1.20 pclntab magic with an obfuscated value.
	const ut64 pclntab_paddr = 0x000d18a0;
	rz_write_le32(pe_data + pclntab_paddr, 0x0520d757U);

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(pe_data, pe_sz);
	mu_assert_notnull(buf, "patched pe buffer");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/go-re-sample-windows-amd64-go121.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open patched go pe");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "symbols");
	const RzBinSymbol *found = NULL;
	void **it;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->name && !strcmp(sym->name, "gopclntab")) {
			found = sym;
			break;
		}
	}
	mu_assert_notnull(found, "obfuscated PE gopclntab recovered");
	mu_assert_eq(found->paddr, pclntab_paddr, "gopclntab paddr");
	mu_assert_eq(found->vaddr, 0x004d2aa0, "gopclntab vaddr");
	mu_assert_eq(found->size, 439648, "gopclntab size");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	// Corrupt textStart so structural fallback rejects the table.
	rz_write_le64(pe_data + pclntab_paddr + 24, 0xdeadbeefULL);
	RzBuffer *bad_buf = rz_buf_new_with_bytes(pe_data, pe_sz);
	free(pe_data);
	mu_assert_notnull(bad_buf, "corrupt pe buffer");
	bf = rz_bin_open_buf(bin, bad_buf, &opt);
	mu_assert_notnull(bf, "open corrupt go pe");
	syms = rz_bin_object_get_symbols(bf->o);
	found = NULL;
	rz_pvector_foreach (syms, it) {
		const RzBinSymbol *sym = *it;
		if (sym->name && !strcmp(sym->name, "gopclntab")) {
			found = sym;
			break;
		}
	}
	mu_assert_null(found, "corrupt textStart must not match gopclntab");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(bad_buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_wasm_custom_names(void) {
	// clang-format off
	// Minimal WebAssembly binary with 1 exported empty function and a "name" custom section
	// containing Module (0), Function (1), Local (2), and unknown (3) subsections.
	static const ut8 wasm_valid[] = {
		// Magic + version
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		// Type section: 1 func type () -> ()
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
		// Function section: 1 func referencing type 0
		0x03, 0x02, 0x01, 0x00,
		// Export section: 1 export "main" -> func 0
		0x07, 0x08, 0x01, 0x04, 'm', 'a', 'i', 'n', 0x00, 0x00,
		// Code section: 1 body (size=2, 0 locals, end=0x0b)
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
		// Custom "name" section (section size = 32 = 5 + 6 + 8 + 11 + 2)
		0x00, 0x20,
		0x04, 'n', 'a', 'm', 'e',
		// Subsection 0 (Module): size=4, name="mod"
		0x00, 0x04, 0x03, 'm', 'o', 'd',
		// Subsection 1 (Function): size=6, count=1, idx=0, name="fn0"
		0x01, 0x06, 0x01, 0x00, 0x03, 'f', 'n', '0',
		// Subsection 2 (Local): size=9, count=1, func_idx=0, names_count=1, idx=0, name="loc0"
		0x02, 0x09, 0x01, 0x00, 0x01, 0x00, 0x04, 'l', 'o', 'c', '0',
		// Subsection 3 (unknown type): size=0
		0x03, 0x00,
	};
	// Truncated "name" custom section: valid Module (0) followed by truncated Local (2)
	// to exercise error-path cleanup in parse_custom_name_entry().
	static const ut8 wasm_truncated[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x11,
		0x04, 'n', 'a', 'm', 'e',
		0x00, 0x04, 0x03, 'm', 'o', 'd',
		0x02, 0x04, 0x01, 0x00, 0x01, 0x00,
	};
	// Truncated before subsection size for Function (1): exercises bin_wasm_custom_name_free() with func == NULL.
	static const ut8 wasm_trunc_func_size[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x07,
		0x04, 'n', 'a', 'm', 'e',
		0x81, 0x00,
	};
	// Truncated before subsection size for Local (2): exercises bin_wasm_custom_name_free() with local == NULL.
	static const ut8 wasm_trunc_local_size[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x07,
		0x04, 'n', 'a', 'm', 'e',
		0x82, 0x00,
	};
	// Truncated Local (2) before local_name->index: exercises bin_wasm_custom_name_local_free() with names == NULL.
	static const ut8 wasm_trunc_local_idx[] = {
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x00, 0x08,
		0x04, 'n', 'a', 'm', 'e',
		0x02, 0x01, 0x01,
	};
	// clang-format on

	RzIO *io = rz_io_new();
	RzBin *bin = rz_bin_new();
	rz_io_bind(io, &bin->iob);

	RzBuffer *buf = rz_buf_new_with_bytes(wasm_valid, sizeof(wasm_valid));
	mu_assert_notnull(buf, "wasm valid buffer");
	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, 0, 0, false);
	opt.filename = "synthetic_names.wasm";

	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	mu_assert_notnull(bf, "open synthetic wasm");
	mu_assert_notnull(bf->o, "synthetic wasm object");

	const RzPVector *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "wasm symbols");
	mu_assert_eq(rz_pvector_len(syms), 1, "one wasm function symbol");
	RzBinSymbol *sym = rz_pvector_at(syms, 0);
	mu_assert_streq(sym->name, "fn0", "function name resolved from custom name section");
	mu_assert_streq(sym->bind, RZ_BIN_BIND_GLOBAL_STR, "exported function is global");

	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf);

	struct {
		const ut8 *data;
		size_t size;
		const char *name;
	} trunc_cases[] = {
		{ wasm_truncated, sizeof(wasm_truncated), "synthetic_truncated.wasm" },
		{ wasm_trunc_func_size, sizeof(wasm_trunc_func_size), "synthetic_trunc_func_size.wasm" },
		{ wasm_trunc_local_size, sizeof(wasm_trunc_local_size), "synthetic_trunc_local_size.wasm" },
		{ wasm_trunc_local_idx, sizeof(wasm_trunc_local_idx), "synthetic_trunc_local_idx.wasm" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_cases); i++) {
		RzBuffer *trunc_buf = rz_buf_new_with_bytes(trunc_cases[i].data, trunc_cases[i].size);
		mu_assert_notnull(trunc_buf, "wasm truncated buffer");
		opt.filename = trunc_cases[i].name;
		RzBinFile *trunc_bf = rz_bin_open_buf(bin, trunc_buf, &opt);
		mu_assert_notnull(trunc_bf, "open truncated wasm without crash or leak");
		rz_bin_file_delete(bin, trunc_bf);
		rz_buf_free(trunc_buf);
	}

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static bool bin_obj_has_symbol(RzBinObject *obj, const char *name) {
	const RzPVector /*<RzBinSymbol *>*/ *symbols = rz_bin_object_get_symbols(obj);
	if (!symbols) {
		return false;
	}
	void **it;
	rz_pvector_foreach (symbols, it) {
		RzBinSymbol *sym = *it;
		if (sym && sym->name && RZ_STR_EQ(sym->name, name)) {
			return true;
		}
	}
	return false;
}

bool test_rz_bin_elf_arm_attributes_bounds(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/arm/elf/mini/mini-cortex-m4.elf", &orig_sz);
	mu_assert_notnull(orig, "slurp mini-cortex-m4.elf");
	mu_assert_true(orig_sz >= 0x158, "mini-cortex-m4.elf size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	static const struct {
		ut64 patch_off;
		ut32 patch_val;
		const char *expected_cpu;
		const char *desc;
	} cases[] = {
		{ 0x112, 0x46U, "cortexm", "baseline valid .ARM.attributes" },
		{ 0x112, 5U, "", "subsection_size=5 avoids underflow on aeabi" },
		{ 0x112, 0xffffffffU, "", "subsection_size=UT32_MAX avoids pointer overflow" },
		{ 0x11d, 0U, "", "subsubsection_size=0 avoids infinite loop" },
		{ 0x11d, 4U, "", "subsubsection_size=4 rejected (<5)" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 *copy = malloc(orig_sz);
		mu_assert_notnull(copy, "alloc arm copy");
		memcpy(copy, orig, orig_sz);
		rz_write_le32(copy + cases[i].patch_off, cases[i].patch_val);

		RzBuffer *buf = rz_buf_new_with_bytes(copy, orig_sz);
		free(copy);
		mu_assert_notnull(buf, cases[i].desc);

		RzBinOptions opt;
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/arm/elf/mini/mini-cortex-m4.elf";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, cases[i].desc);
		mu_assert_notnull(bf->o, cases[i].desc);
		const RzBinInfo *info = rz_bin_object_get_info(bf->o);
		mu_assert_notnull(info, cases[i].desc);
		mu_assert_streq(info->cpu ? info->cpu : "", cases[i].expected_cpu, cases[i].desc);

		rz_bin_file_delete(bin, bf);
		rz_buf_free(buf);
	}

	free(orig);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_elf_zero_dynamic_entsize(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/elf/ioli/crackme0x00", &orig_sz);
	mu_assert_notnull(orig, "slurp crackme0x00");
	mu_assert_true(orig_sz >= 0x1000, "crackme0x00 size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// 1. Patch DT_RELENT value (offset 0xfa4) to 0: must not hang in get_relocs_entry().
	ut8 *rel_copy = malloc(orig_sz);
	mu_assert_notnull(rel_copy, "alloc crackme0x00 rel copy");
	memcpy(rel_copy, orig, orig_sz);
	rz_write_le32(rel_copy + 0xfa4, 0);
	RzBuffer *rel_buf = rz_buf_new_with_bytes(rel_copy, orig_sz);
	free(rel_copy);
	mu_assert_notnull(rel_buf, "rel_buf");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/ioli/crackme0x00";
	RzBinFile *bf = rz_bin_open_buf(bin, rel_buf, &opt);
	mu_assert_notnull(bf, "open crackme0x00 with DT_RELENT=0");
	mu_assert_notnull(bf->o, "bin object with DT_RELENT=0");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(rel_buf);

	// 2. Patch DT_SYMENT value (offset 0xf64) to 0: must skip dynamic symbols without looping on symbol 0.
	ut8 *sym_copy = malloc(orig_sz);
	mu_assert_notnull(sym_copy, "alloc crackme0x00 sym copy");
	memcpy(sym_copy, orig, orig_sz);
	rz_write_le32(sym_copy + 0xf64, 0);
	RzBuffer *sym_buf = rz_buf_new_with_bytes(sym_copy, orig_sz);
	free(sym_copy);
	mu_assert_notnull(sym_buf, "sym_buf");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/ioli/crackme0x00";
	bf = rz_bin_open_buf(bin, sym_buf, &opt);
	mu_assert_notnull(bf, "open crackme0x00 with DT_SYMENT=0");
	mu_assert_notnull(bf->o, "bin object with DT_SYMENT=0");
	mu_assert_true(bin_obj_has_symbol(bf->o, "main"), "section symbols still resolved when DT_SYMENT=0");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(sym_buf);

	free(orig);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_elf_gnu_debugdata_no_recursion(void) {
	size_t orig_sz = 0;
	ut8 *orig = (ut8 *)rz_file_slurp("bins/elf/fedora_32_bin_ls", &orig_sz);
	mu_assert_notnull(orig, "slurp fedora_32_bin_ls");
	mu_assert_true(orig_sz >= 0x24ee0, "fedora_32_bin_ls size");

	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// 1. Baseline: depth-1 .gnu_debugdata symbols are still extracted.
	RzBuffer *orig_buf = rz_buf_new_with_bytes(orig, orig_sz);
	mu_assert_notnull(orig_buf, "orig_buf");
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/fedora_32_bin_ls";
	RzBinFile *bf = rz_bin_open_buf(bin, orig_buf, &opt);
	mu_assert_notnull(bf, "open fedora_32_bin_ls");
	mu_assert_notnull(bf->o, "bin object");
	mu_assert_true(bin_obj_has_symbol(bf->o, "x2realloc"), "depth-1 .gnu_debugdata symbol resolved");
	rz_bin_file_delete(bin, bf);

	// 2. Embed fedora_32_bin_ls (which itself has .gnu_debugdata) inside outer .gnu_debugdata.
	//    Recursion must stop at depth 1 so depth-2 symbol "x2realloc" is NOT extracted.
	RzBuffer *enc_buf = rz_buf_new_empty(0);
	mu_assert_notnull(enc_buf, "enc_buf");
	mu_assert_true(rz_lzma_enc_buf(orig_buf, enc_buf, 1 << 13, NULL), "lzma compress inner ELF");
	rz_buf_free(orig_buf);

	ut64 enc_sz = rz_buf_size(enc_buf);
	mu_assert_true(enc_sz > 0, "compressed size > 0");
	ut8 *nested = malloc(orig_sz + enc_sz);
	mu_assert_notnull(nested, "alloc nested ELF");
	memcpy(nested, orig, orig_sz);
	mu_assert_eq(rz_buf_read_at(enc_buf, 0, nested + orig_sz, enc_sz), (st64)enc_sz, "read compressed ELF");
	rz_buf_free(enc_buf);
	free(orig);

	// Point section [29] (.gnu_debugdata) sh_offset/sh_size to the appended compressed ELF.
	rz_write_le64(nested + 0x24ed0, orig_sz);
	rz_write_le64(nested + 0x24ed8, enc_sz);

	RzBuffer *nested_buf = rz_buf_new_with_bytes(nested, orig_sz + enc_sz);
	free(nested);
	mu_assert_notnull(nested_buf, "nested_buf");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/elf/fedora_32_bin_ls";
	bf = rz_bin_open_buf(bin, nested_buf, &opt);
	mu_assert_notnull(bf, "open nested .gnu_debugdata ELF");
	mu_assert_notnull(bf->o, "nested bin object");
	mu_assert_false(bin_obj_has_symbol(bf->o, "x2realloc"), "depth-2 .gnu_debugdata must not be parsed recursively");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(nested_buf);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_golang_buildinfo_truncated(void) {
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	// Part 1: Go 1.18+ inline buildinfo truncation cases (parse_go_build_info).
	size_t go121_sz = 0;
	ut8 *go121 = (ut8 *)rz_file_slurp("bins/golang/go-re-sample-linux-amd64-go121", &go121_sz);
	mu_assert_notnull(go121, "slurp go-re-sample-linux-amd64-go121");
	mu_assert_true(go121_sz >= 0x12f040, "go121 size");

	static const struct {
		ut64 bi_size;
		const char *expected_compiler;
		const char *desc;
	} go121_cases[] = {
		{ 16, NULL, "truncated 32-byte buildinfo header rejected" },
		{ 36, NULL, "truncated inline version string rejected without heap leak" },
		{ 44, "go1.21.3", "valid version with truncated settings omits leaked settings" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(go121_cases); i++) {
		size_t cut_sz = 0x12f000 + go121_cases[i].bi_size;
		ut8 *copy = malloc(cut_sz);
		mu_assert_notnull(copy, "alloc go121 copy");
		memcpy(copy, go121, cut_sz);
		// Update .go.buildinfo sh_size so the section stays valid up to the truncated EOF.
		rz_write_le64(copy + 0x3b0, go121_cases[i].bi_size);

		RzBuffer *buf = rz_buf_new_with_bytes(copy, cut_sz);
		free(copy);
		mu_assert_notnull(buf, go121_cases[i].desc);

		RzBinOptions opt;
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/golang/go-re-sample-linux-amd64-go121";
		RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
		mu_assert_notnull(bf, go121_cases[i].desc);
		mu_assert_notnull(bf->o, go121_cases[i].desc);
		const RzBinInfo *info = rz_bin_object_get_info(bf->o);
		mu_assert_notnull(info, go121_cases[i].desc);
		if (go121_cases[i].expected_compiler) {
			mu_assert_notnull(info->compiler, go121_cases[i].desc);
			mu_assert_streq(info->compiler, go121_cases[i].expected_compiler, go121_cases[i].desc);
		} else {
			mu_assert_true(RZ_STR_ISEMPTY(info->compiler), go121_cases[i].desc);
		}

		rz_bin_file_delete(bin, bf);
		rz_buf_free(buf);
	}
	free(go121);

	// Part 2: Pre-Go 1.18 table buildinfo truncation cases (go_string_from_table).
	size_t go115_sz = 0;
	ut8 *go115 = (ut8 *)rz_file_slurp("bins/golang/hello_go_strip.elf", &go115_sz);
	mu_assert_notnull(go115, "slurp hello_go_strip.elf");
	mu_assert_true(go115_sz >= 0x156000, "hello_go_strip.elf size");

	// 2a. Version string pointer near EOF with length exceeding remaining bytes.
	ut8 *copy_str = malloc(go115_sz);
	mu_assert_notnull(copy_str, "alloc go115 str copy");
	memcpy(copy_str, go115, go115_sz);
	rz_write_le64(copy_str + 0x14ece0, 0x55593cULL);
	rz_write_le64(copy_str + 0x14ece8, 0x1000ULL);
	RzBuffer *buf_str = rz_buf_new_with_bytes(copy_str, go115_sz);
	free(copy_str);
	mu_assert_notnull(buf_str, "buf_str");

	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/hello_go_strip.elf";
	RzBinFile *bf = rz_bin_open_buf(bin, buf_str, &opt);
	mu_assert_notnull(bf, "open go115 truncated string");
	mu_assert_notnull(bf->o, "go115 bin object");
	const RzBinInfo *info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "go115 info");
	mu_assert_true(RZ_STR_ISEMPTY(info->compiler), "short read in go_string_from_table rejected");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf_str);

	// 2b. Table entry pointer 8 bytes before EOF (< 16 bytes for 64-bit entry).
	size_t cut_tbl_sz = 0x155940;
	ut8 *copy_tbl = malloc(cut_tbl_sz);
	mu_assert_notnull(copy_tbl, "alloc go115 tbl copy");
	memcpy(copy_tbl, go115, cut_tbl_sz);
	rz_write_le64(copy_tbl + 0x140010, 0x555938ULL);
	RzBuffer *buf_tbl = rz_buf_new_with_bytes(copy_tbl, cut_tbl_sz);
	free(copy_tbl);
	mu_assert_notnull(buf_tbl, "buf_tbl");

	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "bins/golang/hello_go_strip.elf";
	bf = rz_bin_open_buf(bin, buf_tbl, &opt);
	mu_assert_notnull(bf, "open go115 truncated table entry");
	mu_assert_notnull(bf->o, "go115 tbl bin object");
	info = rz_bin_object_get_info(bf->o);
	mu_assert_notnull(info, "go115 tbl info");
	mu_assert_true(RZ_STR_ISEMPTY(info->compiler), "short table entry read in go_string_from_table rejected");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(buf_tbl);

	free(go115);
	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

bool test_rz_bin_pe_security_guards(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	rz_io_bind(io, &bin->iob);

	size_t pe_sz = 0;
	ut8 *pe_base = (ut8 *)rz_file_slurp("bins/pe/normal.exe", &pe_sz);
	mu_assert_notnull(pe_base, "slurp normal.exe");
	mu_assert_true(pe_sz >= 0x160, "normal.exe size");
	const ut32 orig_lfanew = rz_read_le32(pe_base + 0x3c);
	mu_assert_eq(orig_lfanew, 0x40, "normal.exe e_lfanew");

	// 1. Unaligned e_lfanew (% 4 == 1) and near-EOF NT header via IO-backed rz_bin_open_io
	//    (exercises chunked rz_buf_fwd_scan path in PE_(bin_pe_get_actual_checksum)).
	const size_t unaligned_sz = pe_sz + 1;
	ut8 *unaligned = malloc(unaligned_sz);
	mu_assert_notnull(unaligned, "alloc unaligned PE");
	memcpy(unaligned, pe_base, orig_lfanew);
	unaligned[orig_lfanew] = 0;
	memcpy(unaligned + orig_lfanew + 1, pe_base + orig_lfanew, pe_sz - orig_lfanew);
	rz_write_le32(unaligned + 0x3c, orig_lfanew + 1);

	char uri[64];
	rz_strf(uri, "malloc://%" PFMTSZu, unaligned_sz);
	RzIODesc *desc = rz_io_open(io, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open malloc:// for unaligned PE");
	mu_assert_true(rz_io_write_at(io, 0, unaligned, unaligned_sz), "write unaligned PE");
	RzBinOptions opt;
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	RzBinFile *bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open unaligned PE via rz_bin_open_io");
	mu_assert_notnull(bf->o, "unaligned PE bin object");
	mu_assert_streq(bf->o->plugin->name, "pe", "unaligned PE plugin");
	mu_assert_notnull(bf->o->info, "unaligned PE info");
	mu_assert_notnull(bf->o->info->actual_checksum, "unaligned PE actual checksum");
	rz_bin_file_delete(bin, bf);
	rz_io_desc_close(desc);

	// Truncate unaligned PE close to NT header end (size % 4 == 3)
	const size_t trunc_sz = orig_lfanew + 1 + 0xf8 + 2;
	rz_strf(uri, "malloc://%" PFMTSZu, trunc_sz);
	desc = rz_io_open(io, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open malloc:// for truncated unaligned PE");
	mu_assert_true(rz_io_write_at(io, 0, unaligned, trunc_sz), "write truncated unaligned PE");
	rz_bin_options_init(&opt, desc->fd, 0, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open truncated unaligned PE");
	mu_assert_notnull(bf->o, "truncated PE bin object");
	mu_assert_streq(bf->o->plugin->name, "pe", "truncated PE plugin");
	rz_bin_file_delete(bin, bf);
	rz_io_desc_close(desc);
	free(unaligned);

	// 2. PE COFF symbol table signed 32-bit int overflow (0x0e38e390 * 18 wraps to 32 in int32)
	ut8 *ovf_pe = malloc(pe_sz);
	mu_assert_notnull(ovf_pe, "alloc ovf PE");
	memcpy(ovf_pe, pe_base, pe_sz);
	rz_write_le32(ovf_pe + orig_lfanew + 12, 0x40); // PointerToSymbolTable
	rz_write_le32(ovf_pe + orig_lfanew + 16, 0x0e38e390U); // NumberOfSymbols
	RzBuffer *ovf_buf = rz_buf_new_with_bytes(ovf_pe, pe_sz);
	free(ovf_pe);
	mu_assert_notnull(ovf_buf, "ovf PE buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "ovf_coff_syms.exe";
	bf = rz_bin_open_buf(bin, ovf_buf, &opt);
	mu_assert_notnull(bf, "open PE with overflowing NumberOfSymbols");
	mu_assert_notnull(bf->o, "ovf PE bin object");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(ovf_buf);

	// 3. PE COFF symbol table longname OOB read fallback ("unk_0") & short-read NUL termination
	const char strtab[] = "\x0c\x00\x00\x00longsym";
	const size_t coff_pe_sz = pe_sz + 36 + sizeof(strtab);
	ut8 *coff_pe = calloc(1, coff_pe_sz);
	mu_assert_notnull(coff_pe, "alloc coff PE");
	memcpy(coff_pe, pe_base, pe_sz);
	memcpy(coff_pe + orig_lfanew + 24 + 0xe0, ".text", 6); // name section 0 ".text"
	rz_write_le32(coff_pe + orig_lfanew + 12, (ut32)pe_sz); // PointerToSymbolTable
	rz_write_le32(coff_pe + orig_lfanew + 16, 2); // NumberOfSymbols = 2
	// Symbol 0: longname pointing past EOF -> must fall back to "unk_0"
	rz_write_le32(coff_pe + pe_sz + 4, 0xffff0000U); // string table offset OOB
	rz_write_le16(coff_pe + pe_sz + 12, 1); // secnum = 1 (.text)
	rz_write_le16(coff_pe + pe_sz + 14, 32); // symtype = 32
	// Symbol 1: longname with short read (< 128 bytes before EOF) -> "longsym"
	rz_write_le32(coff_pe + pe_sz + 18 + 4, 4); // string table offset = 4
	rz_write_le16(coff_pe + pe_sz + 18 + 12, 1); // secnum = 1 (.text)
	rz_write_le16(coff_pe + pe_sz + 18 + 14, 32); // symtype = 32
	memcpy(coff_pe + pe_sz + 36, strtab, sizeof(strtab));

	RzBuffer *coff_buf = rz_buf_new_with_bytes(coff_pe, coff_pe_sz);
	free(coff_pe);
	mu_assert_notnull(coff_buf, "coff PE buffer");
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "coff_longname.exe";
	bf = rz_bin_open_buf(bin, coff_buf, &opt);
	mu_assert_notnull(bf, "open PE with COFF longname symbols");
	mu_assert_notnull(bf->o, "coff PE bin object");
	const RzPVector /*<RzBinSymbol *>*/ *syms = rz_bin_object_get_symbols(bf->o);
	mu_assert_notnull(syms, "coff PE symbols");
	bool saw_unk0 = false;
	bool saw_longsym = false;
	void **it;
	rz_pvector_foreach (syms, it) {
		RzBinSymbol *sym = *it;
		if (sym->name && RZ_STR_EQ(sym->name, "unk_0")) {
			saw_unk0 = true;
		} else if (sym->name && RZ_STR_EQ(sym->name, "longsym")) {
			saw_longsym = true;
		}
	}
	mu_assert_true(saw_unk0, "OOB COFF longname should fall back to unk_0");
	mu_assert_true(saw_longsym, "short-read COFF longname should decode cleanly");
	rz_bin_file_delete(bin, bf);
	rz_buf_free(coff_buf);
	free(pe_base);

	// 4. .NET #~ metadata huge rowcount (BIT_TYPEDEF, BIT_METHODDEF) and VersionStringLength
	size_t dn_sz = 0;
	ut8 *dn_base = (ut8 *)rz_file_slurp("bins/pe/dotnet20.exe", &dn_sz);
	mu_assert_notnull(dn_base, "slurp dotnet20.exe");
	mu_assert_true(dn_sz >= 0x310, "dotnet20.exe size");

	const size_t patch_offsets[] = {
		0x2f4, // BIT_TYPEDEF rowcount
		0x2f8, // BIT_METHODDEF rowcount
		0x274, // VersionStringLength
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(patch_offsets); i++) {
		ut8 *dn_bad = malloc(dn_sz);
		mu_assert_notnull(dn_bad, "alloc patched dotnet PE");
		memcpy(dn_bad, dn_base, dn_sz);
		// Clear Resource DataDirectory[2] (0x108) to avoid unrelated pe_rsrc sdb leak
		memset(dn_bad + 0x108, 0, 8);
		rz_write_le32(dn_bad + patch_offsets[i], 0x7fffffffU);
		RzBuffer *dn_buf = rz_buf_new_with_bytes(dn_bad, dn_sz);
		free(dn_bad);
		mu_assert_notnull(dn_buf, "patched dotnet buffer");
		rz_bin_options_init(&opt, -1, 0, 0, false);
		opt.filename = "bins/pe/dotnet20.exe";
		bf = rz_bin_open_buf(bin, dn_buf, &opt);
		mu_assert_notnull(bf, "open patched dotnet PE cleanly");
		rz_bin_file_delete(bin, bf);
		rz_buf_free(dn_buf);
	}
	free(dn_base);

	rz_bin_free(bin);
	rz_io_free(io);
	mu_end;
}

static RzBinFile *open_patched_pe(RzBin *bin, const ut8 *data, size_t size, size_t offset, const ut32 *words, size_t count) {
	ut8 *copy = rz_mem_dup(data, size);
	if (!copy) {
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le32(copy + offset + i * sizeof(ut32), words[i]);
	}
	RzBuffer *buf = rz_buf_new_with_bytes(copy, size);
	free(copy);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = "patched.dll";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

bool test_rz_bin_pe_malformed_exports_relocs(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");
	size_t size = 0;
	ut8 *data = (ut8 *)rz_file_slurp("bins/pe/Lab05-01.dll", &size);
	mu_assert_notnull(data, "slurp Lab05-01.dll");
	mu_assert_eq(size, 134085, "Lab05-01.dll size");
	const size_t export_functions = 0x16750 + 20; // NumberOfFunctions, then NumberOfNames
	const size_t reloc_block = 0x1e600;
	const size_t reloc_directory = 0x1b0;

	RzBinFile *bf = open_patched_pe(bin, data, size, 0, NULL, 0);
	mu_assert_notnull(bf, "open Lab05-01.dll");
	mu_assert_notnull(bf->o->relocs, "relocs");
	const size_t relocs_count = bf->o->relocs->relocs_count;
	mu_assert_true(relocs_count > 1000, "number of relocs");
	const size_t symbols_count = rz_pvector_len(rz_bin_object_get_symbols(bf->o));
	rz_bin_file_delete(bin, bf);

	// the counts must neither wrap nor be allocated before checking them
	const ut32 counts[][2] = {
		{ UT32_MAX, 9 },
		{ 9, UT32_MAX },
		{ 0xffff, 9 },
		{ 9, 0x10000 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(counts); i++) {
		bf = open_patched_pe(bin, data, size, export_functions, counts[i], 2);
		mu_assert_notnull(bf, "open PE with too many exports");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_symbols(bf->o)), symbols_count - 9, "no exports");
		rz_bin_file_delete(bin, bf);
	}

	// an empty block, then the rest of the first block: its first 4 entries are now a header
	mu_assert_eq(rz_read_le32(data + reloc_block + 4), 0x174, "size of the first block");
	const ut32 blocks[] = { 0x1000, 8, 0x1000, 0x174 - 8 };
	bf = open_patched_pe(bin, data, size, reloc_block, blocks, RZ_ARRAY_SIZE(blocks));
	mu_assert_notnull(bf, "open PE with an empty reloc block");
	mu_assert_notnull(bf->o->relocs, "relocs after an empty block");
	mu_assert_eq(bf->o->relocs->relocs_count, relocs_count - 4, "relocs after an empty block");
	rz_bin_file_delete(bin, bf);

	// a directory without an address is not one at the offset 0
	const ut32 no_address[] = { 0, 0x1850 };
	bf = open_patched_pe(bin, data, size, reloc_directory, no_address, RZ_ARRAY_SIZE(no_address));
	mu_assert_notnull(bf, "open PE without relocs");
	mu_assert_true(!bf->o->relocs || !bf->o->relocs->relocs_count, "no relocs");
	rz_bin_file_delete(bin, bf);

	free(data);
	rz_bin_free(bin);
	mu_end;
}

typedef struct {
	size_t offset;
	ut32 value;
} PeWordPatch;

static RzBinFile *open_patched_pe_words(RzBin *bin, const ut8 *data, size_t size,
	const PeWordPatch *patches, size_t count, const char *filename) {
	ut8 *copy = rz_mem_dup(data, size);
	if (!copy) {
		return NULL;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le32(copy + patches[i].offset, patches[i].value);
	}
	RzBuffer *buf = rz_buf_new_with_bytes(copy, size);
	free(copy);
	if (!buf) {
		return NULL;
	}
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = filename;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static bool assert_pe_imports_and_ep(RzBinFile *bf, size_t exp_libs, size_t exp_imports,
	ut64 exp_ep_paddr, const char *ctx) {
	mu_assert_notnull(bf, ctx);
	mu_assert_notnull(bf->o, ctx);
	const RzPVector /*<RzBinAddr *>*/ *entries = rz_bin_object_get_entries(bf->o);
	mu_assert_notnull(entries, ctx);
	mu_assert_eq(rz_pvector_len(entries), 1, ctx);
	const RzBinAddr *ep = rz_pvector_at(entries, 0);
	mu_assert_eq(ep->paddr, exp_ep_paddr, ctx);

	const RzPVector /*<char *>*/ *libs = rz_bin_object_get_libs(bf->o);
	mu_assert_notnull(libs, ctx);
	mu_assert_eq(rz_pvector_len(libs), exp_libs, ctx);

	const RzPVector /*<RzBinImport *>*/ *imports = rz_bin_object_get_imports(bf->o);
	mu_assert_notnull(imports, ctx);
	mu_assert_eq(rz_pvector_len(imports), exp_imports, ctx);
	return true;
}

bool test_rz_bin_pe_rva_to_paddr_raw_bounds(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_notnull(bin, "rz_bin_new");

	// Part 1: PE32 (bins/pe/a.exe)
	// Sections: [0]@0x178 .text (va=0x1000, pa=0x400), [1]@0x1a0 .data,
	//           [2]@0x1c8 .rdata, [3]@0x1f0 .bss (va=0x4000, rs=0), [4]@0x218 .idata (va=0x5000).
	size_t pe32_sz = 0;
	ut8 *pe32 = (ut8 *)rz_file_slurp("bins/pe/a.exe", &pe32_sz);
	mu_assert_notnull(pe32, "slurp a.exe");
	mu_assert_eq(pe32_sz, 0x1600, "a.exe size");

	RzBinFile *bf = open_patched_pe_words(bin, pe32, pe32_sz, NULL, 0, "bins/pe/a.exe");
	mu_assert_notnull(bf, "open baseline a.exe");
	mu_assert_notnull(bf->o, "baseline a.exe obj");
	const size_t pe32_libs = rz_pvector_len(rz_bin_object_get_libs(bf->o));
	const size_t pe32_imports = rz_pvector_len(rz_bin_object_get_imports(bf->o));
	mu_assert_true(pe32_libs > 0, "a.exe has libs");
	mu_assert_true(pe32_imports > 0, "a.exe has imports");
	const ut64 pe32_ep = ((const RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf->o), 0))->paddr;
	mu_assert_eq(pe32_ep, 0x680, "a.exe baseline ep paddr");
	rz_bin_file_delete(bin, bf);

	// 1a. Inflated .text VirtualSize overlapping .idata must not shadow raw-backed .idata.
	const PeWordPatch pe32_overlap[] = {
		{ 0x178 + 8, 0x187e914U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_overlap, RZ_ARRAY_SIZE(pe32_overlap), "a_overlap.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 overlapping vsize"),
		"pe32 overlapping vsize");
	rz_bin_file_delete(bin, bf);

	// 1b. High-bit VirtualSize (>= 0x80000000) must not truncate/sign-extend via signed int.
	const PeWordPatch pe32_high_vsize[] = {
		{ 0x178 + 8, 0x80010000U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_high_vsize, RZ_ARRAY_SIZE(pe32_high_vsize), "a_high_vsize.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 high-bit vsize"),
		"pe32 high-bit vsize");
	rz_bin_file_delete(bin, bf);

	// 1c. Huge SizeOfRawData clamped by VirtualSize (paddr + off < bin->size for .idata).
	const PeWordPatch pe32_huge_raw[] = {
		{ 0x1a0 + 8, 0x1000 }, // .data VirtualSize
		{ 0x1a0 + 12, 0x4000 }, // .data VirtualAddress
		{ 0x1a0 + 16, 0x100000 }, // .data SizeOfRawData
		{ 0x1a0 + 20, 0x400 }, // .data PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_huge_raw, RZ_ARRAY_SIZE(pe32_huge_raw), "a_huge_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 huge raw size"),
		"pe32 huge raw size");
	rz_bin_file_delete(bin, bf);

	// 1d. Empty span, PointerToRawData >= file size, and EOF-truncated raw data must not shadow .idata.
	const PeWordPatch pe32_oob_raw[] = {
		{ 0x1a0 + 8, 0 }, // [1] empty VirtualSize
		{ 0x1a0 + 12, 0x5000 }, // [1] VirtualAddress
		{ 0x1a0 + 16, 0 }, // [1] empty SizeOfRawData
		{ 0x1a0 + 20, 0 }, // [1] PointerToRawData
		{ 0x1c8 + 8, 0x1000 }, // [2] VirtualSize
		{ 0x1c8 + 12, 0x5000 }, // [2] VirtualAddress
		{ 0x1c8 + 16, 0x1000 }, // [2] SizeOfRawData
		{ 0x1c8 + 20, (ut32)pe32_sz }, // [2] PointerToRawData == EOF
		{ 0x1f0 + 8, 0x2000 }, // [3] VirtualSize
		{ 0x1f0 + 12, 0x4800 }, // [3] VirtualAddress
		{ 0x1f0 + 16, 0x2000 }, // [3] SizeOfRawData
		{ 0x1f0 + 20, (ut32)(pe32_sz - 0x200) }, // [3] truncated before 0x5000
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_oob_raw, RZ_ARRAY_SIZE(pe32_oob_raw), "a_oob_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 out-of-file raw bounds"),
		"pe32 out-of-file raw bounds");
	rz_bin_file_delete(bin, bf);

	// 1e. Unbacked .bss RVA still resolves via Pass 2 fallback.
	const PeWordPatch pe32_bss[] = {
		{ 0xa8, 0x4020 }, // AddressOfEntryPoint inside .bss (va=0x4000, rs=0)
		{ 0x1f0 + 20, 0x400 }, // .bss PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_bss, RZ_ARRAY_SIZE(pe32_bss), "a_bss.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, 0x420, "pe32 bss fallback"),
		"pe32 bss fallback");
	rz_bin_file_delete(bin, bf);

	// 1f. paddr + off exceeding UT32_MAX must not wrap into [0, bin->size) on PE32.
	const PeWordPatch pe32_nowrap[] = {
		{ 0xa8, 0x7410 }, // AddressOfEntryPoint (off = 0x1410 -> 0x100000410, not wrapped 0x410)
		{ 0x1f0 + 8, 0x2000 }, // .bss VirtualSize
		{ 0x1f0 + 12, 0x6000 }, // .bss VirtualAddress
		{ 0x1f0 + 16, 0 }, // .bss SizeOfRawData
		{ 0x1f0 + 20, 0xfffff000U }, // .bss PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_nowrap, RZ_ARRAY_SIZE(pe32_nowrap), "a_nowrap.exe");
	// 0x100000410 >= bin->size, so compute_entrypoint falls back to .text paddr (0x400).
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, 0x400, "pe32 >4GiB paddr no wrap"),
		"pe32 >4GiB paddr no wrap");
	// 1g. Empty section (vsize == 0, SizeOfRawData == 0, unaligned PointerToRawData -> size > 0
	// after FileAlignment fixup) must not shadow raw-backed .idata.
	const PeWordPatch pe32_empty_unaligned[] = {
		{ 0x1a0 + 8, 0 }, // [1] empty VirtualSize
		{ 0x1a0 + 12, 0x5000 }, // [1] VirtualAddress == .idata
		{ 0x1a0 + 16, 0 }, // [1] empty SizeOfRawData
		{ 0x1a0 + 20, 0x5f0 }, // [1] unaligned PointerToRawData -> paddr=0x400, size=0x1f0
	};
	bf = open_patched_pe_words(bin, pe32, pe32_sz, pe32_empty_unaligned, RZ_ARRAY_SIZE(pe32_empty_unaligned), "a_empty_unaligned.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe32_libs, pe32_imports, pe32_ep, "pe32 empty unaligned section"),
		"pe32 empty unaligned section");
	rz_bin_file_delete(bin, bf);
	free(pe32);

	// Part 2: PE64 (bins/pe/seh_x64.exe)
	// Sections: [0]@0x1f0 .text (va=0x1000, pa=0x400), [1]@0x218 .rdata (va=0x2000, imports at 0x289c),
	//           [2]@0x240 .data (va=0x3000).
	size_t pe64_sz = 0;
	ut8 *pe64 = (ut8 *)rz_file_slurp("bins/pe/seh_x64.exe", &pe64_sz);
	mu_assert_notnull(pe64, "slurp seh_x64.exe");
	mu_assert_eq(pe64_sz, 0x2800, "seh_x64.exe size");

	bf = open_patched_pe_words(bin, pe64, pe64_sz, NULL, 0, "bins/pe/seh_x64.exe");
	mu_assert_notnull(bf, "open baseline seh_x64.exe");
	mu_assert_notnull(bf->o, "baseline seh_x64.exe obj");
	const size_t pe64_libs = rz_pvector_len(rz_bin_object_get_libs(bf->o));
	const size_t pe64_imports = rz_pvector_len(rz_bin_object_get_imports(bf->o));
	mu_assert_true(pe64_libs > 0, "seh_x64.exe has libs");
	mu_assert_true(pe64_imports > 0, "seh_x64.exe has imports");
	const ut64 pe64_ep = ((const RzBinAddr *)rz_pvector_at(rz_bin_object_get_entries(bf->o), 0))->paddr;
	mu_assert_eq(pe64_ep, 0x8a8, "seh_x64.exe baseline ep paddr");
	rz_bin_file_delete(bin, bf);

	// 2a. Overlapping high-bit VirtualSize on PE64.
	const PeWordPatch pe64_overlap[] = {
		{ 0x1f0 + 8, 0x80020000U }, // .text VirtualSize
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_overlap, RZ_ARRAY_SIZE(pe64_overlap), "seh64_overlap.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, pe64_ep, "pe64 overlapping + high-bit vsize"),
		"pe64 overlapping + high-bit vsize");
	rz_bin_file_delete(bin, bf);

	// 2b. Huge SizeOfRawData clamped by VirtualSize on PE64 (0x289c - 0x1000 = 0x189c < 0x2800 - 0x400).
	const PeWordPatch pe64_huge_raw[] = {
		{ 0x1f0 + 16, 0x100000 }, // .text SizeOfRawData
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_huge_raw, RZ_ARRAY_SIZE(pe64_huge_raw), "seh64_huge_raw.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, pe64_ep, "pe64 huge raw size"),
		"pe64 huge raw size");
	rz_bin_file_delete(bin, bf);

	// 2c. PE64 Pass 2 unbacked BSS fallback.
	const PeWordPatch pe64_bss[] = {
		{ 0x110, 0x3020 }, // AddressOfEntryPoint inside .data (va=0x3000)
		{ 0x240 + 16, 0 }, // .data SizeOfRawData = 0
		{ 0x240 + 20, 0x400 }, // .data PointerToRawData
	};
	bf = open_patched_pe_words(bin, pe64, pe64_sz, pe64_bss, RZ_ARRAY_SIZE(pe64_bss), "seh64_bss.exe");
	mu_assert_true(assert_pe_imports_and_ep(bf, pe64_libs, pe64_imports, 0x420, "pe64 bss fallback"),
		"pe64 bss fallback");
	rz_bin_file_delete(bin, bf);
	free(pe64);

	rz_bin_free(bin);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_bin);
	mu_run_test(test_rz_bin_reloc_storage);
	mu_run_test(test_rz_bin_file_delete);
	mu_run_test(test_rz_bin_file_delete_all);
	mu_run_test(test_rz_bin_wasm_custom_names);
	mu_run_test(test_rz_bin_sections_mapping);
	mu_run_test(test_rz_bin_p2v2p);
	mu_run_test(test_rz_bin_plugin_destroy_and_sections);
	mu_run_test(test_rz_bin_golang_buildinfo_chunk_offset);
	mu_run_test(test_rz_bin_pe_obfuscated_go_pclntab);
	mu_run_test(test_rz_bin_elf_arm_attributes_bounds);
	mu_run_test(test_rz_bin_elf_zero_dynamic_entsize);
	mu_run_test(test_rz_bin_elf_gnu_debugdata_no_recursion);
	mu_run_test(test_rz_bin_golang_buildinfo_truncated);
	mu_run_test(test_rz_bin_pe_security_guards);
	mu_run_test(test_rz_bin_pe_malformed_exports_relocs);
	mu_run_test(test_rz_bin_pe_rva_to_paddr_raw_bounds);
	return tests_passed != tests_run;
}

mu_main(all_tests)
