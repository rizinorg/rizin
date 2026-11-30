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

bool test_rz_bin_elf_eh_frame_function_ranges(void) {
	/* 1. ELF64 LE with .eh_frame: recovers 4 .text FDEs and skips .plt FDE (0x4003d0..0x400410) */
	RzBin *bin = rz_bin_new();
	RzIO *io = rz_io_new();
	rz_io_bind(io, &bin->iob);

	RzBinOptions opt = { 0 };
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	RzBinFile *bf = rz_bin_open(bin, "bins/elf/analysis/hello-linux-x86_64", &opt);
	mu_assert_notnull(bf, "open hello-linux-x86_64");
	const RzPVector *franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "elf64 function ranges");
	mu_assert_eq(rz_pvector_len(franges), 4, "4 .text FDEs (.plt FDE skipped)");
	bool has_entry = false;
	bool has_main = false;
	bool has_plt = false;
	void **it;
	rz_pvector_foreach (franges, it) {
		const RzBinFunctionRange *fr = *it;
		if (fr->start == 0x400410 && fr->end == 0x40043a) {
			has_entry = true;
		} else if (fr->start == 0x4004fc && fr->end == 0x400511) {
			has_main = true;
		} else if (fr->start == 0x4003d0) {
			has_plt = true;
		}
	}
	mu_assert_true(has_entry, "elf64 entry FDE recovered");
	mu_assert_true(has_main, "elf64 main FDE recovered");
	mu_assert_false(has_plt, "elf64 .plt FDE skipped");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 2. Sectionless ELF64 (e_shnum=0): PT_GNU_EH_FRAME fallback recovers FDEs */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	bf = rz_bin_open(bin, "bins/elf/analysis/dynamic-poffset", &opt);
	mu_assert_notnull(bf, "open sectionless dynamic-poffset");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "sectionless elf64 function ranges");
	mu_assert_true(rz_pvector_len(franges) >= 4, "PT_GNU_EH_FRAME recovers >= 4 FDEs");
	rz_pvector_foreach (franges, it) {
		const RzBinFunctionRange *fr = *it;
		mu_assert_true(fr->start < fr->end, "valid sectionless FDE bounds");
	}
	rz_bin_free(bin);
	rz_io_free(io);

	/* 3. ELF32 PIE with zPLR CIE (P=0x9b indirect pcrel sdata4) + base-address rebasing */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, 0, 0, false);
	bf = rz_bin_open(bin, "bins/elf/redpill", &opt);
	mu_assert_notnull(bf, "open elf32 redpill");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "elf32 zPLR function ranges");
	size_t redpill_cnt = rz_pvector_len(franges);
	mu_assert_true(redpill_cnt >= 15, "elf32 zPLR recovers FDEs");
	const RzBinFunctionRange *first0 = rz_pvector_at(franges, 0);
	ut64 orig_start = first0->start;
	ut64 orig_end = first0->end;
	bool redpill_has_plt = false;
	rz_pvector_foreach (franges, it) {
		const RzBinFunctionRange *fr = *it;
		if (fr->start == 0xd70) {
			redpill_has_plt = true;
		}
	}
	mu_assert_false(redpill_has_plt, "elf32 .plt FDE skipped");
	rz_bin_free(bin);
	rz_io_free(io);

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, 0x500000, 0, false);
	bf = rz_bin_open(bin, "bins/elf/redpill", &opt);
	mu_assert_notnull(bf, "open rebased elf32 redpill");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "rebased elf32 function ranges");
	mu_assert_eq(rz_pvector_len(franges), redpill_cnt, "rebased elf32 FDE count preserved");
	const RzBinFunctionRange *first_rebased = rz_pvector_at(franges, 0);
	mu_assert_eq(first_rebased->start, orig_start + 0x500000, "rebased start shifted by baddr");
	mu_assert_eq(first_rebased->end, orig_end + 0x500000, "rebased end shifted by baddr");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 4. Big-endian ELF64 .eh_frame (PowerPC64) */
	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
	bf = rz_bin_open(bin, "bins/elf/ppc/emulateme-ppc64be", &opt);
	mu_assert_notnull(bf, "open emulateme-ppc64be");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "ppc64be function ranges");
	mu_assert_eq(rz_pvector_len(franges), 2, "ppc64be recovers 2 FDEs");
	const RzBinFunctionRange *be0 = rz_pvector_at(franges, 0);
	const RzBinFunctionRange *be1 = rz_pvector_at(franges, 1);
	mu_assert_eq(be0->start, 0x100494, "ppc64be FDE 0 start");
	mu_assert_eq(be0->end, 0x1005c4, "ppc64be FDE 0 end");
	mu_assert_eq(be1->start, 0x1005c4, "ppc64be FDE 1 start");
	mu_assert_eq(be1->end, 0x1006c8, "ppc64be FDE 1 end");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 5. Real multi-arch ELF testbins exercising CIE v3, zRS, aligned, absptr, sdata8, udata4/8, and sectionless ELF32 */
	const char *extra_bins[] = {
		"bins/elf/riscv_bitmanip",
		"bins/elf/riscv_bitmanip_32",
		"bins/elf/ifunc_rel64",
		"bins/elf/elf-solaris-sparc-ls",
		"bins/elf/analysis/go_stripped",
		"bins/elf/analysis/mips64r2-ld-2.28.so",
		"bins/elf/ppc/emulateme-ppc64le",
		"bins/elf/analysis/clark",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(extra_bins); i++) {
		bin = rz_bin_new();
		io = rz_io_new();
		rz_io_bind(io, &bin->iob);
		rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
		bf = rz_bin_open(bin, extra_bins[i], &opt);
		mu_assert_notnull(bf, extra_bins[i]);
		franges = rz_bin_file_get_function_ranges(bf);
		mu_assert_notnull(franges, extra_bins[i]);
		mu_assert_true(rz_pvector_len(franges) > 0, extra_bins[i]);
		rz_bin_free(bin);
		rz_io_free(io);
	}

	/* 5b. Relocatable object, core dump, and ELF without .eh_frame return NULL/empty cleanly */
	const char *skip_bins[] = {
		"bins/elf/x86_64_relocs.o",
		"bins/elf/core/core-linux-x86",
		"bins/elf/msp430.elf",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(skip_bins); i++) {
		bin = rz_bin_new();
		io = rz_io_new();
		rz_io_bind(io, &bin->iob);
		rz_bin_options_init(&opt, 0, UT64_MAX, 0, false);
		bf = rz_bin_open(bin, skip_bins[i], &opt);
		mu_assert_notnull(bf, skip_bins[i]);
		franges = rz_bin_file_get_function_ranges(bf);
		mu_assert_true(!franges || rz_pvector_empty(franges), skip_bins[i]);
		rz_bin_free(bin);
		rz_io_free(io);
	}

	/* 6. In-memory copy of hello-linux-x86_64 exercising CIE v4, textrel/datarel, udata2/sdata2/uleb/sleb, DWARF64, and unknown aug */
	size_t fsz = 0;
	char *fbuf = rz_file_slurp("bins/elf/analysis/hello-linux-x86_64", &fsz);
	mu_assert_notnull(fbuf, "slurp hello-linux-x86_64");
	mu_assert_true(fsz >= 0x608 + 0xd4, "hello-linux-x86_64 size");
	ut8 eh[0xd4] = { 0 };
	size_t p = 0;
	/* CIE v4 (zR, enc=0x22 textrel|udata2), len=16 (total 20) */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 4;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 8;
	eh[p + 9] = 0;
	eh[p + 10] = 1;
	eh[p + 11] = 0x78;
	eh[p + 12] = 16;
	eh[p + 13] = 1;
	eh[p + 14] = 0x22;
	p += 16;
	/* FDE 1: textrel 0x400410 + 0x10, range 0x20 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le16(eh + p + 8, 0x10);
	rz_write_le16(eh + p + 10, 0x20);
	p += 12;
	/* CIE v1 (zR, enc=0x2a textrel|sdata2), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x2a;
	p += 16;
	/* FDE 2: textrel 0x400410 + 0x30, range 0x10 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le16(eh + p + 8, 0x30);
	rz_write_le16(eh + p + 10, 0x10);
	p += 12;
	/* CIE v1 (zR, enc=0x21 textrel|uleb128), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x21;
	p += 16;
	/* FDE 3: textrel 0x400410 + 0x40, range 0x10 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	eh[p + 8] = 0x40;
	eh[p + 9] = 0x10;
	p += 12;
	/* CIE v1 (zR, enc=0x29 textrel|sleb128), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x29;
	p += 16;
	/* FDE 4: textrel 0x400410 + 0x38, range 0x08 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 24);
	eh[p + 8] = 0x38;
	eh[p + 9] = 0x08;
	p += 12;
	/* CIE v1 (zR, enc=0x3b datarel|sdata4), len=16 */
	rz_write_le32(eh + p, 16);
	p += 4;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zR", 3);
	eh[p + 8] = 1;
	eh[p + 9] = 0x78;
	eh[p + 10] = 16;
	eh[p + 11] = 1;
	eh[p + 12] = 0x3b;
	p += 16;
	/* FDE 5: datarel (.got=0x6008c8) + (-0x200448) = 0x400480, range 0x10 */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le32(eh + p + 8, (ut32)(st32)-0x200448);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* DWARF64 CIE v1 with unknown aug letter 'X' */
	rz_write_le32(eh + p, UT32_MAX);
	rz_write_le64(eh + p + 4, 16);
	p += 12;
	eh[p + 4] = 1;
	memcpy(eh + p + 5, "zRX", 4);
	eh[p + 9] = 1;
	eh[p + 10] = 0x78;
	eh[p + 11] = 16;
	eh[p + 12] = 2;
	eh[p + 13] = 0x00;
	p += 16;
	memcpy(fbuf + 0x608, eh, sizeof(eh));

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	char *uri = rz_str_newf("malloc://%" PFMT64u, (ut64)fsz);
	RzIODesc *desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "open malloc:// for mutated elf64");
	mu_assert_true(rz_io_pwrite_at(io, 0, (const ut8 *)fbuf, fsz), "write mutated elf64");
	free(fbuf);
	rz_bin_options_init(&opt, desc->fd, UT64_MAX, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open mutated elf64");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "mutated elf64 function ranges");
	mu_assert_eq(rz_pvector_len(franges), 5, "5 variant FDEs recovered");
	const RzBinFunctionRange *v0 = rz_pvector_at(franges, 0);
	const RzBinFunctionRange *v4 = rz_pvector_at(franges, 4);
	mu_assert_eq(v0->start, 0x400420, "CIE v4 textrel|udata2 start");
	mu_assert_eq(v0->end, 0x400440, "CIE v4 textrel|udata2 end");
	mu_assert_eq(v4->start, 0x400480, "datarel|sdata4 start");
	mu_assert_eq(v4->end, 0x400490, "datarel|sdata4 end");
	rz_bin_free(bin);
	rz_io_free(io);

	/* 7. Second in-memory pass on hello-linux-x86_64 covering indirect/aligned/malformed CIE/FDE edge cases */
	fbuf = rz_file_slurp("bins/elf/analysis/hello-linux-x86_64", &fsz);
	mu_assert_notnull(fbuf, "slurp hello-linux-x86_64 pass 2");
	memset(eh, 0, sizeof(eh));
	p = 0;
	/* CIE 0 (off 0): v1 zR indirect|pcrel|sdata4 (0x9b), len=16 -> ends at 20 */
	rz_write_le32(eh + p, 16);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x9b;
	p += 20;
	/* FDE 0 (off 20): pc_begin field at vaddr 0x400608+28=0x400624 -> points to 0x4006c4 (eh+0xbc, delta +0xa0) */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 24);
	rz_write_le32(eh + p + 8, 0xa0);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* FDE 1 (off 36): bad indirect vaddr (unmapped) */
	rz_write_le32(eh + p, 12);
	rz_write_le32(eh + p + 4, 40);
	rz_write_le32(eh + p + 8, 0x10000000);
	rz_write_le32(eh + p + 12, 0x10);
	p += 16;
	/* CIE 1 (off 52): v1 zR aligned|absptr (0x50), len=13 -> ends at 69 (unaligned!) */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x50;
	p += 17;
	/* FDE 2 (off 69): pos=77 (rem=5 -> pads +3 to 80), absptr 0x400440 + range 0x10 */
	rz_write_le32(eh + p, 23);
	rz_write_le32(eh + p + 4, 21); /* 73 - 52 */
	rz_write_le64(eh + 80, 0x400440);
	rz_write_le64(eh + 88, 0x10);
	p += 27; /* off 96 */
	/* CIE 2 (off 96): bad version=2 (len=8) */
	rz_write_le32(eh + p, 8);
	eh[p + 8] = 2;
	p += 12; /* off 108 */
	/* CIE 3 (off 108): v4 with invalid addr_size=2 (len=12) */
	rz_write_le32(eh + p, 12);
	eh[p + 8] = 4;
	eh[p + 9] = 0;
	eh[p + 10] = 2;
	p += 16; /* off 124 */
	/* CIE 4 (off 124): v1 zR enc=0xff (DW_EH_PE_omit) -> FDE rejected */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0xff;
	p += 17; /* off 141 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 21);
	p += 12; /* off 153 */
	/* CIE 5 (off 153): v1 zR unsupported app=0x40 -> FDE rejected */
	rz_write_le32(eh + p, 13);
	eh[p + 8] = 1;
	memcpy(eh + p + 9, "zR", 3);
	eh[p + 12] = 1;
	eh[p + 13] = 0x78;
	eh[p + 14] = 16;
	eh[p + 15] = 1;
	eh[p + 16] = 0x43;
	p += 17; /* off 170 */
	rz_write_le32(eh + p, 8);
	rz_write_le32(eh + p + 4, 21);
	p += 12; /* off 182 */
	/* Skipped CIE (off 182, len=18 -> ends at 204 = 0xcc) holding indirect pointer 0x400420 at eh+0xbc (vaddr 0x4006c4) */
	rz_write_le32(eh + p, 18);
	eh[p + 8] = 99; /* bad version, skipped */
	rz_write_le64(eh + 0xbc, 0x400420);
	p += 22; /* off 204 = 0xcc */
	/* Truncated DWARF64 header at off 0xcc (only 8 bytes remaining < 12) */
	rz_write_le32(eh + p, UT32_MAX);
	memcpy(fbuf + 0x608, eh, sizeof(eh));

	bin = rz_bin_new();
	io = rz_io_new();
	rz_io_bind(io, &bin->iob);
	uri = rz_str_newf("malloc://%" PFMT64u, (ut64)fsz);
	desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	free(uri);
	mu_assert_notnull(desc, "open malloc:// for pass 2 elf64");
	mu_assert_true(rz_io_pwrite_at(io, 0, (const ut8 *)fbuf, fsz), "write pass 2 elf64");
	free(fbuf);
	rz_bin_options_init(&opt, desc->fd, UT64_MAX, 0, false);
	bf = rz_bin_open_io(bin, &opt);
	mu_assert_notnull(bf, "open pass 2 elf64");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "pass 2 function ranges");
	mu_assert_eq(rz_pvector_len(franges), 2, "indirect + aligned FDEs recovered");
	const RzBinFunctionRange *ind0 = rz_pvector_at(franges, 0);
	const RzBinFunctionRange *aln1 = rz_pvector_at(franges, 1);
	mu_assert_eq(ind0->start, 0x400420, "indirect FDE start");
	mu_assert_eq(ind0->end, 0x400430, "indirect FDE end");
	mu_assert_eq(aln1->start, 0x400440, "aligned FDE start");
	mu_assert_eq(aln1->end, 0x400450, "aligned FDE end");
	rz_bin_free(bin);
	rz_io_free(io);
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
	mu_run_test(test_rz_bin_elf_eh_frame_function_ranges);
	return tests_passed != tests_run;
}

mu_main(all_tests)
