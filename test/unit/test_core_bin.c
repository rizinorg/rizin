// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_bin_dwarf.h>
#include "minunit.h"

// --------------------------

static bool check_buffer(RzBuffer *b) {
	// match everything
	return true;
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static RzBinInfo *info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->file = strdup(bf->file);
	ret->has_va = 1;
	return ret;
}

static RzPVector *virtual_files(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_virtual_file_free);

	RzBinVirtualFile *vfile = RZ_NEW0(RzBinVirtualFile);
	vfile->name = strdup("vfile0");
	vfile->buf = rz_buf_new_with_bytes((const ut8 *)"\xc0\xff\xee", 3);
	vfile->buf_owned = true;
	rz_pvector_push(ret, vfile);

	vfile = RZ_NEW0(RzBinVirtualFile);
	vfile->name = strdup("vfile1");
	vfile->buf = rz_buf_new_with_bytes((const ut8 *)"rizin123", 8);
	vfile->buf_owned = true;
	rz_pvector_push(ret, vfile);

	return ret;
}

static RzPVector *maps(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_map_free);

	RzBinMap *map = RZ_NEW0(RzBinMap);
	map->name = strdup("direct map");
	map->paddr = 2;
	map->vaddr = 0x100;
	map->psize = 2;
	map->vsize = 2;
	map->perm = RZ_PERM_RX;
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("direct map with zeroes");
	map->paddr = 2;
	map->vaddr = 0x200;
	map->psize = 2;
	map->vsize = 0x30;
	map->perm = RZ_PERM_R;
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("vfile map");
	map->paddr = 4;
	map->vaddr = 0x300;
	map->psize = 4;
	map->vsize = 4;
	map->perm = RZ_PERM_RWX;
	map->vfile_name = strdup("vfile1");
	rz_pvector_push(ret, map);

	map = RZ_NEW0(RzBinMap);
	map->name = strdup("vfile map with zeroes");
	map->paddr = 0;
	map->vaddr = 0x400;
	map->psize = 3;
	map->vsize = 4;
	map->perm = RZ_PERM_R;
	map->vfile_name = strdup("vfile0");
	rz_pvector_push(ret, map);

	return ret;
}

RzBinPlugin mock_plugin = {
	.name = "mock",
	.desc = "Testing Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.virtual_files = &virtual_files,
	.maps = maps,
	.info = info,
};

// --------------------------

bool test_map(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	RzIOMap *map = rz_pvector_at(&core->io->maps, 4);
	mu_assert_streq(map->name, "mmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x403, "map addr");
	mu_assert_eq(map->itv.size, 1, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	RzCoreIOMapInfo *info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_R, "map info perm");

	map = rz_pvector_at(&core->io->maps, 5);
	mu_assert_streq(map->name, "vmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x400, "map addr");
	mu_assert_eq(map->itv.size, 3, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");

	map = rz_pvector_at(&core->io->maps, 3);
	mu_assert_streq(map->name, "vmap.vfile map", "io map name");
	mu_assert_eq(map->delta, 4, "map delta");
	mu_assert_eq(map->itv.addr, 0x300, "map addr");
	mu_assert_eq(map->itv.size, 4, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_RWX, "map info perm");

	map = rz_pvector_at(&core->io->maps, 1);
	mu_assert_streq(map->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x202, "map addr");
	mu_assert_eq(map->itv.size, 0x2e, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_R, "map info perm");

	map = rz_pvector_at(&core->io->maps, 2);
	mu_assert_streq(map->name, "fmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 2, "map delta");
	mu_assert_eq(map->itv.addr, 0x200, "map addr");
	mu_assert_eq(map->itv.size, 2, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");

	map = rz_pvector_at(&core->io->maps, 0);
	mu_assert_streq(map->name, "fmap.direct map", "io map name");
	mu_assert_eq(map->delta, 2, "map delta");
	mu_assert_eq(map->itv.addr, 0x100, "map addr");
	mu_assert_eq(map->itv.size, 2, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RX, "io map perm");
	info = map->user;
	mu_assert_notnull(info, "map info");
	mu_assert_ptreq(info->cf, f, "map info corefile");
	mu_assert_eq(info->perm_orig, RZ_PERM_RX, "map info perm");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "unmapped read");
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\x13\x37\xff\xff\xff\xff", 8, "direct map read");
	r = rz_io_read_at_mapped(core->io, 0x1fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\x13\x37\x00\x00\x00\x00", 8, "direct map read with zeroes");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\x00\x00\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end");

	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffn123\xff\xff", 8, "virtual file read");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");

	// first vfile mapped as readonly at 0x400, write should fail and change nothing
	RzBinVirtualFile *vf = rz_pvector_at(bf->o->vfiles, 0);
	ut8 red = rz_buf_read_at(vf->buf, 0, buf, 3);
	mu_assert_eq(red, 3, "pre-sanity check buf read size");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee", 3, "pre-sanity check buf contents");
	r = rz_io_write_at(core->io, 0x400, (const ut8 *)"zir", 3);
	mu_assert_false(r, "io write");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");
	red = rz_buf_read_at(vf->buf, 0, buf, 3);
	mu_assert_eq(red, 3, "buf read size");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee", 3, "nothing changed in buf");

	// second vfile mapped as rw at 0x300, write should succeed and change the buffer
	vf = rz_pvector_at(bf->o->vfiles, 1);
	red = rz_buf_read_at(vf->buf, 0, buf, 8);
	mu_assert_eq(red, 8, "pre-sanity check buf read size");
	mu_assert_memeq(buf, (const ut8 *)"rizin123", 8, "pre-sanity check buf contents");
	r = rz_io_write_at(core->io, 0x301, (const ut8 *)"izi", 3);
	mu_assert_true(r, "io write");
	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffnizi\xff\xff", 8, "virtual file read");
	red = rz_buf_read_at(vf->buf, 0, buf, 8);
	mu_assert_eq(red, 8, "buf read size");
	mu_assert_memeq(buf, (const ut8 *)"rizinizi", 8, "buf written");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing a single RzCoreFile
bool test_cfile_close(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "binfile deleted");

	// all maps related to the file, including zero-mmaps, should be closed
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	RzList *descs = rz_id_storage_list(core->io->files);
	mu_assert_true(rz_list_empty(descs), "no files left");
	rz_list_free(descs);

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "direct map read after close");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end after close");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when another one is present at the same time
bool test_cfile_close_multiple(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f0 = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f0, "load core file");
	mu_assert_ptreq(core->file, f0, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");

	RzCoreFile *f1 = rz_core_file_open(core, "hex://c0ffeec0ffee", RZ_PERM_R, 0);
	mu_assert_notnull(f1, "load another core file");
	mu_assert_ptreq(core->file, f1, "current file");
	r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "binfile loaded");
	RzBinFile *bf1 = rz_bin_file_find_by_fd(core->bin, f1->fd);
	mu_assert_notnull(bf1, "binfile");

	mu_assert_ptreq(core->file, f1, "current file");
	mu_assert_eq(rz_list_length(core->files), 2, "core files count");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "bin files count");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 12, "io maps count");

	rz_core_file_close(f0);
	mu_assert_ptreq(core->file, f1, "closed non-current file");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "other file still has its extra file refs");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_true(rz_list_contains(core->bin->binfiles, bf1), "other binfile still there");

	// all maps related to the file, including zero-mmaps, should be closed
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");
	RzList *descs = rz_id_storage_list(core->io->files);
	mu_assert_eq(rz_list_length(descs), 5, "files left");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "remaining core file files");

	// f1 should still be alive and happy
	RzIODesc *desc = rz_io_desc_get(core->io, f1->fd);
	mu_assert_true(rz_list_contains(descs, desc), "remaining main file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 0)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 1)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 2)), "remaining extra file");
	mu_assert_true(rz_list_contains(descs, rz_pvector_at(&f1->extra_files, 3)), "remaining extra file");
	rz_list_free(descs);

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0xfe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xee\xc0\xff\xff\xff\xff", 8, "direct map read");
	r = rz_io_read_at_mapped(core->io, 0x22e, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\x00\x00\xff\xff\xff\xff\xff\xff", 8, "direct map read with zeroes end");

	r = rz_io_read_at_mapped(core->io, 0x2fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xffn123\xff\xff", 8, "virtual file read");
	r = rz_io_read_at_mapped(core->io, 0x3fe, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xc0\xff\xee\x00\xff\xff", 8, "virtual file read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when the underlying mappings have been changed manually
bool test_cfile_close_manual_maps(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	RzIOMap *map0 = rz_io_map_get(core->io, 0x100);
	mu_assert_streq(map0->name, "fmap.direct map", "io map name");
	mu_assert_eq(map0->delta, 2, "map delta");
	mu_assert_eq(map0->itv.addr, 0x100, "map addr");
	mu_assert_eq(map0->itv.size, 2, "map size");
	mu_assert_eq(map0->perm, RZ_PERM_RX, "io map perm");

	RzIOMap *map1 = rz_io_map_get(core->io, 0x200);
	mu_assert_streq(map1->name, "fmap.direct map with zeroes", "io map name");
	mu_assert_eq(map1->delta, 2, "map delta");
	mu_assert_eq(map1->itv.addr, 0x200, "map addr");
	mu_assert_eq(map1->itv.size, 2, "map size");
	mu_assert_eq(map1->perm, RZ_PERM_R, "io map perm");

	RzIOMap *map2 = rz_io_map_get(core->io, 0x202);
	mu_assert_streq(map2->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map2->delta, 0, "map delta");
	mu_assert_eq(map2->itv.addr, 0x202, "map addr");
	mu_assert_eq(map2->itv.size, 0x2e, "map size");
	mu_assert_eq(map2->perm, RZ_PERM_R, "io map perm");

	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 6, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map1), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map2), "core file ref to map");

	// manually delete some of the maps
	rz_io_map_del(core->io, map1->id);
	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 5, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	mu_assert_true(rz_pvector_contains(&f->maps, map2), "core file ref to map");
	rz_io_map_del(core->io, map2->id);
	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "tracked extra file for mmaps and vfiles");
	mu_assert_eq(rz_pvector_len(&f->maps), 4, "tracked maps count");
	mu_assert_true(rz_pvector_contains(&f->maps, map0), "core file ref to map");
	// and add a new one, unrelated to the core file
	RzIOMap *map3;
	RzIODesc *mdesc = rz_io_open_at(core->io, "hex://c0ffee", 0644, RZ_PERM_R, 0x8000, &map3);
	mu_assert_notnull(mdesc, "manual io file");
	mu_assert_eq(map3->itv.addr, 0x8000, "manual map addr");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 5, "io maps count");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// all maps related to the file, including zero-mmaps, should be closed, but not the ones we created manually
	mu_assert_eq(rz_pvector_len(&core->io->maps), 1, "io maps count");
	mu_assert_ptreq(rz_pvector_at(&core->io->maps, 0), map3, "remaining manual map");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "untouched manual map");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile when the underlying fd has been closed manually
bool test_cfile_close_manual_fd(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_ptreq(core->file, f, "current file");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	// manually close the low-level io fd
	rz_io_fd_close(core->io, f->fd);
	// io behavior: all maps directly from the fd are automatically closed with it
	// The zero-mmapped one stays because core is the one who tracks it
	mu_assert_eq(rz_pvector_len(&core->io->maps), 4, "io maps count");
	RzIOMap *map = rz_io_map_get(core->io, 0x202);
	mu_assert_streq(map->name, "mmap.direct map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x202, "map addr");
	mu_assert_eq(map->itv.size, 0x2e, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x403);
	mu_assert_streq(map->name, "mmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x403, "map addr");
	mu_assert_eq(map->itv.size, 1, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x400);
	mu_assert_streq(map->name, "vmap.vfile map with zeroes", "io map name");
	mu_assert_eq(map->delta, 0, "map delta");
	mu_assert_eq(map->itv.addr, 0x400, "map addr");
	mu_assert_eq(map->itv.size, 3, "map size");
	mu_assert_eq(map->perm, RZ_PERM_R, "io map perm");
	map = rz_io_map_get(core->io, 0x300);
	mu_assert_streq(map->name, "vmap.vfile map", "io map name");
	mu_assert_eq(map->delta, 4, "map delta");
	mu_assert_eq(map->itv.addr, 0x300, "map addr");
	mu_assert_eq(map->itv.size, 4, "map size");
	mu_assert_eq(map->perm, RZ_PERM_RWX, "io map perm");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing the core file when there have been additional vfile fds/maps created manually outside of it
bool test_cfile_close_manual_vfile_fd(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	// the bf->id value should not be seen as a specification but it has to be consistent with the vfile uri below.
	mu_assert_eq(bf->id, 0, "binfile id");
	RzIOMap *map;
	RzIODesc *desc = rz_io_open_at(core->io, "vfile://0/vfile0", 0644, RZ_PERM_R, 0x8000, &map);
	mu_assert_notnull(desc, "vfile open");
	int vfd = desc->fd; // remember fd, desc should be freed later

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone, including the vfile which indirectly pointed into the core file
	desc = rz_io_desc_get(core->io, vfd);
	mu_assert_null(desc, "vfile closed");
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");

	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing the core file when there have been additional maps into its vfiles created manually outside of it
bool test_cfile_close_manual_vfile_map(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_ptreq(core->file, f, "current file");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	RzBinFile *bf = rz_bin_file_find_by_fd(core->bin, f->fd);
	mu_assert_notnull(bf, "binfile");
	mu_assert_streq(bf->o->plugin->name, "mock", "binfile with mock plugin");

	mu_assert_eq(rz_pvector_len(&core->io->maps), 6, "io maps count");

	mu_assert_eq(rz_pvector_len(&f->extra_files), 4, "extra files count");
	RzIODesc *desc = rz_pvector_at(&f->extra_files, 3);
	mu_assert_streq(desc->name, "vfile://0/vfile0", "vfile desc name");

	RzIOMap *map = rz_io_map_add(core->io, desc->fd, RZ_PERM_R, 0, 0x8000, 0x3);
	mu_assert_notnull(map, "map added");

	ut8 buf[8];
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_true(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xc0\xff\xee\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_file_close(f);
	mu_assert_null(core->file, "closed current file");

	// now everything should be gone, including the vfile map which indirectly pointed into the core file's vfile fd
	mu_assert_eq(rz_pvector_len(&core->io->maps), 0, "io maps count");
	r = rz_io_read_at_mapped(core->io, 0x8000, buf, sizeof(buf));
	mu_assert_false(r, "io read");
	mu_assert_memeq(buf, (const ut8 *)"\xff\xff\xff\xff\xff\xff\xff\xff", 8, "manual vfile map read");

	rz_core_free(core);
	mu_end;
}

/// test behavior after closing an RzCoreFile with manual vfile maps added when another one is present at the same time
bool test_cfile_close_manual_cfile_map_multiple(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f0 = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f0, "load core file");
	mu_assert_ptreq(core->file, f0, "current file");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 0, "no binfiles");
	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_eq(rz_pvector_len(&f0->binfiles), 1, "binfile in core file");
	RzBinFile *bf0 = rz_pvector_at(&f0->binfiles, 0);
	mu_assert_notnull(bf0, "binfile");
	mu_assert_eq(bf0->fd, f0->fd, "binfile fd");

	RzCoreFile *f1 = rz_core_file_open(core, "hex://c0ffeec0ffee", RZ_PERM_R, 0);
	mu_assert_notnull(f1, "load another core file");
	mu_assert_ptreq(core->file, f1, "current file");
	r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 2, "binfile loaded");
	mu_assert_eq(rz_pvector_len(&f1->binfiles), 1, "binfile in core file");
	RzBinFile *bf1 = rz_pvector_at(&f1->binfiles, 0);
	mu_assert_notnull(bf1, "binfile");
	mu_assert_eq(bf1->fd, f1->fd, "binfile fd");

	// the bf->id values should not be seen as a specification but it has to be consistent with the vfile uri below.
	mu_assert_eq(bf0->id, 0, "binfile id");
	mu_assert_eq(bf1->id, 1, "binfile id");
	RzIOMap *vmap0;
	RzIODesc *vdesc0 = rz_io_open_at(core->io, "vfile://0/vfile0", 0644, RZ_PERM_R, 0x8000, &vmap0);
	mu_assert_notnull(vdesc0, "vfile open");
	mu_assert_notnull(vmap0, "vfile mapped");
	RzIOMap *vmap1;
	RzIODesc *vdesc1 = rz_io_open_at(core->io, "vfile://1/vfile0", 0644, RZ_PERM_R, 0x9000, &vmap1);
	mu_assert_notnull(vdesc1, "vfile open");
	mu_assert_notnull(vmap1, "vfile mapped");
	int vfd0 = vdesc0->fd; // remember fds, desc should be freed later
	int vfd1 = vdesc1->fd;

	rz_core_file_close(f0);
	mu_assert_ptreq(core->file, f1, "closed non-current file");
	mu_assert_eq(rz_pvector_len(&f1->extra_files), 4, "other file still has its extra file refs");
	mu_assert_eq(rz_list_length(core->bin->binfiles), 1, "binfile loaded");
	mu_assert_true(rz_list_contains(core->bin->binfiles, bf1), "other binfile still there");

	vdesc0 = rz_io_desc_get(core->io, vfd0);
	mu_assert_null(vdesc0, "vdesc backed by closed binfile should be gone");
	vdesc1 = rz_io_desc_get(core->io, vfd1);
	mu_assert_notnull(vdesc1, "vdesc backed by unclosed binfile should be there");

	rz_core_free(core);
	mu_end;
}

bool test_bin_set_export_info(void) {
	RzCore *core = rz_core_new();
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");

	bool r = rz_core_bin_load(core, NULL, 0);
	mu_assert_true(r, "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	Sdb *sdb = sdb_ns(bf->sdb, "info", 0);

	sdb_set(sdb, "my_item.offset", "0x200");
	sdb_set(sdb, "my_item.format", "test_struct");
	sdb_set(sdb, "my_item.size", "8");

	rz_core_bin_set_export_info(core);

	rz_flag_space_set(core->flags, "format");
	RzFlagItem *fi = rz_flag_get(core->flags, "my_item");
	mu_assert_notnull(fi, "flag 'my_item' should exist");
	mu_assert_eq(fi->offset, 0x200, "flag offset");
	mu_assert_eq(fi->size, 8, "flag size");

	rz_core_free(core);
	mu_end;
}

static void emit_x64_go_lea_mov(ut8 *code, ut64 pc, ut64 str_addr, ut32 str_len) {
	st32 disp = (st32)((st64)str_addr - (st64)(pc + 7));
	code[0] = 0x48;
	code[1] = 0x8d;
	code[2] = 0x05;
	rz_write_le32(code + 3, (ut32)disp);
	code[7] = 0xbb;
	rz_write_le32(code + 8, str_len);
}

bool test_golang_oversized_bb_strings(void) {
	const size_t total = 0x12000;
	ut8 *mem = malloc(total);
	if (!mem) {
		mu_fail("alloc synthetic go buffer");
		return false;
	}
	memset(mem, 0x90, total);
	mem[0] = 0x31;
	mem[1] = 0xc0;

	const char *s1 = "BEFORE_64K_OK";
	const char *s2 = "AFTER_64K_OK";
	const ut64 s1_addr = 0x11800;
	const ut64 s2_addr = 0x11840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	emit_x64_go_lea_mov(mem + 0x100, 0x100, s1_addr, (ut32)strlen(s1));
	emit_x64_go_lea_mov(mem + 0x10200, 0x10200, s2_addr, (ut32)strlen(s2));
	mem[0x10210] = 0xc3;

	RzCore *core = rz_core_new();
	if (!core) {
		free(mem);
		mu_fail("rz_core_new");
		return false;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x12000", RZ_PERM_RWX, 0);
	if (!cf) {
		free(mem);
		rz_core_free(core);
		mu_fail("open malloc://0x12000");
		return false;
	}
	rz_core_bin_load(core, "malloc://0x12000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin file/object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		rz_core_free(core);
		mu_fail("alloc section");
		return false;
	}
	sec->name = rz_str_dup(".rodata");
	sec->vaddr = 0;
	sec->paddr = 0;
	sec->vsize = total;
	sec->size = total;
	sec->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, sec);
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.go.main.big", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0, 0x10211);
	if (!fcn || !bb) {
		rz_analysis_block_unref(bb);
		rz_core_free(core);
		mu_fail("create function/block");
		return false;
	}
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);

	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "string before 64KB recovered");
	mu_assert_streq(f1->name, "str.BEFORE_64K_OK", "before 64KB string name");
	mu_assert_notnull(f2, "string after 64KB recovered despite ut16 op_pos cap");
	mu_assert_streq(f2->name, "str.AFTER_64K_OK", "after 64KB string name");

	rz_core_free(core);
	mu_end;
}

static RzCore *create_synthetic_go_core_ex(const char *arch, ut32 bits, bool big_endian,
	const ut8 *mem, size_t total, ut64 sec_vaddr, ut64 sec_size, ut64 code_addr, ut64 code_size) {
	RzCore *core = rz_core_new();
	if (!core) {
		return NULL;
	}
	rz_config_set_b(core->config, "scr.interactive", false);
	char uri[64];
	rz_strf(uri, "malloc://0x%" PFMT64x, (ut64)total);
	RzCoreFile *cf = rz_core_file_open(core, uri, RZ_PERM_RWX, 0);
	if (!cf) {
		rz_core_free(core);
		return NULL;
	}
	rz_core_bin_load(core, uri, 0);
	rz_io_write_at(core->io, 0, mem, (int)total);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	rz_core_arch_configure(core, arch, bits, NULL, NULL, NULL);
	rz_config_set_b(core->config, "cfg.bigendian", big_endian);
	if (!bf || !bf->o) {
		rz_core_free(core);
		return NULL;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		rz_core_free(core);
		return NULL;
	}
	sec->name = rz_str_dup(".rodata");
	sec->vaddr = sec_vaddr;
	sec->paddr = sec_vaddr;
	sec->vsize = sec_size;
	sec->size = sec_size;
	sec->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->sections, sec);
	if (!bf->o->strings) {
		bf->o->strings = rz_bin_string_database_new(NULL);
	}

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "sym.go.main.test", code_addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, code_addr, code_size);
	if (!fcn || !bb) {
		rz_analysis_block_unref(bb);
		rz_core_free(core);
		return NULL;
	}
	rz_analysis_block_analyze_ops(bb);
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_unref(bb);
	return core;
}

static RzCore *create_synthetic_go_core(const char *arch, ut32 bits, const ut8 *mem, size_t total,
	ut64 code_addr, ut64 code_size) {
	return create_synthetic_go_core_ex(arch, bits, false, mem, total, 0, total, code_addr, code_size);
}

static bool has_go_string_xref(RzCore *core, ut64 from, ut64 to) {
	RzList /*<RzAnalysisXRef *>*/ *refs = rz_analysis_xrefs_get_from(core->analysis, from);
	bool found = false;
	RzListIter *it;
	RzAnalysisXRef *ref;
	rz_list_foreach (refs, it, ref) {
		if (ref->to == to && ref->type == RZ_ANALYSIS_XREF_TYPE_STRING) {
			found = true;
			break;
		}
	}
	rz_list_free(refs);
	return found;
}

static size_t emit_x64_lea_rip(ut8 *buf, ut64 pc, ut8 rex, ut8 modrm, ut64 target) {
	st32 disp = (st32)((st64)target - (st64)(pc + 7));
	buf[0] = rex;
	buf[1] = 0x8d;
	buf[2] = modrm;
	rz_write_le32(buf + 3, (ut32)disp);
	return 7;
}

bool test_golang_x64_disp32_stack_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "SL_DISCOVERY";
	const char *s2 = "FWD_DISP32_OK";
	const char *s3 = "HEAP_SLOT_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	const ut64 s3_addr = 0x1880;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));

	ut64 pc = 0x100;
	// 1) Reversed SIB disp32: mov qword [rsp+0x3b0], 12; lea rdx, [s1]; mov [rsp+0x3a8], rdx
	static const ut8 mov_rsp_3b0_imm12[] = {
		0x48, 0xc7, 0x84, 0x24, 0xb0, 0x03, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3b0_imm12, sizeof(mov_rsp_3b0_imm12));
	pc += sizeof(mov_rsp_3b0_imm12);
	ut64 xref1 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s1_addr); // lea rdx, [rip+disp]
	static const ut8 mov_rsp_3a8_rdx[] = {
		0x48, 0x89, 0x94, 0x24, 0xa8, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3a8_rdx, sizeof(mov_rsp_3a8_rdx));
	pc += sizeof(mov_rsp_3a8_rdx);

	// 2) Forward non-SIB [rbp+disp32] + REX.R r8: lea r8, [s2]; mov [rbp+0x200], r8; mov [rbp+0x208], 13
	ut64 xref2 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x4c, 0x05, s2_addr); // lea r8, [rip+disp]
	static const ut8 mov_rbp_200_r8[] = {
		0x4c, 0x89, 0x85, 0x00, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rbp_200_r8, sizeof(mov_rbp_200_r8));
	pc += sizeof(mov_rbp_200_r8);
	static const ut8 mov_rbp_208_imm13[] = {
		0x48, 0xc7, 0x85, 0x08, 0x02, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rbp_208_imm13, sizeof(mov_rbp_208_imm13));
	pc += sizeof(mov_rbp_208_imm13);

	// 3) Non-SIB [rax+disp32] with intervening nop: lea rcx, [s3]; mov [rax+0x100], rcx; nop; mov [rax+0x108], 13
	ut64 xref3 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x0d, s3_addr); // lea rcx, [rip+disp]
	static const ut8 mov_rax_100_rcx[] = {
		0x48, 0x89, 0x88, 0x00, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rax_100_rcx, sizeof(mov_rax_100_rcx));
	pc += sizeof(mov_rax_100_rcx);
	mem[pc++] = 0x90; // nop
	static const ut8 mov_rax_108_imm13[] = {
		0x48, 0xc7, 0x80, 0x08, 0x01, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rax_108_imm13, sizeof(mov_rax_108_imm13));
	pc += sizeof(mov_rax_108_imm13);

	// 4) Second distinct load of s1 in the same basic block must still receive its own xref:
	static const ut8 mov_rsp_3c8_imm12[] = {
		0x48, 0xc7, 0x84, 0x24, 0xc8, 0x03, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3c8_imm12, sizeof(mov_rsp_3c8_imm12));
	pc += sizeof(mov_rsp_3c8_imm12);
	ut64 xref1_second = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s1_addr); // lea rdx, [rip+disp]
	static const ut8 mov_rsp_3c0_rdx[] = {
		0x48, 0x89, 0x94, 0x24, 0xc0, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, mov_rsp_3c0_rdx, sizeof(mov_rsp_3c0_rdx));
	pc += sizeof(mov_rsp_3c0_rdx);
	mem[pc++] = 0xc3; // ret

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	mu_assert_notnull(f1, "x64 reversed disp32 stack literal recovered");
	mu_assert_streq(f1->name, "str.SL_DISCOVERY", "x64 reversed disp32 string name");
	mu_assert_eq(f1->size, strlen(s1), "x64 reversed disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x64 reversed disp32 xref on lea");
	mu_assert_true(has_go_string_xref(core, xref1_second, s1_addr), "second distinct load of same string in same BB gets xref");

	mu_assert_notnull(f2, "x64 forward non-SIB r8 disp32 literal recovered");
	mu_assert_streq(f2->name, "str.FWD_DISP32_OK", "x64 forward disp32 string name");
	mu_assert_eq(f2->size, strlen(s2), "x64 forward disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x64 forward disp32 xref on lea r8");

	mu_assert_notnull(f3, "x64 non-SIB rax disp32 literal recovered");
	mu_assert_streq(f3->name, "str.HEAP_SLOT_STR", "x64 heap slot disp32 string name");
	mu_assert_eq(f3->size, strlen(s3), "x64 heap slot disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "x64 heap slot disp32 xref on lea rcx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_x86_disp32_stack_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "SL_DISCOVERY";
	const char *s2 = "X86_NONSIB_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));

	ut64 pc = 0x100;
	// 1) Reversed SIB: mov dword [esp+0x218], 12; lea eax, [0x1800]; mov dword [esp+0x214], eax
	static const ut8 mov_esp_218_imm12[] = {
		0xc7, 0x84, 0x24, 0x18, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_esp_218_imm12, sizeof(mov_esp_218_imm12));
	pc += sizeof(mov_esp_218_imm12);
	ut64 xref1 = pc;
	mem[pc++] = 0x8d;
	mem[pc++] = 0x05; // lea eax, [disp32]
	rz_write_le32(mem + pc, (ut32)s1_addr);
	pc += 4;
	static const ut8 mov_esp_214_eax[] = {
		0x89, 0x84, 0x24, 0x14, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, mov_esp_214_eax, sizeof(mov_esp_214_eax));
	pc += sizeof(mov_esp_214_eax);

	// 2) Forward non-SIB: lea edx, [0x1840]; mov dword [ebp+0x120], edx; mov dword [ebp+0x124], 14
	ut64 xref2 = pc;
	mem[pc++] = 0x8d;
	mem[pc++] = 0x15; // lea edx, [disp32]
	rz_write_le32(mem + pc, (ut32)s2_addr);
	pc += 4;
	static const ut8 mov_ebp_120_edx[] = {
		0x89, 0x95, 0x20, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, mov_ebp_120_edx, sizeof(mov_ebp_120_edx));
	pc += sizeof(mov_ebp_120_edx);
	static const ut8 mov_ebp_124_imm14[] = {
		0xc7, 0x85, 0x24, 0x01, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, mov_ebp_124_imm14, sizeof(mov_ebp_124_imm14));
	pc += sizeof(mov_ebp_124_imm14);
	mem[pc++] = 0xc3; // ret

	RzCore *core = create_synthetic_go_core("x86", 32, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x86-32 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "x86-32 reversed SIB disp32 literal recovered");
	mu_assert_streq(f1->name, "str.SL_DISCOVERY", "x86-32 reversed disp32 string name");
	mu_assert_eq(f1->size, strlen(s1), "x86-32 reversed disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x86-32 reversed disp32 xref on lea eax");

	mu_assert_notnull(f2, "x86-32 forward non-SIB disp32 literal recovered");
	mu_assert_streq(f2->name, "str.X86_NONSIB_STR", "x86-32 forward disp32 string name");
	mu_assert_eq(f2->size, strlen(s2), "x86-32 forward disp32 string size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x86-32 forward disp32 xref on lea edx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_x64_separated_regpair_strings(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s1 = "exit status 14";
	const char *s2 = "TAIL_CALL_STR";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));

	ut64 pc = 0x100;
	// 1) Separated Go ABIInternal pair (rbx, rcx):
	//    mov ecx, 0x0e; mov rdi, rax; mov rsi, rbx; xor eax, eax; lea rbx, [s1]; call +0x500
	static const ut8 prefix_seq[] = {
		0xb9,
		0x0e,
		0x00,
		0x00,
		0x00, // mov ecx, 14
		0x48,
		0x89,
		0xc7, // mov rdi, rax
		0x48,
		0x89,
		0xde, // mov rsi, rbx
		0x31,
		0xc0, // xor eax, eax
	};
	memcpy(mem + pc, prefix_seq, sizeof(prefix_seq));
	pc += sizeof(prefix_seq);
	ut64 xref1 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, s1_addr); // lea rbx, [rip+disp]
	mem[pc++] = 0xe8; // call rel32 (+0x500)
	rz_write_le32(mem + pc, 0x500);
	pc += 4;

	// 2) Register copy propagation (rdx -> r8) + tail-call jmp outside function (r8, r9):
	ut64 xref2 = pc;
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, s2_addr); // lea rdx, [rip+disp]
	static const ut8 copy_and_tail[] = {
		0x41,
		0xb9,
		0x0d,
		0x00,
		0x00,
		0x00, // mov r9d, 13
		0x49,
		0x89,
		0xd0, // mov r8, rdx
		0xe9,
		0x00,
		0x05,
		0x00,
		0x00, // jmp +0x500 (outside function)
	};
	memcpy(mem + pc, copy_and_tail, sizeof(copy_and_tail));
	pc += sizeof(copy_and_tail);

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic x64 regpair core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	mu_assert_notnull(f1, "x64 separated regpair (rbx, rcx) recovered");
	mu_assert_streq(f1->name, "str.exit_status_14", "x64 separated regpair string name");
	mu_assert_eq(f1->size, strlen(s1), "x64 separated regpair exact 14-byte length");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "x64 separated regpair xref on lea rbx");

	mu_assert_notnull(f2, "x64 reg-copy + tail-call (r8, r9) recovered");
	mu_assert_streq(f2->name, "str.TAIL_CALL_STR", "x64 tail-call string name");
	mu_assert_eq(f2->size, strlen(s2), "x64 tail-call string length");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "x64 tail-call xref on lea rdx");

	rz_core_free(core);
	mu_end;
}

bool test_golang_arm64_separated_regpair_and_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "ARM64_PAIR_ONE";
	const char *s2 = "ARM64_PAIR_TWO";
	const char *s3 = "ARM64_STP_STR";
	const char *s4 = "ARM64_SHIFT_NO";
	const char *s5 = "ARM64_CAS_CLOB";
	const char *s6 = "ARM64_LSE_CLOB";
	const ut64 s1_addr = 0x2080;
	const ut64 s2_addr = 0x2100;
	const ut64 s3_addr = 0x2180;
	const ut64 s4_addr = 0x2200;
	const ut64 s5_addr = 0x2280;
	const ut64 s6_addr = 0x2300;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s5_addr, s5, strlen(s5));
	memcpy(mem + s6_addr, s6, strlen(s6));

	// Code placed at 0x1000 so adrp +1 page reaches 0x2000.
	static const ut32 insns[] = {
		0xb0000008U, // 0x1000: adrp x8, 0x2000
		0xd28001c1U, // 0x1004: movz x1, #14
		0xd503201fU, // 0x1008: nop
		0x91020100U, // 0x100c: add  x0, x8, #0x80 (xd != xn -> s1)
		0xb27f0be3U, // 0x1010: orr  x3, xzr, #14
		0x91040102U, // 0x1014: add  x2, x8, #0x100 (reuses adrp x8 -> s2)
		0x94000100U, // 0x1018: bl   0x1418
		0xb0000004U, // 0x101c: adrp x4, 0x2000 (xd == xn -> xref at adrp)
		0xd28001a5U, // 0x1020: movz x5, #13
		0xd503201fU, // 0x1024: nop
		0x91060084U, // 0x1028: add  x4, x4, #0x180 (s3)
		0xa90117e4U, // 0x102c: stp  x4, x5, [sp, #0x10]
		0xb0000000U, // 0x1030: adrp x0, 0x2000 (negative: shifted movz lsl #16, separated by 2 nops)
		0x91080000U, // 0x1034: add  x0, x0, #0x200 (s4)
		0xd503201fU, // 0x1038: nop
		0xd503201fU, // 0x103c: nop
		0xd2a001c1U, // 0x1040: movz x1, #14, lsl #16 (0xe0000 > GO_MAX_STRING_SIZE)
		0x94000100U, // 0x1044: bl   0x1444
		0xb0000008U, // 0x1048: adrp x8, 0x2000 (negative: casal clobbers Rs=x1)
		0xd28001c1U, // 0x104c: movz x1, #14
		0xd503201fU, // 0x1050: nop
		0x910a0100U, // 0x1054: add  x0, x8, #0x280 (s5)
		0xc8e1fc82U, // 0x1058: casal x1, x2, [x4]
		0x94000100U, // 0x105c: bl   0x145c
		0xb0000008U, // 0x1060: adrp x8, 0x2000 (negative: ldaddal clobbers Rt=x1)
		0xd28001c1U, // 0x1064: movz x1, #14
		0xd503201fU, // 0x1068: nop
		0x910c0100U, // 0x106c: add  x0, x8, #0x300 (s6)
		0xf8e20081U, // 0x1070: ldaddal x2, x1, [x4]
		0x94000100U, // 0x1074: bl   0x1474
		0xd65f03c0U, // 0x1078: ret
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(insns); i++) {
		rz_write_le32(mem + 0x1000 + i * 4, insns[i]);
	}

	RzCore *core = create_synthetic_go_core("arm", 64, mem, sizeof(mem), 0x1000, RZ_ARRAY_SIZE(insns) * 4);
	mu_assert_notnull(core, "create synthetic arm64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	RzFlagItem *f5 = rz_flag_get_i(core->flags, s5_addr);
	RzFlagItem *f6 = rz_flag_get_i(core->flags, s6_addr);
	mu_assert_notnull(f1, "arm64 separated (x0, x1) with xd != xn recovered");
	mu_assert_streq(f1->name, "str.ARM64_PAIR_ONE", "arm64 x0/x1 string name");
	mu_assert_eq(f1->size, strlen(s1), "arm64 x0/x1 string size");
	mu_assert_true(has_go_string_xref(core, 0x100c, s1_addr), "arm64 x0/x1 xref on add");

	mu_assert_notnull(f2, "arm64 separated (x2, x3) with orr imm recovered");
	mu_assert_streq(f2->name, "str.ARM64_PAIR_TWO", "arm64 x2/x3 string name");
	mu_assert_eq(f2->size, strlen(s2), "arm64 x2/x3 string size");
	mu_assert_true(has_go_string_xref(core, 0x1014, s2_addr), "arm64 x2/x3 xref on add");

	mu_assert_notnull(f3, "arm64 stp stack-slot literal recovered");
	mu_assert_streq(f3->name, "str.ARM64_STP_STR", "arm64 stp string name");
	mu_assert_eq(f3->size, strlen(s3), "arm64 stp string size");
	mu_assert_true(has_go_string_xref(core, 0x101c, s3_addr), "arm64 stp xref on adrp");

	mu_assert_null(f4, "arm64 shifted movz lsl #16 must not recover string");
	mu_assert_null(f5, "arm64 casal clobbering length reg must not recover string");
	mu_assert_null(f6, "arm64 ldaddal clobbering length reg must not recover string");

	rz_core_free(core);
	mu_end;
}

bool test_golang_string_tracker_negatives(void) {
	ut8 mem[0x2000];
	memset(mem, 0x90, sizeof(mem));

	const char *s_clob = "CLOBBERED_LEN";
	const char *s_nonadj = "NON_ADJACENT";
	const char *s_zero1 = "ZERO_REG_LEN";
	const char *s_zero2 = "ZERO_STK_LEN";
	const char *s_precall = "PRE_CALL_REG";
	const char *s_gap = "NON_ADJ_SLOT";
	const char *s_movups_hi = "MOVUPS_HI_INV";
	const char *s_movups_lo = "MOVUPS_LO_INV";
	const char *s_subword = "SUBWORD_INVLD";
	const ut64 a_clob = 0x1800;
	const ut64 a_nonadj = 0x1840;
	const ut64 a_zero1 = 0x1880;
	const ut64 a_zero2 = 0x18c0;
	const ut64 a_precall = 0x1900;
	const ut64 a_gap = 0x1940;
	const ut64 a_movups_hi = 0x1980;
	const ut64 a_movups_lo = 0x19c0;
	const ut64 a_subword = 0x1a00;
	memcpy(mem + a_clob, s_clob, strlen(s_clob));
	memcpy(mem + a_nonadj, s_nonadj, strlen(s_nonadj));
	memcpy(mem + a_zero1, s_zero1, strlen(s_zero1));
	memcpy(mem + a_zero2, s_zero2, strlen(s_zero2));
	memcpy(mem + a_precall, s_precall, strlen(s_precall));
	memcpy(mem + a_gap, s_gap, strlen(s_gap));
	memcpy(mem + a_movups_hi, s_movups_hi, strlen(s_movups_hi));
	memcpy(mem + a_movups_lo, s_movups_lo, strlen(s_movups_lo));
	memcpy(mem + a_subword, s_subword, strlen(s_subword));

	ut64 pc = 0x100;
	// 1) Clobbered length register before call: mov ebx, 13; nop; lea rax, [s_clob]; xor ebx, ebx; call
	static const ut8 seq1_pre[] = { 0xbb, 0x0d, 0x00, 0x00, 0x00, 0x90 };
	memcpy(mem + pc, seq1_pre, sizeof(seq1_pre));
	pc += sizeof(seq1_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x05, a_clob);
	static const ut8 seq1_post[] = { 0x31, 0xdb, 0xe8, 0x00, 0x05, 0x00, 0x00 }; // xor ebx, ebx; call
	memcpy(mem + pc, seq1_post, sizeof(seq1_post));
	pc += sizeof(seq1_post);

	// 2) Non-adjacent pair (rax, rcx): lea rax, [s_nonadj]; nop; mov ecx, 12; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x05, a_nonadj);
	static const ut8 seq2_post[] = { 0x90, 0xb9, 0x0c, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x05, 0x00, 0x00 };
	memcpy(mem + pc, seq2_post, sizeof(seq2_post));
	pc += sizeof(seq2_post);

	// 3) imm == 0 in register pair: lea rbx, [s_zero1]; nop; mov ecx, 0; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, a_zero1);
	static const ut8 seq3_post[] = { 0x90, 0xb9, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x05, 0x00, 0x00 };
	memcpy(mem + pc, seq3_post, sizeof(seq3_post));
	pc += sizeof(seq3_post);

	// 4) imm == 0 in stack slot: mov qword [rsp+0x108], 0; lea rdx, [s_zero2]; mov [rsp+0x100], rdx
	static const ut8 seq4_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq4_pre, sizeof(seq4_pre));
	pc += sizeof(seq4_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_zero2);
	static const ut8 seq4_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x01, 0x00, 0x00
	};
	memcpy(mem + pc, seq4_post, sizeof(seq4_post));
	pc += sizeof(seq4_post);

	// 5) Register state cleared across call: lea rbx, [s_precall]; nop; call; mov ecx, 12; call
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x1d, a_precall);
	static const ut8 seq5_post[] = {
		0x90,
		0xe8,
		0x00,
		0x05,
		0x00,
		0x00,
		0xb9,
		0x0c,
		0x00,
		0x00,
		0x00,
		0xe8,
		0x00,
		0x05,
		0x00,
		0x00,
	};
	memcpy(mem + pc, seq5_post, sizeof(seq5_post));
	pc += sizeof(seq5_post);

	// 6) Non-adjacent stack slots ([rsp+0x200] and [rsp+0x210], gap 16 != 8):
	static const ut8 seq6_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x10, 0x02, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq6_pre, sizeof(seq6_pre));
	pc += sizeof(seq6_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_gap);
	static const ut8 seq6_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x02, 0x00, 0x00
	};
	memcpy(mem + pc, seq6_post, sizeof(seq6_post));
	pc += sizeof(seq6_post);

	// 7a) 16-byte MOVUPS X15, [rsp+0x300] invalidates upper slot [rsp+0x308]:
	//     mov qword [rsp+0x308], 13; movups [rsp+0x300], xmm15; lea rdx, [s_movups_hi]; mov [rsp+0x300], rdx
	static const ut8 seq7a_pre[] = {
		0x48, 0xc7, 0x84, 0x24, 0x08, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
		0x44, 0x0f, 0x11, 0xbc, 0x24, 0x00, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, seq7a_pre, sizeof(seq7a_pre));
	pc += sizeof(seq7a_pre);
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_movups_hi);
	static const ut8 seq7a_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x00, 0x03, 0x00, 0x00
	};
	memcpy(mem + pc, seq7a_post, sizeof(seq7a_post));
	pc += sizeof(seq7a_post);

	// 7b) 16-byte MOVUPS X15, [rsp+0x320] invalidates lower slot [rsp+0x320]:
	//     lea rdx, [s_movups_lo]; mov [rsp+0x320], rdx; movups [rsp+0x320], xmm15; mov qword [rsp+0x328], 13
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_movups_lo);
	static const ut8 seq7b_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x20, 0x03, 0x00, 0x00,
		0x44, 0x0f, 0x11, 0xbc, 0x24, 0x20, 0x03, 0x00, 0x00,
		0x48, 0xc7, 0x84, 0x24, 0x28, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00
	};
	memcpy(mem + pc, seq7b_post, sizeof(seq7b_post));
	pc += sizeof(seq7b_post);

	// 8) Sub-word store at [rsp+0x344] invalidates overlapping slot [rsp+0x340]:
	//    lea rdx, [s_subword]; mov [rsp+0x340], rdx; mov dword [rsp+0x344], eax; mov qword [rsp+0x348], 13
	pc += emit_x64_lea_rip(mem + pc, pc, 0x48, 0x15, a_subword);
	static const ut8 seq8_post[] = {
		0x48, 0x89, 0x94, 0x24, 0x40, 0x03, 0x00, 0x00,
		0x89, 0x84, 0x24, 0x44, 0x03, 0x00, 0x00,
		0x48, 0xc7, 0x84, 0x24, 0x48, 0x03, 0x00, 0x00, 0x0d, 0x00, 0x00, 0x00,
		0xc3
	};
	memcpy(mem + pc, seq8_post, sizeof(seq8_post));
	pc += sizeof(seq8_post);

	RzCore *core = create_synthetic_go_core("x86", 64, mem, sizeof(mem), 0x100, pc - 0x100);
	mu_assert_notnull(core, "create synthetic negative core");
	rz_core_analysis_resolve_golang_strings(core);

	mu_assert_null(rz_flag_get_i(core->flags, a_clob), "clobbered length reg must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_nonadj), "non-adjacent (rax, rcx) must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_zero1), "zero length reg must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_zero2), "zero length stack slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_precall), "pre-call reg must not pair after call");
	mu_assert_null(rz_flag_get_i(core->flags, a_gap), "non-adjacent stack slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, a_movups_hi), "movups [rsp+disp], xmm15 must invalidate disp+8");
	mu_assert_null(rz_flag_get_i(core->flags, a_movups_lo), "movups [rsp+disp], xmm15 must invalidate disp");
	mu_assert_null(rz_flag_get_i(core->flags, a_subword), "sub-word store at disp+4 must invalidate disp");

	rz_core_free(core);
	mu_end;
}

static ut32 emit_arm32_ldr_pc(ut32 rt, ut64 pc, ut64 pool_addr) {
	ut64 pc8 = pc + 8;
	if (pool_addr >= pc8) {
		ut32 imm = (ut32)(pool_addr - pc8);
		return 0xe59f0000U | ((rt & 0xfU) << 12) | (imm & 0xfffU);
	}
	ut32 imm = (ut32)(pc8 - pool_addr);
	return 0xe51f0000U | ((rt & 0xfU) << 12) | (imm & 0xfffU);
}

static ut32 emit_arm32_movw(ut32 rd, ut16 imm16) {
	return 0xe3000000U | (((ut32)(imm16 & 0xf000U)) << 4) | ((rd & 0xfU) << 12) | (imm16 & 0xfffU);
}

static ut32 emit_arm32_movt(ut32 rd, ut16 imm16) {
	return 0xe3400000U | (((ut32)(imm16 & 0xf000U)) << 4) | ((rd & 0xfU) << 12) | (imm16 & 0xfffU);
}

bool test_golang_arm32_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "ARM32_REUSED_LEN";
	const char *s2 = "ARM32_SECOND_STR";
	const char *s3 = "ARM32_MOVWT_OK";
	const char *s4 = "ARM32_ADR_POOL";
	const char *s_clob = "ARM32_CLOBBER";
	const ut64 s1_addr = 0x1800;
	const ut64 s2_addr = 0x1840;
	const ut64 s3_addr = 0x1880;
	const ut64 s4_addr = 0x10a0;
	const ut64 s_clob_addr = 0x18c0;
	const ut64 pool_base = 0x10c0;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));

	rz_write_le32(mem + pool_base + 0x0, (ut32)s1_addr);
	rz_write_le32(mem + pool_base + 0x4, (ut32)s2_addr);
	rz_write_le32(mem + pool_base + 0x8, (ut32)strlen(s4)); // 14 (outside .rodata [0x1000, 0x3000))
	rz_write_le32(mem + pool_base + 0xc, (ut32)s_clob_addr);

	ut64 pc = 0x1000;
	// 1) Reused length register across separated stack slots (s1 + s2)
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(0, pc, pool_base + 0x0));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d0010U); // str r0, [sp, #0x10]
	pc += 4;
	rz_write_le32(mem + pc, 0xe3a04010U); // mov r4, #16
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d4014U); // str r4, [sp, #0x14]
	pc += 4;
	rz_write_le32(mem + pc, 0xe320f000U); // nop
	pc += 4;
	ut64 xref2 = pc;
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(1, pc, pool_base + 0x4));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d1018U); // str r1, [sp, #0x18]
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d401cU); // str r4, [sp, #0x1c] (reuses r4 == 16)
	pc += 4;

	// 2) Reversed stack order + MOVW/MOVT pointer + MOVW immediate length (s3)
	rz_write_le32(mem + pc, emit_arm32_movw(6, (ut16)strlen(s3)));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d6024U); // str r6, [sp, #0x24]
	pc += 4;
	ut64 xref3 = pc;
	rz_write_le32(mem + pc, emit_arm32_movw(7, (ut16)(s3_addr & 0xffffU)));
	pc += 4;
	rz_write_le32(mem + pc, emit_arm32_movt(7, (ut16)(s3_addr >> 16)));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d7020U); // str r7, [sp, #0x20]
	pc += 4;

	// 3) ADR (add r2, pc, #imm) + reg copy (mov r3, r2) + literal-pool length (s4)
	ut64 xref4 = pc;
	rz_write_le32(mem + pc, 0xe28f2000U | (ut32)(s4_addr - (pc + 8))); // add r2, pc, #imm
	pc += 4;
	rz_write_le32(mem + pc, 0xe1a03002U); // mov r3, r2
	pc += 4;
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(5, pc, pool_base + 0x8)); // ldr r5, [pool] -> 14
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d3028U); // str r3, [sp, #0x28]
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d502cU); // str r5, [sp, #0x2c]
	pc += 4;

	// 4) Negative: clobbered length register (eor r5, r5, r5) before str
	rz_write_le32(mem + pc, emit_arm32_ldr_pc(0, pc, pool_base + 0xc));
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d0040U); // str r0, [sp, #0x40]
	pc += 4;
	rz_write_le32(mem + pc, 0xe320f000U); // nop (avoid stateless ldr+str+mov signature)
	pc += 4;
	rz_write_le32(mem + pc, 0xe3a0500dU); // mov r5, #13
	pc += 4;
	rz_write_le32(mem + pc, 0xe0255005U); // eor r5, r5, r5
	pc += 4;
	rz_write_le32(mem + pc, 0xe58d5044U); // str r5, [sp, #0x44]
	pc += 4;
	rz_write_le32(mem + pc, 0xe12fff1eU); // bx lr
	pc += 4;

	ut64 code_sz = pc - 0x1000;
	RzCore *core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm32 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	mu_assert_notnull(f1, "arm32 first string recovered");
	mu_assert_streq(f1->name, "str.ARM32_REUSED_LEN", "arm32 s1 name");
	mu_assert_notnull(f2, "arm32 reused-length second string recovered");
	mu_assert_streq(f2->name, "str.ARM32_SECOND_STR", "arm32 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "arm32 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "arm32 s2 xref on ldr");
	mu_assert_notnull(f3, "arm32 reversed movw+movt string recovered");
	mu_assert_streq(f3->name, "str.ARM32_MOVWT_OK", "arm32 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "arm32 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "arm32 s3 xref on movw");
	mu_assert_notnull(f4, "arm32 adr + copy + pool-length string recovered");
	mu_assert_streq(f4->name, "str.ARM32_ADR_POOL", "arm32 s4 name");
	mu_assert_eq(f4->size, strlen(s4), "arm32 s4 size");
	mu_assert_true(has_go_string_xref(core, xref4, s4_addr), "arm32 s4 xref on add pc");
	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "arm32 clobbered length reg must not recover");
	rz_core_free(core);

	// Thumb-16 global guard: arm:16 must NOT run ARM32 tracker
	core = create_synthetic_go_core_ex("arm", 16, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm16 core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "arm16 must not recover ARM32 strings");
	mu_assert_null(rz_flag_get_i(core->flags, s3_addr), "arm16 must not recover movw+movt strings");
	rz_core_free(core);

	// Per-block Thumb-16 hint guard inside arm:32 binary + truncated BB safety
	core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic arm32 thumb-hint core");
	rz_analysis_hint_set_bits(core->analysis, 0x1000, 16);
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "thumb-hinted block must skip ARM32 tracker");
	mu_assert_null(rz_flag_get_i(core->flags, s3_addr), "thumb-hinted block must skip movw+movt");
	rz_core_free(core);

	core = create_synthetic_go_core_ex("arm", 32, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, 2);
	mu_assert_notnull(core, "create synthetic arm32 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 2-byte ARM32 BB must not crash or recover");
	rz_core_free(core);

	// Unmapped / partially mapped literal pool with io.ff=true must not fabricate a pointer
	{
		ut8 pool_mem[0x2ffe];
		memset(pool_mem, 0, sizeof(pool_mem));
		const char *s_unmap = "ARM32_UNMAPPED";
		const ut64 s_unmap_addr = 0x1840;
		memcpy(pool_mem + s_unmap_addr, s_unmap, strlen(s_unmap));
		// Only 2 bytes mapped at 0x2ffc..0x2ffd; io.0xff=0x00 would pad to 0x00001840 if partial read were accepted
		pool_mem[0x2ffc] = (ut8)(s_unmap_addr & 0xffU);
		pool_mem[0x2ffd] = (ut8)((s_unmap_addr >> 8) & 0xffU);

		ut64 upc = 0x2f00;
		rz_write_le32(pool_mem + upc, emit_arm32_ldr_pc(0, upc, 0x2ffc)); // partial pool read (nread == 2)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d0010U); // str r0, [sp, #0x10]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe320f000U); // nop (avoid stateless ldr+str+mov signature)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe3a0400eU); // mov r4, #14
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d4014U); // str r4, [sp, #0x14]
		upc += 4;
		rz_write_le32(pool_mem + upc, emit_arm32_ldr_pc(1, upc, 0x3020)); // fully unmapped pool (nread == 0)
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d1018U); // str r1, [sp, #0x18]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe58d401cU); // str r4, [sp, #0x1c]
		upc += 4;
		rz_write_le32(pool_mem + upc, 0xe12fff1eU); // bx lr
		upc += 4;

		core = create_synthetic_go_core_ex("arm", 32, false, pool_mem, sizeof(pool_mem), 0x1000, 0x1f00, 0x2f00, upc - 0x2f00);
		mu_assert_notnull(core, "create synthetic arm32 unmapped pool core");
		rz_config_set_b(core->config, "io.ff", true);
		rz_config_set_i(core->config, "io.0xff", 0x00);
		rz_core_analysis_resolve_golang_strings(core);
		mu_assert_null(rz_flag_get_i(core->flags, s_unmap_addr), "arm32 partial/unmapped literal pool must not fabricate pointer");
		rz_core_free(core);
	}

	mu_end;
}

static ut32 rv64_auipc(ut32 rd, ut32 hi20) {
	return ((hi20 & 0xfffffU) << 12) | ((rd & 0x1fU) << 7) | 0x17U;
}

static ut32 rv64_addi(ut32 rd, ut32 rs1, st32 imm12) {
	return (((ut32)imm12 & 0xfffU) << 20) | ((rs1 & 0x1fU) << 15) | ((rd & 0x1fU) << 7) | 0x13U;
}

static ut32 rv64_sb(ut32 rs2, ut32 rs1, st32 imm12) {
	ut32 u = (ut32)imm12 & 0xfffU;
	return ((u >> 5) << 25) | ((rs2 & 0x1fU) << 20) | ((rs1 & 0x1fU) << 15) | ((u & 0x1fU) << 7) | 0x23U;
}

static ut16 rvc_li(ut32 rd, ut32 imm5) {
	return (ut16)((2U << 13) | ((rd & 0x1fU) << 7) | ((imm5 & 0x1fU) << 2) | 1U);
}

static ut16 rvc_mv(ut32 rd, ut32 rs2) {
	return (ut16)((4U << 13) | ((rd & 0x1fU) << 7) | ((rs2 & 0x1fU) << 2) | 2U);
}

static ut16 rvc_sdsp(ut32 rs2, ut32 uimm_aligned) {
	return (ut16)((7U << 13) | (((uimm_aligned >> 3) & 7U) << 10) | (((uimm_aligned >> 6) & 7U) << 7) | ((rs2 & 0x1fU) << 2) | 2U);
}

bool test_golang_riscv64_regpair_and_stack_strings(void) {
	ut8 mem[0x3000];
	memset(mem, 0, sizeof(mem));

	const char *s1 = "RV64_PAIR_ONE!";
	const char *s2 = "RV64_A7S0_BND!";
	const char *s3 = "RV64_RVC_STK!";
	const char *s4 = "RV64_TAIL_OK!";
	const char *s_clob = "RV64_CLOBBER!";
	const ut64 s1_addr = 0x2080;
	const ut64 s2_addr = 0x2100;
	const ut64 s3_addr = 0x2180;
	const ut64 s4_addr = 0x2200;
	const ut64 s_clob_addr = 0x2280;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s4_addr, s4, strlen(s4));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));

	ut64 pc = 0x1000;
	// 1) Separated Go ABIInternal (a0, a1) with rd != rs1 + boundary (a7, s0) reusing auipc t0
	rz_write_le32(mem + pc, rv64_auipc(5, 1)); // 0x1000: auipc t0, 1 -> 0x2000
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(11, 0, (st32)strlen(s1))); // li a1, 14
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(0, 0, 0)); // nop
	pc += 4;
	ut64 xref1 = pc;
	rz_write_le32(mem + pc, rv64_addi(10, 5, (st32)(s1_addr - 0x2000))); // addi a0, t0, 0x80
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(8, (ut32)strlen(s2))); // c.li s0 (x8), 14
	pc += 2;
	ut64 xref2 = pc;
	rz_write_le32(mem + pc, rv64_addi(17, 5, (st32)(s2_addr - 0x2000))); // addi a7, t0, 0x100
	pc += 4;
	rz_write_le32(mem + pc, (0x200U << 21) | (1U << 7) | 0x6fU); // jal ra, +0x400
	pc += 4;

	// 2) Reversed RVC stack slot + intervening sb zero, 0x20(sp) (must not wipe [sp+0x18])
	rz_write_le16(mem + pc, rvc_li(7, (ut32)strlen(s3))); // c.li t2, 13
	pc += 2;
	rz_write_le16(mem + pc, rvc_sdsp(7, 0x18)); // c.sdsp t2, 0x18(sp)
	pc += 2;
	ut64 xref3 = pc;
	ut64 base3 = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(6, 1)); // auipc t1, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(6, 6, (st32)(s3_addr - base3))); // addi t1, t1, lo
	pc += 4;
	rz_write_le32(mem + pc, rv64_sb(0, 2, 0x20)); // sb zero, 0x20(sp)
	pc += 4;
	rz_write_le16(mem + pc, rvc_sdsp(6, 0x10)); // c.sdsp t1, 0x10(sp)
	pc += 2;

	// 3) Negative: clobbered length reg before call (xor a1, a1, a1)
	ut64 base_c = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(10, 1)); // auipc a0, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(10, 10, (st32)(s_clob_addr - base_c)));
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(11, (ut32)strlen(s_clob))); // c.li a1, 13
	pc += 2;
	rz_write_le32(mem + pc, (11U << 20) | (11U << 15) | (4U << 12) | (11U << 7) | 0x33U); // xor a1, a1, a1
	pc += 4;
	rz_write_le32(mem + pc, (0x200U << 21) | (1U << 7) | 0x6fU); // jal ra, +0x400
	pc += 4;

	// 4) Register copy c.mv + c.j tail-call outside function (a2, a3)
	ut64 xref4 = pc;
	ut64 base4 = pc + 0x1000;
	rz_write_le32(mem + pc, rv64_auipc(7, 1)); // auipc t2, 1
	pc += 4;
	rz_write_le32(mem + pc, rv64_addi(7, 7, (st32)(s4_addr - base4)));
	pc += 4;
	rz_write_le16(mem + pc, rvc_li(13, (ut32)strlen(s4))); // c.li a3, 13
	pc += 2;
	rz_write_le16(mem + pc, rvc_mv(12, 7)); // c.mv a2, t2
	pc += 2;
	// c.j +0x300 (imm[9:8]=3 -> bits 10..9 = 3)
	rz_write_le16(mem + pc, (ut16)((5U << 13) | (3U << 9) | 1U));
	pc += 2;

	ut64 code_sz = pc - 0x1000;
	RzCore *core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic riscv64 core");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	RzFlagItem *f4 = rz_flag_get_i(core->flags, s4_addr);
	mu_assert_notnull(f1, "riscv64 separated (a0, a1) with rd != rs1 recovered");
	mu_assert_streq(f1->name, "str.RV64_PAIR_ONE", "riscv64 s1 name");
	mu_assert_eq(f1->size, strlen(s1), "riscv64 s1 size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "riscv64 s1 xref on addi");

	mu_assert_notnull(f2, "riscv64 boundary (a7, s0) with c.li recovered");
	mu_assert_streq(f2->name, "str.RV64_A7S0_BND", "riscv64 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "riscv64 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "riscv64 s2 xref on addi");

	mu_assert_notnull(f3, "riscv64 reversed RVC c.sdsp stack slot recovered");
	mu_assert_streq(f3->name, "str.RV64_RVC_STK", "riscv64 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "riscv64 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "riscv64 s3 xref on auipc");

	mu_assert_notnull(f4, "riscv64 c.mv + c.j tail-call (a2, a3) recovered");
	mu_assert_streq(f4->name, "str.RV64_TAIL_OK", "riscv64 s4 name");
	mu_assert_eq(f4->size, strlen(s4), "riscv64 s4 size");
	mu_assert_true(has_go_string_xref(core, xref4, s4_addr), "riscv64 s4 xref on auipc");

	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "riscv64 clobbered a1 must not recover");
	rz_core_free(core);

	// ABI0 (stack ABI) must skip register pairs while still recovering stack-slot literals
	core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, code_sz);
	mu_assert_notnull(core, "create synthetic riscv64 abi0 core");
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "riscv64 abi0 fcn");
	fcn->cc = "golang_abi0";
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "riscv64 abi0 must not recover regpair (a0, a1)");
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "riscv64 abi0 must not recover regpair (a7, s0)");
	mu_assert_notnull(rz_flag_get_i(core->flags, s3_addr), "riscv64 abi0 must still recover stack-slot literal");
	rz_core_free(core);

	// Truncated 1-byte BB safety
	core = create_synthetic_go_core_ex("riscv", 64, false, mem, sizeof(mem), 0x1000, 0x2000, 0x1000, 1);
	mu_assert_notnull(core, "create synthetic riscv64 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 1-byte riscv64 BB must not crash or recover");
	rz_core_free(core);

	// C.LUI ra (rd == 1) as the sole pointer source in the basic block
	{
		const size_t clui_total = 0x6000;
		ut8 *clui_mem = calloc(1, clui_total);
		mu_assert_notnull(clui_mem, "alloc synthetic riscv64 c.lui ra buffer");
		const char *s_clui = "RV64_CLUI_RA!";
		const ut64 s_clui_addr = 0x5100; // > GO_MAX_STRING_SIZE (0x4000)
		memcpy(clui_mem + s_clui_addr, s_clui, strlen(s_clui));

		ut64 cpc = 0x1000;
		ut64 xref_clui = cpc;
		// c.lui ra (x1), 5 -> 0x5000
		rz_write_le16(clui_mem + cpc, (ut16)((3U << 13) | (1U << 7) | (5U << 2) | 1U));
		cpc += 2;
		rz_write_le32(clui_mem + cpc, rv64_addi(1, 1, 0x100)); // addi ra, ra, 0x100 -> 0x5100
		cpc += 4;
		rz_write_le16(clui_mem + cpc, rvc_li(7, (ut32)strlen(s_clui))); // c.li t2, 13
		cpc += 2;
		rz_write_le16(clui_mem + cpc, rvc_sdsp(1, 0x10)); // c.sdsp ra, 0x10(sp)
		cpc += 2;
		rz_write_le16(clui_mem + cpc, rvc_sdsp(7, 0x18)); // c.sdsp t2, 0x18(sp)
		cpc += 2;

		core = create_synthetic_go_core_ex("riscv", 64, false, clui_mem, clui_total, 0x5000, 0x1000, 0x1000, cpc - 0x1000);
		free(clui_mem);
		mu_assert_notnull(core, "create synthetic riscv64 c.lui ra core");
		rz_core_analysis_resolve_golang_strings(core);
		RzFlagItem *f_clui = rz_flag_get_i(core->flags, s_clui_addr);
		mu_assert_notnull(f_clui, "riscv64 c.lui ra pointer recovered");
		mu_assert_streq(f_clui->name, "str.RV64_CLUI_RA", "riscv64 c.lui ra name");
		mu_assert_eq(f_clui->size, strlen(s_clui), "riscv64 c.lui ra size");
		mu_assert_true(has_go_string_xref(core, xref_clui, s_clui_addr), "riscv64 c.lui ra xref on c.lui");
		rz_core_free(core);
	}

	mu_end;
}

static bool check_golang_ppc64_strings(bool big_endian) {
	const size_t total = 0x12000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc synthetic ppc64 buffer");
		return false;
	}

	const char *s1 = "PPC64_PAIR_ONE";
	const char *s2 = "PPC64_ORI_BND!";
	const char *s3 = "PPC64_STK_REV";
	const char *s_clob = "PPC64_CLOBBER";
	const char *s_stdu = "PPC64_STDU_NO";
	const char *s_stdx = "PPC64_STDX_NO";
	const char *s_dcbz = "PPC64_DCBZ_NO";
	const ut64 s1_addr = 0x11000;
	const ut64 s2_addr = 0x11040;
	const ut64 s3_addr = 0x11080;
	const ut64 s_clob_addr = 0x110c0;
	const ut64 s_stdu_addr = 0x11100;
	const ut64 s_stdx_addr = 0x11140;
	const ut64 s_dcbz_addr = 0x11180;
	memcpy(mem + s1_addr, s1, strlen(s1));
	memcpy(mem + s2_addr, s2, strlen(s2));
	memcpy(mem + s3_addr, s3, strlen(s3));
	memcpy(mem + s_clob_addr, s_clob, strlen(s_clob));
	memcpy(mem + s_stdu_addr, s_stdu, strlen(s_stdu));
	memcpy(mem + s_stdx_addr, s_stdx, strlen(s_stdx));
	memcpy(mem + s_dcbz_addr, s_dcbz, strlen(s_dcbz));

	ut64 pc = 0x1000;
	// 1) Separated Go ABIInternal (r4, r5) across intervening addi/li/mr
	ut64 xref1 = pc;
	const ut32 seq[] = {
		(15U << 26) | (4U << 21) | (0U << 16) | 1U, // lis r4, 1 (0x10000)
		(14U << 26) | (4U << 21) | (4U << 16) | 0x1000U, // addi r4, r4, 0x1000 -> s1
		(14U << 26) | (6U << 21) | (1U << 16) | 0x68U, // addi r6, r1, 0x68
		(14U << 26) | (7U << 21) | (0U << 16) | 1U, // li r7, 1
		(31U << 26) | (7U << 21) | (8U << 16) | (7U << 11) | (444U << 1), // mr r8, r7
		(14U << 26) | (5U << 21) | (0U << 16) | 14U, // li r5, 14
		(18U << 26) | 0x400U | 1U, // bl +0x400

		// 2) Boundary (r10, r14) via lis + ori + mr + mtlr + blrl
		(15U << 26) | (9U << 21) | (0U << 16) | 1U, // lis r9, 1 (xref2 = 0x101c)
		(24U << 26) | (9U << 21) | (9U << 16) | 0x1040U, // ori r9, r9, 0x1040 -> s2
		(31U << 26) | (9U << 21) | (10U << 16) | (9U << 11) | (444U << 1), // mr r10, r9
		(14U << 26) | (14U << 21) | (0U << 16) | 14U, // li r14, 14
		(31U << 26) | (12U << 21) | (8U << 16) | (467U << 1), // mtlr r12 (must not clobber r10/r14)
		(19U << 26) | (20U << 21) | (16U << 1) | 1U, // blrl

		// 3) Reversed stack-slot literal via std on r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x38U, // std r6, 0x38(r1)
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1 (xref3 = 0x103c)
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1080U, // addi r7, r7, 0x1080 -> s3
		(62U << 26) | (7U << 21) | (1U << 16) | 0x30U, // std r7, 0x30(r1)

		// 4) Negative: clobbered length r4 (xor r4, r4, r4) before bl
		(15U << 26) | (3U << 21) | (0U << 16) | 1U, // lis r3, 1
		(14U << 26) | (3U << 21) | (3U << 16) | 0x10c0U, // addi r3, r3, 0x10c0 -> s_clob
		(24U << 26), // nop (avoid stateless lis+addi+[any]+li signatures)
		(24U << 26), // nop
		(14U << 26) | (4U << 21) | (0U << 16) | 13U, // li r4, 13
		(31U << 26) | (4U << 21) | (4U << 16) | (4U << 11) | (316U << 1), // xor r4, r4, r4
		(18U << 26) | 0x400U | 1U, // bl +0x400

		// 5) Negative: stdu invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1100U, // addi r7, r7, 0x1100 -> s_stdu
		(62U << 26) | (7U << 21) | (1U << 16) | 0x40U, // std r7, 0x40(r1)
		(62U << 26) | (31U << 21) | (1U << 16) | (ut32)((-0x80) & 0xfffc) | 1U, // stdu r31, -0x80(r1)
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x48U, // std r6, 0x48(r1)
		(24U << 26), // nop (break stateless li+std+lis+addi across cases)

		// 6) Negative: stdx r5, r3, r1 (base in rb=r1) invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1140U, // addi r7, r7, 0x1140 -> s_stdx
		(62U << 26) | (7U << 21) | (1U << 16) | 0x50U, // std r7, 0x50(r1)
		(31U << 26) | (5U << 21) | (3U << 16) | (1U << 11) | (149U << 1), // stdx r5, r3, r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x58U, // std r6, 0x58(r1)
		(24U << 26), // nop (break stateless li+std+lis+addi across cases)

		// 7) Negative: dcbz r3, r1 (base in rb=r1) invalidates prior r1 stack slots
		(15U << 26) | (7U << 21) | (0U << 16) | 1U, // lis r7, 1
		(14U << 26) | (7U << 21) | (7U << 16) | 0x1180U, // addi r7, r7, 0x1180 -> s_dcbz
		(62U << 26) | (7U << 21) | (1U << 16) | 0x60U, // std r7, 0x60(r1)
		(31U << 26) | (0U << 21) | (3U << 16) | (1U << 11) | (1014U << 1), // dcbz r3, r1
		(14U << 26) | (6U << 21) | (0U << 16) | 13U, // li r6, 13
		(62U << 26) | (6U << 21) | (1U << 16) | 0x68U, // std r6, 0x68(r1)
		(19U << 26) | (20U << 21) | (16U << 1), // blr
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(seq); i++) {
		rz_write_ble32(mem + pc + i * 4, seq[i], big_endian);
	}
	ut64 xref2 = 0x1000 + 7 * 4;
	ut64 xref3 = 0x1000 + 15 * 4;
	ut64 code_sz = RZ_ARRAY_SIZE(seq) * 4;

	RzCore *core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, code_sz);
	if (!core) {
		free(mem);
		mu_fail("create synthetic ppc64 core");
		return false;
	}
	mu_assert_eq(rz_asm_is_big_endian_set(core->rasm), big_endian, "ppc64 endianness configured");
	rz_core_analysis_resolve_golang_strings(core);

	RzFlagItem *f1 = rz_flag_get_i(core->flags, s1_addr);
	RzFlagItem *f2 = rz_flag_get_i(core->flags, s2_addr);
	RzFlagItem *f3 = rz_flag_get_i(core->flags, s3_addr);
	mu_assert_notnull(f1, "ppc64 separated (r4, r5) recovered");
	mu_assert_streq(f1->name, "str.PPC64_PAIR_ONE", "ppc64 s1 name");
	mu_assert_eq(f1->size, strlen(s1), "ppc64 s1 size");
	mu_assert_true(has_go_string_xref(core, xref1, s1_addr), "ppc64 s1 xref on lis");

	mu_assert_notnull(f2, "ppc64 boundary (r10, r14) via lis+ori+mr+blrl recovered");
	mu_assert_streq(f2->name, "str.PPC64_ORI_BND", "ppc64 s2 name");
	mu_assert_eq(f2->size, strlen(s2), "ppc64 s2 size");
	mu_assert_true(has_go_string_xref(core, xref2, s2_addr), "ppc64 s2 xref on lis");

	mu_assert_notnull(f3, "ppc64 reversed std stack-slot literal recovered");
	mu_assert_streq(f3->name, "str.PPC64_STK_REV", "ppc64 s3 name");
	mu_assert_eq(f3->size, strlen(s3), "ppc64 s3 size");
	mu_assert_true(has_go_string_xref(core, xref3, s3_addr), "ppc64 s3 xref on lis");

	mu_assert_null(rz_flag_get_i(core->flags, s_clob_addr), "ppc64 clobbered r4 must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_stdu_addr), "ppc64 stdu-invalidated r1 slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_stdx_addr), "ppc64 stdx-invalidated r1 (rb) slot must not recover");
	mu_assert_null(rz_flag_get_i(core->flags, s_dcbz_addr), "ppc64 dcbz-invalidated r1 (rb) slot must not recover");
	rz_core_free(core);

	// ABI0 must skip regpairs while keeping stack slots
	core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, code_sz);
	if (!core) {
		free(mem);
		mu_fail("create synthetic ppc64 abi0 core");
		return false;
	}
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "ppc64 abi0 fcn");
	fcn->cc = "golang_abi0";
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "ppc64 abi0 must not recover regpair (r4, r5)");
	mu_assert_null(rz_flag_get_i(core->flags, s2_addr), "ppc64 abi0 must not recover regpair (r10, r14)");
	mu_assert_notnull(rz_flag_get_i(core->flags, s3_addr), "ppc64 abi0 must still recover stack-slot literal");
	rz_core_free(core);

	// Truncated 2-byte BB safety
	core = create_synthetic_go_core_ex("ppc", 64, big_endian, mem, total, 0x1000, total - 0x1000, 0x1000, 2);
	free(mem);
	mu_assert_notnull(core, "create synthetic ppc64 truncated BB core");
	rz_core_analysis_resolve_golang_strings(core);
	mu_assert_null(rz_flag_get_i(core->flags, s1_addr), "truncated 2-byte ppc64 BB must not crash or recover");
	rz_core_free(core);
	return true;
}

bool test_golang_ppc64_le_and_be_strings(void) {
	mu_assert_true(check_golang_ppc64_strings(false), "ppc64le tracker");
	mu_assert_true(check_golang_ppc64_strings(true), "ppc64be tracker");
	mu_end;
}

bool test_dwarf_rnglists_startx(void) {
	ut8 *addr_data = malloc(16);
	mu_assert_notnull(addr_data, "alloc addr_data");
	rz_write_le64(addr_data + 0, 0x1000);
	rz_write_le64(addr_data + 8, 0x1080);
	RzBinEndianReader *addr_r = RZ_NEW0(RzBinEndianReader);
	mu_assert_notnull(addr_r, "alloc addr_r");
	addr_r->data = addr_data;
	addr_r->owned = true;
	addr_r->length = 16;

	// Offset 0: valid DW_RLE_startx_endx(0,1) + DW_RLE_startx_length(0,0x40) + end
	// Offset 7: DW_RLE_startx_endx(0,9 OOB) + end
	// Offset 11: DW_RLE_startx_length(9 OOB,0x10) + end
	// Offset 15: DW_RLE_startx_endx(9 OOB,0) + end
	static const ut8 raw_rng[] = {
		DW_RLE_startx_endx,
		0,
		1,
		DW_RLE_startx_length,
		0,
		0x40,
		DW_RLE_end_of_list,
		DW_RLE_startx_endx,
		0,
		9,
		DW_RLE_end_of_list,
		DW_RLE_startx_length,
		9,
		0x10,
		DW_RLE_end_of_list,
		DW_RLE_startx_endx,
		9,
		0,
		DW_RLE_end_of_list,
	};
	ut8 *rng_data = malloc(sizeof(raw_rng));
	mu_assert_notnull(rng_data, "alloc rng_data");
	memcpy(rng_data, raw_rng, sizeof(raw_rng));
	RzBinEndianReader *rng_r = RZ_NEW0(RzBinEndianReader);
	mu_assert_notnull(rng_r, "alloc rng_r");
	rng_r->data = rng_data;
	rng_r->owned = true;
	rng_r->length = sizeof(raw_rng);

	RzBinDWARF *dw = RZ_NEW0(RzBinDWARF);
	mu_assert_notnull(dw, "alloc dw");
	dw->addr = rz_bin_dwarf_addr_new(addr_r);
	dw->rnglists = rz_bin_dwarf_rnglists_new(rng_r, NULL);
	mu_assert_notnull(dw->addr, "dwarf addr new");
	mu_assert_notnull(dw->rnglists, "dwarf rnglists new");

	RzBinDwarfCompUnit cu = { 0 };
	cu.hdr.encoding.version = 5;
	cu.hdr.encoding.address_size = 8;
	cu.addr_base = 0;

	RzBinDwarfRngList *valid = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 0);
	mu_assert_notnull(valid, "valid startx rnglist parsed");
	mu_assert_eq(rz_pvector_len(&valid->entries), 2, "startx_endx and startx_length parsed cleanly");
	RzBinDwarfRange *r0 = rz_pvector_at(&valid->entries, 0);
	mu_assert_notnull(r0, "startx_endx range");
	mu_assert_eq(r0->begin, 0x1000, "startx_endx begin");
	mu_assert_eq(r0->end, 0x1080, "startx_endx end");
	RzBinDwarfRange *r1 = rz_pvector_at(&valid->entries, 1);
	mu_assert_notnull(r1, "startx_length range");
	mu_assert_eq(r1->begin, 0x1000, "startx_length begin");
	mu_assert_eq(r1->end, 0x1040, "startx_length end");

	// Out-of-bounds address index must fail convert_raw without leaking RzBinDwarfRange
	RzBinDwarfRngList *oob1 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 7);
	mu_assert_notnull(oob1, "oob startx_endx returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob1->entries), 0, "oob startx_endx has no valid range");

	RzBinDwarfRngList *oob2 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 11);
	mu_assert_notnull(oob2, "oob startx_length returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob2->entries), 0, "oob startx_length has no valid range");

	RzBinDwarfRngList *oob3 = rz_bin_dwarf_rnglists_get(dw->rnglists, dw->addr, &cu, 15);
	mu_assert_notnull(oob3, "oob startx_endx begin returns empty list without leak");
	mu_assert_eq(rz_pvector_len(&oob3->entries), 0, "oob startx_endx begin has no valid range");

	rz_bin_dwarf_free(dw);
	mu_end;
}

static bool add_mock_string(RzBinFile *bf, const char *text, ut64 vaddr, ut32 size) {
	RzBinString *bstr = RZ_NEW0(RzBinString);
	if (!bstr) {
		return false;
	}
	bstr->string = strdup(text);
	if (!bstr->string) {
		free(bstr);
		return false;
	}
	bstr->vaddr = vaddr;
	bstr->paddr = vaddr;
	bstr->size = size;
	bstr->length = (ut32)strlen(text);
	bstr->type = RZ_STRING_ENC_8BIT;
	if (!rz_bin_string_database_add(bf->o->strings, bstr)) {
		free(bstr->string);
		free(bstr);
		return false;
	}
	return true;
}

bool test_bin_apply_strings_duplicates_and_fallbacks(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_notnull(bf->o->strings, "bin strings db");

	mu_assert_true(add_mock_string(bf, "duplicate_me", 0x100, 13), "add duplicate 1");
	mu_assert_true(add_mock_string(bf, "duplicate_me", 0x200, 13), "add duplicate 2");
	mu_assert_true(add_mock_string(bf, "a+b", 0x300, 4), "add colliding 1");
	mu_assert_true(add_mock_string(bf, "a/b", 0x310, 4), "add colliding 2");
	mu_assert_true(add_mock_string(bf, "   ", 0x400, 4), "add spaces");
	mu_assert_true(add_mock_string(bf, "\t\n", 0x410, 3), "add tabs");
	mu_assert_true(add_mock_string(bf, "___", 0x420, 4), "add underscores 1");
	mu_assert_true(add_mock_string(bf, "___", 0x430, 4), "add underscores 2");
	mu_assert_true(add_mock_string(bf, "---", 0x440, 4), "add punctuation");
	mu_assert_true(add_mock_string(bf, "...", 0x450, 4), "add dots");
	mu_assert_true(add_mock_string(bf, ":::", 0x460, 4), "add colons");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi = rz_flag_get(core->flags, "str.duplicate_me");
	mu_assert_notnull(fi, "first duplicate flag");
	mu_assert_eq(fi->offset, 0x100, "first duplicate keeps original address");
	fi = rz_flag_get(core->flags, "str.duplicate_me.200");
	mu_assert_notnull(fi, "second duplicate gets address suffix");
	mu_assert_eq(fi->offset, 0x200, "second duplicate address");

	fi = rz_flag_get(core->flags, "str.a_b");
	mu_assert_notnull(fi, "first colliding filtered flag");
	mu_assert_eq(fi->offset, 0x300, "first colliding keeps original address");
	fi = rz_flag_get(core->flags, "str.a_b.310");
	mu_assert_notnull(fi, "second colliding gets address suffix");
	mu_assert_eq(fi->offset, 0x310, "second colliding address");

	mu_assert_null(rz_flag_get(core->flags, "str."), "bare str. must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str.___"),
		"underscore-only flag must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str...."),
		"dot-only flag must not be created");
	mu_assert_null(rz_flag_get(core->flags, "str.:::"),
		"colon-only flag must not be created");

	fi = rz_flag_get(core->flags, "str.00000400");
	mu_assert_notnull(fi, "spaces fallback flag");
	mu_assert_eq(fi->offset, 0x400, "spaces fallback offset");
	fi = rz_flag_get(core->flags, "str.00000410");
	mu_assert_notnull(fi, "tabs fallback flag");
	mu_assert_eq(fi->offset, 0x410, "tabs fallback offset");
	fi = rz_flag_get(core->flags, "str.00000420");
	mu_assert_notnull(fi, "underscores 1 fallback flag");
	mu_assert_eq(fi->offset, 0x420, "underscores 1 fallback offset");
	fi = rz_flag_get(core->flags, "str.00000430");
	mu_assert_notnull(fi, "underscores 2 fallback flag");
	mu_assert_eq(fi->offset, 0x430, "underscores 2 fallback offset");
	fi = rz_flag_get(core->flags, "str.00000440");
	mu_assert_notnull(fi, "punctuation fallback flag");
	mu_assert_eq(fi->offset, 0x440, "punctuation fallback offset");
	fi = rz_flag_get(core->flags, "str.00000450");
	mu_assert_notnull(fi, "dots fallback flag");
	mu_assert_eq(fi->offset, 0x450, "dots fallback offset");
	fi = rz_flag_get(core->flags, "str.00000460");
	mu_assert_notnull(fi, "colons fallback flag");
	mu_assert_eq(fi->offset, 0x460, "colons fallback offset");

	int flags_before = rz_flag_count(core->flags, NULL);
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "re-apply strings idempotently");
	int flags_after = rz_flag_count(core->flags, NULL);
	mu_assert_eq(flags_after, flags_before, "re-apply should not add duplicate flags");
	mu_assert_null(rz_flag_get(core->flags, "str.duplicate_me.0"), "no .0 suffix on re-apply");

	rz_core_free(core);
	mu_end;
}

bool test_bin_apply_strings_prefix(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_notnull(bf->o->strings, "bin strings db");

	char *orig_prefix = core->bin->prefix;
	core->bin->prefix = strdup("sub");
	mu_assert_notnull(core->bin->prefix, "dup prefix");

	mu_assert_true(add_mock_string(bf, "hello", 0x500, 6), "add prefixed 1");
	mu_assert_true(add_mock_string(bf, "hello", 0x510, 6), "add prefixed 2");
	mu_assert_true(add_mock_string(bf, "___", 0x520, 4), "add prefixed underscores");
	mu_assert_true(add_mock_string(bf, "   ", 0x530, 4), "add prefixed spaces");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply prefixed strings");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi = rz_flag_get(core->flags, "sub.str.hello");
	mu_assert_notnull(fi, "first prefixed duplicate");
	mu_assert_eq(fi->offset, 0x500, "first prefixed offset");
	fi = rz_flag_get(core->flags, "sub.str.hello.510");
	mu_assert_notnull(fi, "second prefixed duplicate");
	mu_assert_eq(fi->offset, 0x510, "second prefixed offset");

	mu_assert_null(rz_flag_get(core->flags, "sub.str."), "bare prefixed str. must not exist");
	mu_assert_null(rz_flag_get(core->flags, "sub.str.___"),
		"underscore prefixed str.___ must not exist");

	fi = rz_flag_get(core->flags, "sub.str.00000520");
	mu_assert_notnull(fi, "prefixed underscore fallback");
	mu_assert_eq(fi->offset, 0x520, "prefixed underscore fallback offset");
	fi = rz_flag_get(core->flags, "sub.str.00000530");
	mu_assert_notnull(fi, "prefixed spaces fallback");
	mu_assert_eq(fi->offset, 0x530, "prefixed spaces fallback offset");

	free(core->bin->prefix);
	core->bin->prefix = rz_str_dup("my-mod");
	mu_assert_notnull(core->bin->prefix, "dup filtered prefix");

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with filtered prefix");
	fi = rz_flag_get(core->flags, "my_mod.str.hello");
	mu_assert_notnull(fi, "first filtered-prefix duplicate");
	mu_assert_eq(fi->offset, 0x500, "first filtered-prefix offset");
	fi = rz_flag_get(core->flags, "my_mod.str.hello.510");
	mu_assert_notnull(fi, "second filtered-prefix duplicate");
	mu_assert_eq(fi->offset, 0x510, "second filtered-prefix offset");
	fi = rz_flag_get(core->flags, "my_mod.str.00000520");
	mu_assert_notnull(fi, "filtered-prefix underscore fallback");
	mu_assert_eq(fi->offset, 0x520, "filtered-prefix underscore fallback offset");
	fi = rz_flag_get(core->flags, "my_mod.str.00000530");
	mu_assert_notnull(fi, "filtered-prefix spaces fallback");
	mu_assert_eq(fi->offset, 0x530, "filtered-prefix spaces fallback offset");

	int flags_before = rz_flag_count(core->flags, NULL);
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "re-apply filtered-prefix strings");
	int flags_after = rz_flag_count(core->flags, NULL);
	mu_assert_eq(flags_after, flags_before, "filtered-prefix re-apply should be idempotent");

	// Empty prefix behaves like no prefix
	free(core->bin->prefix);
	core->bin->prefix = rz_str_dup("");
	mu_assert_notnull(core->bin->prefix, "dup empty prefix");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with empty prefix");
	mu_assert_notnull(rz_flag_get(core->flags, "str.hello"), "empty prefix creates unprefixed flag");

	free(core->bin->prefix);
	core->bin->prefix = orig_prefix;
	rz_core_free(core);
	mu_end;
}

static int core_file_type(RzBinFile *bf) {
	return RZ_BIN_TYPE_CORE;
}

static int exec_file_type(RzBinFile *bf) {
	return RZ_BIN_TYPE_DEFAULT;
}

static RzPVector /*<RzBinString *>*/ *mock_plugin_strings(RzBinFile *bf) {
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!ret) {
		return NULL;
	}
	RzBinString *s = RZ_NEW0(RzBinString);
	if (!s) {
		rz_pvector_free(ret);
		return NULL;
	}
	s->string = rz_str_dup("plugin_str");
	s->paddr = 0;
	s->vaddr = 0;
	s->size = 11;
	s->length = 10;
	s->type = RZ_STRING_ENC_8BIT;
	rz_pvector_push(ret, s);
	return ret;
}

static RzBinInfo *core_info(RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (ret) {
		ret->arch = strdup("x86");
		ret->bits = 64;
	}
	return ret;
}

static RzBinPlugin mock_core_plugin = {
	.name = "mock_core",
	.desc = "Mock Core Dump Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = core_file_type,
};

static RzBinPlugin mock_core_with_strings_plugin = {
	.name = "mock_core_strings",
	.desc = "Mock Core Dump Plugin With Strings Callback",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = core_file_type,
	.strings = mock_plugin_strings,
};

static RzBinPlugin mock_exec_plugin = {
	.name = "mock_exec",
	.desc = "Mock Sectionless Exec Plugin",
	.license = "LGPL3",
	.load_buffer = load_buffer,
	.check_buffer = check_buffer,
	.info = core_info,
	.file_type = exec_file_type,
};

bool test_bin_apply_strings_core_dump_raw_mode(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_core_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_strings(bf->o)), 1, "raw strings scanned");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "auto mode skips core flagging");
	mu_assert_eq(rz_flag_count(core->flags, "str.*"), 0, "no auto str flags on core");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0), "no auto meta");

	// NULL sections vector is also treated as sectionless in auto mode
	RzPVector *orig_sections = bf->o->sections;
	bf->o->sections = NULL;
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "auto mode skips core flagging with NULL sections");
	bf->o->sections = orig_sections;

	// Missing plugin returns false cleanly
	RzBinPlugin *orig_plugin = bf->o->plugin;
	bf->o->plugin = NULL;
	mu_assert_false(rz_core_bin_apply_strings(core, bf), "apply strings fails cleanly with NULL plugin");
	bf->o->plugin = orig_plugin;

	mu_assert_true(rz_config_set(core->config, "str.search.mode", "raw"), "set raw mode");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "raw mode applies core strings");
	RzFlagItem *fi = rz_flag_get(core->flags, "str.hello_world");
	mu_assert_notnull(fi, "raw mode creates str.hello_world");
	mu_assert_eq(fi->offset, 0, "raw mode flag offset");

	rz_core_free(core);

	// Sectionless core plugin WITH dedicated strings callback is NOT skipped in auto mode
	core = rz_core_new();
	mu_assert_notnull(core, "create core for core-with-strings");
	rz_bin_plugin_add(core->bin, &mock_core_with_strings_plugin);
	f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open core-with-strings file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load core-with-strings");
	bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "core-with-strings binfile");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with dedicated callback");
	mu_assert_notnull(rz_flag_get(core->flags, "str.plugin_str"), "plugin string flagged");
	rz_core_free(core);

	// Sectionless non-core plugin (file_type != RZ_BIN_TYPE_CORE) is NOT skipped in auto mode
	core = rz_core_new();
	mu_assert_notnull(core, "create core for sectionless exec");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	f = rz_core_file_open(core, "hex://68656c6c6f5f776f726c6400", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open exec file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load exec");
	bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "exec binfile");
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings for non-core plugin");
	mu_assert_notnull(rz_flag_get(core->flags, "str.hello_world"), "non-core string flagged");
	rz_core_free(core);

	mu_end;
}

bool test_analysis_string_xref_flags_and_flagspace(void) {
	// x86_64 code at 0x0:
	//   0x00: 48 8d 05 09 00 00 00   lea rax, [rip + 9]    -> 0x10 ("dup_xref")
	//   0x07: 48 8d 1d 12 00 00 00   lea rbx, [rip + 0x12] -> 0x20 ("dup_xref")
	//   0x0e: 90 90                  nop; nop
	//   0x10: "dup_xref\0"
	//   0x20: "dup_xref\0"
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);

	RzCoreFile *f = rz_core_file_open(
		core,
		"hex://488d0509000000488d1d120000009090"
		"6475705f787265660000000000000000"
		"6475705f787265660000000000000000",
		RZ_PERM_RWX, 0);
	mu_assert_notnull(f, "open xref code+strings buffer");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load bin for xref test");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// Clear initial flags and select a non-strings flagspace to verify push/pop preservation
	rz_flag_unset_all(core->flags);
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_FUNCTIONS);

	// Exercise set_new_xref() -> rz_core_bin_set_string_flag() from non-strings flagspace
	rz_core_seek(core, 0, true);
	rz_core_analysis_refs(core, 0x10);
	const RzSpace *cur = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur, "flagspace preserved");
	mu_assert_streq(cur->name, RZ_FLAGS_FS_FUNCTIONS, "active flagspace still functions");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	RzFlagItem *fi1 = rz_flag_get(core->flags, "str.dup_xref");
	mu_assert_notnull(fi1, "first xref string flag created");
	mu_assert_eq(fi1->offset, 0x10, "first xref string flag offset");
	RzFlagItem *fi2 = rz_flag_get(core->flags, "str.dup_xref.20");
	mu_assert_notnull(fi2, "second duplicate xref string flag suffixed");
	mu_assert_eq(fi2->offset, 0x20, "second xref string flag offset");

	// Exercise rz_core_add_string_ref() via ESIL analysis
	rz_flag_unset_all(core->flags);
	rz_config_set_b(core->config, "analysis.strings", true);
	rz_flag_space_set(core->flags, RZ_FLAGS_FS_FUNCTIONS);
	rz_core_analysis_esil(core, 0, 0x10, NULL);
	cur = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur, "flagspace preserved after esil");
	mu_assert_streq(cur->name, RZ_FLAGS_FS_FUNCTIONS, "active flagspace still functions after esil");

	rz_flag_space_set(core->flags, RZ_FLAGS_FS_STRINGS);
	fi1 = rz_flag_get(core->flags, "str.dup_xref");
	mu_assert_notnull(fi1, "esil first string flag created");
	mu_assert_eq(fi1->offset, 0x10, "esil first string flag offset");
	fi2 = rz_flag_get(core->flags, "str.dup_xref.20");
	mu_assert_notnull(fi2, "esil second duplicate string flag suffixed");
	mu_assert_eq(fi2->offset, 0x20, "esil second string flag offset");

	rz_core_free(core);
	mu_end;
}

bool test_bin_apply_strings_cfstring_guards(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_plugin);

	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "load core file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "core bin load");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "current binfile");

	RzBinSection seg_sec = { 0 };
	seg_sec.name = "__DATA.__cfstring";
	seg_sec.is_segment = true;
	seg_sec.paddr = 0x100;
	seg_sec.size = 0x200;
	seg_sec.vaddr = 0x100;
	seg_sec.vsize = 0x200;

	RzBinSection unnamed_sec = { 0 };
	unnamed_sec.paddr = 0x200;
	unnamed_sec.size = 0x20;
	unnamed_sec.vaddr = 0x200;
	unnamed_sec.vsize = 0x20;

	RzBinSection cstring_sec = { 0 };
	cstring_sec.name = "__TEXT.__cstring";
	cstring_sec.paddr = 0x240;
	cstring_sec.size = 0x20;
	cstring_sec.vaddr = 0x240;
	cstring_sec.vsize = 0x20;

	RzBinSection cf_sec = { 0 };
	cf_sec.name = "__DATA.__cfstring";
	cf_sec.paddr = 0x100;
	cf_sec.size = 0x40;
	cf_sec.vaddr = 0x100;
	cf_sec.vsize = 0x40;

	RzPVector /*<RzBinSection *>*/ *sections = rz_pvector_new(NULL);
	mu_assert_notnull(sections, "alloc sections");
	rz_pvector_push(sections, &seg_sec);
	rz_pvector_push(sections, &unnamed_sec);
	rz_pvector_push(sections, &cstring_sec);
	rz_pvector_push(sections, &cf_sec);

	mu_assert_true(add_mock_string(bf, "cstr.hello", 0x100, 10), "add cfstring");
	mu_assert_true(add_mock_string(bf, "plain", 0x120, 5), "add non-cstr in cfstring");
	mu_assert_true(add_mock_string(bf, "cstr.unnamed", 0x200, 12), "add cstr in unnamed section");
	mu_assert_true(add_mock_string(bf, "cstr.regular", 0x240, 12), "add cstr in non-cfstring section");
	mu_assert_true(add_mock_string(bf, "cstr.nosec", 0x300, 10), "add cstr outside sections");

	RzPVector *orig_sections = bf->o->sections;
	RzBinInfo *orig_info = bf->o->info;

	// NULL o->sections safely skips cfstring detection and applies normal string metadata.
	bf->o->sections = NULL;
	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with NULL o->sections");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x100), "cstr.hello", "NULL sections keeps string meta");
	rz_meta_del(core->analysis, RZ_META_TYPE_ANY, 0, UT64_MAX);

	bf->o->sections = sections;
	bf->o->info = NULL;

	mu_assert_true(rz_core_bin_apply_strings(core, bf), "apply strings with NULL o->info");

	bf->o->sections = orig_sections;
	bf->o->info = orig_info;
	rz_pvector_free(sections);

	for (ut64 k = 0; k < 4; k++) {
		ut64 sz = 0;
		RzAnalysisMetaItem *mi = rz_meta_get_at(core->analysis, 0x100 + k * 4, RZ_META_TYPE_DATA, &sz);
		mu_assert_notnull(mi, "cfstring data meta with NULL o->info");
		mu_assert_eq(sz, 4, "cfstring defaults to 4-byte word when o->info is NULL");
	}
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x100), "cstr.hello", "cfstring comment");
	mu_assert_null(rz_meta_get_at(core->analysis, 0x100, RZ_META_TYPE_STRING, NULL), "cfstring not string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x120), "plain", "non-cstr stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x200), "cstr.unnamed", "unnamed section stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x240), "cstr.regular", "non-cfstring section stays string meta");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_STRING, 0x300), "cstr.nosec", "sectionless stays string meta");

	rz_core_free(core);
	mu_end;
}

static bool test_esil_switch_paths(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	// Each leaf loads a different address so its xref records the visit.
	RzCoreFile *file = rz_core_file_open(core,
		"hex://9090488d0507000000488d1d08000000"
		"74617267657431007461726765743200",
		RZ_PERM_RWX, 0);
	mu_assert_notnull(file, "open switch code");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load switch code");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "dispatch", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	const ut64 starts[] = { 0, 1, 2, 9, 16 };
	RzAnalysisBlock *blocks[RZ_ARRAY_SIZE(starts) - 1];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(blocks); i++) {
		blocks[i] = rz_analysis_create_block(core->analysis, starts[i], starts[i + 1] - starts[i]);
		mu_assert_notnull(blocks[i], "create block");
		rz_analysis_function_add_block(fcn, blocks[i]);
		rz_analysis_block_unref(blocks[i]);
	}
	rz_analysis_block_add_switch_case(blocks[0], 0, 1, 1);
	rz_analysis_block_add_switch_case(blocks[0], 0, 2, 1);
	rz_analysis_block_add_switch_case(blocks[0], 0, 3, 9);
	rz_analysis_block_add_switch_case(blocks[1], 1, 1, 8);
	rz_analysis_block_add_switch_case(blocks[1], 1, 2, 2);
	blocks[2]->jump = 0;
	blocks[3]->switch_op = rz_analysis_switch_op_new(9, 0, 0, 0);
	mu_assert_notnull(blocks[3]->switch_op, "empty switch");

	for (size_t pass = 0; pass < 2; pass++) {
		mu_assert_true(rz_analysis_xrefs_init(core->analysis), "reset xrefs");
		rz_core_analysis_esil(core, 0, 16, fcn);
		mu_assert_eq(rz_pvector_len(fcn->bbs), RZ_ARRAY_SIZE(blocks), "preserve function blocks");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(blocks); i++) {
			mu_assert_ptreq(rz_pvector_at(fcn->bbs, i), blocks[i], "preserve block order");
		}
		for (size_t i = 2; i < RZ_ARRAY_SIZE(blocks); i++) {
			RzList *refs = rz_analysis_xrefs_get_from(core->analysis, starts[i]);
			mu_assert_false(rz_list_empty(refs), "reach both switch leaves");
			rz_list_free(refs);
		}
	}
	rz_core_free(core);
	mu_end;
}

static bool test_esil_switch_target_ref(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "create core");
	rz_bin_plugin_add(core->bin, &mock_exec_plugin);
	mu_assert_notnull(rz_core_file_open(core, "malloc://1024", RZ_PERM_RWX, 0), "open code");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load code");
	rz_core_arch_configure(core, "arm", 32, NULL, NULL, NULL);
	// ldrls pc, [pc, r0, lsl 2] reads the first table entry at 0x108.
	const ut8 code[] = { 0x00, 0xf1, 0x9f, 0x97, 0, 0, 0, 0, 0x10, 0x01, 0, 0 };
	mu_assert_true(rz_io_write_at(core->io, 0x100, code, sizeof(code)), "write switch");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "dispatch", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0x100, 4);
	mu_assert_notnull(fcn, "create function");
	mu_assert_notnull(bb, "create dispatch block");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_block_add_switch_case(bb, 0x100, 0, 0x110);
	rz_analysis_block_unref(bb);
	rz_analysis_xrefs_set(core->analysis, 0x100, 0x110, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_core_analysis_esil(core, 0x100, 4, fcn);
	RzList *refs = rz_analysis_xrefs_get_from(core->analysis, 0x100);
	bool table = false;
	bool target = false;
	RzListIter *it;
	RzAnalysisXRef *ref;
	rz_list_foreach (refs, it, ref) {
		table |= ref->to == 0x108 && ref->type == RZ_ANALYSIS_XREF_TYPE_DATA;
		target |= ref->to == 0x110 && ref->type == RZ_ANALYSIS_XREF_TYPE_CODE;
	}
	rz_list_free(refs);
	rz_core_free(core);
	mu_assert_true(table, "record the table read");
	mu_assert_true(target, "keep the case target as code");
	mu_end;
}

bool test_core_bin_info_print_null_object(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzBinFile bf = { 0 };
	RzCmdStateOutput state;
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, NULL);
	mu_assert_false(rz_core_bin_info_print(core, &bf, &state), "NULL bf->o returns false safely");

	RzBinObject obj = { 0 };
	bf.o = &obj;
	mu_assert_false(rz_core_bin_info_print(core, &bf, &state), "non-NULL bf->o with NULL info returns false safely");

	rz_cmd_state_output_fini(&state);
	rz_core_free(core);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_map);
	mu_run_test(test_cfile_close);
	mu_run_test(test_cfile_close_multiple);
	mu_run_test(test_cfile_close_manual_maps);
	mu_run_test(test_cfile_close_manual_fd);
	mu_run_test(test_cfile_close_manual_vfile_fd);
	mu_run_test(test_cfile_close_manual_vfile_map);
	mu_run_test(test_cfile_close_manual_cfile_map_multiple);
	mu_run_test(test_bin_set_export_info);
	mu_run_test(test_golang_oversized_bb_strings);
	mu_run_test(test_golang_x64_disp32_stack_strings);
	mu_run_test(test_golang_x86_disp32_stack_strings);
	mu_run_test(test_golang_x64_separated_regpair_strings);
	mu_run_test(test_golang_arm64_separated_regpair_and_stack_strings);
	mu_run_test(test_golang_arm32_stack_strings);
	mu_run_test(test_golang_riscv64_regpair_and_stack_strings);
	mu_run_test(test_golang_ppc64_le_and_be_strings);
	mu_run_test(test_golang_string_tracker_negatives);
	mu_run_test(test_dwarf_rnglists_startx);
	mu_run_test(test_bin_apply_strings_duplicates_and_fallbacks);
	mu_run_test(test_bin_apply_strings_prefix);
	mu_run_test(test_bin_apply_strings_core_dump_raw_mode);
	mu_run_test(test_analysis_string_xref_flags_and_flagspace);
	mu_run_test(test_bin_apply_strings_cfstring_guards);
	mu_run_test(test_esil_switch_paths);
	mu_run_test(test_esil_switch_target_ref);
	mu_run_test(test_core_bin_info_print_null_object);
	return tests_passed != tests_run;
}

mu_main(all_tests)
