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

static RzBinSection *make_mock_section(const char *name, ut64 paddr, ut64 size, ut32 perm, bool is_segment) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return NULL;
	}
	sec->name = name ? rz_str_dup(name) : NULL;
	sec->paddr = paddr;
	sec->size = size;
	sec->vsize = size;
	sec->perm = perm;
	sec->is_segment = is_segment;
	return sec;
}

#define MOCK_RUSTC_SEC_SIZE     16
#define MOCK_LOADADDR           0x1000
#define RUST_SCAN_CHUNK_SZ      (64 * 1024)
#define RUST_BOUNDARY_BUF_EXTRA 128
#define RUST_BOUNDARY_PRE_BYTES 6

static bool test_rust_lang_detect_api_edges(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* Loaded mock bin with non-ELF/PE/Mach-O format */
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "hex://424213374242", RZ_PERM_R, 0);
	mu_assert_notnull(f, "open mock bin");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_eq(rz_bin_language_detect(bf), RZ_BIN_LANGUAGE_UNKNOWN, "non-elf/pe/macho unknown lang");
	rz_core_free(core);

	/* Direct Rust section heuristic edge cases on RzBinFile fixtures */
	RzBinInfo info = { 0 };
	RzBinObject obj = { 0 };
	RzBinFile stub_bf = { 0 };
	obj.info = &info;
	obj.imports = rz_pvector_new(NULL);
	obj.libs = rz_pvector_new(NULL);
	obj.symbols = rz_pvector_new(NULL);
	obj.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	stub_bf.o = &obj;

	/* 1. .rustc / Mach-O __rustc metadata sections (even with libstdc++ linked; segments ignored) */
	info.rclass = "elf";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, true));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "segment named .rustc ignored without buf");
	rz_pvector_clear(obj.sections);

	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, ".rustc section detects rust");
	mu_assert_streq(info.lang, "rust", ".rustc sets lang=rust");
	rz_pvector_clear(obj.sections);

	info.rclass = "mach0";
	info.lang = NULL;
	rz_pvector_push(obj.libs, (void *)"libc++.1.dylib");
	rz_pvector_push(obj.sections, make_mock_section("3.__LLVM.__rustc", 0, MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "Mach-O __rustc overrides libc++");
	rz_pvector_clear(obj.libs);
	rz_pvector_clear(obj.sections);

	/* 2. Fallback exclusions (.debug*, .rsrc, exec, segments) and out-of-range .rodata fallback */
	const char *fb_marker = "decoy ` : y k w /library/core/src/panicking.rs end";
	stub_bf.buf = rz_buf_new_with_bytes((const ut8 *)fb_marker, strlen(fb_marker));
	info.rclass = "elf";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".debug_str", 0, strlen(fb_marker), RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".rsrc", 0, strlen(fb_marker), RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".text", 0, strlen(fb_marker), RZ_PERM_RX, false));
	rz_pvector_push(obj.sections, make_mock_section("LOAD0", 0, strlen(fb_marker), RZ_PERM_R, true));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "excluded fallback sections skipped");

	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", strlen(fb_marker), MOCK_RUSTC_SEC_SIZE, RZ_PERM_R, false));
	rz_pvector_push(obj.sections, make_mock_section(".custom_ro", 0, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "fallback readable section detects rust");
	rz_pvector_clear(obj.sections);

	/* 3. Mach-O __TEXT fallback skips __text/__stubs but scans renamed __TEXT data */
	info.rclass = "mach0";
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section("0.__TEXT.__text", 0, strlen(fb_marker), RZ_PERM_RX, false));
	rz_pvector_push(obj.sections, make_mock_section("1.__TEXT.__stubs", 0, strlen(fb_marker), RZ_PERM_RX, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "Mach-O code sections skipped in fallback");
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section("2.__TEXT.__custom", 0, strlen(fb_marker), RZ_PERM_RX, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "Mach-O __TEXT renamed data scanned");
	rz_pvector_clear(obj.sections);

	/* 4. Non-zero loadaddr rebases section paddr into sliced binfile->buf */
	info.rclass = "elf";
	info.lang = NULL;
	obj.opts.loadaddr = MOCK_LOADADDR;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", 0, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_C, "paddr below loadaddr skipped");
	rz_pvector_clear(obj.sections);
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", MOCK_LOADADDR, strlen(fb_marker), RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "paddr - loadaddr reads sliced buf");
	obj.opts.loadaddr = 0;
	rz_buf_free(stub_bf.buf);
	stub_bf.buf = NULL;
	rz_pvector_clear(obj.sections);

	/* 5. Marker spanning the 64 KiB chunk boundary in .rodata (with decoy anchor bytes) */
	size_t big_sz = RUST_SCAN_CHUNK_SZ + RUST_BOUNDARY_BUF_EXTRA;
	ut8 *big_buf = calloc(1, big_sz);
	if (!big_buf) {
		rz_pvector_free(obj.imports);
		rz_pvector_free(obj.libs);
		rz_pvector_free(obj.symbols);
		rz_pvector_free(obj.sections);
		mu_fail("alloc chunk-boundary buffer");
		return false;
	}
	memset(big_buf, 'w', MOCK_RUSTC_SEC_SIZE);
	const char *boundary_marker = "rust_begin_unwind";
	memcpy(big_buf + RUST_SCAN_CHUNK_SZ - RUST_BOUNDARY_PRE_BYTES, boundary_marker, strlen(boundary_marker));
	stub_bf.buf = rz_buf_new_with_pointers(big_buf, big_sz, true);
	info.lang = NULL;
	rz_pvector_push(obj.sections, make_mock_section(".rodata", 0, big_sz, RZ_PERM_R, false));
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_RUST, "marker spanning chunk boundary detects rust");

	/* 6. C++ runtime library (!has_cpp_lib exclusion) prevents marker-only Rust false positive */
	info.lang = NULL;
	rz_pvector_push(obj.libs, (void *)"libstdc++.so.6");
	mu_assert_eq(rz_bin_language_detect(&stub_bf), RZ_BIN_LANGUAGE_CXX, "libstdc++ excludes Rust section heuristic");
	rz_pvector_clear(obj.libs);

	rz_buf_free(stub_bf.buf);
	rz_pvector_free(obj.imports);
	rz_pvector_free(obj.libs);
	rz_pvector_free(obj.symbols);
	rz_pvector_free(obj.sections);
	mu_end;
}

#undef MOCK_RUSTC_SEC_SIZE
#undef MOCK_LOADADDR
#undef RUST_SCAN_CHUNK_SZ
#undef RUST_BOUNDARY_BUF_EXTRA
#undef RUST_BOUNDARY_PRE_BYTES

static RzBinSection *make_mock_vsection(const char *name, ut64 vaddr, ut64 size, ut32 perm) {
	RzBinSection *sec = make_mock_section(name, 0, size, perm, false);
	if (sec) {
		sec->vaddr = vaddr;
	}
	return sec;
}

static bool push_mock_reloc(RzPVector /*<RzBinReloc *>*/ *vec, ut64 vaddr, ut64 type) {
	RzBinReloc *rel = RZ_NEW0(RzBinReloc);
	if (!rel) {
		return false;
	}
	rel->vaddr = vaddr;
	rel->type = type;
	if (!rz_pvector_push(vec, rel)) {
		rz_bin_reloc_free(rel);
		return false;
	}
	return true;
}

#define RUST_RTTI_BITS        64
#define RUST_RTTI_WORD        8
#define RUST_RTTI_BASE        0x10000
#define RUST_RTTI_HIGH_BASE   0x20000
#define RUST_RTTI_MAP_SZ      0x300
#define RUST_RTTI_TEXT_SZ     0x100
#define RUST_RTTI_DATA_VA     0x10100
#define RUST_RTTI_DATA_SZ     0x40
#define RUST_RTTI_CUSTOM_VA   0x10140
#define RUST_RTTI_CUSTOM_SZ   0x130
#define RUST_RTTI_EOF_VA      0x10270
#define RUST_RTTI_EOF_SZ      0x38
#define RUST_RTTI_EOF_TAIL_SZ 4
#define RUST_RTTI_FN_A_DROP   0x10010
#define RUST_RTTI_FN_A0       0x10020
#define RUST_RTTI_FN_B_DROP   0x10030
#define RUST_RTTI_FN_B0       0x10040
#define RUST_RTTI_FN_C_DROP   0x10050
#define RUST_RTTI_FN_D_DROP   0x10060
#define RUST_RTTI_FN_D0       0x10070
#define RUST_RTTI_FN_S0       0x10080
#define RUST_RTTI_VT_A_SZ     0x20
#define RUST_RTTI_VT_B_SZ     0x28
#define RUST_RTTI_VT_B_M0_OFF 0x20
#define RUST_RTTI_VT_S_VA     0x101e0
#define RUST_RTTI_VT_S_M0_RVA 0x1f8
#define RUST_RTTI_VT_S2_M0_VA 0x10268
#define RUST_RTTI_VT_G_SZ     0x20
#define RUST_RTTI_UNALIGNED   0x10144
#define RUST_RTTI_SENTINEL    0xdeadbeef
#define RUST_RTTI_OBJ_SZ      16
#define RUST_RTTI_OBJ_ALIGN   8
#define RUST_RTTI_OVERSIZE    0x200000
#define RUST_RTTI_PE_ABS      0
#define RUST_RTTI_PE_DIR64    10
#define RUST_RTTI_BASE_COUNT  3

static bool write_le64_words(RzIO *io, ut64 addr, const ut64 *words, size_t count) {
	ut8 raw[RUST_RTTI_CUSTOM_SZ];
	if (count * RUST_RTTI_WORD > sizeof(raw)) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		rz_write_le64(raw + (i * RUST_RTTI_WORD), words[i]);
	}
	return rz_io_write_at(io, addr, raw, (int)(count * RUST_RTTI_WORD));
}

static bool test_rust_rtti_api_edges(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");

	/* No bin loaded: rz_analysis_rtti_rust must be a clean no-op */
	rz_analysis_rtti_rust(core->analysis);
	RzPVector *classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(classes ? rz_pvector_len(classes) : 0, 0, "no classes without bin");
	rz_pvector_free(classes);

	/* Loaded mock bin with no vtable sections */
	rz_bin_plugin_add(core->bin, &mock_plugin);
	RzCoreFile *f = rz_core_file_open(core, "malloc://0x300", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open mock bin");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load mock bin");
	rz_analysis_set_bits(core->analysis, RUST_RTTI_BITS);
	rz_analysis_set_big_endian(core->analysis, false);

	rz_analysis_rtti_rust(core->analysis);
	classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(classes ? rz_pvector_len(classes) : 0, 0, "no classes on mock bin");
	rz_pvector_free(classes);

	/* Map memory and attach fallback sections (empty .rodata must not suppress fallback) */
	RzIOMap *map = rz_io_map_add(core->io, f->fd, RZ_PERM_RW, 0, RUST_RTTI_BASE, RUST_RTTI_MAP_SZ);
	mu_assert_notnull(map, "map mock rtti memory");
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "cur bin object");
	mu_assert_notnull(obj->sections, "bin sections");

	rz_pvector_push(obj->sections, make_mock_vsection(".text", RUST_RTTI_BASE, RUST_RTTI_TEXT_SZ, RZ_PERM_RX));
	rz_pvector_push(obj->sections, make_mock_vsection(".rodata", RUST_RTTI_DATA_VA, 0, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".data", RUST_RTTI_DATA_VA, RUST_RTTI_DATA_SZ, RZ_PERM_RW));
	rz_pvector_push(obj->sections, make_mock_vsection(".debug_info", RUST_RTTI_DATA_VA, RUST_RTTI_DATA_SZ, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".custom", RUST_RTTI_CUSTOM_VA, RUST_RTTI_CUSTOM_SZ, RZ_PERM_R));
	rz_pvector_push(obj->sections, make_mock_vsection(".custom_eof", RUST_RTTI_EOF_VA, RUST_RTTI_EOF_SZ + RUST_RTTI_EOF_TAIL_SZ, RZ_PERM_R));

	const ut64 excluded_vt[] = { RUST_RTTI_FN_A_DROP, RUST_RTTI_OBJ_SZ, RUST_RTTI_OBJ_ALIGN, RUST_RTTI_FN_A0 };
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_DATA_VA, excluded_vt, RZ_ARRAY_SIZE(excluded_vt)), "write excluded vtable");

	const ut64 custom_words[] = {
		/* Vtable A at 0x10140 (size 0x20) */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		/* Adjacent vtable B at 0x10160 starting with supertrait pointer (size 0x28) */
		RUST_RTTI_FN_B_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_VT_S_VA,
		RUST_RTTI_FN_B0,
		/* Adjacent drop-only marker vtable C at 0x10188 (must not append into B) */
		RUST_RTTI_FN_C_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
		/* Vacant-slot overflow candidate D at 0x101a0 (3 vacant slots > limit 2) */
		RUST_RTTI_FN_D_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
		0,
		0,
		0,
		RUST_RTTI_FN_D0,
		0,
		/* Single-method drop == 0 vtable S at 0x101e0 (method slot at 0x101f8) */
		0,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_S0,
		RUST_RTTI_SENTINEL,
		/* Oversized candidate E at 0x10208 */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OVERSIZE,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		/* Unaligned supertrait pointer candidate F at 0x10228 */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_UNALIGNED,
		RUST_RTTI_FN_A0,
		/* Single-method drop == 0 vtable S2 at 0x10250 (method slot at 0x10268) */
		0,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_S0,
	};
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_CUSTOM_VA, custom_words, RZ_ARRAY_SIZE(custom_words)), "write custom vtables");

	const ut64 eof_words[] = {
		/* Vtable G at 0x10270 followed by drop-only header ending at section end */
		RUST_RTTI_FN_A_DROP,
		RUST_RTTI_OBJ_SZ,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_FN_A0,
		RUST_RTTI_FN_C_DROP,
		RUST_RTTI_OBJ_ALIGN,
		RUST_RTTI_OBJ_ALIGN,
	};
	mu_assert_true(write_le64_words(core->io, RUST_RTTI_EOF_VA, eof_words, RZ_ARRAY_SIZE(eof_words)), "write eof vtable");
	const ut8 eof_tail[RUST_RTTI_EOF_TAIL_SZ] = { 0xde, 0xad, 0xbe, 0xef };
	mu_assert_true(rz_io_write_at(core->io, RUST_RTTI_EOF_VA + RUST_RTTI_EOF_SZ, eof_tail, sizeof(eof_tail)), "write unaligned eof tail");

	/* PE with only IMAGE_REL_BASED_ABSOLUTE padding rejects single-method drop == 0 vtable S */
	free(obj->info->rclass);
	obj->info->rclass = rz_str_dup("pe");
	obj->opts.baseaddr = RUST_RTTI_BASE;
	obj->baddr_shift = 0;
	RzPVector *relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_ABS), "push pe pad reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);

	rz_analysis_rtti_rust(core->analysis);
	classes = rz_analysis_class_get_all(core->analysis, false);
	mu_assert_eq(rz_pvector_len(classes), RUST_RTTI_BASE_COUNT, "only vtables A, B, and G recovered");
	rz_pvector_free(classes);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x10100_as_trait_0x10100"), "excluded .data skipped");
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe padding-only reloc ignored");

	RzVector *vts_a = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10140_as_trait_0x10140");
	mu_assert_notnull(vts_a, "vtable A present");
	mu_assert_eq(rz_vector_len(vts_a), 1, "one vtable for A");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_a, 0))->size, RUST_RTTI_VT_A_SZ, "vtable A stops before B");
	rz_vector_free(vts_a);

	RzVector *vts_b = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10160_as_trait_0x10160");
	mu_assert_notnull(vts_b, "vtable B present");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_b, 0))->size, RUST_RTTI_VT_B_SZ, "vtable B keeps supertrait and stops before C");
	rz_vector_free(vts_b);
	RzVector *methods_b = rz_analysis_class_method_get_all(core->analysis, "impl_anon_0x10160_as_trait_0x10160");
	mu_assert_notnull(methods_b, "methods B present");
	mu_assert_eq(rz_vector_len(methods_b), 1, "vtable B does not swallow C drop");
	mu_assert_eq(((RzAnalysisMethod *)rz_vector_index_ptr(methods_b, 0))->vtable_offset, RUST_RTTI_VT_B_M0_OFF, "vtable B method offset");
	rz_vector_free(methods_b);

	/* PE with ABSOLUTE padding + DIR64 at same RVA accepts S, unless addr < baddr */
	relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_ABS), "push pe pad reloc");
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S_M0_RVA, RUST_RTTI_PE_DIR64), "push pe dir64 reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);
	obj->opts.baseaddr = RUST_RTTI_HIGH_BASE;
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_false(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe addr below baddr rejected");

	obj->opts.baseaddr = RUST_RTTI_BASE;
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_anon_0x101e0_as_trait_0x101e0"), "pe dir64 reloc past padding accepted");

	RzVector *vts_g = rz_analysis_class_vtable_get_all(core->analysis, "impl_anon_0x10270_as_trait_0x10270");
	mu_assert_notnull(vts_g, "vtable G present");
	mu_assert_eq(((RzAnalysisVTable *)rz_vector_index_ptr(vts_g, 0))->size, RUST_RTTI_VT_G_SZ, "vtable G stops before EOF drop-only header");
	rz_vector_free(vts_g);

	/* Non-PE rclass containing "pe" ("pef") uses unshifted vaddr and does not skip type 0 */
	free(obj->info->rclass);
	obj->info->rclass = rz_str_dup("pef");
	relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	mu_assert_true(push_mock_reloc(relocs, RUST_RTTI_VT_S2_M0_VA, RUST_RTTI_PE_ABS), "push pef reloc");
	rz_bin_reloc_storage_free(obj->relocs);
	obj->relocs = rz_bin_reloc_storage_new(relocs);
	rz_analysis_rtti_rust(core->analysis);
	mu_assert_true(rz_analysis_class_exists(core->analysis, "impl_anon_0x10250_as_trait_0x10250"), "pef not treated as pe");

	rz_core_free(core);
	mu_end;
}

#undef RUST_RTTI_BITS
#undef RUST_RTTI_WORD
#undef RUST_RTTI_BASE
#undef RUST_RTTI_HIGH_BASE
#undef RUST_RTTI_MAP_SZ
#undef RUST_RTTI_TEXT_SZ
#undef RUST_RTTI_DATA_VA
#undef RUST_RTTI_DATA_SZ
#undef RUST_RTTI_CUSTOM_VA
#undef RUST_RTTI_CUSTOM_SZ
#undef RUST_RTTI_EOF_VA
#undef RUST_RTTI_EOF_SZ
#undef RUST_RTTI_EOF_TAIL_SZ
#undef RUST_RTTI_FN_A_DROP
#undef RUST_RTTI_FN_A0
#undef RUST_RTTI_FN_B_DROP
#undef RUST_RTTI_FN_B0
#undef RUST_RTTI_FN_C_DROP
#undef RUST_RTTI_FN_D_DROP
#undef RUST_RTTI_FN_D0
#undef RUST_RTTI_FN_S0
#undef RUST_RTTI_VT_A_SZ
#undef RUST_RTTI_VT_B_SZ
#undef RUST_RTTI_VT_B_M0_OFF
#undef RUST_RTTI_VT_S_VA
#undef RUST_RTTI_VT_S_M0_RVA
#undef RUST_RTTI_VT_S2_M0_VA
#undef RUST_RTTI_VT_G_SZ
#undef RUST_RTTI_UNALIGNED
#undef RUST_RTTI_SENTINEL
#undef RUST_RTTI_OBJ_SZ
#undef RUST_RTTI_OBJ_ALIGN
#undef RUST_RTTI_OVERSIZE
#undef RUST_RTTI_PE_ABS
#undef RUST_RTTI_PE_DIR64
#undef RUST_RTTI_BASE_COUNT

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
	mu_run_test(test_dwarf_rnglists_startx);
	mu_run_test(test_bin_apply_strings_duplicates_and_fallbacks);
	mu_run_test(test_bin_apply_strings_prefix);
	mu_run_test(test_bin_apply_strings_core_dump_raw_mode);
	mu_run_test(test_analysis_string_xref_flags_and_flagspace);
	mu_run_test(test_rust_lang_detect_api_edges);
	mu_run_test(test_rust_rtti_api_edges);
	return tests_passed != tests_run;
}

mu_main(all_tests)
