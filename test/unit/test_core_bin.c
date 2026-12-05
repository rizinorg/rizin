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

static void build_synthetic_pe64(ut8 *buf, ut16 machine) {
	/* DOS header */
	buf[0] = 'M';
	buf[1] = 'Z';
	rz_write_le32(buf + 0x3c, 0x80); /*  e_lfanew */

	/* NT signature + FileHeader at 0x80 */
	buf[0x80] = 'P';
	buf[0x81] = 'E';
	rz_write_le16(buf + 0x84, machine); /* Machine */
	rz_write_le16(buf + 0x86, 3); /* NumberOfSections */
	rz_write_le16(buf + 0x94, 0xf0); /* SizeOfOptionalHeader */
	rz_write_le16(buf + 0x96, 0x0022); /* Characteristics */

	/* OptionalHeader (PE32+) at 0x98 */
	rz_write_le16(buf + 0x98, 0x020b); /* Magic = PE32+ */
	rz_write_le32(buf + 0xa8, 0x1000); /* AddressOfEntryPoint */
	rz_write_le64(buf + 0xb0, 0x140000000ULL); /* ImageBase */
	rz_write_le32(buf + 0xb8, 0x1000); /* SectionAlignment */
	rz_write_le32(buf + 0xbc, 0x200); /* FileAlignment */
	rz_write_le32(buf + 0xd0, 0x4000); /* SizeOfImage */
	rz_write_le32(buf + 0xd4, 0x200); /* SizeOfHeaders */
	rz_write_le16(buf + 0xdc, 3); /* Subsystem = CUI */
	rz_write_le32(buf + 0x104, 16); /* NumberOfRvaAndSizes */

	/* DataDirectory[3] (EXCEPTION / .pdata) at 0x120 */
	rz_write_le32(buf + 0x120, 0x3000); /* VirtualAddress */
	rz_write_le32(buf + 0x124, 6 * 12); /* Size = 6 RUNTIME_FUNCTION entries */

	/* Section 0: .text (executable) at 0x188 */
	memcpy(buf + 0x188, ".text", 5);
	rz_write_le32(buf + 0x188 + 8, 0x200);
	rz_write_le32(buf + 0x188 + 12, 0x1000);
	rz_write_le32(buf + 0x188 + 16, 0x200);
	rz_write_le32(buf + 0x188 + 20, 0x200);
	rz_write_le32(buf + 0x188 + 36, 0x60000020); /* CODE | EXECUTE | READ */

	/* Section 1: .rdata (non-executable, unwind info) at 0x1b0 */
	memcpy(buf + 0x1b0, ".rdata", 6);
	rz_write_le32(buf + 0x1b0 + 8, 0x200);
	rz_write_le32(buf + 0x1b0 + 12, 0x2000);
	rz_write_le32(buf + 0x1b0 + 16, 0x200);
	rz_write_le32(buf + 0x1b0 + 20, 0x400);
	rz_write_le32(buf + 0x1b0 + 36, 0x40000040); /* INITIALIZED_DATA | READ */

	/* Section 2: .pdata at 0x1d8 */
	memcpy(buf + 0x1d8, ".pdata", 6);
	rz_write_le32(buf + 0x1d8 + 8, 0x200);
	rz_write_le32(buf + 0x1d8 + 12, 0x3000);
	rz_write_le32(buf + 0x1d8 + 16, 0x200);
	rz_write_le32(buf + 0x1d8 + 20, 0x600);
	rz_write_le32(buf + 0x1d8 + 36, 0x40000040);

	/* .text body at 0x200 */
	/* Entry 0 at RVA 0x1000: tail-jmp to RVA 0x1010 (entry 1) */
	buf[0x200] = 0xeb;
	buf[0x201] = 0x0e;
	buf[0x210] = 0xc3; /* ret at RVA 0x1010 (unreferenced function) */

	/* .rdata body at 0x400: UNWIND_INFO structs */
	buf[0x400] = 0x01; /* RVA 0x2000: Version=1, Flags=0 (normal) */
	buf[0x410] = 0x21; /* RVA 0x2010: Version=1, Flags=4 (UNW_FLAG_CHAININFO) */

	/* .pdata body at 0x600: 6 RUNTIME_FUNCTION entries */
	/* Entry 0: valid executable function (entry0) */
	rz_write_le32(buf + 0x600, 0x1000);
	rz_write_le32(buf + 0x604, 0x1010);
	rz_write_le32(buf + 0x608, 0x2000);
	/* Entry 1: valid unreferenced executable function */
	rz_write_le32(buf + 0x60c, 0x1010);
	rz_write_le32(buf + 0x610, 0x1020);
	rz_write_le32(buf + 0x614, 0x2000);
	/* Entry 2: skipped (UNW_FLAG_CHAININFO) */
	rz_write_le32(buf + 0x618, 0x1020);
	rz_write_le32(buf + 0x61c, 0x1040);
	rz_write_le32(buf + 0x620, 0x2010);
	/* Entry 3: skipped (UnwindData & 1) */
	rz_write_le32(buf + 0x624, 0x1040);
	rz_write_le32(buf + 0x628, 0x1060);
	rz_write_le32(buf + 0x62c, 0x3001);
	/* Entry 4: skipped (BeginAddress in non-executable .rdata) */
	rz_write_le32(buf + 0x630, 0x2040);
	rz_write_le32(buf + 0x634, 0x2060);
	rz_write_le32(buf + 0x638, 0x2000);
	/* Entry 5: skipped (EndAddress past .text vaddr + vsize) */
	rz_write_le32(buf + 0x63c, 0x1060);
	rz_write_le32(buf + 0x640, 0x2100);
	rz_write_le32(buf + 0x644, 0x2000);
}

bool test_bin_function_ranges_api(void) {
	RzBinFunctionRange *fr = rz_bin_function_range_new(0x1000, 0x1050);
	mu_assert_notnull(fr, "rz_bin_function_range_new");
	mu_assert_eq(fr->start, 0x1000, "function range start");
	mu_assert_eq(fr->end, 0x1050, "function range end");
	rz_bin_function_range_free(fr);
	rz_bin_function_range_free(NULL);
	mu_end;
}

bool test_bin_pe64_function_ranges(void) {
	ut8 buf[0x800] = { 0 };

	/* 1. AMD64 PE64: normal entry kept, CHAININFO / bit-0 / non-exec skipped */
	build_synthetic_pe64(buf, 0x8664);
	RzCore *core = rz_core_new();
	RzCoreFile *f = rz_core_file_open(core, "malloc://2048", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file for amd64 pe64");
	mu_assert_true(rz_io_pwrite_at(core->io, 0, buf, sizeof(buf)), "write pe64");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load amd64 pe64");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_streq(bf->o->plugin->name, "pe64", "pe64 plugin loaded");
	const RzPVector *franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "function ranges vector");
	mu_assert_eq(rz_pvector_len(franges), 2, "two valid executable non-chained entries");
	mu_assert_ptreq(rz_bin_file_get_function_ranges(bf), franges, "cached function ranges pointer");
	const RzBinFunctionRange *fr0 = rz_pvector_at(franges, 0);
	const RzBinFunctionRange *fr1 = rz_pvector_at(franges, 1);
	mu_assert_notnull(fr0, "first function range");
	mu_assert_notnull(fr1, "second function range");
	mu_assert_eq(fr0->start, 0x140001000ULL, "range 0 start");
	mu_assert_eq(fr0->end, 0x140001010ULL, "range 0 end");
	mu_assert_eq(fr1->start, 0x140001010ULL, "range 1 start");
	mu_assert_eq(fr1->end, 0x140001020ULL, "range 1 end");

	/* Verify aa discovers unreferenced .pdata function in io.va=true */
	rz_core_analysis_all(core);
	RzAnalysisFunction *fcn0 = rz_analysis_get_function_at(core->analysis, 0x140001000ULL);
	RzAnalysisFunction *fcn1 = rz_analysis_get_function_at(core->analysis, 0x140001010ULL);
	mu_assert_notnull(fcn0, "aa finds entry 0");
	mu_assert_notnull(fcn1, "aa finds unreferenced .pdata function (io.va=true)");
	mu_assert_true(rz_analysis_function_max_addr(fcn0) <= 0x140001010ULL, "entry 0 bounded by fr->end");
	rz_core_free(core);

	/* 2. AMD64 PE64 with io.va=false: aa discovers unreferenced function at paddr 0x210 */
	core = rz_core_new();
	rz_config_set_b(core->config, "io.va", false);
	f = rz_core_file_open(core, "malloc://2048", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file for io.va=false");
	mu_assert_true(rz_io_pwrite_at(core->io, 0, buf, sizeof(buf)), "write pe64 for io.va=false");
	mu_assert_true(rz_core_bin_load(core, NULL, 0x200000000ULL), "load pe64 with io.va=false and shifted base");
	rz_core_analysis_all(core);
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x210), "aa finds unreferenced .pdata function (io.va=false)");
	rz_core_free(core);
	/* 3. ARM64 PE64: packed + .xdata entries parsed, reserved skipped, aa discovers */
	memset(buf, 0, sizeof(buf));
	build_synthetic_pe64(buf, 0xaa64);
	rz_write_le32(buf + 0x124, 4 * 8); /* Size = 4 8-byte ARM64 .pdata entries */
	/* ARM64 ret (0xd65f03c0) at RVA 0x1000 and 0x1010 */
	rz_write_le32(buf + 0x200, 0xd65f03c0);
	rz_write_le32(buf + 0x210, 0xd65f03c0);
	/* .xdata header at RVA 0x2000: vers=0, func_len=4 words (16 bytes) */
	rz_write_le32(buf + 0x400, 0x00000004);
	/* Entry 0: packed (flag=1, len=4 words = 16 bytes) -> [0x1000, 0x1010) */
	rz_write_le32(buf + 0x600, 0x1000);
	rz_write_le32(buf + 0x604, (4u << 2) | 1u);
	/* Entry 1: .xdata (flag=0, RVA 0x2000) -> [0x1010, 0x1020) */
	rz_write_le32(buf + 0x608, 0x1010);
	rz_write_le32(buf + 0x60c, 0x2000);
	/* Entry 2: reserved (flag=3) -> skipped */
	rz_write_le32(buf + 0x610, 0x1020);
	rz_write_le32(buf + 0x614, (4u << 2) | 3u);
	/* Entry 3: separated segment (flag=2) -> skipped */
	rz_write_le32(buf + 0x618, 0x1030);
	rz_write_le32(buf + 0x61c, (4u << 2) | 2u);

	core = rz_core_new();
	f = rz_core_file_open(core, "malloc://2048", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file for arm64 pe64");
	mu_assert_true(rz_io_pwrite_at(core->io, 0, buf, sizeof(buf)), "write arm64 pe64");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load arm64 pe64");

	bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile arm64");
	franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "arm64 function ranges vector");
	mu_assert_eq(rz_pvector_len(franges), 2, "two valid arm64 entries (packed + .xdata)");
	fr0 = rz_pvector_at(franges, 0);
	fr1 = rz_pvector_at(franges, 1);
	mu_assert_eq(fr0->start, 0x140001000ULL, "arm64 range 0 start");
	mu_assert_eq(fr0->end, 0x140001010ULL, "arm64 range 0 end");
	mu_assert_eq(fr1->start, 0x140001010ULL, "arm64 range 1 start");
	mu_assert_eq(fr1->end, 0x140001020ULL, "arm64 range 1 end");
	rz_core_analysis_all(core);
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001010ULL), "aa finds unreferenced arm64 .pdata function");
	rz_core_free(core);
	/* 4. Linear fallthrough past fr->end, Loop 2 direct CALL & tail-JMP leaf recovery, and limits intersection */
	memset(buf, 0, sizeof(buf));
	build_synthetic_pe64(buf, 0x8664);
	/* Entry 0 [0x140001000, 0x140001010): call 0x140001030 (rel32=0x2b) + 11 NOPs (linear fallthrough) */
	buf[0x200] = 0xe8;
	rz_write_le32(buf + 0x201, 0x2b);
	memset(buf + 0x205, 0x90, 11);
	/* Entry 1 [0x140001010, 0x140001020): tail-jmp 0x140001040 (rel8=0x2e) */
	buf[0x210] = 0xeb;
	buf[0x211] = 0x2e;
	/* Leaf 1 at 0x140001030 and Leaf 2 at 0x140001040 (no .pdata entries): ret */
	buf[0x230] = 0xc3;
	buf[0x240] = 0xc3;

	core = rz_core_new();
	f = rz_core_file_open(core, "malloc://2048", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file for leaf/fallthrough test");
	mu_assert_true(rz_io_pwrite_at(core->io, 0, buf, sizeof(buf)), "write pe64");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load pe64");
	rz_core_analysis_all(core);
	fcn0 = rz_analysis_get_function_at(core->analysis, 0x140001000ULL);
	mu_assert_notnull(fcn0, "entry 0 recovered");
	mu_assert_true(rz_analysis_function_max_addr(fcn0) <= 0x140001010ULL, "linear fallthrough bounded by fr->end");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001030ULL), "direct CALL leaf recovered");
	mu_assert_notnull(rz_analysis_get_function_at(core->analysis, 0x140001040ULL), "tail-JMP leaf recovered");
	rz_core_free(core);

	/* 5. analysis.limits intersection */
	core = rz_core_new();
	f = rz_core_file_open(core, "malloc://2048", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file for limits test");
	mu_assert_true(rz_io_pwrite_at(core->io, 0, buf, sizeof(buf)), "write pe64");
	mu_assert_true(rz_core_bin_load(core, NULL, UT64_MAX), "load pe64");
	rz_analysis_set_limits(core->analysis, 0x140001000ULL, 0x140001008ULL);
	rz_core_analysis_all(core);
	fcn0 = rz_analysis_get_function_at(core->analysis, 0x140001000ULL);
	mu_assert_notnull(fcn0, "in-limit entry 0 recovered");
	mu_assert_true(rz_analysis_function_max_addr(fcn0) <= 0x140001008ULL, "entry 0 intersected with analysis.to");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x140001010ULL), "out-of-limit entry 1 skipped");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x140001030ULL), "out-of-limit leaf skipped");
	rz_core_free(core);
	mu_end;
}

bool test_bin_function_ranges_print(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *f = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(f, "open malloc file");
	mu_assert_true(rz_core_bin_load(core, NULL, 0), "load raw bin");

	RzBinFile *bf = rz_bin_cur(core->bin);
	mu_assert_notnull(bf, "cur binfile");
	mu_assert_notnull(bf->o, "cur bin object");

	/* 1. bf->o == NULL returns false */
	RzBinFile bf_no_obj = { 0 };
	RzCmdStateOutput state;
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init table");
	mu_assert_false(rz_core_bin_function_ranges_print(core, &bf_no_obj, &state), "bf->o == NULL fails");
	rz_cmd_state_output_fini(&state);

	/* 2. Populate maps and edge-case function ranges */
	if (!bf->o->maps) {
		bf->o->maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
		mu_assert_notnull(bf->o->maps, "alloc maps");
	}
	RzBinMap *m0 = RZ_NEW0(RzBinMap);
	RzBinMap *m1 = RZ_NEW0(RzBinMap);
	if (!m0 || !m1) {
		rz_bin_map_free(m0);
		rz_bin_map_free(m1);
		rz_core_free(core);
		mu_fail("alloc maps");
		return false;
	}
	m0->vaddr = 0x1000;
	m0->vsize = 0x200;
	m0->paddr = 0x10;
	m0->psize = 0x200;
	m0->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->maps, m0);

	m1->vaddr = 0x2000;
	m1->vsize = 0x200;
	m1->paddr = UT64_MAX - 0x10;
	m1->psize = 0x200;
	m1->perm = RZ_PERM_RX;
	rz_pvector_push(bf->o->maps, m1);

	RzPVector *franges = rz_bin_file_get_function_ranges(bf);
	mu_assert_notnull(franges, "function ranges vector");
	rz_pvector_push(franges, NULL);
	rz_pvector_push(franges, rz_bin_function_range_new(UT64_MAX, 0x1050));
	rz_pvector_push(franges, rz_bin_function_range_new(0x1000, 0x1040));
	rz_pvector_push(franges, rz_bin_function_range_new(0x1080, UT64_MAX));
	rz_pvector_push(franges, rz_bin_function_range_new(0x10c0, 0x10c0));
	rz_pvector_push(franges, rz_bin_function_range_new(0x2000, 0x2100));
	rz_pvector_push(franges, rz_bin_function_range_new(0x9000, 0x9020));

	/* 3. rz_core_bin_print() dispatch: mask=0, unsupported mode, table, quiet, JSON */
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init mask=0");
	mu_assert_true(rz_core_bin_print(core, bf, 0, NULL, &state, NULL), "mask=0 succeeds");
	rz_cmd_state_output_fini(&state);

	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, core), "init standard");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"unsupported STANDARD mode ignored");
	rz_cmd_state_output_fini(&state);

	rz_cons_reset(core->cons);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core), "init table dispatch");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"table dispatch succeeds");
	rz_cmd_state_output_fini(&state);
	const char *buf = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(buf, "[Function_ranges]"), "table header emitted");
	mu_assert_notnull(strstr(buf, "0x00001000"), "table contains valid range");
	rz_cons_reset(core->cons);

	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, core), "init quiet dispatch");
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"quiet dispatch succeeds");
	rz_cmd_state_output_fini(&state);
	buf = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(buf, "0x00001000 64\n"), "quiet contains valid range");
	mu_assert_notnull(strstr(buf, "0x00001080 0\n"), "quiet emits 0 size for UT64_MAX end");
	rz_cons_reset(core->cons);

	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init json dispatch");
	pj_o(state.d.pj);
	mu_assert_true(rz_core_bin_print(core, bf, RZ_CORE_BIN_ACC_FUNCTION_RANGES, NULL, &state, NULL),
		"json dispatch succeeds");
	pj_end(state.d.pj);
	const char *exp_va_json =
		"{\"function_ranges\":["
		"{\"start\":4096,\"end\":4160,\"size\":64},"
		"{\"start\":4224,\"size\":0},"
		"{\"start\":4288,\"size\":0},"
		"{\"start\":8192,\"end\":8448,\"size\":256},"
		"{\"start\":36864,\"end\":36896,\"size\":32}]}";
	mu_assert_streq(pj_string(state.d.pj), exp_va_json, "va json output matches");
	rz_cmd_state_output_fini(&state);

	/* 4. io.va=false: unmapped v2p skipped, paddr+size overflow omits end */
	rz_config_set_b(core->config, "io.va", false);
	mu_assert_true(rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core), "init pa json");
	mu_assert_true(rz_core_bin_function_ranges_print(core, bf, &state), "pa json succeeds");
	const char *exp_pa_json =
		"["
		"{\"start\":16,\"end\":80,\"size\":64},"
		"{\"start\":144,\"size\":0},"
		"{\"start\":208,\"size\":0},"
		"{\"start\":18446744073709551599,\"size\":256}]";
	mu_assert_streq(pj_string(state.d.pj), exp_pa_json, "pa json skips unmapped and handles overflow");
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
	mu_run_test(test_dwarf_rnglists_startx);
	mu_run_test(test_bin_apply_strings_duplicates_and_fallbacks);
	mu_run_test(test_bin_apply_strings_prefix);
	mu_run_test(test_bin_apply_strings_core_dump_raw_mode);
	mu_run_test(test_analysis_string_xref_flags_and_flagspace);
	mu_run_test(test_bin_function_ranges_api);
	mu_run_test(test_bin_pe64_function_ranges);
	mu_run_test(test_bin_function_ranges_print);
	return tests_passed != tests_run;
}

mu_main(all_tests)
