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

static size_t write_go_abi_name_varint(ut8 *buf, ut8 flags, const char *s) {
	size_t slen = strlen(s);
	buf[0] = flags;
	buf[1] = (ut8)slen;
	memcpy(buf + 2, s, slen);
	return 2 + slen;
}

static void add_mock_section(RzBinObject *obj, const char *name, ut64 vaddr, ut64 size, ut32 perm) {
	RzBinSection *sec = RZ_NEW0(RzBinSection);
	if (!sec) {
		return;
	}
	sec->name = rz_str_dup(name);
	sec->vaddr = vaddr;
	sec->paddr = vaddr;
	sec->vsize = size;
	sec->size = size;
	sec->perm = perm;
	rz_pvector_push(obj->sections, sec);
}

static bool test_golang_rtti_seq_127_layout(void) {
	// Synthetic Go 1.27+ 64-bit LE image with sequential typedesclen + itaboffset/itabsize,
	// UncommonType methods, itab classes/vtables/xrefs, and typed nested/pointer struct fields.
	const ut32 total = 0x6000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1200;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	// pcHeader (GO_1_20 LE, quantum=1, ptrsize=8, nfunc=1)
	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1); // nfunctab
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1); // nfiletab
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va); // textStart
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);

	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	// functab[0]: entryoff=0, funcoff=0x20; _func at functab+0x20: entryoff=0, nameoff=0
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	// Types block at 0x2000..0x3500
	const ut64 types_va = 0x2000;
	const ut64 names_off = 0xc00;
	ut64 ncur = names_off;

	const ut64 n_bool = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "bool");
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_str = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "string");
	const ut64 n_pu32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*uint32");
	const ut64 n_arr = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "[4]uint32");
	const ut64 n_inner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Inner");
	const ut64 n_pinner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Inner");
	const ut64 n_emb = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Embedded");
	const ut64 n_anon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "struct { X uint32 }");
	const ut64 n_panon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*struct { X uint32 }");
	const ut64 n_pcfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Config");
	const ut64 n_cfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Config");
	const ut64 n_pre = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.PreExisting");
	const ut64 n_state = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.TunnelState");
	const ut64 n_hmap = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Headers");
	const ut64 n_runner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Runner");
	const ut64 n_f_active = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Active");
	const ut64 n_f_count = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Count");
	const ut64 n_f_tag = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Tag");
	const ut64 n_f_name = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Name");
	const ut64 n_f_blank = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x00, "_");
	const ut64 n_f_inner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Inner");
	const ut64 n_f_emb = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Embedded");
	const ut64 n_f_next = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Next");
	const ut64 n_f_anon = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Anon");
	const ut64 n_f_anonp = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "AnonPtr");
	const ut64 n_f_val = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Val");
	const ut64 n_m_init = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Init");
	const ut64 n_m_run = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Run");
	const ut64 n_m_stop = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Stop");
	const ut64 n_m_dead = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Dead");
	const ut64 n_m_string = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "String");
	const ut64 n_m_lookup = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Lookup");

	// Sequential type descriptors starting at types_va + 8
	ut64 td = types_va + 8;

	// 1) bool (48 bytes)
	const ut64 td_bool = td;
	rz_write_le64(mem + td + 0, 1);
	mem[td + 20] = 0x04; // TFlagNamed
	mem[td + 23] = 1; // KindBool
	rz_write_le32(mem + td + 40, (ut32)n_bool);
	td += 48;

	// 2) uint32 (48 bytes)
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	// 3) string (48 bytes)
	const ut64 td_str = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 24; // KindString
	rz_write_le32(mem + td + 40, (ut32)n_str);
	td += 48;

	// 4) *uint32 (56 bytes)
	const ut64 td_pu32 = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22; // KindPointer
	rz_write_le32(mem + td + 40, (ut32)n_pu32);
	rz_write_le64(mem + td + 48, td_u32);
	td += 56;

	// 5) [4]uint32 (72 bytes)
	const ut64 td_arr = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 23] = 17; // KindArray
	rz_write_le32(mem + td + 40, (ut32)n_arr);
	rz_write_le64(mem + td + 48, td_u32);
	rz_write_le64(mem + td + 64, 4);
	td += 72;

	// 6) main.Inner struct (80 + 1*24 = 104 bytes)
	const ut64 td_inner = td;
	const ut64 inner_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04; // TFlagNamed
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_inner);
	rz_write_le64(mem + td + 56, inner_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + inner_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + inner_fields + 8, td_u32);
	rz_write_le64(mem + inner_fields + 16, 0);
	td += 80 + 24;

	// 7) *main.Inner PtrType (56 bytes)
	const ut64 td_pinner = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22; // KindPointer
	rz_write_le32(mem + td + 40, (ut32)n_pinner);
	rz_write_le64(mem + td + 48, td_inner);
	td += 56;

	// 8) main.Embedded struct (80 + 1*24 = 104 bytes)
	const ut64 td_emb = td;
	const ut64 emb_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_emb);
	rz_write_le64(mem + td + 56, emb_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + emb_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + emb_fields + 8, td_u32);
	rz_write_le64(mem + emb_fields + 16, 0);
	td += 80 + 24;

	// 9) Unnamed anonymous struct { X uint32 } (80 + 1*24 = 104 bytes)
	const ut64 td_anon = td;
	const ut64 anon_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x00; // NOT named
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_anon);
	rz_write_le64(mem + td + 56, anon_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + anon_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + anon_fields + 8, td_u32);
	rz_write_le64(mem + anon_fields + 16, 0);
	td += 80 + 24;

	// 10) *struct { X uint32 } (56 bytes)
	const ut64 td_panon = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22;
	rz_write_le32(mem + td + 40, (ut32)n_panon);
	rz_write_le64(mem + td + 48, td_anon);
	td += 56;

	// 11) *main.Config PtrType (56 bytes, forward-populated Elem after td_cfg is placed)
	const ut64 td_pcfg = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 23] = 22;
	rz_write_le32(mem + td + 40, (ut32)n_pcfg);
	td += 56;

	// 12) main.Config struct WITH UncommonType (80 + 16 + 10*24 + 4*16 = 400 bytes)
	const ut64 td_cfg = td;
	rz_write_le64(mem + td_pcfg + 48, td_cfg); // wire self-referential *main.Config
	const ut64 cfg_uoff = td + 80;
	const ut64 cfg_fields = td + 96;
	const ut64 cfg_methods = cfg_fields + 10 * 24;
	rz_write_le64(mem + td + 0, 96); // Size
	mem[td + 20] = 0x04 | 0x02 | 0x01; // TFlagNamed | TFlagExtraStar | TFlagUncommon
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_cfg);
	rz_write_le64(mem + td + 56, cfg_fields);
	rz_write_le64(mem + td + 64, 10);
	rz_write_le64(mem + td + 72, 10);
	// UncommonType at td + 80: mcount=4, xcount=4, moff=cfg_methods - cfg_uoff
	rz_write_le16(mem + cfg_uoff + 4, 4);
	rz_write_le16(mem + cfg_uoff + 6, 4);
	rz_write_le32(mem + cfg_uoff + 8, (ut32)(cfg_methods - cfg_uoff));
	const ut64 fnames[10] = { n_f_active, n_f_count, n_f_tag, n_f_name, n_f_blank,
		n_f_inner, n_f_emb, n_f_next, n_f_anon, n_f_anonp };
	const ut64 ftyps[10] = { td_bool, td_pu32, td_arr, td_str, td_u32,
		td_pinner, td_emb, td_pcfg, td_anon, td_panon };
	const ut64 foffs[10] = { 0, 8, 16, 32, 48, 56, 64, 72, 80, 88 };
	for (ut32 i = 0; i < 10; i++) {
		rz_write_le64(mem + cfg_fields + i * 24 + 0, types_va + fnames[i]);
		rz_write_le64(mem + cfg_fields + i * 24 + 8, ftyps[i]);
		rz_write_le64(mem + cfg_fields + i * 24 + 16, foffs[i]);
	}
	// Method 0: Init (Tfn = 0x20 -> text_va + 0x20)
	rz_write_le32(mem + cfg_methods + 0 * 16 + 0, (ut32)n_m_init);
	rz_write_le32(mem + cfg_methods + 0 * 16 + 8, 0xffffffffU);
	rz_write_le32(mem + cfg_methods + 0 * 16 + 12, 0x20);
	// Method 1: Run (Tfn = 0x40 -> text_va + 0x40, also in itab Fun[0])
	rz_write_le32(mem + cfg_methods + 1 * 16 + 0, (ut32)n_m_run);
	rz_write_le32(mem + cfg_methods + 1 * 16 + 8, 0x40);
	rz_write_le32(mem + cfg_methods + 1 * 16 + 12, 0x40);
	// Method 2: Stop (Tfn = -1, Ifn = 0x60 -> fallback to Ifn)
	rz_write_le32(mem + cfg_methods + 2 * 16 + 0, (ut32)n_m_stop);
	rz_write_le32(mem + cfg_methods + 2 * 16 + 8, 0x60);
	rz_write_le32(mem + cfg_methods + 2 * 16 + 12, 0xffffffffU);
	// Method 3: Dead (Tfn = -1, Ifn = -1 -> must be skipped)
	rz_write_le32(mem + cfg_methods + 3 * 16 + 0, (ut32)n_m_dead);
	rz_write_le32(mem + cfg_methods + 3 * 16 + 8, 0xffffffffU);
	rz_write_le32(mem + cfg_methods + 3 * 16 + 12, 0xffffffffU);
	td += 80 + 16 + 10 * 24 + 4 * 16;

	// 13) main.PreExisting struct (80 + 1*24 = 104 bytes) — must not overwrite existing typedb entry
	const ut64 pre_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_pre);
	rz_write_le64(mem + td + 56, pre_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + pre_fields + 0, types_va + n_f_active);
	rz_write_le64(mem + pre_fields + 8, td_u32);
	rz_write_le64(mem + pre_fields + 16, 0);
	td += 80 + 24;

	// 14) Named basic type main.TunnelState (int) with UncommonType (48 + 16 + 1*16 = 80 bytes)
	const ut64 td_state = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 20] = 0x04 | 0x01; // TFlagNamed | TFlagUncommon
	mem[td + 23] = 2; // KindInt
	rz_write_le32(mem + td + 40, (ut32)n_state);
	rz_write_le16(mem + td + 48 + 4, 1); // mcount
	rz_write_le16(mem + td + 48 + 6, 1); // xcount
	rz_write_le32(mem + td + 48 + 8, 16); // moff
	rz_write_le32(mem + td + 64 + 0, (ut32)n_m_string);
	rz_write_le32(mem + td + 64 + 8, 0xffffffffU);
	rz_write_le32(mem + td + 64 + 12, 0x80);
	td += 48 + 16 + 16;

	// 15) Named Go 1.27+ MapType main.Headers with UncommonType (136 + 16 + 1*16 = 168 bytes)
	const ut64 td_hmap = td;
	rz_write_le64(mem + td + 0, 8);
	mem[td + 20] = 0x04 | 0x01; // TFlagNamed | TFlagUncommon
	mem[td + 23] = 21; // KindMap
	rz_write_le32(mem + td + 40, (ut32)n_hmap);
	rz_write_le64(mem + td + 48, td_str); // Key
	rz_write_le64(mem + td + 56, td_str); // Elem
	rz_write_le16(mem + td + 136 + 4, 1); // mcount
	rz_write_le16(mem + td + 136 + 6, 1); // xcount
	rz_write_le32(mem + td + 136 + 8, 16); // moff
	rz_write_le32(mem + td + 152 + 0, (ut32)n_m_lookup);
	rz_write_le32(mem + td + 152 + 8, 0xffffffffU);
	rz_write_le32(mem + td + 152 + 12, 0xa0);
	td += 136 + 16 + 16;

	// 16) main.Runner interface with 2 Imethods: Run, Stop (80 + 2*8 = 96 bytes)
	const ut64 td_runner = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 20; // KindInterface
	rz_write_le32(mem + td + 40, (ut32)n_runner);
	rz_write_le64(mem + td + 56, td + 80);
	rz_write_le64(mem + td + 64, 2);
	rz_write_le64(mem + td + 72, 2);
	rz_write_le32(mem + td + 80 + 0, (ut32)n_m_run);
	rz_write_le32(mem + td + 80 + 8, (ut32)n_m_stop);
	td += 80 + 16;

	const ut64 typedesclen = td - types_va;
	const ut64 itaboffset = 0x1000;
	const ut64 itabsize = 40; // 32 + (2 - 1) * 8
	const ut64 etypes_va = types_va + itaboffset + itabsize;

	// Sequential ITab at types_va + itaboffset: main.Config implements main.Runner
	const ut64 itab_va = types_va + itaboffset;
	rz_write_le64(mem + itab_va + 0, td_runner);
	rz_write_le64(mem + itab_va + 8, td_cfg);
	rz_write_le64(mem + itab_va + 24, text_va + 0x40); // Fun[0] -> Run
	rz_write_le64(mem + itab_va + 32, text_va + 0x60); // Fun[1] -> Stop

	// moduledata in writable .noptrdata at 0x4000
	const ut64 md_va = 0x4000;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2); // nfunc + 1
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 22 * 8, text_va); // text
	rz_write_le64(mem + md_va + 23 * 8, text_va + 0x100); // etext
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, itaboffset);
	rz_write_le64(mem + md_va + 41 * 8, itabsize);
	rz_write_le64(mem + md_va + 42 * 8, types_va); // rodata
	rz_write_le64(mem + md_va + 46 * 8, 1); // textsectmap.len
	rz_write_le64(mem + md_va + 47 * 8, 1); // textsectmap.cap

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x6000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x6000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_127";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1500, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	// Pre-populate main.PreExisting with 0 members to verify RTTI does not overwrite it.
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *pre = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(pre, "pre base type");
	pre->name = rz_str_dup("main.PreExisting");
	pre->size = 64;
	mu_assert_true(rz_type_db_save_base_type(typedb, pre), "save pre base type");

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go 1.27 functions + rtti");

	RzFlagItem *f_cfg = rz_flag_get(core->flags, "go.type.main.Config");
	mu_assert_notnull(f_cfg, "go.type.main.Config flag");
	mu_assert_eq(f_cfg->offset, td_cfg, "go.type.main.Config addr");

	RzFlagItem *f_runner = rz_flag_get(core->flags, "go.type.main.Runner");
	mu_assert_notnull(f_runner, "go.type.main.Runner flag");
	mu_assert_eq(f_runner->offset, td_runner, "go.type.main.Runner addr");

	RzFlagItem *f_state = rz_flag_get(core->flags, "go.type.main.TunnelState");
	mu_assert_notnull(f_state, "go.type.main.TunnelState flag");
	mu_assert_eq(f_state->offset, td_state, "go.type.main.TunnelState addr");

	RzFlagItem *f_hmap = rz_flag_get(core->flags, "go.type.main.Headers");
	mu_assert_notnull(f_hmap, "go.type.main.Headers flag");
	mu_assert_eq(f_hmap->offset, td_hmap, "go.type.main.Headers addr");

	RzFlagItem *f_itab = rz_flag_get(core->flags, "go.itab.main.Config.main.Runner");
	mu_assert_notnull(f_itab, "go.itab.main.Config.main.Runner flag");
	mu_assert_eq(f_itab->offset, itab_va, "go.itab addr");

	// Verify typed nested & pointer-to-struct members (including self-referential *main.Config).
	RzBaseType *cfg_bt = rz_type_db_get_struct(typedb, "main.Config");
	mu_assert_notnull(cfg_bt, "main.Config struct registered");
	mu_assert_eq(cfg_bt->size, 96 * 8, "main.Config bit size");
	mu_assert_eq(rz_vector_len(&cfg_bt->struct_data.members), 10, "main.Config member count");
	RzTypeStructMember *m0 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 0);
	RzTypeStructMember *m1 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 1);
	RzTypeStructMember *m2 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 2);
	RzTypeStructMember *m3 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 3);
	RzTypeStructMember *m4 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 4);
	RzTypeStructMember *m5 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 5);
	RzTypeStructMember *m6 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 6);
	RzTypeStructMember *m7 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 7);
	RzTypeStructMember *m8 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 8);
	RzTypeStructMember *m9 = rz_vector_index_ptr(&cfg_bt->struct_data.members, 9);
	mu_assert_streq(m0->name, "Active", "m0 name");
	mu_assert_eq(m0->offset, 0, "m0 offset");
	mu_assert_streq(m1->name, "Count", "m1 name");
	mu_assert_eq(m1->offset, 8, "m1 offset");
	mu_assert_eq(m1->type->kind, RZ_TYPE_KIND_POINTER, "m1 is pointer");
	mu_assert_streq(m2->name, "Tag", "m2 name");
	mu_assert_eq(m2->offset, 16, "m2 offset");
	mu_assert_eq(m2->type->kind, RZ_TYPE_KIND_ARRAY, "m2 is array");
	mu_assert_eq(m2->type->array.count, 4, "m2 array count");
	mu_assert_streq(m3->name, "Name", "m3 name");
	mu_assert_eq(m3->offset, 32, "m3 offset");
	mu_assert_streq(m4->name, "field_4", "blank field renamed to field_4");
	mu_assert_eq(m4->offset, 48, "m4 offset");

	// *main.Inner -> RZ_TYPE_KIND_POINTER -> RZ_TYPE_IDENTIFIER_KIND_STRUCT("main.Inner")
	mu_assert_streq(m5->name, "Inner", "m5 name");
	mu_assert_eq(m5->type->kind, RZ_TYPE_KIND_POINTER, "m5 is pointer");
	mu_assert_eq(m5->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m5 inner is identifier");
	mu_assert_eq(m5->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m5 inner is struct");
	char *m5_str = rz_type_as_string(typedb, m5->type);
	mu_assert_streq(m5_str, "struct main.Inner *", "m5 renders as struct main.Inner *");
	free(m5_str);

	// main.Embedded -> RZ_TYPE_KIND_IDENTIFIER(RZ_TYPE_IDENTIFIER_KIND_STRUCT, "main.Embedded")
	mu_assert_streq(m6->name, "Embedded", "m6 name");
	mu_assert_eq(m6->type->kind, RZ_TYPE_KIND_IDENTIFIER, "m6 is identifier");
	mu_assert_eq(m6->type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m6 is struct");
	char *m6_str = rz_type_as_string(typedb, m6->type);
	mu_assert_streq(m6_str, "struct main.Embedded", "m6 renders as struct main.Embedded");
	free(m6_str);

	// Self-referential *main.Config -> struct main.Config * without cycle/crash
	mu_assert_streq(m7->name, "Next", "m7 name");
	mu_assert_eq(m7->type->kind, RZ_TYPE_KIND_POINTER, "m7 is pointer");
	mu_assert_eq(m7->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m7 inner is identifier");
	mu_assert_eq(m7->type->pointer.type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "m7 inner is struct");
	char *m7_str = rz_type_as_string(typedb, m7->type);
	mu_assert_streq(m7_str, "struct main.Config *", "m7 renders as struct main.Config *");
	free(m7_str);

	// Anonymous embedded struct falls back to uint8_t[4]; anonymous *struct falls back to void *
	mu_assert_streq(m8->name, "Anon", "m8 name");
	mu_assert_eq(m8->type->kind, RZ_TYPE_KIND_ARRAY, "m8 anonymous struct fallback is array");
	mu_assert_streq(m9->name, "AnonPtr", "m9 name");
	mu_assert_eq(m9->type->kind, RZ_TYPE_KIND_POINTER, "m9 anonymous ptr fallback is pointer");
	mu_assert_eq(m9->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "m9 inner is identifier");
	mu_assert_streq(m9->type->pointer.type->identifier.name, "void", "m9 anonymous ptr fallback is void *");

	// Verify C declaration and pf format rendering on main.Config without cycle or crash.
	char *tsc_out = rz_type_db_base_type_as_pretty_string(typedb, cfg_bt,
		RZ_TYPE_PRINT_MULTILINE | RZ_TYPE_PRINT_END_NEWLINE | RZ_TYPE_PRINT_ANONYMOUS, 1);
	mu_assert_notnull(tsc_out, "pretty struct decl output");
	mu_assert_notnull(strstr(tsc_out, "struct main.Inner *"), "decl shows struct main.Inner *");
	mu_assert_notnull(strstr(tsc_out, "struct main.Embedded"), "decl shows struct main.Embedded");
	mu_assert_notnull(strstr(tsc_out, "struct main.Config *"), "decl shows self-ref struct main.Config *");
	free(tsc_out);

	char *fmt_out = rz_type_format(typedb, "main.Config");
	mu_assert_notnull(fmt_out, "rz_type_format main.Config output");
	mu_assert_notnull(strstr(fmt_out, "main.Inner"), "pf format shows main.Inner");
	mu_assert_notnull(strstr(fmt_out, "main.Embedded"), "pf format shows main.Embedded");
	free(fmt_out);

	// Verify Go RTTI classes, interfaces, bases, vtables, UncommonType + itab methods, and xrefs.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Config"), "class main.Config exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Runner"), "interface main.Runner exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.TunnelState"), "basic type class main.TunnelState exists");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Headers"), "map type class main.Headers exists");

	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "main.Config");
	mu_assert_notnull(bases, "main.Config bases");
	mu_assert_eq(rz_vector_len(bases), 1, "main.Config has 1 interface base");
	RzAnalysisBaseClass *b0 = rz_vector_index_ptr(bases, 0);
	mu_assert_streq(b0->class_name, "main_Runner", "main.Config implements main.Runner");
	mu_assert_eq(b0->offset, 0, "interface base offset 0");
	rz_vector_free(bases);

	RzVector *vtables = rz_analysis_class_vtable_get_all(core->analysis, "main.Config");
	mu_assert_notnull(vtables, "main.Config vtables");
	mu_assert_eq(rz_vector_len(vtables), 1, "main.Config has 1 itab vtable");
	RzAnalysisVTable *vt0 = rz_vector_index_ptr(vtables, 0);
	mu_assert_eq(vt0->addr, itab_va + 24, "itab Fun[] vtable address");
	mu_assert_eq(vt0->size, 16, "itab Fun[] vtable size (2 * 8)");
	rz_vector_free(vtables);

	RzVector *methods = rz_analysis_class_method_get_all(core->analysis, "main.Config");
	mu_assert_notnull(methods, "main.Config methods");
	mu_assert_eq(rz_vector_len(methods), 3, "main.Config has 3 live methods (Dead skipped)");
	bool saw_init = false, saw_run = false, saw_stop = false;
	RzAnalysisMethod *meth;
	rz_vector_foreach (methods, meth) {
		if (!strcmp(meth->real_name, "Init")) {
			saw_init = true;
			mu_assert_eq(meth->addr, text_va + 0x20, "Init addr");
			mu_assert_eq(meth->vtable_offset, -1, "Init non-virtual");
		} else if (!strcmp(meth->real_name, "Run")) {
			saw_run = true;
			mu_assert_eq(meth->addr, text_va + 0x40, "Run addr");
			mu_assert_eq(meth->vtable_offset, 0, "Run vtable slot 0");
			mu_assert_eq(meth->method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "Run virtual");
		} else if (!strcmp(meth->real_name, "Stop")) {
			saw_stop = true;
			mu_assert_eq(meth->addr, text_va + 0x60, "Stop addr");
			mu_assert_eq(meth->vtable_offset, 8, "Stop vtable slot 1");
			mu_assert_eq(meth->method_type, RZ_ANALYSIS_CLASS_METHOD_VIRTUAL, "Stop virtual");
		}
	}
	rz_vector_free(methods);
	mu_assert_true(saw_init && saw_run && saw_stop, "recovered Init, Run, Stop methods");

	// Verify UncommonType on named basic type (TunnelState) and Go 1.27+ MapType (Headers).
	RzAnalysisMethod state_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.TunnelState", "String", &state_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "TunnelState.String recovered");
	mu_assert_eq(state_m.addr, text_va + 0x80, "TunnelState.String addr");
	rz_analysis_class_method_fini(&state_m);

	RzAnalysisMethod map_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Headers", "Lookup", &map_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "Go 1.27 MapType Headers.Lookup recovered");
	mu_assert_eq(map_m.addr, text_va + 0xa0, "Headers.Lookup addr");
	rz_analysis_class_method_fini(&map_m);

	// Verify xrefs from itab Fun[0] and Fun[1] slots to concrete methods.
	RzList *xrefs0 = rz_analysis_xrefs_get_from(core->analysis, itab_va + 24);
	mu_assert_notnull(xrefs0, "itab Fun[0] xref exists");
	RzAnalysisXRef *xr0 = rz_list_first_val(xrefs0);
	mu_assert_notnull(xr0, "xref0 item");
	mu_assert_eq(xr0->to, text_va + 0x40, "Fun[0] xref points to Run");
	mu_assert_eq(xr0->type, RZ_ANALYSIS_XREF_TYPE_DATA, "Fun[0] xref type DATA");
	rz_list_free(xrefs0);

	RzList *xrefs1 = rz_analysis_xrefs_get_from(core->analysis, itab_va + 32);
	mu_assert_notnull(xrefs1, "itab Fun[1] xref exists");
	RzAnalysisXRef *xr1 = rz_list_first_val(xrefs1);
	mu_assert_notnull(xr1, "xref1 item");
	mu_assert_eq(xr1->to, text_va + 0x60, "Fun[1] xref points to Stop");
	rz_list_free(xrefs1);

	RzBaseType *pre_after = rz_type_db_get_struct(typedb, "main.PreExisting");
	mu_assert_notnull(pre_after, "pre-existing struct retained");
	mu_assert_eq(pre_after->size, 64, "pre-existing struct size untouched");
	mu_assert_eq(rz_vector_len(&pre_after->struct_data.members), 0, "pre-existing struct not overwritten");

	// Idempotent second run must not duplicate bases, vtables, or methods.
	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "idempotent second rtti run");
	bases = rz_analysis_class_base_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(bases), 1, "no duplicate base after rerun");
	rz_vector_free(bases);
	vtables = rz_analysis_class_vtable_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(vtables), 1, "no duplicate vtable after rerun");
	rz_vector_free(vtables);
	methods = rz_analysis_class_method_get_all(core->analysis, "main.Config");
	mu_assert_eq(rz_vector_len(methods), 3, "no duplicate methods after rerun");
	rz_vector_free(methods);

	rz_core_free(core);
	mu_end;
}

static bool test_golang_rtti_126_epclntab_bfs_and_bounds(void) {
	// Synthetic Go 1.25/1.26 32-bit LE image with epclntab shift (typelinks at w[45], itablinks at w[48]),
	// BFS discovery of a struct referenced only via PtrType.Elem, and 32-bit itab Fun[0] at +16.
	const ut32 total = 0x4000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x60;
	const ut64 cutab_off = 0x80;
	const ut64 filetab_off = 0x90;
	const ut64 pctab_off = 0xa0;
	const ut64 functab_off = 0xc0;

	// pcHeader (GO_1_20 LE, quantum=1, ptrsize=4, nfunc=1)
	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 4;
	rz_write_le32(mem + pcln_va + 8 + 0 * 4, 1);
	rz_write_le32(mem + pcln_va + 8 + 1 * 4, 1);
	rz_write_le32(mem + pcln_va + 8 + 2 * 4, (ut32)text_va);
	rz_write_le32(mem + pcln_va + 8 + 3 * 4, (ut32)fnname_off);
	rz_write_le32(mem + pcln_va + 8 + 4 * 4, (ut32)cutab_off);
	rz_write_le32(mem + pcln_va + 8 + 5 * 4, (ut32)filetab_off);
	rz_write_le32(mem + pcln_va + 8 + 6 * 4, (ut32)pctab_off);
	rz_write_le32(mem + pcln_va + 8 + 7 * 4, (ut32)functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x10, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x14, 0);

	const ut64 types_va = 0x2000;
	const ut64 etypes_va = 0x2800;
	ut64 ncur = 0x400;
	const ut64 n_i32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "int32");
	const ut64 n_hidden = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Hidden");
	const ut64 n_ptr = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "*main.Hidden");
	const ut64 n_runner = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Runner");
	const ut64 n_f_id = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "ID");
	const ut64 n_m_exec = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Execute");
	const ut64 n_m_reset = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Reset");

	// 32-bit abi.Type (32 bytes): Size(0), TFlag(12), Kind(15), Str(24)
	const ut64 td_i32 = types_va + 0x20;
	rz_write_le32(mem + td_i32 + 0, 4);
	mem[td_i32 + 12] = 0x04;
	mem[td_i32 + 15] = 5; // KindInt32
	rz_write_le32(mem + td_i32 + 24, (ut32)n_i32);

	// Unlinked struct main.Hidden (only reachable via PtrType.Elem)
	const ut64 td_hidden = types_va + 0x60;
	const ut64 hidden_fields = td_hidden + 48;
	rz_write_le32(mem + td_hidden + 0, 4);
	mem[td_hidden + 12] = 0x04;
	mem[td_hidden + 15] = 25; // KindStruct
	rz_write_le32(mem + td_hidden + 24, (ut32)n_hidden);
	rz_write_le32(mem + td_hidden + 36, (ut32)hidden_fields);
	rz_write_le32(mem + td_hidden + 40, 1);
	rz_write_le32(mem + td_hidden + 44, 1);
	rz_write_le32(mem + hidden_fields + 0, (ut32)(types_va + n_f_id));
	rz_write_le32(mem + hidden_fields + 4, (ut32)td_i32);
	rz_write_le32(mem + hidden_fields + 8, 0);

	// PtrType *main.Hidden (linked in typelinks) WITH UncommonType (36 + 16 + 16)
	const ut64 td_ptr = types_va + 0xc0;
	rz_write_le32(mem + td_ptr + 0, 4);
	mem[td_ptr + 12] = 0x01; // TFlagUncommon on pointer receiver *main.Hidden
	mem[td_ptr + 15] = 22; // KindPointer
	rz_write_le32(mem + td_ptr + 24, (ut32)n_ptr);
	rz_write_le32(mem + td_ptr + 32, (ut32)td_hidden);
	rz_write_le16(mem + td_ptr + 36 + 4, 1); // mcount
	rz_write_le16(mem + td_ptr + 36 + 6, 1); // xcount
	rz_write_le32(mem + td_ptr + 36 + 8, 16); // moff
	rz_write_le32(mem + td_ptr + 52 + 0, (ut32)n_m_reset);
	rz_write_le32(mem + td_ptr + 52 + 8, 0xffffffffU);
	rz_write_le32(mem + td_ptr + 52 + 12, 0x40); // Reset at text_va + 0x40

	// Interface main.Runner with 1 Imethod: Execute (48 + 8)
	const ut64 td_runner = types_va + 0x120;
	rz_write_le32(mem + td_runner + 0, 8);
	mem[td_runner + 12] = 0x04;
	mem[td_runner + 15] = 20; // KindInterface
	rz_write_le32(mem + td_runner + 24, (ut32)n_runner);
	rz_write_le32(mem + td_runner + 36, (ut32)(td_runner + 48));
	rz_write_le32(mem + td_runner + 40, 1);
	rz_write_le32(mem + td_runner + 44, 1);
	rz_write_le32(mem + td_runner + 48 + 0, (ut32)n_m_exec);

	// typelinks ([]int32) at 0x2600 containing ONLY td_ptr
	const ut64 tl_va = 0x2600;
	rz_write_le32(mem + tl_va, (ut32)(td_ptr - types_va));

	// 32-bit Go <= 1.26 itab at 0x2620: Inter(0), Type(4), Hash(8), _[4](12), Fun[0](16)
	const ut64 itab_va = 0x2620;
	rz_write_le32(mem + itab_va + 0, (ut32)td_runner);
	rz_write_le32(mem + itab_va + 4, (ut32)td_hidden);
	rz_write_le32(mem + itab_va + 16, (ut32)(text_va + 0x20)); // Fun[0] -> Execute
	const ut64 il_va = 0x2640;
	rz_write_le32(mem + il_va, (ut32)itab_va);

	// Go 1.25/1.26 moduledata at 0x3000 (w[41]=epclntab, w[42..44]=textsectmap, w[45..47]=typelinks, w[48..50]=itablinks)
	const ut64 md_va = 0x3000;
	rz_write_le32(mem + md_va + 0 * 4, (ut32)pcln_va);
	rz_write_le32(mem + md_va + 1 * 4, (ut32)(pcln_va + fnname_off));
	rz_write_le32(mem + md_va + 16 * 4, (ut32)(pcln_va + functab_off));
	rz_write_le32(mem + md_va + 17 * 4, 2);
	rz_write_le32(mem + md_va + 18 * 4, 2);
	rz_write_le32(mem + md_va + 37 * 4, (ut32)types_va);
	rz_write_le32(mem + md_va + 38 * 4, (ut32)etypes_va);
	rz_write_le32(mem + md_va + 39 * 4, (ut32)types_va); // rodata
	rz_write_le32(mem + md_va + 41 * 4, (ut32)(pcln_va + 0x200)); // epclntab
	rz_write_le32(mem + md_va + 42 * 4, (ut32)0x2660); // textsectmap.ptr
	rz_write_le32(mem + md_va + 43 * 4, 1);
	rz_write_le32(mem + md_va + 44 * 4, 1);
	rz_write_le32(mem + md_va + 45 * 4, (ut32)tl_va);
	rz_write_le32(mem + md_va + 46 * 4, 1);
	rz_write_le32(mem + md_va + 47 * 4, 1);
	rz_write_le32(mem + md_va + 48 * 4, (ut32)il_va);
	rz_write_le32(mem + md_va + 49 * 4, 1);
	rz_write_le32(mem + md_va + 50 * 4, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x4000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x4000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_126";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x200, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x800, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 32);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover go 1.26 32-bit rtti");

	RzFlagItem *f_hidden = rz_flag_get(core->flags, "go.type.main.Hidden");
	mu_assert_notnull(f_hidden, "BFS discovered unlinked main.Hidden flag");
	mu_assert_eq(f_hidden->offset, td_hidden, "main.Hidden flag addr");
	ut64 meta_sz = 0;
	mu_assert_notnull(rz_meta_get_at(core->analysis, td_hidden, RZ_META_TYPE_DATA, &meta_sz),
		"go.type.* registers RZ_META_TYPE_DATA");
	mu_assert_eq(meta_sz, 32, "32-bit abi.Type data meta size");

	RzFlagItem *f_itab = rz_flag_get(core->flags, "go.itab.main.Hidden.main.Runner");
	mu_assert_notnull(f_itab, "go.itab.main.Hidden.main.Runner flag");
	mu_assert_eq(f_itab->offset, itab_va, "itab flag addr");
	meta_sz = 0;
	mu_assert_notnull(rz_meta_get_at(core->analysis, itab_va, RZ_META_TYPE_DATA, &meta_sz),
		"go.itab.* registers RZ_META_TYPE_DATA");
	mu_assert_eq(meta_sz, 20, "32-bit Go <=1.26 1-method itab data meta size (16 + 4)");

	// Verify 32-bit Go 1.26 class, base interface, Fun[0] vtable at +16, methods, and xref.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Hidden"), "main.Hidden class");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "main.Runner"), "main.Runner interface");
	RzVector *hbases = rz_analysis_class_base_get_all(core->analysis, "main.Hidden");
	mu_assert_eq(rz_vector_len(hbases), 1, "main.Hidden implements 1 interface");
	RzAnalysisBaseClass *hb0 = rz_vector_index_ptr(hbases, 0);
	mu_assert_streq(hb0->class_name, "main_Runner", "main.Hidden base is main_Runner");
	rz_vector_free(hbases);

	RzVector *hvts = rz_analysis_class_vtable_get_all(core->analysis, "main.Hidden");
	mu_assert_eq(rz_vector_len(hvts), 1, "main.Hidden has 1 vtable");
	RzAnalysisVTable *hvt0 = rz_vector_index_ptr(hvts, 0);
	mu_assert_eq(hvt0->addr, itab_va + 16, "32-bit Go <=1.26 Fun[0] at itab + 16");
	mu_assert_eq(hvt0->size, 4, "32-bit 1-method vtable size == 4");
	rz_vector_free(hvts);

	RzAnalysisMethod exec_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Hidden", "Execute", &exec_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "itab Execute method recovered");
	mu_assert_eq(exec_m.addr, text_va + 0x20, "Execute addr");
	mu_assert_eq(exec_m.vtable_offset, 0, "Execute vtable_offset 0");
	rz_analysis_class_method_fini(&exec_m);

	RzAnalysisMethod reset_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "main.Hidden", "Reset", &reset_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "pointer-receiver UncommonType Reset method recovered");
	mu_assert_eq(reset_m.addr, text_va + 0x40, "Reset addr");
	mu_assert_eq(reset_m.vtable_offset, -1, "Reset non-virtual");
	rz_analysis_class_method_fini(&reset_m);

	RzList *hxrefs = rz_analysis_xrefs_get_from(core->analysis, itab_va + 16);
	mu_assert_notnull(hxrefs, "32-bit itab Fun[0] xref exists");
	RzAnalysisXRef *hxr = rz_list_first_val(hxrefs);
	mu_assert_eq(hxr->to, text_va + 0x20, "32-bit Fun[0] xref points to Execute");
	rz_list_free(hxrefs);

	// Verify disasm suppresses raw-byte string previews on RZ_META_TYPE_DATA RTTI targets.
	ut8 printable_sz[4];
	rz_write_le32(printable_sz, 0x50); // byte 0 == 'P'
	rz_io_write_at(core->io, td_hidden, printable_sz, sizeof(printable_sz));
	// mov eax, imm32 (b8 <td_hidden>) at text_va
	ut8 insn[5] = { 0xb8, 0, 0, 0, 0 };
	rz_write_le32(insn + 1, (ut32)td_hidden);
	rz_io_write_at(core->io, text_va, insn, sizeof(insn));
	char *dis = rz_core_cmd_strf(core, "pd 1 @ 0x%" PFMT64x, text_va);
	mu_assert_notnull(dis, "pd 1 output");
	mu_assert_null(strstr(dis, "\"P\""), "data-typed go.type.* must not emit spurious \"P\" comment");
	free(dis);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *hbt = rz_type_db_get_struct(typedb, "main.Hidden");
	mu_assert_notnull(hbt, "main.Hidden struct registered via BFS");
	mu_assert_eq(rz_vector_len(&hbt->struct_data.members), 1, "main.Hidden member count");

	rz_core_free(core);

	// Negative test: plain non-Go buffer produces no RTTI flags, classes, or errors.
	RzCore *non_go = rz_core_new();
	mu_assert_notnull(non_go, "non_go core");
	mu_assert_notnull(rz_core_file_open(non_go, "malloc://0x1000", RZ_PERM_RWX, 0), "open non_go");
	rz_core_bin_load(non_go, "malloc://0x1000", 0);
	mu_assert_false(rz_core_analysis_recover_golang_functions(non_go), "non-Go returns false");
	mu_assert_null(rz_flag_get(non_go->flags, "go.type.main.Config"), "no stray go.type flag");
	RzPVector *non_go_classes = rz_analysis_class_get_all(non_go->analysis, false);
	mu_assert_eq(rz_pvector_len(non_go_classes), 0, "no stray classes on non-Go");
	rz_pvector_free(non_go_classes);
	rz_core_free(non_go);
	mu_end;
}

static bool test_golang_rtti_rebased_baddr_shift(void) {
	// Verify pclntab and RTTI recovery succeed when the binary is rebased (o->baddr_shift != 0)
	// and mapped only at rebased VAs while section/moduledata/type pointers hold raw file VAs.
	const ut32 total = 0x5000;
	const ut64 shift = 0x100000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va);
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	const ut64 types_va = 0x2000;
	const ut64 names_off = 0x500;
	ut64 ncur = names_off;
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_cfg = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.RebasedCfg");
	const ut64 n_f_port = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Port");

	ut64 td = types_va + 8;
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	const ut64 td_cfg = td;
	const ut64 cfg_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_cfg);
	rz_write_le64(mem + td + 56, cfg_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + cfg_fields + 0, types_va + n_f_port);
	rz_write_le64(mem + cfg_fields + 8, td_u32);
	rz_write_le64(mem + cfg_fields + 16, 0);
	td += 80 + 24;

	const ut64 typedesclen = td - types_va;
	const ut64 etypes_va = types_va + 0x800;

	const ut64 md_va = 0x3000;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2);
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, 0);
	rz_write_le64(mem + md_va + 41 * 8, 0);
	rz_write_le64(mem + md_va + 42 * 8, types_va);
	rz_write_le64(mem + md_va + 46 * 8, 1);
	rz_write_le64(mem + md_va + 47 * 8, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x5000", RZ_PERM_RWX, shift);
	mu_assert_notnull(cf, "open rebased malloc");
	rz_core_bin_load(core, "malloc://0x5000", shift);
	rz_io_write_at(core->io, shift, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, shift, 0, false);
		opt.filename = "synthetic_go_rebased";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	bf->o->baddr_shift = shift;
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1000, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover rebased go functions + rtti");

	RzFlagItem *f_main = rz_flag_get(core->flags, "sym.go.main.main");
	mu_assert_notnull(f_main, "rebased sym.go.main.main flag");
	mu_assert_eq(f_main->offset, text_va + shift, "rebased main.main addr");

	RzFlagItem *f_cfg = rz_flag_get(core->flags, "go.type.main.RebasedCfg");
	mu_assert_notnull(f_cfg, "rebased go.type.main.RebasedCfg flag");
	mu_assert_eq(f_cfg->offset, td_cfg + shift, "rebased go.type addr");

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *bt = rz_type_db_get_struct(typedb, "main.RebasedCfg");
	mu_assert_notnull(bt, "rebased main.RebasedCfg struct registered");
	mu_assert_eq(rz_vector_len(&bt->struct_data.members), 1, "rebased struct member count");

	rz_core_free(core);
	mu_end;
}

static bool test_golang_rtti_sdb_base_collision_and_struct_names(void) {
	// Verify SDB-sanitized self-inheritance collision (iname="foo.Bar", cname="foo_Bar")
	// skips adding a self-base cycle while still recovering the vtable/method,
	// and verify generic struct name sanitization & unbalanced bracket rejection.
	const ut32 total = 0x5000;
	ut8 *mem = calloc(1, total);
	if (!mem) {
		mu_fail("alloc mem");
		return false;
	}

	const ut64 text_va = 0x1000;
	const ut64 pcln_va = 0x1100;
	const ut64 fnname_off = 0x80;
	const ut64 cutab_off = 0xa0;
	const ut64 filetab_off = 0xc0;
	const ut64 pctab_off = 0xe0;
	const ut64 functab_off = 0x100;

	rz_write_le32(mem + pcln_va + 0, 0xfffffff1U);
	mem[pcln_va + 6] = 1;
	mem[pcln_va + 7] = 8;
	rz_write_le64(mem + pcln_va + 8 + 0 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 1 * 8, 1);
	rz_write_le64(mem + pcln_va + 8 + 2 * 8, text_va);
	rz_write_le64(mem + pcln_va + 8 + 3 * 8, fnname_off);
	rz_write_le64(mem + pcln_va + 8 + 4 * 8, cutab_off);
	rz_write_le64(mem + pcln_va + 8 + 5 * 8, filetab_off);
	rz_write_le64(mem + pcln_va + 8 + 6 * 8, pctab_off);
	rz_write_le64(mem + pcln_va + 8 + 7 * 8, functab_off);
	memcpy(mem + pcln_va + fnname_off, "main.main", 10);
	rz_write_le32(mem + pcln_va + functab_off + 0, 0);
	rz_write_le32(mem + pcln_va + functab_off + 4, 0x20);
	rz_write_le32(mem + pcln_va + functab_off + 8, 0x10);
	rz_write_le32(mem + pcln_va + functab_off + 0x20, 0);
	rz_write_le32(mem + pcln_va + functab_off + 0x24, 0);

	const ut64 types_va = 0x2000;
	ut64 ncur = 0x700;
	const ut64 n_u32 = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "uint32");
	const ut64 n_iface = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "foo.Bar");
	const ut64 n_conc = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "foo_Bar");
	const ut64 n_gen = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Box[string, *main.Item]");
	const ut64 n_bad = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "main.Bad[unclosed");
	const ut64 n_f_val = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Val");
	const ut64 n_m_do = ncur;
	ncur += write_go_abi_name_varint(mem + types_va + ncur, 0x01, "Do");

	ut64 td = types_va + 8;

	// 1) uint32 (48 bytes)
	const ut64 td_u32 = td;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 10; // KindUint32
	rz_write_le32(mem + td + 40, (ut32)n_u32);
	td += 48;

	// 2) Concrete struct foo_Bar (80 + 24 = 104 bytes)
	const ut64 td_conc = td;
	const ut64 conc_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25; // KindStruct
	rz_write_le32(mem + td + 40, (ut32)n_conc);
	rz_write_le64(mem + td + 56, conc_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + conc_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + conc_fields + 8, td_u32);
	rz_write_le64(mem + conc_fields + 16, 0);
	td += 80 + 24;

	// 3) Generic struct main.Box[string, *main.Item] (80 + 24 = 104 bytes)
	const ut64 gen_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_gen);
	rz_write_le64(mem + td + 56, gen_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + gen_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + gen_fields + 8, td_u32);
	rz_write_le64(mem + gen_fields + 16, 0);
	td += 80 + 24;

	// 4) Malformed unbalanced-bracket struct main.Bad[unclosed (80 + 24 = 104 bytes)
	const ut64 bad_fields = td + 80;
	rz_write_le64(mem + td + 0, 4);
	mem[td + 20] = 0x04;
	mem[td + 23] = 25;
	rz_write_le32(mem + td + 40, (ut32)n_bad);
	rz_write_le64(mem + td + 56, bad_fields);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le64(mem + bad_fields + 0, types_va + n_f_val);
	rz_write_le64(mem + bad_fields + 8, td_u32);
	rz_write_le64(mem + bad_fields + 16, 0);
	td += 80 + 24;

	// 5) Interface foo.Bar with 1 Imethod: Do (80 + 8 = 88 bytes)
	const ut64 td_iface = td;
	rz_write_le64(mem + td + 0, 16);
	mem[td + 20] = 0x04;
	mem[td + 23] = 20; // KindInterface
	rz_write_le32(mem + td + 40, (ut32)n_iface);
	rz_write_le64(mem + td + 56, td + 80);
	rz_write_le64(mem + td + 64, 1);
	rz_write_le64(mem + td + 72, 1);
	rz_write_le32(mem + td + 80 + 0, (ut32)n_m_do);
	td += 80 + 8;

	const ut64 typedesclen = td - types_va;
	const ut64 itaboffset = 0x900;
	const ut64 itabsize = 32;
	const ut64 etypes_va = types_va + itaboffset + itabsize;

	// Sequential ITab: concrete foo_Bar implements interface foo.Bar (SDB key collision -> foo_Bar)
	const ut64 itab_va = types_va + itaboffset;
	rz_write_le64(mem + itab_va + 0, td_iface);
	rz_write_le64(mem + itab_va + 8, td_conc);
	rz_write_le64(mem + itab_va + 24, text_va + 0x20);

	const ut64 md_va = 0x3800;
	rz_write_le64(mem + md_va + 0 * 8, pcln_va);
	rz_write_le64(mem + md_va + 1 * 8, pcln_va + fnname_off);
	rz_write_le64(mem + md_va + 16 * 8, pcln_va + functab_off);
	rz_write_le64(mem + md_va + 17 * 8, 2);
	rz_write_le64(mem + md_va + 18 * 8, 2);
	rz_write_le64(mem + md_va + 22 * 8, text_va);
	rz_write_le64(mem + md_va + 23 * 8, text_va + 0x100);
	rz_write_le64(mem + md_va + 37 * 8, types_va);
	rz_write_le64(mem + md_va + 38 * 8, typedesclen);
	rz_write_le64(mem + md_va + 39 * 8, etypes_va);
	rz_write_le64(mem + md_va + 40 * 8, itaboffset);
	rz_write_le64(mem + md_va + 41 * 8, itabsize);
	rz_write_le64(mem + md_va + 42 * 8, types_va);
	rz_write_le64(mem + md_va + 46 * 8, 1);
	rz_write_le64(mem + md_va + 47 * 8, 1);

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x5000", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://0x5000", 0);
	rz_io_write_at(core->io, 0, mem, total);
	free(mem);

	RzBinFile *bf = rz_bin_cur(core->bin);
	if (!bf) {
		RzBinOptions opt;
		rz_bin_options_init(&opt, cf->fd, 0, 0, false);
		opt.filename = "synthetic_go_collision";
		rz_bin_open_io(core->bin, &opt);
		bf = rz_bin_cur(core->bin);
	}
	if (!bf || !bf->o) {
		rz_core_free(core);
		mu_fail("cur bin object");
		return false;
	}
	if (!bf->o->sections) {
		bf->o->sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	}
	if (!bf->o->symbols) {
		bf->o->symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	}
	add_mock_section(bf->o, ".text", text_va, 0x100, RZ_PERM_RX);
	add_mock_section(bf->o, ".gopclntab", pcln_va, 0x300, RZ_PERM_R);
	add_mock_section(bf->o, ".rodata", types_va, 0x1000, RZ_PERM_R);
	add_mock_section(bf->o, ".noptrdata", md_va, 0x400, RZ_PERM_RW);

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.golang.fcns", false);

	mu_assert_true(rz_core_analysis_recover_golang_functions(core), "recover collision rtti");

	// foo.Bar and foo_Bar collide to SDB key foo_Bar: no self-inheritance base must be added.
	mu_assert_true(rz_analysis_class_exists(core->analysis, "foo_Bar"), "foo_Bar class exists");
	RzVector *bases = rz_analysis_class_base_get_all(core->analysis, "foo_Bar");
	mu_assert_notnull(bases, "foo_Bar bases vec");
	mu_assert_eq(rz_vector_len(bases), 0, "no self-base cycle on SDB key collision");
	rz_vector_free(bases);

	RzAnalysisMethod do_m = { 0 };
	mu_assert_eq(rz_analysis_class_method_get(core->analysis, "foo_Bar", "Do", &do_m),
		RZ_ANALYSIS_CLASS_ERR_SUCCESS, "itab Do method still recovered");
	mu_assert_eq(do_m.addr, text_va + 0x20, "Do addr");
	rz_analysis_class_method_fini(&do_m);

	// Balanced generic struct name is sanitized and registered; unbalanced bracket name is rejected.
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	mu_assert_notnull(rz_type_db_get_struct(typedb, "main.Box[string__*main.Item]"),
		"generic struct sanitized cleanly");
	mu_assert_null(rz_type_db_get_struct(typedb, "main.Bad[unclosed"),
		"unbalanced bracket struct name rejected");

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
	mu_run_test(test_bin_apply_strings_cfstring_guards);
	mu_run_test(test_esil_switch_paths);
	mu_run_test(test_esil_switch_target_ref);
	mu_run_test(test_core_bin_info_print_null_object);
	mu_run_test(test_golang_rtti_seq_127_layout);
	mu_run_test(test_golang_rtti_126_epclntab_bfs_and_bounds);
	mu_run_test(test_golang_rtti_rebased_baddr_shift);
	mu_run_test(test_golang_rtti_sdb_base_collision_and_struct_names);
	return tests_passed != tests_run;
}

mu_main(all_tests)
