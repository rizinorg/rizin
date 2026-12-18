// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_hash.h>
#include <rz_util/rz_log.h>
#include "i/private.h"

RZ_IPI RzBinFile *rz_bin_file_new(RzBin *bin, const char *file, ut64 file_sz, int fd, const char *xtrname, bool steal_ptr) {
	ut32 bf_id;
	if (!rz_id_pool_grab_id(bin->ids->pool, &bf_id)) {
		return NULL;
	}
	RzBinFile *bf = RZ_NEW0(RzBinFile);
	if (!bf) {
		return NULL;
	}

	bf->id = bf_id;
	bf->rbin = bin;
	bf->file = RZ_STR_DUP(file);
	bf->fd = fd;
	bf->curxtr = xtrname ? rz_bin_get_xtrplugin_by_name(bin, xtrname) : NULL;
	bf->size = file_sz;
	bf->xtr_data = rz_list_newf((RzListFree)rz_bin_xtrdata_free);
	bf->xtr_obj = NULL;
	bf->sdb = sdb_new0();
	return bf;
}

RZ_IPI void rz_bin_file_free(void /*RzBinFile*/ *_bf) {
	if (!_bf) {
		return;
	}
	RzBinFile *bf = _bf;
	if (bf->rbin->cur == bf) {
		bf->rbin->cur = NULL;
	}
	RzBinPlugin *plugin = rz_bin_file_cur_plugin(bf);
	// Binary format objects are connected to the
	// RzBinObject, so the plugin must destroy the
	// format data first
	if (plugin && plugin->destroy) {
		plugin->destroy(bf);
	}
	rz_buf_free(bf->buf);
	if (bf->curxtr && bf->curxtr->destroy && bf->xtr_obj) {
		bf->curxtr->free_xtr((void *)(bf->xtr_obj));
	}
	free(bf->file);
	rz_bin_object_free(bf->o);
	rz_list_free(bf->xtr_data);
	sdb_free(bf->sdb);
	if (bf->id != -1) {
		// TODO: use rz_storage api
		rz_id_pool_kick_id(bf->rbin->ids->pool, bf->id);
	}
	free(bf);
}

static RzBinPlugin *get_plugin_from_buffer(RzBin *bin, const char *pluginname, RzBuffer *buf) {
	RzBinPlugin *plugin = bin->force ? rz_bin_get_binplugin_by_name(bin, bin->force) : NULL;
	if (plugin) {
		return plugin;
	}
	plugin = pluginname ? rz_bin_get_binplugin_by_name(bin, pluginname) : NULL;
	if (plugin) {
		return plugin;
	}
	plugin = rz_bin_get_binplugin_by_buffer(bin, buf);
	if (plugin) {
		return plugin;
	}
	plugin = rz_bin_get_binplugin_by_filename(bin);
	if (plugin) {
		return plugin;
	}
	return rz_bin_get_binplugin_by_name(bin, "any");
}

static inline void mark_all_xtr_as_unloaded(RzBin *bin) {
	RzListIter *iter;
	RzBinFile *binfile = NULL;
	rz_list_foreach (bin->binfiles, iter, binfile) {
		if (!binfile->xtr_data) {
			continue;
		}
		RzBinXtrData *xtr_data;
		RzListIter *iter_xtr;
		rz_list_foreach (binfile->xtr_data, iter_xtr, xtr_data) {
			xtr_data->loaded = false;
		}
	}
}

/**
 * \brief Updates the current active object of the binfile \p bf
 * with the RzBinXtrData \p data.
 * It creates a new RzBinObj instance according to \p data
 * and loads it as current object.
 *
 * NOTE: It will mark all other RzBinXtrData insances in all RzBinFiles
 * as unloaded. This is a required side effect of Rizin only supporting
 * one active object at a time.
 * NOTE: \p data must be an element from the bf->xtr_data list.
 * Otherwise the result is undefined.
 *
 * \param bin The current RzBin isntance.
 * \param bf The RzBinFile to update.
 * \param opts Loading options for the new object.
 * \param data The RzBinXtrData to load.
 *
 * \return True if the loading was successful. False otherwise.
 */
RZ_API bool rz_bin_file_set_xtr_data_as_current_obj(
	RZ_BORROW RZ_NONNULL RzBin *bin,
	RZ_BORROW RZ_NONNULL RzBinFile *bf,
	RZ_BORROW RZ_NONNULL RzBinObjectLoadOptions *opts,
	RZ_BORROW RZ_NONNULL RzBinXtrData *data) {
	rz_return_val_if_fail(bin && bf && data && opts, false);

	mark_all_xtr_as_unloaded(bin);

	ut64 offset = data->offset;
	ut64 sz = data->size;

	RzBinPlugin *plugin = get_plugin_from_buffer(bin, NULL, data->buf);
	RzBinObject *old_o = bf->o;
	RzBuffer *old_buf = bf->buf;
	bf->buf = rz_buf_ref(data->buf);

	RzBinObject *o = rz_bin_object_new(bf, plugin, opts, offset, sz);
	if (!o) {
		rz_buf_free(bf->buf);
		bf->buf = old_buf;
		return false;
	}
	// the new object replaces the previous one, which is owned by bf.
	// the core vfile io plugin resolves the virtual files via bf->o on each access,
	// but its io descs of the old object are closed on RZ_EVENT_BIN_OBJECT_REPLACED,
	// otherwise they would silently read the virtual files of the new object with the same name.
	if (old_o && old_o != o) {
		// the plugin destroys the format data of bf->o, like in rz_bin_file_free
		// the old object was loaded from old_buf, so it is destroyed with its own buffer
		if (old_o->plugin && old_o->plugin->destroy) {
			RzBuffer *new_buf = bf->buf;
			bf->o = old_o;
			bf->buf = old_buf;
			old_o->plugin->destroy(bf);
			bf->o = o;
			bf->buf = new_buf;
		}
		rz_bin_object_free(old_o);
		// the virtual files of the old object are gone with it: their users must drop them
		RzEventBinObjectReplaced ev = { bf };
		rz_event_send(bin->event, RZ_EVENT_BIN_OBJECT_REPLACED, &ev);
	}
	rz_buf_free(old_buf);
	// size is set here because the reported size of the object depends on
	// if loaded from xtr plugin or partially read
	if (!o->size) {
		o->size = sz;
	}
	bf->narch = data->file_count;
	if (!o->info) {
		o->info = RZ_NEW0(RzBinInfo);
	}
	free(o->info->file);
	free(o->info->arch);
	free(o->info->machine);
	free(o->info->type);
	o->info->file = rz_str_dup(bf->file);
	o->info->arch = rz_str_dup(data->metadata->arch);
	o->info->machine = rz_str_dup(data->metadata->machine);
	o->info->type = rz_str_dup(data->metadata->type);
	o->info->bits = data->metadata->bits;
	o->info->big_endian = data->metadata->big_endian;
	o->info->is_encrypted = bf->o->info->is_encrypted;
	data->loaded = true;
	return true;
}

static bool xtr_metadata_match(RzBinXtrData *xtr_data, const char *arch, int bits, RZ_NULLABLE const char *machine) {
	if (!xtr_data->metadata || !xtr_data->metadata->arch) {
		return false;
	}
	const char *iter_arch = xtr_data->metadata->arch;
	int iter_bits = xtr_data->metadata->bits;
	return bits == iter_bits && !strcmp(iter_arch, arch) && (!machine || RZ_STR_EQ(machine, xtr_data->metadata->machine)) && !xtr_data->loaded;
}

RZ_IPI RzBinFile *rz_bin_file_new_from_buffer(RzBin *bin, const char *file, RzBuffer *buf, RzBinObjectLoadOptions *opts, int fd, const char *pluginname) {
	rz_return_val_if_fail(bin && file && buf, NULL);

	RzBinFile *bf = rz_bin_file_new(bin, file, rz_buf_size(buf), fd, pluginname, false);
	if (!bf) {
		return NULL;
	}

	RzListIter *item = rz_list_append(bin->binfiles, bf);
	bf->buf = rz_buf_ref(buf);
	RzBinPlugin *plugin = get_plugin_from_buffer(bin, pluginname, bf->buf);
	RzBinObject *o = rz_bin_object_new(bf, plugin, opts, 0, rz_buf_size(bf->buf));
	if (!o) {
		rz_list_delete(bin->binfiles, item);
		return NULL;
	}
	// size is set here because the reported size of the object depends on
	// if loaded from xtr plugin or partially read
	if (!o->size) {
		o->size = rz_buf_size(buf);
	}
	return bf;
}

/**
 * \brief Search the matching binary file for \p arch \p bits and \p machine (optional).
 *
 * \param bin The current RzBin instance.
 * \param arch The architecture of the binary file.
 * \param bits The architecture bits of the binary file.
 * \param machine (Optional) The machine the binary file is for.
 *
 * \return The binary file or NULL if no matching exists.
 */
RZ_API RZ_BORROW RzBinFile *rz_bin_file_find_by_arch_bits(RzBin *bin, const char *arch, int bits, RZ_NULLABLE const char *machine, RZ_NULLABLE const char *filename) {
	RzListIter *iter;
	RzBinFile *binfile = NULL;
	RzBinXtrData *xtr_data;

	rz_return_val_if_fail(bin && arch, NULL);

	rz_list_foreach (bin->binfiles, iter, binfile) {
		RzListIter *iter_xtr;
		if (!binfile->xtr_data) {
			continue;
		}
		// look for sub-bins in Xtr Data and Load if we need to
		rz_list_foreach (binfile->xtr_data, iter_xtr, xtr_data) {
			if (xtr_metadata_match(xtr_data, arch, bits, machine)) {
				if (!rz_bin_file_set_xtr_data_as_current_obj(bin, binfile, &xtr_data->obj_opts, xtr_data)) {
					return NULL;
				}
				return binfile;
			}
		}
	}
	return binfile;
}

RZ_API RzBinFile *rz_bin_file_find_by_id(RzBin *bin, ut32 bf_id) {
	RzBinFile *bf;
	RzListIter *iter;
	rz_list_foreach (bin->binfiles, iter, bf) {
		if (bf->id == bf_id) {
			return bf;
		}
	}
	return NULL;
}

RZ_API ut64 rz_bin_file_delete_all(RzBin *bin) {
	rz_return_val_if_fail(bin, 0);
	ut64 counter = rz_list_length(bin->binfiles);
	RzListIter *it;
	RzBinFile *bf;
	rz_list_foreach (bin->binfiles, it, bf) {
		RzEventBinFileDel ev = { bf };
		rz_event_send(bin->event, RZ_EVENT_BIN_FILE_DEL, &ev);
	}
	rz_list_purge(bin->binfiles);
	bin->cur = NULL;
	return counter;
}

RZ_API bool rz_bin_file_delete(RzBin *bin, RzBinFile *bf) {
	rz_return_val_if_fail(bin && bf, false);
	RzListIter *it = rz_list_find_val(bin->binfiles, bf);
	rz_return_val_if_fail(it, false); // calling del on a bf not in the bin is a programming error
	if (bin->cur == bf) {
		bin->cur = NULL;
	}
	RzEventBinFileDel ev = { bf };
	rz_event_send(bin->event, RZ_EVENT_BIN_FILE_DEL, &ev);
	rz_list_delete(bin->binfiles, it);
	return true;
}

RZ_API RzBinFile *rz_bin_file_find_by_fd(RzBin *bin, ut32 bin_fd) {
	rz_return_val_if_fail(bin, NULL);
	RzListIter *iter;
	RzBinFile *bf;

	rz_list_foreach (bin->binfiles, iter, bf) {
		if (bf->fd == bin_fd) {
			return bf;
		}
	}
	return NULL;
}

RZ_API RzBinFile *rz_bin_file_find_by_name(RzBin *bin, const char *name) {
	RzListIter *iter;
	RzBinFile *bf;

	rz_return_val_if_fail(bin && name, NULL);

	rz_list_foreach (bin->binfiles, iter, bf) {
		if (bf->file && !strcmp(bf->file, name)) {
			return bf;
		}
	}
	return NULL;
}

RZ_API bool rz_bin_file_set_cur_by_id(RzBin *bin, ut32 bin_id) {
	RzBinFile *bf = rz_bin_file_find_by_id(bin, bin_id);
	if (!bf) {
		return false;
	}
	if (!rz_bin_file_set_obj(bf, bf->o)) {
		return false;
	}
	return rz_bin_set_cur_binfile(bin, bf);
}

RZ_API bool rz_bin_file_set_cur_by_fd(RzBin *bin, ut32 bin_fd) {
	RzBinFile *bf = rz_bin_file_find_by_fd(bin, bin_fd);
	if (!bf) {
		return false;
	}
	if (!rz_bin_file_set_obj(bf, bf->o)) {
		return false;
	}
	return rz_bin_set_cur_binfile(bin, bf);
}

/**
 * \brief Sets the given \p obj as the object of binfile \p bf.
 * and updates obj->info->lang.
 * If \p obj is NULL updates the existing object bf->obj if any.
 *
 * \param bf The binfile to set the object.
 * \param obj The object to set in the binfile.
 *
 * \return True if setting succeeded, false in case of failure or
 * if obj->info was NULL.
 */
RZ_API bool rz_bin_file_set_obj(RZ_BORROW RZ_NONNULL RzBinFile *bf, RZ_OWN RZ_NULLABLE RzBinObject *obj) {
	rz_return_val_if_fail(bf, false);
	if (obj) {
		bf->o = obj;
	} else {
		obj = bf->o;
	}
	if (obj) {
		if (!obj->info) {
			return false;
		}
		if (!obj->info->lang) {
			obj->info->lang = rz_bin_language_to_string(obj->lang);
		}
	}
	return true;
}

RZ_API bool rz_bin_set_cur_binfile(RzBin *bin, RzBinFile *bf) {
	rz_return_val_if_fail(bin && bf, false);
	bin->file = bf->file;
	bin->cur = bf;
	bin->narch = bf->narch;
	return true;
}

RZ_API bool rz_bin_file_set_cur_by_name(RzBin *bin, const char *name) {
	rz_return_val_if_fail(bin && name, false);
	RzBinFile *bf = rz_bin_file_find_by_name(bin, name);
	if (!bf) {
		return false;
	}
	if (!rz_bin_file_set_obj(bf, bf->o)) {
		return false;
	}
	return rz_bin_set_cur_binfile(bin, bf);
}

RZ_IPI RzBinFile *rz_bin_file_xtr_load_buffer(RzBin *bin, RzBinXtrPlugin *xtr, const char *filename, RzBuffer *buf, RzBinObjectLoadOptions *obj_opts, int idx, int fd) {
	rz_return_val_if_fail(bin && xtr && buf, NULL);

	RzBinFile *bf = rz_bin_file_find_by_name(bin, filename);
	if (!bf) {
		bf = rz_bin_file_new(bin, filename, rz_buf_size(buf), fd, xtr->name, false);
		if (!bf) {
			return NULL;
		}
		rz_list_append(bin->binfiles, bf);
		if (!bin->cur) {
			bin->cur = bf;
		}
	}
	rz_list_free(bf->xtr_data);
	bf->xtr_data = NULL;
	if (xtr->extractall_from_buffer) {
		bf->xtr_data = xtr->extractall_from_buffer(bin, buf);
	} else if (xtr->extractall_from_bytes) {
		ut64 sz = 0;
		const ut8 *bytes = rz_buf_data(buf, &sz);
		RZ_LOG_INFO("TODO: Implement extractall_from_buffer in '%s' xtr.bin plugin\n", xtr->name);
		bf->xtr_data = xtr->extractall_from_bytes(bin, bytes, sz);
	}
	if (bf->xtr_data) {
		RzListIter *iter;
		RzBinXtrData *x;
		// populate xtr_data with baddr and laddr that will be used later on
		// rz_bin_file_object_new_from_xtr_data
		rz_list_foreach (bf->xtr_data, iter, x) {
			x->obj_opts = *obj_opts;
		}
	}
	bf->loadaddr = obj_opts->loadaddr;
	return bf;
}

// XXX deprecate this function imho.. wee can just access bf->buf directly
RZ_IPI bool rz_bin_file_set_bytes(RzBinFile *bf, const ut8 *bytes, ut64 sz, bool steal_ptr) {
	rz_return_val_if_fail(bf && bytes, false);
	rz_buf_free(bf->buf);
	if (steal_ptr) {
		bf->buf = rz_buf_new_with_pointers(bytes, sz, true);
	} else {
		bf->buf = rz_buf_new_with_bytes(bytes, sz);
	}
	return bf->buf != NULL;
}

RZ_API RzBinPlugin *rz_bin_file_cur_plugin(RzBinFile *bf) {
	return (bf && bf->o) ? bf->o->plugin : NULL;
}

RZ_API ut64 rz_bin_file_get_baddr(RzBinFile *bf) {
	if (bf && bf->o) {
		return bf->o->opts.baseaddr;
	}
	return UT64_MAX;
}

RZ_API bool rz_bin_file_close(RzBin *bin, int bd) {
	rz_return_val_if_fail(bin, false);
	RzBinFile *bf = rz_id_storage_take(bin->ids, bd);
	if (bf) {
		// file_free removes the fd already.. maybe its unnecessary
		rz_id_storage_delete(bin->ids, bd);
		rz_bin_file_free(bf);
		return true;
	}
	return false;
}

static inline bool add_file_hash(RzHashCfg *md, const char *name, RzPVector /*<RzBinFileHash *>*/ *vec) {
	char hash[256];
	const ut8 *digest = NULL;
	RzHashSize digest_size = 0;

	digest = rz_hash_cfg_get_result(md, name, &digest_size);
	if (!digest) {
		return false;
	}

	if (!strncmp(name, "entropy", strlen("entropy"))) {
		double entropy = rz_read_be_double(digest);
		rz_strf(hash, "%f", entropy);
	} else if (!strncmp(name, "temperature", strlen("temperature"))) {
		double temperature = rz_read_be_double(digest);
		rz_strf(hash, "%f", temperature);
	} else if (!strcmp(name, "ssdeep")) {
		rz_strf(hash, "%s", (const char *)digest);
	} else {
		rz_hex_bin2str(digest, digest_size, hash);
	}

	RzBinFileHash *fh = RZ_NEW0(RzBinFileHash);
	if (!fh) {
		RZ_LOG_ERROR("Cannot allocate RzBinFileHash\n");
		return false;
	}

	fh->type = rz_str_dup(name);
	fh->hex = rz_str_dup(hash);
	rz_pvector_push(vec, fh);
	return true;
}

static ut64 buf_compute_hashes(const ut8 *buf, ut64 size, void *user) {
	if (!rz_hash_cfg_update((RzHashCfg *)user, buf, size)) {
		return 0;
	}
	return size;
}

/**
 * Return a pvector of RzBinFileHash structures with the hashes configured in bin.hashes.default
 * computed over the whole \p bf .
 */
RZ_API RZ_OWN RzPVector /*<RzBinFileHash *>*/ *rz_bin_file_compute_hashes(RzBin *bin, RzBinFile *bf, ut64 limit) {
	rz_return_val_if_fail(bin && bf && bf->o, NULL);
	RzBinObject *o = bf->o;
	RzPVector *file_hashes = NULL;
	RzHashCfg *md = NULL;
	RzBuffer *buf = rz_buf_new_with_io_fd(&bin->iob, bf->fd);
	const ut64 buf_size = rz_buf_size(buf);
	if (!buf_size) {
		rz_buf_free(buf);
		return NULL;
	}
	if (buf_size > limit) {
		if (bin->verbose) {
			RZ_LOG_WARN("rz_bin_file_hash: file exceeds bin.hashlimit\n");
		}
		rz_buf_free(buf);
		return NULL;
	}
	file_hashes = rz_pvector_new((RzPVectorFree)rz_bin_file_hash_free);
	if (!file_hashes) {
		RZ_LOG_ERROR("Cannot allocate file hash list\n");
		goto rz_bin_file_compute_hashes_bad;
	}

	md = rz_hash_cfg_new(bin->hash);
	if (!md) {
		goto rz_bin_file_compute_hashes_bad;
	}

	if (!bin->default_hashes) {
		RZ_LOG_ERROR("bin: default hashes: no default hashes configured\n")
		goto rz_bin_file_compute_hashes_bad;
	}

	RzListIter *iter = NULL;
	const char *algo = NULL;
	rz_list_foreach (bin->default_hashes, iter, algo) {
		if (!rz_hash_cfg_configure(md, algo)) {
			goto rz_bin_file_compute_hashes_bad;
		}
	}

	if (!rz_hash_cfg_init(md)) {
		goto rz_bin_file_compute_hashes_bad;
	}

	if (rz_buf_fwd_scan(buf, 0, buf_size, buf_compute_hashes, md) != buf_size) {
		goto rz_bin_file_compute_hashes_bad;
	}

	if (!rz_hash_cfg_final(md)) {
		goto rz_bin_file_compute_hashes_bad;
	}

	rz_list_foreach (bin->default_hashes, iter, algo) {
		if (!add_file_hash(md, algo, file_hashes)) {
			goto rz_bin_file_compute_hashes_bad;
		}
	}

	if (o->plugin && o->plugin->hashes) {
		RzPVector *plugin_hashes = o->plugin->hashes(bf);
		rz_pvector_join(file_hashes, plugin_hashes);
		rz_pvector_free(plugin_hashes);
	}

	// TODO: add here more rows
	rz_buf_free(buf);
	rz_hash_cfg_free(md);
	return file_hashes;

rz_bin_file_compute_hashes_bad:
	rz_buf_free(buf);
	rz_hash_cfg_free(md);
	rz_pvector_free(file_hashes);
	return NULL;
}

/**
 * \brief Set \p file_hashes on current RzBinInfo
 * \return RzPVector of previous file_hashes
 */
RZ_API RZ_OWN RzPVector /*<RzBinFileHash *>*/ *rz_bin_file_set_hashes(RzBin *bin, RZ_OWN RzPVector /*<RzBinFileHash *>*/ *new_hashes) {
	rz_return_val_if_fail(bin && bin->cur && bin->cur->o && bin->cur->o->info, NULL);
	RzBinFile *bf = bin->cur;
	RzBinInfo *info = bf->o->info;

	RzPVector *prev_hashes = info->file_hashes;
	info->file_hashes = new_hashes;

	return prev_hashes;
}

RZ_API void rz_bin_class_free(RZ_NULLABLE RzBinClass *k) {
	if (!k) {
		return;
	}
	free(k->name);
	free(k->super);
	rz_list_free(k->methods);
	rz_list_free(k->fields);
	free(k->visibility_str);
	free(k);
}

/**
 * \brief Get the trycatch information from the given binary file.
 *
 * If the trycatch information has not been parsed yet, it will call the plugin's
 * trycatch method to load it, if that fails then an empty vector will be returned.
 *
 * \param bf Binary file
 * \return Borrowed vector of RzBinTrycatch pointers
 */
RZ_API RZ_BORROW RzPVector /*<RzBinTrycatch *>*/ *rz_bin_file_get_trycatch(RZ_NONNULL RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o, NULL);
	if (!bf->o->trycatch) {
		if (bf->o->plugin && bf->o->plugin->trycatch) {
			bf->o->trycatch = bf->o->plugin->trycatch(bf);
		}
		if (!bf->o->trycatch) {
			bf->o->trycatch = rz_pvector_new((RzPVectorFree)rz_bin_trycatch_free);
		}
	}
	return bf->o->trycatch;
}

static int cmp_function_range(const void *a, const void *b, void *user) {
	(void)user;
	const RzInterval *fa = a;
	const RzInterval *fb = b;
	if (fa->addr != fb->addr) {
		return RZ_NUM_CMP(fa->addr, fb->addr);
	}
	if (fa->size == 0 || fb->size == 0) {
		return RZ_NUM_CMP(fa->size, fb->size);
	}
	return RZ_NUM_CMP(fb->size, fa->size);
}

/**
 * \brief Get the function ranges information from the given binary file.
 *
 * If the function ranges have not been parsed yet, it will call the plugin's
 * function_ranges method to load them and sort the result by ascending start address.
 * If that fails then an empty vector will be returned.
 *
 * \param bf Binary file
 * \param is_vaddr Optional output flag set to true if intervals are virtual addresses, false if physical
 * \return The function range intervals sorted by ascending start address, or NULL in case of error.
 */
RZ_API RZ_BORROW const RzVector /*<RzInterval>*/ *rz_bin_file_get_function_ranges(
	RZ_NONNULL RzBinFile *bf, RZ_NULLABLE RZ_OUT bool *is_vaddr) {
	rz_return_val_if_fail(bf && bf->o, NULL);
	if (bf->o->function_ranges) {
		if (is_vaddr) {
			*is_vaddr = bf->o->function_ranges_is_vaddr;
		}
		return bf->o->function_ranges;
	}
	bool ranges_are_vaddr = false;
	if (bf->o->plugin && bf->o->plugin->function_ranges) {
		bf->o->function_ranges = bf->o->plugin->function_ranges(bf, &ranges_are_vaddr);
	}
	if (!bf->o->function_ranges) {
		bf->o->function_ranges = rz_vector_new(sizeof(RzInterval), NULL, NULL);
		ranges_are_vaddr = false;
	} else {
		rz_vector_sort(bf->o->function_ranges, cmp_function_range, false, NULL);
	}
	bf->o->function_ranges_is_vaddr = ranges_are_vaddr;
	if (is_vaddr) {
		*is_vaddr = ranges_are_vaddr;
	}
	return bf->o->function_ranges;
}

RZ_API RzPVector /*<RzBinSymbol *>*/ *rz_bin_file_get_symbols(RzBinFile *bf) {
	rz_return_val_if_fail(bf, NULL);
	RzBinObject *o = bf->o;
	return o ? (RzPVector *)rz_bin_object_get_symbols(o) : NULL;
}
