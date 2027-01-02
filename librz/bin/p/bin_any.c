// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include <rz_magic.h>

#if RZ_SYS_ENDIAN == RZ_SYS_ENDIAN_LITTLE
#define ANY_DEFAULT_ENDIANNESS false
#else
#define ANY_DEFAULT_ENDIANNESS true
#endif

/**
 * \brief Describes the file type of the buffer via the magic database of rizin.
 *
 * \param b The buffer of the file; its first 4096 bytes are checked.
 * \return The file type description, or NULL when it is unknown or on failure.
 */
static RZ_OWN char *any_filetype(RZ_NONNULL RzBuffer *b) {
	ut8 buf[4096] = { 0 };
	char *res = NULL;
	RzMagic *ck = rz_magic_new();
	if (!ck) {
		return NULL;
	}
	RzPath *sys_path = rz_path_new();
	if (!sys_path) {
		rz_magic_free(ck);
		return NULL;
	}

	// TODO: dir.magic not honored here
	char *m = rz_path_system(sys_path, RZ_SDB_MAGIC);
	if (!m) {
		rz_magic_free(ck);
		rz_path_free(sys_path);
		return NULL;
	}
	rz_magic_load(ck, m);
	free(m);

	rz_buf_read_at(b, 0, buf, sizeof(buf));
	res = rz_magic_buffer(ck, buf, sizeof(buf));
	rz_magic_free(ck);
	rz_path_free(sys_path);
	return res;
}

/**
 * \brief Returns the information of the raw binary: only its file name and file type.
 *
 * \param bf The RzBinFile of the raw binary.
 * \return The RzBinInfo, or NULL on allocation failure.
 */
static RZ_OWN RzBinInfo *any_info(RZ_NONNULL RzBinFile *bf) {
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}
	ret->lang = "";
	ret->file = rz_str_dup(bf->file);
	ret->type = any_filetype(bf->buf);
	ret->has_retguard = false;
	ret->big_endian = ANY_DEFAULT_ENDIANNESS;
	return ret;
}

/**
 * \brief Loads the raw binary: there is nothing to parse.
 *
 * \param bf  The RzBinFile of the raw binary.
 * \param obj The RzBinObject to load.
 * \param buf The buffer of the file.
 * \param sdb The Sdb of the object.
 * \return Always true.
 */
static bool any_load_buffer(RZ_NONNULL RzBinFile *bf, RZ_NONNULL RzBinObject *obj, RZ_NONNULL RzBuffer *buf, RZ_NULLABLE Sdb *sdb) {
	return true;
}

/**
 * \brief Frees the object of the raw binary.
 *
 * \param bf The RzBinFile of the raw binary.
 */
static void any_destroy(RZ_NONNULL RzBinFile *bf) {
	rz_buf_free(bf->o->bin_obj);
}

/**
 * \brief Returns the base address of the raw binary.
 *
 * \param bf The RzBinFile of the raw binary.
 * \return Always 0.
 */
static ut64 any_baddr(RZ_NONNULL RzBinFile *bf) {
	return 0LL;
}

/**
 * \brief Returns no strings: a raw binary has no data sections to take them from.
 *
 * Without this callback RzBin searches the whole file for strings while loading it, which is
 * slow on large dumps; `izz` (or rz_bin_file_strings()) still searches the whole file.
 *
 * \param bf The RzBinFile of the raw binary.
 * \return An empty vector of RzBinString, or NULL on allocation failure.
 */
static RZ_OWN RzPVector /*<RzBinString *>*/ *any_strings(RZ_NONNULL RzBinFile *bf) {
	return rz_pvector_new((RzPVectorFree)rz_bin_string_free);
}

RzBinPlugin rz_bin_plugin_any = {
	.name = "any",
	.desc = "Dummy format binary",
	.license = "LGPL3",
	.priority = RZ_BIN_PLUGIN_PRIORITY_FALLBACK,
	.author = "nibble",
	.load_buffer = &any_load_buffer,
	.destroy = &any_destroy,
	.baddr = &any_baddr,
	.info = &any_info,
	.strings = &any_strings,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_any,
	.version = RZ_VERSION
};
#endif
