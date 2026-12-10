// SPDX-FileCopyrightText: 2008-2026 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "shm_private.h"
#include <limits.h>

#if __WINDOWS__
#include "shm_win.c"
#elif HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H || HAVE_HEADER_SYS_SHM_H
#include "shm_posix.c"
#else
#include "shm_unavail.c"
#endif

/**
 * \brief Open shared memory and allocate its handle.
 *
 * \param name Shared memory name, or segment ID on System V platforms.
 * \param rw Allow writes and create the object when the backend supports creation.
 * \param size Requested size in bytes, or zero to use the existing object's size.
 * \return An owned handle, or NULL if allocation or the open operation fails.
 */
RZ_API RZ_OWN RzShm *rz_shm_new(RZ_NONNULL RZ_BORROW const char *name, bool rw, size_t size) {
	rz_return_val_if_fail(name, NULL);
	RzShm *shm = RZ_NEW0(RzShm);
	if (!shm) {
		return NULL;
	}
#if !__WINDOWS__
	shm->fd = -1;
#endif
	shm->rw = rw;
	if (!shm_open_internal(shm, name, rw, size)) {
		rz_shm_free(shm);
		return NULL;
	}
	return shm;
}

/**
 * \brief Close shared memory and free its handle. Accept NULL.
 *
 * This function does not unlink the shared memory object.
 * \param shm Handle whose ownership transfers to this function.
 */
RZ_API void rz_shm_free(RZ_NULLABLE RZ_OWN RzShm *shm) {
	if (!shm) {
		return;
	}
	rz_shm_close(shm);
	RZ_FREE(shm);
}

/**
 * \brief Close a handle without freeing it or unlinking the shared memory object.
 *
 * \param shm Shared memory handle. Repeated close operations are safe.
 * \return Zero on success, or -1 if a system call fails.
 */
RZ_API int rz_shm_close(RZ_NONNULL RZ_BORROW RzShm *shm) {
	rz_return_val_if_fail(shm, -1);
	int ret = shm_close_internal(shm);
	shm->size = 0;
	return ret;
}

/**
 * \brief Return the mapped size in bytes, or zero after close.
 * \param shm Shared memory handle.
 */
RZ_API size_t rz_shm_get_size(RZ_NONNULL RZ_BORROW const RzShm *shm) {
	rz_return_val_if_fail(shm, 0);
	return shm->size;
}

/**
 * \brief Read bytes from shared memory.
 *
 * \param shm Open shared memory handle.
 * \param offset Byte offset from the start of the object.
 * \param buf Destination buffer with space for count bytes.
 * \param count Maximum number of bytes to read.
 * \return Bytes read, capped at the mapped size and INT_MAX, or -1 for an invalid handle or offset.
 */
RZ_API int rz_shm_read(RZ_NONNULL RZ_BORROW RzShm *shm, ut64 offset, RZ_NONNULL RZ_BORROW ut8 *buf, size_t count) {
	rz_return_val_if_fail(shm && buf, -1);
	if (!shm->buf || offset > shm->size) {
		return -1;
	}
	count = RZ_MIN(count, shm->size - (size_t)offset);
	count = RZ_MIN(count, INT_MAX);
	memcpy(buf, shm->buf + (size_t)offset, count);
	return (int)count;
}

/**
 * \brief Write bytes to shared memory.
 *
 * \param shm Open writable shared memory handle.
 * \param offset Byte offset from the start of the object.
 * \param buf Source buffer with at least count bytes.
 * \param count Maximum number of bytes to write.
 * \return Bytes written, capped at the mapped size and INT_MAX, or -1 for an invalid handle, permission, or offset.
 */
RZ_API int rz_shm_write(RZ_NONNULL RZ_BORROW RzShm *shm, ut64 offset, RZ_NONNULL RZ_BORROW const ut8 *buf, size_t count) {
	rz_return_val_if_fail(shm && buf, -1);
	if (!shm->buf || !shm->rw || offset > shm->size) {
		return -1;
	}
	count = RZ_MIN(count, shm->size - (size_t)offset);
	count = RZ_MIN(count, INT_MAX);
	memcpy(shm->buf + (size_t)offset, buf, count);
	return (int)count;
}

/**
 * \brief Remove the name of a POSIX shared memory object.
 *
 * Existing mappings remain valid. On other backends this function has no effect.
 * \param name Shared memory name.
 * \return True on success or when the backend has no unlink operation, otherwise false.
 */
RZ_API bool rz_shm_unlink(RZ_NONNULL RZ_BORROW const char *name) {
	rz_return_val_if_fail(name, false);
	return shm_unlink_internal(name);
}
