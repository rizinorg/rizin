// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "shm_private.h"

#if !__WINDOWS__ && (HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H || HAVE_HEADER_SYS_SHM_H)
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#if HAVE_HEADER_SYS_MMAN_H
#include <sys/mman.h>
#endif
#if HAVE_HEADER_LINUX_ASHMEM_H
#include <linux/ashmem.h>
#include <sys/ioctl.h>
#endif
#if HAVE_HEADER_SYS_SHM_H
#include <sys/shm.h>
#endif
#if HAVE_HEADER_SYS_IPC_H
#include <sys/ipc.h>
#endif

static bool shm_open_internal(RzShm *shm, const char *name, bool rw, size_t size) {
#if HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H
#if HAVE_SHM_OPEN
	off_t requested_size = (off_t)size;
	if (requested_size < 0 || (ut64)requested_size != size) {
		return false;
	}
	char *shm_name = rz_str_newf("/%s", name);
	if (!shm_name) {
		return false;
	}
	shm->fd = shm_open(shm_name, rw ? (O_CREAT | O_RDWR) : O_RDONLY, 0644);
	free(shm_name);
#else
	shm->fd = open("/dev/ashmem", rw ? O_RDWR : O_RDONLY);
#endif
	if (shm->fd == -1) {
		RZ_LOG_ERROR("Cannot open shared memory \"%s\"\n", name);
		return false;
	}
#if HAVE_SHM_OPEN
	if (size && rw && ftruncate(shm->fd, requested_size) == -1) {
		RZ_LOG_ERROR("Cannot truncate shared memory \"%s\"\n", name);
		return false;
	}
	struct stat st;
	if (fstat(shm->fd, &st) == -1 || st.st_size <= 0 || (ut64)st.st_size > SIZE_MAX ||
		(size && (ut64)size > (ut64)st.st_size)) {
		RZ_LOG_ERROR("Invalid size for shared memory \"%s\"\n", name);
		return false;
	}
	shm->size = size ? size : (size_t)st.st_size;
#else
	shm->size = size;
	if (!size || ioctl(shm->fd, ASHMEM_SET_NAME, name) == -1 ||
		ioctl(shm->fd, ASHMEM_SET_SIZE, size) == -1) {
		RZ_LOG_ERROR("Cannot set shared memory \"%s\" size\n", name);
		return false;
	}
#endif
	shm->buf = mmap(NULL, shm->size, rw ? (PROT_READ | PROT_WRITE) : PROT_READ, MAP_SHARED, shm->fd, 0);
	if (shm->buf == MAP_FAILED) {
		shm->buf = NULL;
		RZ_LOG_ERROR("Cannot mmap shared memory \"%s\"\n", name);
		return false;
	}
#else
	char *end;
	errno = 0;
	long id = strtol(name, &end, 10);
	if (*name && !*end && errno != ERANGE && id >= 0 && id <= INT_MAX) {
		shm->id = (int)id;
	} else {
		shm->id = rz_str_djb2_hash(name);
	}
	struct shmid_ds info;
	if (shmctl(shm->id, IPC_STAT, &info) == -1 || !info.shm_segsz ||
		(ut64)info.shm_segsz > SIZE_MAX || (size && size > info.shm_segsz)) {
		RZ_LOG_ERROR("Cannot determine the size of shared memory (%d)\n", shm->id);
		return false;
	}
	shm->size = size ? size : (size_t)info.shm_segsz;
	shm->buf = shmat(shm->id, NULL, rw ? 0 : SHM_RDONLY);
	if (shm->buf == (void *)-1) {
		shm->buf = NULL;
		RZ_LOG_ERROR("Cannot connect to shared memory (%d)\n", shm->id);
		return false;
	}
#endif
	return true;
}

static int shm_close_internal(RzShm *shm) {
	int ret = 0;
#if HAVE_SHM_OPEN || HAVE_HEADER_LINUX_ASHMEM_H
	if (shm->buf && munmap(shm->buf, shm->size) == -1) {
		ret = -1;
	}
	if (shm->fd != -1 && close(shm->fd) == -1) {
		ret = -1;
	}
	shm->fd = -1;
#else
	if (shm->buf && shmdt(shm->buf) == -1) {
		ret = -1;
	}
#endif
	shm->buf = NULL;
	return ret;
}

static bool shm_unlink_internal(const char *name) {
#if HAVE_SHM_OPEN
	char *shm_name = rz_str_newf("/%s", name);
	if (!shm_name) {
		return false;
	}
	bool ret = shm_unlink(shm_name) == 0;
	RZ_FREE(shm_name);
	return ret;
#else
	return true;
#endif
}
#endif
