// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "shm_private.h"

#if __WINDOWS__
#include <windows.h>

static bool shm_open_internal(RzShm *shm, const char *name, bool rw, size_t size) {
	LPWSTR wname = rz_utf8_to_utf16(name);
	if (!wname) {
		return false;
	}
	const DWORD desired_access = rw ? FILE_MAP_ALL_ACCESS : FILE_MAP_READ;
	if (rw && size) {
		shm->h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
			(DWORD)((ut64)size >> 32), (DWORD)size, wname);
	} else {
		shm->h = OpenFileMappingW(desired_access, FALSE, wname);
	}
	free(wname);
	if (!shm->h) {
		RZ_LOG_ERROR("Cannot open shared memory \"%s\"\n", name);
		return false;
	}
	shm->buf = MapViewOfFile(shm->h, desired_access, 0, 0, size);
	if (!shm->buf) {
		RZ_LOG_ERROR("Cannot map shared memory \"%s\"\n", name);
		return false;
	}
	if (size) {
		shm->size = size;
	} else {
		MEMORY_BASIC_INFORMATION mi;
		if (VirtualQuery(shm->buf, &mi, sizeof(mi)) != sizeof(mi)) {
			return false;
		}
		shm->size = mi.RegionSize;
	}
	return true;
}

static int shm_close_internal(RzShm *shm) {
	int ret = 0;
	if (shm->buf && !UnmapViewOfFile(shm->buf)) {
		ret = -1;
	}
	if (shm->h && !CloseHandle(shm->h)) {
		ret = -1;
	}
	shm->buf = NULL;
	shm->h = NULL;
	return ret;
}

static bool shm_unlink_internal(const char *name) {
	return true;
}
#endif
