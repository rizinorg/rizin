// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include "shm_private.h"

#if !__WINDOWS__ && !HAVE_SHM_OPEN && !HAVE_HEADER_LINUX_ASHMEM_H && !HAVE_HEADER_SYS_SHM_H
static bool shm_open_internal(RzShm *shm, const char *name, bool rw, size_t size) {
	return false;
}

static int shm_close_internal(RzShm *shm) {
	return 0;
}

static bool shm_unlink_internal(const char *name) {
	return true;
}
#endif
