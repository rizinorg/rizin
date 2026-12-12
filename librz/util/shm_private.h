// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SHM_PRIVATE_H
#define RZ_SHM_PRIVATE_H

#include <rz_util.h>
struct rz_shm_t {
#if __WINDOWS__
	void *h;
#else
	int fd;
	int id;
#endif
	ut8 *buf;
	size_t size;
	bool rw;
};
#endif // RZ_SHM_PRIVATE_H
