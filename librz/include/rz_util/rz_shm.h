// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_SHM_H
#define RZ_SHM_H
#include <rz_types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rz_shm_t RzShm;

RZ_API RZ_OWN RzShm *rz_shm_new(RZ_NONNULL RZ_BORROW const char *name, bool rw, size_t size);
RZ_API void rz_shm_free(RZ_NULLABLE RZ_OWN RzShm *shm);
RZ_API int rz_shm_close(RZ_NONNULL RZ_BORROW RzShm *shm);
RZ_API size_t rz_shm_get_size(RZ_NONNULL RZ_BORROW const RzShm *shm);
RZ_API int rz_shm_read(RZ_NONNULL RZ_BORROW RzShm *shm, ut64 offset, RZ_NONNULL RZ_BORROW ut8 *buf, size_t count);
RZ_API int rz_shm_write(RZ_NONNULL RZ_BORROW RzShm *shm, ut64 offset, RZ_NONNULL RZ_BORROW const ut8 *buf, size_t count);
RZ_API bool rz_shm_unlink(RZ_NONNULL RZ_BORROW const char *name);

#ifdef __cplusplus
}
#endif
#endif // RZ_SHM_H
