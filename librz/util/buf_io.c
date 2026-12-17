// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_io.h>

typedef RzIOBind *BufIOUser;

typedef struct buf_io_priv {
	RzIOBind *iob;
	ut64 offset;
} BufIOPriv;

static bool buf_io_init(RzBuffer *b, const void *user) {
	BufIOUser u = (void *)user;
	rz_return_val_if_fail(u, false);
	BufIOPriv *priv = RZ_NEW(BufIOPriv);
	if (!priv) {
		return false;
	}
	priv->iob = u;
	priv->offset = 0;
	b->priv = priv;
	return true;
}

static bool buf_io_fini(RzBuffer *b) {
	free(b->priv);
	return true;
}

static st64 buf_io_seek_offset(ut64 *offset, st64 addr, int whence) {
	st64 val = rz_seek_offset(*offset, 0, addr, whence);
	if (val < 0) {
		return -1;
	}
	*offset = (ut64)val;
	return val;
}

static st64 buf_io_seek(RzBuffer *b, st64 addr, int whence) {
	BufIOPriv *priv = b->priv;
	return buf_io_seek_offset(&priv->offset, addr, whence);
}

static st64 buf_io_read(RzBuffer *b, ut8 *buf, ut64 len) {
	BufIOPriv *priv = b->priv;
	len = RZ_MIN(INT_MAX, len); // remove if read_at takes ut64 at some point
	bool success = priv->iob->read_at(priv->iob->io, priv->offset, buf, len);
	if (success) {
		rz_seek_offset(priv->offset, 0, len, RZ_BUF_CUR);
	}
	return success ? len : -1;
}

static st64 buf_io_write(RzBuffer *b, const ut8 *buf, ut64 len) {
	BufIOPriv *priv = b->priv;
	len = RZ_MIN(INT_MAX, len); // remove if write_at takes ut64 at some point
	bool r = priv->iob->write_at(priv->iob->io, priv->offset, buf, len);
	return r ? len : -1;
}

static const RzBufferMethods buffer_io_methods = {
	.init = buf_io_init,
	.fini = buf_io_fini,
	.read = buf_io_read,
	.write = buf_io_write,
	.seek = buf_io_seek,
};

typedef struct buf_io_cache_priv {
	RzIOBind iob;
	RzBuffer *overlay;
	ut64 offset;
} BufIOCachePriv;

static void buf_io_cache_overlay_read(RzBuffer *overlay, ut64 addr, ut8 *buf, ut64 len) {
	size_t count = 0;
	const RzBufferSparseChunk *chunks = rz_buf_sparse_get_chunks(overlay, &count);
	if (!chunks || !count) {
		return;
	}
	ut64 last = (len - 1 > UT64_MAX - addr) ? UT64_MAX : addr + (len - 1);
	if (chunks[0].from > last || chunks[count - 1].to < addr) {
		return;
	}
	size_t lo = 0;
	size_t hi = count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (chunks[mid].to < addr) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	for (size_t i = lo; i < count && chunks[i].from <= last; i++) {
		ut64 c_from = RZ_MAX(addr, chunks[i].from);
		ut64 c_to = RZ_MIN(last, chunks[i].to);
		ut64 c_len = c_to - c_from + 1;
		memcpy(buf + (c_from - addr), chunks[i].data + (c_from - chunks[i].from), c_len);
	}
}

static bool buf_io_cache_init(RzBuffer *b, const void *user) {
	BufIOUser u = (void *)user;
	rz_return_val_if_fail(u, false);
	if (!u->io || !u->read_at || !u->has_range_perm) {
		return false;
	}
	BufIOCachePriv *priv = RZ_NEW0(BufIOCachePriv);
	if (!priv) {
		return false;
	}
	RzBuffer *overlay = rz_buf_new_sparse(0);
	if (!overlay) {
		free(priv);
		return false;
	}
	priv->iob = *u;
	priv->overlay = overlay;
	priv->offset = 0;
	b->priv = priv;
	return true;
}

static bool buf_io_cache_fini(RzBuffer *b) {
	BufIOCachePriv *priv = b->priv;
	if (priv) {
		rz_buf_free(priv->overlay);
		free(priv);
	}
	return true;
}

static st64 buf_io_cache_seek(RzBuffer *b, st64 addr, int whence) {
	BufIOCachePriv *priv = b->priv;
	return buf_io_seek_offset(&priv->offset, addr, whence);
}

static st64 buf_io_cache_read(RzBuffer *b, ut8 *buf, ut64 len) {
	BufIOCachePriv *priv = b->priv;
	if (!len) {
		return 0;
	}
	len = RZ_MIN(INT_MAX, len);
	ut64 addr = priv->offset;
	if (!priv->iob.read_at(priv->iob.io, addr, buf, len)) {
		if (priv->iob.nread_at) {
			int n = priv->iob.nread_at(priv->iob.io, addr, buf, len);
			if (n > 0) {
				buf_io_cache_overlay_read(priv->overlay, addr, buf, (ut64)n);
				priv->offset = ((ut64)n > (ut64)ST64_MAX - addr) ? (ut64)ST64_MAX : addr + (ut64)n;
				return n;
			}
		}
		return -1;
	}
	buf_io_cache_overlay_read(priv->overlay, addr, buf, len);
	priv->offset = (len > (ut64)ST64_MAX - addr) ? (ut64)ST64_MAX : addr + len;
	return (st64)len;
}

static st64 buf_io_cache_write(RzBuffer *b, const ut8 *buf, ut64 len) {
	BufIOCachePriv *priv = b->priv;
	if (!len) {
		return 0;
	}
	if (len > (ut64)ST64_MAX || priv->offset > (ut64)ST64_MAX || len - 1 > (ut64)ST64_MAX - priv->offset) {
		return -1;
	}
	if (!priv->iob.has_range_perm(priv->iob.io, priv->offset, len, 0)) {
		return -1;
	}
	st64 written = rz_buf_write_at(priv->overlay, priv->offset, buf, len);
	if (written < 0) {
		return -1;
	}
	priv->offset = ((ut64)written > (ut64)ST64_MAX - priv->offset) ? (ut64)ST64_MAX : priv->offset + (ut64)written;
	return written;
}

static const RzBufferMethods buffer_io_cache_methods = {
	.init = buf_io_cache_init,
	.fini = buf_io_cache_fini,
	.read = buf_io_cache_read,
	.write = buf_io_cache_write,
	.seek = buf_io_cache_seek,
};

struct rz_buf_io_cache_snapshot_t {
	ut64 offset;
	RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *regions;
};

struct rz_buf_io_cache_prepared_t {
	ut64 offset;
	RzBuffer *overlay;
};

/**
 * \brief Free a dirty memory region returned by rz_buf_io_cache_get_dirty_regions().
 */
RZ_API void rz_buf_io_cache_dirty_region_free(RZ_NULLABLE RzBufIOCacheDirtyRegion *region) {
	if (!region) {
		return;
	}
	free(region->data);
	free(region);
}

static inline BufIOCachePriv *buf_io_cache_priv(RzBuffer *b) {
	return b->type == RZ_BUFFER_IO_CACHE ? b->priv : NULL;
}

/**
 * \brief Export all dirty memory extents written to an RZ_BUFFER_IO_CACHE buffer.
 *
 * Contiguous sparse overlay chunks are coalesced into single extents sorted by
 * ascending start address. Returns an empty vector when no writes have occurred,
 * or NULL if \p b is not an RZ_BUFFER_IO_CACHE buffer or allocation fails.
 */
RZ_API RZ_OWN RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *rz_buf_io_cache_get_dirty_regions(RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(b, NULL);
	BufIOCachePriv *priv = buf_io_cache_priv(b);
	if (!priv) {
		return NULL;
	}
	RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *res = rz_pvector_new((RzPVectorFree)rz_buf_io_cache_dirty_region_free);
	if (!res) {
		return NULL;
	}
	size_t count = 0;
	const RzBufferSparseChunk *chunks = rz_buf_sparse_get_chunks(priv->overlay, &count);
	for (size_t i = 0; i < count;) {
		ut64 run_start = chunks[i].from;
		ut64 run_end = chunks[i].to;
		size_t j = i + 1;
		while (j < count && run_end < UT64_MAX && run_end + 1 == chunks[j].from) {
			run_end = chunks[j].to;
			j++;
		}
		if (run_end - run_start == UT64_MAX) {
			rz_pvector_free(res);
			return NULL;
		}
		ut64 total_size = run_end - run_start + 1;
		if (total_size > SIZE_MAX) {
			rz_pvector_free(res);
			return NULL;
		}
		RzBufIOCacheDirtyRegion *region = RZ_NEW0(RzBufIOCacheDirtyRegion);
		ut8 *data = region ? malloc((size_t)total_size) : NULL;
		if (!data) {
			free(region);
			rz_pvector_free(res);
			return NULL;
		}
		region->addr = run_start;
		region->size = total_size;
		region->data = data;
		for (size_t k = i; k < j; k++) {
			ut64 chunk_len = chunks[k].to - chunks[k].from + 1;
			memcpy(region->data + (chunks[k].from - run_start), chunks[k].data, chunk_len);
		}
		if (!rz_pvector_push(res, region)) {
			rz_buf_io_cache_dirty_region_free(region);
			rz_pvector_free(res);
			return NULL;
		}
		i = j;
	}
	return res;
}

/**
 * \brief Capture a point-in-time snapshot of an RZ_BUFFER_IO_CACHE write overlay and cursor.
 *
 * The snapshot can be restored repeatedly via rz_buf_io_cache_snapshot_restore() to
 * roll back subsequent writes without altering the underlying RzIO.
 */
RZ_API RZ_OWN RzBufIOCacheSnapshot *rz_buf_io_cache_snapshot_new(RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(b, NULL);
	BufIOCachePriv *priv = buf_io_cache_priv(b);
	if (!priv) {
		return NULL;
	}
	RzBufIOCacheSnapshot *snap = RZ_NEW0(RzBufIOCacheSnapshot);
	RzPVector /*<RzBufIOCacheDirtyRegion *>*/ *regions = snap ? rz_buf_io_cache_get_dirty_regions(b) : NULL;
	if (!regions) {
		free(snap);
		return NULL;
	}
	snap->offset = priv->offset;
	snap->regions = regions;
	return snap;
}

/**
 * \brief Build the replacement overlay for \p snap without mutating \p b.
 *
 * Pair with rz_buf_io_cache_snapshot_commit() for infallible commit or
 * rz_buf_io_cache_prepared_free() to discard on abort.
 */
RZ_API RZ_OWN RzBufIOCachePrepared *rz_buf_io_cache_snapshot_prepare(RZ_NONNULL RzBuffer *b, RZ_NONNULL const RzBufIOCacheSnapshot *snap) {
	rz_return_val_if_fail(b && snap, NULL);
	if (!buf_io_cache_priv(b)) {
		return NULL;
	}
	RzBufIOCachePrepared *prepared = RZ_NEW0(RzBufIOCachePrepared);
	RzBuffer *new_overlay = prepared ? rz_buf_new_sparse(0) : NULL;
	if (!new_overlay) {
		free(prepared);
		return NULL;
	}
	void **it;
	rz_pvector_foreach (snap->regions, it) {
		const RzBufIOCacheDirtyRegion *region = *it;
		if (region->addr > (ut64)ST64_MAX ||
			rz_buf_seek(new_overlay, (st64)region->addr, RZ_BUF_SET) < 0 ||
			rz_buf_write(new_overlay, region->data, region->size) != (st64)region->size) {
			rz_buf_free(new_overlay);
			free(prepared);
			return NULL;
		}
	}
	prepared->offset = snap->offset;
	prepared->overlay = new_overlay;
	return prepared;
}

/**
 * \brief Commit a prepared snapshot state into \p b (infallible, consumes \p prepared).
 */
RZ_API void rz_buf_io_cache_snapshot_commit(RZ_NONNULL RzBuffer *b, RZ_OWN RZ_NONNULL RzBufIOCachePrepared *prepared) {
	rz_return_if_fail(b && prepared);
	BufIOCachePriv *priv = buf_io_cache_priv(b);
	if (!priv) {
		rz_buf_io_cache_prepared_free(prepared);
		return;
	}
	rz_buf_free(priv->overlay);
	priv->overlay = prepared->overlay;
	priv->offset = prepared->offset;
	RZ_FREE(b->whole_buf);
	free(prepared);
}

/**
 * \brief Discard an uncommitted prepared snapshot state.
 */
RZ_API void rz_buf_io_cache_prepared_free(RZ_NULLABLE RzBufIOCachePrepared *prepared) {
	if (!prepared) {
		return;
	}
	rz_buf_free(prepared->overlay);
	free(prepared);
}

/**
 * \brief Restore an RZ_BUFFER_IO_CACHE buffer to a previously captured snapshot.
 *
 * Rebuilds the overlay before replacing the active buffer state so failures leave
 * \p b unmodified.
 */
RZ_API bool rz_buf_io_cache_snapshot_restore(RZ_NONNULL RzBuffer *b, RZ_NONNULL const RzBufIOCacheSnapshot *snap) {
	rz_return_val_if_fail(b && snap, false);
	RzBufIOCachePrepared *prepared = rz_buf_io_cache_snapshot_prepare(b, snap);
	if (!prepared) {
		return false;
	}
	rz_buf_io_cache_snapshot_commit(b, prepared);
	return true;
}

/**
 * \brief Free an RzBufIOCacheSnapshot created by rz_buf_io_cache_snapshot_new().
 */
RZ_API void rz_buf_io_cache_snapshot_free(RZ_NULLABLE RzBufIOCacheSnapshot *snap) {
	if (!snap) {
		return;
	}
	rz_pvector_free(snap->regions);
	free(snap);
}

/**
 * \brief Discard all dirty writes in an RZ_BUFFER_IO_CACHE overlay and reset its cursor to 0.
 */
RZ_API bool rz_buf_io_cache_reset(RZ_NONNULL RzBuffer *b) {
	rz_return_val_if_fail(b, false);
	BufIOCachePriv *priv = buf_io_cache_priv(b);
	if (!priv) {
		return false;
	}
	RzBuffer *new_overlay = rz_buf_new_sparse(0);
	if (!new_overlay) {
		return false;
	}
	rz_buf_free(priv->overlay);
	priv->overlay = new_overlay;
	priv->offset = 0;
	RZ_FREE(b->whole_buf);
	return true;
}
