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

static st64 buf_io_seek(RzBuffer *b, st64 addr, int whence) {
	BufIOPriv *priv = b->priv;
	st64 val = rz_seek_offset(priv->offset, 0, addr, whence);
	if (val == -1) {
		return -1;
	}
	priv->offset = val;
	// can't express the seek right if the highest bit is set,
	// but at least tell the caller there was no error:
	return RZ_MIN(priv->offset, ST64_MAX);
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
	RzIOBind *iob;
	RzBuffer *overlay;
} BufIOCachePriv;

static bool buf_io_cache_range_writable(RzIOBind *iob, ut64 addr, ut64 len) {
	if (!len) {
		return true;
	}
	if (len - 1 > UT64_MAX - addr) {
		return false;
	}
	RzIO *io = iob->io;
	if (!io) {
		return false;
	}
	if (io->va) {
		RzVector *skyline = &io->map_skyline.v;
		size_t n = rz_vector_len(skyline);
		if (!n) {
			return false;
		}
		size_t i;
#define CMP(a, part) ((a) < rz_itv_end(((const RzSkylineItem *)(part))->itv) - 1 ? -1 : (a) > rz_itv_end(((const RzSkylineItem *)(part))->itv) - 1 ? 1 \
																		   : 0)
		rz_vector_lower_bound(skyline, addr, i, CMP);
#undef CMP
		ut64 cur = addr;
		ut64 req_last = addr + (len - 1);
		while (i < n) {
			const RzSkylineItem *part = rz_vector_index_ptr(skyline, i);
			if (!part->itv.size) {
				i++;
				continue;
			}
			ut64 part_last = rz_itv_end(part->itv) - 1;
			if (part_last < cur) {
				i++;
				continue;
			}
			if (cur < part->itv.addr) {
				// Gap between maps -> unmapped bytes
				return false;
			}
			RzIOMap *map = part->user;
			if (!map || (map->perm & RZ_PERM_W) != RZ_PERM_W) {
				return false;
			}
			if (req_last <= part_last) {
				return true;
			}
			cur = part_last + 1;
			i++;
		}
		return false;
	}
	if (!io->desc || (io->desc->perm & RZ_PERM_W) != RZ_PERM_W) {
		return false;
	}
	ut64 desc_sz = iob->desc_size ? iob->desc_size(io->desc) : 0;
	if (addr >= desc_sz || len > desc_sz - addr) {
		return false;
	}
	return true;
}

static bool buf_io_cache_init(RzBuffer *b, const void *user) {
	BufIOUser u = (void *)user;
	rz_return_val_if_fail(u && u->io && u->read_at, false);
	BufIOCachePriv *priv = RZ_NEW0(BufIOCachePriv);
	if (!priv) {
		return false;
	}
	RzBuffer *io_buf = rz_buf_new_with_io(u);
	if (!io_buf) {
		free(priv);
		return false;
	}
	RzBuffer *overlay = rz_buf_new_sparse_overlay(io_buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	rz_buf_free(io_buf);
	if (!overlay) {
		free(priv);
		return false;
	}
	priv->iob = u;
	priv->overlay = overlay;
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
	return rz_buf_seek(priv->overlay, addr, whence);
}

static ut64 buf_io_cache_size(RzBuffer *b) {
	BufIOCachePriv *priv = b->priv;
	return rz_buf_size(priv->overlay);
}

static st64 buf_io_cache_read(RzBuffer *b, ut8 *buf, ut64 len) {
	BufIOCachePriv *priv = b->priv;
	return rz_buf_read(priv->overlay, buf, len);
}

static st64 buf_io_cache_write(RzBuffer *b, const ut8 *buf, ut64 len) {
	BufIOCachePriv *priv = b->priv;
	if (!len) {
		return 0;
	}
	if (len > ST64_MAX) {
		return -1;
	}
	st64 off = rz_buf_seek(priv->overlay, 0, RZ_BUF_CUR);
	if (off < 0) {
		return -1;
	}
	if (!buf_io_cache_range_writable(priv->iob, (ut64)off, len)) {
		return -1;
	}
	return rz_buf_write(priv->overlay, buf, len);
}

static const RzBufferMethods buffer_io_cache_methods = {
	.init = buf_io_cache_init,
	.fini = buf_io_cache_fini,
	.read = buf_io_cache_read,
	.write = buf_io_cache_write,
	.get_size = buf_io_cache_size,
	.seek = buf_io_cache_seek,
};
