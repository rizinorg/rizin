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
	ut64 offset;
} BufIOCachePriv;

static int skyline_item_cmp_end(ut64 addr, const void *p) {
	const RzSkylineItem *part = p;
	if (!rz_itv_size(part->itv)) {
		return addr < part->itv.addr ? -1 : 1;
	}
	ut64 last = part->itv.addr + (part->itv.size - 1);
	return RZ_NUM_CMP(addr, last);
}

static bool buf_io_cache_range_writable(RzIOBind *iob, ut64 addr, ut64 len) {
	if (len - 1 > UT64_MAX - addr) {
		return false;
	}
	RzIO *io = iob->io;
	if (!io) {
		return false;
	}
	if (io->va) {
		RzVector /*<RzSkylineItem>*/ *skyline = &io->map_skyline.v;
		size_t n = rz_vector_len(skyline);
		if (!n) {
			return false;
		}
		size_t i;
		rz_vector_lower_bound(skyline, addr, i, skyline_item_cmp_end);
		ut64 cur = addr;
		ut64 req_last = addr + (len - 1);
		while (i < n) {
			const RzSkylineItem *part = rz_vector_index_ptr(skyline, i);
			if (!part->itv.size) {
				i++;
				continue;
			}
			ut64 part_last = part->itv.addr + (part->itv.size - 1);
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

static void buf_io_cache_overlay_read(RzBuffer *overlay, ut64 addr, ut8 *buf, ut64 len) {
	if (!len) {
		return;
	}
	ut64 last = (len - 1 > UT64_MAX - addr) ? UT64_MAX : addr + (len - 1);
	if (!rz_buf_sparse_populated_in(overlay, addr, last)) {
		return;
	}
	size_t count = 0;
	const RzBufferSparseChunk *chunks = rz_buf_sparse_get_chunks(overlay, &count);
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
	if (!u->io || !u->read_at) {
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
	priv->iob = u;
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
	if (whence == RZ_BUF_END) {
		ut64 size = rz_buf_size(priv->overlay);
		if (addr < 0) {
			ut64 neg = (ut64)(-(addr + 1)) + 1;
			if (neg > size) {
				return -1;
			}
			ut64 target = size - neg;
			if (target > (ut64)ST64_MAX) {
				return -1;
			}
			priv->offset = target;
			return (st64)target;
		}
		if ((ut64)addr > (ut64)ST64_MAX || size > (ut64)ST64_MAX - (ut64)addr) {
			return -1;
		}
		priv->offset = size + (ut64)addr;
		return (st64)priv->offset;
	}
	st64 val = rz_seek_offset(priv->offset, 0, addr, whence);
	if (val < 0) {
		return -1;
	}
	priv->offset = (ut64)val;
	return val;
}

static ut64 buf_io_cache_size(RzBuffer *b) {
	BufIOCachePriv *priv = b->priv;
	return rz_buf_size(priv->overlay);
}

static st64 buf_io_cache_read(RzBuffer *b, ut8 *buf, ut64 len) {
	BufIOCachePriv *priv = b->priv;
	if (!len) {
		return 0;
	}
	len = RZ_MIN(INT_MAX, len);
	ut64 addr = priv->offset;
	if (!priv->iob->read_at(priv->iob->io, addr, buf, len)) {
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
	if (!buf_io_cache_range_writable(priv->iob, priv->offset, len)) {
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
	.get_size = buf_io_cache_size,
	.seek = buf_io_cache_seek,
};
