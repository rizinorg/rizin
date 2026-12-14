// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>

struct buf_file_user {
	const char *file;
	int perm;
	int mode;
};

struct buf_file_priv {
	int fd;
	ut8 tmp[8];
};

static inline struct buf_file_priv *get_priv_file(RzBuffer *b) {
	struct buf_file_priv *priv = (struct buf_file_priv *)b->priv;
	rz_warn_if_fail(priv);
	return priv;
}

static bool buf_file_init(RzBuffer *b, const void *user) {
	const struct buf_file_user *u = (const struct buf_file_user *)user;
	struct buf_file_priv *priv = RZ_NEW0(struct buf_file_priv);
	if (!priv) {
		return false;
	}
	int fd = rz_sys_open(u->file, u->perm, u->mode);
	if (fd == -1) {
		free(priv);
		return false;
	}
	priv->fd = fd;
	b->priv = priv;
	b->fd = priv->fd;
	return true;
}

static bool buf_file_fini(RzBuffer *b) {
	struct buf_file_priv *priv = get_priv_file(b);
	close(priv->fd);
	RZ_FREE(b->priv);
	return true;
}

static ut64 buf_file_get_size(RzBuffer *b) {
	struct buf_file_priv *priv = get_priv_file(b);
	off_t pos = lseek(priv->fd, 0, SEEK_CUR);
	off_t res = lseek(priv->fd, 0, SEEK_END);
	if (pos >= 0) {
		lseek(priv->fd, pos, SEEK_SET);
	}
	return res < 0 ? 0 : (ut64)res;
}

static st64 buf_file_read(RZ_BORROW RzBuffer *b, RZ_OUT ut8 *buf, ut64 len) {
	struct buf_file_priv *priv = get_priv_file(b);
	ssize_t result = read(priv->fd, buf, len);
	return result;
}

static st64 buf_file_write(RzBuffer *b, const ut8 *buf, ut64 len) {
	struct buf_file_priv *priv = get_priv_file(b);
	return write(priv->fd, buf, len);
}

static bool buf_file_seek(RzBuffer *b, ut64 addr, int whence, RZ_OUT RZ_NULLABLE ut64 *new_offset) {
	struct buf_file_priv *priv = get_priv_file(b);
	int sys_whence;
	switch (whence) {
	case RZ_BUF_CUR:
		sys_whence = SEEK_CUR;
		break;
	case RZ_BUF_SET:
		sys_whence = SEEK_SET;
		break;
	case RZ_BUF_END:
		sys_whence = SEEK_END;
		break;
	default:
		rz_warn_if_reached();
		return false;
	}
	off_t off = (whence == RZ_BUF_SET) ? (off_t)addr : (off_t)(st64)addr;
	if (whence == RZ_BUF_SET ? (off < 0 || (ut64)off != addr) : ((st64)off != (st64)addr)) {
		return false;
	}
	off_t res = lseek(priv->fd, off, sys_whence);
	if (res < 0) {
		return false;
	}
	if (new_offset) {
		*new_offset = (ut64)res;
	}
	return true;
}

static bool buf_file_resize(RzBuffer *b, ut64 newsize) {
	struct buf_file_priv *priv = get_priv_file(b);
	return rz_sys_truncate_fd(priv->fd, newsize) >= 0;
}

static const RzBufferMethods buffer_file_methods = {
	.init = buf_file_init,
	.fini = buf_file_fini,
	.read = buf_file_read,
	.write = buf_file_write,
	.get_size = buf_file_get_size,
	.resize = buf_file_resize,
	.seek = buf_file_seek,
};
