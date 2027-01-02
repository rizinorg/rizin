// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#if HAVE_ZLIB
#include <zlib.h>
#else
#define MAX_WBITS 15
#endif

#if HAVE_LZMA
#include <lzma.h>
#endif

// set a maximum output buffer of 256MiB (<= INT_MAX)
#define MAXOUT (256ULL * 1024 * 1024)

/**
 * \brief inflate zlib compressed or gzipped, automatically accepts either the zlib or gzip format, and use MAX_WBITS as the window size logarithm.
 * \see rz_inflatew()
 */
RZ_API ut8 *rz_inflate(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen) {
	rz_return_val_if_fail(src, NULL);
	rz_return_val_if_fail(srcLen > 0, NULL);
	return rz_inflatew(src, srcLen, srcConsumed, dstLen, MAX_WBITS + 32);
}

/**
 * \brief inflate zlib compressed or gzipped. The input must be a raw stream with no header or trailer.
 * \see rz_inflatew()
 */
RZ_API ut8 *rz_inflate_ignore_header(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen) {
	rz_return_val_if_fail(src, NULL);
	rz_return_val_if_fail(srcLen > 0, NULL);
	return rz_inflatew(src, srcLen, srcConsumed, dstLen, -MAX_WBITS);
}

#if HAVE_ZLIB
static const char *gzerr(int n) {
	const char *errors[] = {
		"",
		"file error", /* Z_ERRNO         (-1) */
		"stream error", /* Z_STREAM_ERROR  (-2) */
		"data error", /* Z_DATA_ERROR    (-3) */
		"insufficient memory", /* Z_MEM_ERROR     (-4) */
		"buffer error", /* Z_BUF_ERROR     (-5) */
		"incompatible version", /* Z_VERSION_ERROR (-6) */
	};
	if (n < 1 || n > 6) {
		return "unknown";
	}
	return errors[n];
}

/**
 * \brief inflate zlib compressed or gzipped.
 * \param src source compressed bytes
 * \param srcLen source bytes length
 * \param srcConsumed consumed source bytes length
 * \param dstLen uncompressed bytes length
 * \param wbits the size of the history buffer (or "window size"), and what header and trailer format is expected.
 * \return ptr to uncompressed
 */
RZ_API ut8 *rz_inflatew(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen, int wbits) {
	rz_return_val_if_fail(src, NULL);
	rz_return_val_if_fail(srcLen > 0, NULL);

	int err = 0;
	size_t out_size = 0;
	ut8 *dst = NULL;
	ut8 *tmp_ptr;
	z_stream stream;

	memset(&stream, 0, sizeof(z_stream));
	stream.avail_in = (uInt)srcLen;
	stream.next_in = (Bytef *)src;

	stream.zalloc = Z_NULL;
	stream.zfree = Z_NULL;
	stream.opaque = Z_NULL;

	if (inflateInit2(&stream, wbits) != Z_OK) {
		return NULL;
	}

	do {
		if (stream.avail_out == 0) {
			if (out_size >= MAXOUT) {
				RZ_LOG_ERROR("inflate: output size is bigger than maximum allowed\n");
				goto err_exit;
			}
			size_t new_size;
			if (out_size == 0) {
				size_t initial = (size_t)srcLen;
				new_size = initial > MAXOUT / 2 ? MAXOUT : initial * 2;
			} else {
				new_size = out_size > MAXOUT / 2 ? MAXOUT : out_size * 2;
			}
			tmp_ptr = realloc(dst, new_size);
			if (!tmp_ptr) {
				RZ_LOG_ERROR("inflate: not enough memory\n");
				goto err_exit;
			}
			dst = tmp_ptr;
			out_size = new_size;
			stream.next_out = dst + stream.total_out;
			stream.avail_out = (uInt)(out_size - stream.total_out);
		}
		err = inflate(&stream, Z_NO_FLUSH);
		if (err != Z_OK && err != Z_STREAM_END) {
			if (err < 0) {
				RZ_LOG_ERROR("inflate error: %d %s\n", err, gzerr(-err));
			} else {
				RZ_LOG_ERROR("inflate error: %d\n", err);
			}
			goto err_exit;
		}
	} while (err != Z_STREAM_END);

	if (dstLen) {
		*dstLen = (int)stream.total_out;
	}
	if (srcConsumed) {
		*srcConsumed = (int)((const ut8 *)stream.next_in - (const ut8 *)src);
	}

	inflateEnd(&stream);
	return dst;

err_exit:
	inflateEnd(&stream);
	free(dst);
	return NULL;
}

/**
 * \brief compress/deflate data to zlib or gzip
 * \param src source uncompressed bytes
 * \param srcLen source bytes length
 * \param srcConsumed consumed source bytes length
 * \param dstLen compressed bytes length
 * \param wbits the size of the history buffer (or "window size"), and what header and trailer format is expected.
 * \return ptr to compressed
 */
RZ_API ut8 *rz_deflatew(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen, int wbits) {
	rz_return_val_if_fail(src, NULL);
	rz_return_val_if_fail(srcLen > 0, NULL);

	int err = 0;
	size_t out_size = 0;
	ut8 *dst = NULL;
	ut8 *tmp_ptr;
	z_stream stream;

	memset(&stream, 0, sizeof(z_stream));

	stream.avail_in = (uInt)srcLen;
	stream.next_in = (Bytef *)src;
	stream.zalloc = Z_NULL;
	stream.zfree = Z_NULL;
	stream.opaque = Z_NULL;

	if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
		return NULL;
	}

	do {
		if (stream.avail_out == 0) {
			if (out_size >= MAXOUT) {
				goto err_exit;
			}
			size_t new_size;
			if (out_size == 0) {
				size_t initial = (size_t)srcLen;
				new_size = initial > MAXOUT ? MAXOUT : initial;
			} else {
				new_size = out_size > MAXOUT / 2 ? MAXOUT : out_size * 2;
			}
			tmp_ptr = realloc(dst, new_size);
			if (!tmp_ptr) {
				goto err_exit;
			}
			dst = tmp_ptr;
			out_size = new_size;
			stream.next_out = dst + stream.total_out;
			stream.avail_out = (uInt)(out_size - stream.total_out);
		}
		err = deflate(&stream, Z_FINISH);
		if (err != Z_OK && err != Z_STREAM_END) {
			if (err < 0) {
				RZ_LOG_ERROR("deflate error: %d %s\n", err, gzerr(-err));
			} else {
				RZ_LOG_ERROR("deflate error: %d\n", err);
			}
			goto err_exit;
		}
	} while (err != Z_STREAM_END);

	if (dstLen) {
		*dstLen = (int)stream.total_out;
	}
	if (srcConsumed) {
		*srcConsumed = (int)((const ut8 *)stream.next_in - (const ut8 *)src);
	}

	deflateEnd(&stream);
	return dst;

err_exit:
	deflateEnd(&stream);
	free(dst);
	return NULL;
}

/**
 * \brief deflate data contained in a RzBuffer using zlib
 * \param src source buffer
 * \param dst destination buffer
 * \param block_size block sizes to use while deflating data
 * \param src_consumed consumed source buffer length
 * \param wbits the size of the history buffer (or "window size"), and what header and trailer format is expected.
 * \return true if successful; false otherwise
 */
RZ_API bool rz_deflatew_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, int wbits) {
	rz_return_val_if_fail(src && dst, false);
	rz_return_val_if_fail(block_size > 0, false);

	int err = 0, flush = Z_NO_FLUSH;
	bool ret = true;
	ut64 dst_cursor = 0, src_cursor = 0;
	st64 src_readlen = 0;
	z_stream stream;

	memset(&stream, 0, sizeof(z_stream));

	stream.zalloc = Z_NULL;
	stream.zfree = Z_NULL;
	stream.opaque = Z_NULL;

	if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
		return false;
	}

	ut8 *src_tmpbuf = malloc(block_size), *dst_tmpbuf = malloc(block_size);

	dst_cursor = rz_buf_tell(dst);
	while ((src_readlen = rz_buf_read_at(src, src_cursor, src_tmpbuf, block_size)) > 0) {
		src_cursor += src_readlen;
		stream.avail_in = src_readlen;
		stream.next_in = (Bytef *)src_tmpbuf;
		stream.next_out = dst_tmpbuf;
		stream.avail_out = block_size;
		stream.total_out = 0;

		if (src_readlen < block_size) {
			flush = Z_FINISH;
		}
		err = deflate(&stream, flush);
		if (err < 0) {
			RZ_LOG_ERROR("deflate error: %d %s\n", err, gzerr(-err));
			ret = false;
			goto return_goto;
		}

		dst_cursor += rz_buf_write(dst, dst_tmpbuf, stream.total_out);
	}

	if (src_consumed) {
		*src_consumed = src_cursor;
	}
	ret = rz_buf_resize(dst, dst_cursor);

return_goto:
	deflateEnd(&stream);
	free(src_tmpbuf);
	free(dst_tmpbuf);

	return ret;
}

/**
 * \brief inflate data contained in a RzBuffer using zlib
 * \param src source buffer
 * \param dst destination buffer
 * \param block_size block sizes to use while inflating data
 * \param src_consumed consumed source buffer length
 * \param wbits the size of the history buffer (or "window size"), and what header and trailer format is expected.
 * \return true if successful; false otherwise
 */
RZ_API bool rz_inflatew_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, int wbits) {
	rz_return_val_if_fail(src && dst, false);
	rz_return_val_if_fail(block_size > 0, false);

	int err = 0, flush = Z_NO_FLUSH;
	bool ret = true;
	ut64 src_cursor = 0;
	st64 src_readlen = 0;
	z_stream stream;

	memset(&stream, 0, sizeof(z_stream));

	stream.zalloc = Z_NULL;
	stream.zfree = Z_NULL;
	stream.opaque = Z_NULL;

	if (inflateInit2(&stream, wbits) != Z_OK) {
		return false;
	}

	int comp_factor = 1032; // maximum compression ratio
	ut8 *src_tmpbuf = malloc(block_size), *dst_tmpbuf = malloc(comp_factor * block_size);

	while ((src_readlen = rz_buf_read_at(src, src_cursor, src_tmpbuf, block_size)) > 0) {
		src_cursor += src_readlen;
		stream.avail_in = src_readlen;
		stream.next_in = (Bytef *)src_tmpbuf;
		stream.next_out = dst_tmpbuf;
		stream.avail_out = comp_factor * block_size;
		stream.total_out = 0;

		if (src_readlen < block_size) {
			flush = Z_FINISH;
		}
		err = inflate(&stream, flush);
		if (err != Z_OK && err != Z_STREAM_END) {
			if (err < 0) {
				RZ_LOG_ERROR("inflate error: %d %s\n", err, gzerr(-err));
			} else {
				RZ_LOG_ERROR("inflate error: %d\n", err);
			}
			ret = false;
			goto return_goto;
		}

		rz_buf_write(dst, dst_tmpbuf, stream.total_out);
	}

	if (src_consumed) {
		*src_consumed = src_cursor;
	}

return_goto:
	inflateEnd(&stream);
	free(src_tmpbuf);
	free(dst_tmpbuf);

	return ret;
}

#else
RZ_API ut8 *rz_inflatew(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen, int wbits) {
	return NULL;
}

RZ_API ut8 *rz_deflatew(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen, int wbits) {
	return NULL;
}

RZ_API bool rz_deflatew_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, int wbits) {
	return false;
}

RZ_API bool rz_inflatew_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, int wbits) {
	return false;
}
#endif

/**
 * \brief deflate uncompressed data to zlib or gzipped, use MAX_WBITS as the window size logarithm.
 * \see rz_deflatew()
 */
RZ_API ut8 *rz_deflate(RZ_NONNULL const ut8 *src, int srcLen, int *srcConsumed, int *dstLen) {
	rz_return_val_if_fail(src, NULL);
	rz_return_val_if_fail(srcLen > 0, NULL);
	return rz_deflatew(src, srcLen, srcConsumed, dstLen, MAX_WBITS + 16);
}

/**
 * \brief deflate uncompressed data in RzBbuffer to zlib or gzipped, use MAX_WBITS as the window size logarithm.
 * \see rz_deflatew_buf()
 */
RZ_API bool rz_deflate_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed) {
	rz_return_val_if_fail(src && dst, false);
	rz_return_val_if_fail(block_size > 0, false);
	return rz_deflatew_buf(src, dst, block_size, src_consumed, MAX_WBITS + 16);
}

/**
 * \brief inflate compressed data in RzBbuffer, use MAX_WBITS as the window size logarithm.
 * \see rz_inflatew_buf()
 */
RZ_API bool rz_inflate_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed) {
	rz_return_val_if_fail(src && dst, false);
	rz_return_val_if_fail(block_size > 0, false);
	return rz_inflatew_buf(src, dst, block_size, src_consumed, MAX_WBITS + 32);
}

#if HAVE_LZMA
static bool lzma_action_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, bool encode) {
	bool res = true;
	lzma_stream strm = LZMA_STREAM_INIT;
	lzma_ret ret;
	if (encode) {
		ret = lzma_easy_encoder(&strm, LZMA_PRESET_DEFAULT, LZMA_CHECK_CRC64);
	} else {
		const ut64 memusage_limit = 0x1000000;
		ret = lzma_stream_decoder(&strm, memusage_limit, 0);
	}
	if (ret != LZMA_OK) {
		res = false;
		goto strm_exit;
	}

	lzma_action action = LZMA_RUN;

	ut8 *inbuf = RZ_NEWS(ut8, block_size);
	ut8 *outbuf = RZ_NEWS(ut8, block_size);
	if (!inbuf || !outbuf) {
		res = false;
		goto buf_exit;
	}
	ut64 src_cursor = 0;
	ut64 total_out = 0;
	st64 src_readlen = 0;

	strm.next_in = NULL;
	strm.avail_in = 0;
	strm.next_out = outbuf;
	strm.avail_out = block_size;

	while (true) {
		if (strm.avail_in == 0) {
			strm.next_in = inbuf;
			src_readlen = rz_buf_read_at(src, src_cursor, inbuf, block_size);
			if (src_readlen < 0) {
				res = false;
				goto buf_exit;
			}
			if (src_readlen == 0) {
				action = LZMA_FINISH;
			}

			strm.avail_in = src_readlen;
			src_cursor += src_readlen;
		}
		ret = lzma_code(&strm, action);
		if (strm.avail_out == 0 || ret == LZMA_STREAM_END) {
			// When lzma_code() has returned LZMA_STREAM_END,
			// the output buffer is likely to be only partially
			// full. Calculate how much new data there is to
			// be written to the output file.
			size_t write_size = block_size - strm.avail_out;
			if (!encode && (UT64_ADD_OVFCHK(total_out, write_size) || total_out + write_size > MAXOUT)) {
				RZ_LOG_ERROR("lzma: output size is bigger than maximum allowed\n");
				res = false;
				goto buf_exit;
			}
			total_out += write_size;

			if (rz_buf_write(dst, outbuf, write_size) != write_size) {
				res = false;
				goto buf_exit;
			}

			// Reset next_out and avail_out.
			strm.next_out = outbuf;
			strm.avail_out = block_size;
		}

		if (ret == LZMA_STREAM_END) {
			break;
		}
		if (ret != LZMA_OK) {
			res = false;
			goto buf_exit;
		}
	}

	if (src_consumed) {
		*src_consumed = src_cursor;
	}

buf_exit:
	free(inbuf);
	free(outbuf);
strm_exit:
	lzma_end(&strm);

	return res;
}
#else
static bool lzma_action_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed, bool encode) {
	return false;
}
#endif

/**
 * \brief Decompress the \p src buffer with LZMA algorithm and put the decompressed data in \p dst
 *
 * \param src Where to read the compressed data from
 * \param dst Where to write the decompressed data to
 * \param block_size Decompression can happen block after block. Specify the size of the block here.
 * \return true if decompression was successful, false otherwise
 */
RZ_API bool rz_lzma_dec_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed) {
	return lzma_action_buf(src, dst, block_size, src_consumed, false);
}

/**
 * \brief Compress the \p src buffer with LZMA algorithm and put the compressed data in \p dst
 *
 * \param src Where to read the decompressed data from
 * \param dst Where to write the compressed data to
 * \param block_size Compression can happen block after block. Specify the size of the block here.
 * \return true if compression was successful, false otherwise
 */
RZ_API bool rz_lzma_enc_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size, ut8 *src_consumed) {
	return lzma_action_buf(src, dst, block_size, src_consumed, true);
}

#if HAVE_LZMA
static bool lzma_alone_action_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size) {
	bool res = true;
	lzma_stream strm = LZMA_STREAM_INIT;
	const ut64 memusage_limit = 0x8000000; // 128 MB
	lzma_ret ret = lzma_alone_decoder(&strm, memusage_limit);
	if (ret != LZMA_OK) {
		return false;
	}

	lzma_action action = LZMA_RUN;

	ut8 *inbuf = RZ_NEWS(ut8, block_size);
	ut8 *outbuf = RZ_NEWS(ut8, block_size);
	if (!inbuf || !outbuf) {
		free(inbuf);
		free(outbuf);
		lzma_end(&strm);
		return false;
	}
	ut64 src_cursor = 0;
	ut64 total_out = 0;

	strm.next_in = NULL;
	strm.avail_in = 0;
	strm.next_out = outbuf;
	strm.avail_out = block_size;

	while (true) {
		if (strm.avail_in == 0) {
			strm.next_in = inbuf;
			st64 src_readlen = rz_buf_read_at(src, src_cursor, inbuf, block_size);
			if (src_readlen < 0) {
				res = false;
				goto exit;
			}
			if (src_readlen == 0) {
				action = LZMA_FINISH;
			}
			strm.avail_in = src_readlen;
			src_cursor += src_readlen;
		}
		ret = lzma_code(&strm, action);
		if (strm.avail_out == 0 || ret == LZMA_STREAM_END) {
			size_t write_size = block_size - strm.avail_out;
			if (UT64_ADD_OVFCHK(total_out, write_size) || total_out + write_size > MAXOUT) {
				RZ_LOG_ERROR("lzma: output size is bigger than maximum allowed\n");
				res = false;
				goto exit;
			}
			total_out += write_size;
			if (rz_buf_write(dst, outbuf, write_size) != write_size) {
				res = false;
				goto exit;
			}
			strm.next_out = outbuf;
			strm.avail_out = block_size;
		}
		if (ret == LZMA_STREAM_END) {
			break;
		}
		if (ret != LZMA_OK) {
			res = false;
			goto exit;
		}
	}

exit:
	free(inbuf);
	free(outbuf);
	lzma_end(&strm);
	return res;
}
#else
static bool lzma_alone_action_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size) {
	return false;
}
#endif

/**
 * \brief Decompress the \p src buffer with LZMA alone (raw LZMA1) algorithm and put the decompressed data in \p dst
 *
 * Unlike rz_lzma_dec_buf() which handles .xz streams, this function handles
 * the legacy LZMA alone format (also known as LZMA1 or .lzma), identifiable
 * by the 0x5d first byte followed by a 13-byte header.
 *
 * \param src Where to read the compressed data from
 * \param dst Where to write the decompressed data to
 * \param block_size Decompression block size for I/O operations
 * \return true if decompression was successful, false otherwise
 */
RZ_API bool rz_lzma_alone_dec_buf(RZ_NONNULL RzBuffer *src, RZ_NONNULL RzBuffer *dst, ut64 block_size) {
	return lzma_alone_action_buf(src, dst, block_size);
}

#if HAVE_ZLIB || HAVE_LZMA
#define BOUNDED_DEC_CHUNK    16384U
#define BOUNDED_OUT_INIT_CAP 4096U

static bool bounded_out_append(ut8 **out_io, size_t *cap_io, size_t *len_io, const ut8 *chunk, size_t n, size_t max_out) {
	if (n == 0) {
		return true;
	}
	if (n > max_out || *len_io > max_out - n) {
		return false;
	}
	size_t need = *len_io + n;
	if (need > *cap_io) {
		size_t new_cap = *cap_io ? *cap_io : RZ_MIN((size_t)BOUNDED_OUT_INIT_CAP, max_out);
		while (new_cap < need) {
			if (new_cap > max_out / 2) {
				new_cap = max_out;
				break;
			}
			new_cap *= 2;
		}
		ut8 *tmp = realloc(*out_io, new_cap);
		if (!tmp) {
			return false;
		}
		*out_io = tmp;
		*cap_io = new_cap;
	}
	memcpy(*out_io + *len_io, chunk, n);
	*len_io = need;
	return true;
}
#endif

#if HAVE_LZMA
#define BOUNDED_LZMA_MAX_DICT  (128U * 1024U * 1024U)
#define BOUNDED_LZMA_MEM_LIMIT (128ULL * 1024ULL * 1024ULL)
#define BOUNDED_LZMA_MAX_PROP  225U
#define BOUNDED_LZMA_LC_MOD    9U
#define BOUNDED_LZMA_LP_MOD    5U
#endif

/**
 * \brief Decompress a bounded slice of \p src with zlib/deflate into a newly allocated buffer.
 *
 * Reads up to \p src_len bytes starting at \p offset in \p src and inflates using \p wbits
 * (e.g. `-MAX_WBITS` for raw deflate) into a dynamically grown buffer capped at \p max_out bytes.
 * When \p allow_partial is true, decompression stops cleanly once \p max_out bytes are produced;
 * when false, the stream must terminate within \p max_out bytes.
 *
 * \param src Source buffer containing compressed data
 * \param offset Byte offset within \p src where the compressed stream begins
 * \param src_len Maximum number of compressed bytes to read from \p src
 * \param max_out Hard cap on decompressed output bytes (clamped to MAXOUT)
 * \param allow_partial Allow stopping cleanly once \p max_out bytes have been produced
 * \param wbits Window bits passed to inflateInit2()
 * \param out_len Receives the number of decompressed bytes on success
 * \return Newly allocated buffer (at least 1 byte even when `*out_len == 0`), or NULL on error
 */
RZ_API RZ_OWN ut8 *rz_inflatew_buf_bounded(RZ_NONNULL RzBuffer *src, ut64 offset, ut64 src_len, size_t max_out, bool allow_partial, int wbits, RZ_OUT RZ_NONNULL size_t *out_len) {
	rz_return_val_if_fail(src && out_len && max_out > 0, NULL);
	*out_len = 0;

#if HAVE_ZLIB
	ut64 buf_sz = rz_buf_size(src);
	if (buf_sz == UT64_MAX || offset >= buf_sz || src_len == 0) {
		return NULL;
	}
	ut64 avail = RZ_MIN(src_len, buf_sz - offset);
	size_t cap_limit = (size_t)RZ_MIN((ut64)max_out, MAXOUT);

	z_stream strm;
	memset(&strm, 0, sizeof(strm));
	if (inflateInit2(&strm, wbits) != Z_OK) {
		return NULL;
	}

	ut8 *inbuf = malloc(BOUNDED_DEC_CHUNK);
	ut8 *chunk = malloc(BOUNDED_DEC_CHUNK);
	if (!inbuf || !chunk) {
		free(inbuf);
		free(chunk);
		inflateEnd(&strm);
		return NULL;
	}

	ut8 *out = NULL;
	size_t out_cap = 0;
	size_t out_used = 0;
	ut64 cursor = offset;
	ut64 remaining = avail;
	bool ok = false;

	while (true) {
		if (strm.avail_in == 0 && remaining > 0) {
			size_t to_read = (size_t)RZ_MIN((ut64)BOUNDED_DEC_CHUNK, remaining);
			if (!rz_buf_read_offset(src, &cursor, inbuf, to_read)) {
				break;
			}
			remaining -= to_read;
			strm.next_in = inbuf;
			strm.avail_in = (uInt)to_read;
		}

		size_t out_space = BOUNDED_DEC_CHUNK;
		if (allow_partial) {
			size_t left = cap_limit - out_used;
			if (left == 0) {
				ok = true;
				break;
			}
			out_space = RZ_MIN(out_space, left);
		}
		strm.next_out = chunk;
		strm.avail_out = (uInt)out_space;

		int zret = inflate(&strm, Z_NO_FLUSH);
		size_t produced = out_space - (size_t)strm.avail_out;
		if (produced > 0) {
			if (!bounded_out_append(&out, &out_cap, &out_used, chunk, produced, cap_limit)) {
				break;
			}
		}

		if (zret == Z_STREAM_END) {
			ok = true;
			break;
		}
		if (zret != Z_OK && zret != Z_BUF_ERROR) {
			break;
		}
		if (allow_partial && out_used >= cap_limit) {
			ok = true;
			break;
		}
		if (strm.avail_in == 0 && remaining == 0 && produced == 0) {
			if (allow_partial && out_used > 0) {
				ok = true;
			}
			break;
		}
	}

	free(inbuf);
	free(chunk);
	inflateEnd(&strm);

	if (!ok) {
		free(out);
		return NULL;
	}
	if (!out) {
		out = calloc(1, 1);
		if (!out) {
			return NULL;
		}
	}
	*out_len = out_used;
	return out;
#else
	(void)offset;
	(void)src_len;
	(void)max_out;
	(void)allow_partial;
	(void)wbits;
	return NULL;
#endif
}

/**
 * \brief Decompress a bounded raw LZMA1 stream (optionally preceded by x86 BCJ filter) from \p src.
 *
 * Parses the 5-byte LZMA1 property header (\p props: 1 byte lc/lp/pb + 4-byte LE dictionary size)
 * and decodes raw LZMA1 bytes starting at \p offset in \p src. Memory usage is capped at 128 MiB
 * and output is capped at \p max_out bytes.
 *
 * \param src Source buffer containing raw LZMA1 bitstream (after the 5-byte properties)
 * \param offset Byte offset within \p src where the LZMA1 range-coded stream begins
 * \param src_len Maximum number of compressed bytes to read from \p src
 * \param props 5-byte LZMA1 properties (`lc/lp/pb` byte + LE32 dictionary size)
 * \param use_bcj_x86 Whether the stream was encoded with an x86 BCJ pre-filter
 * \param max_out Hard cap on decompressed output bytes (clamped to MAXOUT)
 * \param allow_partial Allow stopping cleanly once \p max_out bytes have been produced
 * \param out_len Receives the number of decompressed bytes on success
 * \return Newly allocated buffer (at least 1 byte even when `*out_len == 0`), or NULL on error
 */
RZ_API RZ_OWN ut8 *rz_lzma_raw_dec_buf_bounded(RZ_NONNULL RzBuffer *src, ut64 offset, ut64 src_len, RZ_NONNULL const ut8 props[5], bool use_bcj_x86, size_t max_out, bool allow_partial, RZ_OUT RZ_NONNULL size_t *out_len) {
	rz_return_val_if_fail(src && props && out_len && max_out > 0, NULL);
	*out_len = 0;

#if HAVE_LZMA
	ut64 buf_sz = rz_buf_size(src);
	if (buf_sz == UT64_MAX || offset >= buf_sz || src_len == 0) {
		return NULL;
	}
	if (props[0] >= BOUNDED_LZMA_MAX_PROP) {
		return NULL;
	}
	ut32 lc = (ut32)(props[0] % BOUNDED_LZMA_LC_MOD);
	ut32 rem = (ut32)(props[0] / BOUNDED_LZMA_LC_MOD);
	ut32 lp = rem % BOUNDED_LZMA_LP_MOD;
	ut32 pb = rem / BOUNDED_LZMA_LP_MOD;
	ut32 dict_size = rz_read_le32(props + 1);
	if (dict_size > BOUNDED_LZMA_MAX_DICT) {
		return NULL;
	}
	size_t cap_limit = (size_t)RZ_MIN((ut64)max_out, MAXOUT);
	/* Back-references within the first cap_limit bytes cannot exceed cap_limit. */
	if (dict_size > (ut32)cap_limit) {
		dict_size = (ut32)cap_limit;
	}
	if (dict_size < LZMA_DICT_SIZE_MIN) {
		dict_size = LZMA_DICT_SIZE_MIN;
	}

	lzma_options_lzma opt;
	memset(&opt, 0, sizeof(opt));
	opt.dict_size = dict_size;
	opt.lc = lc;
	opt.lp = lp;
	opt.pb = pb;

	lzma_filter filters[3];
	size_t fidx = 0;
	if (use_bcj_x86) {
		filters[fidx].id = LZMA_FILTER_X86;
		filters[fidx].options = NULL;
		fidx++;
	}
	filters[fidx].id = LZMA_FILTER_LZMA1;
	filters[fidx].options = &opt;
	fidx++;
	filters[fidx].id = LZMA_VLI_UNKNOWN;
	filters[fidx].options = NULL;

	uint64_t mem = lzma_raw_decoder_memusage(filters);
	if (mem == UINT64_MAX || mem > BOUNDED_LZMA_MEM_LIMIT) {
		return NULL;
	}

	lzma_stream strm = LZMA_STREAM_INIT;
	if (lzma_raw_decoder(&strm, filters) != LZMA_OK) {
		return NULL;
	}

	ut8 *inbuf = malloc(BOUNDED_DEC_CHUNK);
	ut8 *chunk = malloc(BOUNDED_DEC_CHUNK);
	if (!inbuf || !chunk) {
		free(inbuf);
		free(chunk);
		lzma_end(&strm);
		return NULL;
	}

	ut64 avail = RZ_MIN(src_len, buf_sz - offset);
	ut8 *out = NULL;
	size_t out_cap = 0;
	size_t out_used = 0;
	ut64 cursor = offset;
	ut64 remaining = avail;
	bool ok = false;

	while (true) {
		lzma_action action = LZMA_RUN;
		if (strm.avail_in == 0) {
			if (remaining > 0) {
				size_t to_read = (size_t)RZ_MIN((ut64)BOUNDED_DEC_CHUNK, remaining);
				if (!rz_buf_read_offset(src, &cursor, inbuf, to_read)) {
					break;
				}
				remaining -= to_read;
				strm.next_in = inbuf;
				strm.avail_in = to_read;
			} else {
				action = LZMA_FINISH;
			}
		}

		size_t out_space = BOUNDED_DEC_CHUNK;
		if (allow_partial) {
			size_t left = cap_limit - out_used;
			if (left == 0) {
				ok = true;
				break;
			}
			out_space = RZ_MIN(out_space, left);
		}
		strm.next_out = chunk;
		strm.avail_out = out_space;

		lzma_ret lret = lzma_code(&strm, action);
		size_t produced = out_space - strm.avail_out;
		if (produced > 0) {
			if (!bounded_out_append(&out, &out_cap, &out_used, chunk, produced, cap_limit)) {
				break;
			}
		}

		if (lret == LZMA_STREAM_END) {
			ok = true;
			break;
		}
		if (lret != LZMA_OK && lret != LZMA_BUF_ERROR) {
			break;
		}
		if (allow_partial && out_used >= cap_limit) {
			ok = true;
			break;
		}
		if (action == LZMA_FINISH && produced == 0) {
			if (allow_partial && out_used > 0) {
				ok = true;
			}
			break;
		}
	}

	free(inbuf);
	free(chunk);
	lzma_end(&strm);

	if (!ok) {
		free(out);
		return NULL;
	}
	if (!out) {
		out = calloc(1, 1);
		if (!out) {
			return NULL;
		}
	}
	*out_len = out_used;
	return out;
#else
	(void)offset;
	(void)src_len;
	(void)props;
	(void)use_bcj_x86;
	(void)max_out;
	(void)allow_partial;
	return NULL;
#endif
}
