// SPDX-FileCopyrightText: 2009 Victor Mu~noz <vmunoz@ingenieria-inversa.cl>
// SPDX-License-Identifier: LGPL-3.0-only

// some definitions and test cases borrowed from http://www.nightmare.com/~ryb/code/CrcMoose.py (Ray Burr)

#include "crca.h"
#include <rz_util/rz_assert.h>
#if __WINDOWS__
#include <rz_windows.h>
#elif HAVE_PTHREAD
#include <pthread.h>
#endif

typedef struct {
	utcrc crc;
	ut32 size;
	int reflect;
	utcrc poly;
	utcrc xout;
} RzCrcPreset;

static const ut8 reflect4[16] = {
	0x0, 0x8, 0x4, 0xc, 0x2, 0xa, 0x6, 0xe,
	0x1, 0x9, 0x5, 0xd, 0x3, 0xb, 0x7, 0xf
};

static inline ut8 crc_reflect8(ut8 b) {
	return (ut8)((reflect4[b & 0xf] << 4) | reflect4[b >> 4]);
}

void crc_init_custom(RzCrc *ctx, utcrc crc, ut32 size, int reflect, utcrc poly, utcrc xout) {
	ctx->crc = crc;
	ctx->size = size;
	ctx->reflect = reflect;
	ctx->poly = poly;
	ctx->xout = xout;
	ctx->table = NULL;
}

void crc_update(RzCrc *ctx, const ut8 *data, ut32 sz) {
	if (!sz) {
		return;
	}
	utcrc crc = ctx->crc;
	const utcrc *table = ctx->table;
	if (table) {
		const ut32 shift = ctx->size - 8;
		if (ctx->reflect) {
			for (ut32 i = 0; i < sz; i++) {
				const ut8 d = crc_reflect8(data[i]);
				crc = (crc << 8) ^ table[(ut8)((crc >> shift) ^ d)];
			}
		} else {
			for (ut32 i = 0; i < sz; i++) {
				crc = (crc << 8) ^ table[(ut8)((crc >> shift) ^ data[i])];
			}
		}
		ctx->crc = crc;
		return;
	}
	for (ut32 i = 0; i < sz; i++) {
		utcrc d = ctx->reflect ? crc_reflect8(data[i]) : data[i];
		crc ^= d << (ctx->size - 8);
		for (int j = 0; j < 8; j++) {
			crc = ((crc >> (ctx->size - 1)) & 1 ? ctx->poly : 0) ^ (crc << 1);
		}
	}
	ctx->crc = crc;
}

void crc_final(RzCrc *ctx, utcrc *r) {
	utcrc crc;
	int i;

	crc = ctx->crc;
	crc &= (((UTCRC_C(1) << (ctx->size - 1)) - 1) << 1) | 1;
	if (ctx->reflect) {
		for (i = 0; i < (ctx->size >> 1); i++) {
			if (((crc >> i) ^ (crc >> (ctx->size - 1 - i))) & 1) {
				crc ^= (UTCRC_C(1) << i) ^ (UTCRC_C(1) << (ctx->size - 1 - i));
			}
		}
	}

	*r = crc ^ ctx->xout;
}

/* preset initializer to provide compatibility */
#define CRC_PRESET(crc, size, reflect, poly, xout) \
	{ UTCRC_C(crc), (size), (reflect), UTCRC_C(poly), UTCRC_C(xout) }

/* NOTE: Run `rz-hash -a <algo> -s 123456789` to test CRC. */
static const RzCrcPreset crc_presets[] = {
	CRC_PRESET(0x00, 8, 0, 0x07, 0x00), // CRC-8-SMBUS,    "123456789" -> 0xf4
	CRC_PRESET(0xFF, 8, 0, 0x9B, 0x00), // CRC-8/CDMA2000, "123456789" -> 0xda
	CRC_PRESET(0x00, 8, 1, 0x39, 0x00), // CRC-8/DARC,     "123456789" -> 0x15
	CRC_PRESET(0x00, 8, 0, 0xD5, 0x00), // CRC-8/DVB-S2,   "123456789" -> 0xbc
	CRC_PRESET(0xFF, 8, 1, 0x1D, 0x00), // CRC-8/EBU,      "123456789" -> 0x97
	CRC_PRESET(0xFD, 8, 0, 0x1D, 0x00), // CRC-8/I-CODE,   "123456789" -> 0x7e
	CRC_PRESET(0x00, 8, 0, 0x07, 0x55), // CRC-8/ITU,      "123456789" -> 0xa1
	CRC_PRESET(0x00, 8, 1, 0x31, 0x00), // CRC-8/MAXIM,    "123456789" -> 0xa1
	CRC_PRESET(0xFF, 8, 1, 0x07, 0x00), // CRC-8/ROHC,     "123456789" -> 0xd0
	CRC_PRESET(0x00, 8, 1, 0x9B, 0x00), // CRC-8/WCDMA,    "123456789" -> 0x25
	CRC_PRESET(0x0000, 15, 0, 0x4599, 0x0000), // CRC-15-CAN, "123456789" -> 0x059e
	CRC_PRESET(0x0000, 16, 1, 0x8005, 0x0000), // CRC-16-IBM (CRC-16/ARC),          "123456789" -> 0xbb3d
	CRC_PRESET(0xFFFF, 16, 0, 0x1021, 0x0000), // CRC-16-CITT (CRC-16/CCITT-FALSE), "123456789" -> 0x29b1
	CRC_PRESET(0xFFFF, 16, 1, 0x8005, 0xFFFF), // CRC-16-USB,                       "123456789" -> 0xb4c8
	CRC_PRESET(0xFFFF, 16, 1, 0x1021, 0xFFFF), // CRC-HDLC,                         "123456789" -> 0x906e
	CRC_PRESET(0x1D0F, 16, 0, 0x1021, 0x0000), // CRC-16/AUG-CCITT,   "123456789" -> 0xe5cc
	CRC_PRESET(0x0000, 16, 0, 0x8005, 0x0000), // CRC-16/BUYPASS,     "123456789" -> 0xfee8
	CRC_PRESET(0xFFFF, 16, 0, 0xC867, 0x0000), // CRC-16/CDMA2000,    "123456789" -> 0x4c06
	CRC_PRESET(0x800D, 16, 0, 0x8005, 0x0000), // CRC-16/DDS110,      "123456789" -> 0x9ecf
	CRC_PRESET(0x0000, 16, 0, 0x0589, 0x0001), // CRC-16/DECT-R,      "123456789" -> 0x007e
	CRC_PRESET(0x0000, 16, 0, 0x0589, 0x0000), // CRC-16/DECT-X,      "123456789" -> 0x007f
	CRC_PRESET(0x0000, 16, 1, 0x3D65, 0xFFFF), // CRC-16/DNP,         "123456789" -> 0xea82
	CRC_PRESET(0x0000, 16, 0, 0x3D65, 0xFFFF), // CRC-16/EN-13757,    "123456789" -> 0xc2b7
	CRC_PRESET(0xFFFF, 16, 0, 0x1021, 0xFFFF), // CRC-16/GENIBUS,     "123456789" -> 0xd64e
	CRC_PRESET(0x0000, 16, 1, 0x8005, 0xFFFF), // CRC-16/MAXIM,       "123456789" -> 0x44c2
	CRC_PRESET(0xFFFF, 16, 1, 0x1021, 0x0000), // CRC-16/MCRF4XX,     "123456789" -> 0x6f91
	CRC_PRESET(0xB2AA, 16, 1, 0x1021, 0x0000), // CRC-16/RIELLO,      "123456789" -> 0x63d0
	CRC_PRESET(0x0000, 16, 0, 0x8BB7, 0x0000), // CRC-16/T10-DIF,     "123456789" -> 0xd0db
	CRC_PRESET(0x0000, 16, 0, 0xA097, 0x0000), // CRC-16/TELEDISK,    "123456789" -> 0x0fb3
	CRC_PRESET(0x89EC, 16, 1, 0x1021, 0x0000), // CRC-16/TMS37157,    "123456789" -> 0x26b1
	CRC_PRESET(0xC6C6, 16, 1, 0x1021, 0x0000), // CRC-A,              "123456789" -> 0xbf05
	CRC_PRESET(0x0000, 16, 1, 0x1021, 0x0000), // CRC-16/KERMIT,      "123456789" -> 0x2189
	CRC_PRESET(0xFFFF, 16, 1, 0x8005, 0x0000), // CRC-16/MODBUS,      "123456789" -> 0x4b37
	CRC_PRESET(0xFFFF, 16, 1, 0x1021, 0xFFFF), // CRC-16/X-25,        "123456789" -> 0x906e
	CRC_PRESET(0x0000, 16, 0, 0x1021, 0x0000), // CRC-16/XMODEM,      "123456789" -> 0x31c3
	CRC_PRESET(0xB704CE, 24, 0, 0x864CFB, 0x000000), // CRC-24, "123456789" -> 0x21cf02
	CRC_PRESET(0xFFFFFFFF, 32, 1, 0x04C11DB7, 0xFFFFFFFF), // CRC-32,                                "123456789" -> 0xcbf43926
	CRC_PRESET(0x00000000, 32, 0, 0x80000011, 0x00000000), // CRC-32-ECMA-267 (EDC for DVD sectors), "123456789" -> 0xb27ce117
	CRC_PRESET(0xFFFFFFFF, 32, 1, 0x1EDC6F41, 0xFFFFFFFF), // CRC-32C,                               "123456789" -> 0xe3069283
	CRC_PRESET(0xFFFFFFFF, 32, 0, 0x04C11DB7, 0xFFFFFFFF), // CRC-32/BZIP2,                          "123456789" -> 0xfc891918
	CRC_PRESET(0xFFFFFFFF, 32, 1, 0xA833982B, 0xFFFFFFFF), // CRC-32D,                               "123456789" -> 0x87315576
	CRC_PRESET(0xFFFFFFFF, 32, 0, 0x04C11DB7, 0x00000000), // CRC-32/MPEG2,                          "123456789" -> 0x0376e6e7
	CRC_PRESET(0x00000000, 32, 0, 0x04C11DB7, 0xFFFFFFFF), // CRC-32/POSIX,                          "123456789" -> 0x765e7680
	CRC_PRESET(0x00000000, 32, 0, 0x814141AB, 0x00000000), // CRC-32Q,                               "123456789" -> 0x3010bf7f
	CRC_PRESET(0xFFFFFFFF, 32, 1, 0x04C11DB7, 0x00000000), // CRC-32/JAMCRC,                         "123456789" -> 0x340bc6d9
	CRC_PRESET(0x00000000, 32, 0, 0x000000AF, 0x00000000), // CRC-32/XFER,                           "123456789" -> 0xbd0be338
	CRC_PRESET(0x0000000000000000, 64, 0, 0x42F0E1EBA9EA3693, 0x0000000000000000), // CRC-64,          "123456789" -> 0x6c40df5f0b497347
	CRC_PRESET(0x0000000000000000, 64, 0, 0x42F0E1EBA9EA3693, 0x0000000000000000), // CRC-64/ECMA-182, "123456789" -> 0x6c40df5f0b497347
	CRC_PRESET(0xFFFFFFFFFFFFFFFF, 64, 0, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF), // CRC-64/WE,       "123456789" -> 0x62ec59e3f1a4f00a
	CRC_PRESET(0xFFFFFFFFFFFFFFFF, 64, 1, 0x42F0E1EBA9EA3693, 0xFFFFFFFFFFFFFFFF), // CRC-64/XZ,       "123456789" -> 0x995dc9bbdf1939fa
	CRC_PRESET(0xFFFFFFFFFFFFFFFF, 64, 1, 0x000000000000001b, 0xFFFFFFFFFFFFFFFF), // CRC-64/ISO,      "123456789" -> 0xb90956c775a41001
};

static utcrc crc_poly_tables[CRC_PRESET_SIZE][256];
static const utcrc *crc_preset_tables[CRC_PRESET_SIZE];

static void crc_build_table(utcrc table[256], ut32 size, utcrc poly) {
	const ut32 shift = size - 8;
	const ut32 top = size - 1;
	for (ut32 b = 0; b < 256; b++) {
		utcrc r = (utcrc)b << shift;
		for (int j = 0; j < 8; j++) {
			r = ((r >> top) & 1 ? poly : 0) ^ (r << 1);
		}
		table[b] = r;
	}
}

static void crc_init_preset_tables(void) {
	size_t n_tables = 0;
	for (size_t i = 0; i < CRC_PRESET_SIZE; i++) {
		const RzCrcPreset *p = &crc_presets[i];
		const utcrc *found = NULL;
		for (size_t j = 0; j < i; j++) {
			if (crc_presets[j].size == p->size && crc_presets[j].poly == p->poly) {
				found = crc_preset_tables[j];
				break;
			}
		}
		if (found) {
			crc_preset_tables[i] = found;
		} else {
			crc_build_table(crc_poly_tables[n_tables], p->size, p->poly);
			crc_preset_tables[i] = crc_poly_tables[n_tables];
			n_tables++;
		}
	}
}

#if __WINDOWS__
static INIT_ONCE crc_tables_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK crc_init_preset_tables_w32(PINIT_ONCE once, PVOID param, PVOID *context) {
	(void)once;
	(void)param;
	(void)context;
	crc_init_preset_tables();
	return TRUE;
}

static void crc_ensure_preset_tables(void) {
	InitOnceExecuteOnce(&crc_tables_once, crc_init_preset_tables_w32, NULL, NULL);
}
#elif HAVE_PTHREAD
static pthread_once_t crc_tables_once = PTHREAD_ONCE_INIT;

static void crc_ensure_preset_tables(void) {
	pthread_once(&crc_tables_once, crc_init_preset_tables);
}
#else
static bool crc_tables_ready = false;

static void crc_ensure_preset_tables(void) {
	if (!crc_tables_ready) {
		crc_init_preset_tables();
		crc_tables_ready = true;
	}
}
#endif

void crc_init_preset(RzCrc *ctx, RzCrcPresets preset) {
	rz_return_if_fail(ctx && preset < CRC_PRESET_SIZE);
	crc_ensure_preset_tables();
	const RzCrcPreset *p = &crc_presets[preset];
	crc_init_custom(ctx, p->crc, p->size, p->reflect, p->poly, p->xout);
	ctx->table = crc_preset_tables[preset];
}

utcrc rz_hash_crc_preset(const ut8 *data, ut32 size, RzCrcPresets preset) {
	if (!data || !size || preset >= CRC_PRESET_SIZE) {
		return 0;
	}
	utcrc r;
	RzCrc crcctx;
	crc_init_preset(&crcctx, preset);
	crc_update(&crcctx, data, size);
	crc_final(&crcctx, &r);
	return r;
}
