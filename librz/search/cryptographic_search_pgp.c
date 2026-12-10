// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2026 Hitesh Chandra <hiteshchandra2703@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file cryptographic_search_pgp.c
 * Searches for OpenPGP keys and subkeys (RFC 9580), binary or ASCII armored.
 **/

#define PGP_SEARCH_MIN_LENGTH 6
#define PGP_SEARCH_MAX_LENGTH 0x4000

#define PGP_TAG_SECRET_KEY    5
#define PGP_TAG_PUBLIC_KEY    6
#define PGP_TAG_SECRET_SUBKEY 7
#define PGP_TAG_PUBLIC_SUBKEY 14

// 24 Base64 characters of an armored key are decoded to 18 bytes
#define PGP_ARMOR_LINE_SIZE   24
#define PGP_ARMOR_PACKET_SIZE 18

static const char *pgp_armor_lines[][3] = {
	{
		"-----BEGIN PGP PUBLIC KEY BLOCK-----",
		"-----END PGP PUBLIC KEY BLOCK-----",
		"public",
	},
	{
		"-----BEGIN PGP PRIVATE KEY BLOCK-----",
		"-----END PGP PRIVATE KEY BLOCK-----",
		"secret",
	},
};

static RzSearchHit *pgp_hit_new(ut64 address, size_t size, const char *kind) {
	RzSearchHitDetail *detail = rz_search_hit_detail_string_new(kind);
	if (!detail) {
		RZ_LOG_ERROR("search: failed to allocate pgp hit detail.\n");
		return NULL;
	}
	return rz_search_hit_new("pgp", address, size, detail);
}

static bool pgp_is_secret(ut8 tag) {
	return tag == PGP_TAG_SECRET_KEY || tag == PGP_TAG_SECRET_SUBKEY;
}

// Reads the tag and the length of a key packet, the buffer needs PGP_SEARCH_MIN_LENGTH bytes.
static bool pgp_read_header(const ut8 *buffer, ut8 *tag, size_t *header_size, size_t *body_size) {
	if ((buffer[0] & 0xc0) == 0x80) {
		// legacy format
		*tag = (buffer[0] >> 2) & 0xf;
		switch (buffer[0] & 3) {
		case 0:
			*header_size = 2;
			*body_size = buffer[1];
			break;
		case 1:
			*header_size = 3;
			*body_size = rz_read_be16(buffer + 1);
			break;
		case 2:
			*header_size = 5;
			*body_size = rz_read_be32(buffer + 1);
			break;
		default:
			return false;
		}
	} else if ((buffer[0] & 0xc0) == 0xc0) {
		*tag = buffer[0] & 0x3f;
		if (buffer[1] < 192) {
			*header_size = 2;
			*body_size = buffer[1];
		} else if (buffer[1] < 224) {
			*header_size = 3;
			*body_size = ((buffer[1] - 192) << 8) + buffer[2] + 192;
		} else if (buffer[1] == 255) {
			*header_size = 6;
			*body_size = rz_read_be32(buffer + 2);
		} else {
			// partial lengths are not used by keys
			return false;
		}
	} else {
		return false;
	}
	return pgp_is_secret(*tag) || *tag == PGP_TAG_PUBLIC_KEY || *tag == PGP_TAG_PUBLIC_SUBKEY;
}

static size_t pgp_mpi_size(const ut8 *buffer, size_t buffer_size) {
	if (buffer_size < 3) {
		return 0;
	}
	size_t bits = rz_read_be16(buffer);
	size_t size = 2 + (bits + 7) / 8;
	if (!bits || size > buffer_size) {
		return 0;
	}
	// the highest bit of the first byte has to match the bit count
	return (buffer[2] >> ((bits - 1) % 8)) == 1 ? size : 0;
}

// The first n_odd numbers have to be odd (RSA n and e, DSA p and q, Elgamal p).
static size_t pgp_mpis_size(const ut8 *buffer, size_t buffer_size, size_t count, size_t n_odd) {
	size_t offset = 0;
	for (size_t i = 0; i < count; i++) {
		size_t size = pgp_mpi_size(buffer + offset, buffer_size - offset);
		if (!size) {
			return 0;
		}
		offset += size;
		if (i < n_odd && !(buffer[offset - 1] & 1)) {
			return 0;
		}
	}
	return offset;
}

// Curve OID, then the point, and the KDF parameters for ECDH.
static size_t pgp_curve_key_size(const ut8 *buffer, size_t buffer_size, bool has_kdf) {
	if (buffer_size < 1 || !buffer[0] || buffer[0] == 0xff || buffer[0] + 1u >= buffer_size) {
		return 0;
	}
	size_t offset = buffer[0] + 1;
	size_t size = pgp_mpi_size(buffer + offset, buffer_size - offset);
	if (!size || (buffer[offset + 2] != 0x04 && buffer[offset + 2] != 0x40)) {
		return 0;
	}
	offset += size;
	if (!has_kdf) {
		return offset;
	}
	if (buffer_size - offset < 4 || buffer[offset] != 3 || buffer[offset + 1] != 1) {
		return 0;
	}
	return offset + 4;
}

static size_t pgp_key_material_size(ut8 algorithm, const ut8 *buffer, size_t buffer_size) {
	size_t size = 0;
	switch (algorithm) {
	case 1: // RSA
	case 2:
	case 3:
		return pgp_mpis_size(buffer, buffer_size, 2, 2);
	case 16: // Elgamal
		return pgp_mpis_size(buffer, buffer_size, 3, 1);
	case 17: // DSA
		return pgp_mpis_size(buffer, buffer_size, 4, 2);
	case 18: // ECDH
		return pgp_curve_key_size(buffer, buffer_size, true);
	case 19: // ECDSA
	case 22: // EdDSA
		return pgp_curve_key_size(buffer, buffer_size, false);
	case 25: // X25519
	case 27: // Ed25519
		size = 32;
		break;
	case 26: // X448
		size = 56;
		break;
	case 28: // Ed448
		size = 57;
		break;
	default:
		return 0;
	}
	return size <= buffer_size ? size : 0;
}

static bool pgp_has_valid_secret(ut8 version, const ut8 *buffer, size_t buffer_size) {
	if (buffer_size < 3) {
		return false;
	}
	if (!buffer[0]) {
		// not encrypted, version 4 ends with a checksum
		if (version == 6) {
			return true;
		}
		ut16 sum = 0;
		for (size_t i = 1; i < buffer_size - 2; i++) {
			sum += buffer[i];
		}
		return sum && sum == rz_read_be16(buffer + buffer_size - 2);
	}
	if (buffer[0] != 254 && buffer[0] != 255) {
		return false;
	}
	// GnuPG stub, the secret key is on a smartcard or was not exported
	if (buffer_size >= 7 && !buffer[1] && buffer[2] == 101 && !memcmp(buffer + 4, "GNU", 3)) {
		return true;
	}
	// cipher, then the S2K type and its hash, version 6 has a size byte before each
	size_t cipher = version == 6 ? 2 : 1;
	size_t s2k = version == 6 ? 4 : 2;
	if (s2k + 2 > buffer_size || buffer[cipher] < 1 || buffer[cipher] > 13) {
		return false;
	}
	switch (buffer[s2k]) {
	case 0:
	case 1:
	case 3:
		return buffer[s2k + 1] >= 1 && buffer[s2k + 1] <= 14;
	default:
		return false;
	}
}

static bool pgp_has_valid_body(const ut8 *body, size_t body_size, bool is_secret) {
	// version, creation time, algorithm, and for version 6 the size of the key material
	if (body_size < 10 || (body[0] != 4 && body[0] != 6)) {
		return false;
	}
	size_t offset = body[0] == 6 ? 10 : 6;
	size_t size = pgp_key_material_size(body[5], body + offset, body_size - offset);
	if (!size || (body[0] == 6 && rz_read_be32(body + 6) != size)) {
		return false;
	}
	offset += size;
	if (!is_secret) {
		return offset == body_size;
	}
	return pgp_has_valid_secret(body[0], body + offset, body_size - offset);
}

// The decoded start of an armored block has to be a key of the same kind as the block.
static bool pgp_armor_is_key(const ut8 *packet, bool is_secret) {
	ut8 tag = 0;
	size_t header_size = 0;
	size_t body_size = 0;
	if (!pgp_read_header(packet, &tag, &header_size, &body_size)) {
		return false;
	}
	ut8 version = packet[header_size];
	return pgp_is_secret(tag) == is_secret && (version == 4 || version == 6);
}

static RzSearchHit *pgp_armor_find(ut64 address, const ut8 *buffer, size_t buffer_size) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pgp_armor_lines); i++) {
		const char *begin = pgp_armor_lines[i][0];
		const char *end = pgp_armor_lines[i][1];
		const char *kind = pgp_armor_lines[i][2];
		bool is_secret = !strcmp(kind, "secret");
		size_t begin_size = strlen(begin);
		size_t end_size = strlen(end);
		if (buffer_size <= begin_size || memcmp(buffer, begin, begin_size)) {
			continue;
		}

		// armor headers are not Base64, the first line that decodes starts the key
		ut8 packet[PGP_ARMOR_PACKET_SIZE + 1];
		bool decoded = false;
		bool has_key = false;
		for (size_t offset = begin_size + 1; offset + end_size <= buffer_size; offset++) {
			if (buffer[offset - 1] != '\n') {
				continue;
			}
			if (!memcmp(buffer + offset, end, end_size)) {
				if (!has_key) {
					return NULL;
				}
				return pgp_hit_new(address, offset + end_size, kind);
			}
			if (buffer[offset] == '-') {
				// another block starts, this one has no end
				break;
			}
			if (decoded || buffer_size - offset < PGP_ARMOR_LINE_SIZE) {
				continue;
			}
			const char *line = (const char *)buffer + offset;
			st64 size = rz_base64_decode(packet, line, PGP_ARMOR_LINE_SIZE);
			if (size == PGP_ARMOR_PACKET_SIZE) {
				decoded = true;
				has_key = pgp_armor_is_key(packet, is_secret);
			}
		}
	}
	return NULL;
}

static RzSearchHit *pgp_find(ut64 address, const ut8 *buffer, size_t buffer_size) {
	if (buffer_size < PGP_SEARCH_MIN_LENGTH) {
		return NULL;
	}
	if (buffer[0] == '-') {
		return pgp_armor_find(address, buffer, buffer_size);
	}

	ut8 tag = 0;
	size_t header_size = 0;
	size_t body_size = 0;
	if (!pgp_read_header(buffer, &tag, &header_size, &body_size) ||
		body_size > buffer_size - header_size ||
		!pgp_has_valid_body(buffer + header_size, body_size, pgp_is_secret(tag))) {
		return NULL;
	}

	const char *kind = NULL;
	switch (tag) {
	case PGP_TAG_SECRET_KEY:
		kind = "secret";
		break;
	case PGP_TAG_PUBLIC_KEY:
		kind = "public";
		break;
	case PGP_TAG_SECRET_SUBKEY:
		kind = "secret subkey";
		break;
	default:
		kind = "public subkey";
		break;
	}
	return pgp_hit_new(address, header_size + body_size, kind);
}
