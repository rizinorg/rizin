// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

/* based on @santitox patch */
#include <rz_egg.h>

#define DEFAULT_XOR_KEY "0xFF"

static RzBuffer *build(RzEgg *egg) {
	RzBuffer *buf, *sc;
	ut8 aux[32], nkey;
	const char *default_key = DEFAULT_XOR_KEY;
	char *key = rz_egg_option_get(egg, "key");

	if (!key || !*key) {
		free(key);
		key = rz_str_dup(default_key);
		eprintf("XOR key not provided. Using (%s) as the key\n", key);
	}
	ut64 raw_key = rz_num_math(NULL, key);
	if (raw_key != (raw_key & 0xff)) {
		raw_key &= 0xff;
		RZ_LOG_WARN("xor key wrapped to (%u)\n", (unsigned int)raw_key);
	}
	nkey = (ut8)raw_key;
	if (nkey == 0) {
		eprintf("Invalid key (%s)\n", key);
		free(key);
		return NULL;
	}
	if (egg->arch != RZ_SYS_ARCH_X86) {
		RZ_LOG_ERROR("egg: xor encoder is only supported on x86\n");
		free(key);
		return NULL;
	}
	if (rz_buf_size(egg->bin) > 240) { // XXX
		eprintf("shellcode is too long :(\n");
		free(key);
		return NULL;
	}
	sc = egg->bin; // hack
	if (!rz_buf_size(sc)) {
		eprintf("No shellcode found!\n");
		free(key);
		return NULL;
	}

	for (size_t i = 0; i < rz_buf_size(sc); i++) {
		// eprintf ("%02x -> %02x\n", sc->buf[i], sc->buf[i] ^nkey);
		ut8 tmp;
		if (!rz_buf_read8_at(sc, i, &tmp)) {
			free(key);
			return NULL;
		}

		if ((tmp ^ nkey) == 0) {
			eprintf("This xor key generates null bytes. Try again.\n");
			free(key);
			return NULL;
		}
	}

	buf = rz_buf_new_with_bytes(NULL, 0);
	sc = rz_buf_new_with_bytes(NULL, 0);

	// TODO: alphanumeric? :D
	// This is the x86-32/64 xor encoder
	rz_buf_append_buf(sc, egg->bin);
	if (egg->arch == RZ_SYS_ARCH_X86) {
#define STUBLEN 18
		ut8 stub[STUBLEN] =
			"\xe8\xff\xff\xff\xff" // call $$+4
			"\xc0" // ffc0 = inc eax (preserves exact ecx length)
			"\x5e" // pop esi
			"\x48\x83\xc6\x0d" // add rsi, 0x0d (dec eax; add esi, 0x0d on x86-32)
			// loop0:
			"\x30\x1e" // xor [rsi], bl / xor [esi], bl
			"\x48\xff\xc6" // inc rsi (dec eax; inc esi on x86-32)
			"\xe2\xf9"; // loop loop0
		ut64 sc_sz = rz_buf_size(sc);
		size_t aux_len = 0;
		// ecx = length (avoid sign-extending imm8 >= 0x80 into rcx/ecx)
		if (sc_sz <= 0x7f) {
			aux[aux_len++] = 0x6a; // push imm8
			aux[aux_len++] = (ut8)sc_sz;
			aux[aux_len++] = 0x59; // pop ecx
		} else {
			aux[aux_len++] = 0x31; // xor ecx, ecx
			aux[aux_len++] = 0xc9;
			aux[aux_len++] = 0xb1; // mov cl, imm8
			aux[aux_len++] = (ut8)sc_sz;
		}
		// bl = key
		aux[aux_len++] = 0x6a; // push key
		aux[aux_len++] = nkey;
		aux[aux_len++] = 0x5b; // pop ebx
		rz_buf_set_bytes(buf, aux, aux_len);

		rz_buf_append_bytes(buf, stub, STUBLEN);

		for (size_t i = 0; i < rz_buf_size(sc); i++) {
			ut8 v;
			if (!rz_buf_read8_at(sc, i, &v)) {
				rz_buf_free(buf);
				rz_buf_free(sc);
				free(key);
				return NULL;
			}

			v ^= nkey;
			rz_buf_write_at(sc, i, &v, sizeof(v));
		}
		rz_buf_append_buf(buf, sc);
	}
	rz_buf_free(sc);
	free(key);
	return buf;
}

// TODO: rename plugin to run
RzEggPlugin rz_egg_plugin_xor = {
	.name = "xor",
	.type = RZ_EGG_PLUGIN_ENCODER,
	.desc = "xor encoder for shellcode",
	.build = (void *)build
};

#if 0
#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_EGG,
	.data = &rz_egg_plugin_xor,
	.version = RZ_VERSION
};
#endif
#endif
