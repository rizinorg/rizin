// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#define RZ_BIN_MACH064 1
#include "bin_mach0.inc"

#include "objc/mach064_classes.h"
#include "../format/mach0/kernelcache.h"

static bool mach064_check_buffer(RzBuffer *b) {
	ut8 buf[4] = { 0 };
	if (rz_buf_size(b) > 4) {
		rz_buf_read_at(b, 0, buf, sizeof(buf));
		if (!memcmp(buf, "\xfe\xed\xfa\xcf", 4)) {
			return true;
		}
		if (!memcmp(buf, "\xcf\xfa\xed\xfe", 4)) {
			return !rz_xnu_kernelcache_buf_is_kernelcache(b);
		}
	}
	return false;
}

static RzBinAddr *mach064_binsym(RzBinFile *bf, RzBinSpecialSymbol sym) {
	ut64 addr;
	RzBinAddr *ret = NULL;
	switch (sym) {
	case RZ_BIN_SPECIAL_SYMBOL_MAIN:
		addr = MACH0_(get_main)(bf->o->bin_obj);
		if (!addr || addr == UT64_MAX || !(ret = RZ_NEW0(RzBinAddr))) {
			return NULL;
		}
		ret->vaddr = addr;
		ret->paddr = mach0_vaddr_to_file_paddr(bf, addr);
		break;
	default:
		break;
	}
	return ret;
}

RzBinPlugin rz_bin_plugin_mach064 = {
	.name = "mach064",
	.desc = "Mach-O 64-bit",
	.license = "LGPL3",
	.author = "nibble",
	.get_sdb = &mach0_get_sdb,
	.load_buffer = &mach0_load_buffer,
	.destroy = &mach0_destroy,
	.check_buffer = &mach064_check_buffer,
	.baddr = &mach0_baddr,
	.binsym = &mach064_binsym,
	.entries = &mach0_entries,
	.virtual_files = &mach0_virtual_files,
	.maps = &mach0_maps,
	.sections = &mach0_sections,
	.signature = &mach0_entitlements,
	.symbols = &mach0_symbols,
	.imports = &mach0_imports,
	.info = &mach0_info,
	.libs = &mach0_libs,
	.bin_structure = &mach0_structure,
	.relocs = &mach0_relocs,
	.fields = &mach0_fields,
	.create = &mach0_create_64,
	.classes = &mach0_classes,
	.section_type_to_string = MACH0_(section_type_to_string),
	.section_flag_to_rzlist = MACH0_(section_flag_to_rzlist),
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_mach064,
	.version = RZ_VERSION
};
#endif
