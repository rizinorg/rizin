// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "bin_mach0.inc"

static bool mach0_check_buffer(RzBuffer *b) {
	if (rz_buf_size(b) >= 4) {
		ut8 buf[4] = { 0 };
		if (rz_buf_read_at(b, 0, buf, 4)) {
			if (!memcmp(buf, "\xce\xfa\xed\xfe", 4) ||
				!memcmp(buf, "\xfe\xed\xfa\xce", 4)) {
				return true;
			}
		}
	}
	return false;
}

static RzBinAddr *mach0_binsym(RzBinFile *bf, RzBinSpecialSymbol sym) {
	ut64 addr;
	RzBinAddr *ret = NULL;
	switch (sym) {
	case RZ_BIN_SPECIAL_SYMBOL_MAIN:
		addr = MACH0_(get_main)(bf->o->bin_obj);
		if (addr == UT64_MAX || !(ret = RZ_NEW0(RzBinAddr))) {
			return NULL;
		}
		// if (bf->o->info && bf->o->info->bits == 16) {
		//  align for thumb
		ret->vaddr = ((addr >> 1) << 1);
		//}
		ret->paddr = mach0_vaddr_to_file_paddr(bf, ret->vaddr);
		break;
	default:
		break;
	}
	return ret;
}

static ut64 mach0_size(RzBinFile *bf) {
	ut64 off = 0;
	ut64 len = 0;
	if (!bf->o->sections) {
		void **iter;
		RzBinSection *section;
		bf->o->sections = mach0_sections(bf);
		rz_pvector_foreach (bf->o->sections, iter) {
			section = *iter;
			if (section->paddr > off) {
				off = section->paddr;
				len = section->size;
			}
		}
	}
	return off + len;
}

RzBinPlugin rz_bin_plugin_mach0 = {
	.name = "mach0",
	.desc = "Mach-O (Mach Object)",
	.license = "LGPL3",
	.author = "pancake",
	.get_sdb = &mach0_get_sdb,
	.load_buffer = &mach0_load_buffer,
	.destroy = &mach0_destroy,
	.check_buffer = &mach0_check_buffer,
	.baddr = &mach0_baddr,
	.binsym = &mach0_binsym,
	.entries = &mach0_entries,
	.signature = &mach0_entitlements,
	.virtual_files = &mach0_virtual_files,
	.maps = &mach0_maps,
	.sections = &mach0_sections,
	.symbols = &mach0_symbols,
	.imports = &mach0_imports,
	.size = &mach0_size,
	.info = &mach0_info,
	.bin_structure = &mach0_structure,
	.fields = &mach0_fields,
	.libs = &mach0_libs,
	.relocs = &mach0_relocs,
	.create = &mach0_create,
	.classes = &mach0_classes,
	.section_type_to_string = &MACH0_(section_type_to_string),
	.section_flag_to_rzlist = &MACH0_(section_flag_to_rzlist)
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_mach0,
	.version = RZ_VERSION
};
#endif
