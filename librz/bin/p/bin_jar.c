// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>

#include "../format/java/jar.h"

#define rz_bin_file_get_jar(bf) ((RzBinJar *)((bf) && (bf)->o ? (bf)->o->bin_obj : NULL))

static RzBinInfo *jar_info(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar) {
		return NULL;
	}
	RzBinInfo *binfo = RZ_NEW0(RzBinInfo);
	if (!binfo) {
		return NULL;
	}
	RzBinJavaClass *mc = rz_bin_jar_main_class(jar);
	binfo->lang = mc ? rz_bin_java_class_language(mc) : "java";
	binfo->file = rz_str_dup(bf->file);
	binfo->type = rz_str_dup("JAVA ARCHIVE");
	binfo->bclass = mc ? rz_bin_java_class_version(mc) : rz_str_dup("JAR");
	binfo->has_va = true;
	binfo->rclass = rz_str_dup("jar");
	binfo->os = rz_str_dup("any");
	binfo->subsystem = rz_str_dup("any");
	binfo->machine = rz_str_dup("jvm");
	binfo->arch = rz_str_dup("java");
	binfo->bits = 32;
	binfo->big_endian = true;
	binfo->dbg_info = mc ? rz_bin_java_class_debug_info(mc) : 0;
	return binfo;
}

static bool jar_load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	RzBinJar *jar = rz_bin_jar_new_buf(buf, 0, sdb);
	if (!jar) {
		return false;
	}
	obj->bin_obj = jar;
	return true;
}

static void jar_destroy(RzBinFile *bf) {
	rz_bin_jar_free(rz_bin_file_get_jar(bf));
}

static bool jar_check_buffer(RzBuffer *buf) {
	return rz_bin_jar_check_buffer(buf);
}

static ut64 jar_baddr(RzBinFile *bf) {
	return 0;
}

static RzPVector /*<RzBinVirtualFile *>*/ *jar_virtual_files(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_virtual_files(jar) : NULL;
}

static RzPVector /*<RzBinMap *>*/ *jar_maps(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_maps(jar) : NULL;
}

static RzPVector /*<RzBinSection *>*/ *jar_sections(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_sections(jar) : NULL;
}

static RzPVector /*<RzBinSymbol *>*/ *jar_symbols(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_symbols(jar) : NULL;
}

static RzPVector /*<RzBinImport *>*/ *jar_imports(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_imports(jar) : NULL;
}

static RzPVector /*<RzBinClass *>*/ *jar_classes(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_classes(jar) : NULL;
}

static RzPVector /*<RzBinString *>*/ *jar_strings(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_strings(jar) : NULL;
}

static RzPVector /*<RzBinTrycatch *>*/ *jar_trycatch(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar) {
		return NULL;
	}
	RzPVector *ret = rz_bin_jar_trycatch(jar);
	st64 shift = bf && bf->o ? bf->o->baddr_shift : 0;
	if (ret && shift != 0) {
		void **it;
		rz_pvector_foreach (ret, it) {
			RzBinTrycatch *tc = *it;
			tc->source += (ut64)shift;
			tc->from += (ut64)shift;
			tc->to += (ut64)shift;
			tc->handler += (ut64)shift;
		}
	}
	return ret;
}

static RZ_OWN RzBinSourceLineInfo *jar_lines(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar) {
		return NULL;
	}
	st64 shift = bf && bf->o ? bf->o->baddr_shift : 0;
	return rz_bin_jar_lines(jar, shift);
}

static RzPVector /*<RzBinResource *>*/ *jar_resources(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar) {
		return NULL;
	}
	RzPVector *ret = rz_bin_jar_resources(jar);
	st64 shift = bf && bf->o ? bf->o->baddr_shift : 0;
	if (ret && shift != 0) {
		void **it;
		rz_pvector_foreach (ret, it) {
			RzBinResource *res = *it;
			if (res->vaddr != UT64_MAX) {
				res->vaddr += (ut64)shift;
			}
		}
	}
	return ret;
}

static RzPVector /*<char *>*/ *jar_libs(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_libraries(jar) : NULL;
}

static RzBinAddr *jar_binsym(RzBinFile *bf, RzBinSpecialSymbol sym) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_resolve_symbol(jar, sym) : NULL;
}

static RzPVector /*<RzBinAddr *>*/ *jar_entrypoints(RzBinFile *bf) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	return jar ? rz_bin_jar_entrypoints(jar) : NULL;
}

static int jar_demangle_type(const char *str) {
	return RZ_BIN_LANGUAGE_JAVA;
}

static ut64 jar_get_offset_at(RzBinFile *bf, ut64 addr, int type, int idx) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar || idx < 0) {
		return UT64_MAX;
	}
	st64 shift = bf && bf->o ? bf->o->baddr_shift : 0;
	ut64 off = rz_bin_jar_resolve_offset_at(jar, addr - (ut64)shift, type, idx);
	return off == UT64_MAX ? UT64_MAX : off + (ut64)shift;
}

static char *jar_enrich_asm(RzBinFile *bf, ut64 addr, const char *asm_str, int asm_len) {
	RzBinJar *jar = rz_bin_file_get_jar(bf);
	if (!jar) {
		return NULL;
	}
	st64 shift = bf && bf->o ? bf->o->baddr_shift : 0;
	return rz_bin_jar_enrich_asm(jar, addr - (ut64)shift, asm_str, asm_len);
}

RzBinPlugin rz_bin_plugin_jar = {
	.name = "jar",
	.desc = "Java Archive (JAR) multi-class binary",
	.license = "LGPL3",
	.author = "doomedraven",
	.load_buffer = &jar_load_buffer,
	.destroy = &jar_destroy,
	.check_buffer = &jar_check_buffer,
	.baddr = &jar_baddr,
	.virtual_files = &jar_virtual_files,
	.maps = &jar_maps,
	.binsym = &jar_binsym,
	.entries = &jar_entrypoints,
	.sections = &jar_sections,
	.symbols = &jar_symbols,
	.imports = &jar_imports,
	.strings = &jar_strings,
	.trycatch = &jar_trycatch,
	.lines = &jar_lines,
	.resources = &jar_resources,
	.get_offset_at = &jar_get_offset_at,
	.enrich_asm = &jar_enrich_asm,
	.info = &jar_info,
	.libs = &jar_libs,
	.classes = &jar_classes,
	.demangle_type = &jar_demangle_type,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_jar,
	.version = RZ_VERSION
};
#endif
