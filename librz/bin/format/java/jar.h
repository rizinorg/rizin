// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_JAVA_JAR_H
#define RZ_BIN_JAVA_JAR_H

#include <rz_bin.h>
#include <rz_util/ht_su.h>
#include "class_bin.h"

#define RZ_JAR_VFILE_CLASSES   "jar.classes"
#define RZ_JAR_VFILE_RESOURCES "jar.resources"

typedef struct rz_bin_jar_class_entry_t {
	char *archive_path; ///< Path inside the JAR archive
	char *internal_name; ///< JVM internal class name (e.g. "pkg/Foo")
	ut64 vaddr; ///< Base virtual address in jar.classes
	ut64 size; ///< Uncompressed .class size in bytes
	RzBinJavaClass *jclass; ///< Parsed Java class object (offsets shifted by vaddr)
} RzBinJarClassEntry;

typedef struct rz_bin_jar_resource_entry_t {
	char *archive_path; ///< Path inside the JAR archive
	ut64 vaddr; ///< Virtual address in jar.resources, or UT64_MAX if unmapped
	ut64 size; ///< Uncompressed size in bytes
	ut64 compressed_size; ///< Compressed size in archive
	bool mapped; ///< True when payload bytes are mapped in resources_buf
} RzBinJarResourceEntry;

typedef struct rz_bin_jar_t {
	RzPVector /*<RzBinJarClassEntry *>*/ *classes; ///< Loaded classes sorted by vaddr ascending
	RzPVector /*<RzBinJarResourceEntry *>*/ *resources; ///< Non-class archive entries
	char *main_class; ///< Internal class name from META-INF/MANIFEST.MF Main-Class
	RzBuffer *classes_buf; ///< Contiguous uncompressed .class data for jar.classes vfile
	RzBuffer *resources_buf; ///< Contiguous uncompressed resource data for jar.resources vfile
	ut64 classes_vaddr; ///< Base virtual address for jar.classes
	ut64 resources_vaddr; ///< Base virtual address for jar.resources
	HtSU *method_offsets; ///< "internal_class\x1fmethod\x1fdesc" -> code vaddr
	HtSU *field_offsets; ///< "internal_class\x1ffield\x1fdesc" -> field vaddr
	HtSU *class_names; ///< Set of internal class names defined inside the JAR
} RzBinJar;

RZ_API bool rz_bin_jar_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_API RZ_OWN RzBinJar *rz_bin_jar_new_buf(RZ_NONNULL RzBuffer *buf, ut64 loadaddr, RZ_NONNULL Sdb *kv);
RZ_API void rz_bin_jar_free(RZ_NULLABLE RzBinJar *jar);

RZ_API RZ_BORROW RzBinJavaClass *rz_bin_jar_class_at(RZ_NONNULL const RzBinJar *jar, ut64 addr);
RZ_API RZ_BORROW RzBinJavaClass *rz_bin_jar_main_class(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN char *rz_bin_jar_parse_manifest_main_class(RZ_NONNULL const ut8 *data, size_t len);

RZ_API RZ_OWN RzPVector /*<RzBinVirtualFile *>*/ *rz_bin_jar_virtual_files(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinMap *>*/ *rz_bin_jar_maps(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinSection *>*/ *rz_bin_jar_sections(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinSymbol *>*/ *rz_bin_jar_symbols(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinImport *>*/ *rz_bin_jar_imports(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinClass *>*/ *rz_bin_jar_classes(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinString *>*/ *rz_bin_jar_strings(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinTrycatch *>*/ *rz_bin_jar_trycatch(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzBinSourceLineInfo *rz_bin_jar_lines(RZ_NONNULL const RzBinJar *jar, st64 shift);
RZ_API RZ_OWN RzPVector /*<RzBinResource *>*/ *rz_bin_jar_resources(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<char *>*/ *rz_bin_jar_libraries(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzPVector /*<RzBinAddr *>*/ *rz_bin_jar_entrypoints(RZ_NONNULL const RzBinJar *jar);
RZ_API RZ_OWN RzBinAddr *rz_bin_jar_resolve_symbol(RZ_NONNULL const RzBinJar *jar, RzBinSpecialSymbol resolve);
RZ_API ut64 rz_bin_jar_resolve_offset_at(RZ_NONNULL const RzBinJar *jar, ut64 addr, int type, st32 idx);
RZ_API RZ_OWN char *rz_bin_jar_enrich_asm(RZ_NONNULL const RzBinJar *jar, ut64 addr, RZ_NONNULL const char *asm_str, int asm_len);

#endif /* RZ_BIN_JAVA_JAR_H */
