// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_DOTNET_APPHOST_H
#define RZ_BIN_DOTNET_APPHOST_H

#include <rz_types.h>
#include <rz_util.h>
#include <rz_vector.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DOTNET_APPHOST_MAX_FILES               4096U
#define DOTNET_APPHOST_MAX_PATH_LEN            1024U
#define DOTNET_APPHOST_MAX_EXTRACT_BYTES       (128ULL * 1024U * 1024U)
#define DOTNET_APPHOST_MAX_TOTAL_EXTRACT_BYTES (256ULL * 1024U * 1024U)

typedef enum {
	DOTNET_BUNDLE_FILE_UNKNOWN = 0,
	DOTNET_BUNDLE_FILE_ASSEMBLY = 1,
	DOTNET_BUNDLE_FILE_NATIVE_BINARY = 2,
	DOTNET_BUNDLE_FILE_DEPS_JSON = 3,
	DOTNET_BUNDLE_FILE_RUNTIME_CONFIG_JSON = 4,
	DOTNET_BUNDLE_FILE_SYMBOLS = 5,
} DotNetBundleFileType;

typedef struct {
	ut64 offset;
	ut64 size;
	ut64 compressed_size;
	ut8 type;
	char *relative_path;
} DotNetBundleEntry;

typedef struct {
	ut64 header_offset;
	ut32 major_version;
	ut32 minor_version;
	ut32 file_count;
	ut64 flags;
	ut64 deps_json_offset;
	ut64 deps_json_size;
	ut64 runtimeconfig_offset;
	ut64 runtimeconfig_size;
	char *bundle_id;
	RzPVector /*<DotNetBundleEntry *>*/ *entries;
} DotNetAppHostBundle;

RZ_IPI const char *rz_bin_dotnet_apphost_file_type_str(ut8 type);
RZ_IPI bool rz_bin_dotnet_apphost_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI void rz_bin_dotnet_apphost_free(RZ_NULLABLE DotNetAppHostBundle *bundle);
RZ_IPI RZ_OWN DotNetAppHostBundle *rz_bin_dotnet_apphost_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_dotnet_apphost_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const DotNetBundleEntry *entry, ut64 max_extract_bytes);

#ifdef __cplusplus
}
#endif

#endif /* RZ_BIN_DOTNET_APPHOST_H */
