// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"
#include <rz_util/ht_uu.h>

#define RESOURCE_IS_DIRECTORY   0x80000000 ///< OffsetToData points to a directory, not to a data entry
#define RESOURCE_NAME_IS_STRING 0x80000000 ///< Name is an offset to a string, not an id
#define RESOURCE_OFFSET_MASK    0x7fffffff
#define RESOURCE_ID_MASK        0xffff
#define RESOURCE_LANG_MASK      0x3ff ///< primary language of a language id
#define FIXED_FILE_INFO_MAGIC   0xFEEF04BD ///< dwSignature of VS_FIXEDFILEINFO

/**
 * \brief Frees a resource
 */
static void resource_free(RZ_NULLABLE RZ_OWN PeResource *rs) {
	if (!rs) {
		return;
	}
	free(rs->name);
	free(rs->timestr);
	free(rs->data);
	free(rs->type);
	free(rs->language);
	free(rs);
}

/**
 * \brief Reads a resource directory table
 * \param b The buffer
 * \param offset The offset of the table, moved past it
 * \param dir The table to fill
 * \return true on success, false when the buffer ends before the table
 */
static bool read_image_resource_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT Pe_image_resource_directory *dir) {
	return rz_buf_read_le32_offset(b, offset, &dir->Characteristics) &&
		rz_buf_read_le32_offset(b, offset, &dir->TimeDateStamp) &&
		rz_buf_read_le16_offset(b, offset, &dir->MajorVersion) &&
		rz_buf_read_le16_offset(b, offset, &dir->MinorVersion) &&
		rz_buf_read_le16_offset(b, offset, &dir->NumberOfNamedEntries) &&
		rz_buf_read_le16_offset(b, offset, &dir->NumberOfIdEntries);
}

/**
 * \brief Reads the root of the resource directory
 * \param bin The PE object
 * \param buf The buffer
 * \return true when the file has a resource directory, false otherwise
 */
RZ_IPI bool PE_(bin_pe_init_resource)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_val_if_fail(bin && bin->data_directory, false);
	const PE_(image_data_directory) *resource_dir = &bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_RESOURCE];
	ut64 resource_dir_paddr = PE_(bin_pe_rva_to_paddr)(bin, resource_dir->VirtualAddress);
	if (!resource_dir_paddr) {
		return false;
	}
	bin->resources = rz_list_newf((RzListFree)resource_free);
	bin->resource_directory = RZ_NEW0(Pe_image_resource_directory);
	if (!bin->resources || !bin->resource_directory) {
		return false;
	}
	ut64 offset = resource_dir_paddr;
	if (!read_image_resource_directory(buf, &offset, bin->resource_directory)) {
		RZ_LOG_INFO("pe: cannot read the resource directory\n");
		RZ_FREE(bin->resource_directory);
		return false;
	}
	bin->resource_directory_offset = resource_dir_paddr;
	return true;
}

static void var_free(RZ_NULLABLE RZ_OWN Var *var) {
	if (!var) {
		return;
	}
	free(var->szKey);
	free(var->Value);
	free(var);
}

static void var_file_info_free(RZ_NULLABLE RZ_OWN VarFileInfo *var_file_info) {
	if (!var_file_info) {
		return;
	}
	free(var_file_info->szKey);
	for (ut32 i = 0; var_file_info->Children && i < var_file_info->numOfChildren; i++) {
		var_free(var_file_info->Children[i]);
	}
	free(var_file_info->Children);
	free(var_file_info);
}

static void string_free(RZ_NULLABLE RZ_OWN String *string) {
	if (!string) {
		return;
	}
	free(string->szKey);
	free(string->Value);
	free(string);
}

static void string_table_free(RZ_NULLABLE RZ_OWN StringTable *string_table) {
	if (!string_table) {
		return;
	}
	free(string_table->szKey);
	for (ut32 i = 0; string_table->Children && i < string_table->numOfChildren; i++) {
		string_free(string_table->Children[i]);
	}
	free(string_table->Children);
	free(string_table);
}

static void string_file_info_free(RZ_NULLABLE RZ_OWN StringFileInfo *string_file_info) {
	if (!string_file_info) {
		return;
	}
	free(string_file_info->szKey);
	for (ut32 i = 0; string_file_info->Children && i < string_file_info->numOfChildren; i++) {
		string_table_free(string_file_info->Children[i]);
	}
	free(string_file_info->Children);
	free(string_file_info);
}

static void version_info_free(RZ_NULLABLE RZ_OWN PE_VS_VERSIONINFO *version_info) {
	if (!version_info) {
		return;
	}
	free(version_info->szKey);
	free(version_info->Value);
	var_file_info_free(version_info->varFileInfo);
	string_file_info_free(version_info->stringFileInfo);
	free(version_info);
}

/**
 * \brief Aligns an offset to 32 bits, as the version information structures are
 */
static inline ut64 align32(ut64 offset) {
	return (offset + 3) & ~(ut64)3;
}

/**
 * \brief Reads the header of the version information structures: wLength, wValueLength, wType
 * \param b The buffer
 * \param offset The offset of the header, moved past it
 * \param wLength The length of the structure, with its children
 * \param wValueLength The length of the value of the structure
 * \param wType The type of the value: 1 for text, 0 for binary
 * \return true on success, false when the buffer ends before the header or the type is invalid
 */
static bool read_version_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT ut16 *wLength, RZ_NONNULL RZ_OUT ut16 *wValueLength, RZ_NONNULL RZ_OUT ut16 *wType) {
	return rz_buf_read_le16_offset(b, offset, wLength) &&
		rz_buf_read_le16_offset(b, offset, wValueLength) &&
		rz_buf_read_le16_offset(b, offset, wType) &&
		(*wType == 0 || *wType == 1);
}

/**
 * \brief Reads the key of a version information structure and checks it
 * \param b The buffer
 * \param offset The offset of the key, moved past it
 * \param key The key to allocate and fill
 * \param expected The expected key, in UTF-16LE, or NULL to accept any key
 * \param size The size of the key
 * \return true on success, false when the key cannot be read or is not the expected one
 */
static bool read_version_key(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT ut16 **key, RZ_NULLABLE const char *expected, size_t size) {
	*key = malloc(UT16_ALIGN(size));
	return *key &&
		rz_buf_read_offset(b, offset, (ut8 *)*key, size) &&
		(!expected || !memcmp(*key, expected, size));
}

/**
 * \brief Parses a Var structure of a VarFileInfo
 * \param buf The buffer
 * \param offset The offset of the structure, moved past it
 * \return The structure, or NULL when it is invalid
 */
static RZ_OWN Var *parse_var(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset) {
	Var *var = RZ_NEW0(Var);
	if (!var) {
		return NULL;
	}
	if (!read_version_header(buf, offset, &var->wLength, &var->wValueLength, &var->wType)) {
		RZ_LOG_INFO("pe: invalid Var header\n");
		goto out_error;
	}
	if (!read_version_key(buf, offset, &var->szKey, TRANSLATION_UTF_16, TRANSLATION_UTF_16_LEN)) {
		RZ_LOG_INFO("pe: invalid Var key\n");
		goto out_error;
	}
	*offset = align32(*offset);
	// the values are pairs of language and code page identifiers
	var->numOfValues = var->wValueLength / 4;
	if (!var->numOfValues) {
		RZ_LOG_INFO("pe: the Var has no values\n");
		goto out_error;
	}
	var->Value = RZ_NEWS(ut32, var->numOfValues);
	ut64 value_offset = *offset;
	if (!var->Value || !rz_buf_read_le32_array_offset(buf, &value_offset, var->Value, var->numOfValues)) {
		RZ_LOG_INFO("pe: cannot read the values of the Var\n");
		goto out_error;
	}
	*offset += var->wValueLength;
	return var;

out_error:
	var_free(var);
	return NULL;
}

/**
 * \brief Parses a VarFileInfo structure and its Var children
 * \param buf The buffer
 * \param offset The offset of the structure, moved past it
 * \return The structure, or NULL when it is invalid
 */
static RZ_OWN VarFileInfo *parse_var_file_info(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset) {
	VarFileInfo *var_file_info = RZ_NEW0(VarFileInfo);
	if (!var_file_info) {
		return NULL;
	}
	const ut64 start = *offset;
	if (!read_version_header(buf, offset, &var_file_info->wLength, &var_file_info->wValueLength, &var_file_info->wType) ||
		var_file_info->wValueLength) {
		RZ_LOG_INFO("pe: invalid VarFileInfo header\n");
		goto out_error;
	}
	if (!read_version_key(buf, offset, &var_file_info->szKey, VARFILEINFO_UTF_16, VARFILEINFO_UTF_16_LEN)) {
		RZ_LOG_INFO("pe: invalid VarFileInfo key\n");
		goto out_error;
	}
	*offset = align32(*offset);
	while (start + var_file_info->wLength > *offset) {
		Var **tmp = realloc(var_file_info->Children, (var_file_info->numOfChildren + 1) * sizeof(*var_file_info->Children));
		if (!tmp) {
			goto out_error;
		}
		var_file_info->Children = tmp;
		if (!(var_file_info->Children[var_file_info->numOfChildren] = parse_var(buf, offset))) {
			goto out_error;
		}
		var_file_info->numOfChildren++;
		*offset = align32(*offset);
	}
	return var_file_info;

out_error:
	var_file_info_free(var_file_info);
	return NULL;
}

/**
 * \brief Parses a String structure of a StringTable: a key and a value, in UTF-16
 * \param buf The buffer
 * \param offset The offset of the structure, moved past it
 * \return The structure, or NULL when it is invalid
 */
static RZ_OWN String *parse_string(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset) {
	String *string = RZ_NEW0(String);
	if (!string) {
		return NULL;
	}
	const ut64 start = *offset;
	if (!read_version_header(buf, offset, &string->wLength, &string->wValueLength, &string->wType)) {
		RZ_LOG_INFO("pe: invalid String header\n");
		goto out_error;
	}

	// the key is a null terminated UTF-16 string, kept as bytes
	for (size_t i = 0; *offset < start + string->wLength; i++) {
		ut16 *tmp = realloc(string->szKey, (i + 1) * sizeof(ut16));
		if (!tmp) {
			goto out_error;
		}
		string->szKey = tmp;
		if (!rz_buf_read_offset(buf, offset, (ut8 *)&string->szKey[i], sizeof(ut16))) {
			RZ_LOG_INFO("pe: cannot read the key of the String\n");
			goto out_error;
		}
		string->wKeyLen += sizeof(ut16);
		if (!string->szKey[i]) {
			break;
		}
	}
	*offset = align32(*offset);

	// wValueLength counts UTF-16 characters, the value cannot go past the structure
	st64 left = (st64)string->wLength - (st64)(*offset - start);
	st64 value_size = RZ_MAX(0, RZ_MIN((st64)string->wValueLength * 2, left));
	string->wValueLength = value_size;
	string->Value = calloc(value_size + 1, 1);
	if (!string->Value || !rz_buf_read_offset(buf, offset, (ut8 *)string->Value, value_size)) {
		RZ_LOG_INFO("pe: cannot read the value of the String\n");
		goto out_error;
	}
	return string;

out_error:
	string_free(string);
	return NULL;
}

/**
 * \brief Parses a StringTable structure and its String children
 * \param buf The buffer
 * \param offset The offset of the structure, moved past it
 * \return The structure, or NULL when it is invalid or has no children
 */
static RZ_OWN StringTable *parse_string_table(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset) {
	StringTable *string_table = RZ_NEW0(StringTable);
	if (!string_table) {
		return NULL;
	}
	const ut64 start = *offset;
	if (!read_version_header(buf, offset, &string_table->wLength, &string_table->wValueLength, &string_table->wType) ||
		string_table->wValueLength) {
		RZ_LOG_INFO("pe: invalid StringTable header\n");
		goto out_error;
	}
	// the key is the language and the code page, as 8 hexadecimal digits
	if (!read_version_key(buf, offset, &string_table->szKey, NULL, EIGHT_HEX_DIG_UTF_16_LEN)) {
		RZ_LOG_INFO("pe: invalid StringTable key\n");
		goto out_error;
	}
	*offset = align32(*offset);
	while (start + string_table->wLength > *offset) {
		String **tmp = realloc(string_table->Children, (string_table->numOfChildren + 1) * sizeof(*string_table->Children));
		if (!tmp) {
			goto out_error;
		}
		string_table->Children = tmp;
		if (!(string_table->Children[string_table->numOfChildren] = parse_string(buf, offset))) {
			goto out_error;
		}
		string_table->numOfChildren++;
		*offset = align32(*offset);
	}
	if (!string_table->numOfChildren) {
		RZ_LOG_INFO("pe: the StringTable has no strings\n");
		goto out_error;
	}
	return string_table;

out_error:
	string_table_free(string_table);
	return NULL;
}

/**
 * \brief Parses a StringFileInfo structure and its StringTable children
 * \param buf The buffer
 * \param offset The offset of the structure, moved past it
 * \return The structure, or NULL when it is invalid or has no children
 */
static RZ_OWN StringFileInfo *parse_string_file_info(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset) {
	StringFileInfo *string_file_info = RZ_NEW0(StringFileInfo);
	if (!string_file_info) {
		return NULL;
	}
	const ut64 start = *offset;
	if (!read_version_header(buf, offset, &string_file_info->wLength, &string_file_info->wValueLength, &string_file_info->wType) ||
		string_file_info->wValueLength) {
		RZ_LOG_INFO("pe: invalid StringFileInfo header\n");
		goto out_error;
	}
	if (!read_version_key(buf, offset, &string_file_info->szKey, STRINGFILEINFO_UTF_16, STRINGFILEINFO_UTF_16_LEN)) {
		RZ_LOG_INFO("pe: invalid StringFileInfo key\n");
		goto out_error;
	}
	*offset = align32(*offset);
	while (start + string_file_info->wLength > *offset) {
		StringTable **tmp = realloc(string_file_info->Children, (string_file_info->numOfChildren + 1) * sizeof(*string_file_info->Children));
		if (!tmp) {
			goto out_error;
		}
		string_file_info->Children = tmp;
		if (!(string_file_info->Children[string_file_info->numOfChildren] = parse_string_table(buf, offset))) {
			goto out_error;
		}
		string_file_info->numOfChildren++;
		*offset = align32(*offset);
	}
	if (!string_file_info->numOfChildren) {
		RZ_LOG_INFO("pe: the StringFileInfo has no tables\n");
		goto out_error;
	}
	return string_file_info;

out_error:
	string_file_info_free(string_file_info);
	return NULL;
}

/**
 * \brief Reads the VS_FIXEDFILEINFO structure of a VS_VERSIONINFO
 * \param b The buffer
 * \param offset The offset of the structure, moved past it
 * \param ffi The structure to fill
 * \return true on success, false when the buffer ends before the structure
 */
static bool read_fixed_file_info(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT PE_VS_FIXEDFILEINFO *ffi) {
	return rz_buf_read_le32_offset(b, offset, &ffi->dwSignature) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwStrucVersion) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileVersionMS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileVersionLS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwProductVersionMS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwProductVersionLS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileFlagsMask) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileFlags) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileOS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileType) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileSubtype) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileDateMS) &&
		rz_buf_read_le32_offset(b, offset, &ffi->dwFileDateLS);
}

/**
 * \brief Parses the child of a VS_VERSIONINFO: a StringFileInfo or a VarFileInfo
 * \param buf The buffer
 * \param offset The offset of the child, moved past it
 * \param type 'S' for a StringFileInfo, 'V' for a VarFileInfo
 * \param version_info The structure the child is added to
 * \return true on success, false when the child is invalid
 */
static bool parse_version_info_child(RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL RZ_INOUT ut64 *offset, char type, RZ_NONNULL PE_VS_VERSIONINFO *version_info) {
	if (type == 'S') {
		version_info->stringFileInfo = parse_string_file_info(buf, offset);
		return version_info->stringFileInfo;
	}
	version_info->varFileInfo = parse_var_file_info(buf, offset);
	return version_info->varFileInfo;
}

/**
 * \brief Parses a VS_VERSIONINFO structure, the data of a version resource
 * \param buf The buffer
 * \param version_info_paddr The offset of the structure
 * \return The structure, or NULL when it is invalid
 *
 * The structure has a VS_FIXEDFILEINFO, then a StringFileInfo and a VarFileInfo, in any order.
 */
static RZ_OWN PE_VS_VERSIONINFO *parse_version_info(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 version_info_paddr) {
	PE_VS_VERSIONINFO *version_info = RZ_NEW0(PE_VS_VERSIONINFO);
	if (!version_info) {
		return NULL;
	}
	// wLength does not include the padding that aligns the next structure to 32 bits
	const ut64 start = version_info_paddr;
	ut64 offset = version_info_paddr;
	if (!read_version_header(buf, &offset, &version_info->wLength, &version_info->wValueLength, &version_info->wType)) {
		RZ_LOG_INFO("pe: invalid VS_VERSIONINFO header\n");
		goto out_error;
	}
	if (!read_version_key(buf, &offset, &version_info->szKey, VS_VERSION_INFO_UTF_16, VS_VERSION_INFO_UTF_16_LEN)) {
		goto out_error;
	}
	offset = align32(offset);
	if (version_info->wValueLength) {
		if (version_info->wValueLength != PE_VS_FIXEDFILEINFO_SIZE) {
			RZ_LOG_INFO("pe: the value of VS_VERSIONINFO is not a VS_FIXEDFILEINFO\n");
			goto out_error;
		}
		PE_VS_FIXEDFILEINFO *ffi = version_info->Value = RZ_NEW0(PE_VS_FIXEDFILEINFO);
		if (!ffi || !read_fixed_file_info(buf, &offset, ffi)) {
			RZ_LOG_INFO("pe: cannot read the VS_FIXEDFILEINFO\n");
			goto out_error;
		}
		if (ffi->dwSignature != FIXED_FILE_INFO_MAGIC) {
			RZ_LOG_INFO("pe: invalid VS_FIXEDFILEINFO signature 0x%08" PFMT32x "\n", ffi->dwSignature);
			goto out_error;
		}
		offset = align32(offset);
	}

	if (start + version_info->wLength <= offset) {
		return version_info;
	}
	// the first letter of the key of the child, after its header, tells its type
	ut64 type_offset = offset + 3 * sizeof(ut16);
	ut8 type = 0;
	if (!rz_buf_read8_offset(buf, &type_offset, &type)) {
		RZ_LOG_INFO("pe: cannot read the type of the VS_VERSIONINFO child\n");
		goto out_error;
	}
	if (type != 'S' && type != 'V') {
		RZ_LOG_INFO("pe: invalid type of the VS_VERSIONINFO child\n");
		goto out_error;
	}
	if (!parse_version_info_child(buf, &offset, type, version_info)) {
		goto out_error;
	}
	offset = align32(offset);
	if (start + version_info->wLength <= offset) {
		return version_info;
	}
	// the other child
	if (!parse_version_info_child(buf, &offset, type == 'S' ? 'V' : 'S', version_info) ||
		start + version_info->wLength > offset) {
		RZ_LOG_INFO("pe: invalid VS_VERSIONINFO children\n");
		goto out_error;
	}
	return version_info;

out_error:
	version_info_free(version_info);
	return NULL;
}

/**
 * \brief Stores the values of a Var: language and code page pairs
 */
static RZ_OWN Sdb *store_var(RZ_NONNULL const Var *var) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	char key[20];
	for (ut32 i = 0; i < var->numOfValues; i++) {
		sdb_num_set(sdb, rz_strf(key, "%" PFMT32u, i), var->Value[i]);
	}
	return sdb;
}

/**
 * \brief Stores \p child in \p parent as the namespace \p name, handing it over to \p parent
 * \param parent The sdb to store the namespace in
 * \param name The name of the namespace
 * \param child The namespace, freed by \p parent (or here when it cannot be stored)
 *
 * sdb_ns_set() takes a new reference, so the one of the creator is dropped here.
 */
static void store_ns(RZ_NONNULL Sdb *parent, RZ_NONNULL const char *name, RZ_NULLABLE RZ_OWN Sdb *child) {
	if (!child) {
		return;
	}
	sdb_ns_set(parent, name, child);
	sdb_free(child);
}

/**
 * \brief Stores the Var children of a VarFileInfo
 */
static RZ_OWN Sdb *store_var_file_info(RZ_NONNULL const VarFileInfo *var_file_info) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	char key[20];
	for (ut32 i = 0; i < var_file_info->numOfChildren; i++) {
		store_ns(sdb, rz_strf(key, "var%" PFMT32u, i), store_var(var_file_info->Children[i]));
	}
	return sdb;
}

/**
 * \brief Stores the key and the value of a String, encoded in base64
 */
static RZ_OWN Sdb *store_string(RZ_NONNULL const String *string) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	char *encoded_key = sdb_encode((const ut8 *)string->szKey, string->wKeyLen);
	char *encoded_value = sdb_encode((const ut8 *)string->Value, string->wValueLength);
	if (!encoded_key || !encoded_value) {
		free(encoded_key);
		free(encoded_value);
		sdb_free(sdb);
		return NULL;
	}
	sdb_set_owned(sdb, "key", encoded_key);
	sdb_set_owned(sdb, "value", encoded_value);
	return sdb;
}

/**
 * \brief Stores the key and the String children of a StringTable
 */
static RZ_OWN Sdb *store_string_table(RZ_NONNULL const StringTable *string_table) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	char *encoded_key = sdb_encode((const ut8 *)string_table->szKey, EIGHT_HEX_DIG_UTF_16_LEN);
	if (!encoded_key) {
		sdb_free(sdb);
		return NULL;
	}
	sdb_set_owned(sdb, "key", encoded_key);
	char key[20];
	for (ut32 i = 0; i < string_table->numOfChildren; i++) {
		store_ns(sdb, rz_strf(key, "string%" PFMT32u, i), store_string(string_table->Children[i]));
	}
	return sdb;
}

/**
 * \brief Stores the StringTable children of a StringFileInfo
 */
static RZ_OWN Sdb *store_string_file_info(RZ_NONNULL const StringFileInfo *string_file_info) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	char key[30];
	for (ut32 i = 0; i < string_file_info->numOfChildren; i++) {
		store_ns(sdb, rz_strf(key, "stringtable%" PFMT32u, i), store_string_table(string_file_info->Children[i]));
	}
	return sdb;
}

/**
 * \brief Stores the fields of a VS_FIXEDFILEINFO
 */
static RZ_OWN Sdb *store_fixed_file_info(RZ_NONNULL const PE_VS_FIXEDFILEINFO *ffi) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	sdb_num_set(sdb, "Signature", ffi->dwSignature);
	sdb_num_set(sdb, "StrucVersion", ffi->dwStrucVersion);
	sdb_num_set(sdb, "FileVersionMS", ffi->dwFileVersionMS);
	sdb_num_set(sdb, "FileVersionLS", ffi->dwFileVersionLS);
	sdb_num_set(sdb, "ProductVersionMS", ffi->dwProductVersionMS);
	sdb_num_set(sdb, "ProductVersionLS", ffi->dwProductVersionLS);
	sdb_num_set(sdb, "FileFlagsMask", ffi->dwFileFlagsMask);
	sdb_num_set(sdb, "FileFlags", ffi->dwFileFlags);
	sdb_num_set(sdb, "FileOS", ffi->dwFileOS);
	sdb_num_set(sdb, "FileType", ffi->dwFileType);
	sdb_num_set(sdb, "FileSubtype", ffi->dwFileSubtype);
	sdb_num_set(sdb, "FileDateMS", ffi->dwFileDateMS);
	sdb_num_set(sdb, "FileDateLS", ffi->dwFileDateLS);
	return sdb;
}

/**
 * \brief Stores a VS_VERSIONINFO and its children
 */
static RZ_OWN Sdb *store_version_info(RZ_NONNULL const PE_VS_VERSIONINFO *version_info) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return NULL;
	}
	if (version_info->Value) {
		store_ns(sdb, "fixed_file_info", store_fixed_file_info(version_info->Value));
	}
	if (version_info->varFileInfo) {
		store_ns(sdb, "var_file_info", store_var_file_info(version_info->varFileInfo));
	}
	if (version_info->stringFileInfo) {
		store_ns(sdb, "string_file_info", store_string_file_info(version_info->stringFileInfo));
	}
	return sdb;
}

/**
 * \brief Returns the name of the tool of a product id of the rich header
 */
static const char *known_product_id_name(ut16 id) {
	switch (id) {
	case 0: return "Unknown";
	case 1: return "Import0";
	case 2: return "Linker510";
	case 3: return "Cvtomf510";
	case 4: return "Linker600";
	case 5: return "Cvtomf600";
	case 6: return "Cvtres500";
	case 7: return "Utc11_Basic";
	case 8: return "Utc11_C";
	case 9: return "Utc12_Basic";
	case 10: return "Utc12_C";
	case 11: return "Utc12_CPP";
	case 12: return "AliasObj60";
	case 13: return "VisualBasic60";
	case 14: return "Masm613";
	case 15: return "Masm710";
	case 16: return "Linker511";
	case 17: return "Cvtomf511";
	case 18: return "Masm614";
	case 19: return "Linker512";
	case 20: return "Cvtomf512";
	case 21: return "Utc12_C_Std";
	case 22: return "Utc12_CPP_Std";
	case 23: return "Utc12_C_Book";
	case 24: return "Utc12_CPP_Book";
	case 25: return "Implib700";
	case 26: return "Cvtomf700";
	case 27: return "Utc13_Basic";
	case 28: return "Utc13_C";
	case 29: return "Utc13_CPP";
	case 30: return "Linker610";
	case 31: return "Cvtomf610";
	case 32: return "Linker601";
	case 33: return "Cvtomf601";
	case 34: return "Utc12_1_Basic";
	case 35: return "Utc12_1_C";
	case 36: return "Utc12_1_CPP";
	case 37: return "Linker620";
	case 38: return "Cvtomf620";
	case 39: return "AliasObj70";
	case 40: return "Linker621";
	case 41: return "Cvtomf621";
	case 42: return "Masm615";
	case 43: return "Utc13_LTCG_C";
	case 44: return "Utc13_LTCG_CPP";
	case 45: return "Masm620";
	case 46: return "ILAsm100";
	case 47: return "Utc12_2_Basic";
	case 48: return "Utc12_2_C";
	case 49: return "Utc12_2_CPP";
	case 50: return "Utc12_2_C_Std";
	case 51: return "Utc12_2_CPP_Std";
	case 52: return "Utc12_2_C_Book";
	case 53: return "Utc12_2_CPP_Book";
	case 54: return "Implib622";
	case 55: return "Cvtomf622";
	case 56: return "Cvtres501";
	case 57: return "Utc13_C_Std";
	case 58: return "Utc13_CPP_Std";
	case 59: return "Cvtpgd1300";
	case 60: return "Linker622";
	case 61: return "Linker700";
	case 62: return "Export622";
	case 63: return "Export700";
	case 64: return "Masm700";
	case 65: return "Utc13_POGO_I_C";
	case 66: return "Utc13_POGO_I_CPP";
	case 67: return "Utc13_POGO_O_C";
	case 68: return "Utc13_POGO_O_CPP";
	case 69: return "Cvtres700";
	case 70: return "Cvtres710p";
	case 71: return "Linker710p";
	case 72: return "Cvtomf710p";
	case 73: return "Export710p";
	case 74: return "Implib710p";
	case 75: return "Masm710p";
	case 76: return "Utc1310p_C";
	case 77: return "Utc1310p_CPP";
	case 78: return "Utc1310p_C_Std";
	case 79: return "Utc1310p_CPP_Std";
	case 80: return "Utc1310p_LTCG_C";
	case 81: return "Utc1310p_LTCG_CPP";
	case 82: return "Utc1310p_POGO_I_C";
	case 83: return "Utc1310p_POGO_I_CPP";
	case 84: return "Utc1310p_POGO_O_C";
	case 85: return "Utc1310p_POGO_O_CPP";
	case 86: return "Linker624";
	case 87: return "Cvtomf624";
	case 88: return "Export624";
	case 89: return "Implib624";
	case 90: return "Linker710";
	case 91: return "Cvtomf710";
	case 92: return "Export710";
	case 93: return "Implib710";
	case 94: return "Cvtres710";
	case 95: return "Utc1310_C";
	case 96: return "Utc1310_CPP";
	case 97: return "Utc1310_C_Std";
	case 98: return "Utc1310_CPP_Std";
	case 99: return "Utc1310_LTCG_C";
	case 100: return "Utc1310_LTCG_CPP";
	case 101: return "Utc1310_POGO_I_C";
	case 102: return "Utc1310_POGO_I_CPP";
	case 103: return "Utc1310_POGO_O_C";
	case 104: return "Utc1310_POGO_O_CPP";
	case 105: return "AliasObj710";
	case 106: return "AliasObj710p";
	case 107: return "Cvtpgd1310";
	case 108: return "Cvtpgd1310p";
	case 109: return "Utc1400_C";
	case 110: return "Utc1400_CPP";
	case 111: return "Utc1400_C_Std";
	case 112: return "Utc1400_CPP_Std";
	case 113: return "Utc1400_LTCG_C";
	case 114: return "Utc1400_LTCG_CPP";
	case 115: return "Utc1400_POGO_I_C";
	case 116: return "Utc1400_POGO_I_CPP";
	case 117: return "Utc1400_POGO_O_C";
	case 118: return "Utc1400_POGO_O_CPP";
	case 119: return "Cvtpgd1400";
	case 120: return "Linker800";
	case 121: return "Cvtomf800";
	case 122: return "Export800";
	case 123: return "Implib800";
	case 124: return "Cvtres800";
	case 125: return "Masm800";
	case 126: return "AliasObj800";
	case 127: return "PhoenixPrerelease";
	case 128: return "Utc1400_CVTCIL_C";
	case 129: return "Utc1400_CVTCIL_CPP";
	case 130: return "Utc1400_LTCG_MSIL";
	case 131: return "Utc1500_C";
	case 132: return "Utc1500_CPP";
	case 133: return "Utc1500_C_Std";
	case 134: return "Utc1500_CPP_Std";
	case 135: return "Utc1500_CVTCIL_C";
	case 136: return "Utc1500_CVTCIL_CPP";
	case 137: return "Utc1500_LTCG_C";
	case 138: return "Utc1500_LTCG_CPP";
	case 139: return "Utc1500_LTCG_MSIL";
	case 140: return "Utc1500_POGO_I_C";
	case 141: return "Utc1500_POGO_I_CPP";
	case 142: return "Utc1500_POGO_O_C";
	case 143: return "Utc1500_POGO_O_CPP";

	case 144: return "Cvtpgd1500";
	case 145: return "Linker900";
	case 146: return "Export900";
	case 147: return "Implib900";
	case 148: return "Cvtres900";
	case 149: return "Masm900";
	case 150: return "AliasObj900";
	case 151: return "Resource900";

	case 152: return "AliasObj1000";
	case 154: return "Cvtres1000";
	case 155: return "Export1000";
	case 156: return "Implib1000";
	case 157: return "Linker1000";
	case 158: return "Masm1000";

	case 170: return "Utc1600_C";
	case 171: return "Utc1600_CPP";
	case 172: return "Utc1600_CVTCIL_C";
	case 173: return "Utc1600_CVTCIL_CPP";
	case 174: return "Utc1600_LTCG_C ";
	case 175: return "Utc1600_LTCG_CPP";
	case 176: return "Utc1600_LTCG_MSIL";
	case 177: return "Utc1600_POGO_I_C";
	case 178: return "Utc1600_POGO_I_CPP";
	case 179: return "Utc1600_POGO_O_C";
	case 180: return "Utc1600_POGO_O_CPP";

	case 183: return "Linker1010";
	case 184: return "Export1010";
	case 185: return "Implib1010";
	case 186: return "Cvtres1010";
	case 187: return "Masm1010";
	case 188: return "AliasObj1010";

	case 199: return "AliasObj1100";
	case 201: return "Cvtres1100";
	case 202: return "Export1100";
	case 203: return "Implib1100";
	case 204: return "Linker1100";
	case 205: return "Masm1100";

	case 206: return "Utc1700_C";
	case 207: return "Utc1700_CPP";
	case 208: return "Utc1700_CVTCIL_C";
	case 209: return "Utc1700_CVTCIL_CPP";
	case 210: return "Utc1700_LTCG_C ";
	case 211: return "Utc1700_LTCG_CPP";
	case 212: return "Utc1700_LTCG_MSIL";
	case 213: return "Utc1700_POGO_I_C";
	case 214: return "Utc1700_POGO_I_CPP";
	case 215: return "Utc1700_POGO_O_C";
	case 216: return "Utc1700_POGO_O_CPP";

	case 219: return "Cvtres1200";
	case 220: return "Export1200";
	case 221: return "Implib1200";
	case 222: return "Linker1200";
	case 223:
		return "Masm1200";
		// Speculation
	case 224: return "AliasObj1200";

	case 237: return "Cvtres1210";
	case 238: return "Export1210";
	case 239: return "Implib1210";
	case 240: return "Linker1210";
	case 241:
		return "Masm1210";
		// Speculation
	case 242: return "Utc1810_C";
	case 243: return "Utc1810_CPP";
	case 244: return "Utc1810_CVTCIL_C";
	case 245: return "Utc1810_CVTCIL_CPP";
	case 246: return "Utc1810_LTCG_C ";
	case 247: return "Utc1810_LTCG_CPP";
	case 248: return "Utc1810_LTCG_MSIL";
	case 249: return "Utc1810_POGO_I_C";
	case 250: return "Utc1810_POGO_I_CPP";
	case 251: return "Utc1810_POGO_O_C";
	case 252: return "Utc1810_POGO_O_CPP";

	case 255: return "Cvtres1400";
	case 256: return "Export1400";
	case 257: return "Implib1400";
	case 258: return "Linker1400";
	case 259: return "Masm1400";

	case 260: return "Utc1900_C";
	case 261:
		return "Utc1900_CPP";
		// Speculation
	case 262: return "Utc1900_CVTCIL_C";
	case 263: return "Utc1900_CVTCIL_CPP";
	case 264: return "Utc1900_LTCG_C ";
	case 265: return "Utc1900_LTCG_CPP";
	case 266: return "Utc1900_LTCG_MSIL";
	case 267: return "Utc1900_POGO_I_C";
	case 268: return "Utc1900_POGO_I_CPP";
	case 269: return "Utc1900_POGO_O_C";
	case 270: return "Utc1900_POGO_O_CPP";
	default: return "Unknown";
	}
}

#define RICH_MAGIC 0x68636952 ///< "Rich", in clear text, followed by the mask
#define DANS_MAGIC 0x536E6144 ///< "DanS", xored with the mask, at the start of the header
#define RICH_MIN   0x80 ///< the rich header starts after the MS-DOS header and stub
#define RICH_CHUNK 0x1000 ///< bytes read at once when searching "Rich", a multiple of 4

/**
 * \brief Searches the "Rich" word that ends the entries of the rich header
 * \param buf The buffer
 * \param pe_offset The offset of the PE header, a multiple of 4
 * \return The offset of the last "Rich" before the PE header, or 0 when there is none
 *
 * The search goes backward in chunks: the rich header is right before the PE header, while
 * e_lfanew can put the PE header megabytes away from the start of the file.
 */
static ut64 find_rich_offset(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 pe_offset) {
	ut8 chunk[RICH_CHUNK];
	for (ut64 end = pe_offset; end > 0;) {
		const size_t size = RZ_MIN(end, sizeof(chunk));
		const ut64 start = end - size;
		ut64 offset = start;
		if (!rz_buf_read_offset(buf, &offset, chunk, size)) {
			return 0;
		}
		for (size_t pos = size; pos >= sizeof(ut32); pos -= sizeof(ut32)) {
			if (rz_read_le32(chunk + pos - sizeof(ut32)) == RICH_MAGIC) {
				return start + pos - sizeof(ut32);
			}
		}
		end = start;
	}
	return 0;
}

/**
 * \brief Reads the rich header that the Microsoft linker writes before the PE header
 * \param bin The PE object
 * \param buf The buffer
 *
 * The header is: "DanS", 3 padding words, a (comp.id, count) pair for each tool, all
 * xored with a mask, then "Rich" and the mask. The entries are added from the last one,
 * the nearest to "Rich".
 */
RZ_IPI void PE_(bin_pe_init_rich_info)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin);
	if (!bin->rich_entries) {
		bin->rich_entries = rz_list_newf(free);
	}
	bin->rich_header_offset = bin->nt_header_offset;
	const ut64 pe_offset = bin->nt_header_offset;
	if (pe_offset < 8 || pe_offset % 4) {
		return;
	}

	const ut64 rich_offset = find_rich_offset(buf, pe_offset);
	if (!rich_offset) {
		return;
	}
	ut32 mask = 0;
	ut64 offset = rich_offset + 4;
	if (!rz_buf_read_le32_offset(buf, &offset, &mask)) {
		return;
	}

	// the entries end at "Rich" and start after the padding, which is the mask itself
	ut64 entry_end = rich_offset;
	while (entry_end >= RICH_MIN + 8) {
		ut32 comp_id = 0;
		ut32 count = 0;
		offset = entry_end - 8;
		if (!rz_buf_read_le32_offset(buf, &offset, &comp_id) ||
			!rz_buf_read_le32_offset(buf, &offset, &count)) {
			break;
		}
		count ^= mask;
		if (!count || count == DANS_MAGIC) {
			break;
		}
		Pe_image_rich_entry *entry = RZ_NEW0(Pe_image_rich_entry);
		if (!entry) {
			return;
		}
		comp_id ^= mask;
		entry->timesUsed = count;
		entry->productId = comp_id >> 16;
		entry->minVersion = comp_id & 0xFFFF;
		entry->productName = known_product_id_name(entry->productId);
		rz_list_append(bin->rich_entries, entry);
		entry_end -= 8;
	}
	bin->rich_header_offset = entry_end;
}

/**
 * \brief Returns the name of the primary language of a resource
 */
static const char *resource_lang_name(ut32 id) {
	switch (id) {
	case 0x00: return "LANG_NEUTRAL";
	case 0x7f: return "LANG_INVARIANT";
	case 0x36: return "LANG_AFRIKAANS";
	case 0x1c: return "LANG_ALBANIAN ";
	case 0x01: return "LANG_ARABIC";
	case 0x2b: return "LANG_ARMENIAN";
	case 0x4d: return "LANG_ASSAMESE";
	case 0x2c: return "LANG_AZERI";
	case 0x2d: return "LANG_BASQUE";
	case 0x23: return "LANG_BELARUSIAN";
	case 0x45: return "LANG_BENGALI";
	case 0x02: return "LANG_BULGARIAN";
	case 0x03: return "LANG_CATALAN";
	case 0x04: return "LANG_CHINESE";
	case 0x1a: return "LANG_CROATIAN";
	case 0x05: return "LANG_CZECH";
	case 0x06: return "LANG_DANISH";
	case 0x65: return "LANG_DIVEHI";
	case 0x13: return "LANG_DUTCH";
	case 0x09: return "LANG_ENGLISH";
	case 0x25: return "LANG_ESTONIAN";
	case 0x38: return "LANG_FAEROESE";
	case 0x29: return "LANG_FARSI";
	case 0x0b: return "LANG_FINNISH";
	case 0x0c: return "LANG_FRENCH";
	case 0x56: return "LANG_GALICIAN";
	case 0x37: return "LANG_GEORGIAN";
	case 0x07: return "LANG_GERMAN";
	case 0x08: return "LANG_GREEK";
	case 0x47: return "LANG_GUJARATI";
	case 0x0d: return "LANG_HEBREW";
	case 0x39: return "LANG_HINDI";
	case 0x0e: return "LANG_HUNGARIAN";
	case 0x0f: return "LANG_ICELANDIC";
	case 0x21: return "LANG_INDONESIAN";
	case 0x10: return "LANG_ITALIAN";
	case 0x11: return "LANG_JAPANESE";
	case 0x4b: return "LANG_KANNADA";
	case 0x60: return "LANG_KASHMIRI";
	case 0x3f: return "LANG_KAZAK";
	case 0x57: return "LANG_KONKANI";
	case 0x12: return "LANG_KOREAN";
	case 0x40: return "LANG_KYRGYZ";
	case 0x26: return "LANG_LATVIAN";
	case 0x27: return "LANG_LITHUANIAN";
	case 0x2f: return "LANG_MACEDONIAN";
	case 0x3e: return "LANG_MALAY";
	case 0x4c: return "LANG_MALAYALAM";
	case 0x58: return "LANG_MANIPURI";
	case 0x4e: return "LANG_MARATHI";
	case 0x50: return "LANG_MONGOLIAN";
	case 0x61: return "LANG_NEPALI";
	case 0x14: return "LANG_NORWEGIAN";
	case 0x48: return "LANG_ORIYA";
	case 0x15: return "LANG_POLISH";
	case 0x16: return "LANG_PORTUGUESE";
	case 0x46: return "LANG_PUNJABI";
	case 0x18: return "LANG_ROMANIAN";
	case 0x19: return "LANG_RUSSIAN";
	case 0x4f: return "LANG_SANSKRIT";
	case 0x59: return "LANG_SINDHI";
	case 0x1b: return "LANG_SLOVAK";
	case 0x24: return "LANG_SLOVENIAN";
	case 0x0a: return "LANG_SPANISH ";
	case 0x41: return "LANG_SWAHILI";
	case 0x1d: return "LANG_SWEDISH";
	case 0x5a: return "LANG_SYRIAC";
	case 0x49: return "LANG_TAMIL";
	case 0x44: return "LANG_TATAR";
	case 0x4a: return "LANG_TELUGU";
	case 0x1e: return "LANG_THAI";
	case 0x1f: return "LANG_TURKISH";
	case 0x22: return "LANG_UKRAINIAN";
	case 0x20: return "LANG_URDU";
	case 0x43: return "LANG_UZBEK";
	case 0x2a: return "LANG_VIETNAMESE";
	case 0x3c: return "LANG_GAELIC";
	case 0x3a: return "LANG_MALTESE";
	case 0x28: return "LANG_MAORI";
	case 0x17: return "LANG_RHAETO_ROMANCE";
	case 0x3b: return "LANG_SAAMI";
	case 0x2e: return "LANG_SORBIAN";
	case 0x30: return "LANG_SUTU";
	case 0x31: return "LANG_TSONGA";
	case 0x32: return "LANG_TSWANA";
	case 0x33: return "LANG_VENDA";
	case 0x34: return "LANG_XHOSA";
	case 0x35: return "LANG_ZULU";
	case 0x8f: return "LANG_ESPERANTO";
	case 0x90: return "LANG_WALON";
	case 0x91: return "LANG_CORNISH";
	case 0x92: return "LANG_WELSH";
	case 0x93: return "LANG_BRETON";
	default: return "UNKNOWN";
	}
}

/**
 * \brief Returns the name of the type of a resource
 */
static RZ_OWN char *resource_type_name(ut32 type) {
	const char *name;
	switch (type) {
	case 1:
		name = "CURSOR";
		break;
	case 2:
		name = "BITMAP";
		break;
	case 3:
		name = "ICON";
		break;
	case 4:
		name = "MENU";
		break;
	case 5:
		name = "DIALOG";
		break;
	case 6:
		name = "STRING";
		break;
	case 7:
		name = "FONTDIR";
		break;
	case 8:
		name = "FONT";
		break;
	case 9:
		name = "ACCELERATOR";
		break;
	case 10:
		name = "RCDATA";
		break;
	case 11:
		name = "MESSAGETABLE";
		break;
	case 12:
		name = "GROUP_CURSOR";
		break;
	case 14:
		name = "GROUP_ICON";
		break;
	case 16:
		name = "VERSION";
		break;
	case 17:
		name = "DLGINCLUDE";
		break;
	case 19:
		name = "PLUGPLAY";
		break;
	case 20:
		name = "VXD";
		break;
	case 21:
		name = "ANICURSOR";
		break;
	case 22:
		name = "ANIICON";
		break;
	case 23:
		name = "HTML";
		break;
	case 24:
		name = "MANIFEST";
		break;
	default: return rz_str_newf("UNKNOWN (%" PFMT32u ")", type);
	}
	return rz_str_dup(name);
}

/**
 * \brief Reads an entry of a resource directory table
 * \param b The buffer
 * \param offset The offset of the entry, moved past it
 * \param entry The entry to fill
 * \return true on success, false when the buffer ends before the entry
 */
static bool read_image_resource_directory_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT Pe_image_resource_directory_entry *entry) {
	return rz_buf_read_le32_offset(b, offset, &entry->u1.Name) &&
		rz_buf_read_le32_offset(b, offset, &entry->u2.OffsetToData);
}

/**
 * \brief Reads a resource data entry, which locates the data of a resource
 * \param b The buffer
 * \param offset The offset of the entry, moved past it
 * \param entry The entry to fill
 * \return true on success, false when the buffer ends before the entry
 */
static bool read_image_resource_data_entry(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL RZ_OUT Pe_image_resource_data_entry *entry) {
	return rz_buf_read_le32_offset(b, offset, &entry->OffsetToData) &&
		rz_buf_read_le32_offset(b, offset, &entry->Size) &&
		rz_buf_read_le32_offset(b, offset, &entry->CodePage) &&
		rz_buf_read_le32_offset(b, offset, &entry->Reserved);
}

/**
 * \brief Reads the name of a resource: a length and UTF-16 characters, kept as ASCII
 * \param buf The buffer
 * \param offset The offset of the name
 * \return The name, or NULL when it cannot be read or has a null character
 */
static RZ_OWN char *read_resource_name(RZ_BORROW RZ_NONNULL RzBuffer *buf, ut64 offset) {
	ut16 length = 0;
	if (!rz_buf_read_le16_offset(buf, &offset, &length)) {
		return NULL;
	}
	char *name = calloc(length + 1, 1);
	if (!name) {
		return NULL;
	}
	for (ut16 i = 0; i < length; i++) {
		// only the low byte of each character is kept
		ut16 c = 0;
		if (!rz_buf_read_le16_offset(buf, &offset, &c) || !(c & 0xff)) {
			free(name);
			return NULL;
		}
		name[i] = c & 0xff;
	}
	return name;
}

/**
 * \brief Reads the versions information of a version resource and stores them in the sdb
 * \param bin The PE object
 * \param buf The buffer
 * \param data The data entry of the resource
 * \return false when the data of the resource is invalid, true otherwise
 */
static bool parse_version_resource(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const Pe_image_resource_data_entry *data) {
	ut64 data_paddr = PE_(bin_pe_rva_to_paddr)(bin, data->OffsetToData);
	if (!data_paddr) {
		RZ_LOG_INFO("pe: invalid rva of the version resource\n");
		return false;
	}
	if (data_paddr & 0x3) {
		RZ_LOG_INFO("pe: the version resource is not aligned\n");
		return false;
	}
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return false;
	}
	char key[64];
	ut32 counter = 0;
	ut64 offset = data_paddr;
	while (offset < data_paddr + data->Size && offset < bin->size) {
		PE_VS_VERSIONINFO *version_info = parse_version_info(buf, offset);
		if (!version_info) {
			break;
		}
		store_ns(sdb, rz_strf(key, "VS_VERSIONINFO%" PFMT32u, counter++), store_version_info(version_info));
		ut16 length = version_info->wLength;
		version_info_free(version_info);
		if (!length) {
			break;
		}
		offset = align32(offset + length);
	}
	store_ns(bin->kv, "vs_version_info", sdb);
	return true;
}

/**
 * \brief Creates a resource from a data entry
 * \param bin The PE object
 * \param dir The directory of the entry, for its time stamp
 * \param data The data entry, owned by the resource
 * \param type The type of the resource
 * \param language The language id of the resource
 * \param id The id of the resource, used as its name when it has none
 * \param name The name of the resource; can be NULL
 * \return The resource, or NULL on failure
 */
static RZ_OWN PeResource *resource_new(RZ_NONNULL PeObj *bin, RZ_NONNULL const Pe_image_resource_directory *dir, RZ_NONNULL RZ_OWN Pe_image_resource_data_entry *data,
	ut32 type, ut32 language, ut32 id, RZ_NULLABLE const char *name) {
	PeResource *rs = RZ_NEW0(PeResource);
	if (!rs) {
		free(data);
		return NULL;
	}
	// the time stamp is in DOS or POSIX format: the one of the file tells which one
	ut32 file_timestamp = sdb_num_get(bin->kv, "image_file_header.TimeDateStamp");
	ut32 timestamp = dir->TimeDateStamp;
	if (rz_time_stamp_is_dos_format(file_timestamp, timestamp)) {
		timestamp = rz_time_dos_time_stamp_to_posix(timestamp);
	}
	rs->timestr = rz_time_stamp_to_str(timestamp);
	rs->type = resource_type_name(type);
	rs->language = rz_str_dup(resource_lang_name(language & RESOURCE_LANG_MASK));
	rs->data = data;
	rs->name = name ? rz_str_dup(name) : rz_str_newf("%" PFMT32u, id);
	return rs;
}

/**
 * \brief Reads the entries of a resource directory and adds its resources
 * \param bin The PE object
 * \param buf The buffer
 * \param dir The directory
 * \param dir_offset The offset of the directory from the start of the resource directory
 * \param type The type of the resources: the id of the entry of the root directory
 * \param id The id of the entry of the parent directory
 * \param dirs The entries read, to stop on loops
 * \param resource_name The name of the entry of the parent directory; can be NULL
 *
 * The resource directory has three levels: the type, the name or id, and the language.
 */
static void parse_resource_directory(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf, RZ_NONNULL const Pe_image_resource_directory *dir, ut64 dir_offset,
	ut32 type, ut32 id, RZ_NONNULL HtUU *dirs, RZ_NULLABLE const char *resource_name) {
	const ut32 total = dir->NumberOfNamedEntries + dir->NumberOfIdEntries;
	const ut64 rsrc_base = bin->resource_directory_offset;
	if (total > RZ_PE_MAX_RESOURCES) {
		return;
	}
	for (ut32 index = 0; index < total; index++) {
		Pe_image_resource_directory_entry entry;
		ut64 offset = rsrc_base + dir_offset + PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY + (ut64)index * PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY;
		if (ht_uu_find(dirs, offset, NULL)) {
			break;
		}
		ht_uu_insert(dirs, offset, 1);
		if (offset > bin->size || offset + PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY > bin->size) {
			break;
		}
		if (!read_image_resource_directory_entry(buf, &offset, &entry)) {
			RZ_LOG_ERROR("pe: cannot read the resource entry\n");
			break;
		}

		if (entry.u2.OffsetToData & RESOURCE_IS_DIRECTORY) {
			// the entry is a subdirectory, which can make us loop: dirs keeps the entries read
			Pe_image_resource_directory subdir;
			ut32 subdir_offset = entry.u2.OffsetToData & RESOURCE_OFFSET_MASK;
			offset = rsrc_base + subdir_offset;
			if (!read_image_resource_directory(buf, &offset, &subdir)) {
				RZ_LOG_ERROR("pe: cannot read the resource directory\n");
				continue;
			}
			// the name is a string, at an offset from the start of the resource directory
			char *name = NULL;
			if (entry.u1.Name & RESOURCE_NAME_IS_STRING) {
				name = read_resource_name(buf, rsrc_base + (entry.u1.Name & RESOURCE_OFFSET_MASK));
			}
			parse_resource_directory(bin, buf, &subdir, subdir_offset, type, entry.u1.Name & RESOURCE_ID_MASK, dirs, name);
			free(name);
			continue;
		}

		offset = rsrc_base + entry.u2.OffsetToData;
		if (offset > bin->size || offset + PE_IMAGE_SIZEOF_RESOURCE_DATA_ENTRY > bin->size) {
			break;
		}
		Pe_image_resource_data_entry *data = RZ_NEW0(Pe_image_resource_data_entry);
		if (!data) {
			break;
		}
		if (!read_image_resource_data_entry(buf, &offset, data)) {
			RZ_LOG_ERROR("pe: cannot read the resource data entry\n");
			free(data);
			break;
		}
		if (type == PE_RESOURCE_ENTRY_VERSION && !parse_version_resource(bin, buf, data)) {
			// a version resource with invalid data is not listed
			free(data);
			continue;
		}
		// the entries of the last level are the languages of the resource
		PeResource *rs = resource_new(bin, dir, data, type, entry.u1.Name, id, resource_name);
		if (!rs) {
			break;
		}
		rz_list_append(bin->resources, rs);
	}
}

/**
 * \brief Stores the resources in the sdb of the object
 */
static void store_resource_sdb(RZ_NONNULL PeObj *bin) {
	Sdb *sdb = sdb_new0();
	if (!sdb) {
		return;
	}
	char key[64];
	ut32 index = 0;
	RzListIter *iter;
	PeResource *rs;
	rz_list_foreach (bin->resources, iter, rs) {
		sdb_set(sdb, rz_strf(key, "resource.%" PFMT32u ".timestr", index), rs->timestr);
		sdb_num_set(sdb, rz_strf(key, "resource.%" PFMT32u ".vaddr", index), PE_(bin_pe_rva_to_va)(bin, rs->data->OffsetToData));
		sdb_set(sdb, rz_strf(key, "resource.%" PFMT32u ".name", index), rs->name);
		sdb_num_set(sdb, rz_strf(key, "resource.%" PFMT32u ".size", index), rs->data->Size);
		sdb_set(sdb, rz_strf(key, "resource.%" PFMT32u ".type", index), rs->type);
		sdb_set(sdb, rz_strf(key, "resource.%" PFMT32u ".language", index), rs->language);
		index++;
	}
	store_ns(bin->kv, "pe_resource", sdb);
}

/**
 * \brief Reads the resources of the resource directory, then stores them in the sdb
 * \param bin The PE object, whose root of the resource directory is read
 * \param buf The buffer
 */
RZ_IPI void PE_(bin_pe_parse_resource)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin);
	const Pe_image_resource_directory *root = bin->resource_directory;
	if (!root) {
		return;
	}
	const ut32 total = root->NumberOfNamedEntries + root->NumberOfIdEntries;
	if (total > RZ_PE_MAX_RESOURCES) {
		RZ_LOG_ERROR("pe: too many entries in the resource directory\n");
		return;
	}
	HtUUOptions opt = { 0 };
	HtUU *dirs = ht_uu_new_opt(&opt); // to avoid infinite loops
	if (!dirs) {
		return;
	}
	const ut64 rsrc_base = bin->resource_directory_offset;
	for (ut32 index = 0; index < total; index++) {
		// the entries of the root are the types of the resources
		Pe_image_resource_directory_entry type_entry;
		ut64 offset = rsrc_base + PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY + (ut64)index * PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY;
		ht_uu_insert(dirs, offset, 1);
		if (offset > bin->size || offset + PE_IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY > bin->size) {
			break;
		}
		if (!read_image_resource_directory_entry(buf, &offset, &type_entry)) {
			RZ_LOG_ERROR("pe: cannot read the resource directory entry\n");
			break;
		}
		if (!(type_entry.u2.OffsetToData & RESOURCE_IS_DIRECTORY)) {
			continue;
		}
		Pe_image_resource_directory subdir;
		ut32 subdir_offset = type_entry.u2.OffsetToData & RESOURCE_OFFSET_MASK;
		offset = rsrc_base + subdir_offset;
		if (!read_image_resource_directory(buf, &offset, &subdir)) {
			RZ_LOG_ERROR("pe: cannot read the resource directory\n");
			continue;
		}
		parse_resource_directory(bin, buf, &subdir, subdir_offset, type_entry.u1.Name & RESOURCE_ID_MASK, 0, dirs, NULL);
	}
	ht_uu_free(dirs);
	store_resource_sdb(bin);
}
