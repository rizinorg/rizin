// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2016 jfrankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
/* credits to IDA for the flirt tech */
/* original cpp code from Rheax <rheaxmascot@gmail.com> */
/* thanks LemonBoy for the improved research on rheax original work */
/* more information on flirt https://www.hex-rays.com/products/ida/tech/flirt/in_depth.shtml */

/*
   Flirt file format
   =================
   High level layout:
   After the v5 header, there might be two more header fields depending of the version.
   If version == 6 or version == 7, there is one more header field.
   If version == 8 or version == 9, there is two more header field.
   See idasig_v* structs for their description.
   Next there is the non null terminated library name of library_name_len length.
   Next see Parsing below.

   Endianness:
   All multi bytes values are stored in little endian form in the headers.
   For the rest of the file they are stored in big endian form.

   Parsing:
   - described headers
   - library name, not null terminated, length of library_name_len.

   parse_tree (cf. parse_tree):
   - read number of initial root nodes: 1 byte if strictly inferior to 127 otherwise 2 bytes,
   stored in big endian mode, and the most significant bit isn't used. cf. read_multiple_bytes().
   if 0, this is a leaf, goto leaf (cf. parse_leaf). else continue parsing (cf. parse_tree).

   - for number of root node do:
    - read node length, one unsigned byte (the pattern size in this node) (cf. read_node_length)
    - read node variant mask (bit array) (cf. read_node_variant_mask):
      if node length < 0x10 read up to two bytes. cf. read_max_2_bytes
      if node length < 0x20 read up to five bytes. cf. read_multiple_bytes
    - read non-variant bytes (cf. read_node_bytes)
    - goto parse_tree

   leaf (cf. parse_leaf):
   - read crc length, 1 byte
   - read crc value, 2 bytes
   module:
    - read total module length:
      if version >= 9 read up to five bytes, cf. read_multiple_bytes
      else read up to two bytes, cf. read_max_2_bytes
    - read module public functions (cf. read_module_public_functions):
    same crc:
      public function name:
	- read function offset:
	  if version >= 9 read up to five bytes, cf. read_multiple_bytes
	  else read up to two bytes, cf. read_max_2_bytes
	- if current byte < 0x20, read it : this is a function flag, see IDASIG_FUNCTION* defines
	- read function name until current byte < 0x20
	- read parsing flag, 1 byte
	- if flag & IDASIG_PARSE_MORE_PUBLIC_NAMES: goto public function name
	- if flag & IDASIG_PARSE_READ_TAIL_BYTES, read tail bytes, cf. read_module_tail_bytes:
	  - if version >= 8: read number of tail bytes, else suppose one
	  - for number of tail bytes do:
	    - read tail byte offset:
	      if version >= 9 read up to five bytes, cf. read_multiple_bytes
	      else read up to two bytes, cf. read_max_2_bytes
	    - read tail byte value, one byte

	- if flag & IDASIG_PARSE_READ_REFERENCED_FUNCTIONS, read referenced functions, cf. read_module_referenced_functions:
	  - if version >= 8: read number of referenced functions, else suppose one
	  - for number of referenced functions do:
	    - read referenced function offset:
	      if version >= 9 read up to five bytes, cf. read_multiple_bytes
	      else read up to two bytes, cf. read_max_2_bytes
	    - read referenced function name length, one byte:
	      - if name length == 0, read length up to five bytes, cf. read_multiple_bytes
	    - for name length, read name chars:
	      - if name is null terminated, it means the offset is negative

	- if flag & IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC, goto same crc, read function with same crc
	- if flag & IDASIG_PARSE_MORE_MODULES, goto module, to read another module


   More Information
   -----------------
   Function flags:
   - local functions ((l) with dumpsig) which are static ones.
   - collision functions ((!) with dumpsig) are the result of an unresolved collision.

   Tail bytes:
   When two modules have the same pattern, and same crc, flirt tries to identify
   a byte which is different in all the same modules.
   Their offset is from the first byte after the crc.
   They appear as "(XXXX: XX)" in dumpsig output

   Referenced functions:
   When two modules have the same pattern, and same crc, and are identical in
   non-variant bytes, they only differ by the functions they call. These functions are
   "referenced functions". They need to be identified first before the module can be
   identified.
   The offset is from the start of the function to the referenced function name.
   They appear as "(REF XXXX: NAME)" in dumpsig output
 */

#include <rz_lib.h>
#include <rz_flirt.h>
#include <rz_vector.h>
#include <limits.h>
#define MAX_WBITS 15

#if 0
#define sig_dbg(...) eprintf(__VA_ARGS__)
static void sig_dbg_buffer(const char *name, const ut8 *buffer, ut32 b_size) {
	sig_dbg("%s ", name);
	for (ut32 i = 0; i < b_size; ++i) {
		sig_dbg(i == 0 ? "%02X" : ":%02X", buffer[i]);
	}
	sig_dbg("\n");
}
#else
#define sig_dbg(...)
#define sig_dbg_buffer(n, b, s)
#endif

#define rz_buf_append_le_bits(buffer, tmp, value, bits) \
	rz_write_le##bits(tmp, value); \
	rz_buf_append_bytes(buffer, tmp, sizeof(ut##bits))

#define rz_buf_append_be_bits(buffer, tmp, value, bits) \
	rz_write_be##bits(tmp, value); \
	rz_buf_append_bytes(buffer, tmp, sizeof(ut##bits))

/*feature flags*/
#define IDASIG_FEATURE_NONE          0x00
#define IDASIG_FEATURE_STARTUP       0x01
#define IDASIG_FEATURE_CTYPE_CRC     0x02
#define IDASIG_FEATURE_2BYTE_CTYPE   0x04
#define IDASIG_FEATURE_ALT_CTYPE_CRC 0x08
#define IDASIG_FEATURE_COMPRESSED    0x10

/*parsing flags*/
#define IDASIG_PARSE_MORE_PUBLIC_NAMES          0x01
#define IDASIG_PARSE_READ_TAIL_BYTES            0x02
#define IDASIG_PARSE_READ_REFERENCED_FUNCTIONS  0x04
#define IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC 0x08
#define IDASIG_PARSE_MORE_MODULES               0x10

/*functions flags*/
#define IDASIG_FUNCTION_LOCAL                0x02 // describes a static function
#define IDASIG_FUNCTION_UNRESOLVED_COLLISION 0x08 // describes a collision that wasn't resolved

typedef struct idasig_v5_t {
	/* newer header only add fields, that's why we'll always read a v5 header first */
	ut8 magic[6]; /* should be set to IDASGN */
	ut8 version; /*from 5 to 9*/
	ut8 arch;
	ut32 file_types;
	ut16 os_types;
	ut16 app_types;
	ut16 features;
	ut16 old_n_functions;
	ut16 crc16;
	ut8 ctype[12]; // XXX: how to use it
	ut8 library_name_len;
	ut16 ctypes_crc16;
} idasig_v5_t;

typedef struct idasig_v6_v7_t {
	ut32 n_functions;
} idasig_v6_v7_t;

typedef struct idasig_v8_v9_t {
	ut16 pattern_size;
} idasig_v8_v9_t;

typedef struct idasig_v10_t {
	ut16 unknown;
} idasig_v10_t;

typedef struct parse_status_t {
	const ut8 *data;
	size_t size;
	size_t pos;
	bool eof;
	bool error;
	ut8 version;
} ParseStatus;

#define is_status_err_or_eof(p) (p->eof || p->error)

/* newer header only add fields, that's why we'll always read a v5 header first */
/*
   arch             : target architecture
   file_types       : files where we expect to find the functions (exe, coff, ...)
   os_types         : os where we expect to find the functions
   app_types        : applications in which we expect to find the functions
   features         : signature file features
   old_n_functions  : number of functions
   crc16            : certainly crc16 of the tree
   ctype[12]        : unknown field
   library_name_len : length of the library name, which is right after the header
   ctypes_crc16     : unknown field
   n_functions      : number of functions
   pattern_size     : number of the leading pattern bytes
 */

// This is from flair tools flair/crc16.cpp
// CRC-HDLC & CRC-16/X-25 produces the same but in LE format.
#define POLY 0x8408
ut16 flirt_crc16(const ut8 *data_p, size_t length) {
	rz_return_val_if_fail(data_p, 0);

	ut8 i;
	ut32 data;
	ut32 crc = 0xFFFF;

	if (length == 0) {
		return 0;
	}
	do {
		data = *data_p++;
		for (i = 0; i < 8; i++) {
			if ((crc ^ data) & 1) {
				crc = (crc >> 1) ^ POLY;
			} else {
				crc >>= 1;
			}
			data >>= 1;
		}
	} while (--length > 0);

	crc = ~crc;
	data = crc;
	crc = (crc << 8) | ((data >> 8) & 0xff);
	return (ut16)(crc);
}

static inline ut8 read_byte(ParseStatus *b) {
	if (b->eof || b->error) {
		return 0;
	}
	if (b->pos >= b->size) {
		b->eof = true;
		return 0;
	}
	return b->data[b->pos++];
}

static inline bool skip_bytes(ParseStatus *b, size_t n) {
	if (b->eof || b->error) {
		return false;
	}
	if (n > b->size - b->pos) {
		b->eof = true;
		return false;
	}
	b->pos += n;
	return true;
}

static inline ut16 read_short(ParseStatus *b) {
	ut16 r = (ut16)(read_byte(b) << 8);
	r += read_byte(b);
	return r;
}

static inline ut32 read_word(ParseStatus *b) {
	ut32 r = ((ut32)(read_short(b)) << 16);
	r += read_short(b);
	return r;
}

static inline ut16 read_max_2_bytes(ParseStatus *b) {
	ut16 r = read_byte(b);
	return (r & 0x80)
		? (ut16)(((r & 0x7f) << 8) + read_byte(b))
		: r;
}

static inline ut32 read_multiple_bytes(ParseStatus *b) {
	ut32 r = read_byte(b);
	if ((r & 0x80) != 0x80) {
		return r;
	}
	if ((r & 0xc0) != 0xc0) {
		return ((r & 0x7f) << 8) + read_byte(b);
	}
	if ((r & 0xe0) != 0xe0) {
		r = ((r & 0x3f) << 24) + ((ut32)read_byte(b) << 16);
		r += read_short(b);
		return r;
	}
	return read_word(b);
}

static inline ut32 read_ver_varint(ParseStatus *b) {
	return b->version >= 9 ? read_multiple_bytes(b) : read_max_2_bytes(b);
}

static inline ut32 read_ver_count(ParseStatus *b) {
	if (b->version == 8 || b->version == 9) {
		return read_max_2_bytes(b);
	}
	if (b->version > 9) {
		return read_multiple_bytes(b);
	}
	return 1;
}

void module_free(RzFlirtModule *module) {
	if (!module) {
		return;
	}
	rz_list_free(module->public_functions);
	rz_list_free(module->tail_bytes);
	rz_list_free(module->referenced_functions);
	free(module);
}

/**
 * \brief Frees an RzFlirtNode struct
 *
 * \param RzFlirtNode  The RzFlirtNode to be freed
 */
RZ_API void rz_sign_flirt_node_free(RZ_NULLABLE RzFlirtNode *node) {
	if (!node) {
		return;
	}
	free(node->pattern_mask);
	free(node->pattern_bytes);
	rz_list_free(node->module_list);
	rz_list_free(node->child_list);
	free(node);
}

/**
 * \brief Frees an RzFlirtInfo struct elements without freeing the pointer
 *
 * \param RzFlirtInfo  The RzFlirtInfo elements to be freed
 */
RZ_API void rz_sign_flirt_info_fini(RZ_NULLABLE RzFlirtInfo *info) {
	if (!info) {
		return;
	}
	if (info->type == RZ_FLIRT_FILE_TYPE_SIG) {
		free(info->u.sig.name);
	}
	memset(info, 0, sizeof(RzFlirtInfo));
}

/**
 * \brief Checks if a pattern does match the buffer data
 *
 * \param p_size   The pattern size
 * \param pattern  The pattern to check agains
 * \param mask     The pattern mask
 * \param b        Buffer to check
 * \param b_size   Size of the buffer to check
 *
 * \return True if pattern does match, false otherwise.
 */
static bool is_pattern_matching(ut32 p_size, const ut8 *pattern, const ut8 *mask, const ut8 *b, ut32 b_size) {
	if (b_size < p_size) {
		return false;
	}
	for (ut32 i = 0; i < p_size; i++) {
		if (mask[i] == 0xFF && pattern[i] != b[i]) {
			return false;
		}
	}
	return true;
}

static bool check_crc16(const RzFlirtModule *module, ut8 *b, ut32 b_size) {
	if (!module->crc_length) {
		return true;
	} else if ((b_size - RZ_FLIRT_MAX_PRELUDE_SIZE) < module->crc_length) {
		return false;
	}
	return module->crc16 == flirt_crc16(b + RZ_FLIRT_MAX_PRELUDE_SIZE, module->crc_length);
}

static bool try_rename_function(RzAnalysis *analysis, RzAnalysisFunction *fcn, const char *name) {
	if (fcn->type == RZ_ANALYSIS_FCN_TYPE_SYM) {
		// do not rename if is a symbol but check if
		// another function has the same name
		return !rz_analysis_function_exists_with_name(analysis, name);
	}
	return rz_analysis_function_rename(fcn, name);
}

#define FLIRT_PREFIX_CACHE_SIZE 64
#define FLIRT_MAX_TREE_DEPTH    128

static bool flirt_apply_single_func(RzAnalysis *analysis, RzAnalysisFunction *next_module_function, ut64 flirt_fcn_size, char *raw_name, ut32 *name_index, RZ_NULLABLE const char *lib_name) {
	RzFlagBind *flb = rz_analysis_get_flag_bind(analysis);
	ut32 next_module_function_size = rz_analysis_function_linear_size(next_module_function);
	if (next_module_function_size < flirt_fcn_size &&
		!UT64_ADD_OVFCHK(next_module_function->addr, next_module_function_size) &&
		!UT64_ADD_OVFCHK(next_module_function->addr, flirt_fcn_size)) {
		RzList *fcns = rz_analysis_function_list(analysis);
		RzListIter *iter;
		RzListIter *iter_tmp;
		RzAnalysisFunction *fcn;
		rz_list_foreach_safe (fcns, iter, iter_tmp, fcn) {
			if (fcn != next_module_function &&
				fcn->addr >= next_module_function->addr + next_module_function_size &&
				fcn->addr < next_module_function->addr + flirt_fcn_size) {
				void **iter_bb;
				RzAnalysisBlock *block;
				rz_pvector_foreach (fcn->bbs, iter_bb) {
					block = (RzAnalysisBlock *)*iter_bb;
					rz_analysis_function_add_block(next_module_function, block);
				}
				next_module_function->ninstr += fcn->ninstr;
				rz_analysis_function_delete(fcn);
			}
		}
		rz_analysis_function_resize(next_module_function, flirt_fcn_size);
		next_module_function_size = rz_analysis_function_linear_size(next_module_function);
		rz_analysis_trim_jmprefs((RzAnalysis *)analysis, next_module_function);
	}

	// filter name
	rz_name_filter(raw_name, -1, true);

	// verify that the name is unique
	char *name = rz_str_newf("flirt.%s", raw_name);
	if (!name) {
		RZ_LOG_ERROR("FLIRT: cannot allocate string buffer for name\n");
		return false;
	}

	while (!try_rename_function(analysis, next_module_function, name)) {
		free(name);
		(*name_index)++;
		name = rz_str_newf("flirt.%s_%u", raw_name, *name_index);
		if (!name) {
			RZ_LOG_ERROR("FLIRT: cannot allocate string buffer for name\n");
			return false;
		}
	}

	// remove old flag
	RzFlagItem *fit = flb->get_at_by_spaces(flb->f, next_module_function->addr, "fcn.", "func.", NULL);
	if (fit) {
		flb->unset(flb->f, fit);
	}

	// set new flag
	flb->set(flb->f, name, next_module_function->addr, next_module_function_size);
	rz_analysis_function_set_lib(next_module_function, true, lib_name);
	RZ_LOG_DEBUG("FLIRT: Found %s\n", next_module_function->name);
	free(name);
	return true;
}

/**
 * \brief Checks if the module matches the buffer and renames the matched functions
 *
 * \param analysis  The RzAnalysis struct from where to fetch and modify the functions
 * \param module    The FLIRT module to match against the buffer
 * \param b         Buffer to check
 * \param address   Function address
 * \param buf_size  Size of the buffer to check
 * \param lib_name  Optional library/signature source name to record on matched functions
 *
 * \return True if pattern does match, false otherwise.
 */
static int module_match_buffer(RzAnalysis *analysis, const RzFlirtModule *module, ut8 *b, ut64 address, ut32 buf_size, RZ_NULLABLE const char *lib_name) {
	RzFlirtFunction *flirt_func = NULL;
	RzAnalysisFunction *next_module_function = NULL;
	RzListIter *it = NULL;
	RzFlirtTailByte *tail_byte = NULL;
	ut32 name_index = 0;

	if (!check_crc16(module, b, buf_size)) {
		return false;
	}
	if (module->tail_bytes) {
		size_t begin = RZ_FLIRT_MAX_PRELUDE_SIZE + module->crc_length;
		rz_list_foreach (module->tail_bytes, it, tail_byte) {
			if ((begin + tail_byte->offset) < buf_size &&
				b[begin + tail_byte->offset] != tail_byte->value) {
				return false;
			}
		}
	}

	rz_list_foreach (module->public_functions, it, flirt_func) {
		if (next_module_function && (address + flirt_func->offset) == next_module_function->addr) {
			// ensures that the next function is an actual function not pointing to the same offset
			break;
		}

		// Once the first module function is found, we need to go through the module->public_functions
		// list to identify the others. See flirt doc for more information
		next_module_function = rz_analysis_get_function_at(analysis, address + flirt_func->offset);
		if (next_module_function) {
			if (next_module_function->is_lib ||
				(next_module_function->name && rz_str_startswith(next_module_function->name, "flirt."))) {
				continue;
			}
			// get function size from flirt signature
			ut64 flirt_fcn_size = module->length > flirt_func->offset ? module->length - flirt_func->offset : 0;
			RzFlirtFunction *next_flirt_func;
			RzListIter *next_it;
			rz_list_foreach (module->public_functions, next_it, next_flirt_func) {
				if (!next_flirt_func->is_local && !next_flirt_func->negative_offset &&
					next_flirt_func->offset > flirt_func->offset) {
					ut64 delta = next_flirt_func->offset - flirt_func->offset;
					if (!flirt_fcn_size || delta < flirt_fcn_size) {
						flirt_fcn_size = delta;
					}
				}
			}
			if (!flirt_apply_single_func(analysis, next_module_function, flirt_fcn_size, flirt_func->name, &name_index, lib_name)) {
				return false;
			}
		}
	}
	return true;
}

static int node_match_buffer(RzAnalysis *analysis, const RzFlirtNode *node, ut8 *b, ut64 address, ut32 buf_size, ut32 buf_idx, RZ_NULLABLE const char *lib_name) {
	RzListIter *node_child_it, *module_it;
	RzFlirtNode *child;
	RzFlirtModule *module;

	if (is_pattern_matching(node->length, node->pattern_bytes, node->pattern_mask, b + buf_idx, buf_size - buf_idx)) {
		if (node->child_list) {
			rz_list_foreach (node->child_list, node_child_it, child) {
				if (node_match_buffer(analysis, child, b, address, buf_size, buf_idx + node->length, lib_name)) {
					return true;
				}
			}
		} else if (node->module_list) {
			rz_list_foreach (node->module_list, module_it, module) {
				if (module_match_buffer(analysis, module, b, address, buf_size, lib_name)) {
					return true;
				}
			}
		}
	}

	return false;
}

static RZ_OWN char *flirt_lib_name_from_path(RZ_NONNULL const char *flirt_file) {
	const char *base = rz_file_basename(flirt_file);
	if (RZ_STR_ISEMPTY(base)) {
		return NULL;
	}
	const char *dot = rz_str_lchr(base, '.');
	if (dot && dot > base) {
		return rz_str_ndup(base, (size_t)(dot - base));
	}
	return rz_str_dup(base);
}

/**
 * \brief Tries to find matching functions between the signature infos in root_node and the analyzed functions in analysis
 *
 * \param analysis   The analysis
 * \param root_node  The root node
 * \param lib_name   Optional library/signature source name to record on matched functions
 *
 * \return False on error, otherwise true
 */
static bool node_match_functions(RzAnalysis *analysis, const RzFlirtNode *root_node, RZ_NULLABLE const char *lib_name) {
	bool ret = true;
	RzListIter *it_func = NULL;
	RzAnalysisFunction *func = NULL;
	RzList *fcns = rz_analysis_function_list(analysis);
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	RzFlagBind *flb = rz_analysis_get_flag_bind(analysis);

	flb->push_fs(flb->f, "flirt");
	rz_list_foreach (fcns, it_func, func) {
		if (func->is_lib || (func->name && rz_str_startswith(func->name, "flirt."))) {
			continue;
		}

		ut64 func_size = rz_analysis_function_linear_size(func);
		ut64 malloc_size = RZ_MAX(func_size, RZ_FLIRT_MAX_PRELUDE_SIZE);
		ut8 *func_buf = calloc(1, malloc_size);
		if (!func_buf) {
			ret = false;
			break;
		}
		if (!iob->read_at(iob->io, func->addr, func_buf, (int)func_size)) {
			RZ_LOG_ERROR("FLIRT: Couldn't read function %s at 0x%" PFMT64x "\n", func->name, func->addr);
			RZ_FREE(func_buf);
			ret = false;
			break;
		}
		RzListIter *node_child_it;
		RzFlirtNode *child;
		rz_list_foreach (root_node->child_list, node_child_it, child) {
			if (node_match_buffer(analysis, child, func_buf, func->addr, malloc_size, 0, lib_name)) {
				break;
			}
		}
		RZ_FREE(func_buf);
	}
	flb->pop_fs(flb->f);

	return ret;
}

/**
 * \brief      Parses a module tail bytes of the signature
 *
 * \param      module  The module to fill
 * \param      b       The parsing status
 *
 * \return     On success returns true, otherwise false
 */
static ut8 read_module_tail_bytes(RzFlirtModule *module, ParseStatus *b) {
	RzFlirtTailByte *tail_byte = NULL;
	size_t number_of_tail_bytes = 0;
	RzList *tail_bytes = rz_list_newf((RzListFree)free);
	if (!tail_bytes) {
		RZ_LOG_ERROR("FLIRT: failed to allocate tail bytes list.\n");
		goto err_exit;
	}

	if (b->version == 8 || b->version == 9) {
		// this counter was introduced in version 8 and kept in version 9
		number_of_tail_bytes = read_max_2_bytes(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read referenced function count because EOF (version 8 or 9).\n");
			goto err_exit;
		}
	} else if (b->version > 9) {
		// this counter was changed from version 10
		number_of_tail_bytes = read_multiple_bytes(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read referenced function count because EOF (version > 9).\n");
			goto err_exit;
		}
	} else {
		// there is only one tail byte pre v8
		number_of_tail_bytes = 1;
	}

	for (size_t i = 0; i < number_of_tail_bytes; i++) {
		tail_byte = RZ_NEW0(RzFlirtTailByte);
		if (!tail_byte) {
			RZ_LOG_ERROR("FLIRT: failed to allocate memory for tail byte.\n");
			goto err_exit;
		}
		if (b->version >= 9) {
			/*/!\ XXX don't trust ./zipsig output because it will write a version 9 header, but keep the old version offsets*/
			tail_byte->offset = read_multiple_bytes(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read tail byte offset because EOF (version >= 9).\n");
				goto err_exit;
			}
		} else {
			tail_byte->offset = read_max_2_bytes(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read tail byte offset because EOF.\n");
				goto err_exit;
			}
		}
		tail_byte->value = read_byte(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read tail byte value because EOF.\n");
			goto err_exit;
		}
		rz_list_append(tail_bytes, tail_byte);
		sig_dbg("dbg: read tail byte: %04X: %02X\n", tail_byte->offset, tail_byte->value);
		tail_byte = NULL;
	}

	module->tail_bytes = tail_bytes;
	return true;

err_exit:
	free(tail_byte);
	rz_list_free(tail_bytes);
	return false;
}

static ut8 read_module_referenced_functions(RzFlirtModule *module, ParseStatus *b) {
	/* parses a module referenced functions */
	/* returns false on parsing error */
	ut32 i, j;
	ut32 number_of_referenced_functions;
	ut32 ref_function_name_length;
	RzFlirtFunction *ref_function = NULL;

	module->referenced_functions = rz_list_newf((RzListFree)free);

	if (b->version == 8 || b->version == 9) {
		// this counter was introduced in version 8 and kept in version 9
		number_of_referenced_functions = read_max_2_bytes(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read referenced function count because EOF (version 8 or 9).\n");
			goto err_exit;
		}
	} else if (b->version > 9) {
		// this counter was changed from version 10
		number_of_referenced_functions = read_multiple_bytes(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read referenced function count because EOF (version > 9).\n");
			goto err_exit;
		}
	} else { // suppose there's only one
		number_of_referenced_functions = 1;
	}
	sig_dbg("dbg: n refs: %02X\n", number_of_referenced_functions);

	for (i = 0; i < number_of_referenced_functions; i++) {
		ref_function = RZ_NEW0(RzFlirtFunction);
		if (!ref_function) {
			RZ_LOG_ERROR("FLIRT: failed to allocate RzFlirtFunction.\n");
			goto err_exit;
		}
		if (b->version >= 9) {
			ref_function->offset = read_multiple_bytes(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read referenced function offset because EOF (version >= 9).\n");
				goto err_exit;
			}
		} else {
			ref_function->offset = read_max_2_bytes(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read referenced function offset because EOF.\n");
				goto err_exit;
			}
		}
		ref_function_name_length = read_byte(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read referenced function name length because EOF.\n");
			goto err_exit;
		}
		if (!ref_function_name_length) {
			// not sure why it's not read_multiple_bytes() in the first place
			ref_function_name_length = read_multiple_bytes(b); // XXX might be read_max_2_bytes, need more data
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read referenced function name length because EOF (2).\n");
				goto err_exit;
			}
		}
		if (ref_function_name_length >= RZ_FLIRT_NAME_MAX) {
			RZ_LOG_ERROR("FLIRT: invalid referenced function name length (%u >= %u).\n", ref_function_name_length, RZ_FLIRT_NAME_MAX);
			goto err_exit;
		}
		sig_dbg("dbg: REF length %02X\n", ref_function_name_length);
		for (j = 0; j < ref_function_name_length; j++) {
			ref_function->name[j] = read_byte(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read referenced function name[%u] because EOF.\n", j);
				goto err_exit;
			}
		}
		if (!ref_function->name[ref_function_name_length]) {
			// if the last byte of the name is 0, it means the offset is negative
			ref_function->negative_offset = true;
		} else {
			ref_function->name[ref_function_name_length] = '\0';
		}
		rz_list_append(module->referenced_functions, ref_function);
		sig_dbg("dbg: (REF: %04X: %s)\n", ref_function->offset, ref_function->name);
		ref_function = NULL;
	}

	return true;

err_exit:
	free(ref_function);
	return false;
}

static ut8 read_module_public_functions(RzFlirtModule *module, ParseStatus *b, ut8 *flags) {
	/* Reads and set the public functions names and offsets associated within a module */
	/* returns false on parsing error */
	int i;
	ut32 offset = 0;
	ut8 current_byte;
	RzFlirtFunction *function = NULL;

	module->public_functions = rz_list_newf((RzListFree)free);

	do {
		function = RZ_NEW0(RzFlirtFunction);
		if (!function) {
			RZ_LOG_ERROR("FLIRT: failed to allocate RzFlirtFunction.\n");
			goto err_exit;
		}
		if (b->version >= 9) { // seems like version 9 introduced some larger offsets
			offset += read_multiple_bytes(b); // offsets are dependent of the previous ones
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read public function offset because EOF (version >= 9).\n");
				goto err_exit;
			}
		} else {
			offset += read_max_2_bytes(b); // offsets are dependent of the previous ones
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read public function offset because EOF.\n");
				goto err_exit;
			}
		}
		function->offset = offset;

		current_byte = read_byte(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read public function flags because EOF.\n");
			goto err_exit;
		}
		if (current_byte < 0x20) {
			if (current_byte & IDASIG_FUNCTION_LOCAL) { // static function
				function->is_local = true;
			}
			if (current_byte & IDASIG_FUNCTION_UNRESOLVED_COLLISION) {
				// unresolved collision (happens in *.exc while creating .sig from .pat)
				function->is_collision = true;
			}
			current_byte = read_byte(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read public function current byte because EOF.\n");
				goto err_exit;
			}
		}

		for (i = 0; current_byte >= 0x20 && i < RZ_FLIRT_NAME_MAX; i++) {
			function->name[i] = current_byte;
			current_byte = read_byte(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read public function name[%u] because EOF.\n", i);
				goto err_exit;
			}
		}

		if (i == RZ_FLIRT_NAME_MAX) {
			RZ_LOG_WARN("FLIRT: public function name is too long\n");
			function->name[RZ_FLIRT_NAME_MAX - 1] = '\0';
			while (current_byte >= 0x20) {
				current_byte = read_byte(b);
				if (is_status_err_or_eof(b)) {
					RZ_LOG_ERROR("FLIRT: failed to read public function name tail because EOF.\n");
					goto err_exit;
				}
			}
		} else {
			function->name[i] = '\0';
		}

		sig_dbg("dbg: %04X: %s \n", function->offset, function->name);
		*flags = current_byte;
		rz_list_append(module->public_functions, function);
		function = NULL;
	} while (*flags & IDASIG_PARSE_MORE_PUBLIC_NAMES);

	return true;

err_exit:
	free(function);
	return false;
}

static ut8 parse_leaf(ParseStatus *b, RzFlirtNode *node) {
	/* parses a signature leaf: modules with same leading pattern */
	/* returns false on parsing error */
	ut8 flags, crc_length;
	ut16 crc16;
	RzFlirtModule *module = NULL;

	node->module_list = rz_list_newf((RzListFree)module_free);
	do { // loop for all modules having the same prefix

		crc_length = read_byte(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read crc16 length.\n");
			goto err_exit;
		}
		crc16 = read_short(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read crc16.\n");
			goto err_exit;
		}
		sig_dbg("dbg: crc_len: %02X crc16: %04X\n", crc_length, crc16);

		do { // loop for all modules having the same crc
			module = RZ_NEW0(RzFlirtModule);
			if (!module) {
				RZ_LOG_ERROR("FLIRT: failed to allocate RzFlirtModule.\n");
				goto err_exit;
			}

			module->crc_length = crc_length;
			module->crc16 = crc16;

			if (b->version >= 9) { // seems like version 9 introduced some larger length
				/*/!\ XXX don't trust ./zipsig output because it will write a version 9 header, but keep the old version offsets*/
				module->length = read_multiple_bytes(b); // should be < 0x8000
				if (is_status_err_or_eof(b)) {
					RZ_LOG_ERROR("FLIRT: failed to read module length because EOF (version >= 9).\n");
					goto err_exit;
				}
			} else {
				module->length = read_max_2_bytes(b); // should be < 0x8000
				if (is_status_err_or_eof(b)) {
					RZ_LOG_ERROR("FLIRT: failed to read module length because EOF.\n");
					goto err_exit;
				}
			}
			sig_dbg("dbg: module_length: %04X\n", module->length);

			if (!read_module_public_functions(module, b, &flags)) {
				goto err_exit;
			}

			if (flags & IDASIG_PARSE_READ_TAIL_BYTES) { // we need to read some tail bytes because in this leaf we have functions with same crc
				if (!read_module_tail_bytes(module, b)) {
					goto err_exit;
				}
			}
			if (flags & IDASIG_PARSE_READ_REFERENCED_FUNCTIONS) { // we need to read some referenced functions
				if (!read_module_referenced_functions(module, b)) {
					goto err_exit;
				}
			}

			rz_list_append(node->module_list, module);
			module = NULL;
		} while (flags & IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC);
	} while (flags & IDASIG_PARSE_MORE_MODULES); // same prefix but different crc

	return true;

err_exit:
	module_free(module);
	return false;
}

static bool read_node_length(RzFlirtNode *node, ParseStatus *b) {
	node->length = read_byte(b);
	if (is_status_err_or_eof(b)) {
		return false;
	}
	sig_dbg("dbg: node length: %02X\n", node->length);
	return true;
}

static inline bool flirt_read_raw_variant_mask(ParseStatus *b, ut32 len, ut64 *mask_out) {
	ut64 mask = 0;
	if (len < 0x10) {
		mask = read_max_2_bytes(b);
	} else if (len <= 0x20) {
		mask = read_multiple_bytes(b);
	} else if (len <= 0x40) {
		ut64 hi = read_multiple_bytes(b);
		ut64 lo = read_multiple_bytes(b);
		mask = (hi << 32) + lo;
	} else {
		return false;
	}
	if (is_status_err_or_eof(b)) {
		return false;
	}
	*mask_out = mask;
	return true;
}

static bool read_node_variant_mask(RzFlirtNode *node, ParseStatus *b) {
	/* Reads and sets a node's variant bytes mask. This mask is then used to */
	/* read the non-variant bytes following. */
	/* returns false on parsing error */
	if (!flirt_read_raw_variant_mask(b, node->length, &node->variant_mask)) {
		return false;
	}

	sig_dbg("dbg: variant_mask %08" PFMT64x "\n", node->variant_mask);
	return true;
}

static bool read_node_bytes(RzFlirtNode *node, ParseStatus *b) {
	/* Reads the node bytes, and also sets the variant bytes in pattern_mask */
	/* returns false on parsing error */
	int i;
	ut64 current_mask_bit = 0;
	if ((int)node->length < 0) {
		return false;
	}
	if (node->length == 0) {
		return true;
	}
	current_mask_bit = 1ULL << (node->length - 1);
	if (!(node->pattern_bytes = malloc(node->length))) {
		return false;
	}
	if (!(node->pattern_mask = malloc(node->length))) {
		return false;
	}
	for (i = 0; i < node->length; i++, current_mask_bit >>= 1) {
		if (node->variant_mask & current_mask_bit) {
			node->pattern_bytes[i] = 0;
			node->pattern_mask[i] = 0;
		} else {
			node->pattern_bytes[i] = read_byte(b);
			node->pattern_mask[i] = 0xFF;
			if (is_status_err_or_eof(b)) {
				return false;
			}
		}
	}
	sig_dbg_buffer("bytes", node->pattern_bytes, node->length);
	sig_dbg_buffer("mask ", node->pattern_mask, node->length);
	return true;
}

static ut8 parse_tree_depth(ParseStatus *b, RzFlirtNode *root_node, ut32 depth) {
	/* parse a signature pattern tree or sub-tree */
	/* returns false on parsing error */
	if (depth > FLIRT_MAX_TREE_DEPTH) {
		RZ_LOG_ERROR("FLIRT: signature tree exceeds maximum depth.\n");
		return false;
	}
	RzFlirtNode *node = NULL;
	int i, tree_nodes = read_multiple_bytes(b); // confirmed it's not read_byte(), XXX could it be read_max_2_bytes() ???
	if (is_status_err_or_eof(b)) {
		RZ_LOG_ERROR("FLIRT: failed to read tree node number because EOF.\n");
		return false;
	}
	sig_dbg("dbg: tree_nodes %02x\n", tree_nodes);
	if (tree_nodes == 0) { // if there's no tree nodes remaining, that means we are on the leaf
		return parse_leaf(b, root_node);
	}
	root_node->child_list = rz_list_newf((RzListFree)rz_sign_flirt_node_free);

	for (i = 0; i < tree_nodes; i++) {
		if (!(node = RZ_NEW0(RzFlirtNode))) {
			RZ_LOG_ERROR("FLIRT: failed to allocate child tree node.\n");
			goto err_exit;
		}
		if (!read_node_length(node, b) || node->length > 0x40) {
			RZ_LOG_ERROR("FLIRT: failed to read pattern mask length (length %u).\n", node->length);
			goto err_exit;
		}
		if (!read_node_variant_mask(node, b)) {
			RZ_LOG_ERROR("FLIRT: failed to read variant mask.\n");
			goto err_exit;
		}
		if (!read_node_bytes(node, b)) {
			RZ_LOG_ERROR("FLIRT: failed to read pattern.\n");
			goto err_exit;
		}
		if (!parse_tree_depth(b, node, depth + 1)) {
			goto err_exit; // parse child nodes
		}
		rz_list_append(root_node->child_list, node);
		node = NULL;
	}
	return true;
err_exit:
	rz_sign_flirt_node_free(node);
	return false;
}

static ut8 parse_tree(ParseStatus *b, RzFlirtNode *root_node) {
	return parse_tree_depth(b, root_node, 0);
}

static bool parse_v5_header(RzBuffer *buf, idasig_v5_t *header) {
	rz_buf_seek(buf, 0, RZ_BUF_SET);
	if (rz_buf_read(buf, header->magic, sizeof(header->magic)) != sizeof(header->magic)) {
		return false;
	}
	if (rz_buf_read(buf, &header->version, sizeof(header->version)) != sizeof(header->version)) {
		return false;
	}
	if (rz_buf_read(buf, &header->arch, sizeof(header->arch)) != sizeof(header->arch)) {
		return false;
	}
	if (!rz_buf_read_le32(buf, &header->file_types)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->os_types)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->app_types)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->features)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->old_n_functions)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->crc16)) {
		return false;
	}
	if (rz_buf_read(buf, header->ctype, sizeof(header->ctype)) != sizeof(header->ctype)) {
		return false;
	}
	if (rz_buf_read(buf, (unsigned char *)&header->library_name_len, sizeof(header->library_name_len)) != sizeof(header->library_name_len)) {
		return false;
	}
	if (!rz_buf_read_le16(buf, &header->ctypes_crc16)) {
		return false;
	}

	return true;
}

static int parse_v6_v7_header(RzBuffer *buf, idasig_v6_v7_t *header) {
	if (!rz_buf_read_le32(buf, &header->n_functions)) {
		RZ_LOG_ERROR("FLIRT: invalid sig file (EOF in v6/v7 header).\n");
		return false;
	}

	return true;
}

static int parse_v8_v9_header(RzBuffer *buf, idasig_v8_v9_t *header) {
	if (!rz_buf_read_le16(buf, &header->pattern_size)) {
		RZ_LOG_ERROR("FLIRT: invalid sig file (EOF in v8/v9 header).\n");
		return false;
	}

	return true;
}

static int parse_v10_header(RzBuffer *buf, idasig_v10_t *header) {
	if (!rz_buf_read_le16(buf, &header->unknown)) {
		RZ_LOG_ERROR("FLIRT: invalid sig file (EOF in v10 header).\n");
		return false;
	}

	return true;
}

/**
 * \brief Returns the FLIRT file version read from the RzBuffer
 * This function returns the FLIRT file version, when it fails returns 0
 *
 * \param  buffer The buffer to read
 * \return        Parsed FLIRT version
 */
static ut8 flirt_parse_version(RzBuffer *buffer) {
	ut8 ret = 0;

	idasig_v5_t *header = RZ_NEW0(idasig_v5_t);
	if (!header) {
		goto exit;
	}

	if (rz_buf_read(buffer, header->magic, sizeof(header->magic)) != sizeof(header->magic)) {
		RZ_LOG_ERROR("FLIRT: invalid sig file (EOF in v5 header magic).\n");
		goto exit;
	}

	if (memcmp((const char *)header->magic, "IDASGN", 6)) {
		RZ_LOG_ERROR("FLIRT: invalid sig magic.\n");
		goto exit;
	}

	if (rz_buf_read(buffer, &header->version, sizeof(header->version)) != sizeof(header->version)) {
		RZ_LOG_ERROR("FLIRT: invalid sig file (EOF in v5 header version).\n");
		goto exit;
	}

	ret = header->version;

exit:
	free(header);
	return ret;
}

/**
 * \brief Parses the RzBuffer containing a FLIRT structure and returns an RzFlirtInfo
 *
 * Parses the RzBuffer containing a FLIRT structure and returns an RzFlirtNode if expected_arch
 * matches the id or RZ_FLIRT_SIG_ARCH_ANY is set.
 *
 * \param  flirt_buf     The buffer to read
 * \param  expected_arch The expected arch to be used for the buffer
 * \param  info          Pointer to a RzFlirtInfo that can be used to get info about the sig file
 * \return               Parsed FLIRT node
 */
RZ_API RZ_OWN bool rz_sign_flirt_parse_header_compressed_pattern_from_buffer(RZ_NONNULL RzBuffer *flirt_buf, RZ_NONNULL RzFlirtInfo *info) {
	rz_return_val_if_fail(flirt_buf && info, false);

	bool res = false;
	ut8 *name = NULL;
	idasig_v5_t v5 = { 0 };
	idasig_v6_v7_t v6_v7 = { 0 };
	idasig_v8_v9_t v8_v9 = { 0 };
	idasig_v10_t v10 = { 0 };

	if (!parse_v5_header(flirt_buf, &v5)) {
		RZ_LOG_ERROR("FLIRT: invalid sig header.\n");
		goto exit;
	}

	if (memcmp((const char *)v5.magic, "IDASGN", 6)) {
		RZ_LOG_ERROR("FLIRT: invalid sig magic.\n");
		goto exit;
	}

	if (v5.version < 5 || v5.version > 10) {
		RZ_LOG_ERROR("FLIRT: Unsupported flirt signature version\n");
		goto exit;
	}

	if (v5.version >= 6 && !parse_v6_v7_header(flirt_buf, &v6_v7)) {
		goto exit;
	}

	if (v5.version >= 8 && !parse_v8_v9_header(flirt_buf, &v8_v9)) {
		goto exit;
	}

	if (v5.version >= 10 && !parse_v10_header(flirt_buf, &v10)) {
		goto exit;
	}

	name = malloc(v5.library_name_len + 1);
	if (!name) {
		RZ_LOG_ERROR("FLIRT: failed to allocate library name\n");
		goto exit;
	}

	if (rz_buf_read(flirt_buf, name, v5.library_name_len) != v5.library_name_len) {
		RZ_LOG_ERROR("FLIRT: failed to read library name\n");
		goto exit;
	}

	name[v5.library_name_len] = '\0';

	info->type = RZ_FLIRT_FILE_TYPE_SIG;
	info->u.sig.version = v5.version;
	info->u.sig.architecture = v5.arch;
	info->u.sig.n_modules = v5.version < 6 ? v5.old_n_functions : v6_v7.n_functions;
	info->u.sig.name = (char *)name;
	name = NULL;
	res = true;

exit:
	free(name);
	return res;
}

typedef struct flirt_matched_pub_func_t {
	ut32 offset;
	const char *name; ///< Borrowed slice inside decompressed .sig payload (not NUL-terminated)
	size_t name_len;
	bool is_local;
} FlirtMatchedPubFunc;

#define FLIRT_WINDOW_MIN_SIZE 288

typedef struct flirt_candidate_t {
	ut64 addr;
	ut64 func_size;
	ut32 buf_size;
	ut32 max_readable_len; ///< Contiguous prefix length upper bound still considered readable
	ut8 prefix[FLIRT_PREFIX_CACHE_SIZE];
	ut8 *window_buf;
	ut32 window_len; ///< Materialized prefix bytes in window_buf (zero-padded past func_size up to buf_size)
	ut32 window_cap; ///< Allocated capacity of window_buf in bytes
	ut32 match_module_len;
	ut16 cached_crc16;
	ut8 cached_crc_len; ///< Last non-zero crc_length cached in cached_crc16 (0 = uncached)
	bool has_match;
	RzVector /*<FlirtMatchedPubFunc>*/ match_funcs;
} FlirtCandidate;

typedef struct flirt_stream_tail_byte_t {
	ut32 offset;
	ut8 value;
} FlirtStreamTailByte;

typedef struct flirt_stream_ctx_t {
	RzAnalysis *analysis;
	RzIOBind *iob;
	FlirtCandidate *cands;
	size_t n_cands;
	ut32 bucket_start[256];
	ut32 bucket_count[256];
	ut32 *bucket_order;
	ut32 *idx_pool;
	size_t idx_pool_len;
	size_t idx_pool_cap;
	RzVector /*<FlirtMatchedPubFunc>*/ tmp_pub_funcs;
	RzVector /*<FlirtStreamTailByte>*/ tmp_tail_bytes;
	bool io_error;
} FlirtStreamCtx;

static void flirt_stream_ctx_fini(FlirtStreamCtx *ctx) {
	if (!ctx) {
		return;
	}
	if (ctx->cands) {
		for (size_t i = 0; i < ctx->n_cands; i++) {
			free(ctx->cands[i].window_buf);
			rz_vector_fini(&ctx->cands[i].match_funcs);
		}
		free(ctx->cands);
	}
	free(ctx->bucket_order);
	free(ctx->idx_pool);
	rz_vector_fini(&ctx->tmp_pub_funcs);
	rz_vector_fini(&ctx->tmp_tail_bytes);
}

static bool flirt_stream_pool_push(FlirtStreamCtx *ctx, ut32 val) {
	if (ctx->idx_pool_len >= ctx->idx_pool_cap) {
		size_t new_cap = ctx->idx_pool_cap ? ctx->idx_pool_cap * 2 : 256;
		if (new_cap < ctx->idx_pool_cap || new_cap > SIZE_MAX / sizeof(ut32)) {
			return false;
		}
		ut32 *tmp = realloc(ctx->idx_pool, new_cap * sizeof(ut32));
		if (!tmp) {
			return false;
		}
		ctx->idx_pool = tmp;
		ctx->idx_pool_cap = new_cap;
	}
	ctx->idx_pool[ctx->idx_pool_len++] = val;
	return true;
}

static const ut8 *flirt_candidate_ensure_bytes(FlirtStreamCtx *ctx, FlirtCandidate *cand, ut32 need_len) {
	if (need_len > cand->max_readable_len) {
		return NULL;
	}
	if (need_len <= FLIRT_PREFIX_CACHE_SIZE) {
		return cand->prefix;
	}
	if (cand->window_buf && need_len <= cand->window_len) {
		return cand->window_buf;
	}
	ut32 target_len = RZ_MIN(cand->max_readable_len, RZ_MAX(need_len, (ut32)FLIRT_WINDOW_MIN_SIZE));
	if (target_len > cand->window_cap) {
		ut8 *new_buf = realloc(cand->window_buf, target_len);
		if (!new_buf) {
			ctx->io_error = true;
			return NULL;
		}
		cand->window_buf = new_buf;
		cand->window_cap = target_len;
	}
	if (cand->window_len == 0) {
		memcpy(cand->window_buf, cand->prefix, FLIRT_PREFIX_CACHE_SIZE);
		cand->window_len = FLIRT_PREFIX_CACHE_SIZE;
	}
	ut32 old_len = cand->window_len;
	memset(cand->window_buf + old_len, 0, target_len - old_len);
	ut32 read_end = (ut32)RZ_MIN(cand->func_size, (ut64)target_len);
	bool spec_ok = true;
	if (read_end > old_len) {
		spec_ok = !UT64_ADD_OVFCHK(cand->addr, (ut64)old_len) &&
			ctx->iob->read_at(ctx->iob->io, cand->addr + old_len, cand->window_buf + old_len, (int)(read_end - old_len));
	}
	if (spec_ok) {
		cand->window_len = target_len;
		return cand->window_buf;
	}
	if (target_len > need_len) {
		cand->max_readable_len = RZ_MIN(cand->max_readable_len, target_len - 1);
		memset(cand->window_buf + old_len, 0, need_len - old_len);
		ut32 exact_read_end = (ut32)RZ_MIN(cand->func_size, (ut64)need_len);
		bool exact_ok = true;
		if (exact_read_end > old_len) {
			exact_ok = !UT64_ADD_OVFCHK(cand->addr, (ut64)old_len) &&
				ctx->iob->read_at(ctx->iob->io, cand->addr + old_len, cand->window_buf + old_len, (int)(exact_read_end - old_len));
		}
		if (exact_ok) {
			cand->window_len = need_len;
			return cand->window_buf;
		}
	}
	RZ_LOG_WARN("FLIRT: Skipping unreadable range (%u bytes) for function at 0x%" PFMT64x "\n", need_len, cand->addr);
	cand->max_readable_len = RZ_MIN(cand->max_readable_len, need_len - 1);
	return NULL;
}

static bool flirt_candidate_read_byte(FlirtStreamCtx *ctx, FlirtCandidate *cand, ut32 offset, ut8 *out) {
	if (offset >= cand->buf_size) {
		return false;
	}
	if (offset < FLIRT_PREFIX_CACHE_SIZE) {
		*out = cand->prefix[offset];
		return true;
	}
	if (cand->window_buf && offset < cand->window_len) {
		*out = cand->window_buf[offset];
		return true;
	}
	if ((ut64)offset >= cand->func_size) {
		*out = 0;
		return true;
	}
	if (UT64_ADD_OVFCHK(cand->addr, (ut64)offset) ||
		!ctx->iob->read_at(ctx->iob->io, cand->addr + offset, out, 1)) {
		return false;
	}
	return true;
}

static inline ut32 flirt_count_non_variant(ut8 len, ut64 variant_mask) {
	if (len == 0) {
		return 0;
	}
	ut64 low_mask = len == 64 ? UT64_MAX : ((1ULL << len) - 1ULL);
	ut64 v = variant_mask & low_mask;
	ut32 ones = 0;
	while (v) {
		v &= v - 1;
		ones++;
	}
	return len - ones;
}

static bool flirt_stream_skip_public_functions(ParseStatus *b, ut8 *flags_out) {
	ut8 flags = 0;
	do {
		(void)read_ver_varint(b);
		ut8 cur = read_byte(b);
		if (is_status_err_or_eof(b)) {
			return false;
		}
		if (cur < 0x20) {
			cur = read_byte(b);
			if (is_status_err_or_eof(b)) {
				return false;
			}
		}
		const ut8 *data = b->data;
		size_t pos = b->pos;
		const size_t size = b->size;
		while (cur >= 0x20) {
			if (pos >= size) {
				b->pos = pos;
				b->eof = true;
				return false;
			}
			cur = data[pos++];
		}
		b->pos = pos;
		flags = cur;
	} while (flags & IDASIG_PARSE_MORE_PUBLIC_NAMES);
	*flags_out = flags;
	return true;
}

static bool flirt_stream_skip_tail_bytes(ParseStatus *b) {
	ut32 n_tail = read_ver_count(b);
	if (is_status_err_or_eof(b)) {
		return false;
	}
	for (ut32 i = 0; i < n_tail; i++) {
		(void)read_ver_varint(b);
		(void)read_byte(b);
		if (is_status_err_or_eof(b)) {
			return false;
		}
	}
	return true;
}

static bool flirt_stream_skip_referenced_functions(ParseStatus *b) {
	ut32 n_refs = read_ver_count(b);
	if (is_status_err_or_eof(b)) {
		return false;
	}
	for (ut32 i = 0; i < n_refs; i++) {
		(void)read_ver_varint(b);
		ut32 name_len = read_byte(b);
		if (is_status_err_or_eof(b)) {
			return false;
		}
		if (!name_len) {
			name_len = read_multiple_bytes(b);
			if (is_status_err_or_eof(b)) {
				return false;
			}
		}
		if (name_len >= RZ_FLIRT_NAME_MAX) {
			RZ_LOG_ERROR("FLIRT: invalid referenced function name length (%u >= %u).\n", name_len, RZ_FLIRT_NAME_MAX);
			return false;
		}
		if (!skip_bytes(b, name_len)) {
			return false;
		}
	}
	return true;
}

static bool flirt_stream_skip_module(ParseStatus *b, ut8 *flags_out) {
	(void)read_ver_varint(b);
	if (is_status_err_or_eof(b)) {
		return false;
	}
	ut8 flags = 0;
	if (!flirt_stream_skip_public_functions(b, &flags)) {
		return false;
	}
	if ((flags & IDASIG_PARSE_READ_TAIL_BYTES) && !flirt_stream_skip_tail_bytes(b)) {
		return false;
	}
	if ((flags & IDASIG_PARSE_READ_REFERENCED_FUNCTIONS) && !flirt_stream_skip_referenced_functions(b)) {
		return false;
	}
	*flags_out = flags;
	return true;
}

static bool flirt_stream_skip_leaf(ParseStatus *b) {
	ut8 flags = 0;
	do {
		if (!skip_bytes(b, 3)) {
			return false;
		}
		do {
			if (!flirt_stream_skip_module(b, &flags)) {
				return false;
			}
		} while (flags & IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC);
	} while (flags & IDASIG_PARSE_MORE_MODULES);
	return true;
}

static bool flirt_stream_skip_tree(ParseStatus *b, ut32 depth) {
	if (depth > FLIRT_MAX_TREE_DEPTH) {
		RZ_LOG_ERROR("FLIRT: signature tree exceeds maximum depth.\n");
		return false;
	}
	ut32 tree_nodes = read_multiple_bytes(b);
	if (is_status_err_or_eof(b)) {
		RZ_LOG_ERROR("FLIRT: failed to read tree node number because EOF.\n");
		return false;
	}
	if (tree_nodes == 0) {
		return flirt_stream_skip_leaf(b);
	}
	for (ut32 i = 0; i < tree_nodes; i++) {
		ut8 len = read_byte(b);
		if (is_status_err_or_eof(b) || len > 0x40) {
			RZ_LOG_ERROR("FLIRT: failed to read pattern mask length (length %u).\n", len);
			return false;
		}
		ut64 variant_mask = 0;
		if (!flirt_read_raw_variant_mask(b, len, &variant_mask)) {
			RZ_LOG_ERROR("FLIRT: failed to read variant mask.\n");
			return false;
		}
		ut32 non_var = flirt_count_non_variant(len, variant_mask);
		if (!skip_bytes(b, non_var)) {
			RZ_LOG_ERROR("FLIRT: failed to read pattern.\n");
			return false;
		}
		if (!flirt_stream_skip_tree(b, depth + 1)) {
			return false;
		}
	}
	return true;
}

static bool flirt_stream_parse_public_functions(ParseStatus *b, RzVector /*<FlirtMatchedPubFunc>*/ *out, ut8 *flags_out) {
	rz_vector_clear(out);
	ut32 offset = 0;
	ut8 flags = 0;
	do {
		offset += read_ver_varint(b);
		ut8 cur = read_byte(b);
		if (is_status_err_or_eof(b)) {
			return false;
		}
		bool is_local = false;
		if (cur < 0x20) {
			if (cur & IDASIG_FUNCTION_LOCAL) {
				is_local = true;
			}
			cur = read_byte(b);
			if (is_status_err_or_eof(b)) {
				return false;
			}
		}
		const size_t name_start = b->pos - 1;
		size_t i = 0;
		const ut8 *data = b->data;
		size_t pos = b->pos;
		const size_t size = b->size;
		while (cur >= 0x20) {
			if (pos >= size) {
				b->pos = pos;
				b->eof = true;
				return false;
			}
			cur = data[pos++];
			i++;
		}
		b->pos = pos;
		size_t name_len = i;
		if (i >= RZ_FLIRT_NAME_MAX) {
			RZ_LOG_WARN("FLIRT: public function name is too long\n");
			name_len = RZ_FLIRT_NAME_MAX - 1;
		}
		FlirtMatchedPubFunc pf = {
			.offset = offset,
			.name = (const char *)(data + name_start),
			.name_len = name_len,
			.is_local = is_local,
		};
		if (!rz_vector_push(out, &pf)) {
			return false;
		}
		flags = cur;
	} while (flags & IDASIG_PARSE_MORE_PUBLIC_NAMES);
	*flags_out = flags;
	return true;
}

static bool flirt_stream_parse_tail_bytes(ParseStatus *b, RzVector /*<FlirtStreamTailByte>*/ *out) {
	rz_vector_clear(out);
	ut32 n_tail = read_ver_count(b);
	if (is_status_err_or_eof(b)) {
		return false;
	}
	for (ut32 i = 0; i < n_tail; i++) {
		FlirtStreamTailByte tb = { 0 };
		tb.offset = read_ver_varint(b);
		tb.value = read_byte(b);
		if (is_status_err_or_eof(b)) {
			return false;
		}
		if (!rz_vector_push(out, &tb)) {
			return false;
		}
	}
	return true;
}

static bool flirt_stream_match_leaf(FlirtStreamCtx *ctx, ParseStatus *b, size_t pool_start, size_t pool_count) {
	ut8 flags = 0;
	do {
		ut8 crc_length = read_byte(b);
		ut16 crc16 = read_short(b);
		if (is_status_err_or_eof(b)) {
			RZ_LOG_ERROR("FLIRT: failed to read crc16.\n");
			return false;
		}

		const size_t crc_top = ctx->idx_pool_len;
		for (size_t k = 0; k < pool_count; k++) {
			ut32 ci = ctx->idx_pool[pool_start + k];
			FlirtCandidate *cand = &ctx->cands[ci];
			if (cand->has_match) {
				continue;
			}
			if (crc_length == 0) {
				if (!flirt_stream_pool_push(ctx, ci)) {
					return false;
				}
				continue;
			}
			ut16 cand_crc;
			if (cand->cached_crc_len == crc_length) {
				cand_crc = cand->cached_crc16;
			} else {
				if (cand->buf_size < RZ_FLIRT_MAX_PRELUDE_SIZE ||
					(cand->buf_size - RZ_FLIRT_MAX_PRELUDE_SIZE) < crc_length) {
					continue;
				}
				const ut8 *cbuf = flirt_candidate_ensure_bytes(ctx, cand, RZ_FLIRT_MAX_PRELUDE_SIZE + crc_length);
				if (!cbuf) {
					if (ctx->io_error) {
						return false;
					}
					continue;
				}
				cand_crc = flirt_crc16(cbuf + RZ_FLIRT_MAX_PRELUDE_SIZE, crc_length);
				cand->cached_crc_len = crc_length;
				cand->cached_crc16 = cand_crc;
			}
			if (cand_crc == crc16) {
				if (!flirt_stream_pool_push(ctx, ci)) {
					return false;
				}
			}
		}
		const size_t n_crc = ctx->idx_pool_len - crc_top;
		size_t remaining = n_crc;

		do {
			if (remaining == 0) {
				if (!flirt_stream_skip_module(b, &flags)) {
					return false;
				}
				continue;
			}
			ut32 module_length = read_ver_varint(b);
			if (is_status_err_or_eof(b)) {
				RZ_LOG_ERROR("FLIRT: failed to read module length because EOF.\n");
				return false;
			}
			if (!flirt_stream_parse_public_functions(b, &ctx->tmp_pub_funcs, &flags)) {
				return false;
			}
			rz_vector_clear(&ctx->tmp_tail_bytes);
			if (flags & IDASIG_PARSE_READ_TAIL_BYTES) {
				if (!flirt_stream_parse_tail_bytes(b, &ctx->tmp_tail_bytes)) {
					return false;
				}
			}
			if (flags & IDASIG_PARSE_READ_REFERENCED_FUNCTIONS) {
				if (!flirt_stream_skip_referenced_functions(b)) {
					return false;
				}
			}

			const ut32 begin = RZ_FLIRT_MAX_PRELUDE_SIZE + crc_length;
			for (size_t k = 0; k < n_crc; k++) {
				ut32 ci = ctx->idx_pool[crc_top + k];
				FlirtCandidate *cand = &ctx->cands[ci];
				if (cand->has_match) {
					continue;
				}
				bool tail_ok = true;
				FlirtStreamTailByte *tb;
				rz_vector_foreach (&ctx->tmp_tail_bytes, tb) {
					if (cand->buf_size > 0 && tb->offset < cand->buf_size && begin <= cand->buf_size - 1 - tb->offset) {
						ut8 actual = 0;
						if (!flirt_candidate_read_byte(ctx, cand, begin + tb->offset, &actual) ||
							actual != tb->value) {
							tail_ok = false;
							break;
						}
					}
				}
				if (!tail_ok) {
					continue;
				}
				cand->has_match = true;
				cand->match_module_len = module_length;
				rz_vector_clear(&cand->match_funcs);
				FlirtMatchedPubFunc *pf;
				rz_vector_foreach (&ctx->tmp_pub_funcs, pf) {
					if (!rz_vector_push(&cand->match_funcs, pf)) {
						return false;
					}
				}
				remaining--;
			}
		} while (flags & IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC);
		ctx->idx_pool_len = crc_top;
	} while (flags & IDASIG_PARSE_MORE_MODULES);
	return true;
}

static bool flirt_stream_match_tree(FlirtStreamCtx *ctx, ParseStatus *b, ut32 buf_idx, size_t pool_start, size_t pool_count, ut32 depth) {
	if (depth > FLIRT_MAX_TREE_DEPTH) {
		RZ_LOG_ERROR("FLIRT: signature tree exceeds maximum depth.\n");
		return false;
	}
	ut32 tree_nodes = read_multiple_bytes(b);
	if (is_status_err_or_eof(b)) {
		RZ_LOG_ERROR("FLIRT: failed to read tree node number because EOF.\n");
		return false;
	}
	if (tree_nodes == 0) {
		if (depth == 0) {
			return flirt_stream_skip_leaf(b);
		}
		return flirt_stream_match_leaf(ctx, b, pool_start, pool_count);
	}

	ut8 pat[0x40];
	ut8 mask[0x40];
	for (ut32 i = 0; i < tree_nodes; i++) {
		ut8 len = read_byte(b);
		if (is_status_err_or_eof(b) || len > 0x40) {
			RZ_LOG_ERROR("FLIRT: failed to read pattern mask length (length %u).\n", len);
			return false;
		}
		ut64 variant_mask = 0;
		if (!flirt_read_raw_variant_mask(b, len, &variant_mask)) {
			RZ_LOG_ERROR("FLIRT: failed to read variant mask.\n");
			return false;
		}
		if (len > 0) {
			ut64 bit = 1ULL << (len - 1);
			for (ut8 j = 0; j < len; j++, bit >>= 1) {
				if (variant_mask & bit) {
					pat[j] = 0;
					mask[j] = 0;
				} else {
					pat[j] = read_byte(b);
					mask[j] = 0xFF;
					if (is_status_err_or_eof(b)) {
						RZ_LOG_ERROR("FLIRT: failed to read pattern.\n");
						return false;
					}
				}
			}
		}

		const size_t saved_top = ctx->idx_pool_len;
		if (depth == 0 && len > 0 && mask[0] == 0xFF) {
			const ut32 b_start = ctx->bucket_start[pat[0]];
			const ut32 b_cnt = ctx->bucket_count[pat[0]];
			for (ut32 k = 0; k < b_cnt; k++) {
				ut32 ci = ctx->bucket_order[b_start + k];
				FlirtCandidate *cand = &ctx->cands[ci];
				if (cand->has_match || len > cand->buf_size) {
					continue;
				}
				if (is_pattern_matching(len, pat, mask, cand->prefix, len)) {
					if (!flirt_stream_pool_push(ctx, ci)) {
						return false;
					}
				}
			}
		} else if (depth == 0) {
			for (size_t ci = 0; ci < ctx->n_cands; ci++) {
				FlirtCandidate *cand = &ctx->cands[ci];
				if (cand->has_match || len > cand->buf_size) {
					continue;
				}
				if (is_pattern_matching(len, pat, mask, cand->prefix, len)) {
					if (!flirt_stream_pool_push(ctx, (ut32)ci)) {
						return false;
					}
				}
			}
		} else {
			for (size_t k = 0; k < pool_count; k++) {
				ut32 ci = ctx->idx_pool[pool_start + k];
				FlirtCandidate *cand = &ctx->cands[ci];
				if (cand->has_match || len > cand->buf_size || buf_idx > cand->buf_size - len) {
					continue;
				}
				const ut8 *cbuf = flirt_candidate_ensure_bytes(ctx, cand, buf_idx + len);
				if (!cbuf) {
					if (ctx->io_error) {
						return false;
					}
					continue;
				}
				if (is_pattern_matching(len, pat, mask, cbuf + buf_idx, len)) {
					if (!flirt_stream_pool_push(ctx, ci)) {
						return false;
					}
				}
			}
		}

		const size_t n_matched = ctx->idx_pool_len - saved_top;
		bool ok;
		if (n_matched == 0) {
			ok = flirt_stream_skip_tree(b, depth + 1);
		} else {
			ok = flirt_stream_match_tree(ctx, b, buf_idx + len, saved_top, n_matched, depth + 1);
		}
		ctx->idx_pool_len = saved_top;
		if (!ok) {
			return false;
		}
	}
	return true;
}

static bool flirt_apply_matched_candidate(RzAnalysis *analysis, const FlirtCandidate *cand, RZ_NULLABLE const char *lib_name) {
	RzAnalysisFunction *next_module_function = NULL;
	ut32 name_index = 0;
	char raw_name[RZ_FLIRT_NAME_MAX];

	FlirtMatchedPubFunc *flirt_func;
	rz_vector_foreach (&cand->match_funcs, flirt_func) {
		if (UT64_ADD_OVFCHK(cand->addr, flirt_func->offset)) {
			continue;
		}
		ut64 target_addr = cand->addr + flirt_func->offset;
		if (next_module_function && target_addr == next_module_function->addr) {
			break;
		}
		next_module_function = rz_analysis_get_function_at(analysis, target_addr);
		if (!next_module_function || next_module_function->is_lib ||
			(next_module_function->name && rz_str_startswith(next_module_function->name, "flirt."))) {
			continue;
		}
		ut64 flirt_fcn_size = cand->match_module_len > flirt_func->offset ? cand->match_module_len - flirt_func->offset : 0;
		FlirtMatchedPubFunc *next_flirt_func;
		rz_vector_foreach (&cand->match_funcs, next_flirt_func) {
			if (!next_flirt_func->is_local && next_flirt_func->offset > flirt_func->offset) {
				ut64 delta = next_flirt_func->offset - flirt_func->offset;
				if (!flirt_fcn_size || delta < flirt_fcn_size) {
					flirt_fcn_size = delta;
				}
			}
		}
		size_t copy_len = RZ_MIN(flirt_func->name_len, sizeof(raw_name) - 1);
		memcpy(raw_name, flirt_func->name, copy_len);
		raw_name[copy_len] = '\0';
		if (!flirt_apply_single_func(analysis, next_module_function, flirt_fcn_size, raw_name, &name_index, lib_name)) {
			return false;
		}
	}
	return true;
}

typedef struct flirt_sig_header_info_t {
	ut8 version;
	ut8 arch;
	ut16 features;
	size_t body_size;
} FlirtSigHeaderInfo;

static bool flirt_read_sig_header(RZ_NONNULL RzBuffer *flirt_buf, ut8 expected_arch,
	RZ_OUT FlirtSigHeaderInfo *hdr_out, RZ_OUT RZ_NULLABLE char **lib_name_out) {
	ZERO_FILL(*hdr_out);
	if (lib_name_out) {
		*lib_name_out = NULL;
	}

	ut8 version = flirt_parse_version(flirt_buf);
	if (!version) {
		return false;
	}
	if (version < 5 || version > 10) {
		RZ_LOG_ERROR("FLIRT: Unsupported flirt signature version\n");
		return false;
	}

	idasig_v5_t header = { 0 };
	if (!parse_v5_header(flirt_buf, &header)) {
		return false;
	}
	if (expected_arch != RZ_FLIRT_SIG_ARCH_ANY && header.arch != expected_arch) {
		RZ_LOG_ERROR("FLIRT: the binary architecture did not match the .sig one.\n");
		return false;
	}
	if (version >= 6) {
		idasig_v6_v7_t v6_v7 = { 0 };
		if (!parse_v6_v7_header(flirt_buf, &v6_v7)) {
			return false;
		}
		if (version >= 8) {
			idasig_v8_v9_t v8_v9 = { 0 };
			if (!parse_v8_v9_header(flirt_buf, &v8_v9)) {
				return false;
			}
			if (version >= 10) {
				idasig_v10_t v10 = { 0 };
				if (!parse_v10_header(flirt_buf, &v10)) {
					return false;
				}
			}
		}
	}

	ut8 name_buf[RZ_FLIRT_LIBRARY_NAME_MAX + 1];
	if (header.library_name_len > 0 &&
		rz_buf_read(flirt_buf, name_buf, header.library_name_len) != header.library_name_len) {
		RZ_LOG_ERROR("FLIRT: failed to read library name\n");
		return false;
	}
	name_buf[header.library_name_len] = '\0';

	ut64 total_size = rz_buf_size(flirt_buf);
	ut64 cur_pos = rz_buf_tell(flirt_buf);
	if (total_size == UT64_MAX || cur_pos > total_size || (total_size - cur_pos) > INT_MAX) {
		RZ_LOG_ERROR("FLIRT: invalid signature body size\n");
		return false;
	}
	size_t body_size = (size_t)(total_size - cur_pos);
	if ((header.features & IDASIG_FEATURE_COMPRESSED) && body_size == 0) {
		RZ_LOG_ERROR("FLIRT: empty compressed signature body.\n");
		return false;
	}

	if (lib_name_out) {
		*lib_name_out = rz_str_dup((const char *)name_buf);
		if (!*lib_name_out) {
			return false;
		}
	}
	hdr_out->version = version;
	hdr_out->arch = header.arch;
	hdr_out->features = header.features;
	hdr_out->body_size = body_size;
	return true;
}

static bool flirt_read_sig_body(RZ_NONNULL RzBuffer *flirt_buf, RZ_NONNULL const FlirtSigHeaderInfo *hdr,
	RZ_OUT ut8 **payload_out, RZ_OUT size_t *payload_size_out) {
	*payload_out = NULL;
	*payload_size_out = 0;

	size_t size = hdr->body_size;
	ut8 *buf = size ? malloc(size) : NULL;
	if (size && !buf) {
		RZ_LOG_ERROR("FLIRT: failed to allocate buffer for signature body\n");
		return false;
	}
	if (size && rz_buf_read(flirt_buf, buf, size) != (st64)size) {
		RZ_LOG_ERROR("FLIRT: failed to read signature body\n");
		free(buf);
		return false;
	}

	if (hdr->features & IDASIG_FEATURE_COMPRESSED) {
		int decompressed_size = 0;
		ut8 *decompressed_buf = NULL;
		if (hdr->version >= 5 && hdr->version < 7) {
			decompressed_buf = rz_inflate_ignore_header(buf, (int)size, NULL, &decompressed_size);
		} else {
			decompressed_buf = rz_inflate(buf, (int)size, NULL, &decompressed_size);
		}
		free(buf);
		if (!decompressed_buf || decompressed_size < 0) {
			RZ_LOG_ERROR("FLIRT: Failed to decompress buffer.\n");
			free(decompressed_buf);
			return false;
		}
		buf = decompressed_buf;
		size = (size_t)decompressed_size;
	}

	*payload_out = buf;
	*payload_size_out = size;
	return true;
}

static bool flirt_read_sig_payload(RZ_NONNULL RzBuffer *flirt_buf, ut8 expected_arch,
	RZ_OUT ut8 **payload_out, RZ_OUT size_t *payload_size_out,
	RZ_OUT ut8 *version_out, RZ_OUT RZ_NULLABLE ut8 *arch_out,
	RZ_OUT RZ_NULLABLE char **lib_name_out) {
	*payload_out = NULL;
	*payload_size_out = 0;
	*version_out = 0;
	if (arch_out) {
		*arch_out = 0;
	}
	if (lib_name_out) {
		*lib_name_out = NULL;
	}
	FlirtSigHeaderInfo hdr;
	char *lib_name = NULL;
	if (!flirt_read_sig_header(flirt_buf, expected_arch, &hdr, lib_name_out ? &lib_name : NULL)) {
		return false;
	}
	if (!flirt_read_sig_body(flirt_buf, &hdr, payload_out, payload_size_out)) {
		free(lib_name);
		return false;
	}
	*version_out = hdr.version;
	if (arch_out) {
		*arch_out = hdr.arch;
	}
	if (lib_name_out) {
		*lib_name_out = lib_name;
	}
	return true;
}

static bool flirt_apply_compressed(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL RzBuffer *flirt_buf, ut8 expected_arch, RZ_NULLABLE const char *lib_name) {
	RzList *fcns = rz_analysis_function_list(analysis);
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	RzFlagBind *flb = rz_analysis_get_flag_bind(analysis);

	size_t n_cands = 0;
	RzListIter *it_func = NULL;
	RzAnalysisFunction *func = NULL;
	rz_list_foreach (fcns, it_func, func) {
		if (func->is_lib || (func->name && rz_str_startswith(func->name, "flirt."))) {
			continue;
		}
		n_cands++;
	}

	FlirtSigHeaderInfo hdr;
	if (!flirt_read_sig_header(flirt_buf, expected_arch, &hdr, NULL)) {
		return false;
	}
	if (n_cands == 0) {
		return true;
	}

	ut8 *payload = NULL;
	size_t payload_size = 0;
	if (!flirt_read_sig_body(flirt_buf, &hdr, &payload, &payload_size)) {
		return false;
	}
	ut8 version = hdr.version;

	bool ret = false;
	FlirtStreamCtx ctx = { 0 };
	ctx.analysis = analysis;
	ctx.iob = iob;
	rz_vector_init(&ctx.tmp_pub_funcs, sizeof(FlirtMatchedPubFunc), NULL, NULL);
	rz_vector_init(&ctx.tmp_tail_bytes, sizeof(FlirtStreamTailByte), NULL, NULL);
	ctx.cands = RZ_NEWS0(FlirtCandidate, n_cands);
	ctx.bucket_order = RZ_NEWS(ut32, n_cands);
	if (!ctx.cands || !ctx.bucket_order) {
		goto exit;
	}

	size_t idx = 0;
	rz_list_foreach (fcns, it_func, func) {
		if (func->is_lib || (func->name && rz_str_startswith(func->name, "flirt."))) {
			continue;
		}
		ut64 func_size = rz_analysis_function_linear_size(func);
		if (func_size > INT_MAX) {
			RZ_LOG_WARN("FLIRT: Skipping oversized function %s at 0x%" PFMT64x "\n", func->name, func->addr);
			continue;
		}
		FlirtCandidate *cand = &ctx.cands[idx];
		ut32 prefix_read = (ut32)RZ_MIN(func_size, FLIRT_PREFIX_CACHE_SIZE);
		if (prefix_read > 0 && !iob->read_at(iob->io, func->addr, cand->prefix, (int)prefix_read)) {
			RZ_LOG_WARN("FLIRT: Skipping unreadable function %s at 0x%" PFMT64x "\n", func->name, func->addr);
			memset(cand->prefix, 0, sizeof(cand->prefix));
			continue;
		}
		cand->addr = func->addr;
		cand->func_size = func_size;
		cand->buf_size = (ut32)RZ_MAX(func_size, RZ_FLIRT_MAX_PRELUDE_SIZE);
		cand->max_readable_len = cand->buf_size;
		rz_vector_init(&cand->match_funcs, sizeof(FlirtMatchedPubFunc), NULL, NULL);
		ctx.bucket_count[cand->prefix[0]]++;
		idx++;
	}
	ctx.n_cands = idx;
	if (ctx.n_cands == 0) {
		ret = true;
		goto exit;
	}

	ut32 running = 0;
	ut32 bucket_cursor[256];
	for (ut32 b = 0; b < 256; b++) {
		ctx.bucket_start[b] = running;
		bucket_cursor[b] = running;
		running += ctx.bucket_count[b];
	}
	for (size_t i = 0; i < ctx.n_cands; i++) {
		ut8 b0 = ctx.cands[i].prefix[0];
		ctx.bucket_order[bucket_cursor[b0]++] = (ut32)i;
	}

	ParseStatus ps = {
		.data = payload,
		.size = payload_size,
		.pos = 0,
		.eof = false,
		.error = false,
		.version = version,
	};
	if (!flirt_stream_match_tree(&ctx, &ps, 0, 0, ctx.n_cands, 0)) {
		goto exit;
	}

	flb->push_fs(flb->f, "flirt");
	ret = true;
	for (size_t i = 0; i < ctx.n_cands; i++) {
		FlirtCandidate *cand = &ctx.cands[i];
		if (!cand->has_match) {
			continue;
		}
		RzAnalysisFunction *cur = rz_analysis_get_function_at(analysis, cand->addr);
		if (!cur || cur->is_lib || (cur->name && rz_str_startswith(cur->name, "flirt."))) {
			continue;
		}
		if (!flirt_apply_matched_candidate(analysis, cand, lib_name)) {
			ret = false;
			break;
		}
	}
	flb->pop_fs(flb->f);

exit:
	flirt_stream_ctx_fini(&ctx);
	free(payload);
	return ret;
}

/**
 * \brief Parses the RzBuffer containing a FLIRT structure and returns an RzFlirtNode
 *
 * Parses the RzBuffer containing a FLIRT structure and returns an RzFlirtNode if expected_arch
 * matches the id or RZ_FLIRT_SIG_ARCH_ANY is set.
 *
 * \param  flirt_buf     The buffer to read
 * \param  expected_arch The expected arch to be used for the buffer
 * \param  info          Pointer to a RzFlirtInfo that can be used to get info about the sig file
 * \return               Parsed FLIRT node
 */
RZ_API RZ_OWN RzFlirtNode *rz_sign_flirt_parse_compressed_pattern_from_buffer(RZ_NONNULL RzBuffer *flirt_buf, ut8 expected_arch, RZ_NULLABLE RzFlirtInfo *info) {
	rz_return_val_if_fail(flirt_buf && expected_arch <= RZ_FLIRT_SIG_ARCH_ANY, NULL);

	char *name = NULL;
	ut8 *buf = NULL;
	size_t size = 0;
	ut8 version = 0;
	ut8 arch = 0;
	RzFlirtNode *node = NULL;
	RzFlirtNode *ret = NULL;

	if (!flirt_read_sig_payload(flirt_buf, expected_arch, &buf, &size, &version, &arch, info ? &name : NULL)) {
		goto exit;
	}

	ParseStatus ps = {
		.data = buf,
		.size = size,
		.pos = 0,
		.eof = false,
		.error = false,
		.version = version,
	};

	if (!(node = RZ_NEW0(RzFlirtNode))) {
		RZ_LOG_ERROR("FLIRT: failed to allocate root RzFlirtNode\n");
		goto exit;
	}

	if (parse_tree(&ps, node)) {
		ret = node;
	} else {
		rz_sign_flirt_node_free(node);
	}

	if (info && ret) {
		info->type = RZ_FLIRT_FILE_TYPE_SIG;
		info->u.sig.version = version;
		info->u.sig.architecture = arch;
		info->u.sig.n_modules = rz_sign_flirt_node_count_nodes(ret);
		info->u.sig.name = name;
		name = NULL;
	}

exit:
	free(buf);
	free(name);
	return ret;
}

/**
 * \brief Parses the FLIRT file and applies the signatures
 *
 * \param  analysis       The RzAnalysis structure
 * \param  flirt_file     The FLIRT file to parse
 * \param  expected_arch  The architecture a .sig file must have, or RZ_FLIRT_SIG_ARCH_ANY
 * \return true if the signatures were successfully applied to the file, false
 *         on error or when no function is analyzed
 */
RZ_API bool rz_sign_flirt_apply(RZ_NONNULL RzAnalysis *analysis, RZ_NONNULL const char *flirt_file, ut8 expected_arch) {
	rz_return_val_if_fail(analysis && RZ_STR_ISNOTEMPTY(flirt_file), false);
	RzBuffer *flirt_buf = NULL;
	RzFlirtNode *node = NULL;

	if (expected_arch > RZ_FLIRT_SIG_ARCH_ANY) {
		RZ_LOG_ERROR("FLIRT: unknown architecture %u\n", expected_arch);
		return false;
	}

	const char *extension = rz_str_lchr(flirt_file, '.');
	if (RZ_STR_ISEMPTY(extension) || (strcmp(extension, ".sig") != 0 && strcmp(extension, ".pat") != 0)) {
		RZ_LOG_ERROR("FLIRT: unknown extension '%s'\n", extension);
		return false;
	}

	if (!(flirt_buf = rz_buf_new_file(flirt_file, O_RDONLY, 0))) {
		RZ_LOG_ERROR("FLIRT: Can't open %s\n", flirt_file);
		return false;
	}

	// Without functions nothing can match, so the file is not parsed.
	if (rz_analysis_function_list_size(analysis) < 1) {
		RZ_LOG_ERROR("FLIRT: There are no analyzed functions. Have you run 'aa'?\n");
		rz_buf_free(flirt_buf);
		return false;
	}

	if (!strcmp(extension, ".sig")) {
		char *lib_name = flirt_lib_name_from_path(flirt_file);
		bool ok = flirt_apply_compressed(analysis, flirt_buf, expected_arch, lib_name);
		free(lib_name);
		rz_buf_free(flirt_buf);
		if (!ok) {
			RZ_LOG_ERROR("FLIRT: We encountered an error while parsing the file %s. Sorry.\n", flirt_file);
		}
		return ok;
	}

	node = rz_sign_flirt_parse_string_pattern_from_buffer(flirt_buf, RZ_FLIRT_NODE_OPTIMIZE_NONE, NULL);
	rz_buf_free(flirt_buf);
	if (node) {
		char *lib_name = flirt_lib_name_from_path(flirt_file);
		bool matched = node_match_functions(analysis, node, lib_name);
		free(lib_name);
		if (!matched) {
			RZ_LOG_ERROR("FLIRT: Error while scanning the file %s\n", flirt_file);
		}
		rz_sign_flirt_node_free(node);
		return matched;
	}
	RZ_LOG_ERROR("FLIRT: We encountered an error while parsing the file %s. Sorry.\n", flirt_file);
	return false;
}

/**
 * \brief Counts the number of FLIRT signatures in the node
 *
 * \param  flirt_file The FLIRT node to use to count
 * \return            Number of signatures
 */
RZ_API ut32 rz_sign_flirt_node_count_nodes(RZ_NONNULL const RzFlirtNode *node) {
	rz_return_val_if_fail(node, 0);
	ut32 count = 0;
	RzListIter *it;
	RzFlirtNode *child;
	rz_list_foreach (node->child_list, it, child) {
		count += rz_sign_flirt_node_count_nodes(child);
	}
	if (rz_list_length(node->module_list) > 0) {
		count += 1;
	}
	return count;
}

static inline bool rz_write_vle16(RzBuffer *buffer, ut16 val) {
	ut8 tmp[10];
	ut32 n_bytes = 0;
	if (val > 0x7FFF) {
		RZ_LOG_ERROR("FLIRT: the variable length value is too big\n");
		return false;
	} else if (val > 0x7F) {
		// 16 bit value with max value 0x1FFF
		n_bytes = 2;
		tmp[0] = 0x80 | (val >> 8);
		tmp[1] = val & 0xFF;
	} else {
		// 8 bit value with max value 0x1F
		n_bytes = 1;
		tmp[0] = val;
	}
	rz_buf_append_bytes(buffer, tmp, n_bytes);
	return true;
}

static inline bool rz_write_vle32(RzBuffer *buffer, ut32 val) {
	ut8 tmp[10];
	ut32 n_bytes = 0;

	if (val > 0x1FFFFFFF) {
		n_bytes = 5;
		tmp[0] = 0xFF; // includes the 0xE0 mask
		tmp[1] = (val >> 24) & 0xFF;
		tmp[2] = (val >> 16) & 0xFF;
		tmp[3] = (val >> 8) & 0xFF;
		tmp[4] = val & 0xFF;
	} else if (val > 0x3FFF) {
		n_bytes = 4;
		tmp[0] = 0xC0 | ((val >> 24) & 0x3F);
		tmp[1] = (val >> 16) & 0xFF;
		tmp[2] = (val >> 8) & 0xFF;
		tmp[3] = val & 0xFF;
	} else if (val > 0x7F) {
		n_bytes = 2;
		tmp[0] = 0x80 | ((val >> 8) & 0x3F);
		tmp[1] = val & 0xFF;
	} else {
		n_bytes = 1;
		tmp[0] = val;
	}

	rz_buf_append_bytes(buffer, tmp, n_bytes);
	return true;
}

static inline bool rz_write_vle64(RzBuffer *buffer, ut64 val) {
	return rz_write_vle32(buffer, (val >> 32) & UT32_MAX) && rz_write_vle32(buffer, val & UT32_MAX);
}

static bool flirt_has_references(RZ_NONNULL const RzFlirtModule *module) {
	return module->referenced_functions && rz_list_length(module->referenced_functions) > 0;
}

static bool rz_write_versioned_vle(RzBuffer *buffer, ut32 value, ut8 version) {
	if (version < 9) {
		return rz_write_vle16(buffer, value);
	}
	return rz_write_vle32(buffer, value);
}

static bool flirt_write_module(RZ_NONNULL const RzFlirtModule *module, RZ_NONNULL RzBuffer *buffer, ut8 flags, ut8 version, bool first) {
	ut8 tmp[4];
	size_t value = 0;
	ut32 base_offset = 0;
	RzListIter *it;
	RzFlirtFunction *func;
	RzFlirtTailByte *byte;
	bool has_ref = flirt_has_references(module);

	if (first) {
		rz_buf_append_le_bits(buffer, tmp, module->crc_length, 8);

		rz_buf_append_be_bits(buffer, tmp, module->crc16, 16);
	}
	rz_write_vle32(buffer, module->length);

	if (has_ref) {
		flags |= IDASIG_PARSE_READ_REFERENCED_FUNCTIONS;
	}
	if (rz_list_length(module->tail_bytes) > 0) {
		flags |= IDASIG_PARSE_READ_TAIL_BYTES;
	}

	rz_list_foreach (module->public_functions, it, func) {
		if (value > 0) {
			tmp[0] = IDASIG_PARSE_MORE_PUBLIC_NAMES;
			rz_buf_append_bytes(buffer, tmp, 1);
		}
		rz_write_vle32(buffer, func->offset - base_offset);
		base_offset = func->offset;
		tmp[0] = 0;
		if (func->is_local) {
			tmp[0] |= IDASIG_FUNCTION_LOCAL;
		}
		if (func->is_collision) {
			tmp[0] |= IDASIG_FUNCTION_UNRESOLVED_COLLISION;
		}
		if (tmp[0]) {
			rz_buf_append_bytes(buffer, tmp, 1);
		}
		rz_buf_append_string(buffer, func->name);
		value++;
	}

	if (value > 0) {
		rz_buf_append_bytes(buffer, &flags, 1);
	}

	value = rz_list_length(module->tail_bytes);
	if (value) {
		if (version >= 8) {
			// n of tail bytes.
			rz_write_versioned_vle(buffer, value, version);
		}
		value = 0;
		rz_list_foreach (module->tail_bytes, it, byte) {
			if (version < 8 && value > 1) {
				RZ_LOG_WARN("FLIRT: the number of tail bytes (%u) is > 1 when version %u does allow only 1\n", rz_list_length(module->tail_bytes), version);
				break;
			}
			value++;

			rz_write_versioned_vle(buffer, byte->offset, version);
			rz_buf_append_le_bits(buffer, tmp, byte->value, 8);
		}
	}

	if (has_ref) {
		// on sig files, it is not allowed to have multiple references.
		tmp[0] = 1;
		rz_buf_append_bytes(buffer, tmp, 1);

		value = 0;
		rz_list_foreach (module->referenced_functions, it, func) {
			if (value > 0) {
				break;
			}
			value++;

			rz_write_versioned_vle(buffer, func->offset, version);

			ut32 length = strlen(func->name);
			if (length > 0x7F) {
				tmp[0] = 0; // when name length is > 0x7F the length is preceeded by a 0x00
				rz_buf_append_bytes(buffer, tmp, 1);
			}
			rz_write_vle16(buffer, length);
			rz_buf_append_bytes(buffer, (ut8 *)func->name, length);
		}
	}

	return true;
}

static bool flirt_write_node(RZ_NONNULL const RzFlirtNode *node, RZ_NONNULL RzBuffer *buffer, ut8 version) {
	if (node->length > 64) {
		RZ_LOG_ERROR("FLIRT: pattern mask size is > 64.\n");
		return false;
	}

	RzListIter *it;
	RzFlirtNode *child;
	RzFlirtModule *module;

	ut32 n_childs = rz_list_length(node->child_list);
	rz_write_vle32(buffer, n_childs);

	if (n_childs < 1) {
		// leaf
		ut8 flags = 0;

		RzFlirtModule *last = rz_list_last_val(node->module_list);
		rz_list_foreach (node->module_list, it, module) {
			bool already_found = !(flags & IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC);
			if (last != module) {
				RzFlirtModule *next = rz_list_iter_get_next_data(it);
				if (next && next->crc16 == module->crc16) {
					flags = IDASIG_PARSE_MORE_MODULES_WITH_SAME_CRC;
				} else {
					flags = IDASIG_PARSE_MORE_MODULES;
				}
			} else {
				flags = 0;
			}
			if (!flirt_write_module(module, buffer, flags, version, already_found)) {
				return false;
			}
		}
		return true;
	}

	// tree
	rz_list_foreach (node->child_list, it, child) {
		// pattern mask size
		ut8 plen = child->length;
		rz_buf_append_bytes(buffer, &plen, 1);
		if (child->length < 0x10) {
			rz_write_vle16(buffer, child->variant_mask & UT16_MAX);
		} else if (child->length <= 0x20) {
			rz_write_vle32(buffer, child->variant_mask & UT32_MAX);
		} else if (child->length <= 0x40) {
			rz_write_vle64(buffer, child->variant_mask);
		} else {
			RZ_LOG_ERROR("FLIRT: pattern mask size cannot be > 64 bits\n");
			return false;
		}
		for (ut32 i = 0; i < child->length; i++) {
			if (child->pattern_mask[i] != 0xFF) {
				continue;
			}
			rz_buf_append_bytes(buffer, &child->pattern_bytes[i], 1);
		}
		if (!flirt_write_node(child, buffer, version)) {
			return false;
		}
	}

	return true;
}

/**
 * \brief Writes in the the RzBuffer the FLIRT signatures in compressed format
 *
 * \param  node   The FLIRT node to use as input
 * \param  buffer The buffer to write to
 * \return               Parsed FLIRT node
 */
RZ_API bool rz_sign_flirt_write_compressed_pattern_to_buffer(RZ_NONNULL const RzFlirtNode *node, RZ_NONNULL RzBuffer *buffer, RzFlirtCompressedOptions *options) {
	rz_return_val_if_fail(node && buffer && options, false);
	RzBuffer *body = buffer;

	if (options->version < 5 || options->version > 10) {
		RZ_LOG_ERROR("FLIRT: unsupported sig type version %u\n", options->version);
		return false;
	} else if (options->arch >= RZ_FLIRT_SIG_ARCH_ANY) {
		RZ_LOG_ERROR("FLIRT: unsupported architecture %u\n", options->arch);
		return false;
	} else if (RZ_STR_ISEMPTY(options->libname)) {
		RZ_LOG_ERROR("FLIRT: library name is empty\n");
		return false;
	}

	size_t library_name_len = strlen(options->libname);
	if (library_name_len > RZ_FLIRT_LIBRARY_NAME_MAX) {
		RZ_LOG_ERROR("FLIRT: library name is too big. max size is %u\n", RZ_FLIRT_LIBRARY_NAME_MAX);
		return false;
	}

	if (options->deflate) {
		if (options->version < 7) {
			RZ_LOG_ERROR("FLIRT: cannot deflate body due FLIRT version being < 7\n");
			return false;
		}

		body = rz_buf_new_empty(0);
		if (!body) {
			RZ_LOG_ERROR("FLIRT: cannot allocate body buffer\n");
			return false;
		}
	}

	ut8 tmp[32];
	ut32 n_functions = rz_sign_flirt_node_count_nodes(node);

	// magic
	rz_buf_append_string(buffer, "IDASGN");

	// version
	rz_buf_append_le_bits(buffer, tmp, options->version, 8);

	// arch
	rz_buf_append_le_bits(buffer, tmp, options->arch, 8);

	// file_types (little endian)
	rz_buf_append_le_bits(buffer, tmp, options->file, 32);

	// os_types (little endian)
	rz_buf_append_le_bits(buffer, tmp, options->os, 16);

	// app_types (little endian)
	rz_buf_append_le_bits(buffer, tmp, options->app, 16);

	// features (little endian)
	rz_buf_append_le_bits(buffer, tmp, options->deflate ? IDASIG_FEATURE_COMPRESSED : IDASIG_FEATURE_NONE, 16);

	// n_functions (little endian) - used only in v5.
	rz_buf_append_le_bits(buffer, tmp, options->version >= 6 ? 0 : n_functions, 16);

	// crc16 (little endian)
	rz_buf_append_le_bits(buffer, tmp, 0, 16);

	// ctype (little endian)
	memset(tmp, 0, 12);
	rz_buf_append_bytes(buffer, tmp, 12);

	// library_name_len (max 255)
	rz_buf_append_le_bits(buffer, tmp, library_name_len, 8);

	// crc16_ctypes (little endian)
	rz_buf_append_le_bits(buffer, tmp, IDASIG_FEATURE_NONE, 16);

	if (options->version >= 6) {
		// n_functions (little endian)
		rz_buf_append_le_bits(buffer, tmp, n_functions, 32);
	}

	if (options->version >= 8) {
		// pattern_size (little endian) - we always use 32 bytes prelude
		rz_buf_append_le_bits(buffer, tmp, RZ_FLIRT_MAX_PRELUDE_SIZE, 16);
	}

	if (options->version >= 10) {
		// unknown (little endian)
		rz_buf_append_le_bits(buffer, tmp, 0, 16);
	}

	// library name
	rz_buf_append_string(buffer, options->libname);

	if (!flirt_write_node(node, body, options->version)) {
		if (options->deflate) {
			rz_buf_free(body);
		}
		return false;
	}

	bool ret = true;
	if (options->deflate) {
		ut64 block_size = 1ull << 20; // 1 Mb
		if (!rz_deflatew_buf(body, buffer, block_size, NULL, 15)) {
			RZ_LOG_ERROR("FLIRT: cannot deflate body\n");
			ret = false;
		}
		rz_buf_free(body);
	}
	return ret;
}
