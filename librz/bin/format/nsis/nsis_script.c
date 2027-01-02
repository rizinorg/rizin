// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file nsis_script.c
 * \brief Bytecode-to-NSI script decompiler for NSIS archives ([NSIS].nsi).
 */

#include "nsis.h"

#define NSIS_MAX_SCRIPT_BYTES (16U * 1024U * 1024U)
#define NSIS_PAGE_STRIDE      64U
#define NSIS_PAGE_CBS_OFF     8U
#define NSIS_SEC_HDR_MIN_SIZE 24U
#define NSIS_SEC_FLAGS_OFF    8U
#define NSIS_SEC_CODE_OFF     12U
#define NSIS_SEC_CODESZ_OFF   16U
#define NSIS_MAX_CB_SLOTS     10U

/* CommonHeader parameter block relative offsets (from arch->params_offset) */
#define NSIS_PARAMS_REG_ROOT_OFF 0x00U
#define NSIS_PARAMS_REG_KEY_OFF  0x04U
#define NSIS_PARAMS_REG_VAL_OFF  0x08U

/* Section flags */
#define NSIS_SF_SELECTED  0x01U
#define NSIS_SF_SECGRP    0x02U
#define NSIS_SF_SECGRPEND 0x04U
#define NSIS_SF_BOLD      0x08U
#define NSIS_SF_RO        0x10U
#define NSIS_SF_EXPAND    0x20U

/* Delete / RMDir flags (fileform.h) */
#define NSIS_DEL_DIR     0x01U
#define NSIS_DEL_RECURSE 0x02U
#define NSIS_DEL_REBOOT  0x04U

/* Registry root key constants */
#define NSIS_REG_ROOT_SHCTX 0x00000000U
#define NSIS_REG_ROOT_HKCR  0x80000000U
#define NSIS_REG_ROOT_HKCU  0x80000001U
#define NSIS_REG_ROOT_HKLM  0x80000002U
#define NSIS_REG_ROOT_HKU   0x80000003U
#define NSIS_REG_ROOT_HKPD  0x80000004U
#define NSIS_REG_ROOT_HKCC  0x80000005U
#define NSIS_REG_ROOT_HKDD  0x80000006U
#define NSIS_REG_ROOT_HKPT  0x80000050U
#define NSIS_REG_ROOT_HKPN  0x80000060U

/* Registry value types */
#define NSIS_REG_TYPE_SZ        1
#define NSIS_REG_TYPE_EXPAND_SZ 2
#define NSIS_REG_TYPE_BINARY    3
#define NSIS_REG_TYPE_DWORD     4
#define NSIS_REG_TYPE_MULTI_SZ  7
#define NSIS_DELREG_IFEMPTY     0x02

/* MessageBox flag bits */
#define NSIS_MB_USERICON      0x00000080U
#define NSIS_MB_SETFOREGROUND 0x00010000U
#define NSIS_MB_TOPMOST       0x00040000U
#define NSIS_MB_SD_SHIFT      21U

/* Win32 FileOpen / FileSeek constants */
#define NSIS_WIN_GENERIC_READ  0x80000000U
#define NSIS_WIN_GENERIC_WRITE 0x40000000U
#define NSIS_WIN_CREATE_ALWAYS 2U
#define NSIS_WIN_OPEN_EXISTING 3U
#define NSIS_WIN_OPEN_ALWAYS   4U
#define NSIS_FSEEK_SET         0
#define NSIS_FSEEK_CUR         1
#define NSIS_FSEEK_END         2

/* SetRegView / SetDetailsPrint / GetOsInfo / LoadAndSetImage constants */
#define NSIS_REGVIEW_64             256U
#define NSIS_DPRINT_BOTH            0U
#define NSIS_DPRINT_TEXTONLY        2U
#define NSIS_DPRINT_LISTONLY        4U
#define NSIS_DPRINT_NONE            6U
#define NSIS_GETOSINFO_KNOWNFOLDER  0
#define NSIS_GETOSINFO_READMEMORY   1
#define NSIS_DLLVER_PRODUCT_VERSION 2
#define NSIS_INTOP_LOGICAL_NOT      7U
#define NSIS_LASIF_HWND             0x00000100U

/* exec_flags_t field indices */
typedef enum {
	NSIS_EXEC_FLAG_AUTOCLOSE = 0,
	NSIS_EXEC_FLAG_SHELLVARCONTEXT = 1,
	NSIS_EXEC_FLAG_ERRORS = 2,
	NSIS_EXEC_FLAG_ABORT = 3,
	NSIS_EXEC_FLAG_REBOOTFLAG = 4,
	NSIS_EXEC_FLAG_SILENT = 8,
	NSIS_EXEC_FLAG_INSTDIRERROR = 9,
	NSIS_EXEC_FLAG_ERRORLEVEL = 11,
	NSIS_EXEC_FLAG_REGVIEW = 12,
	NSIS_EXEC_FLAG_DETAILSPRINT = 13,
} NsisExecFlag;

/* Instruction marker bits */
#define NSIS_MARK_LABEL 0x01U
#define NSIS_MARK_FUNC  0x02U
#define NSIS_MARK_INITP 0x04U

static const char *const nsis_cb_names_inst[NSIS_MAX_CB_SLOTS] = {
	".onInit",
	".onInstSuccess",
	".onInstFailed",
	".onUserAbort",
	".onGUIInit",
	".onGUIEnd",
	".onMouseOverSection",
	".onVerifyInstDir",
	".onSelChange",
	".onRebootFailed",
};

static const char *const nsis_cb_names_uninst[NSIS_MAX_CB_SLOTS] = {
	"un.onInit",
	"un.onUninstSuccess",
	"un.onUninstFailed",
	"un.onUserAbort",
	"un.onGUIInit",
	"un.onGUIEnd",
	"un.onMouseOverSection",
	"un.onVerifyInstDir",
	"un.onSelChange",
	"un.onRebootFailed",
};

static const ut8 nsis_init_plugins_seq[14] = {
	NSIS_EW_SETFLAG,
	NSIS_EW_STRCMP,
	NSIS_EW_PUSHPOP,
	NSIS_EW_SETFLAG,
	NSIS_EW_GETTEMPFILENAME,
	NSIS_EW_DELETEFILE,
	NSIS_EW_CREATEDIR,
	NSIS_EW_IFFLAG,
	NSIS_EW_ASSIGNVAR,
	NSIS_EW_PUSHPOP,
	NSIS_EW_RET,
	NSIS_EW_MESSAGEBOX,
	NSIS_EW_QUIT,
	NSIS_EW_RET,
};

/* NSIS 3.09+ InitPluginsDir with retry counter loop */
static const ut8 nsis_init_plugins_seq_v309[19] = {
	NSIS_EW_SETFLAG,
	NSIS_EW_STRCMP,
	NSIS_EW_PUSHPOP,
	NSIS_EW_PUSHPOP,
	NSIS_EW_ASSIGNVAR,
	NSIS_EW_SETFLAG,
	NSIS_EW_GETTEMPFILENAME,
	NSIS_EW_DELETEFILE,
	NSIS_EW_CREATEDIR,
	NSIS_EW_IFFLAG,
	NSIS_EW_ASSIGNVAR,
	NSIS_EW_PUSHPOP,
	NSIS_EW_PUSHPOP,
	NSIS_EW_RET,
	NSIS_EW_INTOP,
	NSIS_EW_STRCMP,
	NSIS_EW_MESSAGEBOX,
	NSIS_EW_QUIT,
	NSIS_EW_RET,
};

static const char *nsis_dialect_name(NsisDialect d) {
	switch (d) {
	case NSIS_DIALECT_NSIS2_ANSI:
		return "NSIS-2 ANSI";
	case NSIS_DIALECT_NSIS3_ANSI:
		return "NSIS-3 ANSI";
	case NSIS_DIALECT_NSIS3_UNICODE:
		return "NSIS-3 Unicode";
	case NSIS_DIALECT_PARK_UNICODE:
		return "NSIS-Park Unicode";
	default:
		return "unknown";
	}
}

static const char *nsis_layout_name(NsisOpcodeLayout l) {
	switch (l) {
	case NSIS_LAYOUT_STANDARD:
		return "standard";
	case NSIS_LAYOUT_LOG:
		return "log";
	case NSIS_LAYOUT_PARK1:
		return "park1";
	case NSIS_LAYOUT_PARK2:
		return "park2";
	case NSIS_LAYOUT_PARK3:
		return "park3";
	default:
		return "unknown";
	}
}

static const char *nsis_reg_root_name(ut32 root) {
	switch (root) {
	case NSIS_REG_ROOT_SHCTX:
		return "SHCTX";
	case NSIS_REG_ROOT_HKCR:
		return "HKCR";
	case NSIS_REG_ROOT_HKCU:
		return "HKCU";
	case NSIS_REG_ROOT_HKLM:
		return "HKLM";
	case NSIS_REG_ROOT_HKU:
		return "HKU";
	case NSIS_REG_ROOT_HKPD:
		return "HKPD";
	case NSIS_REG_ROOT_HKCC:
		return "HKCC";
	case NSIS_REG_ROOT_HKDD:
		return "HKDD";
	case NSIS_REG_ROOT_HKPT:
		return "HKPT";
	case NSIS_REG_ROOT_HKPN:
		return "HKPN";
	default:
		return "HK_UNKNOWN";
	}
}

static const char *nsis_mb_id_name(ut32 id) {
	static const char *const ids[] = {
		"0", "IDOK", "IDCANCEL", "IDABORT", "IDRETRY", "IDIGNORE", "IDYES", "IDNO",
		"IDCLOSE", "IDHELP", "IDTRYAGAIN", "IDCONTINUE"
	};
	return id < RZ_ARRAY_SIZE(ids) ? ids[id] : "ID_UNKNOWN";
}

static void nsis_append_quoted_str(const NsisArchive *arch, RzStrBuf *sb, st32 str_off) {
	char *s = rz_bin_nsis_decode_string(arch, str_off, true);
	rz_strbuf_appendf(sb, "\"%s\"", s ? s : "");
	free(s);
}

static void nsis_append_var(RzStrBuf *sb, st32 var_idx) {
	char vbuf[32];
	if (var_idx < 0) {
		rz_strbuf_appendf(sb, "%" PFMT32d, var_idx);
		return;
	}
	rz_bin_nsis_var_name((ut32)var_idx, vbuf, sizeof(vbuf));
	rz_strbuf_append(sb, vbuf);
}

static void nsis_append_jump(RzStrBuf *sb, st32 target, ut32 num_entries) {
	if (target == 0) {
		rz_strbuf_append(sb, "0");
	} else if (target > 0 && (ut32)(target - 1) < num_entries) {
		rz_strbuf_appendf(sb, "label_%" PFMT32u, (ut32)(target - 1));
	} else if (target < 0) {
		char vbuf[32];
		rz_bin_nsis_var_name((ut32)(-(st64)target - 1), vbuf, sizeof(vbuf));
		rz_strbuf_append(sb, vbuf);
	} else {
		rz_strbuf_appendf(sb, "%" PFMT32d, target);
	}
}

static bool nsis_parse_u32_str(const char *s, ut32 *val_out) {
	if (RZ_STR_ISEMPTY(s)) {
		return false;
	}
	char *end = NULL;
	unsigned long v = strtoul(s, &end, 0);
	if (!end || *end != '\0' || v > UT32_MAX) {
		return false;
	}
	*val_out = (ut32)v;
	return true;
}

static void nsis_append_mb_flags(RzStrBuf *sb, ut32 param) {
	static const char *const buttons[] = {
		"MB_OK", "MB_OKCANCEL", "MB_ABORTRETRYIGNORE", "MB_YESNOCANCEL",
		"MB_YESNO", "MB_RETRYCANCEL", "MB_CANCELTRYCONTINUE"
	};
	static const char *const icons[] = {
		NULL, "MB_ICONSTOP", "MB_ICONQUESTION", "MB_ICONEXCLAMATION", "MB_ICONINFORMATION"
	};
	ut32 btn = param & 0xfU;
	if (btn < RZ_ARRAY_SIZE(buttons)) {
		rz_strbuf_append(sb, buttons[btn]);
	} else {
		rz_strbuf_appendf(sb, "0x%" PFMT32x, btn);
	}
	ut32 icon = (param >> 4) & 0x7U;
	if (icon > 0 && icon < RZ_ARRAY_SIZE(icons) && icons[icon]) {
		rz_strbuf_appendf(sb, "|%s", icons[icon]);
	}
	if ((param & NSIS_MB_USERICON) != 0) {
		rz_strbuf_append(sb, "|MB_USERICON");
	}
	ut32 defbtn = (param >> 8) & 0xfU;
	if (defbtn > 0) {
		rz_strbuf_appendf(sb, "|MB_DEFBUTTON%" PFMT32u, defbtn + 1);
	}
	if ((param & NSIS_MB_TOPMOST) != 0) {
		rz_strbuf_append(sb, "|MB_TOPMOST");
	}
	if ((param & NSIS_MB_SETFOREGROUND) != 0) {
		rz_strbuf_append(sb, "|MB_SETFOREGROUND");
	}
}

static void nsis_mark_jump(ut8 *marks, ut32 num_entries, st32 target, ut8 bit) {
	if (target > 0 && (ut32)(target - 1) < num_entries) {
		marks[(ut32)(target - 1)] |= bit;
	}
}

static bool nsis_matches_op_seq(const NsisArchive *arch, ut32 start_idx, const ut8 *seq, size_t seq_len) {
	ut32 num = arch->blocks[NSIS_BLOCK_ENTRIES].num;
	if (start_idx > num || num - start_idx < seq_len) {
		return false;
	}
	const ut8 *base = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	for (size_t i = 0; i < seq_len; i++) {
		ut32 raw = rz_read_le32(base + ((size_t)start_idx + i) * NSIS_ENTRY_SIZE);
		if (rz_bin_nsis_normalize_opcode(arch->layout, raw) != seq[i]) {
			return false;
		}
	}
	return true;
}

static bool nsis_matches_init_plugins_dir(const NsisArchive *arch, ut32 start_idx) {
	return nsis_matches_op_seq(arch, start_idx, nsis_init_plugins_seq, RZ_ARRAY_SIZE(nsis_init_plugins_seq)) ||
		nsis_matches_op_seq(arch, start_idx, nsis_init_plugins_seq_v309, RZ_ARRAY_SIZE(nsis_init_plugins_seq_v309));
}

typedef struct nsis_section_span_t {
	ut32 code;
	ut32 code_size;
	ut32 flags;
	char *name;
} NsisSectionSpan;

static void nsis_section_span_free(NsisSectionSpan *s) {
	if (!s) {
		return;
	}
	free(s->name);
	free(s);
}

static RzPVector /*<NsisSectionSpan *>*/ *nsis_parse_sections(const NsisArchive *arch) {
	RzPVector *secs = rz_pvector_new((RzPVectorFree)nsis_section_span_free);
	if (!secs) {
		return NULL;
	}
	ut32 sec_off = arch->blocks[NSIS_BLOCK_SECTIONS].offset;
	ut32 sec_num = arch->blocks[NSIS_BLOCK_SECTIONS].num;
	if (sec_num == 0 || sec_num > NSIS_MAX_SECTIONS || sec_off >= arch->header_len) {
		return secs;
	}
	ut32 sec_end = arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	if (sec_end <= sec_off || sec_end > arch->header_len) {
		sec_end = (ut32)arch->header_len;
	}
	ut32 stride = (sec_end - sec_off) / sec_num;
	if (stride < NSIS_SEC_HDR_MIN_SIZE) {
		return secs;
	}
	for (ut32 i = 0; i < sec_num; i++) {
		ut64 off = (ut64)sec_off + (ut64)i * stride;
		if (off > arch->header_len || arch->header_len - off < NSIS_SEC_HDR_MIN_SIZE) {
			break;
		}
		const ut8 *p = arch->header_buf + off;
		st32 name_ptr = (st32)rz_read_le32(p);
		ut32 flags = rz_read_le32(p + NSIS_SEC_FLAGS_OFF);
		st32 code = (st32)rz_read_le32(p + NSIS_SEC_CODE_OFF);
		ut32 code_size = rz_read_le32(p + NSIS_SEC_CODESZ_OFF);
		if (code < 0) {
			continue;
		}
		NsisSectionSpan *sp = RZ_NEW0(NsisSectionSpan);
		if (!sp) {
			break;
		}
		sp->code = (ut32)code;
		sp->code_size = code_size;
		sp->flags = flags;
		sp->name = (name_ptr != 0) ? rz_bin_nsis_decode_string(arch, name_ptr, true) : rz_str_dup("");
		if (!rz_pvector_push(secs, sp)) {
			nsis_section_span_free(sp);
			break;
		}
	}
	return secs;
}

static void nsis_emit_setflag(const NsisArchive *arch, RzStrBuf *sb, const st32 p[6]) {
	char *val_str = rz_bin_nsis_decode_string(arch, p[1], false);
	ut32 num_val = 0;
	bool is_num = nsis_parse_u32_str(val_str, &num_val);

	switch ((NsisExecFlag)p[0]) {
	case NSIS_EXEC_FLAG_ERRORS:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetErrors lastused");
		} else {
			/* NSIS 3.10 encodes ClearErrors with p[1]==0 (""); older versions use "0" */
			rz_strbuf_append(sb, (p[1] == 0 || (is_num && num_val == 0)) ? "ClearErrors" : "SetErrors");
		}
		break;
	case NSIS_EXEC_FLAG_REBOOTFLAG:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetRebootFlag lastused");
		} else if (is_num && num_val <= 1) {
			rz_strbuf_appendf(sb, "SetRebootFlag %s", num_val != 0 ? "true" : "false");
		} else {
			rz_strbuf_appendf(sb, "SetRebootFlag \"%s\"", val_str ? val_str : "");
		}
		break;
	case NSIS_EXEC_FLAG_SHELLVARCONTEXT:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetShellVarContext lastused");
		} else if (is_num && num_val <= 1) {
			rz_strbuf_appendf(sb, "SetShellVarContext %s", num_val != 0 ? "all" : "current");
		} else {
			rz_strbuf_appendf(sb, "SetShellVarContext \"%s\"", val_str ? val_str : "");
		}
		break;
	case NSIS_EXEC_FLAG_AUTOCLOSE:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetAutoClose lastused");
		} else if (is_num && num_val <= 1) {
			rz_strbuf_appendf(sb, "SetAutoClose %s", num_val != 0 ? "true" : "false");
		} else {
			rz_strbuf_appendf(sb, "SetAutoClose \"%s\"", val_str ? val_str : "");
		}
		break;
	case NSIS_EXEC_FLAG_SILENT:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetSilent lastused");
		} else if (is_num && num_val <= 1) {
			rz_strbuf_appendf(sb, "SetSilent %s", num_val != 0 ? "silent" : "normal");
		} else {
			rz_strbuf_appendf(sb, "SetSilent \"%s\"", val_str ? val_str : "");
		}
		break;
	case NSIS_EXEC_FLAG_REGVIEW:
		if (p[2] > 0) {
			rz_strbuf_append(sb, "SetRegView lastused");
		} else if (is_num && (num_val == 0 || num_val == NSIS_REGVIEW_64)) {
			rz_strbuf_appendf(sb, "SetRegView %s", num_val == NSIS_REGVIEW_64 ? "64" : "32");
		} else {
			rz_strbuf_appendf(sb, "SetRegView \"%s\"", val_str ? val_str : "");
		}
		break;
	case NSIS_EXEC_FLAG_DETAILSPRINT:
		rz_strbuf_append(sb, "SetDetailsPrint ");
		if (p[2] > 0) {
			rz_strbuf_append(sb, "lastused");
		} else if (is_num && num_val == NSIS_DPRINT_BOTH) {
			rz_strbuf_append(sb, "both");
		} else if (is_num && num_val == NSIS_DPRINT_TEXTONLY) {
			rz_strbuf_append(sb, "textonly");
		} else if (is_num && num_val == NSIS_DPRINT_LISTONLY) {
			rz_strbuf_append(sb, "listonly");
		} else if (is_num && num_val == NSIS_DPRINT_NONE) {
			rz_strbuf_append(sb, "none");
		} else {
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		break;
	default:
		rz_strbuf_appendf(sb, "SetFlag %" PFMT32d " ", p[0]);
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	}
	free(val_str);
}

static void nsis_emit_instruction(const NsisArchive *arch, RzStrBuf *sb, ut32 idx, const ut8 *marks, ut32 num_entries) {
	const ut8 *ep = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset + (size_t)idx * NSIS_ENTRY_SIZE;
	ut32 raw_op = rz_read_le32(ep);
	ut32 op = rz_bin_nsis_normalize_opcode(arch->layout, raw_op);
	st32 p[6];
	for (size_t k = 0; k < 6; k++) {
		p[k] = (st32)rz_read_le32(ep + 4 + k * 4);
	}

	bool has_inline_comment = false;
	rz_strbuf_append(sb, "  ");
	switch (op) {
	case NSIS_EW_RET:
		rz_strbuf_append(sb, "Return");
		break;
	case NSIS_EW_NOP:
		if (p[0] == 0) {
			rz_strbuf_append(sb, "Nop");
		} else {
			rz_strbuf_append(sb, "Goto ");
			nsis_append_jump(sb, p[0], num_entries);
		}
		break;
	case NSIS_EW_ABORT:
		rz_strbuf_append(sb, "Abort");
		if (p[0] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
		}
		break;
	case NSIS_EW_QUIT:
		rz_strbuf_append(sb, "Quit");
		break;
	case NSIS_EW_CALL:
		if (p[1] == 1 && p[0] > 0 && (ut32)(p[0] - 1) < num_entries) {
			rz_strbuf_appendf(sb, "Call :label_%" PFMT32u, (ut32)(p[0] - 1));
		} else if (p[0] > 0 && (ut32)(p[0] - 1) < num_entries) {
			ut32 tgt = (ut32)(p[0] - 1);
			if ((marks[tgt] & NSIS_MARK_INITP) != 0) {
				rz_strbuf_appendf(sb, "InitPluginsDir ; [%04" PFMT32u "] Call func_%" PFMT32u, idx, tgt);
				has_inline_comment = true;
			} else {
				rz_strbuf_appendf(sb, "Call func_%" PFMT32u, tgt);
			}
		} else {
			rz_strbuf_append(sb, "Call ");
			nsis_append_jump(sb, p[0], num_entries);
		}
		break;
	case NSIS_EW_UPDATETEXT:
		rz_strbuf_append(sb, "DetailPrint ");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_SLEEP:
		rz_strbuf_append(sb, "Sleep ");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_BRINGTOFRONT:
		rz_strbuf_append(sb, "BringToFront");
		break;
	case NSIS_EW_CHDETAILSVIEW:
		rz_strbuf_appendf(sb, "SetDetailsView %" PFMT32d " %" PFMT32d, p[0], p[1]);
		break;
	case NSIS_EW_SETFILEATTRIBUTES:
		rz_strbuf_append(sb, "SetFileAttributes ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " 0x%" PFMT32x, (ut32)p[1]);
		break;
	case NSIS_EW_CREATEDIR:
		rz_strbuf_append(sb, p[1] != 0 ? "SetOutPath " : "CreateDirectory ");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_IFFILEEXISTS:
		rz_strbuf_append(sb, "IfFileExists ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		break;
	case NSIS_EW_SETFLAG:
		nsis_emit_setflag(arch, sb, p);
		break;
	case NSIS_EW_IFFLAG: {
		const char *ifname = "IfFlag";
		if (p[2] == NSIS_EXEC_FLAG_ERRORS) {
			ifname = "IfErrors";
		} else if (p[2] == NSIS_EXEC_FLAG_ABORT) {
			ifname = "IfAbort";
		} else if (p[2] == NSIS_EXEC_FLAG_REBOOTFLAG) {
			ifname = "IfRebootFlag";
		} else if (p[2] == NSIS_EXEC_FLAG_SILENT) {
			ifname = "IfSilent";
		}
		rz_strbuf_appendf(sb, "%s ", ifname);
		nsis_append_jump(sb, p[0], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		break;
	}
	case NSIS_EW_GETFLAG:
		if (p[1] == NSIS_EXEC_FLAG_ERRORLEVEL) {
			rz_strbuf_append(sb, "GetErrorLevel ");
		} else if (p[1] == NSIS_EXEC_FLAG_INSTDIRERROR) {
			rz_strbuf_append(sb, "GetInstDirError ");
		} else {
			rz_strbuf_appendf(sb, "GetFlag(%" PFMT32d ") ", p[1]);
		}
		nsis_append_var(sb, p[0]);
		break;
	case NSIS_EW_RENAME:
		rz_strbuf_appendf(sb, "Rename %s", p[2] != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_GETFULLPATHNAME:
		rz_strbuf_appendf(sb, "GetFullPathName %s", p[2] == 0 ? "/SHORT " : "");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_SEARCHPATH:
		rz_strbuf_append(sb, "SearchPath ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_GETTEMPFILENAME:
		rz_strbuf_append(sb, "GetTempFileName ");
		nsis_append_var(sb, p[0]);
		if (p[1] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		break;
	case NSIS_EW_EXTRACTFILE: {
		static const char *const ow_modes[] = { "on", "off", "try", "ifnewer", "ifdiff" };
		ut32 ow = (ut32)p[0] & 0x7U;
		rz_strbuf_append(sb, "File ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_appendf(sb, " ; [%04" PFMT32u "] offset=0x%" PFMT32x ", overwrite=%s",
			idx, (ut32)p[2], ow < RZ_ARRAY_SIZE(ow_modes) ? ow_modes[ow] : "custom");
		has_inline_comment = true;
		break;
	}
	case NSIS_EW_DELETEFILE:
		rz_strbuf_appendf(sb, "Delete %s", ((ut32)p[1] & NSIS_DEL_REBOOT) != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_MESSAGEBOX: {
		rz_strbuf_append(sb, "MessageBox ");
		nsis_append_mb_flags(sb, (ut32)p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		ut32 sd = ((ut32)p[0]) >> NSIS_MB_SD_SHIFT;
		if (sd != 0) {
			rz_strbuf_appendf(sb, " /SD %s", nsis_mb_id_name(sd));
		}
		if (p[2] != 0 || p[3] != 0) {
			rz_strbuf_appendf(sb, " %s ", nsis_mb_id_name((ut32)p[2]));
			nsis_append_jump(sb, p[3], num_entries);
		}
		if (p[4] != 0 || p[5] != 0) {
			rz_strbuf_appendf(sb, " %s ", nsis_mb_id_name((ut32)p[4]));
			nsis_append_jump(sb, p[5], num_entries);
		}
		break;
	}
	case NSIS_EW_RMDIR:
		rz_strbuf_appendf(sb, "RMDir %s%s",
			((ut32)p[1] & NSIS_DEL_RECURSE) != 0 ? "/r " : "",
			((ut32)p[1] & NSIS_DEL_REBOOT) != 0 ? "/REBOOTOK " : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		break;
	case NSIS_EW_STRLEN:
		rz_strbuf_append(sb, "StrLen ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_ASSIGNVAR:
		rz_strbuf_append(sb, "StrCpy ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0 || p[3] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
			if (p[3] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[3]);
			}
		}
		break;
	case NSIS_EW_STRCMP:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "StrCmpS" : "StrCmp");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[3], num_entries);
		break;
	case NSIS_EW_READENVSTR:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "ReadEnvStr" : "ExpandEnvStrings");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_INTCMP:
		rz_strbuf_appendf(sb, "Int%sCmp%s ",
			((ut32)p[5] & 0x8000U) != 0 ? "64" : "",
			((ut32)p[5] & 1U) != 0 ? "U" : "");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[3], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[4], num_entries);
		break;
	case NSIS_EW_INTOP: {
		static const char *const ops[] = {
			"+", "-", "*", "/", "|", "&", "^", "!", "||", "&&", "%", "<<", ">>", ">>>"
		};
		ut32 oi = (ut32)p[3];
		rz_strbuf_append(sb, "IntOp ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_appendf(sb, " %s", oi < RZ_ARRAY_SIZE(ops) ? ops[oi] : "?");
		if (oi != NSIS_INTOP_LOGICAL_NOT) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	}
	case NSIS_EW_INTFMT:
		rz_strbuf_appendf(sb, "%s ", p[3] != 0 ? "Int64Fmt" : "IntFmt");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		break;
	case NSIS_EW_PUSHPOP:
		if (p[2] != 0) {
			rz_strbuf_appendf(sb, "Exch %" PFMT32d, p[2]);
		} else if (p[1] != 0) {
			rz_strbuf_append(sb, "Pop ");
			nsis_append_var(sb, p[0]);
		} else {
			rz_strbuf_append(sb, "Push ");
			nsis_append_quoted_str(arch, sb, p[0]);
		}
		break;
	case NSIS_EW_FINDWINDOW:
		rz_strbuf_append(sb, "FindWindow ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		if (p[3] != 0 || p[4] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[3]);
			if (p[4] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[4]);
			}
		}
		break;
	case NSIS_EW_SENDMESSAGE:
		rz_strbuf_append(sb, "SendMessage ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[4]);
		if (p[0] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[0]);
		}
		break;
	case NSIS_EW_ISWINDOW:
		rz_strbuf_append(sb, "IsWindow ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[1], num_entries);
		rz_strbuf_append(sb, " ");
		nsis_append_jump(sb, p[2], num_entries);
		break;
	case NSIS_EW_GETDLGITEM:
		rz_strbuf_append(sb, "GetDlgItem ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		break;
	case NSIS_EW_SETCTLCOLORS:
		rz_strbuf_append(sb, "SetCtlColors ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " ; [%04" PFMT32u "] ctlcolors=0x%" PFMT32x, idx, (ut32)p[1]);
		has_inline_comment = true;
		break;
	case NSIS_EW_SETBRANDINGIMAGE:
		if (p[3] != 0 || p[0] < 0) {
			/* NSIS 3.05+ LoadAndSetImage: p[0]=out_var(-1=none), p[1]=image, p[2]=hwnd_str|imgid, p[3]=LASIF_* */
			rz_strbuf_append(sb, "LoadAndSetImage ");
			if (((ut32)p[3] & NSIS_LASIF_HWND) != 0) {
				rz_strbuf_append(sb, "/HWND ");
				nsis_append_quoted_str(arch, sb, p[2]);
				rz_strbuf_append(sb, " ");
			} else {
				rz_strbuf_appendf(sb, "/IMGID=%" PFMT32d " ", p[2]);
			}
			nsis_append_quoted_str(arch, sb, p[1]);
			if (p[0] >= 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_var(sb, p[0]);
			}
		} else {
			rz_strbuf_append(sb, "SetBrandingImage ");
			if (p[1] != 0) {
				rz_strbuf_appendf(sb, "/IMGID=%" PFMT32d " ", p[1]);
			}
			if (p[2] == 1) {
				rz_strbuf_append(sb, "/RESIZETOFIT ");
			}
			nsis_append_quoted_str(arch, sb, p[0]);
		}
		break;
	case NSIS_EW_CREATEFONT:
		rz_strbuf_append(sb, "CreateFont ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		break;
	case NSIS_EW_SHOWWINDOW:
		if (p[3] != 0) {
			rz_strbuf_append(sb, "EnableWindow ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		} else if (p[2] != 0) {
			rz_strbuf_append(sb, "HideWindow");
		} else {
			rz_strbuf_append(sb, "ShowWindow ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		break;
	case NSIS_EW_SHELLEXEC:
		rz_strbuf_append(sb, "ExecShell ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	case NSIS_EW_EXECUTE:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "ExecWait" : "Exec");
		nsis_append_quoted_str(arch, sb, p[0]);
		if (p[2] != 0 && p[1] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[1]);
		}
		break;
	case NSIS_EW_GETFILETIME:
		rz_strbuf_append(sb, "GetFileTime ");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		break;
	case NSIS_EW_GETDLLVERSION:
		rz_strbuf_appendf(sb, "GetDLLVersion %s", p[3] == NSIS_DLLVER_PRODUCT_VERSION ? "/ProductVersion " : "");
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		break;
	case NSIS_EW_REGISTERDLL:
		if (p[2] == 0) {
			rz_strbuf_appendf(sb, "CallInstDLL %s", p[3] == 1 ? "/NOUNLOAD " : "");
			nsis_append_quoted_str(arch, sb, p[0]);
			if (p[1] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[1]);
			}
		} else {
			char *fn = rz_bin_nsis_decode_string(arch, p[1], false);
			bool is_unreg = fn && RZ_STR_EQ(fn, "DllUnregisterServer");
			bool is_reg = fn && RZ_STR_EQ(fn, "DllRegisterServer");
			rz_strbuf_append(sb, is_unreg ? "UnRegDLL " : "RegDLL ");
			nsis_append_quoted_str(arch, sb, p[0]);
			if (!is_unreg && !is_reg && p[1] != 0) {
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[1]);
			}
			free(fn);
		}
		break;
	case NSIS_EW_CREATESHORTCUT:
		rz_strbuf_append(sb, "CreateShortCut ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	case NSIS_EW_COPYFILES:
		rz_strbuf_append(sb, "CopyFiles ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_REBOOT:
		rz_strbuf_append(sb, "Reboot");
		break;
	case NSIS_EW_WRITEINI:
		if (p[0] == 0) {
			rz_strbuf_append(sb, "FlushINI ");
			nsis_append_quoted_str(arch, sb, p[3]);
		} else if (p[4] != 0) {
			rz_strbuf_append(sb, "WriteINIStr ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		} else if (p[1] == 0) {
			rz_strbuf_append(sb, "DeleteINISec ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
		} else {
			rz_strbuf_append(sb, "DeleteINIStr ");
			nsis_append_quoted_str(arch, sb, p[3]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		break;
	case NSIS_EW_READINISTR:
		rz_strbuf_append(sb, "ReadINIStr ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		break;
	case NSIS_EW_DELREG:
		if (p[4] == 0) {
			rz_strbuf_appendf(sb, "DeleteRegValue %s ", nsis_reg_root_name((ut32)p[1]));
			nsis_append_quoted_str(arch, sb, p[2]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[3]);
		} else {
			rz_strbuf_appendf(sb, "DeleteRegKey %s%s ",
				(p[4] & NSIS_DELREG_IFEMPTY) != 0 ? "/ifempty " : "",
				nsis_reg_root_name((ut32)p[1]));
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	case NSIS_EW_WRITEREG: {
		const char *cmd = "WriteRegStr";
		bool is_bin = false;
		if ((p[4] == NSIS_REG_TYPE_SZ && p[5] == NSIS_REG_TYPE_EXPAND_SZ) ||
			p[4] == NSIS_REG_TYPE_EXPAND_SZ) {
			cmd = "WriteRegExpandStr";
		} else if (p[4] == NSIS_REG_TYPE_BINARY && p[5] == NSIS_REG_TYPE_MULTI_SZ) {
			cmd = "WriteRegMultiStr";
			is_bin = true;
		} else if (p[4] == NSIS_REG_TYPE_BINARY) {
			cmd = "WriteRegBin";
			is_bin = true;
		} else if (p[4] == NSIS_REG_TYPE_DWORD) {
			cmd = "WriteRegDWORD";
		}
		rz_strbuf_appendf(sb, "%s %s ", cmd, nsis_reg_root_name((ut32)p[0]));
		nsis_append_quoted_str(arch, sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		if (is_bin) {
			rz_strbuf_appendf(sb, " ; [%04" PFMT32u "] datablock_offset=0x%" PFMT32x, idx, (ut32)p[3]);
			has_inline_comment = true;
		} else {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[3]);
		}
		break;
	}
	case NSIS_EW_READREGSTR:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "ReadRegDWORD" : "ReadRegStr");
		nsis_append_var(sb, p[0]);
		rz_strbuf_appendf(sb, " %s ", nsis_reg_root_name((ut32)p[1]));
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		break;
	case NSIS_EW_REGENUM:
		rz_strbuf_appendf(sb, "%s ", p[4] != 0 ? "EnumRegKey" : "EnumRegValue");
		nsis_append_var(sb, p[0]);
		rz_strbuf_appendf(sb, " %s ", nsis_reg_root_name((ut32)p[1]));
		nsis_append_quoted_str(arch, sb, p[2]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		break;
	case NSIS_EW_FCLOSE:
		rz_strbuf_append(sb, "FileClose ");
		nsis_append_var(sb, p[0]);
		break;
	case NSIS_EW_FOPEN: {
		ut32 acc = (ut32)p[1];
		ut32 disp = (ut32)p[2];
		rz_strbuf_append(sb, "FileOpen ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[3]);
		if (disp == NSIS_WIN_OPEN_EXISTING && acc == NSIS_WIN_GENERIC_READ) {
			rz_strbuf_append(sb, " r");
		} else if (disp == NSIS_WIN_CREATE_ALWAYS && acc == NSIS_WIN_GENERIC_WRITE) {
			rz_strbuf_append(sb, " w");
		} else if (disp == NSIS_WIN_OPEN_ALWAYS && acc == (NSIS_WIN_GENERIC_READ | NSIS_WIN_GENERIC_WRITE)) {
			rz_strbuf_append(sb, " a");
		} else {
			rz_strbuf_appendf(sb, " 0x%" PFMT32x " %" PFMT32u, acc, disp);
		}
		break;
	}
	case NSIS_EW_FPUTS:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "FileWriteByte" : "FileWrite");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_FGETS:
		rz_strbuf_appendf(sb, "%s ", p[3] != 0 ? "FileReadByte" : "FileRead");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	case NSIS_EW_FPUTWS:
		rz_strbuf_appendf(sb, "%s ", p[2] != 0 ? "FileWriteWord" : "FileWriteUTF16LE");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_FGETWS:
		rz_strbuf_appendf(sb, "%s ", p[3] != 0 ? "FileReadWord" : "FileReadUTF16LE");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[1]);
		if (p[2] != 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, p[2]);
		}
		break;
	case NSIS_EW_FSEEK:
		rz_strbuf_append(sb, "FileSeek ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		if (p[3] == NSIS_FSEEK_CUR) {
			rz_strbuf_append(sb, " CUR");
		} else if (p[3] == NSIS_FSEEK_END) {
			rz_strbuf_append(sb, " END");
		} else if (p[3] == NSIS_FSEEK_SET) {
			rz_strbuf_append(sb, " SET");
		} else {
			rz_strbuf_appendf(sb, " %" PFMT32d, p[3]);
		}
		if (p[1] >= 0) {
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[1]);
		}
		break;
	case NSIS_EW_FINDCLOSE:
		rz_strbuf_append(sb, "FindClose ");
		nsis_append_var(sb, p[0]);
		break;
	case NSIS_EW_FINDNEXT:
		rz_strbuf_append(sb, "FindNext ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		break;
	case NSIS_EW_FINDFIRST:
		rz_strbuf_append(sb, "FindFirst ");
		nsis_append_var(sb, p[1]);
		rz_strbuf_append(sb, " ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[2]);
		break;
	case NSIS_EW_WRITEUNINSTALLER:
		rz_strbuf_append(sb, "WriteUninstaller ");
		nsis_append_quoted_str(arch, sb, p[0]);
		rz_strbuf_appendf(sb, " ; [%04" PFMT32u "] offset=0x%" PFMT32x ", icon_size=%" PFMT32u,
			idx, (ut32)p[1], (ut32)p[2]);
		has_inline_comment = true;
		break;
	case NSIS_EW_SECTIONSET: {
		static const char *const sec_ops[] = { "Text", "InstTypes", "Flags", "Code", "CodeSize", "Size" };
		if (p[2] >= 0) {
			ut32 t = (ut32)p[2];
			rz_strbuf_appendf(sb, "SectionGet%s ", t < RZ_ARRAY_SIZE(sec_ops) ? sec_ops[t] : "Op");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_var(sb, p[1]);
		} else {
			ut32 t = (ut32)(-(st64)p[2] - 1);
			rz_strbuf_appendf(sb, "SectionSet%s ", t < RZ_ARRAY_SIZE(sec_ops) ? sec_ops[t] : "Op");
			nsis_append_quoted_str(arch, sb, p[0]);
			rz_strbuf_append(sb, " ");
			nsis_append_quoted_str(arch, sb, t == 0 ? p[4] : p[1]);
		}
		break;
	}
	case NSIS_EW_INSTTYPESET:
		rz_strbuf_appendf(sb, "InstTypeOp(%" PFMT32d ") %" PFMT32d " %" PFMT32d, p[2], p[0], p[1]);
		break;
	case NSIS_EW_GETOSINFO:
		if (arch->dialect == NSIS_DIALECT_NSIS3_ANSI || arch->dialect == NSIS_DIALECT_NSIS3_UNICODE) {
			if (p[3] == NSIS_GETOSINFO_KNOWNFOLDER) {
				rz_strbuf_append(sb, "GetKnownFolderPath ");
				nsis_append_var(sb, p[1]);
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[2]);
			} else if (p[3] == NSIS_GETOSINFO_READMEMORY) {
				rz_strbuf_append(sb, "ReadMemory ");
				nsis_append_var(sb, p[1]);
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[2]);
				rz_strbuf_append(sb, " ");
				nsis_append_quoted_str(arch, sb, p[4]);
			} else {
				rz_strbuf_appendf(sb, "GetOsInfo(%" PFMT32d ")", p[3]);
			}
		} else {
			rz_strbuf_append(sb, "GetLabelAddr");
		}
		break;
	case NSIS_EW_LOCKWINDOW:
		rz_strbuf_appendf(sb, "LockWindow %s", p[0] != 0 ? "off" : "on");
		break;
	case NSIS_EW_LOG:
		if (p[0] != 0) {
			rz_strbuf_appendf(sb, "LogSet %s", p[1] != 0 ? "on" : "off");
		} else {
			rz_strbuf_append(sb, "LogText ");
			nsis_append_quoted_str(arch, sb, p[1]);
		}
		break;
	case NSIS_EW_FINDPROC:
		rz_strbuf_append(sb, "FindProc ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_GETFONTVERSION:
		rz_strbuf_append(sb, "GetFontVersion ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	case NSIS_EW_GETFONTNAME:
		rz_strbuf_append(sb, "GetFontName ");
		nsis_append_var(sb, p[0]);
		rz_strbuf_append(sb, " ");
		nsis_append_quoted_str(arch, sb, p[1]);
		break;
	default:
		rz_strbuf_appendf(sb, "; [%04" PFMT32u "] op_%" PFMT32u "(%" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ", %" PFMT32d ")",
			idx, raw_op, p[0], p[1], p[2], p[3], p[4], p[5]);
		has_inline_comment = true;
		break;
	}
	if (has_inline_comment) {
		rz_strbuf_append(sb, "\n");
	} else {
		rz_strbuf_appendf(sb, " ; [%04" PFMT32u "]\n", idx);
	}
}

/**
 * \brief Decompile an NSIS archive's bytecode entries into a human-readable [NSIS].nsi script.
 */
RZ_IPI RZ_OWN char *rz_bin_nsis_decompile_script(RZ_NONNULL const NsisArchive *arch) {
	rz_return_val_if_fail(arch && arch->header_buf, NULL);
	ut32 num_entries = arch->blocks[NSIS_BLOCK_ENTRIES].num;
	if (num_entries == 0) {
		return NULL;
	}

	ut8 *marks = RZ_NEWS0(ut8, num_entries);
	if (!marks) {
		return NULL;
	}

	/* Pass 1: discover all jump labels and called functions */
	const ut8 *base = arch->header_buf + arch->blocks[NSIS_BLOCK_ENTRIES].offset;
	for (ut32 i = 0; i < num_entries; i++) {
		const ut8 *ep = base + (size_t)i * NSIS_ENTRY_SIZE;
		ut32 op = rz_bin_nsis_normalize_opcode(arch->layout, rz_read_le32(ep));
		st32 p0 = (st32)rz_read_le32(ep + 4);
		st32 p1 = (st32)rz_read_le32(ep + 8);
		st32 p2 = (st32)rz_read_le32(ep + 12);
		st32 p3 = (st32)rz_read_le32(ep + 16);
		st32 p4 = (st32)rz_read_le32(ep + 20);
		st32 p5 = (st32)rz_read_le32(ep + 24);

		switch (op) {
		case NSIS_EW_CALL:
			if (p1 == 1) {
				nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_LABEL);
			} else {
				nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_FUNC);
				if (p0 > 0 && (ut32)(p0 - 1) < num_entries &&
					nsis_matches_init_plugins_dir(arch, (ut32)(p0 - 1))) {
					marks[(ut32)(p0 - 1)] |= NSIS_MARK_INITP;
				}
			}
			break;
		case NSIS_EW_NOP:
			nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_IFFILEEXISTS:
		case NSIS_EW_ISWINDOW:
			nsis_mark_jump(marks, num_entries, p1, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_IFFLAG:
			nsis_mark_jump(marks, num_entries, p0, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p1, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_MESSAGEBOX:
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p5, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_STRCMP:
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			break;
		case NSIS_EW_INTCMP:
			nsis_mark_jump(marks, num_entries, p2, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p3, NSIS_MARK_LABEL);
			nsis_mark_jump(marks, num_entries, p4, NSIS_MARK_LABEL);
			break;
		default:
			break;
		}
	}

	/* Collect named lifecycle callbacks and page callbacks */
	const char **named_funcs = RZ_NEWS0(const char *, num_entries);
	if (!named_funcs) {
		free(marks);
		return NULL;
	}
	bool is_uninst = (arch->fh_flags & NSIS_FH_FLAG_UNINSTALL) != 0;
	const char *const *cb_names = is_uninst ? nsis_cb_names_uninst : nsis_cb_names_inst;
	ut32 cb_cnt = RZ_MIN(arch->num_callbacks, NSIS_MAX_CB_SLOTS);
	if (cb_cnt > 0 && arch->header_len >= (size_t)arch->callbacks_offset + (size_t)cb_cnt * 4) {
		for (ut32 c = 0; c < cb_cnt; c++) {
			st32 cb_idx = (st32)rz_read_le32(arch->header_buf + arch->callbacks_offset + c * 4);
			if (cb_idx >= 0 && (ut32)cb_idx < num_entries) {
				named_funcs[(ut32)cb_idx] = cb_names[c];
			}
		}
	}

	/* Collect page callback entry indices */
	char **page_names = RZ_NEWS0(char *, num_entries);
	if (page_names) {
		ut32 pg_off = arch->blocks[NSIS_BLOCK_PAGES].offset;
		ut32 pg_num = arch->blocks[NSIS_BLOCK_PAGES].num;
		static const char *const pg_roles[3] = { "pre", "show", "leave" };
		for (ut32 k = 0; k < pg_num; k++) {
			ut64 off = (ut64)pg_off + (ut64)k * NSIS_PAGE_STRIDE;
			if (off > arch->header_len || arch->header_len - off < NSIS_PAGE_STRIDE) {
				break;
			}
			for (size_t r = 0; r < 3; r++) {
				st32 fn = (st32)rz_read_le32(arch->header_buf + off + NSIS_PAGE_CBS_OFF + r * 4);
				if (fn >= 0 && (ut32)fn < num_entries && !named_funcs[(ut32)fn] && !page_names[(ut32)fn]) {
					page_names[(ut32)fn] = rz_str_newf("%spage_%" PFMT32u "_%s",
						is_uninst ? "un." : "", k, pg_roles[r]);
				}
			}
		}
	}

	/* Index executable sections by start instruction in O(1) lookup table (skip SectionGroup/End markers) */
	RzPVector *sections = nsis_parse_sections(arch);
	const NsisSectionSpan **sec_at = RZ_NEWS0(const NsisSectionSpan *, num_entries);
	if (sections && sec_at) {
		void **it;
		rz_pvector_foreach (sections, it) {
			const NsisSectionSpan *sp = *it;
			if ((sp->flags & (NSIS_SF_SECGRP | NSIS_SF_SECGRPEND)) != 0) {
				continue;
			}
			if (sp->code < num_entries && !sec_at[sp->code]) {
				sec_at[sp->code] = sp;
			}
		}
	}

	RzStrBuf sb;
	rz_strbuf_init(&sb);

	/* Metadata header */
	rz_strbuf_appendf(&sb,
		"; NSIS Decompiled Script ([NSIS].nsi)\n"
		"; Dialect: %s%s | Layout: %s | Compression: %s (%s)\n"
		"; FirstHeader: offset=0x%" PFMT64x ", flags=0x%" PFMT32x ", header_size=%" PFMT32u ", archive_size=%" PFMT32u "\n"
		"; Counts: entries=%" PFMT32u ", sections=%" PFMT32u ", pages=%" PFMT32u ", langtables=%" PFMT32u "\n",
		nsis_dialect_name(arch->dialect),
		arch->is_64bit ? " 64-bit" : "",
		nsis_layout_name(arch->layout),
		rz_bin_nsis_codec_name(arch->codec),
		arch->solid ? "solid" : "non-solid",
		arch->first_header_off,
		arch->fh_flags,
		arch->header_size,
		arch->archive_size,
		num_entries,
		arch->blocks[NSIS_BLOCK_SECTIONS].num,
		arch->blocks[NSIS_BLOCK_PAGES].num,
		arch->blocks[NSIS_BLOCK_LANGTABLES].num);

	/* InstallDir & InstallDirRegKey directives */
	if (arch->header_len >= (size_t)arch->install_dir_offset + 4) {
		st32 inst_dir = (st32)rz_read_le32(arch->header_buf + arch->install_dir_offset);
		if (inst_dir != 0) {
			rz_strbuf_append(&sb, "InstallDir ");
			nsis_append_quoted_str(arch, &sb, inst_dir);
			rz_strbuf_append(&sb, "\n");
		}
	}
	if (arch->header_len >= (size_t)arch->params_offset + NSIS_PARAMS_REG_VAL_OFF + 4) {
		ut32 reg_root = rz_read_le32(arch->header_buf + arch->params_offset + NSIS_PARAMS_REG_ROOT_OFF);
		if (reg_root != 0 && reg_root != UT32_MAX) {
			st32 reg_key = (st32)rz_read_le32(arch->header_buf + arch->params_offset + NSIS_PARAMS_REG_KEY_OFF);
			st32 reg_val = (st32)rz_read_le32(arch->header_buf + arch->params_offset + NSIS_PARAMS_REG_VAL_OFF);
			if (reg_key != 0 || reg_val != 0) {
				rz_strbuf_appendf(&sb, "InstallDirRegKey %s ", nsis_reg_root_name(reg_root));
				nsis_append_quoted_str(arch, &sb, reg_key);
				rz_strbuf_append(&sb, " ");
				nsis_append_quoted_str(arch, &sb, reg_val);
				rz_strbuf_append(&sb, "\n");
			}
		}
	}
	rz_strbuf_append(&sb, "\n");

	/* Pass 2: emit instructions with section/function/label boundaries */
	bool in_block = false;
	bool in_section = false;
	ut32 sec_end_idx = UT32_MAX;
	for (ut32 i = 0; i < num_entries; i++) {
		if (rz_strbuf_length(&sb) >= NSIS_MAX_SCRIPT_BYTES) {
			rz_strbuf_append(&sb, "; ... truncated at script size limit\n");
			break;
		}

		const NsisSectionSpan *sec_hit = sec_at ? sec_at[i] : NULL;
		bool starts_named = named_funcs[i] != NULL || (page_names && page_names[i] != NULL);
		bool starts_func = (marks[i] & NSIS_MARK_FUNC) != 0 || (marks[i] & NSIS_MARK_INITP) != 0;
		ut32 cur_op = rz_bin_nsis_normalize_opcode(arch->layout,
			rz_read_le32(base + (size_t)i * NSIS_ENTRY_SIZE));
		/* NSIS section code_size excludes the trailing Return at code + code_size */
		bool close_after_ret = in_section && i == sec_end_idx &&
			cur_op == NSIS_EW_RET && !sec_hit && !starts_named && !starts_func;

		if (in_section && i == sec_end_idx && !close_after_ret) {
			rz_strbuf_append(&sb, "SectionEnd\n\n");
			in_block = false;
			in_section = false;
			sec_end_idx = UT32_MAX;
		}

		if (sec_hit || starts_named || starts_func) {
			if (in_block) {
				rz_strbuf_append(&sb, in_section ? "SectionEnd\n\n" : "FunctionEnd\n\n");
				in_block = false;
				in_section = false;
				sec_end_idx = UT32_MAX;
			}
			if (sec_hit && !starts_named) {
				rz_strbuf_appendf(&sb, "Section \"%s\" ; flags=0x%" PFMT32x ", entries=%" PFMT32u "\n",
					sec_hit->name ? sec_hit->name : "", sec_hit->flags, sec_hit->code_size);
				in_block = true;
				in_section = true;
				if (sec_hit->code_size > 0 && !UT32_ADD_OVFCHK(i, sec_hit->code_size)) {
					sec_end_idx = i + sec_hit->code_size;
				}
			} else if (named_funcs[i]) {
				rz_strbuf_appendf(&sb, "Function %s\n", named_funcs[i]);
				in_block = true;
			} else if (page_names && page_names[i]) {
				rz_strbuf_appendf(&sb, "Function %s\n", page_names[i]);
				in_block = true;
			} else if ((marks[i] & NSIS_MARK_INITP) != 0) {
				rz_strbuf_appendf(&sb, "Function InitPluginsDir ; func_%" PFMT32u "\n", i);
				in_block = true;
			} else {
				rz_strbuf_appendf(&sb, "Function func_%" PFMT32u "\n", i);
				in_block = true;
			}
		}

		if ((marks[i] & NSIS_MARK_LABEL) != 0) {
			rz_strbuf_appendf(&sb, "label_%" PFMT32u ":\n", i);
		}
		nsis_emit_instruction(arch, &sb, i, marks, num_entries);
		if (close_after_ret) {
			rz_strbuf_append(&sb, (i + 1 < num_entries) ? "SectionEnd\n\n" : "SectionEnd\n");
			in_block = false;
			in_section = false;
			sec_end_idx = UT32_MAX;
		}
	}

	if (in_block) {
		rz_strbuf_append(&sb, in_section ? "SectionEnd\n" : "FunctionEnd\n");
	}

	free(sec_at);
	rz_pvector_free(sections);
	if (page_names) {
		for (ut32 i = 0; i < num_entries; i++) {
			free(page_names[i]);
		}
		free(page_names);
	}
	free(named_funcs);
	free(marks);

	return rz_strbuf_drain_nofree(&sb);
}
