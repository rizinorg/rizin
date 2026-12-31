// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_set.h>
#include "core_private.h"

#define COM_GUID_MAX_SECTION_SIZE (64 * 1024 * 1024)
#define COM_GUID_MAX_HITS         4096
#define COM_GUID_RAW_SIZE         16

/**
 * \brief Frees a COM GUID scan hit.
 */
RZ_API void rz_core_com_guid_hit_free(RZ_NULLABLE RzCoreComGuidHit *hit) {
	if (!hit) {
		return;
	}
	free(hit->guid);
	free(hit->name);
	free(hit->section);
	free(hit);
}

static RZ_OWN Sdb *com_guid_open_db(RzCore *core) {
	if (!core || !core->sys_path) {
		return NULL;
	}
	char *fmt_dir = rz_path_system(core->sys_path, RZ_SDB_FORMAT);
	if (!fmt_dir) {
		return NULL;
	}
	char *sdb_path = rz_file_path_join(fmt_dir, "com_guids.sdb");
	free(fmt_dir);
	if (!sdb_path) {
		return NULL;
	}
	Sdb *db = NULL;
	if (rz_file_exists(sdb_path)) {
		db = sdb_new(NULL, sdb_path, 0);
	}
	free(sdb_path);
	return db;
}

static bool com_guid_normalize(const char *input, char out[37]) {
	if (RZ_STR_ISEMPTY(input)) {
		return false;
	}
	if (*input == '{') {
		input++;
	}
	size_t i = 0;
	for (; i < 36 && input[i]; i++) {
		char c = input[i];
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (c != '-') {
				return false;
			}
			out[i] = '-';
			continue;
		}
		if (c >= 'A' && c <= 'F') {
			c = (char)(c - 'A' + 'a');
		}
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
			return false;
		}
		out[i] = c;
	}
	if (i != 36) {
		return false;
	}
	if (input[36] && !(input[36] == '}' && input[37] == '\0')) {
		return false;
	}
	out[36] = '\0';
	return true;
}

/**
 * \brief Look up a canonical Windows COM CLSID/IID/FOLDERID GUID in `format/com_guids.sdb`.
 * \param core RzCore instance
 * \param guid GUID string (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, with optional `{...}` braces)
 * \return Owned symbol name (e.g. `CLSID_ShellLink`), or NULL if unknown
 */
RZ_API RZ_OWN char *rz_core_com_guid_lookup(RZ_NONNULL RzCore *core, RZ_NONNULL const char *guid) {
	rz_return_val_if_fail(core && guid, NULL);
	char norm[37];
	if (!com_guid_normalize(guid, norm)) {
		return NULL;
	}
	Sdb *db = com_guid_open_db(core);
	if (!db) {
		return NULL;
	}
	const char *val = sdb_const_get(db, norm);
	char *res = RZ_STR_ISNOTEMPTY(val) ? rz_str_dup(val) : NULL;
	sdb_free(db);
	return res;
}

static inline ut64 com_guid_prefilter_key(ut32 d1, ut16 d2, ut8 d4_0, ut8 d4_7) {
	return ((ut64)d1 << 32) | ((ut64)d2 << 16) | ((ut64)d4_0 << 8) | (ut64)d4_7;
}

static bool collect_prefilter_cb(void *user, const SdbKv *kv) {
	RzSetU *prefilter = user;
	const char *key = sdbkv_key(kv);
	if (!key || strlen(key) != 36) {
		return true;
	}
	char p1[9], p2[5], p40[3], p47[3];
	memcpy(p1, key, 8);
	p1[8] = '\0';
	memcpy(p2, key + 9, 4);
	p2[4] = '\0';
	memcpy(p40, key + 19, 2);
	p40[2] = '\0';
	memcpy(p47, key + 34, 2);
	p47[2] = '\0';
	ut32 d1 = (ut32)strtoul(p1, NULL, 16);
	ut16 d2 = (ut16)strtoul(p2, NULL, 16);
	ut8 d4_0 = (ut8)strtoul(p40, NULL, 16);
	ut8 d4_7 = (ut8)strtoul(p47, NULL, 16);
	rz_set_u_add(prefilter, com_guid_prefilter_key(d1, d2, d4_0, d4_7));
	return true;
}

static void annotate_com_guid_hit(RzCore *core, const RzCoreComGuidHit *hit) {
	if (!core || !hit || RZ_STR_ISEMPTY(hit->name) || RZ_STR_ISEMPTY(hit->guid)) {
		return;
	}
	if (core->flags) {
		char *flag_name = rz_str_newf("guid.%s", hit->name);
		if (flag_name) {
			RzFlagItem *existing = rz_flag_get(core->flags, flag_name);
			if (existing && existing->offset != hit->vaddr) {
				free(flag_name);
				flag_name = rz_str_newf("guid.%s.0x%" PFMT64x, hit->name, hit->vaddr);
			}
		}
		if (flag_name) {
			bool pushed = rz_flag_space_push(core->flags, "guids");
			rz_flag_set(core->flags, flag_name, hit->vaddr, COM_GUID_RAW_SIZE);
			if (pushed) {
				rz_flag_space_pop(core->flags);
			}
			free(flag_name);
		}
	}
	if (core->analysis) {
		char *comment = rz_str_newf("COM GUID: %s ({%s})", hit->name, hit->guid);
		if (comment) {
			rz_core_meta_comment_add(core, comment, hit->vaddr);
			free(comment);
		}
	}
}

static void scan_range_for_com_guids(RzCore *core, Sdb *db, RzSetU *prefilter, RzSetU *seen_vaddr,
	ut64 vaddr, ut64 size, const char *sec_name, bool annotate, RzPVector /*<RzCoreComGuidHit *>*/ *hits) {
	if (size < COM_GUID_RAW_SIZE || size > COM_GUID_MAX_SECTION_SIZE || rz_pvector_len(hits) >= COM_GUID_MAX_HITS) {
		return;
	}
	if (UT64_ADD_OVFCHK(vaddr, size)) {
		size = UT64_MAX - vaddr;
		if (size < COM_GUID_RAW_SIZE) {
			return;
		}
	}
	ut8 *buf = calloc(1, (size_t)size);
	if (!buf) {
		return;
	}
	int nread = rz_io_nread_at(core->io, vaddr, buf, (size_t)size);
	if (nread < COM_GUID_RAW_SIZE) {
		free(buf);
		return;
	}
	const size_t len = RZ_MIN((size_t)nread, (size_t)size);
	for (size_t off = 0; off + COM_GUID_RAW_SIZE <= len && rz_pvector_len(hits) < COM_GUID_MAX_HITS; off += 4) {
		if ((off & 0xfffU) == 0 && rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const ut32 d1 = rz_read_at_le32(buf, off);
		const ut16 d2 = rz_read_at_le16(buf, off + 4);
		if (!rz_set_u_contains(prefilter, com_guid_prefilter_key(d1, d2, buf[off + 8], buf[off + 15]))) {
			continue;
		}
		const ut64 hit_va = vaddr + off;
		if (rz_set_u_contains(seen_vaddr, hit_va)) {
			continue;
		}
		const ut16 d3 = rz_read_at_le16(buf, off + 6);
		char uuid_str[37];
		rz_strf(uuid_str, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
			d1, d2, d3, buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11],
			buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]);
		const char *name = sdb_const_get(db, uuid_str);
		if (RZ_STR_ISEMPTY(name)) {
			continue;
		}
		RzCoreComGuidHit *hit = RZ_NEW0(RzCoreComGuidHit);
		if (!hit) {
			break;
		}
		hit->vaddr = hit_va;
		hit->guid = rz_str_dup(uuid_str);
		hit->name = rz_str_dup(name);
		hit->section = rz_str_dup(sec_name ? sec_name : "");
		if (!hit->guid || !hit->name || !hit->section || !rz_pvector_push(hits, hit)) {
			rz_core_com_guid_hit_free(hit);
			break;
		}
		rz_set_u_add(seen_vaddr, hit_va);
		if (annotate) {
			annotate_com_guid_hit(core, hit);
		}
		off += COM_GUID_RAW_SIZE - 4;
	}
	free(buf);
}

/**
 * \brief Scan readable binary sections (or mapped IO ranges) for well-known Windows COM CLSID/IID/FOLDERID GUIDs.
 * \param core RzCore instance
 * \param annotate When true, create `guid.<name>` flags in the `guids` flagspace and attach `COM GUID` comments
 * \return Owned RzPVector of RzCoreComGuidHit*, or NULL on error
 */
RZ_API RZ_OWN RzPVector /*<RzCoreComGuidHit *>*/ *rz_core_com_guid_scan(RZ_NONNULL RzCore *core, bool annotate) {
	rz_return_val_if_fail(core, NULL);
	RzPVector *hits = rz_pvector_new((RzPVectorFree)rz_core_com_guid_hit_free);
	if (!hits) {
		return NULL;
	}
	Sdb *db = com_guid_open_db(core);
	if (!db) {
		return hits;
	}
	RzSetU *prefilter = rz_set_u_new();
	RzSetU *seen_vaddr = rz_set_u_new();
	if (!prefilter || !seen_vaddr) {
		rz_set_u_free(prefilter);
		rz_set_u_free(seen_vaddr);
		sdb_free(db);
		return hits;
	}
	sdb_foreach(db, collect_prefilter_cb, prefilter);

	const bool va = !core->io || core->io->va;
	bool scanned_sections = false;
	RzBinObject *obj = core->bin ? rz_bin_cur_object(core->bin) : NULL;
	const RzPVector *sections = obj ? rz_bin_object_get_sections_all(obj) : NULL;
	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (sections && !rz_pvector_empty(sections)) {
		void **it;
		rz_pvector_foreach (sections, it) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			const RzBinSection *sec = *it;
			if (!sec || sec->is_segment || !(sec->perm & RZ_PERM_R)) {
				continue;
			}
			ut64 scan_addr = UT64_MAX;
			ut64 scan_sz = 0;
			if (va) {
				if (sec->vaddr == UT64_MAX || sec->vsize < COM_GUID_RAW_SIZE) {
					continue;
				}
				scan_addr = rz_bin_object_addr_with_base(obj, sec->vaddr);
				scan_sz = sec->size ? RZ_MIN(sec->size, sec->vsize) : sec->vsize;
			} else {
				if (sec->paddr == UT64_MAX || sec->size < COM_GUID_RAW_SIZE) {
					continue;
				}
				scan_addr = sec->paddr;
				scan_sz = sec->size;
			}
			scanned_sections = true;
			scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
				scan_addr, scan_sz, sec->name, annotate, hits);
		}
	}
	if (!scanned_sections && core->io && !rz_interrupt_is_breaked(core->intr)) {
		if (core->io->va) {
			RzPVector *maps = rz_io_maps(core->io);
			if (maps) {
				void **it;
				rz_pvector_foreach (maps, it) {
					if (rz_interrupt_is_breaked(core->intr)) {
						break;
					}
					const RzIOMap *map = *it;
					if (!map || !(map->perm & RZ_PERM_R) || map->itv.size < COM_GUID_RAW_SIZE) {
						continue;
					}
					scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
						map->itv.addr, map->itv.size, map->name, annotate, hits);
				}
			}
		} else {
			ut64 io_sz = rz_io_size(core->io);
			if (io_sz >= COM_GUID_RAW_SIZE) {
				ut64 scan_sz = RZ_MIN(io_sz, (ut64)COM_GUID_MAX_SECTION_SIZE);
				scan_range_for_com_guids(core, db, prefilter, seen_vaddr,
					0, scan_sz, "", annotate, hits);
			}
		}
	}
	rz_interrupt_break_pop(core->intr);

	rz_set_u_free(seen_vaddr);
	rz_set_u_free(prefilter);
	sdb_free(db);
	return hits;
}

#define COM_VCALL_MAX_SCAN_SIZE     (1024 * 1024)
#define COM_VCALL_STACK_BUF_SIZE    4096U
#define COM_VCALL_UNANALYZED_WINDOW 512

typedef struct {
	const char *name;
	const char *parent;
	const char *const *methods;
	size_t method_count;
} ComInterfaceSpec;

static const char *const com_iunknown_methods[] = { "QueryInterface", "AddRef", "Release" };
static const char *const com_idispatch_methods[] = { "GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke" };
static const char *const com_iclassfactory_methods[] = { "CreateInstance", "LockServer" };
static const char *const com_iseqstream_methods[] = { "Read", "Write" };
static const char *const com_istream_methods[] = { "Seek", "SetSize", "CopyTo", "Commit", "Revert", "LockRegion", "UnlockRegion", "Stat", "Clone" };
static const char *const com_ipersist_methods[] = { "GetClassID" };
static const char *const com_ipersistfile_methods[] = { "IsDirty", "Load", "Save", "SaveCompleted", "GetCurFile" };
static const char *const com_ishelllink_methods[] = {
	"GetPath", "GetIDList", "SetIDList", "GetDescription", "SetDescription",
	"GetWorkingDirectory", "SetWorkingDirectory", "GetArguments", "SetArguments",
	"GetHotkey", "SetHotkey", "GetShowCmd", "SetShowCmd", "GetIconLocation",
	"SetIconLocation", "SetRelativePath", "Resolve", "SetPath"
};
static const char *const com_iwbemlocator_methods[] = { "ConnectServer" };
static const char *const com_iwbemservices_methods[] = {
	"OpenNamespace", "CancelAsyncCall", "QueryObjectSink", "GetObject", "GetObjectAsync",
	"PutClass", "PutClassAsync", "DeleteClass", "DeleteClassAsync", "CreateClassEnum",
	"CreateClassEnumAsync", "PutInstance", "PutInstanceAsync", "DeleteInstance",
	"DeleteInstanceAsync", "CreateInstanceEnum", "CreateInstanceEnumAsync",
	"ExecQuery", "ExecQueryAsync", "ExecNotificationQuery", "ExecNotificationQueryAsync",
	"ExecMethod", "ExecMethodAsync"
};
static const char *const com_ienumwbem_methods[] = { "Reset", "Next", "NextAsync", "Clone", "Skip" };
static const char *const com_iwbemclassobj_methods[] = {
	"GetQualifierSet", "Get", "Put", "Delete", "GetNames", "BeginEnumeration", "Next",
	"EndEnumeration", "GetPropertyQualifierSet", "Clone", "GetObjectText",
	"SpawnDerivedClass", "SpawnInstance", "CompareTo", "GetPropertyOrigin",
	"InheritsFrom", "GetMethod", "PutMethod", "DeleteMethod", "BeginMethodEnumeration",
	"NextMethod", "EndMethodEnumeration", "GetMethodQualifierSet", "GetMethodOrigin"
};
static const char *const com_itaskservice_methods[] = {
	"GetFolder", "GetRunningTasks", "NewTask", "Connect", "get_Connected",
	"get_TargetServer", "get_ConnectedUser", "get_ConnectedDomain", "get_HighestVersion"
};
static const char *const com_itaskfolder_methods[] = {
	"get_Name", "get_Path", "GetFolder", "GetFolders", "CreateFolder", "DeleteFolder",
	"GetTask", "GetTasks", "DeleteTask", "RegisterTask", "RegisterTaskDefinition",
	"GetSecurityDescriptor", "SetSecurityDescriptor"
};
static const char *const com_itaskdefinition_methods[] = {
	"get_RegistrationInfo", "put_RegistrationInfo", "get_Triggers", "put_Triggers",
	"get_Settings", "put_Settings", "get_Data", "put_Data", "get_Principal",
	"put_Principal", "get_Actions", "put_Actions", "get_XmlText", "put_XmlText"
};
static const char *const com_ixmlhttprequest_methods[] = {
	"open", "setRequestHeader", "getResponseHeader", "getAllResponseHeaders", "send",
	"abort", "get_status", "get_statusText", "get_responseXML", "get_responseText",
	"get_responseBody", "get_responseStream", "get_readyState", "put_onreadystatechange"
};
static const char *const com_ibindstatuscallback_methods[] = {
	"OnStartBinding", "GetPriority", "OnLowResource", "OnProgress", "OnStopBinding",
	"GetBindInfo", "OnDataAvailable", "OnObjectAvailable"
};
static const char *const com_imalloc_methods[] = { "Alloc", "Realloc", "Free", "GetSize", "DidAlloc", "HeapMinimize" };
static const char *const com_iolewindow_methods[] = { "GetWindow", "ContextSensitiveHelp" };
static const char *const com_iaccessible_methods[] = {
	"get_accParent", "get_accChildCount", "get_accChild", "get_accName", "get_accValue",
	"get_accDescription", "get_accRole", "get_accState", "get_accHelp", "get_accHelpTopic",
	"get_accKeyboardShortcut", "get_accFocus", "get_accSelection", "get_accDefaultAction",
	"accSelect", "accLocation", "accNavigate", "accHitTest", "accDoDefaultAction",
	"put_accName", "put_accValue"
};
static const char *const com_iserviceprovider_methods[] = { "QueryService" };
static const char *const com_iglobaloptions_methods[] = { "Set", "Query" };
static const char *const com_inetfwpolicy2_methods[] = {
	"get_CurrentProfileTypes", "get_FirewallEnabled", "put_FirewallEnabled",
	"get_ExcludedInterfaces", "put_ExcludedInterfaces", "get_BlockAllInboundTraffic",
	"put_BlockAllInboundTraffic", "get_NotificationsDisabled", "put_NotificationsDisabled",
	"get_UnicastResponsesToMulticastBroadcastDisabled",
	"put_UnicastResponsesToMulticastBroadcastDisabled", "get_Rules", "get_ServiceRestriction",
	"EnableRuleGroup", "IsRuleGroupEnabled", "RestoreLocalFirewallDefaults",
	"get_DefaultInboundAction", "put_DefaultInboundAction", "get_DefaultOutboundAction",
	"put_DefaultOutboundAction", "get_IsRuleGroupCurrentlyEnabled",
	"get_LocalPolicyModifyState"
};
static const char *const com_ifileoperation_methods[] = {
	"Advise", "Unadvise", "SetOperationFlags", "SetProgressMessage", "SetProgressDialog",
	"SetProperties", "SetOwnerWindow", "ApplyPropertiesToItem", "ApplyPropertiesToItems",
	"RenameItem", "RenameItems", "MoveItem", "MoveItems", "CopyItem", "CopyItems",
	"DeleteItem", "DeleteItems", "NewItem", "PerformOperations", "GetAnyOperationsAborted"
};

#define COM_SPEC(n, p, arr) { n, p, arr, RZ_ARRAY_SIZE(arr) }

static const ComInterfaceSpec com_interfaces[] = {
	COM_SPEC("IUnknown", NULL, com_iunknown_methods),
	COM_SPEC("IDispatch", "IUnknown", com_idispatch_methods),
	COM_SPEC("IClassFactory", "IUnknown", com_iclassfactory_methods),
	COM_SPEC("ISequentialStream", "IUnknown", com_iseqstream_methods),
	COM_SPEC("IStream", "ISequentialStream", com_istream_methods),
	COM_SPEC("IPersist", "IUnknown", com_ipersist_methods),
	COM_SPEC("IPersistFile", "IPersist", com_ipersistfile_methods),
	COM_SPEC("IShellLinkA", "IUnknown", com_ishelllink_methods),
	COM_SPEC("IShellLinkW", "IUnknown", com_ishelllink_methods),
	COM_SPEC("IWbemLocator", "IUnknown", com_iwbemlocator_methods),
	COM_SPEC("IWbemServices", "IUnknown", com_iwbemservices_methods),
	COM_SPEC("IEnumWbemClassObject", "IUnknown", com_ienumwbem_methods),
	COM_SPEC("IWbemClassObject", "IUnknown", com_iwbemclassobj_methods),
	COM_SPEC("ITaskService", "IDispatch", com_itaskservice_methods),
	COM_SPEC("ITaskFolder", "IDispatch", com_itaskfolder_methods),
	COM_SPEC("ITaskDefinition", "IDispatch", com_itaskdefinition_methods),
	COM_SPEC("IXMLHTTPRequest", "IDispatch", com_ixmlhttprequest_methods),
	COM_SPEC("IBindStatusCallback", "IUnknown", com_ibindstatuscallback_methods),
	COM_SPEC("IMalloc", "IUnknown", com_imalloc_methods),
	COM_SPEC("IOleWindow", "IUnknown", com_iolewindow_methods),
	COM_SPEC("IAccessible", "IDispatch", com_iaccessible_methods),
	COM_SPEC("IServiceProvider", "IUnknown", com_iserviceprovider_methods),
	COM_SPEC("IGlobalOptions", "IUnknown", com_iglobaloptions_methods),
	COM_SPEC("INetFwPolicy2", "IDispatch", com_inetfwpolicy2_methods),
	COM_SPEC("IFileOperation", "IUnknown", com_ifileoperation_methods),
};

#undef COM_SPEC

static const ComInterfaceSpec *com_interface_find(const char *name) {
	if (RZ_STR_ISEMPTY(name)) {
		return NULL;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(com_interfaces); i++) {
		if (RZ_STR_EQ(com_interfaces[i].name, name)) {
			return &com_interfaces[i];
		}
	}
	return NULL;
}

static size_t com_interface_slot_count(const ComInterfaceSpec *spec, int depth) {
	if (!spec || depth > 8) {
		return 0;
	}
	size_t count = spec->method_count;
	if (spec->parent) {
		count += com_interface_slot_count(com_interface_find(spec->parent), depth + 1);
	}
	return count;
}

static void com_interface_collect_slots(const ComInterfaceSpec *spec, RzPVector /*<const char *>*/ *slots, int depth) {
	if (!spec || !slots || depth > 8) {
		return;
	}
	if (spec->parent) {
		com_interface_collect_slots(com_interface_find(spec->parent), slots, depth + 1);
	}
	for (size_t i = 0; i < spec->method_count; i++) {
		rz_pvector_push(slots, (void *)spec->methods[i]);
	}
}

static RZ_OWN RzType *com_make_void_ptr(void) {
	RzType *vt = RZ_NEW0(RzType);
	if (!vt) {
		return NULL;
	}
	vt->kind = RZ_TYPE_KIND_IDENTIFIER;
	vt->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED;
	vt->identifier.name = rz_str_dup("void");
	if (!vt->identifier.name) {
		rz_type_free(vt);
		return NULL;
	}
	RzType *pt = RZ_NEW0(RzType);
	if (!pt) {
		rz_type_free(vt);
		return NULL;
	}
	pt->kind = RZ_TYPE_KIND_POINTER;
	pt->pointer.type = vt;
	return pt;
}

/**
 * \brief Free a recovered COM interface hit.
 */
RZ_API void rz_core_com_iface_hit_free(RZ_NULLABLE RzCoreComIfaceHit *hit) {
	if (!hit) {
		return;
	}
	free(hit->name);
	free(hit->parent);
	free(hit);
}

/**
 * \brief Define a Windows COM interface vtable struct (`<IFace>Vtbl`), interface struct (`<IFace>`),
 *        and `RzAnalysisClass` hierarchy in RzTypeDB / RzAnalysis sized for the active binary's pointer width.
 */
RZ_API bool rz_core_com_interface_define(RZ_NONNULL RzCore *core, RZ_NONNULL const char *iface_name) {
	rz_return_val_if_fail(core && core->analysis && iface_name, false);
	const ComInterfaceSpec *spec = com_interface_find(iface_name);
	if (!spec) {
		return false;
	}
	if (spec->parent) {
		rz_core_com_interface_define(core, spec->parent);
	}
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	if (!typedb) {
		return false;
	}
	const ut64 ptr_sz = rz_analysis_get_bits(core->analysis) == 32 ? 4 : 8;

	RzPVector *slots = rz_pvector_new(NULL);
	if (!slots) {
		return false;
	}
	com_interface_collect_slots(spec, slots, 0);

	char *vtbl_name = rz_str_newf("%sVtbl", spec->name);
	if (!vtbl_name) {
		rz_pvector_free(slots);
		return false;
	}
	RzBaseType *vbt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!vbt) {
		free(vtbl_name);
		rz_pvector_free(slots);
		return false;
	}
	vbt->name = rz_str_dup(vtbl_name);
	if (!vbt->name) {
		rz_type_base_type_free(vbt);
		free(vtbl_name);
		rz_pvector_free(slots);
		return false;
	}
	for (size_t i = 0; i < rz_pvector_len(slots); i++) {
		const char *mname = rz_pvector_at(slots, i);
		RzTypeStructMember m = {
			.name = rz_str_dup(mname),
			.type = com_make_void_ptr(),
			.offset = i * (size_t)ptr_sz,
			.size = 0,
		};
		if (!m.name || !m.type || !rz_vector_push(&vbt->struct_data.members, &m)) {
			free(m.name);
			rz_type_free(m.type);
			rz_type_base_type_free(vbt);
			free(vtbl_name);
			rz_pvector_free(slots);
			return false;
		}
	}
	vbt->size = (ut64)rz_pvector_len(slots) * ptr_sz * 8;
	if (!rz_type_db_update_base_type(typedb, vbt)) {
		free(vtbl_name);
		rz_pvector_free(slots);
		return false;
	}
	rz_pvector_free(slots);

	RzBaseType *ibt = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	if (!ibt) {
		free(vtbl_name);
		return false;
	}
	ibt->name = rz_str_dup(spec->name);
	if (!ibt->name) {
		rz_type_base_type_free(ibt);
		free(vtbl_name);
		return false;
	}
	RzBaseType *saved_vbt = rz_type_db_get_struct(typedb, vtbl_name);
	RzTypeStructMember lpvtbl = {
		.name = rz_str_dup("lpVtbl"),
		.type = saved_vbt ? rz_type_pointer_of_base_type(typedb, saved_vbt, false) : com_make_void_ptr(),
		.offset = 0,
		.size = 0,
	};
	if (!lpvtbl.name || !lpvtbl.type || !rz_vector_push(&ibt->struct_data.members, &lpvtbl)) {
		free(lpvtbl.name);
		rz_type_free(lpvtbl.type);
		rz_type_base_type_free(ibt);
		free(vtbl_name);
		return false;
	}
	ibt->size = ptr_sz * 8;
	if (!rz_type_db_update_base_type(typedb, ibt)) {
		free(vtbl_name);
		return false;
	}
	free(vtbl_name);

	// Register COM interface hierarchy in RzAnalysisClass
	if (!rz_analysis_class_exists(core->analysis, spec->name)) {
		rz_analysis_class_create(core->analysis, spec->name);
	}
	if (spec->parent && rz_analysis_class_exists(core->analysis, spec->parent)) {
		RzAnalysisBaseClass base = {
			.id = NULL,
			.offset = 0,
			.class_name = rz_str_dup(spec->parent),
		};
		if (base.class_name) {
			rz_analysis_class_base_set(core->analysis, spec->name, &base);
		}
		rz_analysis_class_base_fini(&base);
	}
	return true;
}

static bool com_is_vcall_base_reg(RZ_NULLABLE const char *reg) {
	if (RZ_STR_ISEMPTY(reg)) {
		return false;
	}
	return !(rz_str_casecmp(reg, "rip") == 0 || rz_str_casecmp(reg, "eip") == 0 ||
		rz_str_casecmp(reg, "rsp") == 0 || rz_str_casecmp(reg, "esp") == 0 ||
		rz_str_casecmp(reg, "rbp") == 0 || rz_str_casecmp(reg, "ebp") == 0);
}

typedef struct {
	ut64 from;
	const ComInterfaceSpec *spec; ///< NULL for unrecognized IID_* boundary xref
	RzCoreComIfaceHit *hit; ///< borrowed from `out` (NULL when spec == NULL)
} ComXrefEvent;

typedef struct {
	RzAnalysisFunction *fcn;
	RzVector /*<ComXrefEvent>*/ xrefs;
} ComFcnXrefGroup;

static void com_fcn_xref_group_free(void *ptr) {
	ComFcnXrefGroup *g = ptr;
	if (!g) {
		return;
	}
	rz_vector_fini(&g->xrefs);
	free(g);
}

static int cmp_com_xref_event(const void *a, const void *b) {
	const ComXrefEvent *ea = a;
	const ComXrefEvent *eb = b;
	if (ea->from < eb->from) {
		return -1;
	}
	if (ea->from > eb->from) {
		return 1;
	}
	if (ea->spec && !eb->spec) {
		return -1;
	}
	if (!ea->spec && eb->spec) {
		return 1;
	}
	return 0;
}

static RzPVector /*<const char *>*/ *com_slots_cached(RzPVector /*<const char *>*/ **slots_cache, const ComInterfaceSpec *spec) {
	if (!spec) {
		return NULL;
	}
	size_t idx = (size_t)(spec - com_interfaces);
	if (idx >= RZ_ARRAY_SIZE(com_interfaces)) {
		return NULL;
	}
	if (!slots_cache[idx]) {
		slots_cache[idx] = rz_pvector_new(NULL);
		if (slots_cache[idx]) {
			com_interface_collect_slots(spec, slots_cache[idx], 0);
		}
	}
	return slots_cache[idx];
}

static bool com_annotate_vcall_op(RzCore *core, ut64 cur, const RzAnalysisOp *op,
	const ComInterfaceSpec *spec, RzPVector /*<const char *>*/ *slots, ut64 ptr_sz) {
	if (!spec || !slots) {
		return false;
	}
	if ((op->type == RZ_ANALYSIS_OP_TYPE_UCALL || op->type == RZ_ANALYSIS_OP_TYPE_ICALL ||
		    op->type == RZ_ANALYSIS_OP_TYPE_IRCALL) &&
		com_is_vcall_base_reg(op->reg) &&
		op->disp != UT64_MAX && (op->disp % ptr_sz) == 0) {
		const size_t nslots = rz_pvector_len(slots);
		const size_t min_idx = RZ_STR_EQ(spec->name, "IUnknown") ? 0 : 3;
		ut64 idx = op->disp / ptr_sz;
		if (idx >= min_idx && idx < nslots) {
			const char *mname = rz_pvector_at(slots, (size_t)idx);
			char *cmt = rz_str_newf("COM vcall: %s::%s (+0x%" PFMT64x ")", spec->name, mname, op->disp);
			if (cmt) {
				rz_core_meta_comment_add(core, cmt, cur);
				free(cmt);
				return true;
			}
		}
	}
	return false;
}

static ut32 com_scan_vcall_range(RzCore *core, ut64 start_addr, ut64 max_size, ut64 after_addr,
	const ComInterfaceSpec *spec, RzPVector /*<const char *>*/ *slots,
	ut64 ptr_sz, RzSetU *all_iid_xrefs, bool stop_on_ret) {
	if (!core || !core->io || !core->analysis || !max_size || !slots || rz_interrupt_is_breaked(core->intr)) {
		return 0;
	}
	if (max_size > COM_VCALL_MAX_SCAN_SIZE) {
		max_size = COM_VCALL_MAX_SCAN_SIZE;
	}
	if (UT64_ADD_OVFCHK(start_addr, max_size)) {
		max_size = UT64_MAX - start_addr;
	}
	if (!max_size) {
		return 0;
	}
	const size_t scan_len = (size_t)max_size;
	ut8 stack_buf[COM_VCALL_STACK_BUF_SIZE];
	ut8 *heap_buf = NULL;
	ut8 *buf = stack_buf;
	if (scan_len <= sizeof(stack_buf)) {
		memset(stack_buf, 0, scan_len);
	} else {
		heap_buf = calloc(1, scan_len);
		if (!heap_buf) {
			return 0;
		}
		buf = heap_buf;
	}
	ut32 annotated = 0;
	int nread = rz_io_nread_at(core->io, start_addr, buf, scan_len);
	if (nread > 0) {
		const size_t read_len = RZ_MIN((size_t)nread, scan_len);
		size_t off = 0;
		ut32 insn_i = 0;
		while (off < read_len) {
			if ((insn_i++ & 0x3fU) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ut64 cur = start_addr + (ut64)off;
			if (cur > after_addr && all_iid_xrefs && rz_set_u_contains(all_iid_xrefs, cur)) {
				break;
			}
			RzAnalysisOp op = { 0 };
			rz_analysis_op_init(&op);
			int sz = rz_analysis_op(core->analysis, &op, cur, buf + off, (ut64)(read_len - off), RZ_ANALYSIS_OP_MASK_BASIC);
			if (sz <= 0 || (size_t)sz > read_len - off) {
				rz_analysis_op_fini(&op);
				break;
			}
			if (cur > after_addr) {
				if (stop_on_ret && (op.type == RZ_ANALYSIS_OP_TYPE_RET || op.type == RZ_ANALYSIS_OP_TYPE_TRAP || op.type == RZ_ANALYSIS_OP_TYPE_ILL)) {
					rz_analysis_op_fini(&op);
					break;
				}
				if (com_annotate_vcall_op(core, cur, &op, spec, slots, ptr_sz)) {
					annotated++;
				}
			}
			rz_analysis_op_fini(&op);
			off += (size_t)sz;
		}
	}
	free(heap_buf);
	return annotated;
}

static void com_scan_fcn_bb_once(RzCore *core, RzAnalysisBlock *bb, const ComXrefEvent *xrefs, size_t nxrefs,
	RzPVector /*<const char *>*/ **slots_cache, ut64 ptr_sz) {
	if (!bb || !bb->size || !nxrefs || rz_interrupt_is_breaked(core->intr)) {
		return;
	}
	ut64 bb_end = UT64_ADD_OVFCHK(bb->addr, bb->size) ? UT64_MAX : (bb->addr + bb->size);
	if (bb_end <= xrefs[0].from) {
		return;
	}
	ut64 scan_start = RZ_MAX(bb->addr, xrefs[0].from);
	if (scan_start >= bb_end) {
		return;
	}

	// Find active xref at scan_start using binary search
	size_t lo = 0;
	size_t hi = nxrefs;
	while (lo + 1 < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (xrefs[mid].from <= scan_start) {
			lo = mid;
		} else {
			hi = mid;
		}
	}
	size_t xi = lo;
	if (!xrefs[xi].spec && (xi + 1 >= nxrefs || xrefs[xi + 1].from >= bb_end)) {
		return;
	}

	ut64 max_size = bb_end - scan_start;
	if (max_size > COM_VCALL_MAX_SCAN_SIZE) {
		max_size = COM_VCALL_MAX_SCAN_SIZE;
	}
	if (UT64_ADD_OVFCHK(scan_start, max_size)) {
		max_size = UT64_MAX - scan_start;
	}
	if (!max_size) {
		return;
	}
	const size_t scan_len = (size_t)max_size;
	ut8 stack_buf[COM_VCALL_STACK_BUF_SIZE];
	ut8 *heap_buf = NULL;
	ut8 *buf = stack_buf;
	if (scan_len <= sizeof(stack_buf)) {
		memset(stack_buf, 0, scan_len);
	} else {
		heap_buf = calloc(1, scan_len);
		if (!heap_buf) {
			return;
		}
		buf = heap_buf;
	}

	int nread = rz_io_nread_at(core->io, scan_start, buf, scan_len);
	if (nread > 0) {
		const size_t read_len = RZ_MIN((size_t)nread, scan_len);
		size_t off = 0;
		ut32 insn_i = 0;
		while (off < read_len) {
			if ((insn_i++ & 0x3fU) == 0 && rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			ut64 cur = scan_start + (ut64)off;
			while (xi + 1 < nxrefs && xrefs[xi + 1].from <= cur) {
				xi++;
			}
			RzAnalysisOp op = { 0 };
			rz_analysis_op_init(&op);
			int sz = rz_analysis_op(core->analysis, &op, cur, buf + off, (ut64)(read_len - off), RZ_ANALYSIS_OP_MASK_BASIC);
			if (sz <= 0 || (size_t)sz > read_len - off) {
				rz_analysis_op_fini(&op);
				break;
			}
			if (cur > xrefs[xi].from && xrefs[xi].spec && xrefs[xi].hit) {
				RzPVector *slots = com_slots_cached(slots_cache, xrefs[xi].spec);
				if (com_annotate_vcall_op(core, cur, &op, xrefs[xi].spec, slots, ptr_sz)) {
					xrefs[xi].hit->calls_annotated++;
				}
			}
			rz_analysis_op_fini(&op);
			off += (size_t)sz;
		}
	}
	free(heap_buf);
}

typedef struct {
	RzCore *core;
	RzPVector /*<const char *>*/ **slots_cache;
	ut64 ptr_sz;
} ComFcnScanCtx;

static bool com_scan_fcn_group_cb(void *user, const ut64 key, const void *value) {
	(void)key;
	ComFcnScanCtx *sctx = user;
	if (rz_interrupt_is_breaked(sctx->core->intr)) {
		return false;
	}
	ComFcnXrefGroup *g = (ComFcnXrefGroup *)value;
	if (!g || !g->fcn || rz_vector_empty(&g->xrefs)) {
		return true;
	}
	const size_t raw_n = rz_vector_len(&g->xrefs);
	ComXrefEvent *arr = g->xrefs.a;
	if (raw_n > 1) {
		qsort(arr, raw_n, sizeof(ComXrefEvent), cmp_com_xref_event);
	}
	// Compact duplicate `from` addresses (keeping recognized spec first)
	size_t n = 0;
	bool has_recognized = false;
	for (size_t i = 0; i < raw_n; i++) {
		if (n > 0 && arr[i].from == arr[n - 1].from) {
			continue;
		}
		if (n != i) {
			arr[n] = arr[i];
		}
		if (arr[n].spec) {
			has_recognized = true;
		}
		n++;
	}
	if (!has_recognized) {
		return true;
	}
	void **bbit;
	rz_pvector_foreach (g->fcn->bbs, bbit) {
		if (rz_interrupt_is_breaked(sctx->core->intr)) {
			return false;
		}
		com_scan_fcn_bb_once(sctx->core, *bbit, arr, n, sctx->slots_cache, sctx->ptr_sz);
	}
	return true;
}

static const char *com_iface_name_from_guid_symbol(const char *sym_name) {
	if (RZ_STR_ISEMPTY(sym_name)) {
		return NULL;
	}
	if (rz_str_startswith(sym_name, "IID_")) {
		return sym_name + 4;
	}
	if (rz_str_startswith(sym_name, "DIID_")) {
		return sym_name + 5;
	}
	return NULL;
}

static RZ_BORROW RzCoreComIfaceHit *com_iface_hit_push(RzPVector /*<RzCoreComIfaceHit *>*/ *out,
	const ComInterfaceSpec *sp, ut64 guid_vaddr, ut32 calls) {
	RzCoreComIfaceHit *h = RZ_NEW0(RzCoreComIfaceHit);
	if (!h) {
		return NULL;
	}
	h->name = rz_str_dup(sp->name);
	h->parent = sp->parent ? rz_str_dup(sp->parent) : NULL;
	h->guid_vaddr = guid_vaddr;
	h->slot_count = (ut32)com_interface_slot_count(sp, 0);
	h->calls_annotated = calls;
	if (!h->name || (sp->parent && !h->parent) || !rz_pvector_push(out, h)) {
		rz_core_com_iface_hit_free(h);
		return NULL;
	}
	return h;
}

/**
 * \brief Recover Windows COM interfaces from scanned GUIDs (reusing `rz_core_com_guid_scan()`),
 *        define their vtable/interface structs and class hierarchy, and annotate COM vtable calls.
 * \param core RzCore instance
 * \param iface_filter Optional interface name (or `"all"`) to define explicitly; NULL scans the binary
 */
RZ_API RZ_OWN RzPVector /*<RzCoreComIfaceHit *>*/ *rz_core_com_interface_recover(RZ_NONNULL RzCore *core, RZ_NULLABLE const char *iface_filter) {
	rz_return_val_if_fail(core && core->analysis, NULL);
	RzPVector *out = rz_pvector_new((RzPVectorFree)rz_core_com_iface_hit_free);
	if (!out) {
		return NULL;
	}
	if (RZ_STR_ISNOTEMPTY(iface_filter)) {
		if (RZ_STR_EQ(iface_filter, "all")) {
			for (size_t i = 0; i < RZ_ARRAY_SIZE(com_interfaces); i++) {
				const ComInterfaceSpec *sp = &com_interfaces[i];
				if (!rz_core_com_interface_define(core, sp->name)) {
					continue;
				}
				com_iface_hit_push(out, sp, UT64_MAX, 0);
			}
			return out;
		}
		const ComInterfaceSpec *sp = com_interface_find(iface_filter);
		if (sp && rz_core_com_interface_define(core, sp->name)) {
			com_iface_hit_push(out, sp, UT64_MAX, 0);
		}
		return out;
	}

	RzPVector *guids = rz_core_com_guid_scan(core, true);
	if (!guids) {
		return out;
	}
	RzSetU *all_iid_xrefs = rz_set_u_new();
	RzSetU *seen_unanalyzed = rz_set_u_new();
	HtSP *seen = ht_sp_new(HT_STR_CONST, NULL, NULL);
	HtUP *fcn_groups = ht_up_new(NULL, com_fcn_xref_group_free);
	RzVector /*<ComXrefEvent>*/ unanalyzed_xrefs;
	rz_vector_init(&unanalyzed_xrefs, sizeof(ComXrefEvent), NULL, NULL);
	if (!all_iid_xrefs || !seen_unanalyzed || !seen || !fcn_groups) {
		rz_vector_fini(&unanalyzed_xrefs);
		ht_up_free(fcn_groups);
		ht_sp_free(seen);
		rz_set_u_free(seen_unanalyzed);
		rz_set_u_free(all_iid_xrefs);
		rz_pvector_free(guids);
		return out;
	}

	RzPVector /*<const char *>*/ *slots_cache[RZ_ARRAY_SIZE(com_interfaces)] = { 0 };
	const ut64 ptr_sz = rz_analysis_get_bits(core->analysis) == 32 ? 4 : 8;

	rz_interrupt_break_push(core->intr, NULL, NULL);
	void **it;
	rz_pvector_foreach (guids, it) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		const RzCoreComGuidHit *gh = *it;
		const char *iname = com_iface_name_from_guid_symbol(gh->name);
		if (!iname) {
			continue;
		}
		const ComInterfaceSpec *sp = com_interface_find(iname);
		RzCoreComIfaceHit *hit = NULL;
		if (sp) {
			hit = ht_sp_find(seen, sp->name, NULL);
			if (!hit) {
				if (!rz_core_com_interface_define(core, sp->name)) {
					continue;
				}
				hit = com_iface_hit_push(out, sp, gh->vaddr, 0);
				if (hit) {
					ht_sp_insert(seen, sp->name, hit);
				}
			}
		}
		if (gh->vaddr == UT64_MAX) {
			continue;
		}
		RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, gh->vaddr);
		if (!xrefs) {
			continue;
		}
		RzListIter *xit;
		RzAnalysisXRef *xr;
		rz_list_foreach (xrefs, xit, xr) {
			if (rz_interrupt_is_breaked(core->intr)) {
				break;
			}
			if (xr->from == UT64_MAX) {
				continue;
			}
			rz_set_u_add(all_iid_xrefs, xr->from);
			RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, xr->from, 0);
			if (fcn) {
				ComFcnXrefGroup *g = ht_up_find(fcn_groups, fcn->addr, NULL);
				if (!g) {
					g = RZ_NEW0(ComFcnXrefGroup);
					if (!g) {
						continue;
					}
					g->fcn = fcn;
					rz_vector_init(&g->xrefs, sizeof(ComXrefEvent), NULL, NULL);
					if (!ht_up_insert(fcn_groups, fcn->addr, g)) {
						com_fcn_xref_group_free(g);
						continue;
					}
				}
				ComXrefEvent ev = {
					.from = xr->from,
					.spec = sp,
					.hit = hit,
				};
				rz_vector_push(&g->xrefs, &ev);
			} else if (sp && hit && !rz_set_u_contains(seen_unanalyzed, xr->from)) {
				rz_set_u_add(seen_unanalyzed, xr->from);
				ComXrefEvent ev = {
					.from = xr->from,
					.spec = sp,
					.hit = hit,
				};
				rz_vector_push(&unanalyzed_xrefs, &ev);
			}
		}
		rz_list_free(xrefs);
	}

	if (!rz_interrupt_is_breaked(core->intr)) {
		ComFcnScanCtx sctx = {
			.core = core,
			.slots_cache = slots_cache,
			.ptr_sz = ptr_sz,
		};
		ht_up_foreach(fcn_groups, com_scan_fcn_group_cb, &sctx);
	}

	ComXrefEvent *uev;
	rz_vector_foreach (&unanalyzed_xrefs, uev) {
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		RzPVector *slots = com_slots_cached(slots_cache, uev->spec);
		if (slots && uev->hit) {
			uev->hit->calls_annotated += com_scan_vcall_range(core, uev->from, COM_VCALL_UNANALYZED_WINDOW,
				uev->from, uev->spec, slots, ptr_sz, all_iid_xrefs, true);
		}
	}
	rz_interrupt_break_pop(core->intr);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(slots_cache); i++) {
		rz_pvector_free(slots_cache[i]);
	}
	rz_vector_fini(&unanalyzed_xrefs);
	ht_up_free(fcn_groups);
	ht_sp_free(seen);
	rz_set_u_free(seen_unanalyzed);
	rz_set_u_free(all_iid_xrefs);
	rz_pvector_free(guids);
	return out;
}
