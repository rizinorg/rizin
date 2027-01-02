// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pe.h"

static void computeOverlayOffset(ut64 offset, ut64 size, ut64 file_size, ut64 *largest_offset, ut64 *largest_size) {
	if (offset + size <= file_size && offset + size > (*largest_offset + *largest_size)) {
		*largest_offset = offset;
		*largest_size = size;
	}
}

/* Inspired from https://github.com/erocarrera/pefile/blob/master/pefile.py#L5425 */
ut64 PE_(bin_pe_get_overlay)(const PeObj *bin, ut64 *size) {
	ut64 largest_offset = 0;
	ut64 largest_size = 0;
	*size = 0;
	int i;

	if (!bin) {
		return 0;
	}

	if (bin->optional_header) {
		computeOverlayOffset(
			bin->nt_header_offset + 4 + sizeof(bin->nt_headers->file_header),
			bin->nt_headers->file_header.SizeOfOptionalHeader,
			bin->size,
			&largest_offset,
			&largest_size);
	}

	struct pe_section_t *sects = bin->sections;
	for (i = 0; !sects[i].last; i++) {
		computeOverlayOffset(
			sects[i].paddr,
			sects[i].size,
			bin->size,
			&largest_offset,
			&largest_size);
	}

	if (bin->optional_header) {
		for (i = 0; i < PE_IMAGE_DIRECTORY_ENTRIES; i++) {
			if (i == PE_IMAGE_DIRECTORY_ENTRY_SECURITY) {
				continue;
			}

			computeOverlayOffset(
				PE_(bin_pe_rva_to_paddr)(bin, bin->data_directory[i].VirtualAddress),
				bin->data_directory[i].Size,
				bin->size,
				&largest_offset,
				&largest_size);
		}
	}

	if ((ut64)bin->size > largest_offset + largest_size) {
		*size = bin->size - largest_offset - largest_size;
		return largest_offset + largest_size;
	}
	return 0;
}

RZ_IPI void PE_(bin_pe_init_overlay)(RZ_NONNULL PeObj *bin) {
	ut64 pe_overlay_size;
	ut64 pe_overlay_offset = PE_(bin_pe_get_overlay)(bin, &pe_overlay_size);
	if (pe_overlay_offset) {
		bin->overlay_offset = pe_overlay_offset;
		bin->overlay_size = pe_overlay_size;
		sdb_num_set(bin->kv, "pe_overlay.offset", pe_overlay_offset);
		sdb_num_set(bin->kv, "pe_overlay.size", pe_overlay_size);
	}
}

/**
 * \brief Scans PE resources, CLR manifest resources, and non-Authenticode overlay regions for embedded payloads
 * \param bin The PE object
 * \param buf The file buffer
 */
RZ_IPI void PE_(bin_pe_init_payloads)(RZ_NONNULL PeObj *bin, RZ_BORROW RZ_NONNULL RzBuffer *buf) {
	rz_return_if_fail(bin && buf);
	bin->payloads = rz_vector_new(sizeof(PeEmbeddedPayload), pe_embedded_payload_fini, NULL);
	if (!bin->payloads) {
		return;
	}

	if (bin->resources) {
		RzListIter *it;
		PeResource *rs;
		rz_list_foreach (bin->resources, it, rs) {
			if (!rs->data || !rs->data->Size || !rs->data->OffsetToData) {
				continue;
			}
			ut64 paddr = PE_(bin_pe_rva_to_paddr)(bin, rs->data->OffsetToData);
			if (!paddr || paddr >= bin->size) {
				continue;
			}
			char *source = rz_str_newf("resource:%s/%s", rz_str_get(rs->type), rz_str_get(rs->name));
			if (!source) {
				continue;
			}
			pe_scan_embedded_payloads(buf, paddr, rs->data->Size, source, bin->payloads);
			free(source);
		}
	}

	if (bin->clr_resources) {
		const PeClrResource *clr_res;
		rz_vector_foreach (bin->clr_resources, clr_res) {
			if (!clr_res->size || !clr_res->paddr || clr_res->paddr >= bin->size) {
				continue;
			}
			char *source = rz_str_newf("clr_resource:%s", rz_str_get(clr_res->name));
			if (!source) {
				continue;
			}
			pe_scan_embedded_payloads(buf, clr_res->paddr, clr_res->size, source, bin->payloads);
			free(source);
		}
	}

	if (!bin->overlay_offset || !bin->overlay_size ||
		UT64_ADD_OVFCHK(bin->overlay_offset, bin->overlay_size)) {
		return;
	}
	ut64 overlay_end = bin->overlay_offset + bin->overlay_size;
	ut64 cert_off = 0;
	ut64 cert_sz = 0;
	if (bin->optional_header &&
		bin->optional_header->NumberOfRvaAndSizes > PE_IMAGE_DIRECTORY_ENTRY_SECURITY) {
		cert_off = bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
		cert_sz = bin->data_directory[PE_IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
	}
	if (cert_sz > 0 && !UT64_ADD_OVFCHK(cert_off, cert_sz) &&
		cert_off < overlay_end && cert_off + cert_sz > bin->overlay_offset) {
		ut64 cert_start = RZ_MAX(cert_off, bin->overlay_offset);
		ut64 cert_end = RZ_MIN(cert_off + cert_sz, overlay_end);
		if (cert_start > bin->overlay_offset) {
			pe_scan_embedded_payloads(buf, bin->overlay_offset,
				cert_start - bin->overlay_offset, "overlay", bin->payloads);
		}
		if (cert_end < overlay_end) {
			pe_scan_embedded_payloads(buf, cert_end,
				overlay_end - cert_end, "overlay:post_cert", bin->payloads);
		}
	} else {
		pe_scan_embedded_payloads(buf, bin->overlay_offset, bin->overlay_size, "overlay", bin->payloads);
	}
}
