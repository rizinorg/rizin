// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_pdb.h>
#include <rz_endian.h>
#include "test_config.h"
#include "minunit.h"

// Regression cluster for the PDB TPI NULL-data crash.
//
// A malformed TPI type record whose leaf is a known aggregate (LF_STRUCTURE,
// LF_UNION, LF_ENUM, ...) but whose body is too short makes the per-leaf
// parser (class_parse / union_parse / enum_parse) fail and return NULL. Such a
// record used to be stored with its known kind and data == NULL, and the public
// accessors then dereferenced data by kind and crashed.
//
// These tests build exactly that degenerate record by hand and assert every
// public accessor handles it gracefully instead of dereferencing NULL.

static RzPdbTpiType make_null_data_type(RzPDBTpiKind kind, ut16 leaf) {
	RzPdbTpiType t = { 0 };
	t.index = 0x1000;
	t.leaf = leaf;
	t.kind = kind;
	t.data = NULL;
	return t;
}

bool test_pdb_is_fwdref_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505 /* LF_STRUCTURE */);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506 /* LF_UNION */);
	RzPdbTpiType e = make_null_data_type(TpiKind_ENUM, 0x1507 /* LF_ENUM */);
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&c), "CLASS with NULL data must not be a fwdref");
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&u), "UNION with NULL data must not be a fwdref");
	mu_assert_false(rz_bin_pdb_type_is_fwdref(&e), "ENUM with NULL data must not be a fwdref");
	mu_end;
}

bool test_pdb_get_type_members_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506);
	RzPdbTpiType e = make_null_data_type(TpiKind_ENUM, 0x1507);
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &c), "CLASS with NULL data has no members");
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &u), "UNION with NULL data has no members");
	mu_assert_null(rz_bin_pdb_get_type_members(NULL, &e), "ENUM with NULL data has no members");
	mu_end;
}

bool test_pdb_get_type_val_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	RzPdbTpiType u = make_null_data_type(TpiKind_UNION, 0x1506);
	// Must return the neutral value rather than dereferencing NULL data.
	mu_assert_eq(rz_bin_pdb_get_type_val(&c), 0, "CLASS with NULL data must yield 0");
	mu_assert_eq(rz_bin_pdb_get_type_val(&u), 0, "UNION with NULL data must yield 0");
	mu_end;
}

bool test_pdb_get_type_name_null_data(void) {
	RzPdbTpiType c = make_null_data_type(TpiKind_CLASS, 0x1505);
	mu_assert_null(rz_bin_pdb_get_type_name(&c), "CLASS with NULL data has no name");
	mu_end;
}

bool test_pdb_msf_dir_overflow(void) {
	// 256 streams of size 0x04000000 with block_size=16 wraps ut32 total_blocks * 4 to 0.
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 16;
	const ut32 nstreams = 256;
	const ut32 msd_size = 4 + nstreams * 4;
	const ut32 dir_blks = (msd_size + bs - 1) / bs;
	const ut32 total_blks = 90;
	ut8 raw[90 * 16] = { 0 };

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 4);
	for (ut32 i = 0; i < dir_blks; i++) {
		rz_write_le32(raw + bs * 4 + i * 4, 21 + i);
	}
	rz_write_le32(raw + bs * 21, nstreams);
	for (ut32 i = 0; i < nstreams; i++) {
		rz_write_le32(raw + bs * 21 + 4 + i * 4, 0x04000000);
	}

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "overflowing MSF stream directory must fail cleanly");

	// Stream count exceeding num_directory_bytes must also fail cleanly before allocation.
	rz_write_le32(raw + bs * 21, 0x10000);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create oversized stream count pdb buffer");
	pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "oversized MSF NumStreams must fail cleanly");
	mu_end;
}

bool test_pdb_invalid_stream_block_map(void) {
	// Stream 1 references an out-of-range block index inside pdb7_extract_streams(),
	// leaving trailing stream slots NULL so rz_pvector_free() exercises msf_stream_free(NULL).
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 128;
	const ut32 total_blks = 8;
	const ut32 nstreams = 4;
	const ut32 msd_size = 4 + nstreams * 4 + 2 * 4;
	ut8 raw[8 * 128] = { 0 };

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2

	rz_write_le32(raw + bs * 2, 3); // directory block -> block 3

	ut8 *dir = raw + bs * 3;
	rz_write_le32(dir + 0, nstreams);
	rz_write_le32(dir + 4, 0); // stream 0: 0 bytes (populated before failure)
	rz_write_le32(dir + 8, 28); // stream 1: 1 block (invalid block_idx triggers failure)
	rz_write_le32(dir + 12, 28); // stream 2: 1 block (remains NULL in streams pvector)
	rz_write_le32(dir + 16, 0); // stream 3: 0 bytes (remains NULL in streams pvector)
	rz_write_le32(dir + 20, total_blks); // OOB block_idx for stream 1
	rz_write_le32(dir + 24, 4); // block_idx for stream 2

	RzBuffer *buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create invalid stream block map pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_null(pdb, "out-of-range stream block index must fail cleanly");
	mu_end;
}

static RzBuffer *make_synthetic_pdb_buf(const ut8 *omap_data, ut32 omap_sz, const ut8 *pe_data, ut32 pe_sz) {
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 128;
	const ut32 total_blks = 16;
	ut8 raw[16 * 128] = { 0 };

	// Streams: 0=root(0B), 1=PDB(28B, blk 4), 2=TPI(56B, blk 5), 3=DBI(86B, blk 6),
	//          4=OMAP(omap_sz, blk 7 if >0), 5=PE(pe_sz, blk 8 if >0)
	ut32 sizes[6] = { 0, 28, 56, 86, omap_sz, pe_sz };
	ut32 blks[6] = { 0, 4, 5, 6, 7, 8 };
	ut32 nblks = 0;
	for (ut32 i = 0; i < 6; i++) {
		if (sizes[i] > 0) {
			nblks++;
		}
	}
	const ut32 msd_size = 4 + 6 * 4 + nblks * 4;

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2

	// Block 2: directory block map -> block 3
	rz_write_le32(raw + bs * 2, 3);

	// Block 3: MSF stream directory
	ut8 *dir = raw + bs * 3;
	rz_write_le32(dir, 6);
	ut32 off = 4;
	for (ut32 i = 0; i < 6; i++) {
		rz_write_le32(dir + off, sizes[i]);
		off += 4;
	}
	for (ut32 i = 0; i < 6; i++) {
		if (sizes[i] > 0) {
			rz_write_le32(dir + off, blks[i]);
			off += 4;
		}
	}

	// Block 4: Stream 1 (PDB header, VC70 = 20000404)
	rz_write_le32(raw + bs * 4, 20000404);

	// Block 5: Stream 2 (TPI header: HeaderSize=56, TypeIndexBegin=0x1000, TypeIndexEnd=0x1000)
	ut8 *tpi = raw + bs * 5;
	rz_write_le32(tpi + 4, 56);
	rz_write_le32(tpi + 8, 0x1000);
	rz_write_le32(tpi + 12, 0x1000);

	// Block 6: Stream 3 (DBI 64B header + 22B dbg_hdr)
	ut8 *dbi = raw + bs * 6;
	rz_write_le16(dbi + 20, 0xffff); // sym_record_stream = none
	ut8 *dbg_hdr = dbi + 64;
	for (ut32 i = 0; i < 11; i++) {
		rz_write_le16(dbg_hdr + i * 2, 0xffff);
	}
	if (omap_sz > 0) {
		rz_write_le16(dbg_hdr + 3 * 2, 4); // sn_omap_to_src = stream 4
	}
	if (pe_sz > 0) {
		rz_write_le16(dbg_hdr + 5 * 2, 5); // sn_section_hdr = stream 5
	}

	if (omap_data && omap_sz > 0 && omap_sz <= bs) {
		memcpy(raw + bs * 7, omap_data, omap_sz);
	}
	if (pe_data && pe_sz > 0 && pe_sz <= bs) {
		memcpy(raw + bs * 8, pe_data, pe_sz);
	}

	return rz_buf_new_with_bytes(raw, sizeof(raw));
}

bool test_pdb_omap_and_pe_streams(void) {
	// Valid OMAP + PE stream: exercise pdb_omap_remap() allocating froms and omap_stream_free() freeing it.
	ut8 valid_omap[16] = { 0 };
	rz_write_le32(valid_omap + 0, 0x1000);
	rz_write_le32(valid_omap + 4, 0x2000);
	rz_write_le32(valid_omap + 8, 0x2000);
	rz_write_le32(valid_omap + 12, 0x3000);

	ut8 valid_pe[40] = { 0 };
	memcpy(valid_pe, ".text\0\0\0", 8);
	rz_write_le32(valid_pe + 12, 0x1000); // virtual_address

	RzBuffer *buf = make_synthetic_pdb_buf(valid_omap, sizeof(valid_omap), valid_pe, sizeof(valid_pe));
	mu_assert_notnull(buf, "create valid omap+pe pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse valid synthetic pdb");
	PDBSectionOffset sec_off = { .section_index = 1, .offset = 0 };
	(void)rz_bin_pdb_to_rva(pdb, &sec_off);
	rz_bin_pdb_free(pdb);

	// Truncated OMAP stream (4 bytes < 8-byte OmapEntry) must fail cleanly without double-free.
	ut8 trunc_omap[4] = { 0x01, 0x02, 0x03, 0x04 };
	buf = make_synthetic_pdb_buf(trunc_omap, sizeof(trunc_omap), NULL, 0);
	mu_assert_notnull(buf, "create truncated omap pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "truncated omap stream fails cleanly");

	// Truncated PE stream (16 bytes < 40-byte PeImageSectionHeader) must fail cleanly without double-free.
	ut8 trunc_pe[16] = { 0 };
	buf = make_synthetic_pdb_buf(NULL, 0, trunc_pe, sizeof(trunc_pe));
	mu_assert_notnull(buf, "create truncated pe pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "truncated pe stream fails cleanly");

	mu_end;
}

static RzBuffer *make_synthetic_pdb_with_tpi_buf(const ut8 *tpi_records, ut32 tpi_records_sz, ut32 num_types) {
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";
	const ut32 bs = 2048;
	const ut32 total_blks = 8;
	const ut32 tpi_hdr_sz = (ut32)sizeof(RzPdbTpiStreamHeader);
	if (tpi_hdr_sz + tpi_records_sz > bs) {
		return NULL;
	}
	ut8 *raw = RZ_NEWS0(ut8, (size_t)total_blks * bs);
	if (!raw) {
		return NULL;
	}

	// Streams: 0=root(0B), 1=PDB(28B, blk 4), 2=TPI(56+tpi_records_sz, blk 5), 3=DBI(86B, blk 6)
	const ut32 msd_size = 4 + 4 * 4 + 3 * 4;

	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, msd_size);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2

	// Block 2: directory block map -> block 3
	rz_write_le32(raw + bs * 2, 3);

	// Block 3: MSF stream directory
	ut8 *dir = raw + bs * 3;
	rz_write_le32(dir + 0, 4);
	rz_write_le32(dir + 4, 0);
	rz_write_le32(dir + 8, 28);
	rz_write_le32(dir + 12, tpi_hdr_sz + tpi_records_sz);
	rz_write_le32(dir + 16, 86);
	rz_write_le32(dir + 20, 4);
	rz_write_le32(dir + 24, 5);
	rz_write_le32(dir + 28, 6);

	// Block 4: Stream 1 (PDB header, VC70 = 20000404)
	rz_write_le32(raw + bs * 4, VC70);

	// Block 5: Stream 2 (TPI header + records)
	ut8 *tpi = raw + bs * 5;
	rz_write_le32(tpi + 0, V70);
	rz_write_le32(tpi + 4, tpi_hdr_sz);
	rz_write_le32(tpi + 8, 0x1000);
	rz_write_le32(tpi + 12, 0x1000 + num_types);
	rz_write_le32(tpi + 16, tpi_records_sz);
	rz_write_le16(tpi + 20, 0xffff);
	rz_write_le16(tpi + 22, 0xffff);
	if (tpi_records && tpi_records_sz > 0) {
		memcpy(tpi + tpi_hdr_sz, tpi_records, tpi_records_sz);
	}

	// Block 6: Stream 3 (DBI 64B header + 22B dbg_hdr)
	ut8 *dbi = raw + bs * 6;
	rz_write_le16(dbi + 20, 0xffff); // sym_record_stream = none
	memset(dbi + 64, 0xff, 22);

	RzBuffer *buf = rz_buf_new_with_bytes(raw, (ut64)total_blks * bs);
	free(raw);
	return buf;
}

bool test_pdb_msf_dir_32bit_wrap_and_oob_block_idx(void) {
	static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a"
				      "DS\0\0";

	// 1. num_directory_bytes = 0xFFFFFFFF with block_size = 0x20000 used to wrap
	//    ut32 block_num * block_size (0x8000 * 0x20000) to 0 and overflow malloc(0).
	const ut32 wrap_bs = 0x20000;
	const ut32 wrap_blks = 2;
	ut8 *wrap_raw = RZ_NEWS0(ut8, (size_t)wrap_blks * wrap_bs);
	mu_assert_notnull(wrap_raw, "alloc wrap pdb buffer");
	if (!wrap_raw) {
		return false;
	}
	memcpy(wrap_raw, magic, 32);
	rz_write_le32(wrap_raw + 32, wrap_bs);
	rz_write_le32(wrap_raw + 36, 1);
	rz_write_le32(wrap_raw + 40, wrap_blks);
	rz_write_le32(wrap_raw + 44, UT32_MAX);
	rz_write_le32(wrap_raw + 48, 0);
	rz_write_le32(wrap_raw + 52, 1);
	RzBuffer *buf = rz_buf_new_with_bytes(wrap_raw, (ut64)wrap_blks * wrap_bs);
	free(wrap_raw);
	mu_assert_notnull(buf, "create wrap pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "32-bit wrapping num_directory_bytes must fail cleanly");

	// 2. Directory block_map entry with block_idx == num_blocks (off-by-one) must fail.
	const ut32 bs = 128;
	const ut32 total_blks = 4;
	ut8 raw[4 * 128] = { 0 };
	memcpy(raw, magic, 32);
	rz_write_le32(raw + 32, bs);
	rz_write_le32(raw + 36, 1);
	rz_write_le32(raw + 40, total_blks);
	rz_write_le32(raw + 44, 16);
	rz_write_le32(raw + 48, 0);
	rz_write_le32(raw + 52, 2); // block_map_addr = block 2
	rz_write_le32(raw + bs * 2, total_blks); // block_idx == num_blocks (OOB)
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create oob block_idx pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "block_idx == num_blocks must fail cleanly");

	// 3. Superblock block_map_addr == num_blocks must fail cleanly.
	rz_write_le32(raw + 52, total_blks);
	buf = rz_buf_new_with_bytes(raw, sizeof(raw));
	mu_assert_notnull(buf, "create oob block_map_addr pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "block_map_addr >= num_blocks must fail cleanly");

	// 4. Valid minimal PDB (streams 0..3) plus extra stream 4 claiming total_blks + 1 blocks
	//    (repeating block 0) must be rejected in pdb7_extract_streams(), not parse_streams().
	const ut32 valid_bs = 2048;
	const ut32 valid_blks = 8;
	const ut32 tpi_hdr_sz = (ut32)sizeof(RzPdbTpiStreamHeader);
	ut8 *ovf_raw = RZ_NEWS0(ut8, (size_t)valid_blks * valid_bs);
	mu_assert_notnull(ovf_raw, "alloc oversized stream pdb buffer");
	const ut32 ovf_msd_size = 4 + 5 * 4 + (3 + valid_blks + 1) * 4;
	memcpy(ovf_raw, magic, 32);
	rz_write_le32(ovf_raw + 32, valid_bs);
	rz_write_le32(ovf_raw + 36, 1);
	rz_write_le32(ovf_raw + 40, valid_blks);
	rz_write_le32(ovf_raw + 44, ovf_msd_size);
	rz_write_le32(ovf_raw + 48, 0);
	rz_write_le32(ovf_raw + 52, 2);
	rz_write_le32(ovf_raw + valid_bs * 2, 3);
	ut8 *ovf_dir = ovf_raw + valid_bs * 3;
	rz_write_le32(ovf_dir + 0, 5); // streams 0..4
	rz_write_le32(ovf_dir + 4, 0); // stream 0: root
	rz_write_le32(ovf_dir + 8, 28); // stream 1: PDB
	rz_write_le32(ovf_dir + 12, tpi_hdr_sz); // stream 2: TPI
	rz_write_le32(ovf_dir + 16, 86); // stream 3: DBI
	rz_write_le32(ovf_dir + 20, (valid_blks + 1) * valid_bs); // stream 4: > valid_blks
	rz_write_le32(ovf_dir + 24, 4); // stream 1 block
	rz_write_le32(ovf_dir + 28, 5); // stream 2 block
	rz_write_le32(ovf_dir + 32, 6); // stream 3 block
	for (ut32 i = 0; i < valid_blks + 1; i++) {
		rz_write_le32(ovf_dir + 36 + i * 4, 0); // stream 4 repeats valid block 0
	}
	rz_write_le32(ovf_raw + valid_bs * 4, VC70);
	ut8 *ovf_tpi = ovf_raw + valid_bs * 5;
	rz_write_le32(ovf_tpi + 0, V70);
	rz_write_le32(ovf_tpi + 4, tpi_hdr_sz);
	rz_write_le32(ovf_tpi + 8, 0x1000);
	rz_write_le32(ovf_tpi + 12, 0x1000);
	rz_write_le32(ovf_tpi + 16, 0);
	rz_write_le16(ovf_tpi + 20, 0xffff);
	rz_write_le16(ovf_tpi + 22, 0xffff);
	ut8 *ovf_dbi = ovf_raw + valid_bs * 6;
	rz_write_le16(ovf_dbi + 20, 0xffff);
	memset(ovf_dbi + 64, 0xff, 22);
	buf = rz_buf_new_with_bytes(ovf_raw, (ut64)valid_blks * valid_bs);
	free(ovf_raw);
	mu_assert_notnull(buf, "create oversized stream pdb buffer");
	mu_assert_null(rz_bin_pdb_parse_from_buf(buf), "stream blocks_num > num_blocks must fail cleanly");

	mu_end;
}

bool test_pdb_tpi_type_confusion_and_vftable_loop(void) {
	// 1. TpiKind_CLASS / UNION / ENUM pointing field_list to TpiKind_POINTER must return NULL.
	ut8 recs[256] = { 0 };
	ut32 pos = 0;

	// 0x1000: LF_POINTER -> int32_t (0x0074)
	rz_write_le16(recs + pos, 10);
	rz_write_le16(recs + pos + 2, 0x1002); // LF_POINTER
	rz_write_le32(recs + pos + 4, 0x0074);
	rz_write_le32(recs + pos + 8, 0);
	pos += 12;

	// 0x1001: LF_STRUCTURE with field_list = 0x1000 (wrong kind: POINTER)
	const char *sname = "BadStruct";
	ut16 slen = (ut16)(20 + strlen(sname) + 1);
	rz_write_le16(recs + pos, slen);
	rz_write_le16(recs + pos + 2, 0x1505); // LF_STRUCTURE
	rz_write_le16(recs + pos + 4, 1);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x1000); // field_list -> LF_POINTER
	rz_write_le32(recs + pos + 12, 0);
	rz_write_le32(recs + pos + 16, 0);
	rz_write_le16(recs + pos + 20, 4);
	memcpy(recs + pos + 22, sname, strlen(sname) + 1);
	pos += 2 + slen;

	// 0x1002: LF_UNION with field_list = 0x1000 (wrong kind: POINTER)
	const char *uname = "BadUnion";
	ut16 ulen = (ut16)(12 + strlen(uname) + 1);
	rz_write_le16(recs + pos, ulen);
	rz_write_le16(recs + pos + 2, 0x1506); // LF_UNION
	rz_write_le16(recs + pos + 4, 1);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x1000); // field_list -> LF_POINTER
	rz_write_le16(recs + pos + 12, 4);
	memcpy(recs + pos + 14, uname, strlen(uname) + 1);
	pos += 2 + ulen;

	// 0x1003: LF_ENUM with field_list = 0x1000 (wrong kind: POINTER)
	const char *ename = "BadEnum";
	ut16 elen = (ut16)(14 + strlen(ename) + 1);
	rz_write_le16(recs + pos, elen);
	rz_write_le16(recs + pos + 2, 0x1507); // LF_ENUM
	rz_write_le16(recs + pos + 4, 1);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x0074);
	rz_write_le32(recs + pos + 12, 0x1000); // field_list -> LF_POINTER
	memcpy(recs + pos + 16, ename, strlen(ename) + 1);
	pos += 2 + elen;

	RzBuffer *buf = make_synthetic_pdb_with_tpi_buf(recs, pos, 4);
	mu_assert_notnull(buf, "create fieldlist type confusion pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse fieldlist type confusion pdb");

	RzPdbTpiType *t_cls = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1001);
	RzPdbTpiType *t_uni = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1002);
	RzPdbTpiType *t_enm = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1003);
	mu_assert_notnull(t_cls, "class record present");
	mu_assert_notnull(t_uni, "union record present");
	mu_assert_notnull(t_enm, "enum record present");
	mu_assert_eq(t_cls->kind, TpiKind_CLASS, "0x1001 is CLASS");
	mu_assert_eq(t_uni->kind, TpiKind_UNION, "0x1002 is UNION");
	mu_assert_eq(t_enm->kind, TpiKind_ENUM, "0x1003 is ENUM");
	mu_assert_null(rz_bin_pdb_get_type_members(pdb->s_tpi, t_cls), "CLASS pointing to POINTER must return NULL members");
	mu_assert_null(rz_bin_pdb_get_type_members(pdb->s_tpi, t_uni), "UNION pointing to POINTER must return NULL members");
	mu_assert_null(rz_bin_pdb_get_type_members(pdb->s_tpi, t_enm), "ENUM pointing to POINTER must return NULL members");
	rz_bin_pdb_free(pdb);

	// 2. LF_VFTABLE lacking trailing NUL byte must terminate cleanly instead of looping infinitely,
	//    and a valid NUL-terminated LF_VFTABLE must still parse.
	ut8 vf_recs[64] = { 0 };
	pos = 0;

	// 0x1000: malformed LF_VFTABLE (non-NUL-terminated "ABCD")
	rz_write_le16(vf_recs + pos, 20);
	rz_write_le16(vf_recs + pos + 2, 0x151d); // LF_VFTABLE
	rz_write_le32(vf_recs + pos + 4, 0);
	rz_write_le32(vf_recs + pos + 8, 0);
	rz_write_le32(vf_recs + pos + 12, 0);
	rz_write_le16(vf_recs + pos + 16, 4);
	memcpy(vf_recs + pos + 18, "ABCD", 4);
	pos += 22;

	// 0x1001: valid LF_VFTABLE ("foo\0")
	rz_write_le16(vf_recs + pos, 20);
	rz_write_le16(vf_recs + pos + 2, 0x151d); // LF_VFTABLE
	rz_write_le32(vf_recs + pos + 4, 0);
	rz_write_le32(vf_recs + pos + 8, 0);
	rz_write_le32(vf_recs + pos + 12, 0);
	rz_write_le16(vf_recs + pos + 16, 4);
	memcpy(vf_recs + pos + 18, "foo\0", 4);
	pos += 22;

	buf = make_synthetic_pdb_with_tpi_buf(vf_recs, pos, 2);
	mu_assert_notnull(buf, "create vftable pdb buffer");
	pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse vftable pdb without hanging");
	RzPdbTpiType *t_bad_vf = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	RzPdbTpiType *t_ok_vf = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1001);
	mu_assert_notnull(t_bad_vf, "malformed vftable placeholder exists");
	mu_assert_eq(t_bad_vf->kind, TpiKind_INVALID, "unterminated vftable rejected cleanly");
	mu_assert_null(t_bad_vf->data, "unterminated vftable has NULL data");
	mu_assert_notnull(t_ok_vf, "valid vftable exists");
	mu_assert_eq(t_ok_vf->kind, TpiKind_VFTABLE, "valid vftable parsed");
	mu_assert_notnull(t_ok_vf->data, "valid vftable has data");
	rz_bin_pdb_free(pdb);

	mu_end;
}

bool test_pdb_process_arglist_cycles_and_lf_index(void) {
	ut8 recs[512] = { 0 };
	ut32 pos = 0;

	// 0x1000: self-referential LF_POINTER (0x1000 -> 0x1000)
	rz_write_le16(recs + pos, 10);
	rz_write_le16(recs + pos + 2, 0x1002); // LF_POINTER
	rz_write_le32(recs + pos + 4, 0x1000);
	rz_write_le32(recs + pos + 8, 0);
	pos += 12;

	// 0x1001: LF_PROCEDURE pointing arg_list to 0x1000 (LF_POINTER, NOT LF_ARGLIST)
	rz_write_le16(recs + pos, 14);
	rz_write_le16(recs + pos + 2, 0x1008); // LF_PROCEDURE
	rz_write_le32(recs + pos + 4, 0x0074); // return int32_t
	rz_write_le16(recs + pos + 8, 0); // NEAR_C
	rz_write_le16(recs + pos + 10, 1); // parm_count
	rz_write_le32(recs + pos + 12, 0x1000); // wrong kind arg_list
	pos += 16;

	// 0x1002: empty LF_ARGLIST (count = 0 -> arg_type == NULL)
	rz_write_le16(recs + pos, 6);
	rz_write_le16(recs + pos + 2, 0x1201); // LF_ARGLIST
	rz_write_le32(recs + pos + 4, 0);
	pos += 8;

	// 0x1003: LF_PROCEDURE pointing arg_list to empty LF_ARGLIST 0x1002
	rz_write_le16(recs + pos, 14);
	rz_write_le16(recs + pos + 2, 0x1008); // LF_PROCEDURE
	rz_write_le32(recs + pos + 4, 0x0074);
	rz_write_le16(recs + pos + 8, 0);
	rz_write_le16(recs + pos + 10, 0);
	rz_write_le32(recs + pos + 12, 0x1002);
	pos += 16;

	// 0x1004: LF_FIELDLIST containing LF_MEMBER("a", int32_t) + LF_INDEX(0x1005)
	rz_write_le16(recs + pos, 22);
	rz_write_le16(recs + pos + 2, 0x1203); // LF_FIELDLIST
	rz_write_le16(recs + pos + 4, 0x150d); // LF_MEMBER
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x0074);
	rz_write_le16(recs + pos + 12, 0);
	memcpy(recs + pos + 14, "a\0", 2);
	rz_write_le16(recs + pos + 16, 0x1404); // LF_INDEX
	rz_write_le16(recs + pos + 18, 0);
	rz_write_le32(recs + pos + 20, 0x1005);
	pos += 24;

	// 0x1005: LF_FIELDLIST containing LF_MEMBER("b", int32_t) + LF_INDEX(0x1004) (2-cycle!)
	rz_write_le16(recs + pos, 22);
	rz_write_le16(recs + pos + 2, 0x1203); // LF_FIELDLIST
	rz_write_le16(recs + pos + 4, 0x150d); // LF_MEMBER
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x0074);
	rz_write_le16(recs + pos + 12, 4);
	memcpy(recs + pos + 14, "b\0", 2);
	rz_write_le16(recs + pos + 16, 0x1404); // LF_INDEX
	rz_write_le16(recs + pos + 18, 0);
	rz_write_le32(recs + pos + 20, 0x1004);
	pos += 24;

	// 0x1006: LF_STRUCTURE "CyclicStruct" -> field_list 0x1004
	const char *cname = "CyclicStruct";
	ut16 clen = (ut16)(20 + strlen(cname) + 1);
	rz_write_le16(recs + pos, clen);
	rz_write_le16(recs + pos + 2, 0x1505); // LF_STRUCTURE
	rz_write_le16(recs + pos + 4, 2);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x1004);
	rz_write_le32(recs + pos + 12, 0);
	rz_write_le32(recs + pos + 16, 0);
	rz_write_le16(recs + pos + 20, 8);
	memcpy(recs + pos + 22, cname, strlen(cname) + 1);
	pos += 2 + clen;

	// 0x1007: LF_FIELDLIST containing self-referential LF_INDEX(0x1007) (1-cycle!)
	rz_write_le16(recs + pos, 10);
	rz_write_le16(recs + pos + 2, 0x1203); // LF_FIELDLIST
	rz_write_le16(recs + pos + 4, 0x1404); // LF_INDEX
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x1007);
	pos += 12;

	// 0x1008: LF_UNION "CyclicUnion" -> field_list 0x1007
	const char *uname = "CyclicUnion";
	ut16 ulen = (ut16)(12 + strlen(uname) + 1);
	rz_write_le16(recs + pos, ulen);
	rz_write_le16(recs + pos + 2, 0x1506); // LF_UNION
	rz_write_le16(recs + pos + 4, 1);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x1007);
	rz_write_le16(recs + pos + 12, 4);
	memcpy(recs + pos + 14, uname, strlen(uname) + 1);
	pos += 2 + ulen;

	// 0x1009: LF_ENUM "CyclicEnum" -> field_list 0x1007
	const char *ename = "CyclicEnum";
	ut16 elen = (ut16)(14 + strlen(ename) + 1);
	rz_write_le16(recs + pos, elen);
	rz_write_le16(recs + pos + 2, 0x1507); // LF_ENUM
	rz_write_le16(recs + pos + 4, 1);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x0074);
	rz_write_le32(recs + pos + 12, 0x1007);
	memcpy(recs + pos + 16, ename, strlen(ename) + 1);
	pos += 2 + elen;

	// 0x100A <-> 0x100B: mutually cyclic LF_POINTER pair
	rz_write_le16(recs + pos, 10);
	rz_write_le16(recs + pos + 2, 0x1002); // LF_POINTER
	rz_write_le32(recs + pos + 4, 0x100b);
	rz_write_le32(recs + pos + 8, 0);
	pos += 12;

	rz_write_le16(recs + pos, 10);
	rz_write_le16(recs + pos + 2, 0x1002); // LF_POINTER
	rz_write_le32(recs + pos + 4, 0x100a);
	rz_write_le32(recs + pos + 8, 0);
	pos += 12;

	// 0x100C: self-referential LF_MODIFIER
	rz_write_le16(recs + pos, 8);
	rz_write_le16(recs + pos + 2, 0x1001); // LF_MODIFIER
	rz_write_le32(recs + pos + 4, 0x100c);
	rz_write_le16(recs + pos + 8, 1);
	pos += 10;

	// 0x100D: self-referential LF_ARRAY
	rz_write_le16(recs + pos, 13);
	rz_write_le16(recs + pos + 2, 0x1503); // LF_ARRAY
	rz_write_le32(recs + pos + 4, 0x100d);
	rz_write_le32(recs + pos + 8, 0x0075);
	rz_write_le16(recs + pos + 12, 4);
	recs[pos + 14] = 0x00;
	pos += 15;

	// 0x100E: self-referential LF_ENUM (utype == self)
	const char *sename = "SelfEnum";
	ut16 selen = (ut16)(14 + strlen(sename) + 1);
	rz_write_le16(recs + pos, selen);
	rz_write_le16(recs + pos + 2, 0x1507); // LF_ENUM
	rz_write_le16(recs + pos + 4, 0);
	rz_write_le16(recs + pos + 6, 0);
	rz_write_le32(recs + pos + 8, 0x100e); // utype -> self
	rz_write_le32(recs + pos + 12, 0);
	memcpy(recs + pos + 16, sename, strlen(sename) + 1);
	pos += 2 + selen;

	RzBuffer *buf = make_synthetic_pdb_with_tpi_buf(recs, pos, 15);
	mu_assert_notnull(buf, "create cyclic tpi pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse cyclic tpi pdb");

	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "create typedb");
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "windows");

	// Self-referential and cyclic types must terminate and return NULL.
	RzPdbTpiType *t_self_ptr = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_notnull(t_self_ptr, "self pointer exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_self_ptr), "self-referential pointer returns NULL");

	RzPdbTpiType *t_mut_ptr = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x100a);
	mu_assert_notnull(t_mut_ptr, "mutual pointer exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_mut_ptr), "mutually cyclic pointers return NULL");

	RzPdbTpiType *t_self_mod = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x100c);
	mu_assert_notnull(t_self_mod, "self modifier exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_self_mod), "self-referential modifier returns NULL");

	RzPdbTpiType *t_self_arr = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x100d);
	mu_assert_notnull(t_self_arr, "self array exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_self_arr), "self-referential array returns NULL");

	RzPdbTpiType *t_self_enum = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x100e);
	mu_assert_notnull(t_self_enum, "self enum exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_self_enum), "self-referential enum returns NULL");

	// LF_PROCEDURE with wrong arg_list kind must not type-confuse.
	RzPdbTpiType *t_bad_proc = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1001);
	mu_assert_notnull(t_bad_proc, "procedure with non-arglist exists");
	RzType *proc_type = rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_bad_proc);
	mu_assert_notnull(proc_type, "procedure with non-arglist parses without crashing");
	mu_assert_eq(proc_type->kind, RZ_TYPE_KIND_CALLABLE, "parsed type is callable");
	mu_assert_eq(rz_pvector_len(proc_type->callable->args), 0, "non-arglist produces 0 args");
	rz_type_free(proc_type);

	// LF_PROCEDURE with empty arg_list (arg_type == NULL) must parse safely.
	RzPdbTpiType *t_empty_proc = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1003);
	mu_assert_notnull(t_empty_proc, "procedure with empty arglist exists");
	RzType *empty_proc_type = rz_type_db_pdb_parse(typedb, pdb->s_tpi, t_empty_proc);
	mu_assert_notnull(empty_proc_type, "procedure with empty arglist parses");
	mu_assert_eq(rz_pvector_len(empty_proc_type->callable->args), 0, "empty arglist produces 0 args");
	rz_type_free(empty_proc_type);

	// rz_type_db_pdb_load() walks CyclicStruct (2-cycle LF_INDEX), CyclicUnion & CyclicEnum (1-cycle LF_INDEX).
	rz_type_db_pdb_load(typedb, pdb);
	RzBaseType *cs = rz_type_db_get_base_type(typedb, "CyclicStruct");
	mu_assert_notnull(cs, "CyclicStruct saved into typedb");
	mu_assert_eq(rz_vector_len(&cs->struct_data.members), 2, "CyclicStruct parsed both members without looping");

	rz_type_db_free(typedb);
	rz_bin_pdb_free(pdb);
	mu_end;
}

bool test_pdb_process_max_depth(void) {
	// Non-cyclic chain of 140 LF_POINTER records exceeding PDB_TYPE_PARSE_MAX_DEPTH (128).
	const ut32 chain_len = 140;
	ut8 *recs = RZ_NEWS0(ut8, (size_t)chain_len * 12);
	mu_assert_notnull(recs, "alloc deep pointer chain");
	if (!recs) {
		return false;
	}
	for (ut32 i = 0; i < chain_len; i++) {
		ut8 *p = recs + i * 12;
		rz_write_le16(p + 0, 10);
		rz_write_le16(p + 2, 0x1002); // LF_POINTER
		rz_write_le32(p + 4, (i + 1 < chain_len) ? (0x1000 + i + 1) : 0x0074);
		rz_write_le32(p + 8, 0);
	}

	RzBuffer *buf = make_synthetic_pdb_with_tpi_buf(recs, chain_len * 12, chain_len);
	free(recs);
	mu_assert_notnull(buf, "create deep pointer chain pdb buffer");
	RzPdb *pdb = rz_bin_pdb_parse_from_buf(buf);
	mu_assert_notnull(pdb, "parse deep pointer chain pdb");

	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "create typedb");
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "windows");

	RzPdbTpiType *head = rz_bin_pdb_get_type_by_index(pdb->s_tpi, 0x1000);
	mu_assert_notnull(head, "deep chain head exists");
	mu_assert_null(rz_type_db_pdb_parse(typedb, pdb->s_tpi, head), "pointer chain exceeding max depth returns NULL");

	rz_type_db_free(typedb);
	rz_bin_pdb_free(pdb);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_pdb_is_fwdref_null_data);
	mu_run_test(test_pdb_get_type_members_null_data);
	mu_run_test(test_pdb_get_type_val_null_data);
	mu_run_test(test_pdb_get_type_name_null_data);
	mu_run_test(test_pdb_msf_dir_overflow);
	mu_run_test(test_pdb_invalid_stream_block_map);
	mu_run_test(test_pdb_omap_and_pe_streams);
	mu_run_test(test_pdb_msf_dir_32bit_wrap_and_oob_block_idx);
	mu_run_test(test_pdb_tpi_type_confusion_and_vftable_loop);
	mu_run_test(test_pdb_process_arglist_cycles_and_lf_index);
	mu_run_test(test_pdb_process_max_depth);
	return tests_passed != tests_run;
}

mu_main(all_tests)
