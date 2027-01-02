#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Incremental SQLite state store and RZAH v1 binary builder for Rizin `aah`.

Uses Python stdlib only (`sqlite3`, `struct`, `hashlib`, `importlib`,
`concurrent.futures`). Loads user-supplied Python algorithm modules
(`DESCRIPTION`, `TYPE`, `TEST_1`, `hash(data: bytes) -> int`) plus optional
`INPUT_MODE` (`"symbol"`, `"dll_symbol"`, `"dll_only"`, `"string"`) and
`SEEDS` tuple metadata for DLL-aware, seeded, or custom algorithms.
"""

from concurrent.futures import ProcessPoolExecutor
import hashlib
import importlib.util
import inspect
import os
from pathlib import Path
import sqlite3
import struct
import sys

RZAH_MAGIC = b"RZAH"
RZAH_VERSION = 1
RZAH_HEADER_FMT = "<4sHHIIII18Q"
RZAH_HEADER_SIZE = struct.calcsize(RZAH_HEADER_FMT)
if RZAH_HEADER_SIZE != 168:
    raise RuntimeError(f"unexpected RZAH header size: {RZAH_HEADER_SIZE}")
RZAH_BUCKET_COUNT = 65537
RZAH_ALGO_FLAG_LOW_ENTROPY = 1
_LOW_ENTROPY_MAX32 = 0xFFFFFF
_LOW_ENTROPY_MIN_ROWS = 16

INPUT_MODES = {
    "symbol": 0,
    "dll_symbol": 1,
    "dll_only": 2,
    "string": 3,
}
TYPE_BITS = {
    "unsigned_int": 32,
    "unsigned_long": 64,
}
TEST_1_INPUT = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
SKIP_SENTINEL = 0xFFFFFFFE

_PACK_ALGO = struct.Struct("<IIBBHIQ").pack_into
_PACK_SYM = struct.Struct("<IIHBB").pack_into
_PACK_SYM32 = struct.Struct("<IHHI").pack_into
_PACK_DLL32 = struct.Struct("<IHHII").pack_into
_PACK_SYM64 = struct.Struct("<QHHI").pack_into
_PACK_DLL64 = struct.Struct("<QHHIII").pack_into

SCHEMA_SQL = """
PRAGMA application_id = 0x525A4148;
PRAGMA user_version = 2;
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS algorithms (
    algo_id     INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    bits        INTEGER NOT NULL CHECK (bits IN (32, 64)),
    input_mode  INTEGER NOT NULL CHECK (input_mode BETWEEN 0 AND 3),
    seed        INTEGER NOT NULL DEFAULT 0,
    description TEXT    NOT NULL DEFAULT '',
    code_hash   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS algo_progress (
    algo_id      INTEGER PRIMARY KEY REFERENCES algorithms(algo_id) ON DELETE CASCADE,
    max_sym_id   INTEGER NOT NULL DEFAULT 0,
    max_pair_id  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS libs (
    lib_id      INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS symbols (
    sym_id      INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL,
    kind        INTEGER NOT NULL DEFAULT 0,
    UNIQUE (name, kind)
);

CREATE TABLE IF NOT EXISTS lib_symbols (
    pair_id     INTEGER PRIMARY KEY,
    lib_id      INTEGER NOT NULL REFERENCES libs(lib_id),
    sym_id      INTEGER NOT NULL REFERENCES symbols(sym_id),
    UNIQUE (lib_id, sym_id)
);

CREATE TABLE IF NOT EXISTS sym_hashes (
    hash        INTEGER NOT NULL,
    algo_id     INTEGER NOT NULL REFERENCES algorithms(algo_id) ON DELETE CASCADE,
    sym_id      INTEGER NOT NULL REFERENCES symbols(sym_id) ON DELETE CASCADE,
    PRIMARY KEY (hash, algo_id, sym_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS dll_sym_hashes (
    hash        INTEGER NOT NULL,
    algo_id     INTEGER NOT NULL REFERENCES algorithms(algo_id) ON DELETE CASCADE,
    lib_id      INTEGER NOT NULL REFERENCES libs(lib_id) ON DELETE CASCADE,
    sym_id      INTEGER NOT NULL REFERENCES symbols(sym_id) ON DELETE CASCADE,
    PRIMARY KEY (hash, algo_id, lib_id, sym_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_sym_hashes_algo ON sym_hashes (algo_id);
CREATE INDEX IF NOT EXISTS idx_dll_sym_hashes_algo ON dll_sym_hashes (algo_id);
CREATE INDEX IF NOT EXISTS idx_lib_symbols_sym ON lib_symbols (sym_id);
"""


def u64_to_i64(val):
    """Encode an unsigned 64-bit integer into SQLite's signed 64-bit range."""
    val &= 0xFFFFFFFFFFFFFFFF
    return val - 0x10000000000000000 if val >= 0x8000000000000000 else val


def i64_to_u64(val):
    """Decode a signed 64-bit SQLite integer back to unsigned 64-bit."""
    return val & 0xFFFFFFFFFFFFFFFF


def open_state_db(path):
    """Open (or create and initialize) the normalized SQLite state database."""
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.executescript(SCHEMA_SQL)
    return con


def ingest_export_map(con, export_map, bare_strings=None):
    """Insert DLLs, export symbols, bare strings, and (lib, sym) pairs."""
    cur = con.cursor()
    all_libs = sorted(
        {dll.lower() for dlls in export_map.values() for dll in dlls if dll}
    )
    if all_libs:
        cur.executemany(
            "INSERT OR IGNORE INTO libs (name) VALUES (?)", [(d,) for d in all_libs]
        )
    lib_ids = dict(cur.execute("SELECT name, lib_id FROM libs").fetchall())

    sym_rows = [(sym, 0) for sym in sorted(export_map.keys()) if sym]
    if bare_strings:
        sym_rows.extend((s, 1) for s in sorted(set(bare_strings)) if s)
    if sym_rows:
        cur.executemany(
            "INSERT OR IGNORE INTO symbols (name, kind) VALUES (?, ?)", sym_rows
        )

    sym_ids = {
        (name, kind): sid
        for sid, name, kind in cur.execute("SELECT sym_id, name, kind FROM symbols")
    }
    pairs = []
    for sym, dlls in export_map.items():
        sid = sym_ids.get((sym, 0))
        if sid is None:
            continue
        for dll in dlls:
            lid = lib_ids.get(dll.lower())
            if lid is not None:
                pairs.append((lid, sid))
    if pairs:
        cur.executemany(
            "INSERT OR IGNORE INTO lib_symbols (lib_id, sym_id) VALUES (?, ?)", pairs
        )
    con.commit()


def load_corpus_file(path, export_map, bare_strings):
    """Load an SDB text (`Export=dll1,dll2`) or wordlist (`dll!Export` or bare string)."""
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line and "!" not in line.split("=", 1)[0]:
            sym, dlls_str = line.split("=", 1)
            sym = sym.strip()
            if not sym:
                continue
            for dll in dlls_str.split(","):
                dll = dll.strip().lower()
                if dll and dll != "1":
                    export_map.setdefault(sym, set()).add(dll)
        elif "!" in line:
            dll, sym = line.split("!", 1)
            dll = dll.strip().lower()
            sym = sym.strip()
            if dll and sym:
                export_map.setdefault(sym, set()).add(dll)
            elif sym:
                bare_strings.add(sym)
        else:
            bare_strings.add(line)


def _load_algo_module(py_path):
    spec = importlib.util.spec_from_file_location(f"rzah_algo_{py_path.stem}", py_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create spec for {py_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _inspect_algo_module(py_path, run_selftest):
    mod = _load_algo_module(py_path)
    if not hasattr(mod, "hash") or not callable(mod.hash):
        raise ValueError("missing callable hash()")
    fn = mod.hash
    bits = TYPE_BITS.get(getattr(mod, "TYPE", "unsigned_int"))
    if bits is None:
        raise ValueError(f"unsupported TYPE: {getattr(mod, 'TYPE', None)!r}")
    input_mode = INPUT_MODES.get(getattr(mod, "INPUT_MODE", "symbol"))
    if input_mode is None:
        raise ValueError(
            f"unsupported INPUT_MODE: {getattr(mod, 'INPUT_MODE', None)!r}"
        )
    expected = (
        getattr(mod, "TEST_1", None) if (run_selftest and input_mode == 0) else None
    )
    if expected is not None:
        mask = (1 << bits) - 1
        if (int(expected) & mask) == SKIP_SENTINEL:
            return None
        got = fn(TEST_1_INPUT) & mask
        if got != (int(expected) & mask):
            raise ValueError(
                f"TEST_1 mismatch: got {got:#x}, expected {int(expected) & mask:#x}"
            )
    params = inspect.signature(fn).parameters
    if input_mode == 1 and "dll" not in params and len(params) < 2:
        raise ValueError("INPUT_MODE='dll_symbol' requires hash(data, dll)")
    return {
        "path": str(py_path),
        "bits": bits,
        "input_mode": input_mode,
        "description": str(getattr(mod, "DESCRIPTION", "") or "").strip(),
        "seeds": tuple(int(s) for s in getattr(mod, "SEEDS", (0,))) or (0,),
        "code_hash": hashlib.sha256(py_path.read_bytes()).hexdigest(),
        "takes_seed": "seed" in params,
    }


def _expand_seeded_algo(name, base_meta):
    seeds = base_meta["seeds"]
    for seed in seeds:
        entry = {k: v for k, v in base_meta.items() if k != "seeds"}
        entry["name"] = (
            name if (len(seeds) == 1 and seed == 0) else f"{name}:0x{seed:x}"
        )
        entry["seed"] = seed
        yield entry


def discover_algorithms(algo_dirs, run_selftest=True, strict=False):
    """Discover user-supplied Python algorithm modules across directories."""
    found = {}
    for adir in algo_dirs:
        if not adir.is_dir():
            if strict:
                raise FileNotFoundError(f"algorithm directory not found: {adir}")
            print(f"warning: missing algo dir: {adir}", file=sys.stderr)
            continue
        for py_path in sorted(adir.glob("*.py")):
            if py_path.name.startswith("_"):
                continue
            try:
                base_meta = _inspect_algo_module(py_path, run_selftest)
                if base_meta is None:
                    print(
                        f"note: skipping {py_path.name} (requires custom TEST_API_DATA_1 format)",
                        file=sys.stderr,
                    )
                    continue
                for entry in _expand_seeded_algo(py_path.stem, base_meta):
                    found[entry["name"]] = entry
            except Exception as exc:  # pylint: disable=broad-exception-caught
                if strict:
                    raise
                print(f"warning: skipping {py_path.name}: {exc}", file=sys.stderr)
    return list(found.values())


def _hash_pairs(fn, pair_items, meta, mask):
    dll_out = []
    seed = meta["seed"]
    takes_seed = meta["takes_seed"]
    algo_id = meta["algo_id"]
    for lib_id, lib_name, sym_id, sym_name in pair_items:
        sb = sym_name.encode("utf-8", errors="ignore")
        lb = lib_name.encode("utf-8", errors="ignore")
        val = fn(sb, dll=lb, seed=seed) if takes_seed else fn(sb, lb)
        if val is not None and (int(val) & mask) != SKIP_SENTINEL:
            dll_out.append((u64_to_i64(int(val) & mask), algo_id, lib_id, sym_id))
    return dll_out


def _hash_symbols(fn, sym_items, meta, mask):
    sym_out = []
    seed = meta["seed"]
    takes_seed = meta["takes_seed"]
    algo_id = meta["algo_id"]
    for sym_id, sym_name in sym_items:
        sb = sym_name.encode("utf-8", errors="ignore")
        val = fn(sb, seed=seed) if takes_seed else fn(sb)
        if val is not None and (int(val) & mask) != SKIP_SENTINEL:
            sym_out.append((u64_to_i64(int(val) & mask), algo_id, sym_id))
    return sym_out


def _compute_algo_chunk(task):
    """Worker computing hashes for one algorithm over pending symbols or pairs."""
    meta, sym_items, pair_items = task
    fn = _load_algo_module(Path(meta["path"])).hash
    mask = (1 << meta["bits"]) - 1
    if meta["input_mode"] == 1:
        return meta["algo_id"], [], _hash_pairs(fn, pair_items, meta, mask)
    return meta["algo_id"], _hash_symbols(fn, sym_items, meta, mask), []


def _sync_algo_row(cur, meta):
    row = cur.execute(
        "SELECT algo_id, code_hash FROM algorithms WHERE name = ?", (meta["name"],)
    ).fetchone()
    if row is None:
        cur.execute(
            "INSERT INTO algorithms (name, bits, input_mode, seed, description, code_hash) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                meta["name"],
                meta["bits"],
                meta["input_mode"],
                u64_to_i64(meta["seed"]),
                meta["description"],
                meta["code_hash"],
            ),
        )
        algo_id = cur.lastrowid
        cur.execute(
            "INSERT INTO algo_progress (algo_id, max_sym_id, max_pair_id) VALUES (?, 0, 0)",
            (algo_id,),
        )
        return algo_id, 0, 0

    algo_id, old_hash = row
    if old_hash != meta["code_hash"]:
        cur.execute("DELETE FROM sym_hashes WHERE algo_id = ?", (algo_id,))
        cur.execute("DELETE FROM dll_sym_hashes WHERE algo_id = ?", (algo_id,))
        cur.execute(
            "UPDATE algorithms SET bits=?, input_mode=?, seed=?, description=?, code_hash=? "
            "WHERE algo_id=?",
            (
                meta["bits"],
                meta["input_mode"],
                u64_to_i64(meta["seed"]),
                meta["description"],
                meta["code_hash"],
                algo_id,
            ),
        )
        cur.execute(
            "UPDATE algo_progress SET max_sym_id=0, max_pair_id=0 WHERE algo_id=?",
            (algo_id,),
        )
        return algo_id, 0, 0

    prog = cur.execute(
        "SELECT max_sym_id, max_pair_id FROM algo_progress WHERE algo_id=?",
        (algo_id,),
    ).fetchone()
    done_sym, done_pair = prog if prog else (0, 0)
    return algo_id, done_sym, done_pair


def _store_chunk_result(cur, con, result, max_sym_id, max_pair_id):
    algo_id, sym_out, dll_out = result
    count = 0
    if sym_out:
        cur.executemany(
            "INSERT OR IGNORE INTO sym_hashes (hash, algo_id, sym_id) VALUES (?, ?, ?)",
            sym_out,
        )
        count += len(sym_out)
    if dll_out:
        cur.executemany(
            "INSERT OR IGNORE INTO dll_sym_hashes (hash, algo_id, lib_id, sym_id) "
            "VALUES (?, ?, ?, ?)",
            dll_out,
        )
        count += len(dll_out)
    cur.execute(
        "UPDATE algo_progress SET max_sym_id=?, max_pair_id=? WHERE algo_id=?",
        (max_sym_id, max_pair_id, algo_id),
    )
    con.commit()
    return count


def _pending_symbols_for_mode(cur, input_mode, done_sym):
    if input_mode == 2:
        sql = "SELECT sym_id, name FROM symbols WHERE sym_id > ? AND kind = 2"
    elif input_mode == 3:
        sql = "SELECT sym_id, name FROM symbols WHERE sym_id > ? AND kind = 1"
    else:
        sql = "SELECT sym_id, name FROM symbols WHERE sym_id > ? AND kind IN (0, 1)"
    return cur.execute(sql, (done_sym,)).fetchall()


def _collect_pending_tasks(cur, algos, max_sym_id, max_pair_id):
    tasks = []
    for meta in algos:
        algo_id, done_sym, done_pair = _sync_algo_row(cur, meta)
        meta_copy = dict(meta, algo_id=algo_id)
        if meta["input_mode"] == 1:
            if done_pair >= max_pair_id:
                continue
            pairs = cur.execute(
                "SELECT ls.lib_id, l.name, ls.sym_id, s.name "
                "FROM lib_symbols ls "
                "JOIN libs l ON l.lib_id = ls.lib_id "
                "JOIN symbols s ON s.sym_id = ls.sym_id "
                "WHERE ls.pair_id > ?",
                (done_pair,),
            ).fetchall()
            tasks.append((meta_copy, [], pairs))
        elif done_sym < max_sym_id:
            syms = _pending_symbols_for_mode(cur, meta["input_mode"], done_sym)
            tasks.append((meta_copy, syms, []))
    return tasks


def update_hashes(con, algos, jobs=1):
    """Incrementally compute hashes for new/changed algorithms and new symbols."""
    cur = con.cursor()
    if any(m["input_mode"] == 2 for m in algos):
        cur.execute(
            "INSERT OR IGNORE INTO symbols (name, kind) SELECT name, 2 FROM libs"
        )
    max_sym_id = cur.execute("SELECT COALESCE(MAX(sym_id), 0) FROM symbols").fetchone()[
        0
    ]
    max_pair_id = cur.execute(
        "SELECT COALESCE(MAX(pair_id), 0) FROM lib_symbols"
    ).fetchone()[0]
    tasks = _collect_pending_tasks(cur, algos, max_sym_id, max_pair_id)
    con.commit()
    if not tasks:
        return 0

    inserted = 0
    workers = max(1, min(jobs, len(tasks)))
    if workers == 1:
        for task in tasks:
            inserted += _store_chunk_result(
                cur, con, _compute_algo_chunk(task), max_sym_id, max_pair_id
            )
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for result in pool.map(_compute_algo_chunk, tasks):
                inserted += _store_chunk_result(
                    cur, con, result, max_sym_id, max_pair_id
                )
    return inserted


def export_corpus_data(con):
    """Return `(export_map, bare_strings)` from the normalized state DB."""
    export_map = {}
    for sym, lib in con.execute(
        "SELECT s.name, l.name FROM lib_symbols ls "
        "JOIN symbols s ON s.sym_id = ls.sym_id "
        "JOIN libs l ON l.lib_id = ls.lib_id "
        "WHERE s.kind = 0"
    ):
        export_map.setdefault(sym, set()).add(lib)
    bare_strings = [
        name
        for (name,) in con.execute(
            "SELECT name FROM symbols WHERE kind = 1 ORDER BY name"
        )
    ]
    return export_map, bare_strings


def get_stats(con):
    """Return summary row counts for the normalized state DB."""
    return {
        "algorithms": con.execute("SELECT COUNT(*) FROM algorithms").fetchone()[0],
        "libs": con.execute("SELECT COUNT(*) FROM libs").fetchone()[0],
        "symbols": con.execute(
            "SELECT COUNT(*) FROM symbols WHERE kind = 0"
        ).fetchone()[0],
        "bare_strings": con.execute(
            "SELECT COUNT(*) FROM symbols WHERE kind = 1"
        ).fetchone()[0],
        "lib_symbols": con.execute("SELECT COUNT(*) FROM lib_symbols").fetchone()[0],
        "sym_hashes": con.execute("SELECT COUNT(*) FROM sym_hashes").fetchone()[0],
        "dll_sym_hashes": con.execute("SELECT COUNT(*) FROM dll_sym_hashes").fetchone()[
            0
        ],
    }


def _build_buckets(hashes, shift):
    counts = [0] * (RZAH_BUCKET_COUNT - 1)
    for val in hashes:
        counts[(val >> shift) & 0xFFFF] += 1
    buckets = [0] * RZAH_BUCKET_COUNT
    acc = 0
    for idx, cnt in enumerate(counts):
        buckets[idx] = acc
        acc += cnt
    buckets[RZAH_BUCKET_COUNT - 1] = acc
    return struct.pack(f"<{RZAH_BUCKET_COUNT}I", *buckets)


def _pack_sym_entries(entries, pack_into, elem_sz):
    buf = bytearray(len(entries) * elem_sz)
    for idx, (hv, aid, sid) in enumerate(entries):
        pack_into(buf, idx * elem_sz, hv, aid, 0, sid)
    return buf


def _pack_dll32_entries(entries):
    buf = bytearray(len(entries) * 16)
    for idx, (hv, aid, sid, lid) in enumerate(entries):
        _PACK_DLL32(buf, idx * 16, hv, aid, 0, sid, lid)
    return buf


def _pack_dll64_entries(entries):
    buf = bytearray(len(entries) * 24)
    for idx, (hv, aid, sid, lid) in enumerate(entries):
        _PACK_DLL64(buf, idx * 24, hv, aid, 0, sid, lid, 0)
    return buf


def _find_low_entropy_algos(cur):
    low = set()
    for table in ("sym_hashes", "dll_sym_hashes"):
        for (aid,) in cur.execute(
            f"SELECT h.algo_id FROM {table} h "
            "JOIN algorithms a ON a.algo_id = h.algo_id "
            "WHERE a.bits = 32 "
            "GROUP BY h.algo_id "
            "HAVING COUNT(*) >= ? AND MAX(h.hash & 0xFFFFFFFF) <= ?",
            (_LOW_ENTROPY_MIN_ROWS, _LOW_ENTROPY_MAX32),
        ):
            low.add(aid)
    return low


def _pack_algos_blob(cur, intern):
    algos = cur.execute(
        "SELECT algo_id, name, description, bits, input_mode, seed "
        "FROM algorithms ORDER BY name"
    ).fetchall()
    if len(algos) > 0xFFFF:
        raise ValueError("RZAH v1 supports at most 65535 algorithms")
    low_entropy = _find_low_entropy_algos(cur)
    algo_idx = {}
    algo_bits = {}
    buf = bytearray(len(algos) * 24)
    for idx, (aid, name, desc, bits, mode, seed) in enumerate(algos):
        algo_idx[aid] = idx
        algo_bits[aid] = bits
        _PACK_ALGO(
            buf,
            idx * 24,
            intern(name),
            intern(desc or ""),
            bits,
            mode,
            RZAH_ALGO_FLAG_LOW_ENTROPY if aid in low_entropy else 0,
            0,
            i64_to_u64(seed),
        )
    return algo_idx, algo_bits, buf


def _pack_syms_blob(cur, lib_idx, intern):
    syms = cur.execute(
        "SELECT sym_id, name, kind FROM symbols ORDER BY name, kind"
    ).fetchall()
    sym_to_libs = {}
    for lid, sid in cur.execute("SELECT lib_id, sym_id FROM lib_symbols"):
        if lid in lib_idx:
            sym_to_libs.setdefault(sid, []).append(lib_idx[lid])
    sym_idx = {}
    sym_bytes = bytearray(len(syms) * 12)
    ll_list = []
    for idx, (sid, name, kind) in enumerate(syms):
        sym_idx[sid] = idx
        lids = sorted(set(sym_to_libs.get(sid, [])))[:0xFFFF]
        _PACK_SYM(sym_bytes, idx * 12, intern(name), len(ll_list), len(lids), kind, 0)
        ll_list.extend(lids)
    ll_bytes = struct.pack(f"<{len(ll_list)}I", *ll_list) if ll_list else b""
    return sym_idx, sym_bytes, ll_bytes, len(ll_list)


def _load_sorted_sym_entries(cur, algo_idx, algo_bits, sym_idx):
    sym32 = []
    sym64 = []
    for hv, aid, sid in cur.execute("SELECT hash, algo_id, sym_id FROM sym_hashes"):
        a_pos = algo_idx.get(aid)
        s_pos = sym_idx.get(sid)
        if a_pos is None or s_pos is None:
            continue
        uh = i64_to_u64(hv)
        if algo_bits[aid] == 64:
            sym64.append((uh, a_pos, s_pos))
        else:
            sym32.append((uh & 0xFFFFFFFF, a_pos, s_pos))
    sym32.sort()
    sym64.sort()
    return sym32, sym64


def _load_sorted_dll_entries(cur, algo_idx, algo_bits, lib_idx, sym_idx):
    dll32 = []
    dll64 = []
    for hv, aid, lid, sid in cur.execute(
        "SELECT hash, algo_id, lib_id, sym_id FROM dll_sym_hashes"
    ):
        a_pos = algo_idx.get(aid)
        l_pos = lib_idx.get(lid)
        s_pos = sym_idx.get(sid)
        if a_pos is None or l_pos is None or s_pos is None:
            continue
        uh = i64_to_u64(hv)
        if algo_bits[aid] == 64:
            dll64.append((uh, a_pos, s_pos, l_pos))
        else:
            dll32.append((uh & 0xFFFFFFFF, a_pos, s_pos, l_pos))
    dll32.sort()
    dll64.sort()
    return dll32, dll64


def _pack_index_blobs(sym32, dll32, sym64, dll64):
    return [
        _build_buckets((x[0] for x in sym32), 16) if sym32 else b"",
        _pack_sym_entries(sym32, _PACK_SYM32, 12) if sym32 else b"",
        _build_buckets((x[0] for x in dll32), 16) if dll32 else b"",
        _pack_dll32_entries(dll32) if dll32 else b"",
        _build_buckets((x[0] for x in sym64), 48) if sym64 else b"",
        _pack_sym_entries(sym64, _PACK_SYM64, 16) if sym64 else b"",
        _build_buckets((x[0] for x in dll64), 48) if dll64 else b"",
        _pack_dll64_entries(dll64) if dll64 else b"",
    ]


def _write_rzah_file(out_path, counts, blobs):
    off = RZAH_HEADER_SIZE
    offsets = []
    for blob in blobs:
        offsets.append(off if blob else 0)
        off += len(blob)
    header = struct.pack(
        RZAH_HEADER_FMT,
        RZAH_MAGIC,
        RZAH_VERSION,
        0,
        *counts,
        *offsets,
        len(blobs[-1]),
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    with tmp_path.open("wb") as fh:
        fh.write(header)
        for blob in blobs:
            if blob:
                fh.write(blob)
    os.replace(tmp_path, out_path)


def _pack_libs_blob(cur, intern):
    libs = cur.execute("SELECT lib_id, name FROM libs ORDER BY name").fetchall()
    lib_idx = {lid: idx for idx, (lid, _name) in enumerate(libs)}
    lib_bytes = (
        struct.pack(f"<{len(libs)}I", *(intern(name) for _lid, name in libs))
        if libs
        else b""
    )
    return lib_idx, lib_bytes


def _pack_all_metadata(cur, intern):
    algo_idx, algo_bits, algo_bytes = _pack_algos_blob(cur, intern)
    lib_idx, lib_bytes = _pack_libs_blob(cur, intern)
    sym_idx, sym_bytes, ll_bytes, ll_count = _pack_syms_blob(cur, lib_idx, intern)
    return (
        (algo_idx, algo_bits, lib_idx, sym_idx),
        [algo_bytes, lib_bytes, sym_bytes, ll_bytes],
        ll_count,
    )


def _make_string_pool():
    pool = bytearray()
    cache = {}

    def intern(text):
        off = cache.get(text)
        if off is None:
            off = len(pool)
            pool.extend(text.encode("utf-8", errors="ignore"))
            pool.append(0)
            cache[text] = off
        return off

    return pool, intern


def export_rzah(con, out_path):
    """Compile normalized SQLite state DB into a compact RZAH v1 mmap binary."""
    cur = con.cursor()
    pool, intern = _make_string_pool()
    indices, meta_blobs, ll_count = _pack_all_metadata(cur, intern)
    sym32, sym64 = _load_sorted_sym_entries(cur, indices[0], indices[1], indices[3])
    dll32, dll64 = _load_sorted_dll_entries(
        cur, indices[0], indices[1], indices[2], indices[3]
    )
    if not pool:
        pool.append(0)

    counts = (
        len(indices[0]),
        len(indices[2]),
        len(indices[3]),
        ll_count,
        len(sym32),
        len(dll32),
        len(sym64),
        len(dll64),
    )
    _write_rzah_file(
        out_path,
        counts,
        meta_blobs + _pack_index_blobs(sym32, dll32, sym64, dll64) + [pool],
    )
    return {
        "algos": counts[0],
        "libs": counts[1],
        "syms": counts[2],
        "sym32": counts[4],
        "dll32": counts[5],
        "sym64": counts[6],
        "dll64": counts[7],
        "bytes": out_path.stat().st_size,
    }
