#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Generate Win32 API export databases for Rizin's `aah` API hash resolver.

Supports two input sources (usable separately or combined):
  1. Upstream mingw-w64 `.def` / `.def.in` definition files (`--mingw-def-dir`)
     to reproduce `librz/bin/d/api_hash/winapi.sdb.txt`.
  2. Local PE/PE32+ binaries (`.dll`, `.drv`, `.exe`, `.sys`) (`--pe-dir`) via a
     pure-stdlib export directory parser with zero third-party dependencies.

Outputs either Rizin SDB text (`ExportName=dll1.dll,dll2.dll`) or a plain
wordlist (`dll1.dll!ExportName`) compatible with `analysis.apihash.wordlist`
and user `~/.local/share/rizin/format/api_hash/*.txt` auto-loading.
"""

import argparse
import os
from pathlib import Path
import re
import struct
import sys

RZAH_SUBCOMMANDS = frozenset({"build", "export-corpus", "stats"})

SKIP_INCLUDES = frozenset({"func.def.in", "crt-aliases.def.in"})
SKIP_KEYWORDS = frozenset(
    {"DATA", "NONAME", "PRIVATE", "CONSTANT", "EXPORTS", "LIBRARY"}
)
HEADER_PREFIXES = (
    "LIBRARY",
    "NAME",
    "DESCRIPTION",
    "HEAPSIZE",
    "STACKSIZE",
    "SECTIONS",
    "VERSION",
)
PE_EXTENSIONS = frozenset({".dll", ".drv", ".exe", ".sys"})
MACRO_RE = re.compile(r"^[A-Z][A-Z0-9_]*\(([^)]+)\)")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
INCLUDE_RE = re.compile(r'"([^"]+)"')

PE_DOS_MAGIC = b"MZ"
PE_NT_SIGNATURE = b"PE\x00\x00"
PE32_MAGIC = 0x10B
PE32PLUS_MAGIC = 0x20B
PE_DOS_MIN_SIZE = 0x40
PE_FILE_HDR_SIZE = 20
PE_SECTION_HDR_SIZE = 40
PE_EXPORT_DIR_SIZE = 40
PE32_DATADIR_OFFSET = 96
PE32PLUS_DATADIR_OFFSET = 112
MAX_EXPORT_NAME_LEN = 512

CORE_MINGW_DLLS = (
    ("aclui.dll", ("aclui.def",)),
    ("activeds.dll", ("activeds.def",)),
    ("advapi32.dll", ("advapi32.def.in",)),
    ("authz.dll", ("authz.def",)),
    ("bcrypt.dll", ("bcrypt.def",)),
    ("cabinet.dll", ("cabinet.def",)),
    ("cfgmgr32.dll", ("cfgmgr32.def",)),
    ("comctl32.dll", ("comctl32.def",)),
    ("comdlg32.dll", ("comdlg32.def",)),
    ("credui.dll", ("credui.def",)),
    ("crypt32.dll", ("crypt32.def",)),
    ("cryptbase.dll", ("cryptbase.def",)),
    ("cryptnet.dll", ("cryptnet.def",)),
    ("cryptsp.dll", ("cryptsp.def",)),
    ("cryptui.dll", ("cryptui.def",)),
    ("dbghelp.dll", ("dbghelp.def",)),
    ("dhcpcsvc.dll", ("dhcpcsvc.def",)),
    ("dnsapi.dll", ("dnsapi.def",)),
    ("dsrole.dll", ("dsrole.def",)),
    ("dwmapi.dll", ("dwmapi.def",)),
    ("fltlib.dll", ("fltlib.def",)),
    ("gdi32.dll", ("gdi32.def",)),
    ("hid.dll", ("hid.def",)),
    ("imagehlp.dll", ("imagehlp.def",)),
    ("imm32.dll", ("imm32.def",)),
    ("iphlpapi.dll", ("iphlpapi.def",)),
    ("kernel32.dll", ("kernel32.def.in",)),
    ("ktmw32.dll", ("ktmw32.def",)),
    ("logoncli.dll", ("logoncli.def",)),
    ("mpr.dll", ("mpr.def",)),
    ("msi.dll", ("msi.def",)),
    ("msimg32.dll", ("msimg32.def",)),
    ("msvcrt.dll", ("msvcrt.def.in",)),
    ("mswsock.dll", ("mswsock.def",)),
    ("ncrypt.dll", ("ncrypt.def",)),
    ("netapi32.dll", ("netapi32.def",)),
    ("netutils.dll", ("netutils.def",)),
    ("normaliz.dll", ("normaliz.def",)),
    ("ntdll.dll", ("ntdll.def.in",)),
    ("ntdsapi.dll", ("ntdsapi.def",)),
    ("odbc32.dll", ("odbc32.def",)),
    ("ole32.dll", ("ole32.def.in",)),
    ("oleaut32.dll", ("oleaut32.def.in",)),
    ("pdh.dll", ("pdh.def",)),
    ("powrprof.dll", ("powrprof.def",)),
    ("propsys.dll", ("propsys.def",)),
    ("psapi.dll", ("psapi.def",)),
    ("rasapi32.dll", ("rasapi32.def",)),
    ("rpcrt4.dll", ("rpcrt4.def",)),
    ("rstrtmgr.dll", ("rstrtmgr.def",)),
    ("samcli.dll", ("samcli.def",)),
    ("secur32.dll", ("secur32.def",)),
    ("setupapi.dll", ("setupapi.def",)),
    ("sfc.dll", ("sfc.def",)),
    ("shcore.dll", ("shcore.def",)),
    ("shell32.dll", ("shell32.def",)),
    ("shlwapi.dll", ("shlwapi.def",)),
    ("srvcli.dll", ("srvcli.def",)),
    ("ucrtbase.dll", ("ucrtbase.def.in",)),
    ("urlmon.dll", ("urlmon.def",)),
    ("user32.dll", ("user32.def.in",)),
    ("userenv.dll", ("userenv.def",)),
    ("uxtheme.dll", ("uxtheme.def",)),
    ("version.dll", ("version.def",)),
    ("wer.dll", ("wer.def",)),
    ("wevtapi.dll", ("wevtapi.def",)),
    ("winhttp.dll", ("winhttp.def",)),
    ("wininet.dll", ("wininet.def",)),
    ("winmm.dll", ("winmm.def",)),
    ("winscard.dll", ("winscard.def",)),
    ("winspool.drv", ("winspool.def",)),
    ("wintrust.dll", ("wintrust.def",)),
    ("wkscli.dll", ("wkscli.def",)),
    ("wlanapi.dll", ("wlanapi.def",)),
    ("wldap32.dll", ("wldap32.def",)),
    ("wmi.dll", ("wmi.def",)),
    ("ws2_32.dll", ("ws2_32.def.in",)),
    ("wsock32.dll", ("wsock32.def",)),
    ("wtsapi32.dll", ("wtsapi32.def",)),
)


def _dll_stem(name):
    lower = name.lower()
    for ext in PE_EXTENSIONS:
        if lower.endswith(ext):
            return lower[: -len(ext)]
    return lower


def _dll_allowed(dll_name, filter_stems):
    if not filter_stems:
        return True
    return _dll_stem(dll_name) in filter_stems


def _clean_export_token(line):
    match = MACRO_RE.match(line)
    if match:
        line = match.group(1).strip()
    if not line:
        return None
    tok = line.split()[0]
    if "=" in tok:
        tok = tok.split("=", 1)[0]
    if "@" in tok:
        tok = tok.split("@", 1)[0]
    tok = tok.strip('"')
    if tok and tok.upper() not in SKIP_KEYWORDS and IDENT_RE.match(tok):
        return tok
    return None


def parse_mingw_def_file(def_path, seen=None, in_exports=False):
    """Extract clean Win32 export symbol names from a mingw-w64 `.def`/`.def.in` file."""
    if seen is None:
        seen = set()
    resolved = def_path.resolve()
    if resolved in seen:
        return set()
    seen.add(resolved)

    exports = set()
    for raw in def_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if stripped.startswith("#include"):
            inc_match = INCLUDE_RE.search(stripped)
            if inc_match and inc_match.group(1) not in SKIP_INCLUDES:
                inc_path = def_path.parent / inc_match.group(1)
                if inc_path.exists():
                    exports |= parse_mingw_def_file(inc_path, seen, in_exports=True)
            continue
        line = raw.split(";", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("EXPORTS"):
            in_exports = True
            continue
        if not in_exports or upper.startswith(HEADER_PREFIXES):
            continue
        tok = _clean_export_token(line)
        if tok:
            exports.add(tok)
    return exports


def _add_exports(export_map, dll_name, exports):
    for exp in exports:
        export_map.setdefault(exp, set()).add(dll_name)


def _collect_apiset_exports(def_dir, export_map, filter_stems):
    for path in sorted(def_dir.glob("api-ms-win-core-*.def")):
        if "_windowsapp" in path.name or "_onecore" in path.name:
            continue
        target = (
            "combase.dll"
            if ("core-com-" in path.name or "core-winrt" in path.name)
            else "kernelbase.dll"
        )
        if _dll_allowed(target, filter_stems):
            _add_exports(export_map, target, parse_mingw_def_file(path))
    if _dll_allowed("kernelbase.dll", filter_stems):
        for path in sorted(def_dir.glob("api-ms-win-security-base-*.def")):
            if "_windowsapp" in path.name:
                continue
            _add_exports(export_map, "kernelbase.dll", parse_mingw_def_file(path))


def collect_mingw_exports(def_dir, export_map, filter_stems=None, all_defs=False):
    """Populate `export_map` (`export -> set(dlls)`) from a mingw-w64 def directory."""
    if not all_defs:
        for dll_name, filenames in CORE_MINGW_DLLS:
            if not _dll_allowed(dll_name, filter_stems):
                continue
            for fname in filenames:
                path = def_dir / fname
                if path.exists():
                    _add_exports(export_map, dll_name, parse_mingw_def_file(path))
        _collect_apiset_exports(def_dir, export_map, filter_stems)
        return

    for path in sorted(def_dir.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if name.endswith(".def.in"):
            stem = name[:-7]
        elif name.endswith(".def"):
            stem = name[:-4]
        else:
            continue
        if stem.startswith("api-ms-win-") or stem.endswith(("_windowsapp", "_onecore")):
            continue
        dll_name = f"{stem.lower()}.dll"
        if _dll_allowed(dll_name, filter_stems):
            _add_exports(export_map, dll_name, parse_mingw_def_file(path))
    _collect_apiset_exports(def_dir, export_map, filter_stems)


def _rva_to_offset(rva, sections):
    for vaddr, vsize, raw_size, raw_ptr in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            off = raw_ptr + (rva - vaddr)
            if raw_ptr <= off < raw_ptr + raw_size:
                return off
    return None


def _parse_pe_sections(data, sec_off, num_sections):
    sections = []
    for idx in range(num_sections):
        entry = sec_off + idx * PE_SECTION_HDR_SIZE
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((vaddr, vsize, raw_size, raw_ptr))
    return sections


def _parse_pe_headers(data):
    if len(data) < PE_DOS_MIN_SIZE or data[:2] != PE_DOS_MAGIC:
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if (
        pe_off + 4 + PE_FILE_HDR_SIZE > len(data)
        or data[pe_off : pe_off + 4] != PE_NT_SIGNATURE
    ):
        return None
    coff_off = pe_off + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + PE_FILE_HDR_SIZE
    sec_off = opt_off + opt_size
    if opt_size < 2 or sec_off + num_sections * PE_SECTION_HDR_SIZE > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    dd_rel = {
        PE32_MAGIC: PE32_DATADIR_OFFSET,
        PE32PLUS_MAGIC: PE32PLUS_DATADIR_OFFSET,
    }.get(magic)
    if (
        dd_rel is None
        or opt_off + dd_rel + 8 > sec_off
        or struct.unpack_from("<I", data, opt_off + dd_rel - 4)[0] < 1
    ):
        return None
    export_rva, export_size = struct.unpack_from("<II", data, opt_off + dd_rel)
    if export_rva == 0 or export_size == 0:
        return None
    return export_rva, _parse_pe_sections(data, sec_off, num_sections)


def extract_pe_exports(pe_path):
    """Extract exported symbol names from a PE/PE32+ binary using stdlib only."""
    data = pe_path.read_bytes()
    parsed = _parse_pe_headers(data)
    if not parsed:
        return set()
    export_rva, sections = parsed
    exp_off = _rva_to_offset(export_rva, sections)
    if exp_off is None or exp_off + PE_EXPORT_DIR_SIZE > len(data):
        return set()
    num_names = struct.unpack_from("<I", data, exp_off + 24)[0]
    names_rva = struct.unpack_from("<I", data, exp_off + 32)[0]
    names_off = _rva_to_offset(names_rva, sections)
    if names_off is None or num_names == 0 or names_off + num_names * 4 > len(data):
        return set()

    exports = set()
    for idx in range(num_names):
        name_rva = struct.unpack_from("<I", data, names_off + idx * 4)[0]
        name_off = _rva_to_offset(name_rva, sections)
        if name_off is None or name_off >= len(data):
            continue
        end = data.find(
            b"\x00", name_off, min(len(data), name_off + MAX_EXPORT_NAME_LEN)
        )
        if end <= name_off:
            continue
        try:
            name = data[name_off:end].decode("ascii").strip()
        except UnicodeDecodeError:
            continue
        if name and all(0x20 <= ord(ch) < 0x7F for ch in name):
            exports.add(name)
    return exports


def collect_pe_exports(pe_paths, export_map, filter_stems=None):
    """Populate `export_map` from one or more PE files or directories."""
    for entry in pe_paths:
        candidates = [entry] if entry.is_file() else sorted(entry.iterdir())
        for path in candidates:
            if not path.is_file() or path.suffix.lower() not in PE_EXTENSIONS:
                continue
            dll_name = path.name.lower()
            if not _dll_allowed(dll_name, filter_stems):
                continue
            try:
                exports = extract_pe_exports(path)
            except OSError as exc:
                print(f"warning: skipping {path}: {exc}", file=sys.stderr)
                continue
            if exports:
                _add_exports(export_map, dll_name, exports)


def format_output(export_map, fmt):
    """Render `export_map` as either Rizin SDB text or a `dll!export` wordlist."""
    if fmt == "sdb":
        lines = [
            f"{exp}={','.join(sorted(dlls))}"
            for exp, dlls in sorted(export_map.items())
        ]
    else:
        pairs = sorted((dll, exp) for exp, dlls in export_map.items() for dll in dlls)
        lines = [f"{dll}!{exp}" for dll, exp in pairs]
    return "\n".join(lines) + ("\n" if lines else "")


def _import_rzah():
    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    import api_hash_rzah  # pylint: disable=import-outside-toplevel

    return api_hash_rzah


def _build_rzah_parser():
    parser = argparse.ArgumentParser(
        description="Manage incremental API hash SQLite state and RZAH v1 databases."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser(
        "build", help="Ingest corpus, incrementally hash algorithms, and emit RZAH v1."
    )
    p_build.add_argument(
        "--state", type=Path, required=True, help="SQLite state database path"
    )
    p_build.add_argument("-o", "--output", type=Path, help="Output .rzah binary path")
    p_build.add_argument(
        "--algo-dir",
        type=Path,
        action="append",
        default=[],
        help="Directory of Python algorithm .py modules (repeatable)",
    )
    p_build.add_argument(
        "--mingw-def-dir", type=Path, help="mingw-w64 .def/.def.in directory"
    )
    p_build.add_argument(
        "--all-defs", action="store_true", help="Parse all .def/.def.in files"
    )
    p_build.add_argument(
        "--pe-dir", type=Path, action="append", default=[], help="PE file/directory"
    )
    p_build.add_argument(
        "--dll", action="append", default=[], help="Restrict DLLs (repeatable)"
    )
    p_build.add_argument(
        "--corpus",
        type=Path,
        action="append",
        default=[],
        help="SDB text or wordlist file to ingest (repeatable)",
    )
    p_build.add_argument(
        "--no-selftest", action="store_true", help="Skip TEST_1 algorithm self-checks"
    )
    p_build.add_argument(
        "--strict", action="store_true", help="Fail on any invalid algorithm module"
    )
    p_build.add_argument(
        "--jobs",
        type=int,
        default=os.cpu_count() or 1,
        help="Parallel worker processes (default: CPU count)",
    )

    p_exp = sub.add_parser(
        "export-corpus", help="Export stored symbols as SDB text or wordlist."
    )
    p_exp.add_argument(
        "--state", type=Path, required=True, help="SQLite state database path"
    )
    p_exp.add_argument(
        "--format",
        choices=("sdb", "wordlist"),
        default="sdb",
        help="Output format (default: sdb)",
    )
    p_exp.add_argument("-o", "--output", type=Path, help="Output file path")

    p_stats = sub.add_parser("stats", help="Print state database row counts.")
    p_stats.add_argument(
        "--state", type=Path, required=True, help="SQLite state database path"
    )
    return parser


def _collect_build_inputs(parser, args, rzah):
    filter_stems = {_dll_stem(d) for d in args.dll} if args.dll else None
    export_map = {}
    bare_strings = set()
    if args.mingw_def_dir:
        if not args.mingw_def_dir.is_dir():
            parser.error(f"--mingw-def-dir is not a directory: {args.mingw_def_dir}")
        collect_mingw_exports(
            args.mingw_def_dir, export_map, filter_stems, all_defs=args.all_defs
        )
    for pe_path in args.pe_dir:
        if not pe_path.exists():
            parser.error(f"--pe-dir path does not exist: {pe_path}")
    if args.pe_dir:
        collect_pe_exports(args.pe_dir, export_map, filter_stems)
    for cpath in args.corpus:
        if not cpath.is_file():
            parser.error(f"--corpus file not found: {cpath}")
        rzah.load_corpus_file(cpath, export_map, bare_strings)
    return export_map, bare_strings


def _cmd_rzah_build(parser, args, rzah, con):
    export_map, bare_strings = _collect_build_inputs(parser, args, rzah)
    if export_map or bare_strings:
        rzah.ingest_export_map(con, export_map, bare_strings)
    if args.algo_dir:
        algos = rzah.discover_algorithms(
            args.algo_dir, run_selftest=not args.no_selftest, strict=args.strict
        )
        inserted = rzah.update_hashes(con, algos, jobs=args.jobs)
        print(f"updated {len(algos)} algorithms, {inserted} hashes")
    if args.output:
        info = rzah.export_rzah(con, args.output)
        print(
            f"wrote {args.output} ({info['bytes']} bytes, "
            f"algos={info['algos']}, syms={info['syms']}, "
            f"sym32={info['sym32']}, dll32={info['dll32']}, "
            f"sym64={info['sym64']}, dll64={info['dll64']})"
        )


def _run_rzah_subcommand(argv):
    rzah = _import_rzah()
    parser = _build_rzah_parser()
    args = parser.parse_args(argv)
    con = rzah.open_state_db(args.state)
    try:
        if args.command == "export-corpus":
            export_map, bare = rzah.export_corpus_data(con)
            rendered = format_output(export_map, args.format)
            if args.format == "wordlist" and bare:
                rendered += "\n".join(bare) + "\n"
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered, encoding="utf-8")
            else:
                sys.stdout.write(rendered)
        elif args.command == "stats":
            for key, val in rzah.get_stats(con).items():
                print(f"{key}: {val}")
        else:
            _cmd_rzah_build(parser, args, rzah, con)
        return 0
    finally:
        con.close()


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in RZAH_SUBCOMMANDS:
        return _run_rzah_subcommand(raw_argv)

    parser = argparse.ArgumentParser(
        description="Generate Win32 API export SDB or wordlist databases for Rizin `aah`."
    )
    parser.add_argument(
        "--mingw-def-dir",
        type=Path,
        help="Path to mingw-w64-crt/lib-common directory containing .def/.def.in files",
    )
    parser.add_argument(
        "--all-defs",
        action="store_true",
        help="Parse all .def/.def.in files in --mingw-def-dir instead of the curated core Win32 set",
    )
    parser.add_argument(
        "--pe-dir",
        type=Path,
        action="append",
        default=[],
        help="PE binary or directory of Windows DLLs to extract exports from (repeatable)",
    )
    parser.add_argument(
        "--dll",
        action="append",
        default=[],
        help="Restrict output to specific DLL names (with or without extension, repeatable)",
    )
    parser.add_argument(
        "--format",
        choices=("sdb", "wordlist"),
        default="sdb",
        help="Output format: 'sdb' (ExportName=dll1,dll2) or 'wordlist' (dll!ExportName)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output file path (writes to stdout if omitted)",
    )
    args = parser.parse_args(raw_argv)

    if not args.mingw_def_dir and not args.pe_dir:
        parser.error("at least one of --mingw-def-dir or --pe-dir is required")

    filter_stems = {_dll_stem(d) for d in args.dll} if args.dll else None
    export_map = {}

    if args.mingw_def_dir:
        if not args.mingw_def_dir.is_dir():
            parser.error(f"--mingw-def-dir is not a directory: {args.mingw_def_dir}")
        collect_mingw_exports(
            args.mingw_def_dir, export_map, filter_stems, all_defs=args.all_defs
        )

    for pe_path in args.pe_dir:
        if not pe_path.exists():
            parser.error(f"--pe-dir path does not exist: {pe_path}")
    if args.pe_dir:
        collect_pe_exports(args.pe_dir, export_map, filter_stems)

    rendered = format_output(export_map, args.format)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
