#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Pre-PR Codecov-equivalent branch-strict gcov checker for rizinorg/rizin.

Two modes:
  1. Local gcov -b verification (default):
     Measures strict Codecov-style patch coverage (HIT vs MISS vs PARTIAL) on all
     non-ignored C files modified in <base>..HEAD using .gcda/.gcno files in --build.
     Separates actionable misses/partials from structural checks_level=3 aborts
     (rz_return_*_if_fail, rz_warn_if_*) and rz_pvector_foreach macro internals.

  2. Live GitHub PR Codecov API audit (--pr <N>):
     Downloads Codecov's PR comparison JSON and splits patch coverage between
     the PR's tip commit and any stacked base commits.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import fnmatch
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple


@dataclass
class GcovData:
    line_status: Dict[int, str] = field(default_factory=dict)
    branches: Dict[int, List[bool]] = field(default_factory=dict)
    line_text: Dict[int, str] = field(default_factory=dict)

    def merge(self, other: "GcovData") -> None:
        for lno, status in other.line_status.items():
            prev = self.line_status.get(lno)
            if (
                prev is None
                or (prev == "MISS" and status == "HIT")
                or (prev == "N/A" and status != "N/A")
            ):
                self.line_status[lno] = status
            self.line_text.setdefault(lno, other.line_text.get(lno, ""))
        for lno, blist in other.branches.items():
            if lno not in self.branches or len(self.branches[lno]) != len(blist):
                self.branches[lno] = list(blist)
            else:
                self.branches[lno] = [a or b for a, b in zip(self.branches[lno], blist)]


@dataclass
class CoverageCounts:
    hits: int = 0
    misses: int = 0
    partials: int = 0
    structural: int = 0

    @property
    def total(self) -> int:
        return self.hits + self.misses + self.partials

    @property
    def strict_pct(self) -> float:
        return 100.0 * self.hits / self.total if self.total else 0.0

    @property
    def line_pct(self) -> float:
        return 100.0 * (self.hits + self.partials) / self.total if self.total else 0.0

    def add(self, other: "CoverageCounts") -> None:
        self.hits += other.hits
        self.misses += other.misses
        self.partials += other.partials
        self.structural += other.structural


FALLBACK_IGNORE_PATTERNS: Tuple[str, ...] = (
    "binrz/rz-test",
    ".github",
    "doc",
    "examples",
    "man",
    "mk",
    "subprojects",
    "sys",
    "test",
)

STRUCTURAL_PATTERNS = (
    re.compile(r"\brz_return(?:_val)?_if_fail\s*\("),
    re.compile(r"\brz_warn_if_(?:reached|fail)\s*\("),
    re.compile(r"\brz_pvector_foreach(?:_prev)?\s*\("),
)


def _strip_leading_dot_slash(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    return path


def _parse_yaml_scalar(raw: str) -> str:
    val = raw.strip()
    if val and val[0] in ("'", '"'):
        quote = val[0]
        end = val.find(quote, 1)
        if end != -1:
            return val[1:end].strip()
    if "#" in val:
        val = val.split("#", 1)[0].strip()
    return val


def load_codecov_ignore_patterns(repo: Path) -> Tuple[str, ...]:
    """Read top-level `ignore:` entries from `<repo>/codecov.yml` dynamically."""
    cfg_path = repo / "codecov.yml"
    if not cfg_path.is_file():
        return FALLBACK_IGNORE_PATTERNS

    patterns: List[str] = []
    in_ignore = False
    try:
        lines = cfg_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return FALLBACK_IGNORE_PATTERNS

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if re.match(r"^ignore\s*:", line):
                in_ignore = True
                continue
            in_ignore = False
            continue
        if in_ignore and stripped.startswith("-"):
            entry = _strip_leading_dot_slash(_parse_yaml_scalar(stripped[1:])).rstrip(
                "/"
            )
            if entry:
                patterns.append(entry)

    return tuple(patterns) if patterns else FALLBACK_IGNORE_PATTERNS


def is_ignored_path(relpath: str, ignore_patterns: Sequence[str]) -> bool:
    norm = _strip_leading_dot_slash(relpath)
    for pat in ignore_patterns:
        if any(ch in pat for ch in "*?["):
            if fnmatch.fnmatch(norm, pat):
                return True
        elif norm == pat or norm.startswith(pat + "/"):
            return True
    return False


def get_added_lines(
    repo: Path, diff_range: str, ignore_patterns: Sequence[str]
) -> Dict[str, Set[int]]:
    diff = subprocess.check_output(
        ["git", "-C", str(repo), "diff", "--unified=0", diff_range],
        text=True,
    )
    added: Dict[str, Set[int]] = {}
    cur_file: Optional[str] = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:]
            if rel.endswith((".c", ".h", ".inc")) and not is_ignored_path(
                rel, ignore_patterns
            ):
                cur_file = rel
                added.setdefault(cur_file, set())
            else:
                cur_file = None
        elif line.startswith("@@ ") and cur_file is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if not m:
                continue
            start = int(m.group(1))
            cnt = int(m.group(2)) if m.group(2) is not None else 1
            for n in range(start, start + cnt):
                added[cur_file].add(n)
    return {k: v for k, v in added.items() if v}


def find_gcda_files(build_dir: Path, relpath: str) -> List[Path]:
    """Locate matching .gcda file(s) inside Meson's build tree for a source file."""
    p = Path(relpath)
    base = p.name  # e.g. cbin.c or cmd_info.c
    parts = p.parts

    # Candidate filenames produced by Meson inside <module>/<target>.p/
    # e.g. librz/core/cmd/cmd_info.c -> cmd_cmd_info.c.gcda
    # e.g. librz/core/cmd_descs/cmd_descs.c -> meson-generated_.._cmd_descs_cmd_descs.c.gcda
    candidates: List[Path] = []
    search_root = build_dir
    if len(parts) >= 2 and parts[0] in ("librz", "binrz"):
        sub = build_dir / parts[0] / parts[1]
        if sub.is_dir():
            search_root = sub

    suffixes = {base + ".gcda"}
    if len(parts) >= 3 and parts[0] in ("librz", "binrz"):
        mangled = "_".join(parts[2:]) + ".gcda"
        suffixes.add(mangled)
        suffixes.add("meson-generated_.._" + mangled)

    for gcda in search_root.rglob("*.gcda"):
        name = gcda.name
        if name in suffixes or name.endswith("_" + base + ".gcda"):
            # Disambiguate files sharing basename across subdirectories
            if len(parts) >= 4:
                parent_hint = parts[-2]
                if parent_hint not in name and str(p.parent) not in str(gcda):
                    continue
            candidates.append(gcda)
    return sorted(set(candidates))


def _find_includer_c_files(repo: Path, relpath: str) -> Set[str]:
    p = Path(relpath)
    search_dir = repo / p.parent
    if len(p.parts) >= 2 and p.parts[0] in ("librz", "binrz"):
        mod_dir = repo / p.parts[0] / p.parts[1]
        if mod_dir.is_dir():
            search_dir = mod_dir
    if not search_dir.is_dir():
        return set()

    pending = [p.name]
    seen: Set[str] = {p.name}
    includers: Set[str] = set()
    while pending:
        target = pending.pop()
        inc_re = re.compile(
            r'^\s*#\s*include\s+[<"](?:[^>"]*/)?' + re.escape(target) + r'[>"]',
            re.MULTILINE,
        )
        for src in search_dir.rglob("*"):
            if src.suffix not in (".c", ".inc", ".h") or not src.is_file():
                continue
            try:
                text = src.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if target not in text or not inc_re.search(text):
                continue
            if src.suffix == ".c":
                includers.add(src.relative_to(repo).as_posix())
            elif src.name not in seen:
                seen.add(src.name)
                pending.append(src.name)
    return includers


def find_includer_gcda_files(repo: Path, build_dir: Path, relpath: str) -> List[Path]:
    """Locate .gcda files for .c translation units that #include an .inc file."""
    gcdas: List[Path] = []
    for inc_rel in sorted(_find_includer_c_files(repo, relpath)):
        gcdas.extend(find_gcda_files(build_dir, inc_rel))
    return sorted(set(gcdas))


def parse_gcov_file(gcov_path: Path) -> GcovData:
    data = GcovData()
    cur_lno: Optional[int] = None

    with gcov_path.open(errors="replace") as f:
        for raw in f:
            m = re.match(r"^\s*([^:]+):\s*(\d+):(.*)$", raw)
            if m:
                cnt, lno, txt = m.group(1).strip(), int(m.group(2)), m.group(3)
                cur_lno = lno
                data.line_text[lno] = txt
                if cnt == "-":
                    data.line_status[lno] = "N/A"
                elif cnt.startswith("#") or cnt.startswith("="):
                    data.line_status[lno] = "MISS"
                else:
                    data.line_status[lno] = "HIT"
            elif raw.startswith("branch") and cur_lno is not None:
                taken_zero = ("taken 0" in raw) or ("never executed" in raw)
                data.branches.setdefault(cur_lno, []).append(not taken_zero)
    return data


def _cleanup_stray_gcov(build_dir: Path, pre_existing: Set[Path]) -> None:
    for stray in build_dir.glob("*.gcov"):
        if stray not in pre_existing:
            stray.unlink(missing_ok=True)


def run_gcov_for_file(build_dir: Path, relpath: str, gcdas: List[Path]) -> GcovData:
    merged = GcovData()
    target_gcov = Path(relpath).name + ".gcov"

    for gcda in gcdas:
        with tempfile.TemporaryDirectory() as tmp:
            # Meson-generated files resolve relative to build_dir; run from build_dir
            # and output via -o <gcda_dir> while cleaning stray .gcov files afterward.
            is_generated = "meson-generated" in gcda.name
            run_cwd = str(build_dir) if is_generated else tmp
            pre_existing = set(build_dir.glob("*.gcov")) if is_generated else set()
            try:
                res = subprocess.run(
                    ["gcov", "-b", "-o", str(gcda.parent), str(gcda)],
                    cwd=run_cwd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if res.returncode != 0:
                    continue
                gcov_path = Path(run_cwd) / target_gcov
                if not gcov_path.is_file():
                    continue
                parsed = parse_gcov_file(gcov_path)
                merged.merge(parsed)
            finally:
                if is_generated:
                    _cleanup_stray_gcov(build_dir, pre_existing)

    return merged


def is_structural_line(code: str) -> bool:
    return any(pat.search(code) for pat in STRUCTURAL_PATTERNS)


def _evaluate_file_coverage(
    build_dir: Path, relpath: str, lines: Set[int], gcdas: List[Path]
) -> CoverageCounts:
    gcov = run_gcov_for_file(build_dir, relpath, gcdas)
    counts = CoverageCounts()
    details: List[str] = []

    for lno in sorted(lines):
        status = gcov.line_status.get(lno, "N/A")
        if status == "N/A":
            continue
        blist = gcov.branches.get(lno, [])
        if status == "HIT" and blist and not all(blist):
            status = "PARTIAL"
        if status == "HIT":
            counts.hits += 1
            continue
        if status == "MISS":
            counts.misses += 1
        else:
            counts.partials += 1
        code = gcov.line_text.get(lno, "").rstrip()
        if is_structural_line(code):
            counts.structural += 1
            tag = "STRUCT "
        else:
            tag = "ACTION "
        br_str = f" (br={sum(blist)}/{len(blist)})" if blist else ""
        details.append(f"  L{lno:5d} [{status:7s}][{tag}]{br_str} {code}")

    if counts.total > 0:
        print(f"\n=== {relpath} ===")
        for detail in details:
            print(detail)
        print(
            f"  STRICT (Codecov): {counts.strict_pct:6.2f}% "
            f"({counts.hits}/{counts.total}, M={counts.misses}, "
            f"P={counts.partials}, structural={counts.structural}) "
            f"| LINE: {counts.line_pct:6.2f}%"
        )
    return counts


def run_local_mode(
    repo: Path, build_dir: Path, base: str, head: str, min_pct: float
) -> int:
    diff_range = f"{base}..{head}"
    ignore_patterns = load_codecov_ignore_patterns(repo)
    added = get_added_lines(repo, diff_range, ignore_patterns)
    if not added:
        print(f"No non-ignored C/H/INC source changes found in {diff_range}.")
        return 0

    totals = CoverageCounts()
    missing_gcda: List[str] = []

    for relpath in sorted(added):
        if relpath.endswith(".h"):
            continue
        if relpath.endswith(".inc"):
            gcdas = find_includer_gcda_files(repo, build_dir, relpath)
            if not gcdas:
                continue
        else:
            gcdas = find_gcda_files(build_dir, relpath)
            if not gcdas:
                missing_gcda.append(relpath)
                continue
        totals.add(_evaluate_file_coverage(build_dir, relpath, added[relpath], gcdas))

    if missing_gcda:
        print(
            "\nWARNING: No .gcda found (tests for these files did not execute or file is not compiled):"
        )
        for path_str in missing_gcda:
            print(f"  - {path_str}")

    if totals.total == 0:
        print("\nNo executable coverage lines found.")
        return 1 if missing_gcda else 0

    actionable = (totals.misses + totals.partials) - totals.structural
    print(
        f"\nTOTAL ({diff_range}) STRICT: {totals.strict_pct:.2f}% "
        f"({totals.hits}/{totals.total}, M={totals.misses}, P={totals.partials}, "
        f"actionable={actionable}, structural={totals.structural}) | LINE: {totals.line_pct:.2f}%"
    )
    if min_pct > 0 and totals.strict_pct < min_pct:
        print(
            f"FAIL: strict patch coverage {totals.strict_pct:.2f}% < threshold {min_pct:.2f}%"
        )
        return 2
    return 0


def run_pr_mode(pr_number: int, repo: Optional[Path]) -> int:
    url = f"https://api.codecov.io/api/v2/github/rizinorg/repos/rizin/compare/?pullid={pr_number}"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print(
            f"Error: Codecov API returned HTTP {exc.code} for PR #{pr_number}: {exc.reason}",
            file=sys.stderr,
        )
        return 1
    except urllib.error.URLError as exc:
        print(
            f"Error: failed to reach Codecov API for PR #{pr_number}: {exc.reason}",
            file=sys.stderr,
        )
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"Error: failed to read Codecov API response for PR #{pr_number}: {exc}",
            file=sys.stderr,
        )
        return 1

    tip_files: Optional[Set[str]] = None
    if repo is not None:
        try:
            out = subprocess.check_output(
                ["git", "-C", str(repo), "diff", "--name-only", "HEAD^1..HEAD"],
                text=True,
            )
            tip_files = set(out.splitlines())
        except subprocess.CalledProcessError:
            tip_files = None

    def print_bucket(label: str, predicate) -> None:
        th = tm = tp = 0
        print(f"\n=== {label} ===")
        for fi in data.get("files", []):
            name = fi["name"]["head"]
            if not predicate(name):
                continue
            added = [
                l
                for l in fi.get("lines", [])
                if l.get("added") and l.get("coverage", {}).get("head") is not None
            ]
            if not added:
                continue
            h = sum(1 for l in added if l["coverage"]["head"] == 0)
            m = sum(1 for l in added if l["coverage"]["head"] == 1)
            p = sum(1 for l in added if l["coverage"]["head"] == 2)
            th += h
            tm += m
            tp += p
            tot = h + m + p
            if not tot:
                continue
            print(
                f"  {name:38s} {100.0 * h / tot:6.2f}%  (H={h:3d}, M={m:2d}, P={p:2d}, T={tot:3d})"
            )
        tot = th + tm + tp
        if tot:
            print(
                f"  TOTAL: {100.0 * th / tot:6.2f}%  (H={th}, M={tm}, P={tp}, T={tot})"
            )

    if tip_files is not None:
        print_bucket(
            f"PR #{pr_number} tip commit files (HEAD^1..HEAD)", lambda n: n in tip_files
        )
        print_bucket(
            f"PR #{pr_number} stacked/base commit files", lambda n: n not in tip_files
        )
    print_bucket(f"PR #{pr_number} combined Codecov diff", lambda _: True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Rizin pre-PR gcov/Codecov patch coverage checker."
    )
    ap.add_argument(
        "--repo", type=Path, default=Path.cwd(), help="Rizin repo or worktree path"
    )
    ap.add_argument(
        "--build", type=Path, help="Meson coverage build dir (with -Db_coverage=true)"
    )
    ap.add_argument(
        "--base", default="HEAD^1", help="Base git ref for diff (default: HEAD^1)"
    )
    ap.add_argument(
        "--head", default="HEAD", help="Head git ref for diff (default: HEAD)"
    )
    ap.add_argument(
        "--min",
        type=float,
        default=0.0,
        help="Fail if strict patch %% is below this value",
    )
    ap.add_argument(
        "--pr", type=int, help="Inspect live Codecov API report for PR #<N>"
    )
    args = ap.parse_args()

    if args.pr is not None:
        return run_pr_mode(args.pr, args.repo if args.repo.is_dir() else None)
    if not args.build:
        ap.error("--build is required unless --pr is specified")
    return run_local_mode(
        args.repo.resolve(), args.build.resolve(), args.base, args.head, args.min
    )


if __name__ == "__main__":
    sys.exit(main())
