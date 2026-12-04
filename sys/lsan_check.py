#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
# SPDX-License-Identifier: LGPL-3.0-only

import os
import re
import sys
from pathlib import Path, PurePosixPath


def get_changed_lines(diff: str) -> dict[str, list[range]]:
    """
    Return dict:  repo_relative_path -> [range(start_line, end_line), …]
    representing *added/modified* line ranges in the current branch.
    """
    changed: dict[str, list[range]] = {}

    path = None
    for line in diff.splitlines():
        # New file header
        if line.startswith("+++ b/"):
            path = PurePosixPath(line[6:].strip()).as_posix()
            changed.setdefault(path, [])
            continue
        if line.startswith("+++ "):
            path = None
            continue
        # Changed lines
        m = re.match(r"@@ -\d+(,\d+)? \+(?P<line_b>\d+)(,(?P<n_b>\d+))? @@", line)
        if m and path:
            start = int(m.group("line_b"))
            count = int(m.group("n_b")) if m.group("n_b") else 1
            if count != 0:
                changed[path].append(range(start, start + count))
    return changed


def _normalize_frame_path(raw: str) -> str:
    norm = os.path.normpath(raw.strip()).replace("\\", "/")
    while norm.startswith("../"):
        norm = norm[3:]
    if norm.startswith("./"):
        norm = norm[2:]
    return norm


def parse_asan_leaks(
    asan_output: str, changed: dict[str, list[range]]
) -> tuple[int, list[tuple[str, int, str]]]:
    leaks: list[tuple[str, int, str]] = []
    leak_traces = re.split(r"\n\n", asan_output)
    # Remove empty lines
    leak_traces = [t for t in leak_traces if t]
    total_leaks = len([x for x in leak_traces if " leak " in x])

    by_basename: dict[str, list[tuple[str, list[range]]]] = {}
    for rel_path, ranges in changed.items():
        if ranges:
            by_basename.setdefault(PurePosixPath(rel_path).name, []).append(
                (rel_path, ranges)
            )

    # Split into individual leak lines and search.
    leak_re = re.compile(
        r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+\w+\s+([^\n(]+):(\d+)", re.MULTILINE
    )
    for trace in leak_traces:
        matched = False
        for match in leak_re.finditer(trace):
            frame_path = _normalize_frame_path(match.group(1))
            candidates = by_basename.get(PurePosixPath(frame_path).name)
            if not candidates:
                continue
            line = int(match.group(2))
            for rel_path, ranges in candidates:
                if (
                    frame_path == rel_path or frame_path.endswith("/" + rel_path)
                ) and any(line in start_end for start_end in ranges):
                    leaks.append((rel_path, line, trace))
                    matched = True
                    break
            if matched:
                break
    return (total_leaks, leaks)


def main() -> None:
    if len(sys.argv) < 3:
        print("Supply ASAN output via stdin or file argument")
        print(f"{sys.argv[0]} <some.diff> <log_dir>")
        sys.exit(2)

    log_dir = Path(sys.argv[2])
    if not log_dir.is_dir():
        print(f"'{sys.argv[2]}' should be a directory")
        sys.exit(1)

    diff_file = sys.argv[1]
    with open(diff_file, "r", encoding="utf8") as f:
        diff = f.read()

    changed = get_changed_lines(diff)
    if not changed:
        print("No changed files")
        sys.exit(1)
    print(changed)

    asan_text = ""
    for p in log_dir.rglob("*"):
        if p.is_dir():
            print(f"Skip dir: {p}")
            continue
        asan_text += p.read_text(encoding="utf8")
    total_leaks, leaks = parse_asan_leaks(asan_text.strip(), changed)

    print("\nLEAK REPORT\n")
    print(f"Total leaks: {total_leaks}")
    print(f"New leaks: {len(leaks)}\n")

    print("Note: The leaks can be false positives but are rarely.\n")

    indent = "  "
    if leaks:
        print("Memory leaks detected in changed lines:")
        for f, l, trace in leaks:
            print("-" * 32)
            print(f"\n{indent}{f}:{l}\n")
            print(f"{indent}{trace.replace('\n', '\n' + indent)}\n")
        sys.exit(1)

    print("No new leaks in changed lines")
    sys.exit(0)


if __name__ == "__main__":
    main()
