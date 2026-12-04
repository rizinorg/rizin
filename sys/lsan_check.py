#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
# SPDX-License-Identifier: LGPL-3.0-only

import os
import re
import sys
from pathlib import Path


def _split_normalized_parts(raw: str) -> tuple[str, ...]:
    """Normalize a path from git diff or ASan/LSan output across POSIX and Windows."""
    cleaned = raw.strip().replace("\\", os.sep).replace("/", os.sep)
    norm = os.path.normpath(cleaned)
    parts = [p for p in Path(norm).parts if p not in (".", "..", os.sep, "/", "\\")]
    # Drop Windows drive/anchor roots (e.g. "C:\\" or "C:") when matching repo-relative paths.
    if parts and parts[0].endswith((":", f":{os.sep}", ":/", ":\\")):
        parts = parts[1:]
    return tuple(parts)


def _format_rel_path(parts: tuple[str, ...]) -> str:
    return str(Path(*parts)) if parts else ""


def get_changed_lines(diff: str) -> dict[tuple[str, ...], list[range]]:
    """
    Return dict: repo_relative_path_parts -> [range(start_line, end_line), …]
    representing *added/modified* line ranges in the current branch.
    """
    changed: dict[tuple[str, ...], list[range]] = {}

    path_parts: tuple[str, ...] | None = None
    for line in diff.splitlines():
        # New file header
        if line.startswith("+++ b/"):
            path_parts = _split_normalized_parts(line[6:])
            changed.setdefault(path_parts, [])
            continue
        if line.startswith("+++ "):
            path_parts = None
            continue
        # Changed lines
        m = re.match(r"@@ -\d+(,\d+)? \+(?P<line_b>\d+)(,(?P<n_b>\d+))? @@", line)
        if m and path_parts:
            start = int(m.group("line_b"))
            count = int(m.group("n_b")) if m.group("n_b") else 1
            if count != 0:
                changed[path_parts].append(range(start, start + count))
    return changed


def parse_asan_leaks(
    asan_output: str, changed: dict[tuple[str, ...], list[range]]
) -> tuple[int, list[tuple[str, int, str]]]:
    leaks: list[tuple[str, int, str]] = []
    leak_traces = re.split(r"\n\n", asan_output)
    # Remove empty lines
    leak_traces = [t for t in leak_traces if t]
    total_leaks = len([x for x in leak_traces if " leak " in x])

    by_basename: dict[str, list[tuple[tuple[str, ...], list[range]]]] = {}
    for rel_parts, ranges in changed.items():
        if ranges and rel_parts:
            by_basename.setdefault(rel_parts[-1], []).append((rel_parts, ranges))

    # Split into individual leak lines and search.
    leak_re = re.compile(
        r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+\w+\s+([^\n(]+):(\d+)", re.MULTILINE
    )
    for trace in leak_traces:
        matched = False
        for match in leak_re.finditer(trace):
            frame_parts = _split_normalized_parts(match.group(1))
            if not frame_parts:
                continue
            candidates = by_basename.get(frame_parts[-1])
            if not candidates:
                continue
            line = int(match.group(2))
            for rel_parts, ranges in candidates:
                if (
                    len(frame_parts) >= len(rel_parts)
                    and frame_parts[-len(rel_parts) :] == rel_parts
                    and any(line in start_end for start_end in ranges)
                ):
                    leaks.append((_format_rel_path(rel_parts), line, trace))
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
    print({_format_rel_path(k): v for k, v in changed.items()})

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
