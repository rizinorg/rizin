#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
# SPDX-License-Identifier: LGPL-3.0-only

import re
import sys
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath


def _normalize_parts(raw: str) -> tuple[tuple[str, ...], bool]:
    """Split a POSIX or Windows path into normalized non-root path components."""
    cleaned = raw.strip()
    if not cleaned:
        return (), False

    # Avoid treating POSIX leading "//path" as a Windows UNC share.
    if cleaned.startswith("/"):
        p: PurePath = PurePosixPath(cleaned)
        is_windows = False
    else:
        p = PureWindowsPath(cleaned)
        is_windows = bool(p.drive) or "\\" in cleaned

    raw_parts = p.parts[1:] if (p.anchor or p.drive) else p.parts
    parts: list[str] = []
    for part in raw_parts:
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return tuple(parts), is_windows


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
            path_parts, _ = _normalize_parts(line.removeprefix("+++ b/"))
            if path_parts:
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


ChangedEntry = tuple[tuple[str, ...], tuple[str, ...], list[range]]


def _match_changed_file(
    raw_path: str, line: int, by_basename: dict[str, list[ChangedEntry]]
) -> str | None:
    frame_parts, is_windows = _normalize_parts(raw_path)
    if not frame_parts:
        return None
    candidates = by_basename.get(frame_parts[-1].casefold())
    if not candidates:
        return None
    case_insensitive = is_windows or sys.platform == "win32"
    if case_insensitive:
        frame_key = tuple(p.casefold() for p in frame_parts)
    else:
        frame_key = frame_parts
    for rel_parts, rel_folded, ranges in candidates:
        offset = len(frame_parts) - len(rel_parts)
        if offset < 0:
            continue
        expected = rel_folded if case_insensitive else rel_parts
        if frame_key[offset:] == expected and any(
            line in start_end for start_end in ranges
        ):
            return _format_rel_path(rel_parts)
    return None


def parse_asan_leaks(
    asan_output: str, changed: dict[tuple[str, ...], list[range]]
) -> tuple[int, list[tuple[str, int, str]]]:
    leaks: list[tuple[str, int, str]] = []
    leak_traces = [t for t in re.split(r"\r?\n\r?\n", asan_output) if t]
    total_leaks = len([x for x in leak_traces if " leak " in x])

    by_basename: dict[str, list[ChangedEntry]] = {}
    for rel_parts, ranges in changed.items():
        if ranges and rel_parts:
            rel_folded = tuple(p.casefold() for p in rel_parts)
            entry = (rel_parts, rel_folded, ranges)
            by_basename.setdefault(rel_folded[-1], []).append(entry)

    # Split into individual leak lines and search.
    leak_re = re.compile(
        r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+\S+\s+([^\n(]+?):(\d+)(?::\d+)?(?:\s|$)",
        re.MULTILINE,
    )
    for trace in leak_traces:
        for match in leak_re.finditer(trace):
            line = int(match.group(2))
            rel_path = _match_changed_file(match.group(1), line, by_basename)
            if rel_path:
                leaks.append((rel_path, line, trace))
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

    asan_chunks: list[str] = []
    for p in log_dir.rglob("*"):
        if p.is_dir():
            print(f"Skip dir: {p}")
            continue
        asan_chunks.append(p.read_text(encoding="utf8").strip())
    total_leaks, leaks = parse_asan_leaks("\n\n".join(asan_chunks), changed)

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
