#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only

"""Link or unlink pre-fetched subprojects/* and test/bins into a git worktree.

Allows offline or sandboxed meson setup and rz-test inside isolated worktrees
without re-downloading subprojects or polluting git commits.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys


def detect_main_repo(worktree: Path) -> Path | None:
    """Resolve the main repository path from `git worktree list --porcelain`."""
    res = subprocess.run(
        ["git", "-C", str(worktree), "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        if line.startswith("worktree "):
            return Path(line[len("worktree ") :].strip())
    return None


def _ensure_dir_symlink(src: Path, dst: Path) -> bool:
    """Create a directory symlink `dst -> src`, replacing broken symlinks."""
    if dst.is_symlink() and not dst.exists():
        dst.unlink()
    if dst.exists() or dst.is_symlink():
        return False
    dst.symlink_to(src, target_is_directory=True)
    return True


def link_deps(worktree: Path, main_repo: Path | None) -> int:
    """Symlink pre-fetched subproject directories and test/bins into `worktree`."""
    resolved_main = main_repo or detect_main_repo(worktree)
    if resolved_main is None or not resolved_main.is_dir():
        print(
            f"Error: could not determine main repository path for '{worktree}'; "
            "pass [main_repo_path] explicitly.",
            file=sys.stderr,
        )
        return 1

    main_subprojects = resolved_main / "subprojects"
    wt_subprojects = worktree / "subprojects"
    linked = 0
    if main_subprojects.is_dir():
        for src in sorted(main_subprojects.iterdir()):
            if not src.is_dir():
                continue
            dst = wt_subprojects / src.name
            if _ensure_dir_symlink(src, dst):
                linked += 1

    main_bins = resolved_main / "test" / "bins"
    wt_bins = worktree / "test" / "bins"
    if main_bins.is_dir() and _ensure_dir_symlink(main_bins, wt_bins):
        print(f"Linked test/bins -> {main_bins}")

    print(f"Linked {linked} pre-fetched subproject directories into {wt_subprojects}")
    return 0


def unlink_deps(worktree: Path) -> int:
    """Remove subproject and test/bins symlinks from `worktree`."""
    wt_subprojects = worktree / "subprojects"
    removed = 0
    for entry in sorted(wt_subprojects.iterdir()):
        if entry.is_symlink():
            entry.unlink()
            removed += 1

    wraplock = wt_subprojects / ".wraplock"
    if wraplock.exists() or wraplock.is_symlink():
        wraplock.unlink()

    wt_bins = worktree / "test" / "bins"
    if wt_bins.is_symlink():
        wt_bins.unlink()
        print(f"Removed symlink {wt_bins}")

    print(f"Removed {removed} subproject symlinks from {wt_subprojects}")
    return 0


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description=(
            "Link or unlink pre-fetched subprojects/* and test/bins from the "
            "main rizin clone into an isolated git worktree."
        )
    )
    parser.add_argument("action", choices=("link", "unlink"), help="Operation to run")
    parser.add_argument("worktree", type=Path, help="Path to target git worktree")
    parser.add_argument(
        "main_repo",
        type=Path,
        nargs="?",
        default=None,
        help="Main repository path (auto-detected via git if omitted)",
    )
    args = parser.parse_args()

    worktree = args.worktree.resolve()
    if not (worktree / "subprojects").is_dir() or not (worktree / "test").is_dir():
        print(
            f"Error: '{worktree}' does not look like a rizin worktree.",
            file=sys.stderr,
        )
        return 1

    try:
        if args.action == "link":
            main_repo = args.main_repo.resolve() if args.main_repo else None
            return link_deps(worktree, main_repo)
        return unlink_deps(worktree)
    except OSError as exc:
        print(f"Error: filesystem operation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
