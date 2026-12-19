#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
# SPDX-License-Identifier: LGPL-3.0-only
#
# Link or unlink pre-fetched subprojects/* and test/bins from the main rizin clone
# into an isolated git worktree so offline/sandboxed meson setup and rz-test work
# without polluting git commits.
#
# Usage:
#   rizin_worktree_deps.sh link <worktree_path> [main_repo_path]
#   rizin_worktree_deps.sh unlink <worktree_path>

set -euo pipefail

ACTION="${1:-}"
WT="${2:-}"
MAIN="${3:-}"

if [[ -z "$ACTION" || -z "$WT" ]]; then
  echo "Usage: $0 {link|unlink} <worktree_path> [main_repo_path]" >&2
  exit 2
fi

if [[ ! -d "$WT/subprojects" || ! -d "$WT/test" ]]; then
  echo "Error: '$WT' does not look like a rizin worktree." >&2
  exit 1
fi

case "$ACTION" in
  link)
    if [[ -z "$MAIN" ]]; then
      MAIN="$(git -C "$WT" worktree list --porcelain 2>/dev/null | awk '/^worktree / && !found {print substr($0, 10); found=1}' || true)"
    fi
    if [[ -z "$MAIN" || ! -d "$MAIN" ]]; then
      echo "Error: could not determine main repository path for '$WT'; pass [main_repo_path] explicitly." >&2
      exit 1
    fi
    linked=0
    for src in "$MAIN"/subprojects/*; do
      name="$(basename "$src")"
      # Only link untracked/downloaded directories (never overwrite tracked subprojects or .wrap files)
      if [[ -d "$src" ]]; then
        if [[ -L "$WT/subprojects/$name" && ! -e "$WT/subprojects/$name" ]]; then
          rm -f "$WT/subprojects/$name"
        fi
        if [[ ! -e "$WT/subprojects/$name" && ! -L "$WT/subprojects/$name" ]]; then
          ln -s "$src" "$WT/subprojects/$name"
          linked=$((linked + 1))
        fi
      fi
    done
    if [[ -d "$MAIN/test/bins" ]]; then
      if [[ -L "$WT/test/bins" && ! -e "$WT/test/bins" ]]; then
        rm -f "$WT/test/bins"
      fi
      if [[ ! -e "$WT/test/bins" && ! -L "$WT/test/bins" ]]; then
        ln -s "$MAIN/test/bins" "$WT/test/bins"
        echo "Linked test/bins -> $MAIN/test/bins"
      fi
    fi
    echo "Linked $linked pre-fetched subproject directories into $WT/subprojects/"
    ;;
  unlink)
    removed=0
    while IFS= read -r -d '' link; do
      rm -f "$link"
      removed=$((removed + 1))
    done < <(find "$WT/subprojects" -maxdepth 1 -type l -print0)
    rm -f "$WT/subprojects/.wraplock"
    if [[ -L "$WT/test/bins" ]]; then
      rm -f "$WT/test/bins"
      echo "Removed symlink $WT/test/bins"
    fi
    echo "Removed $removed subproject symlinks from $WT/subprojects/"
    ;;
  *)
    echo "Error: unknown action '$ACTION' (expected 'link' or 'unlink')" >&2
    exit 2
    ;;
esac
