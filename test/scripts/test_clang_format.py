# SPDX-FileCopyrightText: 2026 Vishvjeet Jakhar
# SPDX-License-Identifier: LGPL-3.0-only

import subprocess
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

from git import Actor, Repo

SCRIPT = Path(__file__).resolve().parents[2] / "sys" / "clang-format.py"


class ClangFormatDiffTests(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        self.root = Path(resources.enter_context(TemporaryDirectory()))
        self.repo = resources.enter_context(Repo.init(self.root))
        self.sources = self.root / "librz"
        self.sources.mkdir()
        (self.root / ".clang-format").write_text(
            "BasedOnStyle: LLVM\n", encoding="utf-8"
        )
        for name in ("edited", "removed", "original", "untouched"):
            (self.sources / f"{name}.c").write_text(
                f"int    {name};\n", encoding="utf-8"
            )
        self.repo.git.add(".")
        actor = Actor("Test", "test@example.invalid")
        self.repo.index.commit("Base", author=actor, committer=actor)

    def format_diff(self):
        subprocess.run(
            [sys.executable, str(SCRIPT), "--diff", "HEAD"], cwd=self.root, check=True
        )

    def test_unstaged_edit(self):
        edited = self.sources / "edited.c"
        edited.write_text("int    changed;\n", encoding="utf-8")
        self.format_diff()
        self.assertEqual(edited.read_text(encoding="utf-8"), "int changed;\n")
        self.assertEqual(
            (self.sources / "untouched.c").read_text(encoding="utf-8"),
            "int    untouched;\n",
        )

    def test_staged_deletion_and_rename(self):
        self.repo.git.rm("librz/removed.c")
        self.repo.git.mv("librz/original.c", "librz/new name.c")
        self.format_diff()
        self.assertEqual(
            (self.sources / "new name.c").read_text(encoding="utf-8"), "int original;\n"
        )

    def test_symlink_target_is_left_alone(self):
        link = self.sources / "edited.c"
        link.unlink()
        try:
            link.symlink_to("untouched.c")
        except OSError as error:
            self.skipTest(f"Cannot create a symlink: {error}")
        self.repo.git.add("librz/edited.c")
        self.format_diff()
        self.assertTrue(link.is_symlink())
        self.assertEqual(link.read_text(encoding="utf-8"), "int    untouched;\n")


if __name__ == "__main__":
    unittest.main()
