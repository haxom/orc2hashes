# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Setuptools build customizations for top-level module data files."""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as setuptools_build_py


class BuildPy(setuptools_build_py):  # type: ignore[misc]
    """Include the top-level py.typed marker in the build output."""

    def run(self) -> None:
        """Copy Python modules and the py.typed marker."""
        super().run()
        self.copy_file("py.typed", str(Path(self.build_lib) / "py.typed"))


setup(cmdclass={"build_py": BuildPy})
