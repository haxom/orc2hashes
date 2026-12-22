# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run orc2hashes as a module with python -m orc2hashes."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
