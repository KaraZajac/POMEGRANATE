# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""``python -m pomegranate`` runs the core service."""
import sys

from .daemon import main

if __name__ == "__main__":
    sys.exit(main())
