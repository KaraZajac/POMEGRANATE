# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""POMEGRANATE — a Flipper One-native Wi-Fi security platform.

This package is the core service (`pomegranated`) and its client (`pomctl`).
The service is the single owner of the device's interfaces and their roles,
the engagement scope, the firewall zones and the API; every other part of
POMEGRANATE is a client of it. See docs/ARCHITECTURE.md.
"""

__version__ = "0.1.0"
