# Copyright (c) 2026, Kara Zajac
# SPDX-License-Identifier: BSD-3-Clause
"""The web UI page, served by the core over its HTTP transport.

POMEGRANATE is one core service with the modules behind it; the clients in front
only talk to the core's API. The web UI is the second client (the panel app is
the first) — a single self-contained page (``webui.html``, no external
resources, for an offline device) that is a client of ``POST /api`` from the
browser, exactly as the panel is a client of the Unix socket. The core serves it
from ``GET /`` on the management interface; ``daemon._Handler.do_GET`` calls
``page_bytes()`` here.

Keeping the page as a real ``.html`` file (shipped in the package, extracted into
the guest with the rest of it) keeps it editable and lets the host test read it
directly.
"""
import pathlib

CONTENT_TYPE = "text/html; charset=utf-8"
_PATH = pathlib.Path(__file__).with_name("webui.html")
_cache = None


def page_bytes():
    """the web UI page as bytes (cached). Raises OSError if it is missing."""
    global _cache
    if _cache is None:
        _cache = _PATH.read_bytes()
    return _cache
