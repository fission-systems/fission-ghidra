"""JSON-lines bridge between a host application and the fission-python SDK.

The bridge intentionally contains no Ghidra-specific code: it only speaks the
versioned protocol documented in ``docs/PROTOCOL.md`` and wraps a
``fission.Binary`` analysis session.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .protocol import (
    MAX_SDK_VERSION_EXCLUSIVE,
    MIN_SDK_VERSION,
    PROTOCOL_VERSION,
    sdk_status,
)

__all__ = [
    "MAX_SDK_VERSION_EXCLUSIVE",
    "MIN_SDK_VERSION",
    "PROTOCOL_VERSION",
    "__version__",
    "sdk_status",
]
