"""Protocol constants and fission-python SDK compatibility checks."""

from __future__ import annotations

import platform
from typing import Any, Dict, Optional, Tuple

PROTOCOL_VERSION = 1

# The bridge targets the fission-python 0.1.x API. Bump these bounds together
# with the bridge after verifying the new SDK release.
MIN_SDK_VERSION = (0, 1, 0)
MAX_SDK_VERSION_EXCLUSIVE = (0, 2, 0)

REQUIRED_SDK_SYMBOLS = (
    "AnalysisOptions",
    "Binary",
    "InvalidAddressError",
    "load",
    "parse_address",
)


def _version_tuple(value: str) -> Optional[Tuple[int, ...]]:
    """Parse the leading numeric components of a version string."""
    if not isinstance(value, str):
        return None
    numbers = []
    for part in value.strip().split("."):
        digits = ""
        for character in part:
            if not character.isdigit():
                break
            digits += character
        if not digits:
            break
        numbers.append(int(digits))
    return tuple(numbers) if numbers else None


def _format_version(version: Tuple[int, ...]) -> str:
    return ".".join(str(part) for part in version)


def _missing_symbols(module: Any, symbols: Tuple[str, ...]) -> list:
    missing = []
    for symbol in symbols:
        if not hasattr(module, symbol):
            missing.append(symbol)
    binary_type = getattr(module, "Binary", None)
    if binary_type is not None and not hasattr(binary_type, "decompile"):
        missing.append("Binary.decompile")
    return missing


def sdk_status() -> Dict[str, Any]:
    """Return a structured description of the installed fission-python SDK."""
    status: Dict[str, Any] = {
        "available": False,
        "compatible": False,
        "version": None,
        "engine_version": None,
        "engine_commit": None,
        "compatibility_message": None,
    }

    try:
        import fission  # type: ignore
    except Exception as error:  # pragma: no cover - depends on environment
        status["compatibility_message"] = (
            "fission-python is not installed or could not be imported: "
            f"{type(error).__name__}: {error}"
        )
        return status

    status["available"] = True
    version = str(getattr(fission, "__version__", "0.0.0"))
    status["version"] = version

    try:
        engine_version = fission.engine_version()
        engine_commit = fission.engine_commit()
        if isinstance(engine_version, str):
            status["engine_version"] = engine_version
        if isinstance(engine_commit, str):
            status["engine_commit"] = engine_commit
    except Exception as error:  # pragma: no cover - defensive
        status["compatibility_message"] = (
            f"fission-python {version} failed to report its engine identity: "
            f"{type(error).__name__}: {error}"
        )
        return status

    missing = _missing_symbols(fission, REQUIRED_SDK_SYMBOLS)
    if missing:
        status["compatibility_message"] = (
            f"fission-python {version} is missing required API symbols: "
            + ", ".join(sorted(missing))
        )
        return status

    parsed = _version_tuple(version)
    if parsed is None or len(parsed) < 2:
        status["compatibility_message"] = (
            f"cannot parse fission-python version {version!r}; "
            f"requires >={_format_version(MIN_SDK_VERSION)}, "
            f"<{_format_version(MAX_SDK_VERSION_EXCLUSIVE)}"
        )
        return status

    normalized = (parsed + (0, 0))[:3]
    if normalized < MIN_SDK_VERSION or normalized >= MAX_SDK_VERSION_EXCLUSIVE:
        status["compatibility_message"] = (
            f"fission-python {version} is outside the supported range "
            f">={_format_version(MIN_SDK_VERSION)}, "
            f"<{_format_version(MAX_SDK_VERSION_EXCLUSIVE)}"
        )
        return status

    status["compatible"] = True
    return status


def bridge_identity() -> Dict[str, Any]:
    return {
        "protocol_version": PROTOCOL_VERSION,
        "python_version": platform.python_version(),
    }
