"""Thin wrapper around one fission-python analysis session."""

from __future__ import annotations

from typing import Any, Dict, Optional

from .errors import BridgeError
from .protocol import sdk_status

# Only expose options that are safe to set when a host opens a file. New
# options are added deliberately so a host cannot accidentally depend on an
# internal or unstable SDK option.
ALLOWED_OPEN_OPTIONS = frozenset(
    {
        "decompile_timeout_ms",
        "include_nonuser_functions",
        "output_language",
        "prehir",
    }
)


def _hex_address(value: int) -> str:
    return format(int(value), "#x")


class BridgeSession:
    """Holds at most one open ``fission.Binary`` session."""

    def __init__(self) -> None:
        self._binary: Any = None

    @property
    def is_open(self) -> bool:
        return self._binary is not None

    def open(self, path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._binary is not None:
            raise BridgeError(
                "session_already_open",
                "a binary session is already open in this bridge process",
            )
        if not isinstance(path, str) or not path:
            raise BridgeError("invalid_params", "'path' must be a non-empty string")
        if options is None:
            options = {}
        if not isinstance(options, dict):
            raise BridgeError("invalid_params", "'options' must be an object")
        unknown = sorted(set(options) - ALLOWED_OPEN_OPTIONS)
        if unknown:
            raise BridgeError(
                "invalid_params",
                "unsupported open option(s): " + ", ".join(unknown),
            )

        status = sdk_status()
        if not status["available"]:
            raise BridgeError("sdk_unavailable", status["compatibility_message"])
        if not status["compatible"]:
            raise BridgeError("incompatible_sdk", status["compatibility_message"])

        import fission  # type: ignore

        try:
            analysis_options = fission.AnalysisOptions(**options)
            validate = getattr(analysis_options, "validate_py", None)
            if callable(validate):
                validate()
        except Exception as error:
            if type(error).__name__ == "InvalidOptionError":
                raise BridgeError("invalid_option", str(error)) from error
            raise BridgeError(
                "invalid_option", f"invalid analysis options: {type(error).__name__}: {error}"
            ) from error

        try:
            binary = fission.load(path, options=analysis_options)
        except Exception as error:
            if type(error).__name__ == "BinaryLoadError":
                raise
            if isinstance(error, OSError):
                raise BridgeError("binary_load_error", str(error)) from error
            raise

        self._binary = binary
        try:
            info = binary.info()
            result = {
                "path": info.path,
                "format": info.format,
                "arch": info.arch,
                "bits": int(info.bits),
                "endian": info.endian,
                "processor": getattr(info, "processor", None),
                "language": getattr(info, "language", None),
                "image_base": _hex_address(info.image_base),
                "entry_point": _hex_address(info.entry_point),
                "size": int(info.size),
                "section_count": int(info.section_count),
                "function_count": int(info.function_count),
                "sdk_version": status["version"],
                "engine_version": status["engine_version"],
                "engine_commit": status["engine_commit"],
            }
        except Exception:
            self.close()
            raise
        return result

    def decompile(self, address: Any) -> Dict[str, Any]:
        if self._binary is None:
            raise BridgeError(
                "session_not_open",
                "no binary session is open; call 'open' before 'decompile'",
            )
        if isinstance(address, bool) or not isinstance(address, (int, str)):
            raise BridgeError(
                "invalid_params",
                "'address' must be an integer or a hexadecimal address string",
            )

        import fission  # type: ignore

        parsed = fission.parse_address(address)
        result = self._binary.decompile(parsed)
        code_prehir = getattr(result, "code_prehir", None)
        line_mappings = []
        for mapping in getattr(result, "line_mappings", []) or []:
            addresses = []
            for address_value in getattr(mapping, "addresses", []) or []:
                addresses.append(_hex_address(address_value))
            line_mappings.append(
                {
                    "line_number": int(mapping.line_number),
                    "addresses": addresses,
                    "defined_variables": [
                        str(name)
                        for name in (getattr(mapping, "defined_variables", []) or [])
                    ],
                }
            )
        return {
            "address": _hex_address(result.address),
            "name": result.name,
            "size": int(getattr(result, "size", 0) or 0),
            "code": result.code,
            "code_language": result.code_language,
            "engine_used": getattr(result, "engine_used", None),
            "fell_back": bool(result.fell_back),
            "fallback_reason": result.fallback_reason,
            "code_prehir": code_prehir if code_prehir else None,
            "line_mappings": line_mappings,
        }

    def close(self) -> Dict[str, Any]:
        binary = self._binary
        self._binary = None
        if binary is not None:
            try:
                binary.close()
            except Exception:
                # The session is being discarded; closing must stay best-effort.
                pass
        return {"closed": True}
