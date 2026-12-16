"""Bridge-level errors and mapping to protocol error codes."""

from __future__ import annotations

from typing import Any, Dict, Optional


class BridgeError(Exception):
    """An error that should be reported with an explicit protocol code."""

    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


_FISSION_ERROR_CODES = {
    "BinaryLoadError": "binary_load_error",
    "BinaryClosedError": "binary_closed",
    "InvalidAddressError": "invalid_address",
    "FunctionNotFoundError": "function_not_found",
    "DisassemblyError": "disassembly_error",
    "IRGenerationError": "ir_generation_error",
    "DecompilationError": "decompilation_error",
    "AnalysisTimeoutError": "analysis_timeout",
    "CancelledError": "cancelled",
    "InvalidOptionError": "invalid_option",
    "SerializationError": "serialization_error",
}


def error_payload(error: BaseException) -> Dict[str, Any]:
    """Convert an exception into the protocol error object."""
    if isinstance(error, BridgeError):
        payload: Dict[str, Any] = {"code": error.code, "message": error.message}
        if error.details:
            payload["details"] = error.details
        return payload

    name = type(error).__name__
    code = _FISSION_ERROR_CODES.get(name)
    if code is None:
        if isinstance(error, OSError):
            code = "binary_load_error"
        else:
            code = "internal_error"
    message = str(error) or name
    return {"code": code, "message": message}
