"""Request dispatcher for the JSON-lines bridge protocol."""

from __future__ import annotations

import json
import sys
import traceback
from typing import Any, Dict, Tuple

from . import __version__
from .errors import BridgeError, error_payload
from .protocol import PROTOCOL_VERSION, bridge_identity, sdk_status
from .session import BridgeSession


class BridgeServer:
    """Single-session, request/response bridge server."""

    def __init__(self) -> None:
        self._session = BridgeSession()
        self._should_exit = False

    @property
    def should_exit(self) -> bool:
        return self._should_exit

    def handle_line(self, line: str) -> Tuple[Any, bool]:
        """Handle one request line and return the response object (or None)."""
        try:
            request = json.loads(line)
        except Exception as error:
            return (
                _error_response(
                    None,
                    "invalid_request",
                    f"request is not valid JSON: {error}",
                ),
                False,
            )

        if not isinstance(request, dict):
            return (
                _error_response(
                    None, "invalid_request", "request must be a JSON object"
                ),
                False,
            )

        request_id = request.get("id")
        method = request.get("method")
        params = request.get("params", {})

        if "id" not in request:
            return (
                _error_response(
                    None, "invalid_request", "request is missing 'id'"
                ),
                False,
            )
        if not isinstance(method, str) or not method:
            return (
                _error_response(
                    request_id, "invalid_request", "'method' must be a non-empty string"
                ),
                False,
            )
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return (
                _error_response(
                    request_id, "invalid_params", "'params' must be an object"
                ),
                False,
            )

        try:
            result, exit_after = self._dispatch(method, params)
        except BaseException as error:  # noqa: BLE001 - errors must not kill the loop
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise
            if type(error).__name__ not in {
                "BridgeError",
                "BinaryLoadError",
                "BinaryClosedError",
                "InvalidAddressError",
                "FunctionNotFoundError",
                "DisassemblyError",
                "IRGenerationError",
                "DecompilationError",
                "AnalysisTimeoutError",
                "CancelledError",
                "InvalidOptionError",
                "SerializationError",
            }:
                traceback.print_exc(file=sys.stderr)
            return {"id": request_id, "ok": False, "error": error_payload(error)}, False

        return {"id": request_id, "ok": True, "result": result}, exit_after

    def _dispatch(self, method: str, params: Dict[str, Any]) -> Tuple[Any, bool]:
        if method == "handshake":
            sdk = sdk_status()
            result = bridge_identity()
            result.update(
                {
                    "bridge_version": __version__,
                    "sdk": sdk,
                }
            )
            return result, False
        if method == "ping":
            return {"pong": True}, False
        if method == "open":
            path = params.get("path")
            options = params.get("options")
            return self._session.open(path, options), False
        if method == "decompile":
            if "address" not in params:
                raise BridgeError("invalid_params", "missing required parameter 'address'")
            return self._session.decompile(params.get("address")), False
        if method == "close":
            return self._session.close(), False
        if method == "shutdown":
            self._session.close()
            self._should_exit = True
            return {"shutdown": True}, True
        raise BridgeError("unknown_method", f"unknown bridge method: {method}")

    def close(self) -> None:
        self._session.close()


def _error_response(request_id: Any, code: str, message: str, **extra: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"code": code, "message": message}
    if extra:
        payload["details"] = extra
    return {
        "id": request_id,
        "ok": False,
        "error": payload,
    }


def encode_response(response: Any) -> str:
    return json.dumps(response, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


__all__ = ["BridgeServer", "PROTOCOL_VERSION", "encode_response"]
