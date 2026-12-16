"""End-to-end tests for the JSON-lines bridge process."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PYTHON_ROOT = REPO_ROOT / "python"
ELF_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "elf_x64_ground_truth.elf"
MACHO_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "macho_x64_calls"

if str(PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_ROOT))

from fission_ghidra_bridge import protocol  # noqa: E402


class BridgeProcess:
    def __init__(self) -> None:
        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            str(PYTHON_ROOT)
            if not existing
            else str(PYTHON_ROOT) + os.pathsep + existing
        )
        environment["PYTHONUNBUFFERED"] = "1"
        self.process = subprocess.Popen(
            [sys.executable, "-u", "-m", "fission_ghidra_bridge"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=environment,
            cwd=str(REPO_ROOT),
        )
        self._next_id = 0

    def send_raw(self, line: str) -> dict:
        assert self.process.stdin is not None
        assert self.process.stdout is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        response_line = self.process.stdout.readline()
        if not response_line:
            stderr = self.process.stderr.read() if self.process.stderr else ""
            raise AssertionError(f"bridge closed stdout; stderr={stderr!r}")
        return json.loads(response_line)

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        return self.send_raw(
            json.dumps(
                {
                    "id": self._next_id,
                    "method": method,
                    "params": params or {},
                }
            )
        )

    def ok(self, method: str, params: dict | None = None) -> dict:
        response = self.request(method, params)
        if not response.get("ok"):
            raise AssertionError(f"request failed: {response}")
        return response["result"]

    def error(self, method: str, params: dict | None = None) -> dict:
        response = self.request(method, params)
        if response.get("ok"):
            raise AssertionError(f"request unexpectedly succeeded: {response}")
        return response["error"]

    def shutdown(self) -> None:
        if self.process.poll() is None:
            try:
                self.ok("shutdown")
            except AssertionError:
                self.process.kill()
        self.process.wait(timeout=10)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream is not None:
                stream.close()


class BridgeProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bridge = BridgeProcess()
        self.addCleanup(self.bridge.close)

    def tearDown(self) -> None:
        self.bridge.shutdown()
        self.assertEqual(self.bridge.process.returncode, 0)
        assert self.bridge.process.stderr is not None
        self.assertEqual(self.bridge.process.stderr.read(), "")

    def test_handshake_reports_protocol_and_sdk_identity(self) -> None:
        result = self.bridge.ok("handshake")
        self.assertEqual(result["protocol_version"], 1)
        self.assertEqual(result["bridge_version"], "0.1.0")
        self.assertTrue(result["python_version"])
        sdk = result["sdk"]
        self.assertTrue(sdk["available"])
        self.assertTrue(sdk["compatible"])
        self.assertEqual(sdk["version"], "0.1.0")
        self.assertTrue(sdk["engine_version"])
        self.assertEqual(len(sdk["engine_commit"]), 40)
        self.assertIsNone(sdk["compatibility_message"])

    def test_ping(self) -> None:
        self.assertEqual(self.bridge.ok("ping"), {"pong": True})

    def test_decompile_requires_open_session(self) -> None:
        error = self.bridge.error("decompile", {"address": "0x201470"})
        self.assertEqual(error["code"], "session_not_open")

    def test_open_and_decompile_elf_fixture(self) -> None:
        info = self.bridge.ok("open", {"path": str(ELF_FIXTURE)})
        self.assertEqual(info["format"], "ELF64")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["bits"], 64)
        self.assertEqual(info["image_base"], "0x200000")
        self.assertEqual(info["entry_point"], "0x201690")
        self.assertEqual(info["function_count"], 21)
        self.assertEqual(info["sdk_version"], "0.1.0")
        self.assertTrue(info["engine_version"])
        self.assertEqual(len(info["engine_commit"]), 40)

        result = self.bridge.ok("decompile", {"address": "0x201470"})
        self.assertEqual(result["address"], "0x201470")
        self.assertEqual(result["name"], "sum_bytes")
        self.assertIn("sum_bytes", result["code"])
        self.assertEqual(result["code_language"], "c")
        self.assertTrue(result["engine_used"])
        self.assertIn("fell_back", result)
        self.assertIn("fallback_reason", result)
        mappings = result["line_mappings"]
        self.assertTrue(mappings)
        first = mappings[0]
        self.assertGreater(first["line_number"], 0)
        self.assertIn("0x201470", first["addresses"])
        self.assertIsInstance(first["defined_variables"], list)

        self.assertEqual(self.bridge.ok("close"), {"closed": True})
        error = self.bridge.error("decompile", {"address": "0x201470"})
        self.assertEqual(error["code"], "session_not_open")

    def test_open_maps_macho_image_base(self) -> None:
        info = self.bridge.ok("open", {"path": str(MACHO_FIXTURE)})
        self.assertEqual(info["format"], "Mach-O 64")
        self.assertEqual(info["arch"], "x86_64")
        self.assertEqual(info["image_base"], "0x100000000")
        result = self.bridge.ok("decompile", {"address": "0x1000005a0"})
        self.assertEqual(result["name"], "bump")

    def test_can_reopen_after_close(self) -> None:
        self.bridge.ok("open", {"path": str(ELF_FIXTURE)})
        self.assertEqual(self.bridge.error("open", {"path": str(MACHO_FIXTURE)})["code"],
                         "session_already_open")
        self.bridge.ok("close")
        info = self.bridge.ok("open", {"path": str(MACHO_FIXTURE)})
        self.assertEqual(info["format"], "Mach-O 64")

    def test_missing_file_reports_binary_load_error_and_session_stays_closed(self) -> None:
        error = self.bridge.error("open", {"path": str(ELF_FIXTURE) + ".missing"})
        self.assertEqual(error["code"], "binary_load_error")
        self.assertEqual(self.bridge.error("decompile", {"address": "0x1"})["code"],
                         "session_not_open")
        info = self.bridge.ok("open", {"path": str(ELF_FIXTURE)})
        self.assertEqual(info["format"], "ELF64")

    def test_invalid_params(self) -> None:
        self.assertEqual(self.bridge.error("open", {"path": ""})["code"], "invalid_params")
        self.assertEqual(
            self.bridge.error("open", {"path": str(ELF_FIXTURE), "options": {"bogus": 1}})[
                "code"
            ],
            "invalid_params",
        )
        self.assertEqual(
            self.bridge.error(
                "open",
                {
                    "path": str(ELF_FIXTURE),
                    "options": {"output_language": "not-a-language"},
                },
            )["code"],
            "invalid_option",
        )
        self.bridge.ok("open", {"path": str(ELF_FIXTURE)})
        self.assertEqual(self.bridge.error("decompile", {})["code"], "invalid_params")
        self.assertEqual(
            self.bridge.error("decompile", {"address": "not-an-address"})["code"],
            "invalid_address",
        )

    def test_protocol_level_errors(self) -> None:
        self.assertEqual(self.bridge.send_raw("{not json")["error"]["code"], "invalid_request")
        self.assertEqual(
            self.bridge.send_raw(json.dumps({"method": "ping", "params": {}}))["error"]["code"],
            "invalid_request",
        )
        self.assertEqual(self.bridge.error("does_not_exist")["code"], "unknown_method")
        self.assertEqual(
            self.bridge.send_raw(
                json.dumps({"id": 99, "method": "ping", "params": []})
            )["error"]["code"],
            "invalid_params",
        )


class SdkCompatibilityTests(unittest.TestCase):
    def _fake_sdk(self, version: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            __version__=version,
            AnalysisOptions=object,
            Binary=type("Binary", (), {"decompile": lambda self: None}),
            InvalidAddressError=type("InvalidAddressError", (Exception,), {}),
            load=lambda *args, **kwargs: None,
            parse_address=lambda value: value,
            engine_version=lambda: "1.2.0",
            engine_commit=lambda: "a" * 40,
        )

    def test_version_tuple(self) -> None:
        self.assertEqual(protocol._version_tuple("0.1.0"), (0, 1, 0))
        self.assertEqual(protocol._version_tuple("0.2.0.dev1"), (0, 2, 0))
        self.assertIsNone(protocol._version_tuple("dev"))

    def test_missing_sdk_is_reported_without_crashing(self) -> None:
        with mock.patch.dict(sys.modules, {"fission": None}):
            status = protocol.sdk_status()
        self.assertFalse(status["available"])
        self.assertFalse(status["compatible"])
        self.assertIn("not installed", status["compatibility_message"])

    def test_newer_major_version_is_incompatible(self) -> None:
        with mock.patch.dict(sys.modules, {"fission": self._fake_sdk("0.2.0")}):
            status = protocol.sdk_status()
        self.assertTrue(status["available"])
        self.assertFalse(status["compatible"])
        self.assertIn("outside the supported range", status["compatibility_message"])

    def test_supported_version_is_compatible(self) -> None:
        with mock.patch.dict(sys.modules, {"fission": self._fake_sdk("0.1.4")}):
            status = protocol.sdk_status()
        self.assertTrue(status["available"])
        self.assertTrue(status["compatible"])
        self.assertIsNone(status["compatibility_message"])


if __name__ == "__main__":
    unittest.main()
