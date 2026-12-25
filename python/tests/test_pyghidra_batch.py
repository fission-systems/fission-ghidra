"""Unit tests for the optional Pyghidra headless batch integration."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PYTHON_ROOT = REPO_ROOT / "python"

if str(PYTHON_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_ROOT))

from fission_ghidra_bridge import pyghidra_batch as batch  # noqa: E402
from fission_ghidra_bridge.errors import BridgeError  # noqa: E402


class _FakeList(list):
    def add(self, item) -> bool:
        self.append(item)
        return True


class _FakeAddress:
    def __init__(self, offset: int) -> None:
        self._offset = offset

    def getOffset(self) -> int:
        return self._offset


class _FakeFunction:
    def __init__(
        self,
        name: str,
        entry: int,
        *,
        external: bool = False,
        thunk: bool = False,
    ) -> None:
        self._name = name
        self._entry = _FakeAddress(entry)
        self._external = external
        self._thunk = thunk

    def getName(self) -> str:
        return self._name

    def getEntryPoint(self) -> _FakeAddress:
        return self._entry

    def isExternal(self) -> bool:
        return self._external

    def isThunk(self) -> bool:
        return self._thunk


class _FakeIterator:
    def __init__(self, items: list) -> None:
        self._items = list(items)
        self._index = 0

    def hasNext(self) -> bool:
        return self._index < len(self._items)

    def next(self):
        item = self._items[self._index]
        self._index += 1
        return item


class _FakeProgram:
    def __init__(self, name: str, image_base: int, functions: list) -> None:
        self._name = name
        self._image_base = _FakeAddress(image_base)
        self._functions = functions

    def getName(self) -> str:
        return self._name

    def getImageBase(self) -> _FakeAddress:
        return self._image_base

    def getFunctionManager(self):
        return types.SimpleNamespace(
            getFunctions=lambda forward: _FakeIterator(self._functions)
        )


class _FakeMapper:
    def __init__(self, host_base: int, fission_base: int) -> None:
        self._host_base = batch.to_jlong(host_base)
        self._fission_base = batch.to_jlong(fission_base)

    def hostImageBase(self) -> int:
        return self._host_base

    def fissionImageBase(self) -> int:
        return self._fission_base

    def toFission(self, host_addr: int) -> int:
        offset = batch.from_jlong(host_addr) - batch.from_jlong(self._host_base)
        return batch.to_jlong(batch.from_jlong(self._fission_base) + offset)


class _FakeDecompilerService:
    def __init__(self, program, results: dict) -> None:
        self.program = program
        self._results = results
        self.closed = False

    def decompile(self, address: int):
        return self._results[batch.from_jlong(address)]

    def close(self) -> None:
        self.closed = True


class _FakeSession:
    def __init__(self, info: dict, results: dict) -> None:
        self._info = info
        self._results = results
        self.is_open = False
        self.closed = False
        self.opened_with = None

    def open(self, path: str, options: dict | None = None) -> dict:
        self.opened_with = (path, options)
        self.is_open = True
        return self._info

    def decompile(self, address: int) -> dict:
        value = self._results[int(address)]
        if isinstance(value, Exception):
            raise value
        return value

    def close(self) -> dict:
        self.is_open = False
        self.closed = True
        return {"closed": True}


def _make_fake_java(decompiler_results: dict) -> tuple[batch.JavaBindings, list]:
    exported: list = []

    class _FakeComparison:
        def __init__(self, identity, host_entry, fission_entry, host_base, fission_base,
                     metadata, ghidra_code, fission_code, ghidra_error, fission_error,
                     ghidra_lines, fission_lines) -> None:
            self._identity = identity
            self._host_entry = host_entry
            self._fission_entry = fission_entry
            self._host_base = host_base
            self._fission_base = fission_base
            self._metadata = metadata
            self._ghidra_code = ghidra_code
            self._fission_code = fission_code
            self._ghidra_error = ghidra_error
            self._fission_error = fission_error
            self._ghidra_lines = ghidra_lines
            self._fission_lines = fission_lines

        def functionName(self) -> str:
            return self._identity.ghidraName

        def hostEntry(self) -> int:
            return self._host_entry

        def fissionEntry(self) -> int:
            return self._fission_entry

        def ghidraError(self):
            return self._ghidra_error

        def fissionError(self):
            return self._fission_error

        def identity(self):
            return self._identity

        def alignmentAlgorithm(self) -> str:
            return "myers"

        def similarityAvailable(self) -> bool:
            return self._ghidra_error is None and self._fission_error is None

        def stats(self):
            return types.SimpleNamespace(
                leftLines=lambda: len(self._ghidra_lines),
                rightLines=lambda: len(self._fission_lines),
                equalLines=lambda: 1 if self.similarityAvailable() else 0,
                changedLines=lambda: 0,
                similarity=lambda: 0.5,
            )

    def _eval_identity(gname, gentry, gsize, fname, fentry, fsize, expected, ferr):
        ok = ferr is None and fentry == expected and gsize == fsize
        warnings = [] if ok else ([ferr] if ferr else ["mismatch"])
        return types.SimpleNamespace(
            ghidraName=gname,
            fissionName=fname,
            ghidraEntry=gentry,
            fissionEntry=fentry,
            consistent=lambda: ok,
            warnings=lambda: warnings,
        )

    def _write(comparison, path_obj) -> None:
        exported.append((comparison, path_obj))
        pathlib.Path(str(path_obj)).write_text(
            json.dumps(
                {
                    "schema": "fission-ghidra-comparison/v1",
                    "function": {"name": comparison.functionName()},
                    "engines": {
                        "ghidra": {"error": comparison.ghidraError()},
                        "fission": {"error": comparison.fissionError()},
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

    java = batch.JavaBindings(
        AddressMapper=_FakeMapper,
        ComparisonExporter=types.SimpleNamespace(
            suggestedFileName=lambda c: (
                f"fission-compare-{c.functionName()}-0x{batch.from_jlong(c.hostEntry()):x}.json"
            ),
            write=_write,
        ),
        ComparisonMetadata=lambda *args: args,
        ComparisonResult=types.SimpleNamespace(create=_FakeComparison),
        FunctionIdentity=types.SimpleNamespace(evaluate=_eval_identity),
        GhidraDecompilerService=lambda program: _FakeDecompilerService(
            program, decompiler_results
        ),
        GhidraEnvironment=types.SimpleNamespace(versionString=lambda: "12.2 (PUBLIC)"),
        LineMapping=lambda line, addrs, vars_: (line, list(addrs), list(vars_)),
        ProgramIdentityValidator=types.SimpleNamespace(
            validate=lambda program: types.SimpleNamespace(
                path=lambda: "/tmp/demo.elf",
                sha256=lambda: "a" * 64,
            )
        ),
        SourceLines=types.SimpleNamespace(
            fromFissionMappings=lambda mappings: {m[0]: m[1] for m in mappings},
            fromCode=lambda code, mapping: [
                (i + 1, line, mapping.get(i + 1, []))
                for i, line in enumerate(code.splitlines())
                if line.strip()
            ],
        ),
        ArrayList=_FakeList,
        Long=types.SimpleNamespace(valueOf=lambda x: x),
        Path=types.SimpleNamespace(of=lambda s: s),
        jlong=lambda x: int(x),
    )
    return java, exported


class PyGhidraBatchHelpersTests(unittest.TestCase):
    def test_signed_unsigned_jlong_roundtrip(self) -> None:
        cases = [0, 0x201470, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFF80000000]
        for value in cases:
            signed = batch.to_jlong(value)
            self.assertGreaterEqual(signed, -(1 << 63))
            self.assertLess(signed, 1 << 63)
            self.assertEqual(batch.from_jlong(signed), value)

    def test_parse_address_selector(self) -> None:
        self.assertEqual(batch.parse_address_selector("0x201470"), 0x201470)
        self.assertEqual(batch.parse_address_selector("0X1000"), 0x1000)
        self.assertEqual(batch.parse_address_selector("4096"), 4096)
        self.assertIsNone(batch.parse_address_selector("sum_bytes"))
        self.assertIsNone(batch.parse_address_selector("0xzzzz"))

    def test_parse_fission_options(self) -> None:
        parsed = batch.parse_fission_options(
            [
                "output_language=c",
                "prehir=true",
                "include_nonuser_functions=0",
                "decompile_timeout_ms=15000",
            ]
        )
        self.assertEqual(
            parsed,
            {
                "output_language": "c",
                "prehir": True,
                "include_nonuser_functions": False,
                "decompile_timeout_ms": 15000,
            },
        )
        with self.assertRaises(ValueError):
            batch.parse_fission_options(["missing_equals"])
        with self.assertRaises(ValueError):
            batch.parse_fission_options(["unknown_key=1"])

    def test_resolve_extension_classpath_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            classes = root / "build" / "classes" / "java" / "main"
            (classes / "fission" / "ghidra").mkdir(parents=True)
            ext_lib = root / "ghidra" / "Ghidra" / "Extensions" / "fission-ghidra" / "lib"
            ext_lib.mkdir(parents=True)
            ext_jar = ext_lib / "fission-ghidra.jar"
            ext_jar.write_bytes(b"jar")
            explicit_jar = root / "custom.jar"
            explicit_jar.write_bytes(b"jar")

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("FISSION_GHIDRA_CLASSPATH", None)
                self.assertEqual(
                    batch.resolve_extension_classpath([explicit_jar], repo_root=root),
                    [str(explicit_jar.resolve())],
                )
                self.assertEqual(
                    batch.resolve_extension_classpath(repo_root=root),
                    [str(classes.resolve())],
                )
                self.assertEqual(
                    batch.resolve_extension_classpath(
                        repo_root=root / "empty",
                        ghidra_install_dir=root / "ghidra",
                    ),
                    [str(ext_jar.resolve())],
                )

    def test_select_functions_filters_and_mapped_address(self) -> None:
        program = _FakeProgram(
            "demo.elf",
            0x100000,
            [
                _FakeFunction("ext_puts", 0x100100, external=True),
                _FakeFunction("thunk_main", 0x101000, thunk=True),
                _FakeFunction("sum_bytes", 0x101470),
                _FakeFunction("helper", 0x101500),
            ],
        )
        mapper = _FakeMapper(0x100000, 0x200000)

        self.assertEqual(
            batch.select_functions(program, mapper, skip_external=True, skip_thunks=True),
            [("sum_bytes", 0x101470), ("helper", 0x101500)],
        )
        self.assertEqual(
            batch.select_functions(program, mapper, selectors=["0x201470"]),
            [("sum_bytes", 0x101470)],
        )
        self.assertEqual(
            batch.select_functions(program, mapper, selectors=["helper"]),
            [("helper", 0x101500)],
        )
        self.assertEqual(
            batch.select_functions(program, mapper, limit=1),
            [("thunk_main", 0x101000)],
        )

    def test_compare_program_exports_partial_and_full_results(self) -> None:
        program = _FakeProgram(
            "demo.elf",
            0x100000,
            [
                _FakeFunction("sum_bytes", 0x101470),
                _FakeFunction("broken_fn", 0x101500),
            ],
        )
        ghidra_results = {
            0x101470: types.SimpleNamespace(
                success=lambda: True,
                code=lambda: "int sum_bytes()\n{\nreturn 0;\n}",
                errorMessage=lambda: None,
                lines=lambda: [(1, "int sum_bytes()", [])],
                functionEntry=lambda: 0x101470,
                functionName=lambda: "sum_bytes",
                functionSize=lambda: 34,
            ),
            0x101500: types.SimpleNamespace(
                success=lambda: True,
                code=lambda: "void broken_fn()\n{}",
                errorMessage=lambda: None,
                lines=lambda: [(1, "void broken_fn()", [])],
                functionEntry=lambda: 0x101500,
                functionName=lambda: "broken_fn",
                functionSize=lambda: 12,
            ),
        }
        session_info = {
            "format": "ELF64",
            "arch": "x86_64",
            "bits": 64,
            "image_base": "0x200000",
            "sdk_version": "0.1.0",
            "engine_version": "1.2.0",
            "engine_commit": "b" * 40,
        }
        fission_session = _FakeSession(
            session_info,
            {
                0x201470: {
                    "address": "0x201470",
                    "name": "sum_bytes",
                    "size": 34,
                    "code": "uint sum_bytes()\n{\nreturn 0;\n}",
                    "code_language": "c",
                    "engine_used": "rust_sleigh",
                    "fell_back": False,
                    "fallback_reason": None,
                    "line_mappings": [
                        {
                            "line_number": 1,
                            "addresses": ["0x201470"],
                            "defined_variables": ["x"],
                        }
                    ],
                },
                0x201500: BridgeError("decompilation_error", "boom"),
            },
        )
        java, exported = _make_fake_java(ghidra_results)

        with tempfile.TemporaryDirectory() as tmp:
            summary = batch.compare_program(
                program,
                tmp,
                java,
                fission_session=fission_session,
            )
            self.assertEqual(len(exported), 2)
            self.assertEqual(summary["schema"], "fission-ghidra-batch-summary/v1")
            self.assertEqual(summary["totals"]["functions"], 2)
            self.assertEqual(summary["totals"]["both_succeeded"], 1)
            self.assertEqual(summary["totals"]["ghidra_failed"], 0)
            self.assertEqual(summary["totals"]["fission_failed"], 1)
            self.assertEqual(summary["totals"]["similarity_available"], 1)
            self.assertAlmostEqual(summary["totals"]["mean_similarity"], 0.5)

            broken = next(f for f in summary["functions"] if f["name"] == "broken_fn")
            self.assertFalse(broken["fission_success"])
            self.assertEqual(broken["fission_error"], "[decompilation_error] boom")
            self.assertFalse(broken["similarity_available"])
            self.assertIsNone(broken["similarity"])

            summary_file = pathlib.Path(tmp) / "summary.json"
            self.assertTrue(summary_file.is_file())
            loaded_summary = json.loads(summary_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded_summary["totals"]["functions"], 2)
            self.assertTrue(
                (pathlib.Path(tmp) / "fission-compare-sum_bytes-0x101470.json").is_file()
            )
            self.assertTrue(
                (pathlib.Path(tmp) / "fission-compare-broken_fn-0x101500.json").is_file()
            )


if __name__ == "__main__":
    unittest.main()
