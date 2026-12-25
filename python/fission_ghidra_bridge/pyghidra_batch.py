"""Headless batch comparison and JSON export powered by Pyghidra and JPype.

This module provides an optional integration path alongside the JSON-lines
Ghidra extension bridge:

* It runs ``fission-python`` **in-process** via :class:`BridgeSession` (no
  child bridge subprocess).
* It reuses the extension's Java classes (``ProgramIdentityValidator``,
  ``GhidraDecompilerService``, ``GhidraEnvironment``, ``AddressMapper``,
  ``SourceLines``, ``FunctionIdentity``, ``ComparisonMetadata``,
  ``ComparisonResult``, and ``ComparisonExporter``) via JPype so diffing,
  identity checks, and ``fission-ghidra-comparison/v1`` JSON exports stay
  100% consistent with the GUI plugin with zero duplicated logic.

``pyghidra`` and ``jpype`` are imported lazily so the core bridge package
remains pure stdlib + ``fission-python``.

CLI usage::

    PYTHONPATH=python python3 -m fission_ghidra_bridge.pyghidra_batch \\
        tests/fixtures/elf_x64_ground_truth.elf \\
        --output-dir out/compare
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import BridgeError, error_payload
from .session import ALLOWED_OPEN_OPTIONS, BridgeSession, _hex_address

BATCH_SUMMARY_SCHEMA = "fission-ghidra-batch-summary/v1"
EXTENSION_MARKER_CLASS = "fission.ghidra.compare.ComparisonExporter"
DEFAULT_EXTENSION_DIR_NAME = "fission-ghidra"

_UINT64_MASK = (1 << 64) - 1
_INT64_SIGN_BIT = 1 << 63


class PyGhidraIntegrationError(RuntimeError):
    """Raised when Pyghidra, JPype, or extension Java classes cannot be loaded."""


def to_jlong(value: int) -> int:
    """Convert an unsigned or signed Python integer into signed 64-bit two's complement."""
    masked = int(value) & _UINT64_MASK
    if masked >= _INT64_SIGN_BIT:
        return masked - (1 << 64)
    return masked


def from_jlong(value: int) -> int:
    """Convert a Java signed 64-bit ``long`` into an unsigned Python integer."""
    return int(value) & _UINT64_MASK


def parse_address_selector(value: str) -> Optional[int]:
    """Parse a hex (``0x...``) or decimal address selector, or return ``None``."""
    stripped = value.strip()
    if not stripped:
        return None
    if stripped.lower().startswith("0x"):
        try:
            return int(stripped, 16)
        except ValueError:
            return None
    if stripped.isdigit():
        try:
            return int(stripped, 10)
        except ValueError:
            return None
    return None


def parse_bool(value: str) -> bool:
    """Parse a CLI boolean string."""
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"invalid boolean value: {value!r}")


def parse_fission_options(raw_options: Sequence[str]) -> Dict[str, Any]:
    """Parse repeated ``key=value`` CLI entries into validated open options."""
    parsed: Dict[str, Any] = {}
    for entry in raw_options:
        if "=" not in entry:
            raise ValueError(
                f"invalid --fission-option {entry!r}; expected key=value"
            )
        key, raw_value = entry.split("=", 1)
        key = key.strip()
        raw_value = raw_value.strip()
        if key not in ALLOWED_OPEN_OPTIONS:
            allowed = ", ".join(sorted(ALLOWED_OPEN_OPTIONS))
            raise ValueError(
                f"unsupported Fission option {key!r}; allowed: {allowed}"
            )
        if key in {"prehir", "include_nonuser_functions"}:
            parsed[key] = parse_bool(raw_value)
        elif key == "decompile_timeout_ms":
            parsed[key] = int(raw_value)
        else:
            parsed[key] = raw_value
    return parsed


def _expand_classpath_entry(entry: Path) -> List[Path]:
    """Expand a JAR, classes directory, or extension directory into classpath paths."""
    if not entry.exists():
        return []
    if entry.is_file():
        return [entry.resolve()] if entry.suffix == ".jar" else []
    if entry.is_dir():
        # Extension layout: <ext>/lib/*.jar
        lib_dir = entry / "lib"
        if lib_dir.is_dir():
            jars = sorted(p.resolve() for p in lib_dir.glob("*.jar") if p.is_file())
            if jars:
                return jars
        # Gradle classes directory (e.g. build/classes/java/main)
        if (entry / "fission" / "ghidra").is_dir():
            return [entry.resolve()]
        # Generic directory containing JARs
        jars = sorted(p.resolve() for p in entry.glob("*.jar") if p.is_file())
        if jars:
            return jars
    return []


def resolve_extension_classpath(
    explicit_paths: Sequence[str | Path] = (),
    *,
    repo_root: Optional[Path] = None,
    ghidra_install_dir: Optional[str | Path] = None,
) -> List[str]:
    """Locate ``fission-ghidra`` compiled classes or JARs for JPype.

    Search order:
    1. ``explicit_paths`` (from CLI ``--classpath``)
    2. ``FISSION_GHIDRA_CLASSPATH`` environment variable (``os.pathsep``-separated)
    3. ``<repo_root>/build/classes/java/main`` and ``<repo_root>/build/libs/*.jar``
    4. ``<ghidra_install_dir>/Ghidra/Extensions/fission-ghidra/lib/*.jar``
    """
    candidates: List[Path] = []
    for raw in explicit_paths:
        candidates.append(Path(raw))

    env_cp = os.environ.get("FISSION_GHIDRA_CLASSPATH", "")
    if env_cp:
        for part in env_cp.split(os.pathsep):
            if part.strip():
                candidates.append(Path(part.strip()))

    resolved: List[str] = []
    seen = set()

    def _add(paths: Iterable[Path]) -> None:
        for path in paths:
            text = str(path)
            if text not in seen:
                seen.add(text)
                resolved.append(text)

    if candidates:
        for candidate in candidates:
            _add(_expand_classpath_entry(candidate))
        return resolved

    if repo_root is None:
        repo_root = Path(__file__).resolve().parents[2]
    for candidate in (
        repo_root / "build" / "classes" / "java" / "main",
        repo_root / "build" / "libs",
    ):
        _add(_expand_classpath_entry(candidate))
        if resolved:
            return resolved

    install_dir = Path(ghidra_install_dir) if ghidra_install_dir else (
        Path(os.environ["GHIDRA_INSTALL_DIR"])
        if os.environ.get("GHIDRA_INSTALL_DIR")
        else None
    )
    if install_dir is not None:
        ext_dir = install_dir / "Ghidra" / "Extensions" / DEFAULT_EXTENSION_DIR_NAME
        _add(_expand_classpath_entry(ext_dir))

    return resolved


@dataclass(frozen=True)
class JavaBindings:
    """Handles to the reused ``fission.ghidra.*`` and JDK classes."""

    AddressMapper: Any
    ComparisonExporter: Any
    ComparisonMetadata: Any
    ComparisonResult: Any
    FunctionIdentity: Any
    GhidraDecompilerService: Any
    GhidraEnvironment: Any
    LineMapping: Any
    ProgramIdentityValidator: Any
    SourceLines: Any
    ArrayList: Any
    Long: Any
    Path: Any
    jlong: Callable[[int], Any]


def load_java_bindings(jpype_module: Any) -> JavaBindings:
    """Import the required extension Java classes from the active JVM."""
    try:
        jclass = jpype_module.JClass
        comparison_exporter = jclass(EXTENSION_MARKER_CLASS)
        return JavaBindings(
            AddressMapper=jclass("fission.ghidra.client.AddressMapper"),
            ComparisonExporter=comparison_exporter,
            ComparisonMetadata=jclass("fission.ghidra.compare.ComparisonMetadata"),
            ComparisonResult=jclass("fission.ghidra.compare.ComparisonResult"),
            FunctionIdentity=jclass("fission.ghidra.compare.FunctionIdentity"),
            GhidraDecompilerService=jclass("fission.ghidra.host.GhidraDecompilerService"),
            GhidraEnvironment=jclass("fission.ghidra.host.GhidraEnvironment"),
            LineMapping=jclass("fission.ghidra.client.LineMapping"),
            ProgramIdentityValidator=jclass("fission.ghidra.host.ProgramIdentityValidator"),
            SourceLines=jclass("fission.ghidra.compare.SourceLines"),
            ArrayList=jclass("java.util.ArrayList"),
            Long=jclass("java.lang.Long"),
            Path=jclass("java.nio.file.Path"),
            jlong=jpype_module.JLong,
        )
    except Exception as error:
        raise PyGhidraIntegrationError(
            "Failed to load fission-ghidra Java classes via JPype. Build the "
            "extension (`gradlew -p . buildExtension`), install it into Ghidra, "
            "or pass `--classpath` / `FISSION_GHIDRA_CLASSPATH`: "
            f"{type(error).__name__}: {error}"
        ) from error


def ensure_pyghidra_started(
    *,
    install_dir: Optional[str | Path] = None,
    classpath: Sequence[str] = (),
    verbose: bool = False,
) -> Any:
    """Start headless Pyghidra if needed and add ``fission-ghidra`` to its classpath."""
    try:
        import pyghidra  # type: ignore
    except ImportError as error:
        raise PyGhidraIntegrationError(
            "pyghidra is not installed in this Python environment. "
            "Install it (`pip install pyghidra`) before running batch comparisons."
        ) from error

    try:
        import jpype  # type: ignore
    except ImportError as error:
        raise PyGhidraIntegrationError(
            "jpype1 is not installed in this Python environment."
        ) from error

    if not pyghidra.started():
        resolved_install = Path(install_dir) if install_dir else (
            Path(os.environ["GHIDRA_INSTALL_DIR"])
            if os.environ.get("GHIDRA_INSTALL_DIR")
            else None
        )
        launcher = pyghidra.HeadlessPyGhidraLauncher(
            verbose=verbose,
            install_dir=resolved_install,
        )
        if classpath:
            # Ghidra loads Gson and module JARs in GhidraClassLoader, so register
            # extension classes/JARs there rather than on the JVM app classpath.
            launcher.add_class_files(*classpath)
        launcher.start()
    elif classpath:
        # JVM is already running; add JARs/classes to GhidraClassLoader if needed.
        try:
            jpype.JClass(EXTENSION_MARKER_CLASS)
        except Exception:
            gcl = jpype.JClass("java.lang.ClassLoader").getSystemClassLoader()
            add_path = getattr(gcl, "addPath", None)
            if callable(add_path):
                for entry in classpath:
                    add_path(entry)
            else:
                for entry in classpath:
                    jpype.addClassPath(entry)

    return jpype


def format_fission_error(error: BaseException) -> str:
    """Format a Python/Fission exception matching ``FissionProvider.formatError``."""
    payload = error_payload(error)
    return f"[{payload['code']}] {payload['message']}"


def _java_line_mappings(java: JavaBindings, mappings: Sequence[Dict[str, Any]]) -> Any:
    java_mappings = java.ArrayList()
    for mapping in mappings or ():
        java_addresses = java.ArrayList()
        for raw_address in mapping.get("addresses") or ():
            addr = int(raw_address, 16) if isinstance(raw_address, str) else int(raw_address)
            java_addresses.add(java.Long.valueOf(java.jlong(to_jlong(addr))))
        java_vars = java.ArrayList()
        for name in mapping.get("defined_variables") or ():
            java_vars.add(str(name))
        java_mappings.add(
            java.LineMapping(int(mapping["line_number"]), java_addresses, java_vars)
        )
    return java_mappings


def _empty_list(java: JavaBindings) -> Any:
    return java.ArrayList()


def select_functions(
    program: Any,
    mapper: Any,
    *,
    selectors: Sequence[str] = (),
    skip_external: bool = True,
    skip_thunks: bool = False,
    limit: Optional[int] = None,
) -> List[Tuple[str, int]]:
    """Return ordered ``(name, host_entry_offset)`` pairs matching the filters."""
    name_selectors = set()
    addr_selectors = set()
    for selector in selectors:
        parsed_addr = parse_address_selector(selector)
        if parsed_addr is not None:
            addr_selectors.add(parsed_addr & _UINT64_MASK)
        elif selector.strip():
            name_selectors.add(selector.strip())

    selected: List[Tuple[str, int]] = []
    iterator = program.getFunctionManager().getFunctions(True)
    while iterator.hasNext():
        func = iterator.next()
        if skip_external and func.isExternal():
            continue
        if skip_thunks and func.isThunk():
            continue
        name = str(func.getName())
        host_entry = from_jlong(func.getEntryPoint().getOffset())
        fission_entry = from_jlong(mapper.toFission(to_jlong(host_entry)))
        if name_selectors or addr_selectors:
            matched = (
                name in name_selectors
                or host_entry in addr_selectors
                or fission_entry in addr_selectors
            )
            if not matched:
                continue
        selected.append((name, host_entry))
        if limit is not None and len(selected) >= limit:
            break
    return selected


def build_comparison_record(
    java: JavaBindings,
    *,
    program_name: str,
    session_info: Dict[str, Any],
    binary_sha256: str,
    ghidra_version: str,
    mapper: Any,
    host_entry: int,
    fallback_name: str,
    ghidra_result: Any,
    fission_result: Optional[Dict[str, Any]],
    fission_error: Optional[str],
) -> Any:
    """Build a Java ``ComparisonResult`` using the extension's compare classes."""
    j_host_entry = java.jlong(to_jlong(host_entry))
    fission_entry = from_jlong(mapper.toFission(j_host_entry))
    j_fission_entry = java.jlong(to_jlong(fission_entry))

    if fission_result is not None:
        fission_code = str(fission_result.get("code") or "")
        java_mappings = _java_line_mappings(java, fission_result.get("line_mappings") or ())
        fission_line_addresses = java.SourceLines.fromFissionMappings(java_mappings)
        fission_lines = java.SourceLines.fromCode(fission_code, fission_line_addresses)
        fission_name = str(fission_result.get("name") or "")
        raw_addr = fission_result.get("address")
        fission_decompiled_entry = (
            int(raw_addr, 16)
            if isinstance(raw_addr, str)
            else int(raw_addr)
            if raw_addr is not None
            else fission_entry
        )
        fission_size = int(fission_result.get("size") or 0)
        code_language = fission_result.get("code_language")
        engine_used = fission_result.get("engine_used")
        fell_back = bool(fission_result.get("fell_back", False))
        fallback_reason = fission_result.get("fallback_reason")
    else:
        fission_code = ""
        fission_lines = _empty_list(java)
        fission_name = ""
        fission_decompiled_entry = fission_entry
        fission_size = 0
        code_language = None
        engine_used = None
        fell_back = False
        fallback_reason = None

    ghidra_ok = bool(ghidra_result.success())
    ghidra_lines = ghidra_result.lines() if ghidra_ok else _empty_list(java)
    ghidra_name_raw = str(ghidra_result.functionName() or "")
    ghidra_name = ghidra_name_raw if ghidra_name_raw.strip() else fallback_name
    raw_ghidra_entry = int(ghidra_result.functionEntry())
    ghidra_entry = host_entry if raw_ghidra_entry == -1 else from_jlong(raw_ghidra_entry)
    ghidra_size = int(ghidra_result.functionSize())
    ghidra_code = str(ghidra_result.code() or "")
    ghidra_error = None if ghidra_ok else str(ghidra_result.errorMessage() or "unknown error")

    identity = java.FunctionIdentity.evaluate(
        ghidra_name,
        java.jlong(to_jlong(ghidra_entry)),
        java.jlong(ghidra_size),
        fission_name,
        java.jlong(to_jlong(fission_decompiled_entry)),
        java.jlong(fission_size),
        j_fission_entry,
        fission_error,
    )
    metadata = java.ComparisonMetadata(
        program_name,
        str(session_info.get("format") or ""),
        str(session_info.get("arch") or ""),
        int(session_info.get("bits") or 0),
        binary_sha256,
        ghidra_version,
        session_info.get("sdk_version"),
        session_info.get("engine_version"),
        session_info.get("engine_commit"),
        code_language,
        engine_used,
        fell_back,
        fallback_reason,
    )
    return java.ComparisonResult.create(
        identity,
        j_host_entry,
        j_fission_entry,
        java.jlong(mapper.hostImageBase()),
        java.jlong(mapper.fissionImageBase()),
        metadata,
        ghidra_code,
        fission_code,
        ghidra_error,
        fission_error,
        ghidra_lines,
        fission_lines,
    )


def _summary_entry(comparison: Any, file_name: str) -> Dict[str, Any]:
    identity = comparison.identity()
    stats = comparison.stats()
    similarity_available = bool(comparison.similarityAvailable())
    warnings = [str(w) for w in identity.warnings()]
    ghidra_error = comparison.ghidraError()
    fission_error = comparison.fissionError()
    return {
        "name": str(comparison.functionName()),
        "ghidra_address": _hex_address(from_jlong(comparison.hostEntry())),
        "fission_address": _hex_address(from_jlong(comparison.fissionEntry())),
        "file": file_name,
        "ghidra_success": ghidra_error is None,
        "fission_success": fission_error is None,
        "ghidra_error": None if ghidra_error is None else str(ghidra_error),
        "fission_error": None if fission_error is None else str(fission_error),
        "identity_consistent": bool(identity.consistent()),
        "warnings": warnings,
        "alignment_algorithm": str(comparison.alignmentAlgorithm()),
        "ghidra_lines": int(stats.leftLines()),
        "fission_lines": int(stats.rightLines()),
        "equal_lines": int(stats.equalLines()),
        "changed_lines": int(stats.changedLines()),
        "similarity_available": similarity_available,
        "similarity": float(stats.similarity()) if similarity_available else None,
    }


def _aggregate_summary(
    *,
    program_name: str,
    binary_sha256: str,
    session_info: Dict[str, Any],
    ghidra_version: str,
    host_image_base: int,
    fission_image_base: int,
    entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    similarities = [e["similarity"] for e in entries if e["similarity_available"]]
    mean_similarity = sum(similarities) / len(similarities) if similarities else None
    return {
        "schema": BATCH_SUMMARY_SCHEMA,
        "tool": {"name": "fission-ghidra-pyghidra", "version": "0.1.0"},
        "program": {
            "name": program_name,
            "format": str(session_info.get("format") or ""),
            "arch": str(session_info.get("arch") or ""),
            "bits": int(session_info.get("bits") or 0),
            "binary_sha256": binary_sha256,
            "ghidra_image_base": _hex_address(host_image_base),
            "fission_image_base": _hex_address(fission_image_base),
        },
        "engines": {
            "ghidra": {"name": "Ghidra", "version": ghidra_version},
            "fission": {
                "name": "Fission",
                "sdk_version": session_info.get("sdk_version"),
                "engine_version": session_info.get("engine_version"),
                "engine_commit": session_info.get("engine_commit"),
            },
        },
        "totals": {
            "functions": len(entries),
            "both_succeeded": sum(
                1 for e in entries if e["ghidra_success"] and e["fission_success"]
            ),
            "ghidra_failed": sum(1 for e in entries if not e["ghidra_success"]),
            "fission_failed": sum(1 for e in entries if not e["fission_success"]),
            "identity_consistent": sum(1 for e in entries if e["identity_consistent"]),
            "identity_inconsistent": sum(
                1 for e in entries if not e["identity_consistent"]
            ),
            "similarity_available": len(similarities),
            "mean_similarity": mean_similarity,
        },
        "functions": entries,
    }


@dataclass
class BatchConfig:
    """Configuration for a headless Pyghidra batch comparison run."""

    binary_path: Path
    output_dir: Path
    functions: Sequence[str] = ()
    skip_external: bool = True
    skip_thunks: bool = False
    limit: Optional[int] = None
    fission_options: Dict[str, Any] = field(default_factory=dict)
    ghidra_install_dir: Optional[Path] = None
    classpath: Sequence[str] = ()
    project_dir: Optional[Path] = None
    project_name: str = "fission_batch"
    analyze: bool = True
    language: Optional[str] = None
    compiler: Optional[str] = None
    write_summary: bool = True
    verbose: bool = False


def compare_program(
    program: Any,
    output_dir: str | Path,
    java: JavaBindings,
    *,
    fission_session: Optional[BridgeSession] = None,
    session_info: Optional[Dict[str, Any]] = None,
    fission_options: Optional[Dict[str, Any]] = None,
    functions: Sequence[str] = (),
    skip_external: bool = True,
    skip_thunks: bool = False,
    limit: Optional[int] = None,
    write_summary: bool = True,
) -> Dict[str, Any]:
    """Compare selected functions of an already-open Ghidra ``Program``.

    Validates program identity with ``ProgramIdentityValidator.validate``,
    opens an in-process Fission session (unless an already-open session and
    its ``session_info`` are supplied), runs both decompilers, and writes one
    ``fission-ghidra-comparison/v1`` JSON file per function using
    ``ComparisonExporter.write``.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    validated = java.ProgramIdentityValidator.validate(program)
    validated_file = str(validated.path())
    binary_sha256 = str(validated.sha256())

    owns_session = fission_session is None
    session = BridgeSession() if owns_session else fission_session
    ghidra_decompiler = None
    try:
        if owns_session or not session.is_open:
            session_info = session.open(validated_file, fission_options or {})
        elif session_info is None:
            raise ValueError(
                "session_info is required when passing an already-open fission_session"
            )
        ghidra_image_base = from_jlong(program.getImageBase().getOffset())
        fission_image_base = int(str(session_info["image_base"]), 16)
        mapper = java.AddressMapper(
            java.jlong(to_jlong(ghidra_image_base)),
            java.jlong(to_jlong(fission_image_base)),
        )
        ghidra_version = str(java.GhidraEnvironment.versionString())
        program_name = str(program.getName())

        selected = select_functions(
            program,
            mapper,
            selectors=functions,
            skip_external=skip_external,
            skip_thunks=skip_thunks,
            limit=limit,
        )

        ghidra_decompiler = java.GhidraDecompilerService(program)
        entries: List[Dict[str, Any]] = []
        for func_name, host_entry in selected:
            fission_entry = from_jlong(mapper.toFission(java.jlong(to_jlong(host_entry))))
            fission_result: Optional[Dict[str, Any]] = None
            fission_error: Optional[str] = None
            try:
                fission_result = session.decompile(fission_entry)
            except BaseException as error:
                if isinstance(error, (KeyboardInterrupt, SystemExit)):
                    raise
                fission_error = format_fission_error(error)

            ghidra_result = ghidra_decompiler.decompile(java.jlong(to_jlong(host_entry)))
            comparison = build_comparison_record(
                java,
                program_name=program_name,
                session_info=session_info,
                binary_sha256=binary_sha256,
                ghidra_version=ghidra_version,
                mapper=mapper,
                host_entry=host_entry,
                fallback_name=func_name,
                ghidra_result=ghidra_result,
                fission_result=fission_result,
                fission_error=fission_error,
            )
            file_name = str(java.ComparisonExporter.suggestedFileName(comparison))
            target = (output_path / file_name).resolve()
            java.ComparisonExporter.write(comparison, java.Path.of(str(target)))
            entries.append(_summary_entry(comparison, file_name))

        summary = _aggregate_summary(
            program_name=program_name,
            binary_sha256=binary_sha256,
            session_info=session_info,
            ghidra_version=ghidra_version,
            host_image_base=ghidra_image_base,
            fission_image_base=fission_image_base,
            entries=entries,
        )
        if write_summary:
            summary_path = output_path / "summary.json"
            summary_path.write_text(
                json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        return summary
    finally:
        if ghidra_decompiler is not None:
            ghidra_decompiler.close()
        if owns_session:
            session.close()


def run_batch(config: BatchConfig) -> Dict[str, Any]:
    """Open ``config.binary_path`` with Pyghidra and export batch comparisons."""
    classpath = resolve_extension_classpath(
        config.classpath,
        ghidra_install_dir=config.ghidra_install_dir,
    )
    jpype = ensure_pyghidra_started(
        install_dir=config.ghidra_install_dir,
        classpath=classpath,
        verbose=config.verbose,
    )
    java = load_java_bindings(jpype)

    import pyghidra  # type: ignore

    binary = Path(config.binary_path).expanduser().resolve()
    if not binary.is_file():
        raise FileNotFoundError(f"binary file not found: {binary}")

    def _open_and_compare(project_dir: Path) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {
            "project_location": str(project_dir),
            "project_name": config.project_name,
            "analyze": config.analyze,
            "nested_project_location": False,
        }
        if config.language:
            kwargs["language"] = config.language
        if config.compiler:
            kwargs["compiler"] = config.compiler
        with pyghidra.open_program(str(binary), **kwargs) as flat_api:
            program = flat_api.getCurrentProgram()
            return compare_program(
                program,
                config.output_dir,
                java,
                fission_options=config.fission_options,
                functions=config.functions,
                skip_external=config.skip_external,
                skip_thunks=config.skip_thunks,
                limit=config.limit,
                write_summary=config.write_summary,
            )

    if config.project_dir is not None:
        project_dir = Path(config.project_dir).expanduser().resolve()
        project_dir.mkdir(parents=True, exist_ok=True)
        return _open_and_compare(project_dir)

    with tempfile.TemporaryDirectory(prefix="fission-pyghidra-") as tmp:
        return _open_and_compare(Path(tmp))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m fission_ghidra_bridge.pyghidra_batch",
        description=(
            "Batch-compare Ghidra and Fission decompilation using Pyghidra "
            "and export fission-ghidra-comparison/v1 JSON artifacts."
        ),
    )
    parser.add_argument("binary", type=Path, help="Path to the target binary file")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        required=True,
        help="Directory for per-function JSON artifacts (and summary.json)",
    )
    parser.add_argument(
        "-f",
        "--function",
        action="append",
        default=[],
        help="Function name or entry address (e.g. sum_bytes or 0x201470); repeatable",
    )
    parser.add_argument(
        "--include-external",
        action="store_true",
        help="Include external stub functions",
    )
    parser.add_argument(
        "--skip-thunks",
        action="store_true",
        help="Skip thunk functions",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of functions to compare",
    )
    parser.add_argument(
        "--fission-option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Fission AnalysisOptions override (repeatable)",
    )
    parser.add_argument(
        "--ghidra-install-dir",
        type=Path,
        default=None,
        help="Ghidra installation directory (defaults to GHIDRA_INSTALL_DIR)",
    )
    parser.add_argument(
        "--classpath",
        action="append",
        default=[],
        help="Extension JAR, lib/ directory, or classes directory for JPype (repeatable)",
    )
    parser.add_argument(
        "--project-dir",
        type=Path,
        default=None,
        help="Persistent Ghidra project directory (defaults to a temporary directory)",
    )
    parser.add_argument(
        "--project-name",
        default="fission_batch",
        help="Ghidra project name (default: fission_batch)",
    )
    parser.add_argument(
        "--no-analyze",
        action="store_true",
        help="Skip Ghidra auto-analysis when opening the program",
    )
    parser.add_argument("--language", default=None, help="Override Ghidra language ID")
    parser.add_argument("--compiler", default=None, help="Override Ghidra compiler spec ID")
    parser.add_argument(
        "--no-summary",
        action="store_true",
        help="Do not write summary.json into --output-dir",
    )
    parser.add_argument("--verbose", action="store_true", help="Verbose Pyghidra JVM startup")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.limit is not None and args.limit < 0:
        parser.error("--limit must be non-negative")
    try:
        fission_options = parse_fission_options(args.fission_option)
    except ValueError as error:
        parser.error(str(error))

    config = BatchConfig(
        binary_path=args.binary,
        output_dir=args.output_dir,
        functions=args.function,
        skip_external=not args.include_external,
        skip_thunks=args.skip_thunks,
        limit=args.limit,
        fission_options=fission_options,
        ghidra_install_dir=args.ghidra_install_dir,
        classpath=args.classpath,
        project_dir=args.project_dir,
        project_name=args.project_name,
        analyze=not args.no_analyze,
        language=args.language,
        compiler=args.compiler,
        write_summary=not args.no_summary,
        verbose=args.verbose,
    )
    try:
        summary = run_batch(config)
    except (PyGhidraIntegrationError, BridgeError, FileNotFoundError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    totals = summary["totals"]
    mean = totals["mean_similarity"]
    mean_text = "N/A" if mean is None else f"{mean:.4f}"
    print(
        f"Exported {totals['functions']} function comparison(s) to {config.output_dir} "
        f"(both_ok={totals['both_succeeded']}, ghidra_failed={totals['ghidra_failed']}, "
        f"fission_failed={totals['fission_failed']}, mean_similarity={mean_text})."
    )
    return 0


__all__ = [
    "BATCH_SUMMARY_SCHEMA",
    "BatchConfig",
    "JavaBindings",
    "PyGhidraIntegrationError",
    "compare_program",
    "ensure_pyghidra_started",
    "format_fission_error",
    "from_jlong",
    "load_java_bindings",
    "parse_address_selector",
    "parse_bool",
    "parse_fission_options",
    "resolve_extension_classpath",
    "run_batch",
    "select_functions",
    "to_jlong",
]


if __name__ == "__main__":
    raise SystemExit(main())
