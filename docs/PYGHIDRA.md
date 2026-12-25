# Pyghidra Headless Batch Integration

`fission_ghidra_bridge.pyghidra_batch` provides a headless batch runner for
comparing Ghidra and Fission decompilation across selected or all functions of
a binary and exporting `fission-ghidra-comparison/v1` JSON artifacts.

## Why hybrid (in-process SDK + Java `compare` via JPype)?

The GUI extension keeps Python in a separate child process so SDK crashes
cannot bring down Ghidra. For headless batch runs, regression suites, and
research scripts, `pyghidra_batch` takes a different trade-off:

- **`fission-python` runs in-process** via `BridgeSession` (no child bridge
  subprocess overhead, while keeping the exact same `sdk_status()`
  compatibility check and `ALLOWED_OPEN_OPTIONS` validation).
- **Existing Java extension classes are reused via JPype**
  (`ProgramIdentityValidator`, `GhidraDecompilerService`, `GhidraEnvironment`,
  `AddressMapper`, `SourceLines`, `FunctionIdentity`, `ComparisonMetadata`,
  `ComparisonResult`, `ComparisonExporter`).
- There is **zero duplication** of Myers alignment, function-identity checks,
  or `fission-ghidra-comparison/v1` JSON serialization.
- `pyghidra` and `jpype1` are imported lazily and remain optional; the core
  JSON-lines bridge package has no dependency on them.

## Requirements

- Ghidra 12.2 (JDK 25+)
- Python 3.9+ with:
  - `fission-python>=0.1.0,<0.2.0`
  - `pyghidra` (which installs `jpype1`)
- Built `fission-ghidra` extension classes or JAR (either built in-tree with
  `gradlew -p . buildExtension`, installed under
  `$GHIDRA_INSTALL_DIR/Ghidra/Extensions/fission-ghidra`, or passed via
  `--classpath` / `FISSION_GHIDRA_CLASSPATH`).

## CLI usage

Compare all non-external functions in a binary:

```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC \
PYTHONPATH=python \
python3 -m fission_ghidra_bridge.pyghidra_batch \
    tests/fixtures/elf_x64_ground_truth.elf \
    --output-dir out/compare
```

Compare specific functions by name or entry address (Ghidra or mapped Fission
address):

```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC \
PYTHONPATH=python \
python3 -m fission_ghidra_bridge.pyghidra_batch \
    tests/fixtures/elf_x64_ground_truth.elf \
    --function sum_bytes \
    --function 0x201470 \
    --skip-thunks \
    --fission-option output_language=c \
    --output-dir out/compare
```

### Useful flags

| Flag | Description |
|---|---|
| `-o`, `--output-dir DIR` | Output directory for per-function JSON artifacts and `summary.json` |
| `-f`, `--function NAME\|ADDR` | Repeatable filter matching function name, Ghidra entry, or mapped Fission entry |
| `--skip-thunks` | Skip thunk functions |
| `--include-external` | Include external stub functions (skipped by default) |
| `--limit N` | Stop after comparing `N` matched functions |
| `--fission-option KEY=VALUE` | Forward an allowed `AnalysisOptions` key (`output_language`, `prehir`, `decompile_timeout_ms`, `include_nonuser_functions`) |
| `--ghidra-install-dir DIR` | Override `GHIDRA_INSTALL_DIR` |
| `--classpath PATH` | Extension JAR, `lib/` dir, or Gradle classes dir (repeatable; overrides `FISSION_GHIDRA_CLASSPATH`) |
| `--project-dir DIR` | Use a persistent Ghidra project directory instead of a temporary one |
| `--no-analyze` | Skip Ghidra auto-analysis when opening an already-analyzed project |
| `--language ID` / `--compiler ID` | Override Ghidra loader language/compiler spec |
| `--no-summary` | Omit `summary.json` and write only per-function artifacts |

## Outputs

- Per-function files named by `ComparisonExporter.suggestedFileName(...)`:
  `fission-compare-<name>-<ghidra-entry>.json` using the exact
  [`fission-ghidra-comparison/v1`](COMPARISON.md#json-artifact) schema.
- `summary.json` (`fission-ghidra-batch-summary/v1`): aggregate totals
  (`functions`, `both_succeeded`, `ghidra_failed`, `fission_failed`,
  `identity_consistent`, `identity_inconsistent`, `similarity_available`,
  `mean_similarity`), program/engine identity, and one compact entry per
  exported function.

If Fission fails on a function while Ghidra succeeds (or vice versa), the
partial comparison is still exported with `similarity_available: false` and
`similarity: null`, matching the GUI plugin behavior.

## Python API

```python
from pathlib import Path
from fission_ghidra_bridge.pyghidra_batch import BatchConfig, run_batch

summary = run_batch(
    BatchConfig(
        binary_path=Path("tests/fixtures/elf_x64_ground_truth.elf"),
        output_dir=Path("out/compare"),
        functions=["sum_bytes"],
        ghidra_install_dir=Path("/path/to/ghidra_12.2_PUBLIC"),
    )
)
print(summary["totals"])
```

For scripts already running inside Pyghidra (`pyghidra.started() == True`), call
`load_java_bindings(jpype)` and `compare_program(program, output_dir, java, ...)`
directly against the active `Program`.
