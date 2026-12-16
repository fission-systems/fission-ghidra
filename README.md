# fission-ghidra

[![CI](https://github.com/fission-systems/fission-ghidra/actions/workflows/ci.yml/badge.svg)](https://github.com/fission-systems/fission-ghidra/actions/workflows/ci.yml)

Official Ghidra extension integrating the [Fission](https://github.com/fission-systems/Fission)
analysis and decompilation engine.

Fission runs as an independent analysis engine: Ghidra owns its UI and program
model, while a separate Python bridge process uses the
[`fission-python`](https://github.com/fission-systems/fission-python) SDK. The
extension never duplicates Fission algorithms and never modifies or replaces
Ghidra's own decompiler.

## Status

**P0 (initial integration):** the extension builds, starts a Fission session
for the active program, maps Ghidra addresses to Fission virtual addresses, and
shows Fission decompilation for the current function in a dedicated panel.
Program files are verified against Ghidra's recorded import hash before a
session starts, process teardown runs off the Swing event thread, and queued
stale analysis requests are skipped.

| Phase | Feature | Status |
|---|---|---|
| P0 | Ghidra extension scaffold and SDK bridge | Done |
| P0 | Binary session and address mapping | Done |
| P0 | Fission decompilation result panel | Done |
| P1 | Ghidra/Fission decompilation comparison | Planned |
| P1 | PreHIR viewer | Planned |
| P1 | P-code IR viewer | Planned |
| P1 | CFG viewer | Planned |
| P2 | Analysis performance and diagnostics panel | Planned |
| P2 | Function name and symbol synchronization | Planned |

## Architecture

```text
Ghidra UI (Swing / EDT)
        |
        v
FissionPlugin / FissionProvider / FissionResultPanel   (Ghidra host code)
        |
        v
GhidraFissionSession + AddressMapper                   (Ghidra binding)
        |
        v
FissionClient + FissionBridge                          (host-agnostic client)
        |  JSON-lines over stdin/stdout, separate process
        v
fission_ghidra_bridge (Python)  ->  fission-python SDK  ->  Fission Rust engine
```

- **Process isolation.** Python crashes, hangs and SDK failures are isolated in
  a child process. The plugin reports structured errors in the panel and can
  start a fresh session on retry.
- **No JNI.** The Java side only frames JSON-lines RPC and manages the process.
- **Threading.** Bridge/analysis work runs on a single background executor;
  Swing updates happen on the event thread and stale responses are discarded by
  generation checks.
- **Program identity validation.** Before starting Python, the plugin checks
  that the program is backed by a readable local file whose SHA-256/MD5 matches
  the hash Ghidra recorded at import and refuses unverifiable programs.
- **Address mapping.** Ghidra program addresses and Fission virtual addresses
  are mapped by image-base-relative offset, so rebased imports work as well as
  identical-base imports.
- **Compatibility.** The bridge handshake exchanges protocol version, bridge
  version, Python version, SDK version and Fission engine identity. The plugin
  refuses incompatible protocols or SDK versions instead of guessing.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details and
[docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire protocol.

## Requirements

- Ghidra 12.2 (build 20261016), which requires JDK 25 or newer. Built and
  tested against Ghidra 12.2 with OpenJDK 27.0.1.1.
- Python 3.9+ with `fission-python` in the supported compatibility range
  (`>=0.1.0,<0.2.0`; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#compatibility)).
- Network access is not required at runtime.

## Build

Set `GHIDRA_INSTALL_DIR` and use Ghidra's Gradle wrapper:

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
export JAVA_HOME=/path/to/jdk-25-or-newer
"$GHIDRA_INSTALL_DIR/support/gradle/gradlew" -p . buildExtension
```

The extension archive is written to `dist/`:

```text
dist/ghidra_12.2_PUBLIC_<date>_fission-ghidra.zip
```

The archive contains the Java extension jar and the bundled
`python/fission_ghidra_bridge` package.

## Install and configure

1. Install `fission-python` into the Python environment you want the extension
   to use:

   ```bash
   python3 -m pip install fission-python
   ```

2. In Ghidra, install the extension archive via **File -> Install Extensions**
   (or extract it into `$GHIDRA_INSTALL_DIR/Ghidra/Extensions/fission-ghidra`)
   and restart Ghidra.

3. Enable **Fission -> Fission Decompiler** in **File -> Configure**.

4. If the Python environment is not discovered from `python3` on `PATH`, set:

   ```bash
   export FISSION_GHIDRA_PYTHON=/path/to/python
   ```

   Optional overrides:
   - `FISSION_GHIDRA_BRIDGE_HOME`: directory containing `fission_ghidra_bridge`
     (normally auto-detected from the installed extension).
   - Java system properties `fission.ghidra.python` and
     `fission.ghidra.bridgeHome` take precedence over the environment variables.

On macOS, launching Ghidra from a terminal after exporting the variables is the
simplest way to ensure the extension sees them.

## Usage

1. Open a program imported from a local binary file. The **Fission Decompiler**
   panel starts a Fission session for the active program.
2. Place the cursor inside a function. The panel shows the Fission
   decompilation for that function (the function is resolved in Ghidra and its
   address is mapped to Fission).
3. Use the panel's refresh action or press **F8** to decompile the current
   function again or to retry after an error.
4. Selecting a different function triggers decompilation automatically.

The panel header shows the Ghidra function address and, when it differs, the
mapped Fission address. The status line shows the output language, Fission
engine version/commit, SDK version and any fallback reason.

## CI and release

- `.github/workflows/ci.yml` runs on pushes to `main`, pull requests and manual
  dispatches: Python bridge tests, extension build against Ghidra 12.2, Java
  client integration tests, Ghidra headless integration tests, and extension
  ZIP artifact upload.
- `.github/workflows/release.yml` runs on published GitHub releases (and manual
  dispatch), runs the same validation, generates `SHA256SUMS`, uploads build
  artifacts, and attaches the extension ZIP plus checksum file to the release.

## Development

Repository layout:

```text
build.gradle, extension.properties   Ghidra extension metadata
src/main/java/fission/ghidra/
  client/                            host-agnostic bridge client (no Ghidra imports)
  host/                              Ghidra <-> Fission binding and address mapping
  plugin/                            Swing panel, provider, plugin entry point
python/fission_ghidra_bridge/        JSON-lines bridge process using fission-python
python/tests/                        bridge and compatibility tests
tests/java/                          host-agnostic Java client integration tests
tests/fixtures/                      checked-in ELF/Mach-O test fixtures
docs/                                architecture, protocol, roadmap
scripts/test-java.sh                 runs the Java integration tests
```

Run the Python bridge tests:

```bash
PYTHONPATH=python python3 -m unittest discover -s python/tests -v
```

Build, then run the Java client integration tests with a Python containing
`fission-python`:

```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra \
FISSION_TEST_PYTHON=/path/to/python \
scripts/test-java.sh
```

Optional end-to-end check against a real Ghidra installation (temporarily
installs the built archive, imports the ELF fixture headlessly, verifies plugin
discovery/address mapping/decompilation, then removes the temporary extension):

```bash
GHIDRA_INSTALL_DIR=/path/to/ghidra \
FISSION_TEST_PYTHON=/path/to/python \
scripts/test-ghidra-headless.sh
```

## Development principles

1. Do not reimplement Fission analysis algorithms in the plugin; always call
   the SDK.
2. Do not modify or replace Ghidra's existing decompiler.
3. Separate the UI thread from analysis work.
4. Manage `fission-python` version compatibility explicitly via handshake
   checks and a documented supported range.
5. Keep host-specific code (`fission.ghidra.host`, `fission.ghidra.plugin`)
   separate from reusable SDK integration code (`fission.ghidra.client` and the
   Python bridge).

## License

Apache-2.0. See [LICENSE](LICENSE).
