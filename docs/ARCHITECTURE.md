# Architecture

## Goals

- Use Fission's analysis and decompilation engine from Ghidra without
  reimplementing any analysis logic in Java.
- Keep Ghidra's UI, listing, program model and built-in decompiler untouched.
- Isolate Python/SDK failures from the Ghidra process.
- Keep the integration reusable by other hosts where possible.

## Components

| Layer | Package / path | Responsibility |
|---|---|---|
| Ghidra UI | `fission.ghidra.plugin` | Plugin entry point, events, comparison panel, diff rendering, actions |
| Comparison model | `fission.ghidra.compare` | Myers line alignment, inline ranges, stats, address row lookup, JSON exporter |
| Ghidra binding | `fission.ghidra.host` | Program validation, `GhidraFissionSession`, Ghidra `DecompInterface` wrapper |
| Host-agnostic client | `fission.ghidra.client` | Process lifecycle, JSON-lines RPC, records, `AddressMapper` |
| Python bridge | `python/fission_ghidra_bridge` | Protocol dispatch, SDK compatibility check, `fission.Binary` session |
| Fission SDK | `fission-python` / Fission Rust engine | Loading, analysis, IR/CFG, decompilation |

`fission.ghidra.client` and the Python bridge contain no Ghidra imports. They
could be moved into a shared SDK integration module or reused by another host
without changing the protocol or analysis path.

## Session lifecycle

1. Ghidra activates a program (`programActivated`).
2. `FissionProvider` discards the previous generation and submits session
   creation to its single background executor.
3. On the worker thread, `GhidraFissionSession.open(program)`:
   - runs `ProgramIdentityValidator` to verify the program is open, backed by a
     readable local file, and that the file's SHA-256 (or legacy MD5) matches
     the hash Ghidra recorded at import; unverifiable/changed files are rejected
     before any Python process is started;
   - starts a Python process (`python -u -m fission_ghidra_bridge`) with the
     bundled package on `PYTHONPATH`;
   - performs the `handshake` request, rejecting incompatible protocol or SDK
     versions;
   - opens the file with `fission.load` via the `open` request;
   - creates an `AddressMapper` from Ghidra's image base to Fission's reported
     image base;
   - creates a read-only `GhidraDecompilerService` wrapping Ghidra's existing
     `DecompInterface` (never replacing Ghidra's decompiler).
4. The result is delivered to the Swing event thread; a generation check drops
   results for programs that are no longer current. Stale sessions are closed
   asynchronously on a dedicated close thread.
5. On `programClosed` or plugin disposal, the session/client is handed to the
   close executor and the child process is terminated without blocking Swing.

One program uses one bridge process and one Fission session. This keeps failure
containment simple and guarantees no cross-program state leaks.

## Address mapping

Ghidra and Fission both map the same file bytes, but may choose different image
bases (for example after rebasing a Mach-O or PIE image). Mapping preserves the
offset from the image base:

```text
fissionAddr = hostAddr - hostImageBase + fissionImageBase
hostAddr    = fissionAddr - fissionImageBase + hostImageBase
```

`AddressMapper` treats addresses as unsigned 64-bit values and the protocol
carries them as `"0x..."` strings, avoiding JavaScript-style numeric precision
issues and signed/unsigned ambiguity.

Limitations for P0:

- Mapping assumes Ghidra's loaded memory layout matches Fission's layout at the
  same image-relative offsets. Manually overlaid/relocated programs, modified
  memory blocks, or statically unpacked images whose Fission layout differs from
  Ghidra's loaded image are not validated yet.
- Programs not backed by a local file on disk are rejected with
  `program_file_unavailable`.

## Threading model

- **Swing event thread:** all plugin state (`currentProgram`, session
  reference, current function, panel widgets). UI updates only happen here.
- **Fission-Analysis thread (single-thread, bounded latest-wins queue 4):**
  session start, every Fission `decompile` RPC and the paired Ghidra
  decompilation. Requests are serialized; generation and cancellation checks
  run between Fission and Ghidra work so a superseded request skips the second
  decompiler. In-flight Ghidra decompilation receives a cooperative
  `CancellationToken` monitor.
- **Fission-Close thread (single-thread, unbounded preserving queue):** all
  session and process teardown, including the Ghidra decompiler process, stale
  sessions and plugin disposal, so process waits never block the Swing event
  thread and teardown is never discarded.
- **Fission-Export thread (single-thread, bounded queue 4, reject-on-full):**
  writes JSON comparison artifacts off the UI thread, reports status back to
  Swing, and warns the user instead of dropping a requested export when full.
- **Bridge reader thread:** reads JSON-lines responses from Python stdout and
  completes per-request futures by id.
- **Bridge stderr thread:** drains stderr into a bounded tail buffer for
  diagnostics, so the child process can never block on a full stderr pipe.

Queue policies differ by purpose: analysis drops the oldest queued request to
keep the newest, close preserves every teardown task, and export rejects
overflow so the user is notified. Pending futures are cancelled explicitly when
superseded. Fission SDK decompilation itself has no cancellation API, so
cancellation of that stage is cooperative at the host boundary and process
teardown is used to unblock active requests on program close or plugin
disposal. Ghidra cancellation is tested at the monitor boundary (token ->
`TaskMonitorAdapter`) and for pre-cancelled decompilation in the headless suite.

Each attach and decompile request carries a monotonically increasing
generation. Superseded queued tasks are cancelled and also check their
generation before touching either decompiler, so they are skipped instead of
delaying the latest one. Responses that arrive after the program changed, the
cursor moved to another function, or the plugin was disposed are ignored.
Repeated cursor events for the same function are coalesced. Program close and
plugin disposal cancel pending tasks and tear down the active session
asynchronously (killing the bridge process unblocks any active request). The UI
thread never blocks on file hashing, Python/SDK work, Ghidra decompilation,
diffing or process teardown.

## Comparison pipeline

1. The analysis thread gets Fission's `Decompilation` including
   `line_mappings`, then Ghidra's `DecompileResults` C text and token markup.
2. Ghidra token addresses are grouped by `ClangLine` number; Fission line
   mappings are normalized into `AddressSpan`s. Both sides become ordered
   `SourceLine` lists.
3. `FunctionIdentity` compares Ghidra's function entry/size against Fission's
   returned function address/size and records warnings if the engines selected
   different functions or boundaries.
4. `LineAligner` runs a Myers line diff bounded by both 4000 combined lines and
   a 32 MiB trace memory budget (positional fallback otherwise), pairs adjacent
   removals/insertions into changed rows, computes prefix/suffix inline ranges
   and line-level stats, and reports the algorithm used.
5. Ghidra and Fission success/error states are kept independently; a Fission
   failure still allows a partial comparison with Ghidra output and is exported
   as a per-engine failure state.
6. `FissionComparisonPanel` renders aligned rows in two synchronized
   `DiffCodeView` columns with row/inline highlights, line-number gutters and
   identity warnings.
7. Each row retains both sides' address spans. Clicking a row resolves a
   Ghidra-space address (mapping Fission addresses through `AddressMapper`) and
   calls `ProgramPlugin.goTo`; listing cursor movement highlights the matching
   row. `ComparisonExporter` serializes the result as deterministic JSON with
   Ghidra version, binary SHA-256, alignment algorithm, identity warnings and
   per-engine success/error fields.

## Program identity validation

Fission analyzes the original file path recorded by Ghidra, not a serialized
copy of the in-memory program. `ProgramIdentityValidator` rejects states where
that identity is not guaranteed:

| Error code | Condition |
|---|---|
| `program_closed` | The Ghidra program is already closed |
| `program_file_unavailable` | Executable path is empty, missing, unreadable or not a regular file |
| `program_identity_unverified` | Ghidra recorded neither SHA-256 nor MD5 at import |
| `program_file_changed` | Current file hash differs from Ghidra's recorded hash |

File hashing and validation run on the background analysis thread before the
Python bridge is spawned. In-memory Ghidra byte patches that do not alter the
backing file are not detected as a separate identity mismatch yet; this remains
a limitation for P1.

## Failure isolation

- Bridge write/read failures and process exit complete pending futures with a
  `BridgeException` (`bridge_closed`, `bridge_io_error`, etc.).
- A request timeout kills the child process to avoid late-response
  desynchronization and reports `timeout`.
- A fatal session error closes the session and shows the error in the panel; the
  toolbar action (F8) starts a fresh session and retries the current function.
- Malformed bridge stdout lines are logged and ignored; bridge diagnostics must
  go to stderr.

## Compatibility

The bridge protocol and SDK range are versioned explicitly.

| Item | Current value |
|---|---|
| Target Ghidra | `12.2` (build `20261016`, JDK 25+) |
| Extension version | `0.1.0` |
| Bridge protocol | `1` |
| Supported `fission-python` | `>=0.1.0,<0.2.0` |
| Required SDK API | `fission.load`, `AnalysisOptions`, `Binary.decompile`, `parse_address`, `InvalidAddressError` |
| Engine identity | reported by SDK; recorded in session panel/status |

`handshake` reports protocol version, bridge version, Python version and SDK
identity (`version`, `engine_version`, `engine_commit`, compatibility status and
message). Java verifies `protocol_version == 1` and the bridge verifies the SDK
range and required symbols. Bumping either range requires updating
`python/fission_ghidra_bridge/protocol.py`, `FissionClient`,
`docs/PROTOCOL.md`, `docs/ARCHITECTURE.md`, and the tests together.
