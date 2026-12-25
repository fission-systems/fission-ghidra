# Roadmap

Ghidra is one GUI front end for Fission; Fission remains CLI-first and owns all
analysis and decompilation behavior.

| Phase | Feature | Status | Notes |
|---|---|---|---|
| P0 | Ghidra extension scaffold and SDK bridge | Done | Gradle extension archive, process-isolated Python bridge over JSON-lines |
| P0 | Binary session and address mapping | Done | One session per program, image-base-relative mapping |
| P0 | Fission decompilation result panel | Done | Dedicated dockable panel, auto-decompile on function change, F8 retry |
| P1 | Ghidra/Fission decompilation comparison | Done | Side-by-side aligned view using Ghidra's existing decompiler; no replacement |
| P1 | Line alignment and diff highlighting | Done | Myers line diff, inline prefix/suffix changes, one-sided row highlighting |
| P1 | Per-function difference statistics and export | Done | Line stats/similarity plus deterministic JSON artifact export |
| P1 | Ghidra <-> Fission address navigation sync | Done | Line-to-address maps from both decompilers; click and cursor sync |
| P1 | Pyghidra headless batch comparison/export | Done | Hybrid in-process `fission-python` + JPype reuse of Java `compare`/`host` classes |
| P1 | PreHIR viewer | Planned | Requires `prehir` output in `decompile` result display |
| P1 | P-code IR viewer | Planned | Uses SDK IR model; host must not invent IR |
| P1 | CFG viewer | Planned | Uses SDK CFG model |
| P2 | Analysis performance and diagnostics panel | Planned | Session/cache stats, request timing, engine identity |
| P2 | Function name and symbol synchronization | Planned | Explicit, transaction-backed; never silent mutation |

P0 intentionally keeps the scope small: show Fission's decompilation for the
current function from a clean, isolated integration.

P0 hardening (completed): process teardown off the Swing event thread,
latest-wins skipping of queued stale analysis requests, program file identity
validation against Ghidra's recorded hash, and GitHub Actions CI plus release
archive automation.
