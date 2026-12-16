# Ghidra/Fission Comparison

The **Fission Comparison** panel runs Ghidra's existing decompiler and the
Fission engine independently, then displays their outputs side by side for the
current function. It never replaces Ghidra's decompiler and never reimplements
Fission analysis in the plugin.

## Diff model

- Lines from each decompiler are converted to `SourceLine(lineNumber, text,
  addresses)` values. Leading/trailing blank lines are trimmed while original
  1-based source line numbers are preserved.
- `LineAligner` computes a Myers shortest-edit-script diff over trimmed line
  text (trailing whitespace ignored for equality). Adjacent deletions and
  insertions are paired into `changed` rows; leftover lines become
  `ghidra_only` (red) or `fission_only` (green).
- `changed` rows highlight the whole line (yellow) and compute a common prefix
  and suffix to highlight the differing middle segment.
- Myers trace arrays are bounded by a 32 MiB budget in addition to the
  4000-combined-line limit. Outputs exceeding either bound fall back to
  positional pairing; the artifact's `alignment.algorithm` records which path
  ran: `myers`, `positional_fallback_lines`, `positional_fallback_memory` or
  `empty`.

The highlighted difference is textual, not a proof of semantic equivalence.
Different type recovery, naming, casts or structuring can all produce
`changed` rows even when both outputs are valid.

## Function identity validation

Ghidra and Fission can detect different function boundaries. Before presenting
a comparison, `FunctionIdentity` checks:

- Fission's returned function address equals the mapped Ghidra entry address;
- Ghidra's function body size equals Fission's reported function size;
- function names are recorded (name differences are informational because
  generic prefixes such as `FUN_` and `sub_` are expected to differ).

A mismatch is shown as an identity warning above the comparison, sets
`comparison_status` to `identity_mismatch`, and is stored in the JSON artifact
under `function.warnings` and `function.identity_consistent`. Comparisons are
still shown so boundary differences can be inspected, but similarity is reported
as `N/A` and they are marked as not directly comparable.

## Engine failure states

Ghidra and Fission success/error states are preserved independently:

- The worker attempts Ghidra decompilation even if Fission fails and builds a
  partial comparison with whichever side succeeded.
- `engines.ghidra.success/error` and `engines.fission.success/error` are
  exported, and the panel marks a failed side and shows both error summaries.
- Fission fallback details are preserved in the artifact under
  `engines.fission.engine_used`, `fell_back` and `fallback_reason`, and a
  fallback warning is shown in the panel.
- A fatal Fission session error schedules session teardown asynchronously;
  running **Compare Current Function** (F8) starts a fresh session and retries.
- Superseded queued analysis tasks are cancelled with `Future.cancel(false)` in
  addition to generation checks. In-flight Ghidra decompilation is cooperatively
  cancelled via a `TaskMonitorAdapter` backed by `CancellationToken`; closing a
  session kills the bridge process to unblock active Fission requests.
- Executor queue policies are purpose-specific: analysis uses a bounded
  latest-wins queue (capacity 4, dropping the oldest queued request); close uses
  an unbounded queue so teardown is never discarded; export uses a bounded queue
  (capacity 4) that rejects overflow with a visible user warning instead of
  dropping a requested export. JSON export file writing runs on the background
  export executor.

## Statistics

Each comparison produces line-level counts:

| Field | Meaning |
|---|---|
| `ghidra_lines` / `leftLines` | Number of Ghidra source lines |
| `fission_lines` / `rightLines` | Number of Fission source lines |
| `equal_lines` | Rows with identical trimmed text |
| `changed_lines` | Paired rows with different text |
| `ghidra_only_lines` | Lines present only in Ghidra output |
| `fission_only_lines` | Lines present only in Fission output |
| `similarity_available` | `false` when either decompiler failed |
| `similarity` | `2 * equal_lines / (ghidra_lines + fission_lines)`; `1.0` when both are empty; `null` in JSON when unavailable |

When either engine fails, or when the function identity check detects a
boundary mismatch, similarity is shown as **N/A** in the panel and exported as
`null` with `similarity_available: false`; line counts remain available for
inspection. The top-level `comparison_status` is one of `valid`,
`identity_mismatch` or `engine_failure` (engine failure takes precedence). The
panel displays a compact form of these metrics above the two columns.

## Address synchronization

Both decompiler backends provide per-line address data:

- Ghidra: token `min`/`max` addresses grouped by `ClangLine` line number.
- Fission: `Decompilation.line_mappings` exposed by the bridge protocol.

Rows carry address spans for both sides. Clicking a row resolves a
Ghidra-space address (preferring the clicked side, mapping Fission addresses
through `AddressMapper` when needed) and navigates Ghidra to that address.
Cursor movement in Ghidra's listing highlights the row containing the current
address and updates the status line with
`Ghidra 0x... <-> Fission 0x...`.

## JSON artifact

The **Export Comparison JSON** toolbar action writes the current result using
the schema `fission-ghidra-comparison/v1` (deterministic key order, pretty
printed, UTF-8, trailing newline). Suggested filename:
`fission-compare-<function>-<ghidra-entry>.json`.

```json
{
  "schema": "fission-ghidra-comparison/v1",
  "comparison_status": "valid",
  "tool": {"name": "fission-ghidra", "version": "0.1.0"},
  "function": {
    "name": "sum_bytes",
    "ghidra_name": "sum_bytes",
    "fission_name": "sum_bytes",
    "ghidra_address": "0x201470",
    "fission_address": "0x201470",
    "fission_decompiled_address": "0x201470",
    "ghidra_size": 34,
    "fission_size": 34,
    "entry_matches": true,
    "size_matches": true,
    "name_matches": true,
    "identity_consistent": true,
    "warnings": []
  },
  "program": {
    "name": "ground_truth_fixture.elf",
    "format": "ELF64",
    "arch": "x86_64",
    "bits": 64,
    "binary_sha256": "2f05eb1886901dee85d0d534017d2b50a50410b846d1bee085aeb601a218be74",
    "ghidra_image_base": "0x200000",
    "fission_image_base": "0x200000"
  },
  "engines": {
    "ghidra": {
      "name": "Ghidra",
      "version": "12.2 (PUBLIC ...)",
      "success": true,
      "error": null
    },
    "fission": {
      "name": "Fission",
      "success": true,
      "error": null,
      "engine_version": "1.2.0",
      "engine_commit": "...",
      "sdk_version": "0.1.0",
      "code_language": "c",
      "engine_used": "rust_sleigh",
      "fell_back": false,
      "fallback_reason": null
    }
  },
  "alignment": {
    "algorithm": "myers",
    "max_lines_for_myers": 4000,
    "max_trace_bytes": 33554432
  },
  "stats": {
    "ghidra_lines": 17,
    "fission_lines": 24,
    "equal_lines": 3,
    "changed_lines": 13,
    "ghidra_only_lines": 1,
    "fission_only_lines": 8,
    "similarity_available": true,
    "similarity": 0.14634146341463414
  },
  "ghidra_code": "...",
  "fission_code": "...",
  "rows": [
    {
      "index": 0,
      "kind": "changed",
      "ghidra": {
        "line": 2,
        "text": "int sum_bytes(long param_1,uint param_2)",
        "addresses": [{"start": "0x201470", "end": "0x201470"}]
      },
      "fission": {
        "line": 1,
        "text": "uint sum_bytes(uchar * param_1, uint param_2)",
        "addresses": [{"start": "0x201470", "end": "0x201470"}]
      }
    }
  ]
}
```

`rows[].kind` is one of `equal`, `changed`, `left_only`, `right_only`.
`ghidra`/`fission` are `null` for missing sides. Each side includes its
original line number, text and address spans (`start`/`end` inclusive,
hexadecimal).

## Regression and research use

- Store exported JSON files under a corpus directory keyed by binary and
  function for deterministic before/after comparisons.
- Diff artifacts across Fission commits to track changes in alignment,
  similarity and specific changed lines.
- Artifacts include both engine versions/commits, Ghidra version, binary
  SHA-256, image bases, alignment algorithm and function identity/failure
  status so results are attributable to exact inputs and can skip invalid
  comparisons in regression tooling.
- Address maps in the artifact allow reproducing source-to-address navigation
  without rerunning the GUI.

## Limitations

- Comparison is line-oriented text diffing; it does not yet normalize types,
  identifiers or casts, and does not claim semantic equivalence.
- Inline highlights use prefix/suffix matching rather than token-level diff.
- Ghidra output can vary with Ghidra version/settings; the artifact records the
  tool version but not all Ghidra decompiler options.
- In-memory Ghidra byte patches that do not alter the backing file are not
  detected as an identity mismatch yet (see `docs/ARCHITECTURE.md`).
