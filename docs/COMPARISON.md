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
- Outputs larger than 4000 combined lines fall back to positional pairing to
  keep memory bounded; this is recorded as a line-level comparison only.

The highlighted difference is textual, not a proof of semantic equivalence.
Different type recovery, naming, casts or structuring can all produce
`changed` rows even when both outputs are valid.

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
| `similarity` | `2 * equal_lines / (ghidra_lines + fission_lines)`; `1.0` when both are empty |

The panel displays a compact form of these metrics above the two columns.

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
  "tool": {"name": "fission-ghidra", "version": "0.1.0"},
  "function": {
    "name": "sum_bytes",
    "ghidra_address": "0x201470",
    "fission_address": "0x201470"
  },
  "program": {
    "name": "ground_truth_fixture.elf",
    "format": "ELF64",
    "arch": "x86_64",
    "bits": 64,
    "ghidra_image_base": "0x200000",
    "fission_image_base": "0x200000"
  },
  "engines": {
    "ghidra": {"name": "Ghidra", "error": null},
    "fission": {
      "name": "Fission",
      "engine_version": "1.2.0",
      "engine_commit": "...",
      "sdk_version": "0.1.0",
      "code_language": "c"
    }
  },
  "stats": {
    "ghidra_lines": 17,
    "fission_lines": 24,
    "equal_lines": 3,
    "changed_lines": 13,
    "ghidra_only_lines": 1,
    "fission_only_lines": 8,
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
- Artifacts include both engine versions/commits and image bases so results are
  attributable to exact inputs.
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
