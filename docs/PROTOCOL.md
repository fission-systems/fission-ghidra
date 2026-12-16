# Bridge Protocol v1

The Fission bridge is a child process launched as:

```text
<python> -u -m fission_ghidra_bridge
```

with `PYTHONPATH` including the directory that contains the
`fission_ghidra_bridge` package.

## Framing

- UTF-8 JSON, one object per line, over stdin/stdout.
- stdout is reserved for protocol responses. Diagnostics and tracebacks go to
  stderr.
- Each request is:

  ```json
  {"id": 1, "method": "open", "params": {"path": "/abs/path/binary"}}
  ```

- Each response echoes the id:

  ```json
  {"id": 1, "ok": true, "result": {"format": "ELF64"}}
  ```

  or:

  ```json
  {"id": 1, "ok": false, "error": {"code": "binary_load_error", "message": "..."}}
  ```

- Requests are handled sequentially by the bridge. In-flight requests may be
  multiplexed by id at the transport level, but hosts normally keep one
  session process per program.

## Addresses

All addresses in the protocol are unsigned lowercase hexadecimal strings with
a `0x` prefix (for example `"0x201470"` or `"0xffffffff80000000"`). The host
maps between its own address space and Fission's virtual address space.

## Methods

### `handshake`

Reports protocol and SDK identity. Must be called before `open`.

Result:

```json
{
  "protocol_version": 1,
  "bridge_version": "0.1.0",
  "python_version": "3.12.1",
  "sdk": {
    "available": true,
    "compatible": true,
    "version": "0.1.0",
    "engine_version": "1.2.0",
    "engine_commit": "bfcb9488ccfb412b793997202ea73814d2d739b5",
    "compatibility_message": null
  }
}
```

If `fission-python` is missing or incompatible, `sdk.available` and/or
`sdk.compatible` are false and `compatibility_message` explains why. `open`
fails with `sdk_unavailable` or `incompatible_sdk` in that state.

### `ping`

Returns `{"pong": true}`.

### `open`

Params:

```json
{
  "path": "/abs/path/binary",
  "options": {
    "output_language": "c",
    "prehir": false
  }
}
```

- `path` is required and must be a non-empty string.
- `options` is optional. Allowed keys: `output_language`, `prehir`,
  `decompile_timeout_ms`, `include_nonuser_functions`. Unknown keys are
  rejected with `invalid_params`; invalid SDK values with `invalid_option`.
- Only one session may be open per bridge process. A second `open` returns
  `session_already_open`; call `close` first.

Result:

```json
{
  "path": "/abs/path/binary",
  "format": "ELF64",
  "arch": "x86_64",
  "bits": 64,
  "endian": "little",
  "processor": "x86",
  "language": "x86:LE:64:default",
  "image_base": "0x200000",
  "entry_point": "0x201690",
  "size": 3360,
  "section_count": 10,
  "function_count": 21,
  "sdk_version": "0.1.0",
  "engine_version": "1.2.0",
  "engine_commit": "bfcb9488ccfb412b793997202ea73814d2d739b5"
}
```

### `decompile`

Params:

```json
{"address": "0x201470"}
```

`address` is a Fission virtual address. The host must map its own address
before sending this request.

Result:

```json
{
  "address": "0x201470",
  "name": "sum_bytes",
  "size": 34,
  "code": "uint sum_bytes(...) { ... }",
  "code_language": "c",
  "engine_used": "rust_sleigh",
  "fell_back": false,
  "fallback_reason": null,
  "code_prehir": null,
  "line_mappings": [
    {
      "line_number": 9,
      "addresses": ["0x201470"],
      "defined_variables": []
    }
  ]
}
```

`line_mappings` is additive in protocol v1. Each entry maps a 1-based source
line number to zero or more Fission virtual addresses and optional defined
variable names. Hosts use it for comparison alignment and address-synchronized
navigation.

### `close`

Closes the active SDK session, if any. Returns `{"closed": true}`. The bridge
process remains alive and can be used for another `open`.

### `shutdown`

Closes the active SDK session, returns `{"shutdown": true}`, and exits the
process with status 0.

## Error codes

| Code | Meaning |
|---|---|
| `invalid_request` | Malformed JSON, missing/invalid envelope fields |
| `invalid_params` | Missing or invalid method parameters |
| `unknown_method` | Unknown method name |
| `sdk_unavailable` | `fission-python` is not importable |
| `incompatible_sdk` | SDK outside supported range or missing API |
| `binary_load_error` | File read/format/parse failure |
| `binary_closed` | Session already closed |
| `invalid_address` | Unparseable or invalid address |
| `function_not_found` | Requested function does not exist |
| `decompilation_error` | Decompilation failed |
| `analysis_timeout` | Decompilation timed out |
| `invalid_option` | Invalid analysis option value |
| `session_not_open` | `decompile` called before `open` |
| `session_already_open` | `open` called while a session is active |
| `internal_error` | Unexpected bridge/SDK error |

Transport-level failures (`bridge_closed`, `bridge_io_error`, `timeout`,
`interrupted`, `python_unavailable`, `bridge_not_found`) are generated on the
host side. Host program validation can additionally report `no_program`,
`program_closed`, `program_file_unavailable`, `program_identity_unverified`,
`program_file_changed`, and `program_validation_failed` before the protocol is
started.

## Versioning

`protocol_version` is an integer. Any incompatible change to request/response
shapes, method semantics, or error codes increments it. The host rejects
unexpected versions with `incompatible_protocol` before opening a binary.
