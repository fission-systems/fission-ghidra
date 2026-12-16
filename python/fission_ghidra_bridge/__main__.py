"""Entry point for ``python -m fission_ghidra_bridge``."""

from __future__ import annotations

import sys

from .server import BridgeServer, encode_response


def main() -> int:
    # All protocol traffic is UTF-8 JSON on dedicated lines. Never write
    # diagnostics to stdout; the host parses it as protocol data.
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="strict")
            if stream is sys.stdout:
                reconfigure(newline="\n")

    server = BridgeServer()
    try:
        while not server.should_exit:
            line = sys.stdin.readline()
            if line == "":
                break
            if not line.strip():
                continue
            response, _ = server.handle_line(line)
            if response is not None:
                try:
                    sys.stdout.write(encode_response(response))
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                except BrokenPipeError:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        try:
            sys.stdout.flush()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
