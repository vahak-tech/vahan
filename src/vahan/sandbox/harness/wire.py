"""The control channel between the harness and the Vahan: one JSON object per line.

The harness writes on the original stdout and the Vahan answers on stdin, after the
bundle bytes. The Vahan treats every line as untrusted data from a script.
"""

import json
import os
import sys
import threading

MAX_LINE = 60_000
_lock = threading.Lock()
_out = None
_in = None


def attach() -> None:
    """Take the real stdout for control messages, and send the script's prints to stderr."""
    global _out, _in
    _out = os.fdopen(os.dup(1), "wb", buffering=0)
    _in = os.fdopen(os.dup(0), "rb", buffering=0)
    sys.stdout = sys.stderr


def send(**message) -> None:
    line = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(line) > MAX_LINE:
        raise ValueError("a control message is too long")
    with _lock:
        _out.write(line + b"\n")


def read_exact(count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = _in.read(count - len(data))
        if not chunk:
            raise EOFError("the Vahan closed the channel")
        data += chunk
    return bytes(data)


def read_line() -> dict:
    line = bytearray()
    while True:
        byte = _in.read(1)
        if not byte:
            raise EOFError("the Vahan closed the channel")
        if byte == b"\n":
            break
        line += byte
        if len(line) > MAX_LINE:
            raise ValueError("a control message is too long")
    return json.loads(line)
