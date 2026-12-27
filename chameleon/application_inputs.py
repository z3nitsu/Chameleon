# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic guest arguments, environment and standard input."""

from hashlib import sha256
import re

from .config import ConfigurationError

INPUT_COLLECTOR = "application-console-v6"
FORK_COLLECTOR = "application-console-v7"
INPUT_COLLECTORS = (INPUT_COLLECTOR, FORK_COLLECTOR)
MAX_INPUT_BYTES = 768
SCRATCH_FILE_BYTES = 16 * 1024
EXTENDED_SECONDS = 10
_ENVIRONMENT = {"LC_ALL": "C", "TMPDIR": "/tmp", "TZ": "UTC0"}
_MAGIC = {1: b"CHI1", 2: b"CHI2", 3: b"CHI3", 4: b"CHI4"}


def encode_inputs(value: dict) -> bytes:
    """Encode the exact strings supplied to execve and any input pipe bytes."""
    version = value.get("version") if type(value) is dict else None
    if type(version) is not int or version not in _MAGIC:
        raise ConfigurationError("Expected guest input version 1 through 4")
    keys = {"version", "arguments", "environment"}
    extended = "timeout_seconds" in value
    if extended:
        keys.add("timeout_seconds")
        seconds = value["timeout_seconds"]
        if type(seconds) is not int or seconds != EXTENDED_SECONDS:
            raise ConfigurationError("Set timeout_seconds to 10 or omit it for the default three seconds")
    if version == 4:
        keys.add("fork_limit")
        if type(value.get("fork_limit")) is not int or value["fork_limit"] != 1:
            raise ConfigurationError("Guest child observation requires a fork limit of one")
    if version >= 3:
        keys.add("scratch_file_bytes")
        limit = value.get("scratch_file_bytes")
        if type(limit) is not int or limit != SCRATCH_FILE_BYTES:
            raise ConfigurationError("Guest scratch requires a 16384-byte file limit")
    if version == 2 or (version >= 3 and "stdin" in value):
        keys.add("stdin")
    if value.keys() != keys:
        raise ConfigurationError("Guest input fields disagree with the selected version")
    args, env = value["arguments"], value["environment"]
    if (
        type(args) is not list or len(args) > 8
        or any(type(a) is not str or not re.fullmatch("[ -~]{0,128}", a) for a in args)
    ):
        raise ConfigurationError("Supply up to eight printable ASCII guest arguments of up to 128 bytes each")
    if (
        type(env) is not dict or not env.keys() <= _ENVIRONMENT.keys()
        or any(type(v) is not str or v != _ENVIRONMENT[k] for k, v in env.items())
    ):
        raise ConfigurationError("Guest environment accepts only LC_ALL=C, TMPDIR=/tmp and TZ=UTC0")
    stdin = value.get("stdin", "")
    if "stdin" in value and (type(stdin) is not str or not re.fullmatch(r"[ -~\r\n\t]{1,512}", stdin)):
        raise ConfigurationError("Guest stdin requires 1 to 512 ASCII bytes of text, tabs or line endings")
    if version == 1 and not args and not env and not extended:
        raise ConfigurationError("Omit inputs when no guest arguments or environment are needed")
    entries = [*args, *(f"{k}={env[k]}" for k in sorted(env))]
    prefix = b"CHT" + _MAGIC[version][-1:] + bytes([EXTENDED_SECONDS]) if extended else _MAGIC[version]
    header = prefix + bytes((len(args), len(env)))
    if version >= 3:
        header += SCRATCH_FILE_BYTES.to_bytes(4, "little")
    if version == 4:
        header += b"\x01"
    raw = header + b"".join(s.encode("ascii") + b"\0" for s in entries) + stdin.encode("ascii")
    if len(raw) > MAX_INPUT_BYTES:
        raise ConfigurationError("Guest inputs exceed the 768-byte encoded limit")
    return raw


def check_inputs(raw: bytes) -> tuple[int, int]:
    """Require canonical ordering and exact framing even for a self-consistent digest."""
    if type(raw) is not bytes or not 7 <= len(raw) <= MAX_INPUT_BYTES:
        raise ConfigurationError("Invalid guest input record")
    extended = raw.startswith(b"CHT")
    magic = b"CHI" + raw[3:4] if extended else raw[:4]
    if magic not in _MAGIC.values() or (extended and raw[4] != EXTENDED_SECONDS):
        raise ConfigurationError("Invalid guest input version or timeout")
    version = next(v for v, prefix in _MAGIC.items() if magic == prefix)
    start = 5 if extended else 4
    args, env = raw[start:start + 2]
    offset = start + 2 + (4 if version >= 3 else 0)
    if version == 4:
        if raw[offset:offset + 1] != b"\x01":
            raise ConfigurationError("Missing or invalid guest fork limit")
        offset += 1
    try:
        entries = raw[offset:].decode("ascii").split("\0")
    except UnicodeDecodeError as exc:
        raise ConfigurationError("Guest input record is not ASCII") from exc
    if len(entries) != args + env + 1 or (version == 1 and entries[-1]):
        raise ConfigurationError("Invalid guest input entry count")
    variables = {}
    for entry in entries[args:-1]:
        name, _, value = entry.partition("=")
        variables[name] = value
    spec = {"version": version, "arguments": entries[:args], "environment": variables}
    if extended:
        spec["timeout_seconds"] = EXTENDED_SECONDS
    if version >= 3:
        spec["scratch_file_bytes"] = int.from_bytes(raw[start + 2:start + 6], "little")
    if version == 4:
        spec["fork_limit"] = 1
    if version == 2 or entries[-1]:
        spec["stdin"] = entries[-1]
    if encode_inputs(spec) != raw:
        raise ConfigurationError("Noncanonical guest input record")
    return version, EXTENDED_SECONDS if extended else 3


def verify_readback(encoded: bytes, expected: str, version: int, timeout_seconds: int) -> None:
    if type(expected) is not str or not re.fullmatch(rb"[0-9a-f]{14,1536}", encoded) or len(encoded) % 2:
        raise ConfigurationError("Invalid guest input acknowledgement")
    raw = bytes.fromhex(encoded.decode("ascii"))
    if (type(version) is not int or type(timeout_seconds) is not int
            or check_inputs(raw) != (version, timeout_seconds) or sha256(raw).hexdigest() != expected):
        raise ConfigurationError("Guest inputs differ from the authorized plan")
