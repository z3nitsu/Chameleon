# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic guest arguments, environment and standard input."""

from hashlib import sha256
import re

from .config import ConfigurationError

INPUT_COLLECTOR = "application-console-v6"
MAX_INPUT_BYTES = 768
SCRATCH_FILE_BYTES = 16 * 1024
_ENVIRONMENT = {"LC_ALL": "C", "TMPDIR": "/tmp", "TZ": "UTC0"}
_MAGIC = {1: b"CHI1", 2: b"CHI2", 3: b"CHI3"}


def encode_inputs(value: dict) -> bytes:
    """Encode the exact strings supplied to execve and any input pipe bytes."""
    version = value.get("version") if type(value) is dict else None
    if type(version) is not int or version not in _MAGIC:
        raise ConfigurationError("Expected guest input version 1, 2 or 3")
    keys = {"version", "arguments", "environment"}
    if version == 3:
        keys.add("scratch_file_bytes")
        limit = value.get("scratch_file_bytes")
        if type(limit) is not int or limit != SCRATCH_FILE_BYTES:
            raise ConfigurationError("Guest scratch requires a 16384-byte file limit")
    if version == 2 or (version == 3 and "stdin" in value):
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
    if version == 1 and not args and not env:
        raise ConfigurationError("Omit inputs when no guest arguments or environment are needed")
    entries = [*args, *(f"{k}={env[k]}" for k in sorted(env))]
    header = _MAGIC[version] + bytes((len(args), len(env)))
    if version == 3:
        header += SCRATCH_FILE_BYTES.to_bytes(4, "little")
    raw = header + b"".join(s.encode("ascii") + b"\0" for s in entries) + stdin.encode("ascii")
    if len(raw) > MAX_INPUT_BYTES:
        raise ConfigurationError("Guest inputs exceed the 768-byte encoded limit")
    return raw


def check_inputs(raw: bytes) -> int:
    """Require canonical ordering and exact framing even for a self-consistent digest."""
    if type(raw) is not bytes or not 7 <= len(raw) <= MAX_INPUT_BYTES or raw[:4] not in _MAGIC.values():
        raise ConfigurationError("Invalid guest input record")
    version = next(v for v, magic in _MAGIC.items() if raw.startswith(magic))
    args, env = raw[4:6]
    offset = 10 if version == 3 else 6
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
    if version == 3:
        spec["scratch_file_bytes"] = int.from_bytes(raw[6:10], "little")
    if version == 2 or entries[-1]:
        spec["stdin"] = entries[-1]
    if encode_inputs(spec) != raw:
        raise ConfigurationError("Noncanonical guest input record")
    return version


def verify_readback(encoded: bytes, expected: str, version: int) -> None:
    if type(expected) is not str or not re.fullmatch(rb"[0-9a-f]{14,1536}", encoded) or len(encoded) % 2:
        raise ConfigurationError("Invalid guest input acknowledgement")
    raw = bytes.fromhex(encoded.decode("ascii"))
    if type(version) is not int or check_inputs(raw) != version or sha256(raw).hexdigest() != expected:
        raise ConfigurationError("Guest inputs differ from the authorized plan")
