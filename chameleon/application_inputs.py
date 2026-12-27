# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic guest argv and environment, independent of the operator's shell."""

from hashlib import sha256
import re

from .config import ConfigurationError

INPUT_COLLECTOR = "application-console-v6"
MAX_INPUT_BYTES = 768
_ENVIRONMENT = {"LC_ALL": "C", "TMPDIR": "/tmp", "TZ": "UTC0"}
_MAGIC = b"CHI1"


def encode_inputs(value: dict) -> bytes:
    """Encode the exact entries that PID 1 appends to /application and LANG=C."""
    if (
        type(value) is not dict or value.keys() != {"version", "arguments", "environment"}
        or type(value["version"]) is not int or value["version"] != 1
    ):
        raise ConfigurationError("Expected version 1 guest inputs with arguments and environment")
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
    if not args and not env:
        raise ConfigurationError("Omit inputs when no guest arguments or environment are needed")
    entries = [*args, *(f"{k}={env[k]}" for k in sorted(env))]
    raw = _MAGIC + bytes((len(args), len(env))) + b"".join(s.encode("ascii") + b"\0" for s in entries)
    if len(raw) > MAX_INPUT_BYTES:
        raise ConfigurationError("Guest inputs exceed the 768-byte encoded limit")
    return raw


def check_inputs(raw: bytes) -> None:
    """Require canonical ordering and exact framing even for a self-consistent digest."""
    if type(raw) is not bytes or not 7 <= len(raw) <= MAX_INPUT_BYTES or not raw.startswith(_MAGIC):
        raise ConfigurationError("Invalid guest input record")
    args, env = raw[4:6]
    try:
        entries = raw[6:].decode("ascii").split("\0")
    except UnicodeDecodeError as exc:
        raise ConfigurationError("Guest input record is not ASCII") from exc
    if len(entries) != args + env + 1 or entries[-1]:
        raise ConfigurationError("Invalid guest input entry count")
    variables = {}
    for entry in entries[args:-1]:
        name, _, value = entry.partition("=")
        variables[name] = value
    if encode_inputs({"version": 1, "arguments": entries[:args], "environment": variables}) != raw:
        raise ConfigurationError("Noncanonical guest input record")


def verify_readback(encoded: bytes, expected: str) -> None:
    if type(expected) is not str or not re.fullmatch(rb"[0-9a-f]{14,1536}", encoded) or len(encoded) % 2:
        raise ConfigurationError("Invalid guest input acknowledgement")
    raw = bytes.fromhex(encoded.decode("ascii"))
    check_inputs(raw)
    if sha256(raw).hexdigest() != expected:
        raise ConfigurationError("Guest inputs differ from the authorized plan")
