# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded JSON inputs for local operator configuration."""

import json
import math
import os
import stat
from pathlib import Path
from typing import Never

MAX_CONFIG_BYTES = 64 * 1024


class ConfigurationError(ValueError):
    """A configuration could not be read or did not satisfy its contract."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigurationError(f"Duplicate JSON key {key!r}")
        result[key] = value
    return result


def _invalid_constant(value: str) -> Never:
    raise ConfigurationError(f"Non-finite JSON number {value!r}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ConfigurationError("JSON number exceeds the supported range")
    return number


def read_json_object(path: Path) -> dict[str, object]:
    """Read one size-limited UTF-8 object, rejecting duplicate keys."""
    if "\0" in os.fspath(path):
        raise ConfigurationError("Configuration path contains a null character")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ConfigurationError("Configuration must be a regular file")
            payload = stream.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigurationError(f"Cannot read configuration file ({exc.strerror})") from exc
    if len(payload) > MAX_CONFIG_BYTES:
        raise ConfigurationError(f"Configuration exceeds {MAX_CONFIG_BYTES} bytes")
    return decode_json_object(payload)


def decode_json_object(payload: bytes) -> dict[str, object]:
    """Decode strict UTF-8 JSON after the caller enforces its input size limit."""
    try:
        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
            parse_float=_finite_float,
        )
    except ConfigurationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ConfigurationError("Input must be valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ConfigurationError("Input must be a JSON object")
    return value
