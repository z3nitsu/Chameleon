# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line entry point for foundation validation and inspection."""

import argparse
import json
import sys
from pathlib import Path

from .config import ConfigurationError, read_json_object
from .worlds import load_world


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m chameleon")
    commands = parser.add_subparsers(dest="command", required=True)

    world = commands.add_parser("world", help="Validate a world document")
    actions = world.add_subparsers(dest="action", required=True)
    validate = actions.add_parser("validate", help="Print the effective settings and SHA-256")
    validate.add_argument("config", type=Path, help="Path to a versioned JSON world")

    preflight = commands.add_parser("preflight", help="Inspect one dedicated Blackout VM without changing it")
    preflight.add_argument("binding", type=Path, help="Path to the operator's JSON lab binding")

    args = parser.parse_args(argv)
    try:
        if args.command == "world":
            plan = load_world(args.config)
            output = {"ok": True, "world_sha256": plan.sha256, "world": plan.settings()}
        else:
            output = _check_lab(args.binding)
    except ConfigurationError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(output, indent=2, sort_keys=True))
    return 0


def _check_lab(path: Path) -> dict[str, object]:
    from .virtualization import LabBinding, PreflightError, StaticPreflight

    try:
        binding = LabBinding.from_mapping(read_json_object(path))
        receipt = StaticPreflight().check(binding)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    return {"ok": True, "lab_binding_sha256": binding.sha256, **receipt.to_dict()}


if __name__ == "__main__":
    raise SystemExit(main())
