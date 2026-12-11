# SPDX-License-Identifier: GPL-3.0-or-later
"""Write a canonical simulator boot record from a reviewed world and provider digests."""

import argparse
import sys
from pathlib import Path

from chameleon.config import ConfigurationError
from chameleon.simulator_boot import SimulatorBootError, enroll_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--world", type=Path, required=True, help="Reviewed connected world JSON")
    parser.add_argument("--dns-sha256", action="append", default=[], help="Reviewed CoreDNS executable digest")
    parser.add_argument("--http-sha256", action="append", default=[], help="Reviewed NGINX executable digest")
    args = parser.parse_args(argv)
    if len(args.dns_sha256) > 1 or len(args.http_sha256) > 1:
        parser.error("Supply at most one digest for each provider")
    pins = SimulatorProviderPins(
        dns_sha256=args.dns_sha256[0] if args.dns_sha256 else None,
        http_sha256=args.http_sha256[0] if args.http_sha256 else None,
    )
    try:
        boot = enroll_simulator_boot(load_world(args.world), pins)
    except (ConfigurationError, SimulatorBootError) as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(boot.canonical_json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
