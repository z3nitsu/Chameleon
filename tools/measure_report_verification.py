# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure repeated offline report verification using an installed Chameleon interpreter."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns


# Pin the five-run comparison demo, including its deliberately incomplete telemetry.
_REPORT_SHA256 = "d8821828b0665f80a9ddb51efd42ba4b3e74812ed87e0190a87798c950950153"


class MeasurementError(ValueError):
    """The installation, workload or a timed result could not be verified."""


def _invoke(directory: Path, *args: str) -> tuple[dict, int]:
    start = perf_counter_ns()
    try:
        child = subprocess.run(
            [sys.executable, "-I", "-B", "-m", "chameleon", *args], cwd=directory,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=True,
        )
        duration = perf_counter_ns() - start
        if child.stderr or len(child.stdout) > 8192 or duration <= 0:
            raise ValueError
        receipt = json.loads(child.stdout)
        if type(receipt) is not dict or receipt.get("ok") is not True:
            raise ValueError
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        raise MeasurementError(f"Could not confirm the installed {args[0]} result") from None
    return receipt, duration


def measure(wheel_sha256: str, *, repetitions: int, p95_ms: int) -> dict:
    """Time fresh Python processes against the same warm-cache synthetic corpus."""
    if (
        type(wheel_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", wheel_sha256)
        or type(repetitions) is not int or not 20 <= repetitions <= 200
        or type(p95_ms) is not int or not 1 <= p95_ms <= 60_000
    ):
        raise MeasurementError("Use a lowercase wheel SHA-256, 20 to 200 repetitions and a 1 to 60000 ms budget")

    check = ("check-install", "--venv", sys.prefix, "--wheel-sha256", wheel_sha256)
    samples = []
    with TemporaryDirectory(prefix="chameleon-measure-") as scratch:
        directory = Path(scratch).resolve(strict=True)
        installation, _ = _invoke(directory, *check)
        if (
            installation.get("scope") != "installed-runtime" or installation.get("wheel_sha256") != wheel_sha256
            or not isinstance(installation.get("version"), str) or not installation["version"]
        ):
            raise MeasurementError("The installed runtime differs from the selected wheel")
        demo, _ = _invoke(directory, "demo", "comparison", "example")
        report = directory / "example" / "comparison.json"
        if (
            demo.get("scope") != "synthetic-comparison-demo" or demo.get("kind") != "strict"
            or not isinstance(demo.get("baseline"), list) or len(demo["baseline"]) != 3
            or not isinstance(demo.get("candidate"), list) or len(demo["candidate"]) != 2
            or demo.get("report_sha256") != _REPORT_SHA256 or sha256(report.read_bytes()).hexdigest() != _REPORT_SHA256
        ):
            raise MeasurementError("The synthetic workload differs from the reference report")
        expected = {key: demo[key] for key in ("ok", "kind", "baseline", "candidate", "report_sha256")}
        for index in range(repetitions + 1):
            verified, elapsed = _invoke(directory, "verify-report", "example/comparison.json", "example/evidence")
            if verified != expected:
                raise MeasurementError("The report verification receipt changed")
            if index:  # Exclude one complete warm-up from the measured distribution.
                samples.append(elapsed)
        final, _ = _invoke(directory, *check)
        if final != installation or sha256(report.read_bytes()).hexdigest() != _REPORT_SHA256:
            raise MeasurementError("The runtime or synthetic report changed during measurement")

    ordered = sorted(samples)
    p95 = ordered[(95 * repetitions - 1) // 100]
    passed = p95 <= p95_ms * 1_000_000
    return {
        "schema_version": 1, "scope": "synthetic-report-verification", "ok": passed,
        "status": "PASS" if passed else "FAIL", "version": installation["version"],
        "platform": sys.platform, "python": sys.version.split()[0], "wheel_sha256": wheel_sha256,
        "report_sha256": _REPORT_SHA256, "repetitions": repetitions, "budget_p95_ms": p95_ms,
        "p95_ns": p95, "max_ns": ordered[-1], "samples_ns": samples,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheel-sha256", action="append", required=True)
    parser.add_argument("--repetitions", action="append", type=int)
    parser.add_argument("--p95-ms", action="append", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if any(values and len(values) != 1 for values in vars(args).values()):
            raise MeasurementError("Supply each option only once")
        result = measure(args.wheel_sha256[0], repetitions=(args.repetitions or [20])[0], p95_ms=args.p95_ms[0])
    except (MeasurementError, OSError) as exc:
        reason = str(exc) if isinstance(exc, MeasurementError) else "Could not verify the temporary workload"
        print(json.dumps({"ok": False, "status": "BLOCKED", "error": reason}), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
