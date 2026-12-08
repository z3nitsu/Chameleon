# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise basic process and filesystem observations inside a Blackout guest."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


FILE_NAME = "activity.txt"
INITIAL_CONTENT = b"created\n"
APPENDED_CONTENT = b"updated\n"
CHILD_TIMEOUT_SECONDS = 5


def receipt(event: str, **details: str | int) -> str:
    return json.dumps(
        {
            **details,
            "schema_version": 1,
            "source": "fixture",
            "fixture_id": "blackout-smoke",
            "event": event,
        },
        sort_keys=True,
    )


def exercise() -> bool:
    script = Path(__file__).resolve(strict=True)
    with TemporaryDirectory(prefix="chameleon-blackout-", dir="/tmp") as scratch:
        activity_file = Path(scratch) / FILE_NAME
        with activity_file.open("xb") as stream:
            stream.write(INITIAL_CONTENT)
        print(receipt("file_created", name=FILE_NAME), flush=True)

        with activity_file.open("r+b") as stream:
            stream.seek(len(INITIAL_CONTENT))
            stream.write(APPENDED_CONTENT)
        print(receipt("file_modified", name=FILE_NAME), flush=True)

        child = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(script), "--child"],
            cwd=scratch,
            env={},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            timeout=CHILD_TIMEOUT_SECONDS,
            shell=False,
            check=False,
        )
        child_receipt_valid = child.stdout == receipt("child_completed") + "\n"
        if child_receipt_valid:
            print(child.stdout, end="", flush=True)
        else:
            print(receipt("child_receipt_invalid"), flush=True)
        print(receipt("child_exited", exit_code=child.returncode), flush=True)
        if child.returncode != 0 or not child_receipt_valid:
            return False

        activity_file.unlink()
        print(receipt("file_deleted", name=FILE_NAME), flush=True)
    return True


def main(arguments: list[str]) -> int:
    if arguments == ["--child"]:
        print(receipt("child_completed"), flush=True)
        return 0
    if arguments:
        print(receipt("invalid_arguments", exit_code=2), flush=True)
        return 2

    try:
        exit_code = 0 if exercise() else 1
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as error:
        print(receipt("fixture_error", error_type=type(error).__name__), flush=True)
        exit_code = 1
    print(receipt("parent_completed", exit_code=exit_code), flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
