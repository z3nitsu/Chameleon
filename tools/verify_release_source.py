# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a source distribution with the reviewed Git commit without unpacking the download."""

from hashlib import sha1, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

from chameleon.config import ConfigurationError
from chameleon.local_input import read_local_input
from .verify_release import ReleaseVerificationError, _MAX_ASSET, _ReleaseParser, release_assets


_ROOT = Path(__file__).resolve().parents[1]
_MAX_FILES = 4096
_MAX_BYTES = 64 * 1024**2
_REQUIRED = {".gitignore", "pyproject.toml", "README.md", "LICENSE", "chameleon/__init__.py"}


def _git(*args: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", *args], cwd=_ROOT, stdin=subprocess.DEVNULL,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise ReleaseVerificationError("Use a clean, complete Git checkout of the reviewed commit") from None


def _check_checkout(commit: str) -> None:
    root = os.fsdecode(_git("rev-parse", "--show-toplevel").rstrip(b"\n"))
    if not _ROOT.samefile(root) or _git("rev-parse", "--verify", "HEAD").strip() != commit.encode("ascii"):
        raise ReleaseVerificationError("The trusted checkout differs from the requested commit")
    # Git diff can silently skip assume-unchanged and skip-worktree entries.
    if any(not row.startswith(b"H ") for row in _git("ls-files", "-vz").split(b"\0") if row):
        raise ReleaseVerificationError("Use a full index with ordinary tracked entries")
    for scope in (("--cached", commit), ()):
        _git("diff", "--quiet", "--no-ext-diff", "--no-textconv", *scope, "--")


def _check_ignore_rules(rules: dict[str, bytes]) -> None:
    # Use only the reviewed rules. An untracked nested .gitignore could otherwise cancel a private exclusion.
    with TemporaryDirectory(prefix="chameleon-source-") as directory:
        for name, data in rules.items():
            path = Path(directory) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
        ignored = _git(
            f"--work-tree={directory}", "ls-files", "--cached", "--ignored", "--exclude-per-directory=.gitignore", "-z",
        )
        if ignored:
            raise ReleaseVerificationError("The release contains tracked files covered by repository ignore rules")


def _inventory(commit: str) -> dict[str, tuple[int, int, str]]:
    rows = _git("ls-tree", "-rlz", commit).split(b"\0")
    if rows.pop() or len(rows) > _MAX_FILES:
        raise ReleaseVerificationError("Incomplete or oversized Git inventory")
    files = {}
    paths = {}
    total = 0
    for row in rows:
        info, _, raw = row.partition(b"\t")
        mode, kind, oid, length = info.split()
        if mode not in (b"100644", b"100755") or kind != b"blob":
            raise ReleaseVerificationError("Only regular tracked files are supported in a release")
        name = raw.decode("ascii")
        if len(name) > 240:
            raise ReleaseVerificationError("The source tree contains an oversized path")
        parts = name.split("/")
        for index, part in enumerate(parts, 1):
            if (
                not re.fullmatch(r"[a-zA-Z0-9_.-]{1,255}", part) or part.endswith(".") or part.lower() == ".git"
                or re.fullmatch(r"con|prn|aux|nul|(?:com|lpt)[0-9]", part.partition(".")[0].lower())
            ):
                raise ReleaseVerificationError("The source tree contains a nonportable path")
            entry = "/".join(parts[:index])
            identity = (entry, index == len(parts))
            if paths.setdefault(entry.lower(), identity) != identity:
                raise ReleaseVerificationError("The source tree contains a case or directory collision")
        size = int(length)
        total += size
        if total > _MAX_BYTES or name in files:
            raise ReleaseVerificationError("Oversized or duplicated source inventory")
        files[name] = (size, 0o775 if mode == b"100755" else 0o664, oid.decode("ascii"))
    if not _REQUIRED <= files.keys():
        raise ReleaseVerificationError("The reviewed Git tree lacks required source files")
    return files


def _verify_members(raw: bytes, files: dict[str, tuple[int, int, str]], version: str, commit: str) -> dict[str, bytes]:
    prefix = f"chameleon-{version}"
    remaining = files.copy()
    rules = {}
    inputs = {}
    directories = {prefix}
    for name in files:
        parts = name.split("/")
        directories.update(prefix + "/" + "/".join(parts[:i]) for i in range(1, len(parts)))
    with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
        if archive.pax_headers.get("comment") != commit:
            raise ReleaseVerificationError("Missing or incorrect source commit identity")
        for member in archive:
            if member.isdir() and member.name in directories:
                directories.remove(member.name)
                continue
            name = member.name.removeprefix(prefix + "/")
            if name == member.name or member.type != tarfile.REGTYPE or name not in remaining:
                raise ReleaseVerificationError("Unexpected entry in the source distribution")
            size, mode, oid = remaining.pop(name)
            if member.size != size or member.mode != mode:
                raise ReleaseVerificationError("Source member length or permissions differ from the Git tree")
            stream = archive.extractfile(member)
            if stream is None:
                raise ReleaseVerificationError("Cannot read a source member")
            with stream:
                data = stream.read(size + 1)
            # Compare with Git's blob identifier to catch export filters. The archive pin is SHA-256.
            if sha1(f"blob {size}\0".encode("ascii") + data, usedforsecurity=False).hexdigest() != oid:
                raise ReleaseVerificationError("Source member contents differ from the Git tree")
            if name.rpartition("/")[2] == ".gitignore":
                rules[name] = data
            if name == "LICENSE" or (name.startswith("chameleon/") and name.endswith(".py")):
                inputs[name] = data
            if name == "pyproject.toml":
                project = tomllib.loads(data.decode("utf-8"))["project"]
                if project["name"] != "chameleon-research" or project["version"] != version:
                    raise ReleaseVerificationError("Distribution metadata differs from the requested release")
    if remaining or directories:
        raise ReleaseVerificationError("The source distribution omits tracked files or directories")
    _check_ignore_rules(rules)
    return inputs


def read_verified_source(
    archive: Path, *, version: str, commit: str, source_sha256: str,
) -> tuple[dict[str, object], dict[str, bytes]]:
    """Return a receipt and the Python and license bytes from the same verified snapshot."""
    if (
        archive.name != release_assets(version)["source"]
        or type(commit) is not str or not re.fullmatch("[0-9a-f]{40}", commit)
        or type(source_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", source_sha256)
    ):
        raise ReleaseVerificationError("Supply the exact source filename, full Git commit and source SHA-256")
    try:
        raw = read_local_input(archive, limit=_MAX_ASSET, label="source archive")
        if sha256(raw).hexdigest() != source_sha256:
            raise ReleaseVerificationError("The source archive differs from the supplied digest")
        _check_checkout(commit)
        files = _inventory(commit)
        reproduced = _git("-c", "tar.umask=0002", "archive", "--format=tar.gz", f"--prefix=chameleon-{version}/", commit)
        if reproduced != raw:
            raise ReleaseVerificationError("The source archive differs from a fresh Git archive of the reviewed commit")
        inputs = _verify_members(reproduced, files, version, commit)
        _check_checkout(commit)
    except ReleaseVerificationError:
        raise
    except (ConfigurationError, OSError, ValueError, TypeError, KeyError, tarfile.TarError, EOFError):
        raise ReleaseVerificationError("Cannot verify the source distribution and Git inventory") from None
    receipt: dict[str, object] = {
        "ok": True, "scope": "verified-release-source", "commit": commit, "version": version,
        "source_sha256": source_sha256, "file_count": len(files),
    }
    return receipt, inputs


def verify_release_source(archive: Path, *, version: str, commit: str, source_sha256: str) -> dict[str, object]:
    """Require exact bytes, then compare every member of the local reproduction with the Git tree."""
    receipt, _ = read_verified_source(archive, version=version, commit=commit, source_sha256=source_sha256)
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = _ReleaseParser(__doc__, allow_abbrev=False)
    parser.add_argument("archive", type=Path)
    for flag in ("--version", "--commit", "--source-sha256"):
        parser.add_argument(flag, action="append", required=True)
    args = parser.parse_args(argv)
    try:
        if any(len(values) != 1 for values in (args.version, args.commit, args.source_sha256)):
            raise ReleaseVerificationError("Supply each source verification option exactly once")
        result = verify_release_source(
            args.archive, version=args.version[0], commit=args.commit[0], source_sha256=args.source_sha256[0],
        )
    except ReleaseVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
