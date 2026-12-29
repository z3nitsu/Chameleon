# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a signed Chameleon download directory offline from a trusted checkout."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

from chameleon.config import ConfigurationError
from chameleon.local_input import _unlinked_path, read_local_input
from .build_package import _file_snapshot


_NAMESPACE = "chameleon-release-v1"
_IDENTITY = "chameleon-release"
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:rc[1-9][0-9]{{0,5}}|\.dev{_NUMBER})?")
_MAX_ASSET = 32 * 1024 * 1024


class ReleaseVerificationError(ValueError):
    """The signed inventory or one of its local assets could not be verified."""


def release_assets(version: str) -> dict[str, str]:
    """Construct the permitted basenames in checksum order, independent of the signed text."""
    if type(version) is not str or not _VERSION.fullmatch(version):
        raise ReleaseVerificationError("Supply the expected Chameleon distribution version without a leading v")
    return {
        "core": f"chameleon-{version}-core.zip",
        "source": f"chameleon-{version}.tar.gz",
        "workspace": f"chameleon_research-{version}-py3-none-any.whl",
    }


def _inventory(directory: Path, expected: set[str]) -> dict[str, tuple[int, ...]]:
    root, info = _unlinked_path(directory, "release")
    if not stat.S_ISDIR(info.st_mode) or root.resolve(strict=True) != root:
        raise ReleaseVerificationError("Use a local release directory without links")
    state = {"": _file_snapshot(info)}
    remaining = expected.copy()
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in remaining:
                raise ReleaseVerificationError("Unexpected release directory entry")
            remaining.remove(entry.name)
            # Windows directory enumeration omits link counts and file identities.
            state[entry.name] = _file_snapshot(os.lstat(entry.path))
    if remaining:
        raise ReleaseVerificationError("The signed release directory is incomplete")
    return state


def _verify_signature(tool: Path, public_key: bytes, checksums: bytes, signature: bytes) -> None:
    name = "ssh-keygen.exe" if os.name == "nt" else "ssh-keygen"
    if not tool.is_absolute() or tool.name != name or ".." in tool.parts:
        raise ReleaseVerificationError("Supply the absolute path to the trusted OpenSSH ssh-keygen executable")
    _, info = _unlinked_path(tool, "OpenSSH")
    if not stat.S_ISREG(info.st_mode):
        raise ReleaseVerificationError("The OpenSSH verifier must be a regular file")

    # Only a bare public key may enter the single-principal policy. Drop any comment.
    match = re.fullmatch(rb"(ssh-ed25519 [A-Za-z0-9+/]{68})(?:[ \t][^\r\n\x00]*)?(?:\r?\n)?", public_key)
    if not match:
        raise ReleaseVerificationError("Expected one OpenSSH Ed25519 public key")
    if not re.fullmatch(
        rb"-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END SSH SIGNATURE-----(?:\r?\n)?", signature,
    ):
        raise ReleaseVerificationError("Invalid detached signature format")
    with TemporaryDirectory(prefix="chameleon-signature-") as scratch:
        policy = Path(scratch) / "allowed_signers"
        detached = Path(scratch) / "checksums.sig"
        policy.write_bytes(f'{_IDENTITY} namespaces="{_NAMESPACE}" '.encode("ascii") + match[1] + b"\n")
        detached.write_bytes(signature)
        try:
            result = subprocess.run(
                [str(tool), "-Y", "verify", "-I", _IDENTITY, "-n", _NAMESPACE, "-f", str(policy), "-s", str(detached)],
                input=checksums, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=scratch, timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ReleaseVerificationError("Could not complete OpenSSH verification") from exc
        if result.returncode != 0:
            raise ReleaseVerificationError("OpenSSH did not verify the release signature")


def verify_release(
    directory: Path, *, version: str, signer_key: Path, signer_key_sha256: str, ssh_keygen: Path,
) -> dict[str, object]:
    """Authenticate exact asset bytes without extracting, installing or executing them."""
    names = release_assets(version).values()
    if type(signer_key_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", signer_key_sha256):
        raise ReleaseVerificationError("Supply an independent lowercase SHA-256 of the public key file")
    expected = {*names, "SHA256SUMS", "SHA256SUMS.sig"}
    try:
        initial = _inventory(directory, expected)
        key = read_local_input(signer_key, limit=4096, label="release public key")
        if sha256(key).hexdigest() != signer_key_sha256:
            raise ReleaseVerificationError("The release public key does not match its independent digest")
        checksums = read_local_input(directory / "SHA256SUMS", limit=1024, label="release checksums")
        signature = read_local_input(directory / "SHA256SUMS.sig", limit=4096, label="release signature")
        _verify_signature(ssh_keygen, key, checksums, signature)

        # Construct every filename locally. Never open a path taken from a signed message.
        assets = {}
        for name in names:
            data = read_local_input(directory / name, limit=_MAX_ASSET, label="release asset")
            if not data:
                raise ReleaseVerificationError("Empty release asset")
            assets[name] = sha256(data).hexdigest()
        actual = "".join(f"{digest}  {name}\n" for name, digest in assets.items()).encode("ascii")
        if actual != checksums:
            raise ReleaseVerificationError("The complete release inventory differs from the signed checksums")
        if _inventory(directory, expected) != initial:
            raise ReleaseVerificationError("The release directory changed during verification")
    except (ConfigurationError, OSError, RuntimeError) as exc:
        raise ReleaseVerificationError("Could not safely read the local release inputs or verification files") from exc
    return {
        "ok": True, "scope": "signed-release-assets", "version": version, "assets": assets,
        "signer_key_sha256": signer_key_sha256, "namespace": _NAMESPACE, "identity": _IDENTITY,
        "checksums_sha256": sha256(checksums).hexdigest(), "signature_sha256": sha256(signature).hexdigest(),
    }


class _ReleaseParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # A misplaced option can contain a private path or a trust input.
        super().error("Invalid release arguments. See --help for the required inputs.")


def release_parser(description: str) -> argparse.ArgumentParser:
    parser = _ReleaseParser(description=description, allow_abbrev=False)
    parser.add_argument("directory", type=Path, help="Directory containing only the five signed release files")
    parser.add_argument("--version", required=True, action="append", help="Expected version such as 1.0.0")
    parser.add_argument("--signer-key", required=True, action="append", nargs=2, metavar=("PUBLIC_KEY", "SHA256"))
    parser.add_argument("--ssh-keygen", required=True, action="append", type=Path, help="Trusted absolute OpenSSH path")
    return parser


def release_options(args: argparse.Namespace) -> dict:
    if any(len(option) != 1 for option in (args.version, args.signer_key, args.ssh_keygen)):
        raise ReleaseVerificationError("Supply each verification option exactly once")
    path, digest = args.signer_key[0]
    return dict(version=args.version[0], signer_key=Path(path), signer_key_sha256=digest, ssh_keygen=args.ssh_keygen[0])


def main(argv: list[str] | None = None) -> int:
    args = release_parser(__doc__).parse_args(argv)
    try:
        result = verify_release(args.directory, **release_options(args))
    except ReleaseVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
