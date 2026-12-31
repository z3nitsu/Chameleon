# SPDX-License-Identifier: GPL-3.0-or-later
"""Authenticate a signed Chameleon release and install one variant offline in a fresh virtual environment."""

import json
import os
from pathlib import Path
import sys
from typing import cast

from chameleon.config import ConfigurationError
from chameleon.local_input import _unlinked_path
from .verify_package_install import PackageVerificationError, verify_package_install
from .verify_release import (
    ReleaseVerificationError, release_assets, release_options, release_parser, verify_release,
)


def install_release(
    directory: Path, *, version: str, signer_key: Path, signer_key_sha256: str,
    ssh_keygen: Path, variant: str, install_venv: Path, source_commit: str | None = None,
) -> dict[str, object]:
    """Pin the actual installation input to the authenticated inventory, including the outer core ZIP."""
    if variant not in ("core", "workspace") or not isinstance(install_venv, Path):
        raise ReleaseVerificationError("Choose one release variant and a new virtual environment")
    signed = verify_release(
        directory, version=version, signer_key=signer_key, signer_key_sha256=signer_key_sha256, ssh_keygen=ssh_keygen,
    )
    destination = install_venv.absolute()
    try:
        _, parent = _unlinked_path(destination.parent, "installation parent")
        if destination.is_relative_to(directory.absolute()) or os.path.samestat(parent, directory.lstat()):
            raise ReleaseVerificationError("Keep the installation outside the signed download directory")
    except (ConfigurationError, OSError) as exc:
        raise ReleaseVerificationError("Choose an existing local installation parent without links") from exc

    names = release_assets(version)
    digests = cast(dict[str, str], signed["assets"])
    asset = names[variant]
    source = None
    if source_commit is not None:
        source = directory / names["source"], source_commit, digests[names["source"]]
    # The installer rechecks the digest on the bytes it actually copies into private storage.
    installed = verify_package_install(
        directory / asset, install_venv=destination, workspace=variant == "workspace", source_archive=source,
        core_zip_sha256=digests[asset] if variant == "core" else None,
        wheel_sha256=digests[asset] if variant == "workspace" else None,
    )
    return {
        "ok": True, "scope": "signed-release-install", "release": signed,
        "asset": asset, "installation": installed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = release_parser(__doc__)
    parser.add_argument("--variant", action="append", choices=("core", "workspace"), required=True)
    parser.add_argument("--install-venv", type=Path, action="append", required=True,
                        help="New, unused virtual environment outside the checkout and signed download")
    parser.add_argument("--source-commit", action="append",
                        help="Match the package to the signed source archive at this independently reviewed full commit")
    args = parser.parse_args(argv)
    try:
        if len(args.variant) != 1 or len(args.install_venv) != 1:
            raise ReleaseVerificationError("Supply exactly one release variant and one destination")
        if args.source_commit and len(args.source_commit) != 1:
            raise ReleaseVerificationError("Supply --source-commit at most once")
        result = install_release(
            args.directory, **release_options(args), variant=args.variant[0], install_venv=args.install_venv[0],
            source_commit=args.source_commit[0] if args.source_commit else None,
        )
    except (ReleaseVerificationError, PackageVerificationError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
