# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish an offline image set to a fresh, protected directory."""

import os
from pathlib import Path
import stat

from chameleon.boot_artifacts import BootArtifactError, _check_directory

from .build_blackout_probe import ProbeBuildError, _write_new


def create_image_set_output(path: Path) -> Path:
    output = path.absolute()
    parent = output.parent
    if os.name == "posix":
        # Check from the root down so an untrusted directory cannot redirect checks of its descendants.
        uid = os.geteuid()
        try:
            for ancestor in reversed(parent.parents):
                _check_directory(ancestor.lstat(), owner_uid=uid, private=False)
            _check_directory(parent.lstat(), owner_uid=uid, private=True)
        except BootArtifactError as exc:
            raise ProbeBuildError("The image set output requires a protected parent and trusted ancestors") from exc
    info = parent.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or parent.resolve(strict=True) != parent
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ProbeBuildError("The image set output requires an existing protected parent directory")
    try:
        output.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ProbeBuildError("The image set output must be a new directory") from exc
    return output


def publish_image_set_marker(output: Path, manifest: bytes) -> None:
    pending = output / ".complete.tmp"
    marker = output / "complete.json"
    _write_new(pending, manifest)
    if os.name == "nt":
        pending.rename(marker)
    else:
        os.link(pending, marker, follow_symlinks=False)
        pending.unlink()
