# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the running CLI against an operator-selected local wheel installation."""

import os
from pathlib import Path
import re
import stat
import sys
import sysconfig

import chameleon

from .config import ConfigurationError, read_json_object


def _installed_wheel(site: Path, pin: str) -> str:
    metadata = None
    with os.scandir(site) as entries:
        for count, entry in enumerate(entries, 1):
            if count > 4096:
                raise ConfigurationError("Too many entries in the selected installation")
            name = entry.name.casefold()
            if name.startswith("chameleon_research-") and name.endswith(".dist-info"):
                if metadata is not None:
                    raise ConfigurationError("Multiple Chameleon distributions in the selected installation")
                metadata = Path(entry.path)
    if metadata is None:
        raise ConfigurationError("Missing Chameleon distribution in the selected installation")
    match = re.fullmatch(r"chameleon_research-([a-zA-Z0-9_.+]{1,64})\.dist-info", metadata.name)
    if not match:
        raise ConfigurationError("Unexpected Chameleon distribution name")
    version = match[1]
    path = metadata / "direct_url.json"
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.resolve(strict=True) != path:
        raise ConfigurationError("Invalid local wheel record")
    try:
        record = read_json_object(path)
    except ConfigurationError as exc:
        raise ConfigurationError("Unreadable local wheel record") from exc
    url = record.get("url")
    archive = record.get("archive_info")
    legacy = f"sha256={pin}"
    if (
        set(record) != {"url", "archive_info"} or not isinstance(url, str)
        or not url.startswith("file:///") or not url.endswith(f"/chameleon_research-{version}-py3-none-any.whl")
        or not isinstance(archive, dict) or not isinstance(archive.get("hashes"), dict)
        or archive["hashes"].get("sha256") != pin or archive.get("hash", legacy) != legacy
    ):
        raise ConfigurationError("The installed wheel record differs from the selected local wheel")
    return version


def check_installation(venv: Path, wheel_sha256: str, *, entry_point: Path) -> dict[str, object]:
    """Detect crossed environments. The Python runtime and local installer are trusted."""
    if not re.fullmatch(r"[0-9a-f]{64}", wheel_sha256):
        raise ConfigurationError("Expected a lowercase wheel SHA-256")
    try:
        root = venv.absolute()
        scripts = root / ("Scripts" if os.name == "nt" else "bin")
        # A venv's Python executable can itself be a symlink to the base interpreter.
        if (
            root != Path(sys.prefix) or root == Path(sys.base_prefix) or root.resolve(strict=True) != root
            or Path(sys.executable).parent != scripts or scripts.resolve(strict=True) != scripts
        ):
            raise ConfigurationError("The running interpreter differs from the selected virtual environment")
        site = Path(sysconfig.get_path("purelib", scheme="venv", vars={"base": str(root), "platbase": str(root)}))
        package = site / "chameleon"
        if (
            not site.is_relative_to(root) or Path(chameleon.__file__).resolve(strict=True) != package / "__init__.py"
            or entry_point.resolve(strict=True) != package / "__main__.py"
        ):
            raise ConfigurationError("The running Chameleon package differs from the selected installation")
        version = _installed_wheel(site, wheel_sha256)
    except (OSError, RuntimeError) as exc:
        raise ConfigurationError("Could not read the selected installation at its original location") from exc
    return {"ok": True, "scope": "installed-runtime", "version": version, "wheel_sha256": wheel_sha256}
