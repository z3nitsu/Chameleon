# SPDX-License-Identifier: GPL-3.0-or-later
"""Common read-only access to enrolled evidence for offline reports and the research API."""

from enum import StrEnum
import os
from pathlib import Path
import stat

from .evidence import EvidenceBundle, EvidenceError


class ResearchProblem(StrEnum):
    INVALID_REQUEST = "invalid_request"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    LIMIT_EXCEEDED = "limit_exceeded"
    INCOMPATIBLE = "incompatible"


class ResearchAPIError(ValueError):
    """A safe client-facing diagnostic without local paths or evidence contents."""

    def __init__(self, problem: ResearchProblem, message: str) -> None:
        super().__init__(message)
        self.problem = problem


def _plain_directory(info: os.stat_result) -> bool:
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISDIR(info.st_mode) and not reparse


class PinnedEvidenceRoot:
    """Check directory identity and manifest pins without loading the research workspace."""

    def __init__(self, root: Path) -> None:
        try:
            supplied = Path(root)
            declared = supplied.lstat()
        except (OSError, ValueError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.") from None
        if not _plain_directory(declared):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")
        try:
            self.path = supplied.resolve(strict=True)
            resolved = self.path.lstat()
        except (OSError, RuntimeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.") from None
        self._identity = (declared.st_dev, declared.st_ino)
        if not _plain_directory(resolved) or (resolved.st_dev, resolved.st_ino) != self._identity:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")

    def check(self) -> None:
        try:
            info = self.path.lstat()
            if (
                _plain_directory(info)
                and (info.st_dev, info.st_ino) == self._identity
                and self.path.resolve(strict=True) == self.path
            ):
                return
        except (OSError, RuntimeError):
            pass
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Evidence root is unavailable.")

    def require_run(self, run_id: str) -> None:
        self.check()
        path = self.path / run_id
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise ResearchAPIError(ResearchProblem.NOT_FOUND, "Experiment was not found.") from None
        except OSError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Experiment evidence is unavailable.") from None
        try:
            if _plain_directory(info) and path.resolve(strict=True).name == run_id:
                return
        except (OSError, RuntimeError):
            pass
        raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Experiment evidence is unavailable.")

    def open(self, run_id: str, *, manifest_sha256: str | None = None) -> EvidenceBundle:
        if manifest_sha256 is not None and (
            type(manifest_sha256) is not str or len(manifest_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in manifest_sha256)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Invalid experiment manifest digest.")
        self.require_run(run_id)
        try:
            bundle = EvidenceBundle.open(self.path, run_id)
        except EvidenceError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Sealed experiment evidence is unavailable.") from None
        if manifest_sha256 is not None and bundle.manifest.sha256 != manifest_sha256:
            raise ResearchAPIError(ResearchProblem.INCOMPATIBLE, "The experiment manifest no longer matches the requested digest.")
        return bundle
