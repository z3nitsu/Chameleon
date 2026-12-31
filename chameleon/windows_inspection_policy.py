# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent enrollment for a supervised Windows inspection on Linux."""

from dataclasses import asdict, dataclass
from hashlib import sha256

from .apparmor_label import _APPARMOR_NAME
from .boot_artifacts import _SHA256
from .controller import ContainmentRejected
from .evidence_manifest import canonical_json
from .link_topology import NetworkNamespaceIdentity
from .virtualization import _is_canonical_executable_path
from .windows_inspection_capacity import InspectionCapacity
from .windows_inspection_channels import require_provider_profiles


def _require(condition: bool) -> None:
    if not condition:
        raise ContainmentRejected("Invalid Windows inspection policy")


@dataclass(frozen=True, slots=True)
class ControllerImage:
    """Independent enrollment for the exact installed controller interpreter."""

    path: str
    sha256: str

    def __post_init__(self) -> None:
        _require(_is_canonical_executable_path(self.path))
        _require(type(self.sha256) is str and _SHA256.fullmatch(self.sha256) is not None)


@dataclass(frozen=True, slots=True)
class LinuxInspectionPolicy:
    """Independent operator enrollment. Do not derive these pins from the candidate guest."""

    capacity: InspectionCapacity
    namespace: NetworkNamespaceIdentity
    provider_sha256: str
    controller_profile: str
    qemu_profile: str
    swtpm_profile: str
    controller_image: ControllerImage | None = None

    def __post_init__(self) -> None:
        _require(type(self.capacity) is InspectionCapacity and type(self.namespace) is NetworkNamespaceIdentity)
        _require(type(self.provider_sha256) is str and _SHA256.fullmatch(self.provider_sha256) is not None)
        providers = self.qemu_profile, self.swtpm_profile
        require_provider_profiles(providers)
        _require(type(self.controller_profile) is str and _APPARMOR_NAME.fullmatch(self.controller_profile) is not None
                 and self.controller_profile not in providers)
        _require(self.controller_image is None or type(self.controller_image) is ControllerImage)

    def to_dict(self) -> dict:
        """Preserve the original representation for historical policies without interpreter enrollment."""
        settings = asdict(self)
        if self.controller_image is None:
            del settings["controller_image"]
        return settings

    @property
    def inspection_policy_sha256(self) -> str:
        """Bind the enrolled settings, including role order, without recording private identifiers."""
        return sha256(canonical_json({
            "kind": "windows-linux-inspection-policy", "schema_version": 1 if self.controller_image is None else 2,
            **self.to_dict(),
        })).hexdigest()
