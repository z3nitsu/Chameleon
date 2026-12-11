# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed fixture identities and trace inputs for the Blackout controls."""

BLACKOUT_SMOKE_FIXTURE_ID = "blackout-smoke"
BLACKOUT_QUIET_FIXTURE_ID = "blackout-quiet"
BLACKOUT_SMOKE_FIXTURE_SHA256 = "cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d"
BLACKOUT_QUIET_FIXTURE_SHA256 = "b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c"
BLACKOUT_FIXTURE_DIGESTS = {
    BLACKOUT_SMOKE_FIXTURE_ID: BLACKOUT_SMOKE_FIXTURE_SHA256,
    BLACKOUT_QUIET_FIXTURE_ID: BLACKOUT_QUIET_FIXTURE_SHA256,
}

QUIET_TRACE_SYSCALLS = (
    "execve", "execveat", "clone", "clone3", "fork", "vfork", "open", "openat", "openat2", "creat",
    "write", "writev", "pwrite64", "pwritev", "pwritev2", "unlink", "unlinkat", "rename", "renameat", "renameat2",
    "truncate", "ftruncate", "link", "linkat", "symlink", "symlinkat", "mkdir", "mkdirat", "rmdir", "exit", "exit_group",
)
QUIET_RECEIPT = (
    b'{"event":"parent_completed","exit_code":0,"fixture_id":"blackout-quiet","schema_version":1,"source":"fixture"}\n'
)
