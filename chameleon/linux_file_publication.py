# SPDX-License-Identifier: GPL-3.0-or-later
"""Atomic no-replace publication within one pinned Linux directory."""

import ctypes
import errno
import os


_RENAME_NOREPLACE = 1  # Linux UAPI, include/uapi/linux/fs.h


def rename_noreplace(directory_fd: int, source: str, destination: str) -> None:
    """Install one directory entry with kernel-enforced exclusion."""
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except (AttributeError, OSError) as exc:
        raise OSError(errno.ENOSYS, "Atomic no-replace rename is unavailable") from exc
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    ctypes.set_errno(0)
    if rename(directory_fd, os.fsencode(source), directory_fd, os.fsencode(destination), _RENAME_NOREPLACE):
        raise OSError(ctypes.get_errno() or errno.EIO, "Atomic no-replace rename failed")
