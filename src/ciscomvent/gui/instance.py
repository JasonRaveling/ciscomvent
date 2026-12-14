# Copyright (C) 2026  Jason Raveling <ciscomvent@webunraveling.com>
# Part of ciscomvent. This program comes with ABSOLUTELY NO WARRANTY; it is
# free software under the GNU GPL v3 or later. See the LICENSE file at the
# root of this distribution, or <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: GPL-3.0-or-later
"""One applet per user.

Two applets are two identical tray icons, each polling the daemon and raising
its own notifications. The window's one-prompt-at-a-time guard is per process
as well, so between them they can stack two password prompts.

The check is an exclusive ``flock`` on a file in the user's runtime directory,
held for as long as the process lives. The kernel drops it when the process
ends, however it ends, so a crashed applet leaves nothing stale behind to
lock the user out. A pid file would need the pid checked against a process
table where the number may since have been handed to something else.

Pure and Qt-free so it can be tested without a display.
"""

from __future__ import annotations

import fcntl
import os
from pathlib import Path

LOCK_NAME = "ciscomvent-gui.lock"


class AlreadyRunning(Exception):
    """Another applet holds the lock."""


def lock_path() -> Path:
    """Where the lock lives, or OSError when the session offers nowhere.

    XDG_RUNTIME_DIR is per user, which is the scope wanted: autostart starts
    an applet for every account, and each needs its own. It is also private to
    that user, so nobody else can hold the lock to keep their applet out, and
    it goes when they log out.
    """
    base = os.environ.get("XDG_RUNTIME_DIR", "")
    # The basedir spec has a relative path treated the same as no path.
    if not os.path.isabs(base):
        raise OSError("XDG_RUNTIME_DIR is unset or not an absolute path")
    return Path(base) / LOCK_NAME


def claim() -> int:
    """Become the one running applet, for the life of this process.

    Raises AlreadyRunning when another process holds the lock. Raises OSError
    when the lock could not be tried at all, which says nothing either way
    about whether an applet is running.

    Returns the descriptor the lock hangs off, which the caller is expected
    never to close. A bare descriptor rather than a file object on purpose: an
    object closes when it is collected and the lock goes with it, and holding
    a lock for exactly as long as the process is what leaving a descriptor
    open does. Python opens it close-on-exec, so the pkexec run the window
    starts does not inherit the lock and cannot outlive the applet holding it.

    Nothing removes the file. It is empty, the runtime directory goes at
    logout, and unlinking it on the way out would open a window where two
    applets each lock a different file of the same name.
    """
    fd = os.open(lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if isinstance(exc, BlockingIOError):
            raise AlreadyRunning() from None
        raise
    return fd
