# Copyright (C) 2026  Jason Raveling <ciscomvent@webunraveling.com>
# Part of ciscomvent. This program comes with ABSOLUTELY NO WARRANTY; it is
# free software under the GNU GPL v3 or later. See the LICENSE file at the
# root of this distribution, or <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: GPL-3.0-or-later
"""One applet per user.

The lock is the kernel's, so these take it for real rather than stubbing it.
Two opens of one file conflict under flock even inside a single process, which
is what lets a test play both applets.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from ciscomvent.gui import instance

# No Qt here on purpose: this is the lock, not the message about it.

HOLDER = """
import time
from ciscomvent.gui import instance

instance.claim()
print("held", flush=True)
time.sleep(60)
"""


def _python(code: str, **kwargs) -> subprocess.Popen:
    """Run `code` in a child that can import whatever this process can."""
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.Popen([sys.executable, "-c", code], env=env, **kwargs)


@pytest.fixture
def runtime_dir(tmp_path, monkeypatch):
    """A runtime directory of our own, so the suite neither sees a real
    applet's lock nor holds one against it."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture
def other_applet(runtime_dir):
    """Another process holding the lock, as a running applet does."""
    proc = _python(HOLDER, stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    yield proc
    proc.kill()
    proc.wait()
    proc.stdout.close()


def test_a_second_applet_is_refused_while_the_first_runs(runtime_dir):
    first = instance.claim()
    try:
        with pytest.raises(instance.AlreadyRunning):
            instance.claim()
    finally:
        os.close(first)


def test_a_killed_applet_does_not_leave_the_lock_behind(other_applet):
    """SIGKILL, so nothing in the process gets a chance to tidy up. This is
    the case a pid file gets wrong: the file outlives the process, and the
    user is told an applet is running until they find and delete it."""
    with pytest.raises(instance.AlreadyRunning):
        instance.claim()

    other_applet.kill()
    other_applet.wait()

    os.close(instance.claim())


def test_a_child_of_the_applet_does_not_keep_the_lock(runtime_dir):
    """A flock belongs to the open file, and a child that inherits the
    descriptor holds it too. The window runs pkexec, so a password prompt
    left on screen would keep the lock after the applet had gone and nothing
    could start until someone dismissed it."""
    held = instance.claim()
    # close_fds off is how QProcess spawns: nothing but the descriptor's own
    # close-on-exec flag decides what the child is handed.
    child = _python("import time; time.sleep(60)", close_fds=False)
    try:
        os.close(held)
        os.close(instance.claim())
    finally:
        child.kill()
        child.wait()


def test_each_user_gets_an_applet_of_their_own(tmp_path, monkeypatch):
    """Autostart starts one for every account, so a lock the whole machine
    shared would let in whoever logged in first and nobody after."""
    held = []
    for user in ("1000", "1001"):
        (tmp_path / user).mkdir()
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / user))
        held.append(instance.claim())

    for fd in held:
        os.close(fd)


@pytest.mark.parametrize(
    "value",
    [None, "", "/nonexistent/run/user/1000"],
    ids=["unset", "empty", "missing"],
)
def test_nowhere_to_put_the_lock_is_not_a_running_applet(monkeypatch, value):
    """OSError and not AlreadyRunning, which is what lets the caller start
    anyway instead of telling the user about an applet that may not exist."""
    if value is None:
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    else:
        monkeypatch.setenv("XDG_RUNTIME_DIR", value)

    with pytest.raises(OSError):
        instance.claim()


def test_a_relative_runtime_dir_is_not_used(tmp_path, monkeypatch):
    """It would resolve against wherever the applet was started, so every
    working directory would get a lock of its own and an applet to go with
    it. The basedir spec has it treated the same as no path."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_RUNTIME_DIR", ".")

    with pytest.raises(OSError):
        instance.claim()

    assert not list(tmp_path.iterdir())
