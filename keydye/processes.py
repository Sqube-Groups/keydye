"""Stops everything that a build started, also programs that try to outlive it."""

import contextlib
import ctypes
import os
import signal
import subprocess
import sys
import time

ADOPT = 36  # PR_SET_CHILD_SUBREAPER in Linux


def below():
    """The numbers of all running programs that this one started, directly or not. Only on Linux."""
    if sys.platform != "linux":
        return []
    # From now on programs that lose their parent become children of this one, so they can't get away.
    ctypes.CDLL(None).prctl(ADOPT, 1, 0, 0, 0)
    children = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            with contextlib.suppress(OSError):
                with open(f"/proc/{name}/stat", "rb") as file:
                    state, parent = file.read().rpartition(b")")[2].split()[:2]
                if state != b"Z":
                    children.setdefault(int(parent), []).append(int(name))
    found, todo = [], [os.getpid()]
    while todo:
        new = children.get(todo.pop(), [])
        found += new
        todo += new
    return found


def stop(process, others=()):
    """Stop a build with everything it started. Returns whether that worked."""
    if os.name == "nt":
        # taskkill also finds the children, as long as their parent still runs
        if process.poll() is None:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True)
        process.kill()
        process.wait()
        return True
    if sys.platform != "linux":
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        return True
    end = time.monotonic() + 10
    # strace goes last, so that it can write down everything it saw
    patient = time.monotonic() + 5
    while time.monotonic() < end:
        running = [pid for pid in below() if pid not in others]
        if not running:
            process.wait()
            return True
        for pid in running:
            if pid != process.pid or running == [pid] and time.monotonic() > patient:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)
        process.poll()
        time.sleep(0.02)
    return False
