"""Runs the build with fake keys and collects what it did."""

import contextlib
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field

from . import processes, watch
from .dye import Dye, looks_sensitive
from .scan import IGNORED, LINK, Scanner, snapshot

# With these files a build could change the later steps of a GitHub workflow.
RUNNER_FILES = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY")
OUTPUT = "what the build prints"
LATE = 124


class Stop(Exception):
    """keydye can't give an honest result."""


@dataclass
class Result:
    code: int = 0
    dyes: list = field(default_factory=list)
    leaks: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    checked: int = 0
    seen: watch.Seen = None
    touched: list = field(default_factory=list)  # files for the later steps of a workflow
    strict: bool = False  # what can't be checked is a problem
    real: list = field(default_factory=list)  # real keys that this job holds


def environment(dyes, keep=()):
    """The environment for the build. Every real key in it is replaced by a fake one."""
    known = {dye.name for dye in dyes}
    env = {name: value for name, value in os.environ.items() if name not in RUNNER_FILES}
    for name in list(env):
        if name.startswith("ACTIONS_") and looks_sensitive(name):
            del env[name]
        elif looks_sensitive(name) and name not in known and name not in keep:
            dyes.append(Dye(name))
    env.update({dye.name: dye.value for dye in dyes})
    return env


def build(command, dyes, root=".", outputs=(), ignore=(), keep=(), images=(), watched=False, timeout=None, show=True):
    root = os.path.abspath(root)
    named = {dye.name for dye in dyes}
    env = environment(dyes, keep)
    real = [name for name in os.environ if looks_sensitive(name) and os.environ[name] and name not in keep
            and (name in named or name in env)]
    patterns = (*IGNORED, *ignore)
    arguments = [command] if isinstance(command, str) else list(command)
    if isinstance(command, str):
        shell = ["cmd", "/d", "/s", "/c"] if os.name == "nt" else ["bash", "-eo", "pipefail", "-c"]
        arguments = shell + arguments
    result = Result(dyes=dyes, real=sorted(real))
    runner_files = RunnerFiles()
    # On systems where the temporary folder is inside the project, it must not count as output.
    with tempfile.TemporaryDirectory(prefix="keydye-") as temporary:
        log = os.path.join(temporary, "calls")
        done = os.path.join(temporary, "done")
        home = os.path.join(temporary, "home")
        if watched:
            bait = Dye("a bait key file")
            dyes.append(bait)
            watch.make_home(os.path.expanduser("~"), home, bait)
            env["HOME"] = home
            arguments = watch.command(log, done, arguments)
        before = snapshot(root, patterns)
        with open(os.path.join(temporary, "output"), "w+b") as printed:
            try:
                result.code = _run(arguments, root, env, printed, timeout, show, done if watched else None)
            finally:
                result.touched = runner_files.restore()
            after = snapshot(root, patterns)
            scanner = Scanner(dyes)
            printed.seek(0)
            scanner.stream(printed, OUTPUT)
        changed = sorted(name for name, state in after.items() if before.get(name) != state)
        if outputs:
            changed = set()
            for output in outputs:
                wanted = os.path.relpath(os.path.join(root, output), root)
                files = {name for name in after if wanted in (".", name) or name.startswith(wanted + os.sep)}
                if not files and not result.code:
                    raise Stop(f"there is nothing to search in {output}")
                changed |= files
            changed = sorted(changed)
        for name in changed:
            path = os.path.join(root, name)
            if after[name][0] == LINK:
                scanner.not_checked.append((name, "is a link to a place that is not searched"))
            elif not path.startswith(temporary + os.sep):
                scanner.name(name, "the project")
                scanner.file(path, name)
        for image in images:
            _image(scanner, image, temporary)
        if watched:
            with open(log, encoding="ascii", errors="replace") as lines:
                result.seen = watch.read_log(lines, [home, *watch.real_homes()], watch.resolvers())
    result.leaks, result.not_checked, result.checked = scanner.leaks, scanner.not_checked, scanner.checked
    return result


def _run(arguments, root, env, printed, timeout, show, done=None):
    others = set(processes.below())
    process = subprocess.Popen(arguments, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=os.name != "nt")

    def copy():
        while chunk := process.stdout.read1(65536):
            printed.write(chunk)
            if show:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()

    reader = threading.Thread(target=copy, daemon=True)
    reader.start()
    code = LATE
    try:
        code = _wait(process, done, timeout)
    finally:
        # Programs that are left running keep the output open and could still change files.
        reader.join(0 if code == LATE else 0.5)
        stopped = processes.stop(process, others)
        reader.join(10)
        if not reader.is_alive():
            process.stdout.close()
    if reader.is_alive() or not stopped:
        raise Stop("the build left a program running that can't be stopped")
    return code


def _wait(process, done, timeout):
    """The exit code of the build, or LATE."""
    end = None if timeout is None else time.monotonic() + timeout
    if done is None:
        try:
            return process.wait(timeout)
        except subprocess.TimeoutExpired:
            return LATE
    while end is None or time.monotonic() < end:
        ended = process.poll()
        with contextlib.suppress(FileNotFoundError), open(done, encoding="ascii", errors="replace") as file:
            text = file.read()
            if text.endswith("\n"):
                return int(text) if text.strip().isdigit() else 1
        if ended is not None:
            return ended or 1  # strace stopped before the build did
        time.sleep(0.05)
    return LATE


class RunnerFiles:
    """The files through which a step talks to the later steps. A build can find them even without their names."""

    def __init__(self):
        self.before = {}
        for name in RUNNER_FILES:
            path = os.environ.get(name)
            state = self._read(path) if path else None
            if state is not None:
                self.before[name] = (path, *state)

    @staticmethod
    def _read(path, expected_size=None, expected_identity=None):
        try:
            before = os.lstat(path)
            size = before.st_size if expected_size is None else expected_size
            identity = (before.st_dev, before.st_ino)
            if (not stat.S_ISREG(before.st_mode) or before.st_size != size
                    or expected_identity is not None and identity != expected_identity):
                return None
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags)
            try:
                opened = os.fstat(descriptor)
                if (not stat.S_ISREG(opened.st_mode) or opened.st_size != size
                        or not os.path.samestat(before, opened)):
                    return None
                with os.fdopen(descriptor, "rb", closefd=False) as file:
                    text = file.read(size + 1)
                return (text, identity) if len(text) == size else None
            finally:
                os.close(descriptor)
        except (OSError, OverflowError):
            return None

    @staticmethod
    def _restore(path, text):
        directory = os.path.dirname(path) or os.curdir
        descriptor, replacement = tempfile.mkstemp(prefix=".keydye-", dir=directory)
        try:
            file = os.fdopen(descriptor, "wb")
            descriptor = None
            with file:
                file.write(text)
            try:
                os.replace(replacement, path)
            except OSError:
                if not stat.S_ISDIR(os.lstat(path).st_mode):
                    raise
                quarantine = tempfile.mkdtemp(prefix=".keydye-", dir=directory)
                displaced = os.path.join(quarantine, "replaced")
                os.replace(path, displaced)
                try:
                    os.replace(replacement, path)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.replace(displaced, path)
                    raise
                with contextlib.suppress(OSError):
                    os.rmdir(displaced)
                with contextlib.suppress(OSError):
                    os.rmdir(quarantine)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            with contextlib.suppress(FileNotFoundError):
                os.remove(replacement)

    def restore(self):
        """Undo what the build did, and return the names of the files it touched."""
        touched = []
        for name, (path, text, identity) in self.before.items():
            if self._read(path, len(text), identity) != (text, identity):
                touched.append(name)
                self._restore(path, text)
        return touched


def _image(scanner, image, temporary):
    """A Docker image: all layers, and its history, where build arguments stay readable."""
    path = os.path.join(temporary, "image.tar")
    done = subprocess.run(["docker", "save", "--output", path, "--", image], capture_output=True, text=True)
    if done.returncode:
        raise Stop(f"Docker image {image} could not be read: {done.stderr.strip()[:300]}")
    scanner.file(path, f"image {image}")
    os.remove(path)
