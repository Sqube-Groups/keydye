"""Runs the build with fake keys and collects what it did."""

import os
import signal
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field

from . import watch
from .dye import Dye, looks_sensitive
from .scan import IGNORED, Scanner, snapshot

# With these files a build could change the later steps of a GitHub workflow.
RUNNER_FILES = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY")
OUTPUT = "what the build prints"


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
    env = environment(dyes, keep)
    patterns = (*IGNORED, *ignore)
    arguments = [command] if isinstance(command, str) else list(command)
    if isinstance(command, str):
        shell = ["cmd", "/d", "/s", "/c"] if os.name == "nt" else ["bash", "-eo", "pipefail", "-c"]
        arguments = shell + arguments
    result = Result(dyes=dyes)
    # On systems where the temporary folder is inside the project, it must not count as output.
    with tempfile.TemporaryDirectory(prefix="keydye-") as temporary:
        log = os.path.join(temporary, "calls")
        home = os.path.join(temporary, "home")
        if watched:
            bait = Dye("a bait key file")
            dyes.append(bait)
            watch.make_home(os.path.expanduser("~"), home, bait)
            env["HOME"] = home
            arguments = watch.command(log, arguments)
        before = snapshot(root, patterns)
        with open(os.path.join(temporary, "output"), "w+b") as printed:
            result.code = _run(arguments, root, env, printed, timeout, show)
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
            if not path.startswith(temporary + os.sep):
                scanner.name(name, "the project")
                scanner.file(path, name)
        for image in images:
            _image(scanner, image, temporary)
        if watched:
            with open(log, encoding="ascii", errors="replace") as lines:
                result.seen = watch.read_log(lines, [home, *watch.real_homes()], watch.resolvers())
    result.leaks, result.not_checked, result.checked = scanner.leaks, scanner.not_checked, scanner.checked
    return result


def _run(arguments, root, env, printed, timeout, show):
    process = subprocess.Popen(arguments, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
    late = False

    def copy():
        while chunk := process.stdout.read1(65536):
            printed.write(chunk)
            if show:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()

    reader = threading.Thread(target=copy, daemon=True)
    reader.start()
    try:
        code = process.wait(timeout)
    except subprocess.TimeoutExpired:
        late = True
    finally:
        # Programs that are left running keep the output open and could still change files.
        reader.join(0 if late else 2)
        _kill(process)
        process.wait()
        reader.join(10)
        if not reader.is_alive():
            process.stdout.close()
    if reader.is_alive():
        raise Stop("the build left a program running that can't be stopped")
    return 124 if late else code


def _kill(process):
    if os.name == "nt":
        process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _image(scanner, image, temporary):
    """A Docker image: all layers, and its history, where build arguments stay readable."""
    path = os.path.join(temporary, "image.tar")
    done = subprocess.run(["docker", "save", "--output", path, "--", image], capture_output=True, text=True)
    if done.returncode:
        raise Stop(f"Docker image {image} could not be read: {done.stderr.strip()[:300]}")
    scanner.file(path, f"image {image}")
    os.remove(path)
