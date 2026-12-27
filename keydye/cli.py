import argparse
import contextlib
import os
import secrets
import sys

from . import __version__, report, watch
from .dye import Dye, names_in_env_file
from .run import Stop, build

NAME = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"


def parser():
    p = argparse.ArgumentParser(prog="keydye", description="Run a build with fake keys and see where they come out.",
                                usage="keydye [options] -- command ...")
    p.add_argument("--secret", action="append", default=[], metavar="NAME",
                   help="a key the build uses. NAME=postgres://app:{dye}@db/shop gives it a certain shape")
    p.add_argument("--env-file", action="append", default=[], metavar="FILE",
                   help="take the names, not the values, from a file such as .env.example")
    p.add_argument("--public", action="append", default=[], metavar="NAME", help="a value that everybody may see")
    p.add_argument("--keep", action="append", default=[], metavar="NAME",
                   help="give the build the real value of this variable")
    p.add_argument("--out", action="append", default=[], metavar="PATH",
                   help="search only this file or folder. Default: everything the build changed")
    p.add_argument("--ignore", action="append", default=[], metavar="PATTERN", help="don't search these paths")
    p.add_argument("--image", action="append", default=[], metavar="IMAGE",
                   help="also search this Docker image, with its layers and history")
    p.add_argument("--watch", action="store_true",
                   help="Linux: also stop when the build looks for key files or reads other programs")
    p.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help="with --watch: stop when the build contacts anything else. *.npmjs.org works too")
    p.add_argument("--strict", action="store_true", help="also stop when something could not be searched")
    p.add_argument("--timeout", type=float, metavar="MINUTES", help="stop the build after this time")
    p.add_argument("--json", metavar="FILE", help="write the result as JSON")
    p.add_argument("--sarif", metavar="FILE", help="write the problems as SARIF, for alerts on GitHub")
    p.add_argument("--quiet", action="store_true", help="don't show what the build prints")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("command", nargs=argparse.REMAINDER, help=argparse.SUPPRESS)
    return p


def dyes_from(options):
    wanted = {}
    for file in options.env_file:
        with open(file, encoding="utf-8", errors="replace") as text:
            wanted.update(dict.fromkeys(names_in_env_file(text.read()), "{dye}"))
    wanted.update(dict.fromkeys(options.public, "{dye}"))
    for item in options.secret:
        name, _, template = item.partition("=")
        wanted[name] = template or "{dye}"
    for name in wanted:
        if not name or name[0].isdigit() or set(name) - set(NAME):
            raise ValueError(f"{name!r} is not a name for a variable")
    return [Dye(name, template, name in options.public) for name, template in wanted.items()
            if name not in options.keep]


def main(arguments=None, shell_command=None):
    p = parser()
    options = p.parse_args(arguments)
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    command = shell_command or command
    if not command:
        p.error("which command builds your project? Example: keydye --secret API_KEY -- npm run build")
    if options.allow_host and not options.watch:
        p.error("--allow-host needs --watch")
    if options.watch and not watch.available():
        p.error("--watch needs Linux with strace (sudo apt-get install strace)")
    try:
        dyes = dyes_from(options)
    except (OSError, ValueError) as error:
        p.error(str(error))

    on_github = os.environ.get("GITHUB_ACTIONS") == "true"
    pause = secrets.token_hex(16)
    if on_github:
        # The build may print anything. GitHub must not take it for instructions.
        print(f"::stop-commands::{pause}", flush=True)
    try:
        result = build(command, dyes, outputs=options.out, ignore=options.ignore, keep=options.keep,
                       images=options.image, watched=options.watch, show=not options.quiet,
                       timeout=options.timeout and options.timeout * 60)
    except FileNotFoundError as error:
        print(f"keydye: {error.filename} was not found", file=sys.stderr)
        return 2
    except Stop as error:
        print(f"keydye: {report.clean(error)}", file=sys.stderr)
        return 2
    finally:
        if on_github:
            print(f"\n::{pause}::", flush=True)
    result.strict = options.strict
    if not result.dyes:  # none named, and no key in the environment either
        print("keydye: no keys to follow. Name them with --secret or --env-file.", file=sys.stderr)
        return 2
    print(report.text(result, options.allow_host))
    if on_github:
        print(report.github(result, options.allow_host))
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
                file.write(report.markdown(result, options.allow_host))
    if options.sarif:
        with contextlib.suppress(FileNotFoundError):
            os.remove(options.sarif)  # maybe an old one, or one that the build put there
        # A build that failed says nothing about old alerts. An empty file would close them.
        if not result.code or report.problems(result, options.allow_host):
            with open(options.sarif, "w", encoding="utf-8") as file:
                file.write(report.as_sarif(result, options.allow_host))
    if options.json:
        with open(options.json, "w", encoding="utf-8") as file:
            file.write(report.as_json(result, options.allow_host))
    return report.exit_code(result, options.allow_host)
