import base64
import bz2
import gzip
import io
import json
import lzma
import os
import random
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
import zlib
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import action  # noqa: E402
from keydye import report, watch  # noqa: E402
from keydye.cli import main  # noqa: E402
from keydye.dye import Dye, looks_sensitive, names_in_env_file  # noqa: E402
from keydye.run import Result, RunnerFiles, Stop, build  # noqa: E402
from keydye.scan import CHUNK, Scanner, ignored  # noqa: E402


def scan(data, dye, **options):
    scanner = Scanner([dye], **options)
    scanner.bytes(data, "file")
    return scanner


def zipped(name, data):
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return file.getvalue()


def tarred(name, data):
    file = io.BytesIO()
    with tarfile.open(fileobj=file, mode="w") as archive:
        item = tarfile.TarInfo(name)
        item.size = len(data)
        archive.addfile(item, io.BytesIO(data))
    return file.getvalue()


class Forms(unittest.TestCase):
    def setUp(self):
        self.dye = Dye("API_KEY")
        self.raw = self.dye.core.encode()

    def form(self, data):
        leaks = scan(data, self.dye).leaks
        self.assertEqual(len(leaks), 1, leaks)
        return leaks[0].form

    def test_every_form_is_found(self):
        cases = {
            "as it is": self.raw, "reversed": self.raw[::-1], "in other letter case": self.raw.lower(),
            "as UTF-16": self.dye.core.encode("utf-16"),
            "as hex": self.raw.hex().encode(),
            "as character codes": ",".join(map(str, self.raw)).encode(), "in part": self.raw[:20],
        }
        for form, data in cases.items():
            with self.subTest(form):
                self.assertEqual(self.form(b"a = '" + data + b"'"), form)

    def test_many_keys_every_form(self):
        dyes = [Dye(f"KEY_{i}") for i in range(12)]
        scanner = Scanner(dyes)
        self.assertTrue(all(len(part) >= 6 for part, *_ in scanner.groups))
        for dye in dyes:
            for form, needle, _ in dye.needles():
                scanner.leaks.clear()
                scanner.bytes(b"x" * 50 + needle + b"y" * 50, "file")
                self.assertEqual([leak.name for leak in scanner.leaks], [dye.name], form)

    def test_hex_and_letter_case(self):
        for data in (self.raw.upper(), self.raw.swapcase()):
            self.assertEqual(self.form(data), "in other letter case")
        self.assertEqual(self.form(self.dye.core.encode("utf-16-be")), "as UTF-16")
        for pattern in ("{:02X}", "0x{:02x}, ", "0x{:02X},", "\\x{:02x}", "\\u00{:02x}", "%{:02X}", "{:02x} ",
                        "{:02x}:"):
            self.assertEqual(self.form("".join(pattern.format(b) for b in self.raw).encode()), "as hex", pattern)

    def test_base64_and_base32_at_every_position(self):
        for before in range(16):
            text = b"x" * before + self.raw + b"tail"
            self.assertEqual(self.form(base64.b64encode(text)), "as base64")
            self.assertEqual(self.form(base64.urlsafe_b64encode(text)), "as base64")
            self.assertEqual(self.form(base64.b32encode(text)), "as base32")

    def test_base64_cut_into_lines(self):
        for before in range(80):
            self.assertEqual(self.form(base64.encodebytes(b"x" * before + self.raw + b"y" * 90)), "as base64")

    def test_key_between_two_chunks(self):
        for shift in range(0, 40, 3):
            leaks = scan(b"\n" * (CHUNK - shift) + self.raw, self.dye).leaks
            self.assertEqual([(leak.form, leak.line) for leak in leaks], [("as it is", CHUNK - shift + 1)])

    def test_line_number(self):
        self.assertEqual(scan(b"a\nb\nkey=" + self.raw + b"\n", self.dye).leaks[0].line, 3)

    def test_clean_text_has_no_leak(self):
        self.assertEqual(scan(os.urandom(200_000) + b"API_KEY", self.dye).leaks, [])


class Packed(unittest.TestCase):
    def setUp(self):
        self.dye = Dye("API_KEY")
        self.raw = b"const key = '" + self.dye.core.encode() + b"'"

    def test_archives_and_compressed_files(self):
        cases = {"gzip": gzip.compress(self.raw), "bzip2": bz2.compress(self.raw), "xz": lzma.compress(self.raw),
                 "zip": zipped("a.js", self.raw), "tar": tarred("a.js", self.raw),
                 "tar.gz in zip": zipped("a.tgz", gzip.compress(tarred("a.js", self.raw)))}
        for name, data in cases.items():
            with self.subTest(name):
                scanner = scan(data, self.dye)
                self.assertEqual([leak.name for leak in scanner.leaks], ["API_KEY"])
                self.assertEqual(scanner.not_checked, [])

    def test_deb_package_and_zlib(self):
        header = b"control.tar.gz/ 0           0     0     100644  %-10d`\n"
        data = gzip.compress(self.raw)
        package = b"!<arch>\n" + header % 3 + b"abc\n" + header % len(data) + data
        for packed in (package, zlib.compress(self.raw), zlib.compress(b"\0" * (3 * CHUNK) + self.raw)):
            self.assertTrue(scan(packed, self.dye).leaks)
        self.assertEqual(scan(b"x^2 is a formula", self.dye).not_checked, [])

    def test_broken_files_never_crash(self):
        chance = random.Random(7)
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            info = tarfile.TarInfo("a")
            info.size = len(self.raw)
            archive.addfile(info, io.BytesIO(self.raw))
        header = b"a/              0           0     0     100644  %-10d`\n" % len(self.raw)
        good = [zipped("a.txt", self.raw), tar.getvalue(), gzip.compress(self.raw), bz2.compress(self.raw),
                lzma.compress(self.raw), zlib.compress(self.raw), b"!<arch>\n" + header + self.raw]
        for _ in range(int(os.environ.get("KEYDYE_FUZZ", "300"))):
            for data in good:
                broken = bytearray(data)
                for _ in range(chance.randint(1, 6)):
                    broken[chance.randrange(len(broken))] = chance.randrange(256)
                scan(bytes(broken[:chance.randint(1, len(broken))]), self.dye)

    def test_key_in_a_packed_file_name(self):
        self.assertTrue(scan(zipped(self.dye.core + ".txt", b""), self.dye).leaks)

    def test_bomb_is_stopped_and_reported(self):
        scanner = scan(gzip.compress(b"\0" * 5_000_000), self.dye, max_unpacked=1_000_000)
        self.assertEqual(scanner.not_checked, [("file", "too big when unpacked")])

    def test_what_cannot_be_opened_is_reported(self):
        for data in (b"\x28\xb5\x2f\xfd1234", b"\x1f\x8b broken", b"Rar!1234"):
            self.assertEqual(len(scan(data, self.dye).not_checked), 1, data)

    def test_packed_too_deep_is_reported(self):
        data = self.raw
        for _ in range(9):
            data = gzip.compress(data)
        self.assertIn("packed too deep", scan(data, self.dye).not_checked[0][1])


class Names(unittest.TestCase):
    def test_sensitive_names(self):
        for name in ("API_KEY", "githubToken", "DB_PASSWORD", "SENTRY_DSN", "STRIPE_SECRET"):
            self.assertTrue(looks_sensitive(name), name)
        for name in ("PWD", "PATH", "KEYBOARD", "MONKEY", "SHOP_REGION"):
            self.assertFalse(looks_sensitive(name), name)

    def test_env_file_gives_only_names(self):
        self.assertEqual(names_in_env_file("# A=1\nB=real\nexport C = 2\n\nnot a line\n"), ["B", "C"])

    def test_template_needs_the_fake_part(self):
        with self.assertRaises(ValueError):
            Dye("A", "fixed")

    def test_ignore(self):
        self.assertTrue(ignored("app/node_modules/x/y.js", ["node_modules"]))
        self.assertTrue(ignored(".git/objects/ab", [".git/objects"]))
        self.assertTrue(ignored("dist/a.map", ["*.map"]))
        self.assertFalse(ignored("dist/node_modules.js", ["node_modules"]))


class Project(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name

    def build(self, code, dyes, **options):
        options.setdefault("show", False)
        return build([sys.executable, "-c", code], dyes, root=self.root, **options)

    def test_finds_the_key_in_a_built_file(self):
        result = self.build("import os; open('app.js', 'w').write('k=' + os.environ['API_KEY'])", [Dye("API_KEY")])
        self.assertEqual([(leak.name, leak.place) for leak in result.leaks], [("API_KEY", "app.js")])
        self.assertEqual(report.exit_code(result), 1)

    def test_finds_the_key_in_what_is_printed(self):
        result = self.build("import os; print(os.environ['API_KEY'])", [Dye("API_KEY")])
        self.assertEqual([leak.place for leak in result.leaks], ["what the build prints"])

    def test_clean_build(self):
        result = self.build("open('app.js', 'w').write('hello')", [Dye("API_KEY")])
        self.assertEqual((result.leaks, report.exit_code(result)), ([], 0))

    def test_public_value_is_fine(self):
        dye = Dye("SITE_ID", allowed=True)
        result = self.build("import os; print(os.environ['SITE_ID'])", [dye])
        self.assertEqual((len(result.leaks), report.exit_code(result)), (1, 0))

    def test_old_file_time_does_not_hide_a_file(self):
        result = self.build("import os; open('a', 'w').write(os.environ['K']); os.utime('a', (0, 0))", [Dye("K")])
        self.assertEqual(len(result.leaks), 1)

    def test_only_some_outputs(self):
        code = "import os; os.mkdir('dist'); [open(n, 'w').write(os.environ['K']) for n in ('dist/a', 'cache')]"
        result = self.build(code, [Dye("K")], outputs=["dist"])
        self.assertEqual([leak.place for leak in result.leaks], [os.path.join("dist", "a")])

    def test_nothing_to_search_is_not_a_pass(self):
        with self.assertRaises(Stop):
            self.build("open('app.js', 'w').write('hello')", [Dye("K")], outputs=["dits"])
        leak = "import os; open('app.js', 'w').write(os.environ['K'])"
        self.assertTrue(self.build(leak, [Dye("K")], outputs=[os.path.join(self.root, "app.js")]).leaks)

    def test_real_keys_never_reach_the_build(self):
        real = {"SHOP_TOKEN": "real-value", "ACTIONS_RUNTIME_TOKEN": "real-value", "GITHUB_ENV": "real-value",
                "REGION": "in", "KEPT_TOKEN": "kept"}
        code = "import json, os; json.dump(dict(os.environ), open('env.json', 'w'))"
        with mock.patch.dict(os.environ, real):
            self.build(code, [Dye("API_KEY")], keep=["KEPT_TOKEN"])
        with open(os.path.join(self.root, "env.json")) as file:
            seen = json.load(file)
        self.assertNotIn("real-value", seen.values())
        self.assertEqual((seen["REGION"], seen["KEPT_TOKEN"]), ("in", "kept"))

    def test_failed_build_is_not_a_pass(self):
        self.assertEqual(report.exit_code(self.build("raise SystemExit(3)", [Dye("K")])), 2)

    def test_timeout(self):
        self.assertEqual(self.build("import time; time.sleep(60)", [Dye("K")], timeout=1).code, 124)

    @unittest.skipIf(os.name == "nt", "needs bash")
    def test_program_left_running(self):
        start = time.monotonic()
        result = build("sleep 60 & echo done", [Dye("K")], root=self.root, show=False)
        self.assertEqual(result.code, 0)
        self.assertLess(time.monotonic() - start, 20)

    @unittest.skipIf(os.name == "nt", "needs links")
    def test_links_are_not_followed(self):
        outside = tempfile.NamedTemporaryFile("w", delete=False)
        self.addCleanup(os.remove, outside.name)
        code = f"import os; open({outside.name!r}, 'w').write(os.environ['K']); os.symlink({outside.name!r}, 'link')"
        self.assertEqual(self.build(code, [Dye("K")]).leaks, [])


class Untrusted(unittest.TestCase):
    """A build can choose file names. They must not become instructions for GitHub or Markdown."""

    def test_names_are_cleaned(self):
        dye = Dye("K")
        scanner = scan(zipped("a\n::set-output name=x::y|<b>[z](http://x)", dye.core), dye)
        result = Result(leaks=scanner.leaks, dyes=[dye], checked=1)
        for text in (report.github(result), report.text(result)):
            self.assertFalse([line for line in text.splitlines() if line.strip().startswith("::set-output")])
        self.assertNotIn("<b>", report.markdown(result))
        self.assertNotIn("[z](", report.markdown(result))

    def test_build_output_cannot_give_instructions(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}), redirect_stdout(out):
            main(["--secret", "K", "--quiet", "--", sys.executable, "-c", "pass"])
        lines = out.getvalue().split()
        self.assertRegex(lines[0], r"^::stop-commands::[0-9a-f]{32}$")
        self.assertIn(f"::{lines[0].split('::')[2]}::", lines)


class Hostile(unittest.TestCase):
    """What a bad build could do against keydye itself."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = os.path.realpath(folder.name)

    def build(self, script, **options):
        return build(script, [Dye("K")], root=self.root, show=False, **options)

    def test_later_steps_of_the_workflow_are_protected(self):
        with tempfile.TemporaryDirectory() as commands:
            path = os.path.join(commands, "set_env_1")
            with open(path, "w") as file:
                file.write("A=1\n")
            with mock.patch.dict(os.environ, {"GITHUB_ENV": path}):
                code = f"import os; assert 'GITHUB_ENV' not in os.environ; open({path!r}, 'a').write('NODE_OPTIONS=x')"
                result = build([sys.executable, "-c", code], [Dye("K")], root=self.root, show=False)
            with open(path) as file:
                self.assertEqual(file.read(), "A=1\n")
        self.assertEqual((result.touched, report.exit_code(result)), (["GITHUB_ENV"], 1))

    def test_unchanged_runner_file_is_left_alone(self):
        with tempfile.TemporaryDirectory() as commands:
            path = os.path.join(commands, "set_env_1")
            with open(path, "wb") as file:
                file.write(b"A=1\n")
            with mock.patch.dict(os.environ, {"GITHUB_ENV": path}, clear=True):
                runner_files = RunnerFiles()
            identity = os.stat(path).st_ino
            self.assertEqual(runner_files.restore(), [])
            self.assertEqual(os.stat(path).st_ino, identity)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(socket, "AF_UNIX"), "needs POSIX special files")
    def test_unexpected_runner_files_are_restored_without_being_read(self):
        original = b"A=1\n"

        def regular(path, text=original):
            with open(path, "wb") as file:
                file.write(text)

        def directory(path):
            os.mkdir(path)
            regular(os.path.join(path, "untrusted"), b"x")

        def symlink(path):
            regular(path + "-target", b"outside")
            os.symlink(path + "-target", path)

        def unix_socket(path):
            listener = socket.socket(socket.AF_UNIX)
            listener.bind(path)
            return listener

        for kind, replace in {
            "missing file": lambda path: None,
            "same-content regular file": regular,
            "oversized regular file": lambda path: regular(path, original + b"x" * 1_000_000),
            "symlink": symlink,
            "FIFO": os.mkfifo,
            "directory": directory,
            "socket": unix_socket,
        }.items():
            with self.subTest(kind), tempfile.TemporaryDirectory() as commands:
                path = os.path.join(commands, "set_env_1")
                regular(path)
                with mock.patch.dict(os.environ, {"GITHUB_ENV": path}, clear=True):
                    runner_files = RunnerFiles()
                os.remove(path)
                resource = replace(path)
                try:
                    _, text, identity = runner_files.before["GITHUB_ENV"]
                    with mock.patch("keydye.run.os.open") as opened:
                        self.assertIsNone(runner_files._read(path, len(text), identity))
                    opened.assert_not_called()
                    self.assertEqual(runner_files.restore(), ["GITHUB_ENV"])
                    self.assertTrue(stat.S_ISREG(os.lstat(path).st_mode))
                    with open(path, "rb") as file:
                        self.assertEqual(file.read(), original)
                    if kind == "symlink":
                        with open(path + "-target", "rb") as file:
                            self.assertEqual(file.read(), b"outside")
                finally:
                    if resource is not None:
                        resource.close()

    @unittest.skipUnless(sys.platform == "linux", "needs Linux")
    def test_detached_program_is_stopped(self):
        for watched in (False, True) if watch.available() else (False,):
            start = time.monotonic()
            result = self.build("setsid bash -c 'sleep 2; echo $K >late' >/dev/null 2>&1 & exit 0", watched=watched)
            self.assertEqual(result.code, 0)
            self.assertLess(time.monotonic() - start, 1.9)
        time.sleep(2.2)
        self.assertEqual(os.listdir(self.root), [])

    @unittest.skipUnless(sys.platform == "linux" and watch.available(), "needs Linux with strace")
    def test_exit_code_and_timeout_when_watched(self):
        self.assertEqual(self.build("exit 7", watched=True).code, 7)
        self.assertEqual(self.build("sleep 60", watched=True, timeout=1).code, 124)

    @unittest.skipIf(os.name == "nt", "needs links")
    def test_link_to_outside_is_reported(self):
        with tempfile.TemporaryDirectory() as outside:
            result = self.build(f"echo $K >{outside}/a; ln -s {outside} dist; ln -s dist inside; touch b; ln -s b c")
        self.assertEqual(sorted(name for name, _ in result.not_checked), ["dist", "inside"])
        self.assertEqual(report.exit_code(result), 0)
        result.strict = True
        self.assertEqual(report.exit_code(result), 1)

    def test_warns_about_real_keys_in_the_job(self):
        with mock.patch.dict(os.environ, {"SHOP_TOKEN": "real", "GITHUB_ACTIONS": "true"}):
            result = build([sys.executable, "-c", "pass"], [Dye("K")], root=self.root, show=False)
            self.assertIn("SHOP_TOKEN", report.text(result))
        self.assertNotIn("real-", report.text(result))


class CommandLine(unittest.TestCase):
    def run_main(self, *arguments):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            try:
                code = main(list(arguments))
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue() + err.getvalue()

    def test_wrong_use(self):
        for arguments in ([], ["--secret", "A-B", "--", "x"], ["--secret", "A=fixed", "--", "x"],
                          ["--allow-host", "a.b", "--", "x"], ["--env-file", "missing", "--", "x"]):
            self.assertEqual(self.run_main(*arguments)[0], 2, arguments)

    def test_unknown_command(self):
        self.assertEqual(self.run_main("--secret", "A", "--", "no-such-program-here")[0], 2)

    def test_sarif_has_one_stable_alert_per_key(self):
        def alerts(name):
            with tempfile.TemporaryDirectory() as folder:
                here = os.getcwd()
                os.chdir(folder)
                try:
                    code = f"import os; [open(n, 'w').write(os.environ['K']) for n in ('{name}', 'z.js')]"
                    self.assertEqual(self.run_main("--secret=K", "--sarif=a", "--quiet", "--", sys.executable, "-c",
                                                   code)[0], 1)
                    with open("a") as file:
                        return json.load(file)["runs"][0]["results"]
                finally:
                    os.chdir(here)
        first, second = alerts("a1 b.js"), alerts("a2.js")
        self.assertEqual((len(first), len(second)), (1, 1))
        self.assertEqual(first[0]["partialFingerprints"], second[0]["partialFingerprints"])
        self.assertEqual(first[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a1%20b.js")

    def test_failed_build_does_not_close_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "a.sarif")
            with open(path, "w") as file:
                file.write("from the build")
            self.run_main("--secret=K", f"--sarif={path}", "--quiet", "--", sys.executable, "-c", "raise SystemExit(1)")
            self.assertFalse(os.path.exists(path))

    def test_action_inputs_stay_plain_text(self):
        env = {"KEYDYE_SECRETS": "A\n\n B={dye}; rm -rf / \n", "KEYDYE_WATCH": "false", "KEYDYE_TIMEOUT": "5", "X": "1"}
        self.assertEqual(action.arguments(env), ["--secret=A", "--secret=B={dye}; rm -rf /", "--timeout=5"])
        self.assertEqual(env, {"X": "1"})


@unittest.skipIf(os.name == "nt", "--watch is only for Linux")
class Watching(unittest.TestCase):
    def log(self, *lines):
        return watch.read_log(lines, ["/h"], {"9.9.9.9"})

    @staticmethod
    def hex(data):
        return "".join(f"\\x{byte:02x}" for byte in data)

    def test_reading_the_log(self):
        question = b"\x12\x34\x01\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1"
        answer = b"\x12\x34\x81\x80\0\1\0\1\0\0\0\0\7example\3com\0\0\1\0\1\xc0\x0c\0\1\0\1\0\0\0\1\0\4\5\6\7\x08"
        connect = 'connect(3, {{sa_family=AF_INET, sin_port=htons({}), sin_addr=inet_addr("{}")}}, 16) = 0'
        seen = self.log(
            f'7 execve("{self.hex(b"/bin/node")}", ["x"], 0x1) = 0', "7 clone(child_stack=NULL) = 8",
            f'8 openat(AT_FDCWD, "{self.hex(b"/h/.ssh/id_rsa")}", O_RDONLY) = 3<{self.hex(b"/h/.ssh/id_rsa")}>',
            f'8 openat(AT_FDCWD, "{self.hex(b"/h/.aws/credentials")}", O_RDONLY) = -1 ENOENT',
            f'8 openat(AT_FDCWD, "{self.hex(b"/proc/1/environ")}", O_RDONLY) = 3<{self.hex(b"/proc/1/environ")}>',
            "8 " + connect.format(53, "9.9.9.9"), f'8 sendto(3, "{self.hex(question)}", 29, 0, NULL, 0) = 29',
            f'8 recvfrom(3, "{self.hex(answer)}", 1024, 0) = 45', "8 " + connect.format(443, "5.6.7.8"),
            "8 " + connect.format(443, "1.1.1.1"), "8 " + connect.format(443, "127.0.0.1"),
            f'8 sendto(3, "{self.hex(b"SG" + bytes(range(200)))}", 200, 0, NULL, 0) = 200')
        self.assertEqual(seen.bait, {".ssh/id_rsa": {"node"}})
        self.assertEqual(seen.memory, {"node"})
        self.assertEqual(seen.hosts, {"example.com": {"node"}, "1.1.1.1": {"node"}})

    def test_calls_cut_in_two(self):
        seen = self.log(
            f'7 execve("{self.hex(b"/bin/node")}", ["x"], 0x1) = 0', "7 clone(child_stack=NULL <unfinished ...>",
            f'8 openat(AT_FDCWD, "{self.hex(b"id_rsa")}", O_RDONLY <unfinished ...>', "7 <... clone resumed>) = 8",
            f'8 <... openat resumed>) = 3<{self.hex(b"/h/.ssh/id_rsa")}>')
        self.assertEqual(seen.bait, {".ssh/id_rsa": {"node"}})

    def test_a_thread_may_read_its_own_program(self):
        seen = self.log("7 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD) = 8",
                        f'8 openat(AT_FDCWD, "{self.hex(b"/proc/7/environ")}", 0) = 3<{self.hex(b"/proc/7/environ")}>',
                        f'9 openat(AT_FDCWD, "{self.hex(b"/proc/self/mem")}", 0) = 3<{self.hex(b"/proc/2/mem")}>')
        self.assertEqual(seen.memory, set())

    def test_broken_dns_packets(self):
        for packet in (b"", b"\0" * 17, b"\0\0\0\0\0\1" + b"\xc0\x0c" * 20, os.urandom(600)):
            watch.dns(packet)

    def test_home_hides_real_key_files(self):
        with tempfile.TemporaryDirectory() as folder:
            real, new = os.path.join(folder, "real"), os.path.join(folder, "new")
            os.makedirs(os.path.join(real, ".ssh"))
            os.makedirs(os.path.join(real, ".config", "gh"))
            os.makedirs(os.path.join(real, ".cargo"))
            for name in (".ssh/id_rsa", ".ssh/other", ".config/gh/hosts.yml", ".cargo/tool"):
                with open(os.path.join(real, name), "w") as file:
                    file.write("real")
            if os.name == "nt":
                self.skipTest("needs links")
            watch.make_home(real, new, Dye("bait"))
            with open(os.path.join(new, ".ssh/id_rsa")) as file:
                self.assertNotIn("real", file.read())
            self.assertFalse(os.path.exists(os.path.join(new, ".ssh/other")))
            self.assertTrue(os.path.exists(os.path.join(new, ".cargo/tool")))

    @unittest.skipUnless(sys.platform == "linux" and watch.available(), "needs Linux with strace")
    def test_a_thief_is_seen(self):
        with tempfile.TemporaryDirectory() as folder:
            script = "cat ~/.aws/credentials > stolen.txt; head -c 1 /proc/$PPID/environ >/dev/null || true"
            result = build(script, [Dye("K")], root=folder, watched=True, show=False)
        self.assertEqual(result.seen.bait, {".aws/credentials": {"cat"}})
        self.assertIn("head", result.seen.memory)
        self.assertEqual([leak.place for leak in result.leaks], ["stolen.txt"])

    @unittest.skipUnless(sys.platform == "linux" and watch.available(), "needs Linux with strace")
    def test_a_thief_who_takes_a_detour_is_seen(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as real:
            os.mkdir(os.path.join(real, ".ssh"))
            with open(os.path.join(real, ".ssh/id_rsa"), "w") as file:
                file.write("x")
            script = f"cd ~/.aws; cat credentials >/dev/null; ln -s ~/.kube/config {folder}/a;" \
                     f"cat {folder}/a >/dev/null; cat {real}/.ssh/id_rsa > /dev/null"
            with mock.patch.dict(os.environ, {"HOME": real}):
                result = build(script, [Dye("K")], root=folder, watched=True, show=False)
        self.assertEqual(set(result.seen.bait), {".aws/credentials", ".kube/config", ".ssh/id_rsa"})


@unittest.skipUnless(os.environ.get("KEYDYE_DOCKER_TEST"), "set KEYDYE_DOCKER_TEST=1 to test with Docker")
class Docker(unittest.TestCase):
    def test_build_argument_stays_in_the_image(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "Dockerfile"), "w") as file:
                file.write("FROM busybox\nARG NPM_TOKEN\nRUN echo install > /done\n")
            self.addCleanup(subprocess.run, ["docker", "rmi", "-f", "keydye-test"], capture_output=True)
            result = build("docker build --build-arg NPM_TOKEN -t keydye-test .", [Dye("NPM_TOKEN")], root=folder,
                           images=["keydye-test"], show=False)
        self.assertTrue([leak for leak in result.leaks if leak.place.startswith("image keydye-test")])


if __name__ == "__main__":
    unittest.main()
