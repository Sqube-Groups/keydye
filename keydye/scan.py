"""Finds fake keys in files, also inside archives and compressed files."""

import bz2
import fnmatch
import gzip
import io
import lzma
import os
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass

CHUNK = 1 << 20
MAX_DEPTH = 6
MAX_SCANNED = 4 << 30  # in total, across files and unpacked contents
MAX_UNPACKED = MAX_SCANNED  # the old name is kept for callers that set a smaller test limit
LINK = "link"
KEEP_IN_MEMORY = 64 << 20
IGNORED = ("node_modules", ".venv", "venv", ".git/objects")
# Compressed with something Python can't open. They are listed, never silently skipped.
CLOSED = {b"\x28\xb5\x2f\xfd": "zstd", b"7z\xbc\xaf\x27\x1c": "7-Zip", b"Rar!": "RAR", b"\x04\x22\x4d\x18": "LZ4",
          b"\xed\xab\xee\xdb": "RPM", b"hsqs": "SquashFS", b"MSCF": "CAB", b"\xd0\xcf\x11\xe0": "MSI", b"LZIP": "lzip"}


@dataclass(frozen=True)
class Leak:
    name: str
    form: str
    place: str
    line: int  # 0 when a line number makes no sense
    allowed: bool


class TooBig(Exception):
    pass


class _Part:
    """The next bytes of a stream."""

    def __init__(self, stream, size):
        self.stream, self.left = stream, size

    def read(self, size):
        data = self.stream.read(min(size, self.left))
        self.left -= len(data)
        return data


class _Zlib:
    def __init__(self, stream):
        self.stream, self.unpack, self.started = stream, zlib.decompressobj(), False

    def read(self, size):
        while not self.unpack.eof:
            packed = self.unpack.unconsumed_tail or self.stream.read(CHUNK)
            data = self.unpack.decompress(packed, size)
            self.started = self.started or bool(data)
            if data or not packed:
                return data
        return b""


def shared(needles):
    """The longest start or end that all needles have in common. It may be empty, which rules out nothing."""
    start = os.path.commonprefix(needles)
    end = os.path.commonprefix([needle[::-1] for needle in needles])[::-1]
    return max(start, end, key=len)


class Scanner:
    def __init__(self, dyes, max_unpacked=MAX_SCANNED):
        self.dyes = {dye.name: dye for dye in dyes}
        # One group per form. A group is searched only where the part that all its needles share was found.
        self.groups = []
        for same_form in zip(*(dye.needles() for dye in self.dyes.values())):
            needles = [needle for _, needle, _ in same_form]
            form, _, folded = same_form[0]
            self.groups.append((shared(needles), form, folded, list(zip(self.dyes, needles))))
        self.overlap = max((len(needle) for *_, group in self.groups for _, needle in group), default=1) - 1
        self.left = max_unpacked
        self.leaks = []
        self.not_checked = []
        self.checked = 0

    def file(self, path, place):
        try:
            with open(path, "rb") as stream:
                self.stream(stream, place, os.fstat(stream.fileno()).st_size)
        except OSError as error:
            self.not_checked.append((place, error.strerror or "could not be read"))

    def bytes(self, data, place):
        self.stream(io.BytesIO(data), place, len(data))

    def stream(self, stream, place, size=None, depth=0):
        """Search a seekable stream and everything packed in it."""
        self.checked += 1
        if size is not None and size > self.left:
            self.not_checked.append((place, "scan byte limit exceeded"))
            return
        before = len(self.leaks)
        try:
            self._search(stream, place)
        except TooBig:
            self.not_checked.append((place, "scan byte limit exceeded"))
            return
        outside = len(self.leaks)
        stream.seek(0)
        head = stream.read(6)
        stream.seek(0)
        closed = next((name for magic, name in CLOSED.items() if head.startswith(magic)), None)
        if closed is None and place.endswith(".br"):
            closed = "Brotli"
        if closed:
            self.not_checked.append((place, f"{closed} can't be opened"))
            return
        if depth >= MAX_DEPTH:
            self.not_checked.append((place, "packed too deep"))
            return
        try:
            self._unpack(stream, head, place, depth)
        except TooBig:
            self.not_checked.append((place, "too big when unpacked"))
        except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zlib.error, lzma.LZMAError,
                tarfile.TarError, zipfile.BadZipFile) as error:
            self.not_checked.append((place, f"could not be unpacked ({type(error).__name__})"))
        # A tar file shows a key twice, as a whole and in the packed file. The packed file says more.
        inside = {leak.name for leak in self.leaks[outside:]}
        self.leaks[before:outside] = [leak for leak in self.leaks[before:outside] if leak.name not in inside]

    def _unpack(self, stream, head, place, depth):
        opener = {b"\x1f\x8b": gzip.open, b"BZ": bz2.open, b"\xfd7": lzma.open}.get(head[:2])
        if opener and (head[:2] != b"BZ" or head[2:3] == b"h"):
            with opener(stream) as inner:
                self._inner(inner, f"{place} (unpacked)", depth)
        elif zipfile.is_zipfile(stream):
            with zipfile.ZipFile(stream) as archive:
                for item in archive.infolist():
                    self.name(item.filename, place)
                    if item.is_dir():
                        continue
                    if item.flag_bits & 1:
                        self.not_checked.append((f"{place} > {item.filename}", "has a password"))
                        continue
                    with archive.open(item) as inner:
                        self._inner(inner, f"{place} > {item.filename}", depth)
        elif head == b"!<arch":
            self._ar(stream, place, depth)
        elif head[:1] == b"x" and int.from_bytes(head[:2], "big") % 31 == 0:
            stream.seek(0)
            unpacked = _Zlib(stream)
            try:
                self._inner(unpacked, f"{place} (unpacked)", depth)
            except zlib.error:
                if unpacked.started:  # else it only looked like zlib
                    raise
        elif self._is_tar(stream):
            with tarfile.open(fileobj=stream, mode="r:") as archive:
                for item in archive:
                    self.name(item.name, place)
                    if item.isfile():
                        inner = archive.extractfile(item)
                        if inner is not None:
                            self._inner(inner, f"{place} > {item.name}", depth)

    def _ar(self, stream, place, depth):
        """The format of .deb packages and .a libraries."""
        stream.seek(8)
        while len(header := stream.read(60)) == 60:
            name, size = header[:16].decode("latin-1").strip(" /"), int(header[48:58])
            if size < 0:
                raise ValueError("negative size")
            start = stream.tell()
            self._inner(_Part(stream, size), f"{place} > {name}", depth)
            stream.seek(start + size + size % 2)

    @staticmethod
    def _is_tar(stream):
        stream.seek(257)
        magic = stream.read(5)
        stream.seek(0)
        return magic == b"ustar"

    def _inner(self, inner, place, depth):
        """Copy a packed file out, counting real bytes: the size in the archive can be a lie."""
        with tempfile.SpooledTemporaryFile(max_size=KEEP_IN_MEMORY) as copy:
            size = 0
            while chunk := inner.read(min(CHUNK, self.left - size + 1)):
                size += len(chunk)
                if size > self.left:
                    raise TooBig
                copy.write(chunk)
            copy.seek(0)
            self.stream(copy, place, size=size, depth=depth + 1)

    def name(self, name, place):
        self._search(io.BytesIO(name.encode("utf-8", "surrogateescape")), f"{place} (a file name)", lines=False)

    def _search(self, stream, place, lines=True):
        found = {}  # name: (form, line). A whole key is worth more than a part of it.
        tail, line, binary = b"", 1, False
        while chunk := self._read(stream):
            binary = binary or b"\0" in chunk[:8192]
            window = tail + chunk
            lower = window.lower()
            for part, form, folded, group in self.groups:
                text = lower if folded else window
                if part not in text:
                    continue
                for name, needle in group:
                    known = found.get(name)
                    if known and (form == "in part" or known[0] != "in part"):
                        continue
                    at = text.find(needle)
                    if at >= 0:
                        found[name] = (form, 0 if binary or not lines else line + window.count(b"\n", 0, at))
            tail = window[-self.overlap:] if self.overlap else b""
            line += window.count(b"\n", 0, len(window) - len(tail))
        for name, (form, where) in found.items():
            self.leaks.append(Leak(name, form, place, where, self.dyes[name].allowed))

    def _read(self, stream):
        """Read no more than the aggregate search budget, plus one byte to detect overflow."""
        chunk = stream.read(min(CHUNK, self.left + 1))
        if len(chunk) > self.left:
            self.left = 0
            raise TooBig
        self.left -= len(chunk)
        return chunk


def ignored(relative, patterns):
    """True when a path, or a folder above it, matches a pattern."""
    parts = relative.replace(os.sep, "/").split("/")
    for pattern in patterns:
        size = pattern.count("/") + 1
        for start in range(len(parts)):
            if fnmatch.fnmatchcase("/".join(parts[start:start + size]), pattern):
                return True
        if fnmatch.fnmatchcase("/".join(parts), pattern):
            return True
    return False


def _same_drive(one, two):
    return os.path.splitdrive(os.path.realpath(one))[0] == os.path.splitdrive(os.path.realpath(two))[0]


def snapshot(root, patterns=IGNORED):
    """Every file below root with what tells us later whether it changed. Links are not followed, but noted."""
    files = {}
    real_root = os.path.realpath(root)
    for folder, folders, names in os.walk(root):
        inside = os.path.relpath(folder, root)
        for name in folders + names:
            path = os.path.join(folder, name)
            relative = os.path.normpath(os.path.join(inside, name))
            if os.path.islink(path) and not ignored(relative, patterns):
                target = os.path.relpath(os.path.realpath(path), real_root) if _same_drive(path, root) else ".."
                if target.split(os.sep)[0] == ".." or ignored(target, patterns):
                    files[relative] = (LINK, target)
        folders[:] = [name for name in folders if not ignored(os.path.normpath(os.path.join(inside, name)), patterns)]
        for name in names:
            relative = os.path.normpath(os.path.join(inside, name))
            path = os.path.join(folder, name)
            if ignored(relative, patterns) or os.path.islink(path):
                continue
            try:
                state = os.stat(path)
            except OSError:
                continue
            if os.path.isfile(path):
                # ctime also changes when a build sets an old modification time on purpose
                files[relative] = (state.st_size, state.st_mtime_ns, state.st_ctime_ns, state.st_ino)
    return files
