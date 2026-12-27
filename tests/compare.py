"""Hides random keys in files the way builds do, and counts what keydye and two well-known scanners find.

It needs Docker for the scanners: python3 tests/compare.py
"""

import base64
import gzip
import io
import json
import os
import secrets
import string
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from keydye.dye import Dye  # noqa: E402
from keydye.scan import Scanner  # noqa: E402

GITLEAKS = "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
TRUFFLEHOG = "trufflesecurity/trufflehog@sha256:690ced359cf0dbb746e191ec3e418e0624aeb7af919944128137ce5220e0bdbf"
LETTERS = string.ascii_letters + string.digits


def text(size):
    return "".join(secrets.choice(LETTERS) for _ in range(size))


def jar(data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as file:
        file.writestr("app.properties", data)
    return out.getvalue()


# What real keys look like. keydye gives the build a fake one with the same frame around it.
KINDS = {
    "password": lambda dye: dye or text(20),
    "database address": lambda dye: f"postgres://app:{dye or text(20)}@db.shop.example/shop",
    "GitHub token": lambda dye: dye or "ghp_" + text(36),
}
HIDDEN = {
    "in JavaScript": lambda k: f'const e={{SHOP_KEY:"{k}"}};start(e)'.encode(),
    "in a string without a name": lambda k: f'function a(){{return b("{k}")}}'.encode(),
    "in a jar": lambda k: jar(f"shop.key={k}"),
    "in gzip": lambda k: gzip.compress(f"shop.key={k}".encode()),
    "as base64": lambda k: b'x="' + base64.b64encode(k.encode()) + b'"',
    "as hex": lambda k: b'x="' + k.encode().hex().encode() + b'"',
    "reversed": lambda k: f'x="{k[::-1]}"'.encode(),
    "as UTF-16 in a program": lambda k: secrets.token_bytes(200) + k.encode("utf-16-le") + secrets.token_bytes(200),
}


def docker(folder, *command):
    return subprocess.run(["docker", "run", "--rm", "-v", f"{folder}:/r:ro", *command], capture_output=True, text=True)


def main():
    with tempfile.TemporaryDirectory() as folder:
        cases, ours = [], {}
        for kind, value in KINDS.items():
            for where, hide in HIDDEN.items():
                name = f"case{len(cases):02}." + ("jar" if "jar" in where else "gz" if "gzip" in where else "js")
                cases.append((kind, where, name))
                with open(os.path.join(folder, name), "wb") as file:
                    file.write(hide(value(None)))
                dye = Dye("SHOP_KEY")
                scanner = Scanner([dye])
                scanner.bytes(hide(value(dye.core)), name)
                ours[name] = bool(scanner.leaks)
        done = docker(folder, GITLEAKS, "dir", "/r", "--no-banner", "--max-archive-depth", "5",
                      "--max-decode-depth", "5", "--report-format", "json", "--report-path", "-", "--exit-code", "0")
        gitleaks = json.dumps(json.loads(done.stdout))
        done = docker(folder, TRUFFLEHOG, "filesystem", "/r", "--no-verification", "--no-update", "--json",
                      "--results=verified,unknown,unverified,filtered_unverified")
        if done.returncode:
            raise SystemExit(done.stderr)
        trufflehog = done.stdout
    print("| Key | Where it ended up | keydye | Gitleaks | TruffleHog |\n| --- | --- | --- | --- | --- |")
    total = [0, 0, 0]
    for kind, where, name in cases:
        found = [ours[name], name in gitleaks, name in trufflehog]
        total = [a + b for a, b in zip(total, found)]
        print(f"| {kind} | {where} | " + " | ".join("found" if f else "missed" for f in found) + " |")
    print(f"| **All {len(cases)}** | | " + " | ".join(f"**{t}**" for t in total) + " |")


main()
