"""Fake keys, and every form in which they can show up again."""

import base64
import re
import secrets
import string

ALPHABET = string.ascii_letters + string.digits
LENGTH = 32

def _random(length):
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


# All fake keys of one run start and end alike, so that one search can rule out all of them. See scan.py.
EDGE = 8
START, END = _random(EDGE), _random(EDGE)
PART = 14  # this many letters of a fake key in a row are already a leak

SENSITIVE = {"TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASS", "PWD", "PASSPHRASE", "KEY", "APIKEY",
             "PAT", "CREDENTIAL", "CREDENTIALS", "DSN", "PRIVATE"}
NOT_SENSITIVE = {"PWD", "OLDPWD"}


class Dye:
    """One fake key. `value` is what the build gets, `core` is the unique part that is searched for."""

    def __init__(self, name, template="{dye}", allowed=False):
        if "{dye}" not in template:
            raise ValueError(f"The template for {name} must contain {{dye}}")
        self.name = name
        self.core = START + _random(LENGTH - 2 * EDGE) + END
        self.value = template.replace("{dye}", self.core)
        self.allowed = allowed

    def needles(self):
        """Yield (form, bytes) for every form of this key. The first match for a place wins."""
        raw = self.core.encode()
        yield "as it is", raw
        yield "reversed", raw[::-1]
        yield "in lower case", raw.lower()
        yield "in upper case", raw.upper()
        yield "as UTF-16", self.core.encode("utf-16-le")
        yield "as hex", raw.hex().encode()
        yield "as hex", raw.hex().upper().encode()
        yield "as JavaScript character codes", ",".join(str(b) for b in raw).encode()
        yield "as JavaScript character codes", ", ".join(str(b) for b in raw).encode()
        # Base64 looks different depending on how many bytes stand before the key, so try all three.
        for before in range(3):
            whole = base64.b64encode(b"\0" * before + raw)
            start = -(-before * 8 // 6)
            end = (before + LENGTH) * 8 // 6
            yield "as base64", whole[start:end]
            # Long base64 is often cut into lines. One half always stays whole.
            middle = (start + end) // 2
            yield "as base64", whole[start:middle]
            yield "as base64", whole[middle:end]
        for before in range(5):
            whole = base64.b32encode(b"\0" * before + raw)
            yield "as base32", whole[-(-before * 8 // 5):(before + LENGTH) * 8 // 5]
        yield "in part", raw[:PART]
        yield "in part", raw[-PART:]


def looks_sensitive(name):
    """True for names such as API_KEY or githubToken, but not for PWD or KEYBOARD_LAYOUT."""
    if name in NOT_SENSITIVE:
        return False
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).upper().split("_")
    return any(word in SENSITIVE for word in words)


def names_in_env_file(text):
    """The names in a .env file. The values are never read into a fake key or a report."""
    return re.findall(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", text, re.M)
