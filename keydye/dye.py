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
        """Yield (form, bytes, folded) for every form of this key. The first match for a place wins.

        Folded forms are searched in a lower case copy, so upper and lower case make no difference.
        """
        raw = self.core.encode()
        yield "as it is", raw, False
        yield "reversed", raw[::-1], False
        yield "in other letter case", raw.lower(), True
        yield "as UTF-16", self.core.encode("utf-16-le")[:-1], False  # without the last zero it fits both byte orders
        yield "as hex", raw.hex().encode(), True
        for before, between in (("0x", ","), ("0x", ", "), ("\\x", ""), ("\\u00", ""), ("%", ""), ("", " "), ("", ":")):
            yield "as hex", between.join(f"{before}{b:02x}" for b in raw).encode(), True
        for between in (",", ", ", " "):
            yield "as character codes", between.join(str(b) for b in raw).encode(), False
        # Base64 looks different depending on how many bytes stand before the key, so try all three.
        for before in range(3):
            whole = base64.b64encode(b"\0" * before + raw)
            start = -(-before * 8 // 6)
            end = (before + LENGTH) * 8 // 6
            yield "as base64", whole[start:end], False
            # Long base64 is often cut into lines. One half always stays whole.
            middle = (start + end) // 2
            yield "as base64", whole[start:middle], False
            yield "as base64", whole[middle:end], False
        for before in range(5):
            whole = base64.b32encode(b"\0" * before + raw)
            yield "as base32", whole[-(-before * 8 // 5):(before + LENGTH) * 8 // 5].lower(), True
        yield "in part", raw[:PART], False
        yield "in part", raw[-PART:], False


def looks_sensitive(name):
    """True for names such as API_KEY or githubToken, but not for PWD or KEYBOARD_LAYOUT."""
    if name in NOT_SENSITIVE:
        return False
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).upper().split("_")
    return any(word in SENSITIVE for word in words)


def names_in_env_file(text):
    """The names in a .env file. The values are never read into a fake key or a report."""
    return re.findall(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", text, re.M)
