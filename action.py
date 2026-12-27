"""Starts keydye in a GitHub workflow. The inputs come as variables, so nothing in them is run by accident."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keydye.cli import main  # noqa: E402

LISTS = {"SECRETS": "--secret", "ENV_FILES": "--env-file", "PUBLIC": "--public", "KEEP": "--keep", "OUT": "--out",
         "IGNORE": "--ignore", "IMAGES": "--image", "ALLOW_HOSTS": "--allow-host"}


def arguments(env):
    result = []
    for name, option in LISTS.items():
        for line in env.pop(f"KEYDYE_{name}", "").splitlines():
            if line.strip():
                result.append(f"{option}={line.strip()}")
    if env.pop("KEYDYE_WATCH", "").strip().lower() == "true":
        result.append("--watch")
    if sarif := env.pop("KEYDYE_SARIF", "").strip():
        result.append(f"--sarif={sarif}")
    if env.pop("KEYDYE_STRICT", "").strip().lower() == "true":
        result.append("--strict")
    if minutes := env.pop("KEYDYE_TIMEOUT", "").strip():
        result.append(f"--timeout={minutes}")
    return result


if __name__ == "__main__":
    command = os.environ.pop("KEYDYE_RUN", "").strip()
    sys.exit(main(arguments(os.environ), command))
