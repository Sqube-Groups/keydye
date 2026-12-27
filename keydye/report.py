"""Turns a result into text, a GitHub summary and JSON. File names come from untrusted builds, so they are cleaned."""

import fnmatch
import json
import re

from .run import OUTPUT


def clean(text, limit=300):
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    return text if len(text) <= limit else text[:limit] + "..."


def _command(text):
    """Escape text for a GitHub workflow command."""
    return clean(text).replace("%", "%25").replace(":", "%3A").replace(",", "%2C")


def _cell(text):
    """Escape text for a table cell in Markdown."""
    return re.sub(r"([\\`*_\[\]<>|&@#!])", r"\\\1", clean(text))


def unknown_hosts(result, allowed_hosts):
    if result.seen is None or not allowed_hosts:
        return []
    return sorted(h for h in result.seen.hosts if not any(fnmatch.fnmatchcase(h, a.lower()) for a in allowed_hosts))


def problems(result, allowed_hosts=()):
    """One (title, sentence, file, line) for everything that must not happen."""
    found = []
    for leak in result.leaks:
        if not leak.allowed:
            file = "" if leak.place == OUTPUT or " > " in leak.place or " (" in leak.place else leak.place
            found.append(("Leaked key", f"{leak.name} comes out {leak.form} in {place(leak)}", file, leak.line))
    if result.seen:
        for name, who in sorted(result.seen.bait.items()):
            found.append(("Key file opened", f"{', '.join(sorted(who))} opened ~/{name}", "", 0))
        for who in sorted(result.seen.memory):
            found.append(("Other program read", f"{who} read the memory or the variables of another program", "", 0))
        for host in unknown_hosts(result, allowed_hosts):
            found.append(("Unknown address", f"{', '.join(sorted(result.seen.hosts[host]))} contacted {host}", "", 0))
    return found


def place(leak):
    return f"{leak.place}, line {leak.line}" if leak.line else leak.place


def exit_code(result, allowed_hosts=()):
    if problems(result, allowed_hosts):
        return 1
    return 2 if result.code else 0


def text(result, allowed_hosts=()):
    found = problems(result, allowed_hosts)
    lines = ["", "keydye"]
    lines += [f"  LEAK  {clean(sentence)}" if title == "Leaked key" else f"  STOP  {clean(sentence)}"
              for title, sentence, _, _ in found]
    lines += [f"  ok    {clean(leak.name)} is public, as you said: {clean(place(leak))}"
              for leak in result.leaks if leak.allowed]
    leaked = {leak.name for leak in result.leaks}
    quiet = [dye.name for dye in result.dyes if dye.name not in leaked]
    if quiet:
        lines.append(f"  ok    not seen anywhere: {clean(', '.join(quiet))}")
    if result.seen and result.seen.hosts:
        lines.append(f"  info  contacted: {clean(', '.join(sorted(result.seen.hosts)), 1500)}")
    for name, why in result.not_checked[:20]:
        lines.append(f"  note  not checked: {clean(name)}, {clean(why)}")
    if len(result.not_checked) > 20:
        lines.append(f"  note  not checked: {len(result.not_checked) - 20} more")
    if result.code:
        lines.append(f"  note  the build stopped with code {result.code}, so this result is not complete")
    lines.append(f"  {len(found)} problem{'' if len(found) == 1 else 's'}, {result.checked} files searched, "
                 f"{len(result.dyes)} fake key{'' if len(result.dyes) == 1 else 's'}")
    return "\n".join(lines)


def github(result, allowed_hosts=()):
    """Workflow commands that show every problem next to its file."""
    lines = []
    for title, sentence, file, line in problems(result, allowed_hosts)[:50]:
        where = f"file={_command(file)}," if file else ""
        where += f"line={line}," if file and line else ""
        lines.append(f"::error {where}title={_command(title)}::{clean(sentence).replace('%', '%25')}")
    return "\n".join(lines)


def markdown(result, allowed_hosts=()):
    found = problems(result, allowed_hosts)
    lines = [f"### keydye: {len(found)} problem{'' if len(found) == 1 else 's'}", ""]
    if found:
        lines += ["| | |", "| --- | --- |"]
        lines += [f"| {_cell(title)} | {_cell(sentence)} |" for title, sentence, _, _ in found[:100]]
    else:
        lines.append(f"None of the {len(result.dyes)} fake keys came out. {result.checked} files searched.")
    if result.code:
        lines += ["", f"The build stopped with code {result.code}, so this result is not complete."]
    if result.not_checked:
        lines += ["", f"{len(result.not_checked)} files could not be checked. The log lists them."]
    return "\n".join(lines) + "\n"


def as_json(result, allowed_hosts=()):
    seen = result.seen
    return json.dumps({
        "problems": [{"title": t, "text": s} for t, s, _, _ in problems(result, allowed_hosts)],
        "leaks": [vars(leak) for leak in result.leaks],
        "fake_keys": [dye.name for dye in result.dyes],
        "not_checked": [{"place": p, "why": w} for p, w in result.not_checked],
        "files_searched": result.checked,
        "build_code": result.code,
        "watched": seen and {"hosts": {h: sorted(w) for h, w in sorted(seen.hosts.items())},
                             "key_files": {b: sorted(w) for b, w in sorted(seen.bait.items())},
                             "other_programs_read_by": sorted(seen.memory)},
    }, indent=2) + "\n"
