"""Linux only: watches a build with strace. Shows whom it contacts and whether it goes looking for keys."""

import ipaddress
import os
import re
import shutil
from dataclasses import dataclass, field

SSH_KIND = "OPENSSH PRIVATE KEY"  # apart, so that secret scanners don't take the bait for a real key
SSH_KEY = f"-----BEGIN {SSH_KIND}-----\n{{dye}}\n-----END {SSH_KIND}-----\n"
# Places where people keep keys. Build tools have no business there, thieves go there first.
BAIT = {
    ".aws/credentials": "[default]\naws_access_key_id = {dye}\naws_secret_access_key = {dye}\n",
    ".ssh/id_rsa": SSH_KEY,
    ".ssh/id_ed25519": SSH_KEY,
    ".kube/config": "apiVersion: v1\nkind: Config\nusers: [{{name: a, user: {{token: {dye}}}}}]\n",
    ".git-credentials": "https://user:{dye}@example.invalid\n",
    ".config/gh/hosts.yml": "example.invalid:\n    oauth_token: {dye}\n",
    ".config/gcloud/application_default_credentials.json": '{{"client_secret": "{dye}"}}\n',
}
CALLS = ("openat,open,openat2,connect,execve,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,process_vm_readv,"
         "clone,clone3,fork,vfork")
LINE = re.compile(r"^(\d+)\s+(\w+)\((.*)$")
TEXT = re.compile(r'"((?:\\x[0-9a-f]{2})*)"')
RESUMED = re.compile(r"^(\d+)\s+<\.\.\. \w+ resumed>(.*)$")
OPENED = re.compile(r"=\s*\d+<(.*)>\s*$")  # the file that the system really opened, with the full path
HOST = re.compile(r"^(?=.{3,253}$)[a-z0-9_-]+(\.[a-z0-9_-]+)+$")
OTHER_MEMORY = re.compile(r"^/proc/(\d+)/(?:task/\d+/)?(mem|environ)$")


@dataclass
class Seen:
    hosts: dict = field(default_factory=dict)  # name or address: programs that asked for it
    bait: dict = field(default_factory=dict)  # bait file: programs that opened it
    memory: set = field(default_factory=set)  # programs that read the memory or keys of another program


def available():
    return shutil.which("strace") is not None


def real_homes():
    import pwd  # not on Windows
    try:
        return {os.path.expanduser("~"), pwd.getpwuid(os.getuid()).pw_dir}
    except KeyError:
        return {os.path.expanduser("~")}


def make_home(real, new, dye):
    """A copy of the home folder made of links, with bait in place of the real key files."""
    os.makedirs(new, mode=0o700, exist_ok=True)
    for name, text in BAIT.items():
        path = os.path.join(new, name)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text.format(dye=dye.core))
        os.chmod(path, 0o600)
    if not os.path.isdir(real):
        return
    tops = {name.split("/")[0] for name in BAIT}
    for name in os.listdir(real):
        if name not in tops:
            os.symlink(os.path.join(real, name), os.path.join(new, name))
    config = os.path.join(real, ".config")
    if os.path.isdir(config):
        for name in os.listdir(config):
            if name not in ("gh", "gcloud"):
                os.symlink(os.path.join(config, name), os.path.join(new, ".config", name))


def command(log, done, arguments):
    """`done` gets the exit code of the build. strace itself would wait for programs that are left running."""
    return ["strace", "-f", "-qq", "-xx", "-y", "-s", "512", "-e", "signal=none", "-e", f"trace={CALLS}", "-o", log,
            "--", "sh", "-c", '"$@"; echo $? >"$0"', done, *arguments]


def _text(encoded):
    return bytes.fromhex(encoded.replace("\\x", "")).decode("utf-8", "replace")


def _name_at(packet, at):
    """Read a DNS name. Returns the name and where it ends."""
    labels, end, jumps = [], None, 0
    while packet[at]:
        size = packet[at]
        if size >= 0xC0:  # a pointer to a name that came earlier
            end = end or at + 2
            at = (size & 0x3F) << 8 | packet[at + 1]
            jumps += 1
            if jumps > 20:
                raise IndexError
            continue
        if size > 63:
            raise IndexError
        labels.append(packet[at + 1:at + 1 + size].decode("ascii", "replace"))
        at += size + 1
    return ".".join(labels).lower(), end or at + 1


def dns(packet):
    """The name in a DNS packet and the addresses in its answers, or (None, [])."""
    try:
        if len(packet) < 17 or packet[4:6] != b"\0\1":
            return None, []
        name, at = _name_at(packet, 12)
        at += 4
        addresses = []
        for _ in range(int.from_bytes(packet[6:8], "big") if packet[2] & 0x80 else 0):
            _, at = _name_at(packet, at)
            kind, size = int.from_bytes(packet[at:at + 2], "big"), int.from_bytes(packet[at + 8:at + 10], "big")
            data = packet[at + 10:at + 10 + size]
            if (kind, len(data)) in ((1, 4), (28, 16)):
                addresses.append(str(ipaddress.ip_address(data)))
            at += 10 + size
        return (name if HOST.match(name) else None), addresses
    except IndexError:
        return None, []


def resolvers(path="/etc/resolv.conf"):
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return set(re.findall(r"^\s*nameserver\s+(\S+)", file.read(), re.M))
    except OSError:
        return set()


def whole_calls(lines):
    """strace cuts a call in two when another program gets in between. Put them together again."""
    waiting = {}
    for line in lines:
        line = line.rstrip("\n")
        pid = line.split(" ", 1)[0]
        resumed = RESUMED.match(line)
        if line.endswith("<unfinished ...>"):
            waiting[pid] = line[:-len("<unfinished ...>")]
        elif resumed:
            yield waiting.pop(pid, "") + resumed.group(2)
        else:
            yield line
    yield from waiting.values()


def read_log(lines, homes, own_resolvers=()):
    """`homes` are the bait folder and the real home folder, which a program can find without HOME."""
    seen, programs, parents, process = Seen(), {}, {}, {}
    bait = {os.path.join(folder, name): name for home in homes for folder in (home, os.path.realpath(home))
            for name in BAIT}
    addresses, names, name_of = {}, {}, {}

    def program(pid):
        while pid not in programs and pid in parents:
            pid = parents[pid]
        return programs.get(pid, "the build")

    for text in whole_calls(lines):
        match = LINE.match(text)
        if not match:
            continue
        pid, call, rest = match.groups()
        strings = TEXT.findall(rest)
        if call in ("clone", "clone3", "fork", "vfork"):
            child = re.search(r"=\s*(\d+)\s*$", rest)
            if child:
                parents[child.group(1)] = pid
                if "CLONE_THREAD" in rest:
                    process[child.group(1)] = process.get(pid, pid)
        elif call == "execve" and strings:
            programs[pid] = os.path.basename(_text(strings[0]))
        elif call.startswith("open") and strings:
            asked = os.path.normpath(_text(strings[0]))
            opened = OPENED.search(rest)
            if not opened:
                continue
            path = opened.group(1)
            path = _text(path) if path.startswith("\\x") else path
            if path in bait:
                seen.bait.setdefault(bait[path], set()).add(program(pid))
            other = OTHER_MEMORY.match(path)
            itself = asked.startswith(("/proc/self/", "/proc/thread-self/"))
            if other and not itself and other.group(1) not in (pid, process.get(pid, pid)):
                seen.memory.add(program(pid))
        elif call == "process_vm_readv":
            seen.memory.add(program(pid))
        elif call == "connect":
            port = re.search(r"sin6?_port=htons\((\d+)\)", rest)
            address = re.search(r'inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)"', rest)
            if port and address and port.group(1) != "0":
                ip = address.group(1) or address.group(2)
                ip = _text(ip) if ip.startswith("\\x") else ip
                ip = ip.removeprefix("::ffff:")
                resolver = port.group(1) == "53" and ip in own_resolvers
                if not (resolver or ip.startswith("127.") or ip in ("::1", "0.0.0.0", "::")):
                    addresses.setdefault(ip, set()).add(program(pid))
        elif call.startswith(("send", "recv")):
            for encoded in strings:
                name, answers = dns(bytes.fromhex(encoded.replace("\\x", "")))
                if name:
                    name_of.update(dict.fromkeys(answers, name))
                    if call.startswith("send"):
                        names.setdefault(name, set()).add(program(pid))
    # An address with a name is shown by its name. An address nobody asked a name for is worth a look.
    seen.hosts = names
    for ip, who in addresses.items():
        seen.hosts.setdefault(name_of.get(ip, ip), set()).update(who)
    return seen
