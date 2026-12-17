"""Hosts that belong to the user, so a login name on them (`user@host`) is not a leak.

Built in: loopback, private, link-local and CGNAT ranges, `localhost`, `*.local` and `*.ts.net`. On top of that the
user lists extra patterns (`own_hosts` in identity.json: a glob such as `*.corp.example` or a network such as
`198.51.100.0/24`), and `Host` aliases in ~/.ssh/config whose `HostName` resolves to a built-in own host.
"""
import fnmatch
import ipaddress
import re
from pathlib import Path

_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128"))
_SUFFIXES = (".local", ".ts.net")
_HOST_LINE = re.compile(r"^[ \t]*Host[ \t=]+([^#\n]+)", re.IGNORECASE)
_MATCH_LINE = re.compile(r"^[ \t]*Match\b", re.IGNORECASE)
_HOSTNAME_LINE = re.compile(r"^[ \t]*HostName[ \t=]+([^#\n]+)", re.IGNORECASE)
_GLOB_CHARS = set("*?[]")


def ssh_aliases() -> list[str]:
    """Literal `Host` names from ~/.ssh/config whose `HostName` resolves to a built-in own host (private/loopback/
    link-local/CGNAT IP, `localhost`, `*.local`, `*.ts.net`). Public FQDNs and third-party bastions are never
    auto-imported."""
    try:
        text = (Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="replace")
    except (OSError, RuntimeError):
        return []
    blocks: list[tuple[list[str], str]] = []
    cur_hosts: list[str] = []
    cur_target = ""
    for line in text.splitlines():
        if m := _HOST_LINE.match(line):
            if cur_hosts:
                blocks.append((cur_hosts, cur_target))
            cur_hosts = [n for n in m.group(1).split() if n[0] != "!" and not (_GLOB_CHARS & set(n))]
            cur_target = ""
        elif _MATCH_LINE.match(line):
            if cur_hosts:
                blocks.append((cur_hosts, cur_target))
            cur_hosts, cur_target = [], ""
        elif cur_hosts and not cur_target and (m := _HOSTNAME_LINE.match(line)):
            parts = m.group(1).split()
            cur_target = parts[0] if parts else ""
    if cur_hosts:
        blocks.append((cur_hosts, cur_target))
    out: list[str] = []
    for names, target in blocks:
        for n in names:
            if (target and is_own(target)) or (not target and is_own(n)):
                if n not in out:
                    out.append(n)
    return out


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _matches(host: str, ip, pattern) -> bool:
    if not isinstance(pattern, str):
        return False
    pattern = pattern.strip().lower()
    if not pattern:
        return False
    if ip is None or "/" not in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    try:
        return ip in ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False


def is_own(host: str, extra=()) -> bool:
    if not isinstance(host, str):
        return False
    raw = host.strip().lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        # Zone indices (`fe80::1%en0`) are valid only on IPv6 literals; fail closed on `%` in DNS/IPv4 hosts.
        addr, _, _ = raw.partition("%")
        ip = _ip(addr)
        if not isinstance(ip, ipaddress.IPv6Address):
            return False
        raw = addr
    else:
        raw = raw.rstrip(".")
        ip = _ip(raw)
    if not raw:
        return False
    if ip is not None and any(ip in net for net in _NETS):
        return True
    if raw == "localhost" or raw.endswith(_SUFFIXES):
        return True
    if isinstance(extra, str):
        return False
    return any(_matches(raw, ip, p) for p in extra)
