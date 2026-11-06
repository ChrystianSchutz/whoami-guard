"""Hosts that belong to the user, so a login name on them (`user@host`) is not a leak.

Built in: loopback, private, link-local and CGNAT ranges, `localhost`, `*.local` and `*.ts.net`. On top of that the
user lists extra patterns (`own_hosts` in identity.json: a glob such as `*.corp.example` or a network such as
`198.51.100.0/24`), and every `Host` alias in ~/.ssh/config counts.
"""
import fnmatch
import ipaddress
import re
from pathlib import Path

_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
    "fc00::/7", "fe80::/10", "::1/128"))
_SUFFIXES = (".local", ".ts.net")
_HOST_LINE = re.compile(r"^[ \t]*Host[ \t=]+([^#\n]+)", re.IGNORECASE | re.MULTILINE)


def ssh_aliases() -> list[str]:
    """Literal `Host` names from ~/.ssh/config; wildcard and negated patterns name no single machine."""
    try:
        text = (Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="replace")
    except (OSError, RuntimeError):
        return []
    names = [n for m in _HOST_LINE.finditer(text) for n in m.group(1).split()]
    return [n for n in names if n[0] != "!" and not set("*?") & set(n)]


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _matches(host: str, ip, pattern: str) -> bool:
    pattern = pattern.strip().lower()
    if ip is None or "/" not in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    try:
        return ip in ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False


def is_own(host: str, extra=()) -> bool:
    host = host.strip("[]").partition("%")[0].lower().rstrip(".")
    if not host:
        return False
    ip = _ip(host)
    if ip is not None and any(ip in net for net in _NETS):
        return True
    if host == "localhost" or host.endswith(_SUFFIXES):
        return True
    return any(_matches(host, ip, p) for p in extra)
