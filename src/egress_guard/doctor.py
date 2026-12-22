"""`whoami-guard-doctor`: is the guard really on? (0.2.5)

A hook that is not registered, has a narrow matcher, fails open, or protects an empty identity does nothing, and
nothing tells you. This checks, read-only and locally:

- the identity it protects (how many addresses and names, masked; never printed in full),
- every agent it can find on this machine: Claude Code (settings hook or plugin), Codex, Gemini CLI, Cursor,
  Copilot CLI, Factory Droid, and prints the exact snippet for an agent that is there but not guarded,
- a self-test: a made-up identity in a User-Agent must be denied, a plain request allowed,
- what it blocked and asked in the last 7 days (kinds and counts from the local log, no values).

Exit code 0 when everything it found is guarded, 1 otherwise.
"""
import json
import re
import sys
import time
import tomllib
from collections import Counter
from pathlib import Path

from egress_guard import hook
from egress_guard.scan import Identity

TOOLS = ("Bash", "WebFetch", "Write", "Edit", "mcp__")
_MARK = re.compile(r"whoami-guard|egress_guard|egress-guard", re.I)
TEST_EMAIL = "jan.kowalski84@example-mail.pl"  # made up, as in the tests


def mask(s: str) -> str:
    if "@" in s:
        user, dom = s.split("@", 1)
        return f"{user[:1]}***@{dom[:1]}***"
    return " ".join(w[:1] + "***" for w in s.split())


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return ""


def _json(p: Path):
    try:
        return json.loads(_read(p) or "{}")
    except ValueError:
        return None


MIN_CLAUDE = (2, 1, 295)  # the first Claude Code that honours "onFailure": "block" in a plugin hook


def _plugin_installed(home: Path, ids: set[str]) -> tuple[bool, str]:
    """Is the enabled plugin (one of these ids) really on disk, with a fail-closed PreToolUse hook whose command runs
    its launcher? An enabledPlugins entry left behind after the files went away protects nothing (Sol reviews r1, r2
    of 0.2.5)."""
    reg = _json(home / ".claude" / "plugins" / "installed_plugins.json")
    paths = []

    def walk(v, inside=False):
        if isinstance(v, dict):
            for k, x in v.items():
                if k == "installPath" and inside and isinstance(x, str):
                    paths.append(Path(x))
                walk(x, inside or str(k) in ids)
        elif isinstance(v, list):
            for x in v:
                walk(x, inside)
    walk(reg)
    if not paths:
        return False, "plugin enabled, but not in the plugin registry: reinstall it (unverified)"
    for p in paths:
        hooks = _json(p / "hooks" / "hooks.json")
        if not isinstance(hooks, dict) or not (p / "plugin" / "whoami-guard-hook.sh").is_file():
            continue
        pre = (hooks.get("hooks") or {}).get("PreToolUse") or []
        matcher = " ".join(str(g.get("matcher", "")) for g in pre if isinstance(g, dict))
        if all(t in matcher for t in TOOLS) and any(
                h.get("onFailure") == "block"
                and re.search(r"/plugin/whoami-guard-hook\.sh[\"']?(?:\s|$)", str(h.get("command", "")))
                for g in pre if isinstance(g, dict) for h in g.get("hooks", []) if isinstance(h, dict)):
            return True, f"plugin installed ({p.name})"
    return False, "plugin enabled, but its files are missing or changed: reinstall it (unverified)"


def _claude_version() -> tuple[int, ...] | None:
    import shutil
    import subprocess  # nosec B404
    exe = shutil.which("claude")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True,  # noqa: S603  # nosec B603
                             timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out or "")
    return tuple(int(x) for x in m.groups()) if m else None


def check_claude(home: Path, version=None) -> tuple[bool | None, list[str]]:
    st = home / ".claude" / "settings.json"
    if not (home / ".claude").exists():
        return None, []
    data = _json(st)
    if not isinstance(data, dict):
        return False, [f"{st}: does not parse as a JSON object"]
    if data.get("disableAllHooks") is True:
        return False, ["disableAllHooks is true: no hook runs"]
    notes = []
    ids = {str(k) for k, v in (data.get("enabledPlugins") or {}).items()
           if str(k).startswith("whoami-guard@") and v is True}
    plugin = bool(ids)
    hooks = data.get("hooks") or {}
    groups = [g for g in hooks.get("PreToolUse", []) if isinstance(g, dict) and any(
        _MARK.search(str(h.get("command", ""))) for h in g.get("hooks", []) if isinstance(h, dict))]
    if plugin:
        plugin, note = _plugin_installed(home, ids)
        notes.append(note)
        v = (version or _claude_version)()
        if v is None:
            plugin = False
            notes.append("Claude Code version unknown (`claude --version` did not answer): the plugin needs 2.1.295 "
                         "or newer to fail closed (unverified)")
        elif v < MIN_CLAUDE:
            plugin = False
            notes.append(f"Claude Code {'.'.join(map(str, v))} is older than 2.1.295: a broken plugin hook "
                         "fails open there. Update Claude Code")
    missing = []
    if groups:
        matcher = " ".join(str(g.get("matcher", "")) for g in groups)
        if matcher.strip() not in ("", "*", ".*"):
            missing = [t for t in TOOLS if t not in matcher]
        if missing:
            notes.append("settings hook matcher misses: " + ", ".join(missing))
        if not any(h.get("onFailure") == "block" for g in groups for h in g.get("hooks", [])):
            notes.append('settings hook has no "onFailure": "block" (a broken install fails open)')
        if not any(_MARK.search(json.dumps(g)) for g in hooks.get("PostToolUse", [])):
            notes.append("no PostToolUse entry: approval memory is off (every question is asked again)")
    ok = plugin or (bool(groups) and not missing)
    if not groups and not plugin:
        notes.append("not guarded: install the Claude Code plugin (README, section Install)")
    return ok, notes


PRE_EVENTS = {"PreToolUse", "BeforeTool", "preToolUse", "beforeShellExecution", "beforeMCPExecution"}


def _registered(data) -> bool:
    """A hook command naming whoami-guard under a pre-tool event, in parsed TOML or JSON. Not a comment, a
    description or a post-tool entry that merely mentions the name (Sol review r1 of 0.2.5)."""
    found = False

    def walk(v, event=False):
        nonlocal found
        if isinstance(v, dict):
            for k, x in v.items():
                if event and k in ("command", "bash", "powershell") and isinstance(x, str) and _MARK.search(x):
                    found = True
                walk(x, event or k in PRE_EVENTS)
        elif isinstance(v, list):
            for x in v:
                walk(x, event)
    walk(data)
    return found


def check_toml(path: Path, label: str, snippet: str) -> tuple[bool | None, list[str]]:
    if not path.parent.exists():
        return None, []
    try:
        data = tomllib.loads(_read(path))
    except ValueError:
        return False, [f"{path}: does not parse as TOML"]
    hooks_json = _json(path.parent / "hooks.json")
    if _registered(data) or _registered(hooks_json):
        return True, []
    return False, [f"{label} found but not guarded. Add to {path}:\n{snippet}"]


def check_json_files(dirpath: Path, files: list[str], label: str, snippet: str) -> tuple[bool | None, list[str]]:
    if not dirpath.exists():
        return None, []
    for f in files:
        for p in sorted(dirpath.glob(f)):
            if _registered(_json(p)):
                return True, [f"hook in {p.name}"]
    target = dirpath / files[0].replace("*", "whoami-guard")
    return False, [f"{label} found but not guarded. Add to {target}:\n{snippet}"]


SNIPPETS = {
    "codex": '[[hooks.PreToolUse]]\nmatcher = "^(Bash|exec_command|shell|apply_patch|mcp__.*)$"\n'
             '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = "whoami-guard-hook --codex"',
    "gemini": '{"hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [{"name": "whoami-guard", "type": "command", '
              '"command": "whoami-guard-hook --agent gemini", "timeout": 10000}]}]}}',
    "cursor": '{"version": 1, "hooks": {\n'
              '  "beforeShellExecution": [{"command": "whoami-guard-hook --agent cursor", "failClosed": true}],\n'
              '  "beforeMCPExecution": [{"command": "whoami-guard-hook --agent cursor", "failClosed": true}],\n'
              '  "preToolUse": [{"command": "whoami-guard-hook --agent cursor", "matcher": "Write|WebFetch", '
              '"failClosed": true}]}}',
    "copilot": '{"version": 1, "hooks": {"preToolUse": [{"type": "command", '
               '"bash": "whoami-guard-hook --agent copilot", "powershell": "whoami-guard-hook --agent copilot", '
               '"timeoutSec": 10}]}}',
    "droid": '{"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", '
             '"command": "whoami-guard-hook --agent droid", "onFailure": "block"}]}]}',
}


def self_test() -> list[str]:
    ident = Identity(emails=[TEST_EMAIL], names=["Jan Kowalski"])
    bad = {"tool_name": "Bash", "tool_input": {"command": f'curl -A "bot ({TEST_EMAIL})" example.org'}}
    good = {"tool_name": "Bash", "tool_input": {"command": "curl -A research-script/1.0 example.org"}}
    import os
    import tempfile
    # no log line, no cache, and no inherited exception: `EGRESS_GUARD_MODE=off` in this terminal must not turn the
    # self-test into a pass (Sol review r1 of 0.2.5)
    env = {k: os.environ.pop(k) for k in ("EGRESS_GUARD_MODE", "EGRESS_GUARD_AGENT") if k in os.environ}
    saved = hook.HOME, hook.READ_ONLY, hook.AGENT, hook.CODEX
    try:
        with tempfile.TemporaryDirectory() as tmp:
            hook.HOME, hook.READ_ONLY, hook.AGENT, hook.CODEX = Path(tmp), True, "", False
            d1 = hook.decide(bad, ident, False).get("hookSpecificOutput", {}).get("permissionDecision")
            d2 = hook.decide(good, ident, False).get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    finally:
        hook.HOME, hook.READ_ONLY, hook.AGENT, hook.CODEX = saved
        os.environ.update(env)
    out = []
    if d1 != "deny":
        out.append(f"self-test: a made-up identity in a User-Agent was not denied ({d1})")
    if d2 != "allow":
        out.append(f"self-test: a plain request was not allowed ({d2})")
    return out


def log_summary(days: int = 7) -> str:
    since = time.time() - days * 86400
    deny, ask, calls = Counter(), Counter(), 0
    for line in _read(Path(hook.HOME) / "log.jsonl").splitlines()[-200_000:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict) or rec.get("event"):
            continue
        try:
            if float(rec.get("ts") or 0) < since:
                continue
        except (TypeError, ValueError):
            continue
        calls += 1
        if rec.get("blocked") and rec.get("mode") != "off":
            for k in rec.get("kinds") or ["?"]:
                # the agent got a question only where questions exist (not Codex, Gemini, Droid, Devin) and only for
                # a look-alike, an allowed host or under --ask (0.2.5 logs agent and mode)
                asked = (rec.get("mode") == "ask" or "@" in k or k in hook.ASK_KINDS) and not rec.get("agent")
                (ask if asked else deny)[k] += 1

    def fmt(c: Counter) -> str:
        return ", ".join(f"{k} {n}" for k, n in c.most_common(6)) or "none"
    return f"last {days} days: {calls} checked calls; blocked: {fmt(deny)}; asked: {fmt(ask)}"


def main(argv: list[str] | None = None) -> int:
    home = Path.home()
    problems = 0
    saved, hook.READ_ONLY = hook.READ_ONLY, True  # a cold identity cache is not written by the doctor
    try:
        ident, strict = hook.load_identity()
    finally:
        hook.READ_ONLY = saved
    print("whoami-guard doctor")
    line = (f"  identity: {len(ident.emails)} e-mail(s) {', '.join(map(mask, ident.emails[:3]))}; "
            f"{len(ident.names)} name(s) {', '.join(map(mask, ident.names[:3]))}")
    if strict:
        line += "; strict"
    if ident.allow_hosts:
        line += f"; {len(ident.allow_hosts)} allowed host(s)"  # counts only: hosts can name the user's own domain
    print(line)
    if not ident.emails and not ident.names:
        print("  !! nothing to protect: add your e-mail and name to identity.json in the whoami-guard folder")
        problems += 1
    checks = [
        ("Claude Code", lambda: check_claude(home)),
        ("Codex", lambda: check_toml(home / ".codex" / "config.toml", "Codex", SNIPPETS["codex"])),
        ("Gemini CLI", lambda: check_json_files(home / ".gemini", ["settings.json"], "Gemini CLI",
                                                SNIPPETS["gemini"])),
        ("Cursor", lambda: check_json_files(home / ".cursor", ["hooks.json"], "Cursor", SNIPPETS["cursor"])),
        ("Copilot CLI", lambda: check_json_files(home / ".copilot", ["hooks/*.json", "settings.json"],
                                                 "Copilot CLI", SNIPPETS["copilot"])),
        ("Factory Droid", lambda: check_json_files(home / ".factory", ["hooks.json", "settings.json"],
                                                   "Factory Droid", SNIPPETS["droid"])),
    ]
    for label, fn in checks:
        ok, notes = fn()
        if ok is None:
            continue
        print(f"  {'ok' if ok else '!!'} {label}")
        for n in notes:
            print("     " + n.replace("\n", "\n     "))
        problems += not ok
    for p in self_test():
        print("  !! " + p)
        problems += 1
    print("  " + log_summary())
    print("all guarded" if not problems else f"{problems} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
