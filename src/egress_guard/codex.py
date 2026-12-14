"""Install or check the current user's Codex PreToolUse hook."""
import argparse
import copy
import json
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path

COMMAND = "whoami-guard-hook --codex"
MATCHER = "^(Bash|exec_command|shell|apply_patch|mcp__.*)$"
NOTICE = "Review and trust the command in /hooks, then restart Codex. This check cannot verify trust."
ENTRY = {"matcher": MATCHER, "hooks": [{"type": "command", "command": COMMAND}]}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _parse(path, raw):
    text = raw.decode("utf-8-sig")
    if path.suffix == ".toml":
        return tomllib.loads(text)
    return json.loads(text, object_pairs_hook=_unique)


def _commands(config):
    for group in config.get("hooks", {}).get("PreToolUse", []):
        for entry in group.get("hooks", []):
            cmd = entry.get("command", "")
            if not isinstance(cmd, str):
                raise ValueError("Unsupported command format")
            if re.search(r"whoami-guard|egress[-_]guard|run_hook\.py", cmd, re.I):
                yield group, entry


def _upgrade(cmd):
    # Only migrate simple documented commands. Never execute configuration text.
    if re.search(r"[;&|<>$\x60\r\n]", cmd):
        raise ValueError("Review this custom hook manually")
    if not re.fullmatch(
        r'(?:whoami-guard-hook(?:\.exe)?|uvx --from whoami-guard(?:==[\d.]+)? whoami-guard-hook'
        r'|python(?:3(?:\.\d+)?)?(?:\.exe)? -I (?:-m egress_guard\.hook|"[^"]*[/\\]run_hook\.py"'
        r"|'[^']*[/\\]run_hook\.py'|[^\s]+[/\\]run_hook\.py))(?: --codex)?", cmd
    ):
        raise ValueError("Custom hook command. Add --codex manually and review it in /hooks")
    return cmd if cmd.endswith(" --codex") else cmd + " --codex"


def _toml_edit(raw, old, target):
    eol = b"\r\n" if b"\r\n" in raw else b"\n"
    if old is None:
        block = ['[[hooks.PreToolUse]]', f'matcher = "{MATCHER}"', '[[hooks.PreToolUse.hooks]]',
                 'type = "command"', f'command = "{COMMAND}"', '']
        return raw + eol + eol.join(line.encode() for line in block)
    # Locate by parsing each candidate, then validate the entire resulting document.
    for m in re.finditer(rb"""(?m)^[ \t]*command[ \t]*=[ \t]*(['"])[^\r\n]*?\1(?=[ \t]*(?:#.*)?\r?$)""", raw):
        pos = m.end() - 1
        candidate = raw[:pos] + b" --codex" + raw[pos:]
        try:
            if _parse(Path("config.toml"), candidate) == target:
                return candidate
        except ValueError:
            continue
    raise ValueError("Cannot safely update this TOML form. Add --codex manually")


def plan(home):
    toml, js = home / "config.toml", home / "hooks.json"
    files = {}
    matches = []
    for path in (toml, js):
        if path.is_symlink():
            raise ValueError("Review symlinked configuration manually")
        raw = path.read_bytes() if path.exists() else None
        config = _parse(path, raw) if raw is not None else {}
        files[path] = raw, config
        matches.extend((path, group, entry) for group, entry in _commands(config))
    if files[toml][1].get("features", {}).get("hooks") is False:
        raise ValueError("Codex hooks are disabled in config.toml")
    if len(matches) > 1:
        raise ValueError("Duplicate guard registrations. Keep one PreToolUse command")
    old = None
    if matches:
        path, group, entry = matches[0]
        if (group.get("matcher", "") not in ("", "*", ".*", MATCHER)
                or entry.get("type") != "command" or entry.get("async")
                or group.get("enabled") is False or entry.get("enabled") is False):
            raise ValueError("Review the guard matcher and command settings manually")
        old = entry["command"]
        entry["command"] = _upgrade(old)
        if old == entry["command"]:
            return None
    else:
        path = js if files[js][0] is not None and not files[toml][1].get("hooks", {}).get("PreToolUse") else toml
        files[path][1].setdefault("hooks", {}).setdefault("PreToolUse", []).append(copy.deepcopy(ENTRY))
    raw, target = files[path]
    if path == toml:
        updated = _toml_edit(raw or b"", old, target)
    else:
        updated = (json.dumps(target, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()
    if _parse(path, updated) != target:
        raise ValueError("Configuration validation failed")
    return path, raw, updated


def _write(path, raw, updated):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        tmp.write_bytes(updated)
        if path.is_symlink() or (path.read_bytes() if path.exists() else None) != raw:
            raise ValueError("Configuration changed, run again")
        if raw is None:
            os.link(tmp, path)
        else:
            with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", suffix=".bak",
                                             delete=False) as backup:
                backup.write(raw)
            print(f"Backup: {backup.name}")
            os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check registration without writing files")
    args = parser.parse_args(argv)
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser()
    try:
        if not home.is_absolute():
            raise ValueError("CODEX_HOME must be absolute")
        change = plan(home)
        if change and args.check:
            print("Missing or outdated registration. Run whoami-guard-codex, then open /hooks.")
            return 1
        if change:
            _write(*change)
            print(f"Updated {change[0]}")
        else:
            print("Codex PreToolUse registration includes --codex.")
        print(NOTICE)
        return 0
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f"Cannot configure Codex: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
