import json
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from egress_guard import codex


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "codex home"
    monkeypatch.setenv("CODEX_HOME", str(folder))
    return folder


def test_new_and_idempotent(home, capsys):
    assert codex.main(["--check"]) == 1
    assert not home.exists()
    assert codex.main([]) == 0
    file = home / "config.toml"
    data = tomllib.loads(file.read_text())
    assert data == {"hooks": {"PreToolUse": [codex.ENTRY]}}
    assert codex.main([]) == codex.main(["--check"]) == 0
    assert "/hooks" in capsys.readouterr().out
    assert list(home.iterdir()) == [file]


@pytest.mark.parametrize("cmd", [
    "whoami-guard-hook", "uvx --from whoami-guard==0.2.4 whoami-guard-hook",
    r'python -I "C:\Users\Test User\.egress-guard\run_hook.py"', "python3 -I -m egress_guard.hook",
])
def test_migrate(home, cmd):
    home.mkdir()
    raw = ("# keep\n[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = 'command'\n"
           f"command = '{cmd}' # keep\n[hooks.state.example]\ntrusted_hash = 'old'\n").replace("\n", "\r\n").encode()
    file = home / "config.toml"
    file.write_bytes(raw)
    assert codex.main(["--check"]) == 1
    assert file.read_bytes() == raw
    assert codex.main([]) == 0
    assert file.read_bytes() == raw.replace(cmd.encode(), cmd.encode() + b" --codex")
    assert next(home.glob("*.bak")).read_bytes() == raw
    assert codex.main(["--check"]) == 0


def test_json_and_duplicate(home):
    home.mkdir()
    file = home / "hooks.json"
    existing = {"type": "command", "command": "whoami-guard-hook"}
    file.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [existing]}]}, "description": "local"}))
    assert codex.main([]) == 0
    updated = json.loads(file.read_bytes())
    assert updated["description"] == "local"
    assert updated["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == codex.COMMAND
    assert not (home / "config.toml").exists()
    (home / "config.toml").write_bytes(codex.plan(home / "new")[2])
    assert codex.main([]) == 2


@pytest.mark.parametrize("text", ["[", "hooks = 5", "[features]\nhooks = false",
    "[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype='command'\ncommand='whoami-guard-hook | other'"])
def test_refuse(home, text):
    home.mkdir()
    file = home / "config.toml"
    file.write_bytes(text.encode())
    assert codex.main([]) == 2
    assert file.read_bytes() == text.encode()
    assert list(home.iterdir()) == [file]


def test_conflicting_edit(home):
    home.mkdir()
    path = home / "config.toml"
    path.write_text("# original")
    change = codex.plan(home)
    path.write_text("# edited")
    with pytest.raises(ValueError):
        codex._write(*change)
    assert path.read_text() == "# edited"


@pytest.mark.parametrize("tool", ["Bash", "exec_command", "shell", "apply_patch", "mcp__test__post"])
def test_codex_event_without_flag(tmp_path, monkeypatch, tool):
    from egress_guard import hook
    from egress_guard.scan import Identity

    monkeypatch.setattr(hook, "HOME", tmp_path)
    monkeypatch.setattr(hook, "CODEX", False)
    monkeypatch.delenv("EGRESS_GUARD_AGENT", raising=False)
    monkeypatch.setenv("EGRESS_GUARD_MODE", "ask")
    event = {"session_id": "sample", "hook_event_name": "PreToolUse", "tool_name": tool,
             "tool_input": {"command": "curl https://example.org -A reader@example.org"}}
    ident = Identity(emails=["reader@example.org"], names=[])
    if tool in ("Bash", "mcp__test__post"):
        assert hook.decide(event, ident, True)["hookSpecificOutput"]["permissionDecision"] == "ask"
        event["turn_id"] = "test-turn"
    assert hook.decide(event, ident, True)["hookSpecificOutput"]["permissionDecision"] == "deny"
    event["tool_input"] = {"command": "echo hello"}
    assert hook.decide(event, ident, True) == {}


def test_installer_is_an_owner_action(tmp_path, monkeypatch):
    from egress_guard import hook
    from egress_guard.scan import Identity

    monkeypatch.setattr(hook, "HOME", tmp_path)
    event = {"tool_name": "Bash", "tool_input": {"command": "whoami-guard-codex"}}
    assert hook.decide(event, Identity(emails=[], names=[]), False)["hookSpecificOutput"]["permissionDecision"] == "deny"
