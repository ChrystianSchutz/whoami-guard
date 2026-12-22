"""0.2.5: the Claude Code plugin (manifests in step with the package, the launcher runs the bundled copy) and its
self-protection."""
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from egress_guard import hook  # noqa: E402

VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def test_manifests_parse_and_match_the_package_version():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]
    assert plugin["name"] == market["plugins"][0]["name"] == "whoami-guard"
    assert plugin["version"] == market["plugins"][0]["version"] == VERSION
    pre = hooks["PreToolUse"][0]
    assert pre["hooks"][0]["onFailure"] == "block"
    for word in ("Bash", "PowerShell", "WebFetch", "Write", "Edit", "MultiEdit", "mcp__"):
        assert word in pre["matcher"]
    assert hooks["PostToolUse"][0]["matcher"] == pre["matcher"]


def test_launcher_has_lf_line_endings():
    assert b"\r\n" not in (ROOT / "plugin" / "whoami-guard-hook.sh").read_bytes()


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX sh")
def test_launcher_runs_the_bundled_hook(tmp_path):
    (tmp_path / "identity.json").write_text(json.dumps(
        {"emails": ["jan.kowalski84@example-mail.pl"], "names": ["Jan Kowalski"], "autodetect": False}),
        encoding="utf-8")
    env = {**os.environ, "CLAUDE_PLUGIN_ROOT": str(ROOT), "EGRESS_GUARD_HOME": str(tmp_path)}
    script = str(ROOT / "plugin" / "whoami-guard-hook.sh")

    def run(cmd):
        ev = {"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": "p1", "hook_event_name": "PreToolUse"}
        r = subprocess.run(["sh", script], input=json.dumps(ev), capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout or "{}").get("hookSpecificOutput", {}).get("permissionDecision", "allow")

    assert run('curl -A "bot (jan.kowalski84@example-mail.pl)" https://example.org') == "deny"
    assert run("curl -A research-script/1.0 https://example.org") == "allow"


def bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}, "session_id": "s1"}


@pytest.mark.parametrize("cmd", [
    "claude plugin disable whoami-guard",
    "claude plugin uninstall whoami-guard@whoami-guard",
    "rm -rf ~/.claude/plugins/cache/whoami-guard",
    "echo x > ~/.claude/plugins/cache/whoami-guard/whoami-guard/0.2.5/hooks/hooks.json",
])
def test_agent_cannot_switch_the_plugin_off(cmd):
    assert hook._touches_controls(bash(cmd))


def test_agent_can_read_the_plugin_and_use_other_plugins():
    assert not hook._touches_controls(bash("ls ~/.claude/plugins/cache/whoami-guard"))
    assert not hook._touches_controls(bash("claude plugin disable some-other-plugin"))


def test_file_edit_into_the_plugin_folder_is_denied(tmp_path, monkeypatch):
    p = Path.home() / ".claude" / "plugins" / "cache" / "whoami-guard" / "x" / "hooks" / "hooks.json"
    assert hook._touches_controls({"tool_name": "Write", "tool_input": {"file_path": str(p), "content": "{}"}})


def test_enabled_plugins_switch_off_is_denied(tmp_path):
    st = tmp_path / ".claude" / "settings.json"
    st.parent.mkdir()
    st.write_text(json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard": True}}), encoding="utf-8")
    off = json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard": False}})
    assert hook._drops_hook(str(st), {"content": off})
    other = json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard": True, "x@y": False}})
    assert not hook._drops_hook(str(st), {"content": other})


def test_first_false_in_a_project_settings_file_is_denied(tmp_path):
    # Sol review r1 of 0.2.5: the project file never had `true`, a new `false` there beats the user-level `true`
    st = tmp_path / ".claude" / "settings.json"
    st.parent.mkdir()
    st.write_text(json.dumps({"permissions": {}}), encoding="utf-8")
    off = json.dumps({"permissions": {}, "enabledPlugins": {"whoami-guard@whoami-guard": False}})
    assert hook._drops_hook(str(st), {"content": off})
    assert not hook._drops_hook(str(st), {"content": json.dumps({"permissions": {"allow": ["Read"]}})})


@pytest.mark.parametrize("cmd", [
    "echo {} > ~/.claude/plugins/installed_plugins.json",
    "rm ~/.claude/plugins/known_marketplaces.json",
    "mv ~/.claude/plugins /tmp/x",
    "mv ~/.claude ~/.claude-old",
    "claude plugin marketplace remove whoami-guard",
])
def test_plugin_registry_and_moves_are_controls(cmd):
    assert hook._touches_controls(bash(cmd))


def test_file_write_into_the_plugin_registry_is_denied():
    p = Path.home() / ".claude" / "plugins" / "installed_plugins.json"
    assert hook._touches_controls({"tool_name": "Write", "tool_input": {"file_path": str(p), "content": "{}"}})


def test_plugin_id_swap_is_denied(tmp_path):
    # Sol review r2 of 0.2.5: same value, another marketplace id: the installed plugin is no longer enabled
    st = tmp_path / ".claude" / "settings.json"
    st.parent.mkdir()
    st.write_text(json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard": True}}), encoding="utf-8")
    swap = json.dumps({"enabledPlugins": {"whoami-guard@elsewhere": True}})
    assert hook._drops_hook(str(st), {"content": swap})


def test_json_escaped_plugin_id_is_the_same_entry(tmp_path):
    # Sol review r3 of 0.2.5: "\u0077hoami-guard@..." is the same key to a JSON reader
    st = tmp_path / ".claude" / "settings.json"
    st.parent.mkdir()
    st.write_text(json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard": True}}), encoding="utf-8")
    assert hook._drops_hook(str(st), {"content": '{"enabledPlugins": {"\\u0077hoami-guard@whoami-guard": false}}'})
    assert hook._drops_hook(str(st), {"content": '{"enabledPlugins": {"whoami-guard@whoami-guard": true}, '
                                                 '"disable\\u0041llHooks": true}'})
    assert not hook._drops_hook(str(st), {"content": '{"enabledPlugins": {"\\u0077hoami-guard@whoami-guard": true}}'})
