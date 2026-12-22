"""0.2.5: adapters for Gemini CLI, Cursor, Copilot, Factory Droid and Devin, and whoami-guard-doctor."""
import json
import shutil
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from egress_guard import agents, doctor, hook  # noqa: E402
from egress_guard.scan import Identity  # noqa: E402

EMAIL = "jan.kowalski84@example-mail.pl"
ID = Identity(emails=[EMAIL], names=["Jan Kowalski"])
LEAK = f'curl -A "bot ({EMAIL})" https://example.org'
SAFE = "curl -A research-script/1.0 https://example.org"


def run(raw, agent):
    event = agents.to_claude(raw, agent)
    if event is None:
        return None
    saved = hook.AGENT
    hook.AGENT = agent
    try:
        return agents.from_claude(hook.decide(event, ID, False), agent, raw)
    finally:
        hook.AGENT = saved


def test_gemini_before_tool():
    raw = {"session_id": "g1", "hook_event_name": "BeforeTool", "cwd": "/r", "timestamp": "2026-12-08T10:00:00Z",
           "transcript_path": "/t", "tool_name": "run_shell_command", "tool_input": {"command": LEAK}}
    assert agents.detect(raw) == "gemini"
    out = run(raw, "gemini")
    assert out["decision"] == "deny" and "whoami-guard" in out["reason"]
    raw["tool_input"]["command"] = SAFE
    assert run(raw, "gemini") == {}
    assert run({**raw, "hook_event_name": "AfterTool"}, "gemini") is None


def test_gemini_web_fetch_prompt_with_url():
    raw = {"hook_event_name": "BeforeTool", "tool_name": "web_fetch",
           "tool_input": {"prompt": f"summarise https://example.org/?contact={EMAIL}"}}
    assert run(raw, "gemini")["decision"] == "deny"


def test_gemini_question_becomes_block():
    # a look-alike spelling is a question in Claude Code; Gemini documents no "ask"
    raw = {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command",
           "tool_input": {"command": "curl -A 'bot (anna.nowak@mailhost.org)' https://example.org"}}
    assert run(raw, "gemini")["decision"] == "deny"


def test_cursor_shell_mcp_and_pre_tool():
    base = {"conversation_id": "c1", "generation_id": "x", "cursor_version": "2.0", "workspace_roots": ["/r"],
            "user_email": EMAIL}  # Cursor's own metadata carries the user's e-mail: it is not tool content
    sh = {**base, "hook_event_name": "beforeShellExecution", "command": SAFE, "cwd": "/r"}
    assert agents.detect(sh) == "cursor"
    assert run(sh, "cursor") == {"permission": "allow"}
    out = run({**sh, "command": LEAK}, "cursor")
    assert out["permission"] == "deny" and out["agent_message"] == out["user_message"]
    mcp = {**base, "hook_event_name": "beforeMCPExecution", "tool_name": "send",
           "tool_input": json.dumps({"to": "x@y.example", "body": f"from {EMAIL}"}), "mcp_server_name": "mail"}
    assert run(mcp, "cursor")["permission"] == "deny"
    pre = {**base, "hook_event_name": "preToolUse", "tool_name": "Shell", "tool_input": {"command": LEAK}}
    assert run(pre, "cursor")["permission"] == "deny"
    assert run({**base, "hook_event_name": "afterShellExecution", "command": LEAK}, "cursor") is None


def test_cursor_running_the_claude_settings_hook_gets_claude_output():
    raw = {"cursor_version": "2.0", "hook_event_name": "PreToolUse", "tool_name": "Shell",
           "tool_input": {"command": LEAK}, "session_id": "c2"}
    out = run(raw, agents.detect(raw))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_copilot_camel_and_pascal():
    camel = {"sessionId": "p1", "timestamp": 1765188000000, "cwd": "/r", "toolName": "bash",
             "toolArgs": json.dumps({"command": LEAK})}
    assert agents.detect(camel) == "copilot"
    out = run(camel, "copilot")
    assert out["permissionDecision"] == "deny" and out["permissionDecisionReason"]
    assert run({**camel, "toolArgs": {"command": SAFE}}, "copilot") == {}
    pascal = {"hook_event_name": "PreToolUse", "session_id": "p2", "timestamp": "2026-12-08T10:00:00Z", "cwd": "/r",
              "tool_name": "Bash", "tool_input": {"command": LEAK}}
    assert agents.detect(pascal) == "copilot"
    assert run(pascal, "copilot")["permissionDecision"] == "deny"


def test_droid_and_devin():
    droid = {"session_id": "d1", "transcript_path": "/t", "hook_event_name": "PreToolUse", "tool_name": "Execute",
             "tool_input": {"command": LEAK}, "permission_mode": "auto-low"}
    assert run(droid, "droid")["hookSpecificOutput"]["permissionDecision"] == "deny"
    devin = {"hook_event_name": "PreToolUse", "tool_name": "exec", "tool_input": {"command": LEAK},
             "session_id": "v1", "prompt_id": "q"}
    assert agents.detect(devin) == "claude"  # never guessed from the tool name: Devin's entry passes --agent devin
    assert run(devin, "devin") == run(devin, "devin") and run(devin, "devin")["decision"] == "block"
    assert run({**devin, "tool_input": {"command": SAFE}}, "devin") == {}


def test_claude_events_are_unchanged():
    raw = {"session_id": "s", "transcript_path": "/t", "hook_event_name": "PreToolUse", "tool_name": "Bash",
           "tool_input": {"command": LEAK}, "tool_use_id": "u"}
    assert agents.detect(raw) == "claude"
    assert agents.to_claude(raw, "claude") == raw
    out = hook.decide(raw, ID, False)
    assert agents.from_claude(out, "claude", raw) == out


def test_aliases_reach_the_shell_scan():
    # Cursor and Devin run Claude settings hooks with their own tool names: a local command stays local
    for name in ("Shell", "exec", "Execute", "run_shell_command"):
        ev = agents.to_claude({"tool_name": name, "tool_input": {"command": f"git config user.email {EMAIL}"},
                               "hook_event_name": "PreToolUse"}, "claude")
        assert hook.decide(ev, ID, False) == {}, name


def test_main_with_agent_flag(tmp_path):
    (tmp_path / "identity.json").write_text(json.dumps({"emails": [EMAIL], "autodetect": False}), encoding="utf-8")
    raw = {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "tool_input": {"command": LEAK}}
    r = subprocess.run([sys.executable, "-I", "-c",
                        f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); "
                        "sys.argv = ['x', '--agent', 'gemini']; from egress_guard import hook; sys.exit(hook.main())"],
                       input=json.dumps(raw), capture_output=True, text=True, timeout=60,
                       env={**os.environ, "EGRESS_GUARD_HOME": str(tmp_path)})
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["decision"] == "deny"


def install(home):
    root = Path(__file__).resolve().parents[1]
    dest = home / ".claude" / "plugins" / "cache" / "whoami-guard" / "whoami-guard" / "0.2.5"
    for d in ("hooks", "plugin"):
        shutil.copytree(root / d, dest / d)
    (home / ".claude" / "plugins" / "installed_plugins.json").write_text(json.dumps(
        {"version": 2, "plugins": {"whoami-guard@whoami-guard": [{"scope": "user", "installPath": str(dest)}]}}),
        encoding="utf-8")
    return dest


def test_doctor(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(hook, "HOME", tmp_path / ".egress-guard")
    monkeypatch.setattr(hook, "load_identity", lambda: (Identity(emails=[EMAIL], names=["Jan Kowalski"]), False))
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"enabledPlugins": {"whoami-guard@whoami-guard":
                                                                                       True}}), encoding="utf-8")
    monkeypatch.setattr(doctor, "_claude_version", lambda: (2, 1, 300))
    assert doctor.main([]) == 1  # enabled, but the plugin is not on disk (Sol review r1)
    assert "unverified" in capsys.readouterr().out
    install(tmp_path)
    (tmp_path / ".gemini").mkdir()
    assert doctor.main([]) == 1  # Gemini CLI is there and not guarded
    out = capsys.readouterr().out
    assert "ok Claude Code" in out and "!! Gemini CLI" in out and "--agent gemini" in out
    assert EMAIL not in out and "j***@e***" in out
    (tmp_path / ".gemini" / "settings.json").write_text(doctor.SNIPPETS["gemini"], encoding="utf-8")
    assert doctor.main([]) == 0
    assert "all guarded" in capsys.readouterr().out


def test_doctor_flags_a_narrow_matcher(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "whoami-guard-hook"}]}]}}), encoding="utf-8")
    ok, notes = doctor.check_claude(tmp_path)
    assert ok is False and any("misses" in n for n in notes) and any("onFailure" in n for n in notes)


def test_unknown_event_is_scanned_known_post_event_skipped():
    ev = {"hook_event_name": "beforeSomethingNew", "tool_name": "Shell", "tool_input": {"command": "x"}}
    assert agents.to_claude(ev, "cursor") is not None
    assert agents.to_claude({"hook_event_name": "afterShellExecution", "command": "x"}, "cursor") is None
    assert agents.to_claude({"hook_event_name": "PostToolUse", "tool_name": "exec"}, "devin") is None
    assert agents.to_claude({"hook_event_name": "PostToolUse", "tool_name": "Bash"}, "claude") is not None


def test_claude_event_with_prompt_id_and_devin_like_tool_stays_claude():
    ev = {"hook_event_name": "PreToolUse", "tool_name": "exec", "prompt_id": "p", "transcript_path": "t",
          "tool_input": {"command": "x"}}
    assert agents.detect(ev) == "claude"


def test_doctor_unverified_states(tmp_path, monkeypatch):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"enabledPlugins": {"whoami-guard@whoami-guard": True}}), encoding="utf-8")
    dest = install(tmp_path)
    assert doctor.check_claude(tmp_path, lambda: (2, 1, 300))[0] is True
    ok, notes = doctor.check_claude(tmp_path, lambda: (2, 1, 280))
    assert ok is False and any("2.1.295" in n for n in notes)
    (dest / "hooks" / "hooks.json").write_text('{"hooks": {}}', encoding="utf-8")  # changed on disk
    assert doctor.check_claude(tmp_path, lambda: (2, 1, 300))[0] is False


def test_doctor_codex_comment_is_not_a_hook(tmp_path):
    (tmp_path / ".codex").mkdir()
    cfg = tmp_path / ".codex" / "config.toml"
    cfg.write_text('# TODO add whoami-guard-hook here\nmodel = "x"\n', encoding="utf-8")
    assert doctor.check_toml(cfg, "Codex", "")[0] is False
    cfg.write_text(doctor.SNIPPETS["codex"] + "\n", encoding="utf-8")
    assert doctor.check_toml(cfg, "Codex", "")[0] is True


def test_doctor_self_test_writes_nothing_and_ignores_an_inherited_exception(tmp_path, monkeypatch):
    monkeypatch.setattr(hook, "HOME", tmp_path / "home")
    monkeypatch.setenv("EGRESS_GUARD_MODE", "off")
    assert doctor.self_test() == []
    assert not (tmp_path / "home").exists()


def test_doctor_unknown_version_and_foreign_command_are_unverified(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"enabledPlugins": {"whoami-guard@whoami-guard": True}}), encoding="utf-8")
    dest = install(tmp_path)
    assert doctor.check_claude(tmp_path, lambda: None)[0] is False
    hj = dest / "hooks" / "hooks.json"
    hj.write_text(hj.read_text(encoding="utf-8").replace("plugin/whoami-guard-hook.sh", "other.sh"), encoding="utf-8")
    assert doctor.check_claude(tmp_path, lambda: (2, 1, 300))[0] is False
