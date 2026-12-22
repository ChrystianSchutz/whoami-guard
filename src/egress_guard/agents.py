"""Adapters for coding agents other than Claude Code and Codex (0.2.5).

The scanner speaks Claude Code: an event with `tool_name` / `tool_input` in, a `hookSpecificOutput` decision out.
Other agents send other shapes and other tool names, and several of them load Claude Code's own hook settings
(Cursor and Devin read `~/.claude/settings.json`, Copilot reads the repository's `.claude/settings.json`) and then
report their own tool names (`Shell`, `exec`, `run_shell_command`). This module maps both ways. Sources: each agent's
hooks reference as published on 2026-12-08 (Gemini CLI `docs/hooks/reference.md`, cursor.com/docs/hooks,
docs.github.com copilot hooks-reference, docs.factory.ai hooks-reference, docs.devin.ai hooks).

    whoami-guard-hook --agent gemini | cursor | copilot | droid | devin

Without --agent the agent is recognised from the event itself where its shape says so.
"""
import json

AGENTS = ("claude", "codex", "gemini", "cursor", "copilot", "droid", "devin")

# Agents with no working "ask" for a pre-tool hook: a question becomes a block there. Gemini documents only
# allow / deny (an unknown decision may let the call run); Droid's "ask" falls back to its own permissions, which may
# run the call; Devin has no "ask" at all.
NO_ASK = {"codex", "gemini", "droid", "devin"}

# other agents' tool names -> the names the scanner knows. Unknown names are not dropped: the scanner then checks
# the whole call (every string in it), so an unmapped tool gets more checks, never fewer.
TOOL_ALIASES = {
    # shell
    "Shell": "Bash", "run_shell_command": "Bash", "exec": "Bash", "Execute": "Bash", "bash": "Bash",
    "powershell": "PowerShell", "execute_bash": "Bash", "execute_pwsh": "PowerShell",
    # files
    "write_file": "Write", "replace": "Edit", "create": "Write", "edit": "Edit", "write": "Write", "Create": "Write",
    "ApplyPatch": "apply_patch", "fs_write": "Write", "str_replace": "Edit",
    # fetches
    "web_fetch": "WebFetch", "webfetch": "WebFetch", "FetchUrl": "WebFetch",
}

_PRE_EVENTS = {"PreToolUse", "BeforeTool", "preToolUse", "beforeShellExecution", "beforeMCPExecution"}
# events that are not a tool call about to run: only these are skipped (Sol review r1 of 0.2.5). An event name this
# list does not know is scanned as a tool call, so a new pre-tool event gets checks, not a pass.
_SKIP_EVENTS = {"PostToolUse", "postToolUse", "AfterTool", "PostToolUseFailure", "afterShellExecution",
                "afterMCPExecution", "afterFileEdit", "afterTabFileEdit", "afterAgentResponse", "afterAgentThought",
                "beforeSubmitPrompt", "beforeReadFile", "beforeTabFileRead", "UserPromptSubmit", "SessionStart",
                "SessionEnd", "sessionStart", "sessionEnd", "Stop", "stop", "SubagentStop", "subagentStop",
                "Notification", "PreCompact", "preCompact", "BeforeAgent", "AfterAgent", "BeforeModel", "AfterModel",
                "BeforeToolSelection", "userPromptSubmitted", "errorOccurred"}


def detect(raw: dict) -> str:
    """The agent that sent this event, from its shape; "claude" when nothing says otherwise."""
    if not isinstance(raw, dict):
        return "claude"
    name = str(raw.get("hook_event_name") or "")
    if "cursor_version" in raw or name in ("beforeShellExecution", "beforeMCPExecution"):
        return "cursor"
    if name in ("BeforeTool", "AfterTool"):
        return "gemini"
    if "toolName" in raw or "toolArgs" in raw:
        return "copilot"
    if name == "PreToolUse" and "timestamp" in raw and "transcript_path" not in raw and "prompt_id" not in raw:
        return "copilot"  # Copilot running a hook from the repository's Claude settings (PascalCase event)
    # Devin and Factory Droid send Claude Code's own field names, and nothing in the event says which client sent
    # it independently of the tool name (Sol review r1 of 0.2.5): they are never guessed. Their hook entries pass
    # `--agent devin` / `--agent droid` (README); a hook they import from Claude settings answers in Claude's format.
    return "claude"


def _args(v):
    if isinstance(v, str):
        try:
            return json.loads(v)  # Copilot's toolArgs and Cursor's MCP tool_input are JSON strings
        except ValueError:
            return {"input": v}
    return v if v is not None else {}


def to_claude(raw: dict, agent: str) -> dict | None:
    """The event in Claude Code's shape, or None for an event this hook does not decide (after-tool events of other
    agents: the approval memory is Claude Code only)."""
    if not isinstance(raw, dict):
        return raw
    name = str(raw.get("hook_event_name") or "")
    if name in _SKIP_EVENTS and not (agent in ("claude", "codex") and name == "PostToolUse"):
        return None  # after-tool and session events of other agents: the approval memory is Claude Code only
    if agent == "cursor":
        sid = str(raw.get("conversation_id") or "")
        # never `user_email` or other metadata: only what the tool call sends
        if name == "beforeShellExecution":
            return {"tool_name": "Bash", "tool_input": {"command": str(raw.get("command") or "")},
                    "cwd": raw.get("cwd"), "session_id": sid, "hook_event_name": "PreToolUse"}
        if name == "beforeMCPExecution":
            inp = _args(raw.get("tool_input"))
            server = str(raw.get("mcp_server_name") or "mcp")
            return {"tool_name": f"mcp__{server}__{raw.get('tool_name') or 'tool'}",
                    "tool_input": inp if isinstance(inp, dict) else {"input": inp},
                    "cwd": raw.get("cwd"), "session_id": sid, "hook_event_name": "PreToolUse"}
        tool = str(raw.get("tool_name") or "")
        if tool.startswith("MCP:"):
            tool = "mcp__cursor__" + tool[4:]
        return {"tool_name": TOOL_ALIASES.get(tool, tool), "tool_input": _args(raw.get("tool_input")),
                "cwd": raw.get("cwd"), "session_id": sid, "hook_event_name": "PreToolUse"}
    if agent == "copilot" and ("toolName" in raw or name == "preToolUse"):
        tool = str(raw.get("toolName") or "")
        return {"tool_name": TOOL_ALIASES.get(tool, tool), "tool_input": _args(raw.get("toolArgs")),
                "cwd": raw.get("cwd"), "session_id": str(raw.get("sessionId") or ""), "hook_event_name": "PreToolUse"}
    event = dict(raw)
    tool = str(event.get("tool_name") or "")
    if tool in TOOL_ALIASES:
        event["tool_name"] = TOOL_ALIASES[tool]
    if agent == "gemini":
        event["hook_event_name"] = "PreToolUse"
    return event


def from_claude(out: dict, agent: str, raw: dict) -> dict:
    """A Claude Code decision in the output format of the agent."""
    hso = (out or {}).get("hookSpecificOutput") or {}
    decision = hso.get("permissionDecision")
    reason = str(hso.get("permissionDecisionReason") or "")
    if decision == "ask" and agent in NO_ASK:
        decision = "deny"
    name = str((raw or {}).get("hook_event_name") or "") if isinstance(raw, dict) else ""
    if agent == "gemini":
        return {"decision": decision, "reason": reason} if decision in ("deny", "ask") else {}
    if agent == "cursor" and name == "PreToolUse":
        # Cursor running a hook from Claude Code's settings reads the Claude output; "ask" is not enforced there
        if decision == "ask":
            out = {**out, "hookSpecificOutput": {**hso, "permissionDecision": "deny"}}
        return out
    if agent == "cursor":
        if decision == "ask":
            # preToolUse accepts "ask" but does not enforce it (docs, 2026-12-08), and users report shell and MCP
            # calls that ran after "ask" (Cursor forum; Sol review r1 of 0.2.5): a question is a block in Cursor
            decision = "deny"
        if decision in ("deny", "ask"):
            return {"permission": decision, "user_message": reason, "agent_message": reason}
        return {"permission": "allow"}  # Cursor blocks a permission hook whose output does not match its schema
    if agent == "copilot":
        return {"permissionDecision": decision, "permissionDecisionReason": reason} if decision else {}
    if agent == "devin":
        return {"decision": "block", "reason": reason} if decision in ("deny", "ask") else {}
    if agent == "droid" and decision:
        hso = {**hso, "permissionDecision": decision}
        return {**out, "hookSpecificOutput": hso}
    return out
