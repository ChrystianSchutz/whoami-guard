"""whoami-guard-allow: exceptions for ONE agent session, granted by the user, for a limited time.

Run it inside the agent session with the `!` prefix (Claude Code / agy run `!` commands as the user, outside hooks):

    ! whoami-guard-allow                         # this session: questions instead of blocks, 2 hours
    ! whoami-guard-allow --email agent@corp.io   # this session: the agent may send this address, nothing else changes
    ! whoami-guard-allow --host sec.gov          # this session: your identity may go to sec.gov (shell: it asks)
    ! whoami-guard-allow 8 --email a@b.io --host sec.gov   # several at once, for 8 hours
    ! whoami-guard-allow 1 --off                 # this session: no checks at all for 1 hour
    ! whoami-guard-allow --latest                # apply to the most recently active session
    ! whoami-guard-allow --list                  # running exceptions
    ! whoami-guard-allow --clear                 # end all exceptions and forget remembered approvals

The block message gives the exact command with `--session <id>` for the session that asked. Without `--session`, the
command uses the active session from environment variables (`CLAUDE_SESSION_ID`, `ANTIGRAVITY_CONVERSATION_ID`,
`AGY_CONVERSATION_ID`, `CODEX_THREAD_ID`, `CODEX_SESSION_ID`), or falls back to the session of the last tool call the
hook saw (refusing when several sessions were active in the last 10 minutes unless `--latest` is passed).
The agent cannot run this itself: the hook denies tool calls that name this command or the whoami-guard folder.
It also runs as a file, `python <package>/egress_guard/allow.py ...`, which is what block messages print: that works
for every install type whatever the PATH is.
"""
import json
import math
import os
import secrets
import sys
import time
from pathlib import Path

if __package__ in (None, ""):  # run as a file: import the package this file belongs to, not this folder's modules
    sys.path[0] = str(Path(__file__).resolve().parent.parent)

from egress_guard.hook import APPROVALS, EPOCH_BROKEN, EPOCH_KEY, HOME, SESSION_ENV_VARS, _epoch  # noqa: E402

USAGE = ("usage: whoami-guard-allow [HOURS] [--email ADDR]... [--host HOST]... [--ask|--off] "
         "[--session ID|--latest] [--list|--clear] | --control-once DIGEST --session ID")


def _until(v) -> float:
    try:
        u = float(v.get("until", 0)) if isinstance(v, dict) else 0.0
    except (TypeError, ValueError):
        return 0.0
    return u if math.isfinite(u) else 0.0  # "nan" / "inf" never count as running (Sol review r3)


def _list(v) -> list[str]:
    return [str(x) for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _load() -> dict:
    """Running exceptions; malformed records are dropped instead of crashing (Sol review r2)."""
    try:
        d = json.loads((HOME / "sessions.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    now = time.time()
    return {str(k): v for k, v in d.items() if _until(v) > now} if isinstance(d, dict) else {}


def _remembered() -> dict[str, int]:
    """Approvals the hook remembered (questions the user answered yes), per session: counts only, they are hashes."""
    try:
        d = json.loads((HOME / APPROVALS).read_text(encoding="utf-8")).get("approved") or {}
        now, epoch = time.time(), _epoch()
        return {str(sid): n for sid, rows in d.items()
                if (n := sum(1 for e in rows if isinstance(e, dict) and _until(e) > now and e.get("e", "") == epoch))}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return {}


def _log_lines(max_bytes: int = 2_000_000, max_lines: int = 5000) -> list[str]:
    path = HOME / "log.jsonl"
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                raw = fh.read()
                _, _, raw = raw.partition(b"\n")
            else:
                raw = fh.read()
        return raw.decode("utf-8", errors="replace").splitlines()[-max_lines:]
    except OSError:
        return []


def _sessions(lines: list[str] | None = None) -> list[tuple[str, str, float]]:
    """(session id, folder, last seen) from the hook log, newest first."""
    seen: dict[str, tuple[str, float]] = {}
    for line in reversed(_log_lines() if lines is None else lines):
        try:
            rec = json.loads(line)
            sid = str(rec.get("session") or "")
            if sid and sid not in seen:
                seen[sid] = (str(rec.get("folder") or ""), float(rec.get("ts") or 0))
        except (ValueError, TypeError, AttributeError):
            continue
    return [(k, f, t) for k, (f, t) in seen.items()]


def _blocked_without_session(lines: list[str], since: float) -> bool:
    """A call blocked in the last 10 minutes that carried no session id: the user may be answering THAT block, so
    "the newest session" can be the wrong one (Sol review r3)."""
    for line in reversed(lines):
        try:
            rec = json.loads(line)
            if float(rec.get("ts") or 0) < since:
                return False
            if rec.get("blocked") and not rec.get("session"):
                return True
        except (ValueError, TypeError, AttributeError):
            continue
    return False


def _env_session_id() -> str:
    for key in SESSION_ENV_VARS:
        v = os.environ.get(key, "").strip()
        if v:
            return v
    return ""


def _agy_roots() -> list[Path]:
    """Antigravity / agy app-data directories (env override, default ~/.gemini, and ~/.agy-* profiles)."""
    roots: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        try:
            resolved = p.expanduser()
        except RuntimeError:
            return
        if resolved not in seen and resolved.is_dir():
            seen.add(resolved)
            roots.append(resolved)

    app_dir = os.environ.get("ANTIGRAVITY_APP_DATA_DIR", "").strip()
    if app_dir:
        add(Path(app_dir))
    home = Path.home()
    for name in ("antigravity-cli", "antigravity", "antigravity-ide"):
        add(home / ".gemini" / name)
    try:
        with os.scandir(home) as it:
            for entry in it:
                if entry.name.startswith(".agy-") and entry.is_dir(follow_symlinks=False):
                    for name in ("antigravity-cli", "antigravity", "antigravity-ide"):
                        add(Path(entry.path) / ".gemini" / name)
    except OSError:
        pass
    return roots


def _agy_sessions() -> list[tuple[str, str, float]]:
    """(conversation id, folder, mtime) from Antigravity / agy session stores, newest first."""
    seen: dict[str, float] = {}
    for root in _agy_roots():
        brain = root / "brain"
        if brain.is_dir():
            try:
                with os.scandir(brain) as it:
                    for entry in it:
                        if entry.name.startswith(".") or not entry.is_dir(follow_symlinks=False):
                            continue
                        try:
                            mtime = entry.stat(follow_symlinks=False).st_mtime
                        except OSError:
                            mtime = 0.0
                        if entry.name not in seen or mtime > seen[entry.name]:
                            seen[entry.name] = mtime
            except OSError:
                pass
        convs = root / "conversations"
        if convs.is_dir():
            try:
                with os.scandir(convs) as it:
                    for entry in it:
                        if entry.name.startswith(".") or not entry.name.endswith(".db"):
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        sid = entry.name[:-3]
                        if not sid:
                            continue
                        try:
                            mtime = entry.stat(follow_symlinks=False).st_mtime
                        except OSError:
                            mtime = 0.0
                        if sid not in seen or mtime > seen[sid]:
                            seen[sid] = mtime
            except OSError:
                pass
    return [(sid, "", mtime) for sid, mtime in sorted(seen.items(), key=lambda kv: kv[1], reverse=True)]


def _match_prefix(candidates: list[tuple[str, str, float]], prefix: str) -> list[tuple[str, str, float]]:
    exact = [s for s in candidates if s[0] == prefix]
    if exact:
        return [exact[0]]
    seen: set[str] = set()
    hits: list[tuple[str, str, float]] = []
    for s in candidates:
        if s[0].startswith(prefix) and s[0] not in seen:
            seen.add(s[0])
            hits.append(s)
    return hits


def _pick_session(prefix: str, *, latest: bool = False) -> tuple[str, str, str]:
    """(session id, folder, error)."""
    lines = _log_lines()
    sessions = _sessions(lines)
    folder_of = {s[0]: s[1] for s in sessions if s[1]}
    env_sid = _env_session_id()
    if prefix:
        active = list(sessions)
        active.extend((k, folder_of.get(k, ""), 0.0) for k in _load())
        if env_sid:
            active.append((env_sid, folder_of.get(env_sid) or Path.cwd().name, time.time()))
        hits = _match_prefix(active, prefix) or _match_prefix(_agy_sessions(), prefix)
        if len(hits) != 1:
            if not hits:
                near = "; ".join(f"{s[0]} (folder {s[1] or '?'})" for s in sessions[:6]) or "none in the hook log"
                return "", "", f"--session {prefix}: no matching session; recent sessions: {near}"
            listing = ", ".join(s[0] for s in hits[:6])
            return "", "", f"--session {prefix}: more than one matching session ({listing})"
        sid, folder, _ = hits[0]
        return sid, folder or folder_of.get(sid, ""), ""
    if latest:
        if sessions:
            return sessions[0][0], sessions[0][1], ""
        if env_sid:
            return env_sid, Path.cwd().name, ""
        agy = _agy_sessions()
        if agy:
            return agy[0][0], "", ""
        return "", "", "no session found in the hook log or Antigravity session store"
    if env_sid:
        return env_sid, folder_of.get(env_sid) or Path.cwd().name, ""
    if not sessions:
        return "", "", "no session found in the hook log (pass --session ID or --latest)"
    recent = [s for s in sessions if s[2] >= sessions[0][2] - 600]
    listing = "; ".join(f"--session {s[0]} (folder {s[1] or '?'})" for s in recent[:6])
    if _blocked_without_session(lines, time.time() - 600):
        return "", "", ("a call blocked in the last 10 minutes carried no session id, so the newest session may be "
                        "the wrong one; pass --latest or add the session you mean: " + listing)
    if len(recent) > 1:
        return "", "", ("several agent sessions were active in the last 10 minutes; use the command from the block "
                        "message, pass --latest, or add one of: " + listing)
    return sessions[0][0], sessions[0][1], ""


def _values(args: list[str], flag: str) -> list[str]:
    out = []
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args):
            out.append(args[i + 1].strip())
        elif a.startswith(flag + "="):
            out.append(a.split("=", 1)[1].strip())
    return [v for v in out if v]


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "-h" in args or "--help" in args:
        print(USAGE)
        return 0
    now = time.time()
    if "--clear" in args or "--list" not in args:
        # every change reads and writes sessions.json under one lock (Sol review r2: an exception command running
        # next to --clear could write the old exceptions back after it)
        lock = _lock()
        if lock is None:
            print("whoami-guard: sessions.json is locked by another whoami-guard-allow (or the folder is not "
                  f"writable); nothing changed. If no other one is running, delete {HOME / LOCK} and retry.",
                  file=sys.stderr)
            return 1
        try:
            return _change(args, now)
        finally:
            try:
                lock.unlink(missing_ok=True)
            except OSError:
                pass
    data, remembered = _load(), _remembered()
    for sid, v in data.items():
        print(f"{sid[:8]}...  folder={v.get('folder', '')}  mode={v.get('mode') or 'normal'}  "
              f"emails={v.get('emails', [])}  hosts={v.get('hosts', [])}  "
              f"{round((_until(v) - now) / 3600, 1)} h left  remembered approvals={remembered.pop(sid, 0)}")
    if not data:
        print("whoami-guard: no session exceptions")
    for sid, n in remembered.items():
        print(f"{sid[:8]}...  remembered approvals={n} (no exception)")
    for sid, folder, ts in _sessions()[:6]:  # the ids --session takes
        print(f"session {sid[:12]}  folder={folder or '?'}  last call {round((now - ts) / 60)} min ago")
    return 0


LOCK = "sessions.lock"
LOCK_WAIT = 3.0  # seconds: wait for another whoami-guard-allow


def _lock(home: Path | None = None) -> Path | None:
    """A cross-process lock for the read-modify-write of sessions.json (O_CREAT|O_EXCL). None: not taken.
    A lock left by a crashed run is never taken over automatically: two runs could both judge it stale and one could
    remove the other's fresh lock (Sol review r3). The user deletes it, as the error message says."""
    home = HOME if home is None else home
    lock = home / LOCK
    end = time.monotonic() + LOCK_WAIT
    while True:
        try:
            home.mkdir(parents=True, exist_ok=True)
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            return lock
        except FileExistsError:
            pass
        except OSError:
            return None
        if time.monotonic() > end:
            return None
        time.sleep(0.05)


def _change(args: list[str], now: float) -> int:
    """--clear or a new exception, called with the lock held."""
    if any(a == "--control-once" or a.startswith("--control-once=") for a in args):
        return _control_once(args)
    if "--clear" in args:
        # A new epoch revokes every approval and pending question at once, also one a PostToolUse writes back after
        # the delete below (it carries the old epoch). Only this command writes sessions.json.
        try:
            _write({EPOCH_KEY: secrets.token_hex(8)})
        except OSError as e:
            print(f"whoami-guard: could not write sessions.json ({e}); exceptions and remembered approvals are "
                  "STILL ACTIVE", file=sys.stderr)
            return 1
        print("whoami-guard: all session exceptions ended, remembered approvals revoked")
        try:
            (HOME / APPROVALS).unlink(missing_ok=True)
        except OSError as e:
            print(f"whoami-guard: the approvals file could not be deleted ({e}); its approvals are revoked anyway "
                  "and count for nothing", file=sys.stderr)
        return 0
    data = _load()
    has_session_flag = any(a == "--session" or a.startswith("--session=") for a in args)
    session_vals = _values(args, "--session")
    if has_session_flag and (not session_vals or session_vals[0].startswith("-")):
        print("whoami-guard: --session requires a session id; nothing changed", file=sys.stderr)
        return 1
    latest = "--latest" in args
    if has_session_flag and latest:
        print("whoami-guard: cannot combine --session and --latest; nothing changed", file=sys.stderr)
        return 1
    prefix = session_vals[0] if session_vals else ""
    sid, folder, err = _pick_session(prefix, latest=True) if latest else _pick_session(prefix)
    if err:
        print(f"whoami-guard: {err}; nothing changed", file=sys.stderr)
        return 1
    emails, hosts = _values(args, "--email"), _values(args, "--host")
    skip = {i + 1 for i, a in enumerate(args) if a in ("--email", "--host", "--session")}
    nums = [a for i, a in enumerate(args) if i not in skip and a.replace(".", "", 1).isdigit()]
    hours = float(nums[0]) if nums else 2.0
    mode = "off" if "--off" in args else "ask" if ("--ask" in args or not (emails or hosts)) else ""
    rec = data.get(sid, {})
    rec.update(until=now + hours * 3600, folder=folder or rec.get("folder", ""))
    if mode:
        rec["mode"] = mode
    rec["emails"] = sorted(set(_list(rec.get("emails"))) | set(emails))
    rec["hosts"] = sorted(set(_list(rec.get("hosts"))) | set(hosts))
    data[sid] = rec
    epoch = _epoch()
    if epoch == EPOCH_BROKEN:  # an unreadable file is replaced; approvals from before it stay revoked
        epoch = secrets.token_hex(8)
    try:
        _write({**data, EPOCH_KEY: epoch})  # keep the revocation epoch
    except OSError as e:
        print(f"whoami-guard: could not write sessions.json ({e}); nothing changed", file=sys.stderr)
        return 1
    print(f"whoami-guard: session {sid[:8]}... (folder {rec['folder'] or '?'}) for {hours:g} h: "
          f"mode={rec.get('mode') or 'normal'}, emails={rec['emails']}, hosts={rec['hosts']}")
    return 0


def _control_once(args: list[str]) -> int:
    from egress_guard import control

    # No defaults, implicit latest session, durations or other exception flags.
    if len(args) != 4 or args[0] != "--control-once" or args[2] != "--session":
        print("Use exactly --control-once DIGEST --session ID from the block message.", file=sys.stderr)
        return 1
    key, prefix = args[1], args[3]
    if not prefix:
        return 1
    sid, _, err = _pick_session(prefix)
    if err:
        print(err, file=sys.stderr)
        return 1
    epoch = _epoch()
    if epoch == EPOCH_BROKEN:
        print("sessions.json is unreadable; no control approval granted.", file=sys.stderr)
        return 1
    try:
        control.grant(HOME, sid, key, epoch)
    except (OSError, ValueError) as e:
        print(f"Control approval failed: {e}", file=sys.stderr)
        return 1
    print(f"One exact control operation approved for session {sid}; expires in 10 minutes. "
          "Other checks remain active. Codex: this successful user command confirms execution; "
          "retry the unchanged operation now, without asking for 'done' or another confirmation.")
    return 0


def _write(data: dict) -> None:
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = HOME / f"sessions.json.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    try:
        os.replace(tmp, HOME / "sessions.json")
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    sys.exit(main())
