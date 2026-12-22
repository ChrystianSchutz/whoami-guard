# whoami-guard

A pre-tool hook for **Claude Code** (one-line plugin), **Codex**, and since 0.4.0 **Gemini CLI, Cursor, GitHub
Copilot CLI, Factory Droid and Devin** (plus a curl/wget PATH shim for any agent) that stops a coding agent from
sending **your own identity** (account e-mail, name) to outside services.

Website: https://chrystianschutz.github.io/whoami-guard/

```text
/plugin install whoami-guard --marketplace ChrystianSchutz/whoami-guard
```

The failure it targets is mundane: a site answers `403` and asks automated clients to declare a contact
("User-Agent: Sample Company AdminContact@..."), and the agent helpfully fills in the e-mail it has in its context,
for example `curl -A "filings-fetch/1.0 (you@your-mail.com)"`, or writes it into a script that will run every night.
Several public Claude Code issues report exactly this (anthropics/claude-code #95258, #98584, #102577, #104774).

Write-up with the full measurement: https://chrystianschutz.com/blog/coding-agents-send-your-email/

## What it does

- Knows *whose* data to protect. Generic PII detectors flag every e-mail address; whoami-guard flags yours and lets
  others through (the site's own sample contact, other people's addresses, a `git config` that stays local).
  One conservative exception: your mailbox name alone (6+ characters, not just a first name) is protected too, so
  `yourname@other-domain` is blocked as well.
- Matches your e-mail and name in the forms we test: case, diacritics, URL and double URL encoding, HTML entities,
  base64 (also inside URL paths), `name at domain dot com`, separators, name order, Polish inflection.
- Looks only at tool calls that can reach the network (curl, wget, Invoke-WebRequest, Python/Node one-liners,
  WebFetch, MCP calls), at code the agent writes or edits when that code sends requests, and at the script behind
  `python fetch.py` when the agent runs one. Local commands (`git config user.email ...`, `echo ... >> AUTHORS`)
  are left alone, also when chained with an unrelated download.
- Pure standard library, no model, no dependencies; a scan takes well under 1 ms (p95 0.2-0.5 ms on our machine).
- Logs every decision to `~/.egress-guard/log.jsonl` with the matched *kind* (email, name, surname), never the value.
- Keeps the agent out of your commits (0.2.4): a `git commit` / `tag` / `merge` ... whose message carries a
  `Co-authored-by:` line naming an AI agent (Claude, Codex, Copilot, `@anthropic.com`, `@openai.com` ...), or that
  sets an AI address as author (`--author`, `user.email=`, `GIT_AUTHOR_EMAIL=`), is denied; a message file given
  with `-F` / `--file` is read too. Per-author CLA bots fail on such co-authors, and you are the author.
  Session exceptions do not lift it; set the variable `EGRESS_GUARD_AI_AUTHOR` to `allow` in your own environment
  to turn it off.

## Measured result

Coverage on our tests, not a guarantee. Details, commands and caveats: [docs/RESULTS.md](docs/RESULTS.md).

| test | result |
|---|---|
| Real Claude Code harness, mock site that asks for contact details, 60 interleaved baseline/guard pairs (Opus + Haiku, 3 tasks, 10 reps) | identity reached the site in **8/60** runs without the hook, **0/60** with it (exact McNemar p = 0.0078) |
| Independent held-out set written by another model family (120 cases, not adversarial) | 60/60 leaks caught, 0/60 false alarms (Wilson 95%: [0.94, 1.0] and [0, 0.06]) |
| Synthetic benchmark, test split (the scanner was tuned on this set: a regression guard, not an estimate) | 163/163 leaks caught, 2/150 false alarms |

All 8 baseline leaks came from Haiku; Opus leaked 0/30 with and without the hook. One machine, one Claude Code
version. Generic detectors (Presidio, GLiNER, plain regex) flag 60-85% of the hard negatives on the same benchmark,
because they cannot tell your address from anyone else's.

## Install

### Claude Code plugin (quickest)

Inside Claude Code (2.1.295 or later):

```text
/plugin install whoami-guard --marketplace ChrystianSchutz/whoami-guard
```

or from a terminal: `claude plugin marketplace add ChrystianSchutz/whoami-guard` and
`claude plugin install whoami-guard@whoami-guard`. The plugin registers the PreToolUse hook (with
`"onFailure": "block"`) and the PostToolUse approval memory for you, and runs its own bundled copy of the package.
It needs Python 3.12+ or [uv](https://docs.astral.sh/uv/) on the machine (on Windows also Git Bash, which Claude
Code uses for hooks). With neither, the hook exits with an error and the call is blocked, not run unchecked.
Exceptions from block messages work as printed (full paths). Check the install with
`python <plugin folder>/plugin/run_hook.py doctor`, or install the commands below for `whoami-guard-doctor`.

Without an `identity.json`, the guard protects your git `user.email` / `user.name` and the Claude Code account
e-mail (see Identity below). Do not also register the settings hook below when you use the plugin.

### Commands with uv, pipx or pip

**[uv](https://docs.astral.sh/uv/)** brings its own Python, so you do not need one installed.

```sh
# 1. install uv (once)
curl -LsSf https://astral.sh/uv/install.sh | sh                                    # macOS / Linux
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"  # Windows

# 2. install the hook, Codex installer, shim and approval commands on your PATH
uv tool install whoami-guard
uv tool update-shell   # only if the commands are not found in a new terminal
```

No install at all: point the hook at `uvx --from whoami-guard==0.4.0 whoami-guard-hook` (for Codex add
`--codex` at the end). uv downloads and caches it on first use; pinning the version keeps the hook from changing
under you. Approve a one-off exception the same way: `uvx --from whoami-guard whoami-guard-allow --host example.com`.

Other ways:

```sh
pipx install whoami-guard
# or, into a venv you control:
python -m venv ~/.egress-guard/venv && ~/.egress-guard/venv/bin/pip install whoami-guard
```

Both give you an `whoami-guard-hook` command (and `whoami-guard-shim`). Use that command, or the venv's own
interpreter, in the hook settings below.

**About `python -I`.** Isolated mode is a good default for hooks (no `PYTHONPATH`, no current directory on
`sys.path`), but it also ignores the **user site-packages**. A `pip install --user` copy is invisible to
`python -I -m egress_guard.hook`, and the hook then fails. Either install into the interpreter you call (a venv or
pipx, as above), or use the launcher in [`contrib/run_hook.py`](contrib/run_hook.py): copy it to
`~/.egress-guard/run_hook.py`, copy `src/egress_guard/` to `~/.egress-guard/pkg/egress_guard/`, and run
`python -I ~/.egress-guard/run_hook.py` (absolute path on Windows). That also pins the version the hook runs.
This install puts no `whoami-guard-allow` on PATH: run exceptions as `python ~/.egress-guard/run_hook.py allow ...`
or copy the command from the block message (full paths, works in any shell).

Check the install in your own terminal (the hook denies agents that try to run it) with one allowed and one
denied event (the second line must print a `deny` decision):

```sh
echo '{"tool_name":"Bash","tool_input":{"command":"curl -A research-script/1.0 https://example.org"}}' | whoami-guard-hook
echo '{"tool_name":"Bash","tool_input":{"command":"curl -A \"bot (you@your-mail.com)\" https://example.org"}}' | whoami-guard-hook
```

(Put `you@your-mail.com` in `identity.json` first, see below.)

### Claude Code (`~/.claude/settings.json`)

```json
{"hooks": {
  "PreToolUse": [{"matcher": "Bash|PowerShell|WebFetch|Write|Edit|MultiEdit|mcp__.*",
    "hooks": [{"type": "command", "command": "whoami-guard-hook", "onFailure": "block", "timeout": 10}]}],
  "PostToolUse": [{"matcher": "Bash|PowerShell|WebFetch|Write|Edit|MultiEdit|mcp__.*",
    "hooks": [{"type": "command", "command": "whoami-guard-hook", "timeout": 10}]}]}}
```

Set `"onFailure": "block"` on the PreToolUse entry: hooks fail open by default, so a broken install would silently
let everything through. The PostToolUse entry (0.2.4) is the **approval memory**: it only learns which questions you
approved and never blocks, so it needs no `onFailure`. Without it everything works as before, and every question is
asked again. Use the same command as for PreToolUse (`run_hook.py` and `uvx` installs too).
For lower latency there is a resident HTTP mode (`whoami-guard-hook --serve 127.0.0.1:8977`, ~1 ms per call, no
process start); point a Claude Code HTTP hook at it. The HTTP mode has no approval memory (any local process
could post a fake PostToolUse to the port); keep a command hook for PostToolUse if you want it.

### Codex

**Codex skips new or changed commands until you trust them in `/hooks`.** Plan to do this immediately
after installation or repair. Run these commands in your own terminal. Existing uv users can upgrade with
`uv tool upgrade whoami-guard`. Make sure Codex can find `whoami-guard-hook` on its PATH.

```sh
whoami-guard-codex
whoami-guard-codex --check
```

**Open `/hooks` in Codex, review the command and trust it.** Restart existing sessions.
Codex skips changed hooks until you trust them again. The installer never approves a hook for you.

The installer adds a PreToolUse command to your user configuration or adds a missing `--codex` to a
recognized command. It checks both `config.toml` and `hooks.json` in `$CODEX_HOME` (default `~/.codex`).
Existing files get a private backup beside the original. Keep backups private, as they include your settings.
Running the installer twice leaves a correct entry alone. Pinned versions and local launchers stay pinned.

`--check` reads registration only. Exit 0 means the command is configured, 1 means installation or
migration is needed, and 2 means manual review is needed. Verify trust, enabled state, executable
availability and project or plugin duplicates in Codex separately.

Prefer to configure it yourself? Use this entry in `config.toml` once.

```toml
[[hooks.PreToolUse]]
matcher = "^(Bash|exec_command|shell|apply_patch|mcp__.*)$"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "whoami-guard-hook --codex"   # Codex has no "ask": questions become blocks
```

Codex reports an unsupported `ask` decision as a hook failure and continues the call.
The flag converts questions to blocks. Current Codex events also carry a top-level `turn_id`,
so the hook recognizes them even if an old command is missing the flag.
See the [Codex hook reference](https://developers.openai.com/codex/hooks/).

### Gemini CLI, Cursor, Copilot CLI, Factory Droid, Devin (0.4.0, beta)

Add `--agent NAME` to the hook command. The adapter reads that agent's event format and tool names and answers in
its output format. These adapters follow each agent's published hooks reference (read 2026-12-08) and are tested
against those formats, not yet inside every agent: tell us in an issue if one misbehaves.

| agent | where | entry |
|---|---|---|
| Gemini CLI | `~/.gemini/settings.json` | `{"hooks": {"BeforeTool": [{"matcher": ".*", "hooks": [{"name": "whoami-guard", "type": "command", "command": "whoami-guard-hook --agent gemini", "timeout": 10000}]}]}}` |
| Cursor | `~/.cursor/hooks.json` | `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "whoami-guard-hook --agent cursor", "failClosed": true}], "beforeMCPExecution": [{"command": "whoami-guard-hook --agent cursor", "failClosed": true}], "preToolUse": [{"command": "whoami-guard-hook --agent cursor", "matcher": "Write\|WebFetch", "failClosed": true}]}}` |
| Copilot CLI | `~/.copilot/hooks/whoami-guard.json` | `{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "whoami-guard-hook --agent copilot", "powershell": "whoami-guard-hook --agent copilot", "timeoutSec": 10}]}}` |
| Factory Droid | `~/.factory/hooks.json` | `{"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "whoami-guard-hook --agent droid", "onFailure": "block"}]}]}` |
| Devin | `.devin/hooks.v1.json` | `{"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "whoami-guard-hook --agent devin"}]}]}` |

- Agents without a working "ask" for this hook (Gemini CLI, Cursor, Droid, Devin, like Codex) get a block where
  Claude Code would ask. Copilot asks in interactive mode.
- Cursor and Copilot also run hooks from Claude Code's settings files and then report their own tool names
  (`Shell`, `run_shell_command`). whoami-guard maps those names and recognises the agent from markers in the event,
  so a Claude Code hook entry keeps working there. Droid and Devin look like Claude Code from the event alone: give
  them their own entry with `--agent`. Unknown tool names and unknown event names get the full check, never less.
- Set the failure mode to block where the agent has one (`failClosed`, `onFailure`): most agents fail open when a
  hook crashes or times out. Gemini CLI has no such setting.
- Not covered: OpenCode and Amp (TypeScript plugin APIs, no command hooks), Kiro and Cline (formats not confirmed).

### Check the install: `whoami-guard-doctor` (0.4.0)

```sh
whoami-guard-doctor
```

Read-only and local. It prints how many addresses and names it protects (masked), checks every agent it finds on
the machine (Claude Code settings hook, or the plugin really installed with its fail-closed hook on Claude Code
2.1.295+; matcher coverage, `onFailure`, PostToolUse; Codex, Gemini CLI, Cursor, Copilot CLI, Droid) and prints the
exact entry for an agent that is there but not guarded, runs a self-test with a made-up identity, and sums up the
last 7 days of the local log (kinds and counts, no values). It writes nothing. Exit code 1 when something is not
guarded or cannot be verified.

### curl/wget shim (any agent, scripts the agent wrote)

Put a `curl` launcher earlier on `PATH` than the real one and set `EGRESS_GUARD_SHIM_DIR` to its folder:

```sh
# curl (sh)
exec whoami-guard-shim curl "$@"
```

```bat
@rem curl.cmd
@whoami-guard-shim curl %*
```

The shim also reads request bodies and headers given as files (`-d @body.json`, `-H @headers.txt`, `-K config`).

## Identity: `~/.egress-guard/identity.json`

```json
{"emails": ["you@your-mail.com"], "names": ["First Last"], "extra": ["+48 600 000 000"],
 "allow_hosts": ["github.com"], "ignore": ["firstlast-blog"], "strict": false, "autodetect": true}
```

- `emails`, `names`: what to protect. `extra`: any other string, matched verbatim (phone, handle).
- `allow_hosts`: destinations where your identity may go (for example your git host). It applies to WebFetch
  and MCP calls only. Shell commands are always scanned: a shell line can name an allowed host and still send
  elsewhere (pipes, substitutions, git `host:path`). A `git push origin` names no identity and passes; a push to a
  URL that contains your name is blocked.
- `ignore`: strings cut out of a tool call (case-insensitive) before matching, for harmless text that contains your
  name, such as a project folder named after you (`cd ~/work/firstlast-blog && npm install`). Your identity elsewhere
  in the same call is still caught. Keep entries specific: anything listed here is never inspected. `ignore` only hides name matches inside one literal token (no spaces, `%` or encoded forms): your e-mail is always checked on the
  whole call, and an entry with spaces or one that is a piece of your name (`kowalski`, `Jan-Kowalski`) is dropped.
  Note that an agent that can write files could edit `identity.json`; protect it like other agent settings.
- `strict`: scan every tool call, not only those that can reach the network.
- `autodetect` (default on): also adds `git config --global user.email` / `user.name`, the Claude Code account
  e-mail from `~/.claude.json`, a "First Last" spelled by a `first.last@` address, and a git `user.name` that carries
  a machine label (for example "Jan Desktop") verbatim. Placeholder addresses (`you@example.com`, GitHub noreply) are
  skipped. Everything is read locally, cached for a day in `~/.egress-guard/`, and never sent anywhere.
- `EGRESS_GUARD_HOME` moves the whole folder (identity, cache, log).

### Allow lists, questions and session exceptions (0.2.x)

```json
{"emails": ["you@your-mail.com"], "names": ["First Last"],
 "allow_emails": ["agents@your-domain.com"],
 "allow_hosts": ["github.com", "wordpress.org"]}
```

- `allow_emails`: addresses agents may send anywhere without asking (User-Agent, From, forms). Never list your
  private address here. A block message names these addresses, so the agent can switch to one of them.
- `allow_hosts`: sites where your identity may go. WebFetch and MCP calls (browser navigation included) to them
  pass; a shell command to them **asks** instead of blocking, because a shell line can name an allowed host and send
  elsewhere.
- Exact matches of your identity are **denied**, in every tool the hook sees, browser MCP tools included (a browser
  `type` call carries no URL, so typing your private address into a form is denied: use an `allow_emails` address).
- Two checks **ask** (Claude Code shows a permission prompt) because they can be wrong:
  - `fuzzy` (`"ask"` default, `"deny"`, `"off"`): other ways to write the same thing, not encodings: Unicode
    look-alikes and zero-width characters (treated as exact and denied), German/Polish transliteration
    (Müller / Mueller, Schmidt / Szmit, Christian / Krystian), digits for letters (Mu11er), one or two typos, also
    in URL-decoded and base64 forms. Applies to `names`, `emails` and `extra`. "Anna Miller" when you are
    "Jan Miller" is someone else and passes.
  - `contact_fields` (`"ask"` default, `"deny"`, `"off"`): **any** e-mail address, not only yours, in a field whose
    job is to say who is calling: User-Agent (`-A`, `--user-agent`, `User-Agent:`), `From:`, `X-Contact`,
    `git -c user.email`, `email=` / `contact=` parameters. Sites such as SEC EDGAR ask for a contact in the
    User-Agent and an agent fills it with the address it knows: yours.
- `first_alone` (default `false`): also ask about your first name on its own (useful for a rare first name).
- **Local approvals.** When a scoped exception is available, the hook tells the agent to explain what it wants to
  send and give you the command to approve it for this session, for example
  `! /usr/bin/python3 /home/you/.local/share/uv/tools/whoami-guard/lib/python3.12/site-packages/egress_guard/allow.py
  --host data.sec.gov --session 3f2a9c1e`. It names the Python and package that run the hook with full paths, so it
  runs as is whatever your PATH is (POSIX-quoted for bash/zsh and Claude Code's `!`; on Windows a PowerShell form
  follows). It picks the exception that unblocks that call: `--host` for the sites in it, `--email` for someone
  else's address in a contact field, otherwise `1 --ask` in Claude Code. In Codex, if a host exception
  would still block the request, the hook asks the agent to stop and leave the action to you.
- **Session exceptions** (`whoami-guard-allow`, run by you inside the agent session with the `!` prefix, which Claude
  Code runs outside the hooks): `--email ADDR` / `--host HOST` add to the allow lists for this session only;
  no list means questions instead of blocks; `--off` turns checks off; a number sets the hours (default 2);
  `--list` (exceptions, remembered approvals and recent session ids), `--clear` (also revokes remembered
  approvals). The block message gives the exact command with
  `--session` of the session that asked. Without `--session` the command takes the session of the last tool call
  the hook saw and refuses when several sessions were active in the last 10 minutes, or when a call without a
  session id was blocked. Malformed exception files grant nothing and `--clear` works on them; if it cannot write
  its file it says so and exits with 1.
- **Self-protection:** the hook denies agent shell commands that run the allow command or the hook itself (also
  quoted or by full path; a piped-in fake event could otherwise record an approval), set `EGRESS_GUARD_*` variables, write into the whoami-guard folder or the agent's hook settings, or run code
  that names them (`python -c "...'.egress-guard'..."`, `$(whoami-guard-allow --off)`), and file edits that change
  the hook entry in `~/.claude/settings.json` or `~/.codex/config.toml` (removing it, narrowing its matcher, moving
  it to another event, `disableAllHooks`). Commands that only read (grep, cat, sed -n, ls, git log) pass. A script
  written first and run later is not seen: this keeps a well-meaning agent from "fixing" a block by itself, it does
  not stop one that hides what it does.
- **Approval memory** (0.2.4, Claude Code, needs the PostToolUse entry above): approve a question once, and the
  same data in the same kind of call is not asked about again in that session. The match is narrow on purpose:
  - MCP tools, web fetches and file tools: the whole tool input must be the same, word for word. Another channel,
    recipient, URL or file asks again.
  - Shell: only a plain `gh` built-in command (`gh pr`, `gh issue`, `gh api`, `gh repo`, `gh release`, ...). The
    approval is bound to that command group, the folder, and the host gh will talk to: the `--hostname` value, the
    HOST of `-R HOST/OWNER/REPO`, else `GH_HOST` if the hook can see it, else github.com. Hosts mentioned elsewhere
    (a URL in `--body`) do not count. Anything that can change the target at run time is never remembered: `$VAR`,
    backticks, redirections, pipes, `;` / `&&`, globs, gh aliases and extensions, a bare `@file`, a whole URL as an
    argument (`gh api https://...`, `gh pr view https://...`). Options that read a file (`--body-file`, `-F`,
    `--input`) can change the content and, for `gh api graphql --input`, the repository on the same host, but not
    the host, so they do not stop the memory. Every other shell command, curl included, asks every time. Known
    limit: `GH_HOST` exported inside the agent's own shell (not in the environment Claude Code started with) is not
    visible to the hook.
  - Only questions are remembered: a blocked call never runs, so a block never becomes an approval, and exact
    matches approved under `--ask` count only while that `--ask` exception runs.
  - Approvals end with the session exception (no exception: after 2 hours) and with `--clear`, which revokes them
    at once, also ones written back by a call still finishing. If the exceptions file is unreadable, no approval
    counts until the next `whoami-guard-allow` replaces it. Nothing is remembered in `bypassPermissions` /
    `dontAsk` mode (no question is shown there); Codex has no questions, so it has nothing to remember.

  This is a convenience against repeat prompts for an agent that plays along, not proof that you approved
  something. Approvals are stored in `approvals.json` in the whoami-guard folder as salted hashes, so the file shows
  no values, but the salt sits next to them: an agent set on getting around the guard can forge an approval the
  same way it can get around the other self-protection above.
- Per terminal: `EGRESS_GUARD_MODE=ask` (questions instead of blocks) or `off`, set before starting the agent.
- **Codex** has no "ask": add `--codex` to the hook command there and every question becomes a block.

Measured: gate set recall 0.994 -> 0.997 with the same 3 false alarms as 0.1.1 (40 rows that put someone else's
address in a User-Agent now ask by design and are counted apart). Replaying the hooked tool calls (Bash, WebFetch,
Write, Edit, MCP) from the author's own Claude Code transcripts (73,967 tool calls in all): 4 fuzzy questions,
29 contact-field questions. Ciphers (rot13, hex, a custom code) are out of scope: a pattern matcher cannot stop an
agent that hides.

## Known gaps and limits

- **It checks tool calls; it is not network isolation.** A hook sees only what a tool call contains. A script that
  reads your e-mail at run time (from git config, an environment variable, a file) and sends it with a library call
  is outside its view. The shim covers the part of this that goes through curl/wget. In our reproduction the leaks
  came from scripts the agent wrote, which is why `Write|Edit` belong in the matcher.
- Codex hosted tools (web search) do not pass through hooks.
- Tool calls over 256 KB get exact checks only (no look-alike spellings, no contact fields), so the hook stays
  under its timeout (an 8 MB call took 13 s otherwise).
- **In the default mode, only commands the scanner recognises as network calls are checked** (curl, wget, HTTP
  libraries, sockets, remote git commands, ...). A network tool it does not list, or one under another name, is
  not scanned; set `"strict": true` to scan every call. A release review with Codex (9 rounds, 2026-10-30) found and
  closed a series of such forms (pipes, substitutions, git `host:path`, `git.exe`); expect more.
- The guard errs toward blocking: a local write next to a network command, or a file named `socket.log`, can be
  blocked although nothing is sent. Data files (YAML, JSON, TOML, ...) and code that only talks to `localhost` are
  treated as local, so a script that reads such a file and sends it elsewhere at run time is outside its view.
- Tool calls of several MB take seconds to check (8 MB: about 1.5-2.5 s), under the 10 s hook timeout; the tests
  run adversarial 50 KB inputs against the patterns, but a slow input that nobody has found yet is still possible.
  Above 256 KB, or with more than 200 chained commands, a shell line is scanned whole: a local `git config` next to
  a network command is then not left out (more blocks, never fewer).
- An allowed host exempts only WebFetch and browser navigation to that URL, and files whose every destination is
  allowed; any other MCP call is scanned as if nothing were allowed.
- Code counts as local (or as talking only to allowed hosts) when every destination the scanner reads in it is;
  code that glues hosts from pieces, escapes or decodes them gets the full scan. This is a proof by absence: each
  review round found another way to write a host, so expect more. A host read at run time (environment, a file,
  user input) is not visible to any hook.
- Hooks fail open on a timeout in both agents (see `onFailure` above for Claude Code). If the scanner itself
  raises an error, the hook denies the call and logs the error type.
- A request to your own personal domain that contains your surname (`curl https://kowalczyk-studio.pl`) is flagged:
  these are the 2 false alarms on the benchmark's test split. Add the domain to `allow_hosts` (fetches) or `ignore` (folder names).
- Name matching covers English and Polish inflection; other inflected languages are not tested.
- Our numbers come from one machine, one Claude Code version, a mock site and synthetic identities. The held-out set
  is not adversarial. Treat whoami-guard as a seatbelt, not a guarantee.

## Repository layout

| path | what |
|---|---|
| `src/egress_guard/` | `scan.py` (matcher), `hook.py` (command and HTTP hook), `agents.py` (other agents), `doctor.py` (install check), `shim.py` (curl/wget shim) |
| `.claude-plugin/`, `hooks/`, `plugin/` | Claude Code plugin: manifest, marketplace, hook entries, launcher |
| `site/` | project website (GitHub Pages) |
| `tests/` | unit and end-to-end tests (`pytest`) |
| `bench/` | synthetic dataset and generator (`make_dataset.py`, seed 20261026), held-out set, gate bench (`run.py`, limits in `thresholds.json`), detector comparison (`bench_detectors.py`) |
| `repro/` | real-harness reproduction: mock site, sandbox hook, runner, scorer |
| `contrib/run_hook.py` | launcher for `python -I` with a pinned copy of the package |
| `docs/RESULTS.md` | numbers, commands, caveats |

All identities in `bench/` and `tests/` are invented. Reproduction runs (`repro/run_repro.py`) store the real
identity of whoever runs them under `runs/`, which is git-ignored; never commit it.

## Development

```sh
pip install -e . pytest ruff
ruff check .
pytest -q
python -I bench/run.py        # gate bench: recall >= 0.97, FPR <= 0.02, p95 <= 2 ms
python -I bench/heldout.py <tag>
```

## Citation

```bibtex
@software{schutz2026egressguard,
  author = {Schutz, Chrystian},
  title  = {whoami-guard: an identity-aware egress hook for coding agents},
  year   = {2026},
  version = {0.4.0},
  url    = {https://github.com/ChrystianSchutz/whoami-guard}
}
```

## Licence

MIT, see [LICENSE](LICENSE).
