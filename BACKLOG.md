# Backlog

Open findings left after the last review round of a feature (see REVIEWS.md). Not blocking a release.

## From the 0.2.5 review (gpt-6.2-sol, rounds 1-3, 2026-12-09)

- P3: `whoami-guard-doctor` counts some Cursor and Copilot denials as questions: the log line is written before the
  agent adapter turns an "ask" into a "deny". Log the final client decision (hook.py `decide` + `agents.from_claude`).
- Live check of the plugin inside Claude Code 2.1.295+: launcher failure and hook timeout really block (tested only
  through the shell launcher, not in the client); cold `uv` start.
- Agent adapters (Gemini CLI, Cursor, Copilot CLI, Droid, Devin) tested against their published formats, not inside
  each agent yet.
- P2 (round 3): classify Git operations with unresolved global options conservatively. Repeated working-directory options can reach the generic allowed-host prompt.
- P2 (round 3): validate the actual Claude plugin launcher command and its fail-closed matcher. A stale launcher reference with an added suffix currently passes.
- P3 (round 3): scope the landing page metadata and feature-card timing claims to the scanner p95. The proof card already distinguishes process startup.
- P2 (round 4): Preserve JSON Unicode escapes in the plugin settings regression fixtures. Checked 2026-12-22: the
  fixtures are written `'\\u0077...'` in the source, so the guard receives the six-character escape, not `w`; no
  change needed. Kept here in case a future fixture uses a single backslash.

## From the 0.4.0 review (gpt-6.2-sol, round 5, 2026-12-22)

- P2: destination hints miss a single-label host in positional `HOST/OWNER/REPO` (`gh repo view intranet/acme/widget`
  reports github.com). The owner is kept (no cut), only the `--host` hint names the wrong host. A dot-less first
  part is ambiguous with `gh api repos/OWNER/REPO`, so it needs a per-subcommand rule.
- P3: Gemini CLI, Droid and Devin can get denial text that names Codex; an explicit `--agent codex` event without
  Codex fields gets the generic owner handoff.
