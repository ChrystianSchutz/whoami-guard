#!/bin/sh
# Claude Code plugin launcher: runs the hook from this plugin's own copy of the package (pure standard library) with
# the first Python 3.12+ it finds, else through uv, which fetches a Python. No Python and no uv: exit 2, which blocks
# the tool call (a guard that silently does nothing is worse than a loud one).
root="${CLAUDE_PLUGIN_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
ok='import sys; sys.exit(sys.version_info < (3, 12))'
for py in python3 python; do
  if command -v "$py" >/dev/null 2>&1 && "$py" -c "$ok" >/dev/null 2>&1; then
    exec "$py" -I "$root/plugin/run_hook.py" "$@"
  fi
done
# the Windows py launcher: its default may be an older Python while a 3.12+ is installed next to it
if command -v py >/dev/null 2>&1; then
  for v in "" -3.14 -3.13 -3.12; do
    if py $v -c "$ok" >/dev/null 2>&1; then
      exec py $v -I "$root/plugin/run_hook.py" "$@"
    fi
  done
fi
if command -v uv >/dev/null 2>&1; then
  exec uv run --no-project --quiet --python ">=3.12" python -I "$root/plugin/run_hook.py" "$@"
fi
echo "whoami-guard: no Python 3.12+ and no uv found. Install uv (https://docs.astral.sh/uv/) or Python 3.12+, or disable the plugin with /plugin." >&2
exit 2
