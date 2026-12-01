#!/usr/bin/env bash
# Records demo/run-demo.sh as an asciinema cast and, if agg is installed, a GIF
# for the README.
#
# Needs asciinema (https://asciinema.org), for example:
#   pipx install asciinema        or   uv tool install asciinema
# and, for the GIF, agg (https://github.com/asciinema/agg/releases).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export PATH="$HOME/.local/bin:$PATH"  # where uv, pipx and a downloaded agg put them
out=${1:-$here/toolscope-demo}
export DEMO_PAUSE=${DEMO_PAUSE:-1.5}  # seconds between steps, so viewers can read

command -v asciinema >/dev/null || { echo "asciinema is not installed (see the top of this script)" >&2; exit 1; }

# The recording runs in its own terminal, where sudo asks for the password
# again. Ask there, clear the screen, then cut everything up to the clear out
# of the cast so the prompt is not in the recording.
asciinema rec --overwrite --cols 140 --rows 30 \
  --title "Toolscope: the kernel refuses what a fooled MCP tool tries" \
  -c "sudo -v && clear && bash $here/run-demo.sh && sleep 4" "$out.cast"
python3 "$here/trim-cast.py" "$out.cast"
echo "recorded $out.cast"

if command -v agg >/dev/null; then
  agg --font-size 14 "$out.cast" "$out.gif"
  echo "wrote $out.gif"
else
  echo "install agg to turn the cast into a GIF for the README" >&2
fi
