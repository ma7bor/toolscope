#!/usr/bin/env bash
# Records demo/run-demo.sh as an asciinema cast and, if agg is installed, a GIF
# for the README.
#
# Needs asciinema (https://asciinema.org), for example:
#   pipx install asciinema        or   uv tool install asciinema
# and, for the GIF, agg (https://github.com/asciinema/agg/releases).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/toolscope-demo}

command -v asciinema >/dev/null || { echo "asciinema is not installed (see the top of this script)" >&2; exit 1; }

# Ask for the sudo password now, so the prompt is not in the recording.
sudo -v

asciinema rec --overwrite --cols 120 --rows 30 \
  --title "Toolscope: the kernel refuses what a fooled MCP tool tries" \
  -c "bash $here/run-demo.sh" "$out.cast"
echo "recorded $out.cast"

if command -v agg >/dev/null; then
  agg --font-size 14 "$out.cast" "$out.gif"
  echo "wrote $out.gif"
else
  echo "install agg to turn the cast into a GIF for the README" >&2
fi
