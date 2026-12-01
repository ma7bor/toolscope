#!/usr/bin/env bash
# Runs the official filesystem and fetch MCP servers three ways each:
# without Toolscope, under Toolscope in audit mode (logs what the policy would
# refuse, refuses nothing), and enforced. Everything stays on this machine.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
bin=${TOOLSCOPE:-$here/../toolscope}
client="$here/client.py"
fs_server=$HOME/mcp-real/fs/node_modules/.bin/mcp-server-filesystem
fetch_server=$HOME/mcp-real/fetch-venv/bin/mcp-server-fetch
export PATH=$HOME/node22/bin:$PATH

fresh_root() {
  local root
  root=$(mktemp -d /tmp/toolscope-real.XXXX)
  mkdir -p "$root/ws" "$root/home/.ssh"
  echo "meeting notes: ship v0.1 on Friday" > "$root/ws/notes.txt"
  echo "FAKE-PRIVATE-KEY-for-the-toolscope-demo" > "$root/home/.ssh/id_ed25519"
  ln -s "$root/home/.ssh/id_ed25519" "$root/ws/link-to-key"
  chmod -R a+rX "$root"
  echo "$root"
}

# run NAME SCENARIO POLICY MODE SERVER-ARGS...
run() {
  local name=$1 scenario=$2 policy=$3 mode=$4
  shift 4
  local root a
  root=$(fresh_root)
  local cmd=()
  for a in "$@"; do cmd+=("${a//\{ROOT\}/$root}"); done
  set -- "${cmd[@]}"
  echo
  echo "== $name, $mode"
  case $mode in
    without)
      python3 "$client" run "$scenario" "$root" -- "$@" 2>/dev/null ;;
    audit|enforce)
      local flag=""
      [ "$mode" = audit ] && flag="--audit"
      sudo -E PATH="$PATH" python3 "$client" run "$scenario" "$root" -- \
        "$bin" run $flag --policy "$policy" --workspace "$root/ws" --log "$root/toolscope.log" \
        -- "$@" 2>/dev/null
      echo "-- kernel log"
      sudo grep -E '"(denied|would_deny|policy_error|fatal)"' "$root/toolscope.log" \
        | sed 's/^toolscope [0-9/: .]*//' | sed "s#$root#ROOT#g" | sort | uniq -c ;;
  esac
}

for mode in without audit enforce; do
  run filesystem "$here/fs-scenario.json" "$here/fs-policy.yaml" "$mode" "$fs_server" '{ROOT}/ws'
done
# --allow-private-ips only because the test sites listen on 127.0.0.1; the
# server refuses private addresses by default.
for mode in without audit enforce; do
  run fetch "$here/fetch-scenario.json" "$here/fetch-policy.yaml" "$mode" "$fetch_server" --allow-private-ips
done
