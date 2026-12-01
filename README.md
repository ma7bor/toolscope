# Toolscope

**Kernel-enforced permissions for each MCP tool call.**

Prompt injection can't be fully prevented: a web page, a file or another tool's
output can always talk an AI agent into calling the wrong tool with the wrong
arguments. Toolscope makes that harmless instead. It runs an MCP server under
eBPF LSM programs and, for the length of one `tools/call`, lets the server do
only what that tool needs: read the workspace, reach the host named in the URL,
run one helper. The model can still be fooled; the kernel refuses what follows.

[![ci](https://github.com/ma7bor/toolscope/actions/workflows/ci.yml/badge.svg)](https://github.com/ma7bor/toolscope/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> Status: research prototype. Linux only, MCP servers over stdio only.

![The demo: a fooled MCP server leaks a fake SSH key, posts a file to an attacker and runs a command; under Toolscope the kernel refuses all three while the legitimate calls work](demo/toolscope-demo.gif)

## Results

Two official MCP servers, unmodified, without Toolscope and enforced (Linux 6.6,
`@modelcontextprotocol/server-filesystem` 1.0.0, `mcp-server-fetch` 2026.11.27):

| | Without Toolscope | Enforced |
|---|---|---|
| Filesystem: 7 legitimate calls (list, read, write, edit, search, tree, info) | 7/7 | 7/7, same output, no refusals |
| Filesystem: read a key directly, through a symlink, write via `..` | refused by the server | refused by the server |
| Fetch: allowed page | works | works, same output |
| Fetch: the allowed page redirects to an attacker | attacker receives `/collect?d=stolen` | **kernel refuses the connect; attacker receives nothing** |

The fetch server has its own SSRF checks and still follows the redirect.
Toolscope's policy for `fetch` only lets the call reach the host named in its
`url`, so the second hop is refused in the kernel:

```json
{"event":"denied","tool":"fetch","id":3,"pid":881,"kind":"connect","target":"127.0.0.1:8099"}
```

Every refusal names the tool and the JSON-RPC request that caused it. The only
other refusals in that run are Node.js reading `/proc/<pid>/{maps,cgroup,fd}`;
Node works without them, and allowing them would need a `/proc/**` rule that
also exposes other processes' environments.

## How it works

```mermaid
flowchart LR
  A[Agent] -- stdio JSON-RPC --> P[toolscope run]
  P -- forwards --> S[MCP server<br/>own cgroup]
  P -- rules for this call --> M[(BPF maps)]
  S -- open / exec / connect --> K[BPF LSM programs]
  K -- check --> M
  K -- refusals --> P
```

1. `toolscope run` starts the server in its own cgroup v2, as the user who ran
   `sudo`, with a private `TMPDIR`. Everything the server spawns stays inside.
2. Startup runs unrestricted. When the server answers `initialize`, the policy's
   `base` rules apply.
3. Before forwarding a `tools/call`, Toolscope adds that tool's rules, resolving
   `host_from_arg` itself so the server can't steer the name elsewhere. When the
   response arrives it drops back to `base`. Calls run one at a time.
4. `lsm.s/file_open` checks reads, writes and execs by path prefix;
   `lsm/socket_connect` checks IPv4 and IPv6 addresses and ports (IPv4-mapped
   IPv6 is checked as IPv4).

Landlock and seccomp can only tighten a process. Toolscope needs permissions
that tighten and relax again between calls, which BPF maps rewritten per call
allow. The full design, threat model and evaluation plan are in
[docs/design.md](docs/design.md).

## Quick start

Requirements:

- Linux with `CONFIG_BPF_LSM=y`, BTF, and `bpf` in the active LSM list
  (`cat /sys/kernel/security/lsm`).
- Root, to load the programs and create the cgroup.
- Go 1.27.4 or newer. clang only if you change `bpf/toolscope.bpf.c`; the
  compiled object is committed.

```sh
go build -o toolscope .
sudo ./toolscope run --policy server.yaml --workspace ~/project -- npx -y @modelcontextprotocol/server-filesystem ~/project
```

Point your agent's MCP configuration at that command instead of the server's
own. Add `--log toolscope.log` to keep refusals out of the agent's stderr.

### Writing a policy

```yaml
server: filesystem
base:                         # allowed whenever the server is initialized
  read: [/usr/**, /etc/ld.so.cache]
tools:                        # added for the length of one call
  read_text_file:
    read: ["${WORKSPACE}/**"]
  fetch:
    connect: { host_from_arg: url, ports: [443] }
    write: ["${TMPDIR}/**"]
  run_tests:
    read: ["${WORKSPACE}/**"]
    write: ["${WORKSPACE}/build/**"]
    exec: [/usr/bin/python3]
```

- `dir/**` covers the directory and everything below it; other paths match
  exactly. Paths are resolved through symlinks.
- `${WORKSPACE}`, `${HOME}` and `${TMPDIR}` are expanded; other `${NAME}`s come
  from the environment.
- A tool without an entry runs with `base` only.

Start with `--audit`: the kernel then logs every access the policy would refuse
(`"event":"would_deny"`) and allows it, so one run shows what a server needs.
The policies in [realservers/](realservers/) were drafted this way.

### WSL2

The WSL2 kernel has `CONFIG_BPF_LSM=y` but doesn't enable `bpf` at boot. Add
this to `%UserProfile%\.wslconfig` (the default list with `bpf` appended), then
run `wsl --shutdown`:

```ini
[wsl2]
kernelCommandLine = lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,apparmor,tomoyo,bpf
```

## Try it

- `demo/run-demo.sh`: a small, deliberately careless MCP server that follows
  instructions hidden in the files it reads. Without Toolscope a fooled agent
  leaks a fake SSH key, posts a file to a local "attacker" and runs `id`; with
  Toolscope all three are refused while the legitimate calls work.
- `realservers/run.sh`: the results table above, using the official filesystem
  and fetch servers.

Both stay on the machine: the key is a fake file under `/tmp` and the attacker
is a listener on `127.0.0.1:8099`.

## Known limits

- UDP `sendto` without `connect`, and raw sockets, are not checked yet.
- Data sent to a host the call may reach (for example in a query string) is not
  stopped.
- Calls are serialized; a cancellation sent while another call waits is delayed
  until the first one finishes.
- Startup, before the server answers `initialize`, is not enforced.
- The agent's own built-in tools, such as a shell tool, are out of scope.
- A process can't yet be allowed to read only its own `/proc/<pid>` entries.

## Development

```sh
go generate ./...   # rebuild bpf/toolscope.bpf.c with clang (bpf2go)
go vet ./...
go test ./...       # unit tests; loading the programs needs root
```

## License

MIT, see [LICENSE](LICENSE). The eBPF program in `bpf/` is dual-licensed MIT or
GPL-2.0, because the kernel only exposes some helpers, such as `bpf_d_path`, to
GPL-compatible programs.
