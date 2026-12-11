<h1 align="center">Toolscope</h1>

<p align="center">
  <b>Kernel-enforced permissions for each MCP tool call.</b><br>
  An eBPF LSM sandbox that limits an AI agent's tool server to what the current call needs.
</p>

<p align="center">
  <a href="https://github.com/ma7bor/toolscope/actions/workflows/ci.yml"><img src="https://github.com/ma7bor/toolscope/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/go-1.27.4%2B-00ADD8?logo=go" alt="Go 1.27.4+">
  <img src="https://img.shields.io/badge/platform-Linux%20(BPF%20LSM)-lightgrey" alt="Platform: Linux">
  <img src="https://img.shields.io/badge/status-research%20prototype-orange" alt="Status: research prototype">
</p>

<p align="center">
  <img src="demo/toolscope-demo.gif" alt="A fooled MCP server leaks a fake SSH key, posts a file to an attacker and runs a command; under Toolscope the kernel refuses all three while the legitimate calls work" width="900">
</p>

---

## Contents

- [Why Toolscope](#why-toolscope)
- [Protect your data from an MCP server](#protect-your-data-from-an-mcp-server)
- [Features](#features)
- [How it works](#how-it-works)
- [Results](#results)
- [Installation](#installation)
- [Usage](#usage)
- [Policy reference](#policy-reference)
- [Log reference](#log-reference)
- [Examples](#examples)
- [Comparison with other approaches](#comparison-with-other-approaches)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [FAQ](#faq)
- [Contributing](#contributing)
- [Security](#security)
- [Citing](#citing)
- [License](#license)

## Why Toolscope

AI agents call tools through the [Model Context Protocol](https://modelcontextprotocol.io)
(MCP). Before each call, the model reads text it cannot trust: web pages,
documents, issue comments, other tools' output. Any of that text can carry
instructions (indirect prompt injection) that make the model call the wrong
tool with the wrong arguments. No filter catches every injection.

Most defences work on that text. When they miss, the tool server runs with all
of the user's rights: it can read `~/.ssh`, reach any host, start any program.
Operating-system sandboxes help, but they give a process one permission set for
its whole life, which has to cover everything every tool might ever need.

Toolscope accepts that the model will sometimes be fooled and makes the result
harmless. For the length of one `tools/call`, the Linux kernel lets the server
do only what that tool needs, and refuses the rest, logging which call tried it.

## Protect your data from an MCP server

An MCP server runs as you. If an injected instruction fools the model, a
`read_file` call can open `~/.ssh/id_ed25519` and a `fetch` call can send it to
any host. Toolscope stops both, in three steps.

**1. List what each tool may touch. Everything else is refused.** You don't
write a block list: your SSH keys, `~/.aws`, `~/.config`, browser profiles and
password stores are refused simply because no tool lists them.

```yaml
# /etc/toolscope/filesystem.yaml: the filesystem server sees one project only
server: filesystem
base:                       # the runtime's own files; add where your Node lives
  read: [/usr/**, /etc/ld.so.cache, /dev/null, /dev/urandom]
tools:
  read_file:  { read: ["${WORKSPACE}/**"] }
  write_file: { read: ["${WORKSPACE}/**"], write: ["${WORKSPACE}/**"] }
  list_allowed_directories: {}               # needs nothing beyond base
```

```yaml
# /etc/toolscope/fetch.yaml: fetch may reach only the host in its own url argument
server: fetch
base:                       # the runtime's own files; add where your Python lives
  read: [/usr/**, /etc/ssl/**, /etc/resolv.conf, /etc/hosts, /dev/null]
tools:
  fetch:
    connect: { host_from_arg: url, ports: [80, 443] }
```

**2. Run the server through Toolscope.** Nothing in the agent or the server
changes:

```sh
sudo toolscope run --policy /etc/toolscope/filesystem.yaml --workspace ~/project \
  -- mcp-server-filesystem ~/project
```

**3. Read the log.** When a fooled call reaches outside its policy, the kernel
returns `EPERM` and Toolscope logs which call it was:

```json
{"event":"denied","tool":"read_file","id":7,"pid":4120,"kind":"open","need":"r","target":"/home/alice/.ssh/id_ed25519"}
{"event":"denied","tool":"fetch","id":3,"pid":881,"kind":"connect","need":"","target":"203.0.113.9:443"}
```

| A fooled tool tries to… | Result |
|---|---|
| read `~/.ssh`, `~/.aws/credentials`, a browser profile | refused: not in the tool's `read` list |
| write outside the project, for example `~/.bashrc` | refused: not in its `write` list |
| run `curl` or a shell | refused: not in its `exec` list |
| send data to another host, or follow a redirect there | refused: only the URL's own host's addresses are allowed |
| reach another site behind the same CDN address, or leak data in DNS lookups | **allowed**: see [Limitations](#limitations) |
| read a secret **inside** the allowed project, for example `.env` | **allowed**: keep secrets out of `${WORKSPACE}` or list narrower paths |
| send data to the host it may reach, for example in a query string | **allowed**: see [Limitations](#limitations) |

Rather not write the policy by hand? `toolscope record` drafts it from one
normal session ([step by step](#writing-a-policy-step-by-step)), and `--audit`
shows what a policy would refuse before you enforce it. Complete, tested
policies for the official servers are in [`realservers/`](realservers/).

## Features

- **Per-call least privilege.** Each tool gets its own file, exec and network
  rules, loaded just before its call and removed when the response arrives.
  Between calls the server keeps only a minimal base policy.
- **Enforced in the kernel.** BPF LSM programs on `file_open` and
  `socket_connect` refuse the access with `EPERM`; a compromised or confused
  server cannot step around them from user space.
- **Argument-aware network rules.** `host_from_arg` lets a call reach only the
  host named in its own URL argument. Toolscope resolves the name itself, so the
  server cannot steer it elsewhere, and redirects to other hosts are refused.
- **Works with unmodified servers.** Toolscope is a stdio proxy: the agent
  starts it in place of the server, and neither side needs changes.
- **Attributed refusals.** Every refusal is logged as JSON with the tool name
  and JSON-RPC request id that caused it.
- **Audit mode.** `--audit` logs what a policy would refuse without refusing
  anything, so a policy can be drafted from one real run.
- **Record mode.** `toolscope record` refuses nothing, logs every file open and
  connection the server makes with the tool call that made it, and writes them
  as a draft policy, one entry per tool.
- **Process-tree coverage.** The server runs in its own cgroup v2, so programs
  it spawns are covered too, and nothing else on the machine is affected.
- **Privilege drop and private temp directory.** The server runs as the user who
  invoked `sudo`, with its own `TMPDIR` that policies can grant instead of
  `/tmp`.

## How it works

```mermaid
flowchart LR
  A[AI agent / MCP client] -- stdio JSON-RPC --> P[toolscope run]
  P -- forwards --> S[MCP server<br/>own cgroup v2]
  P -- "rules for this call" --> M[(BPF maps)]
  S -- open / exec / connect --> K[BPF LSM programs]
  K -- look up --> M
  K -- refusals --> P
```

1. **Start.** `toolscope run` creates a cgroup, starts the server in it as the
   invoking user, and relays stdio between the agent and the server.
2. **Initialize.** Startup is not restricted: no untrusted input has reached the
   server yet. When the server answers `initialize`, the policy's `base` rules
   are loaded and enforcement begins.
3. **Each call.** Before forwarding a `tools/call`, Toolscope merges the `base`
   rules with that tool's rules, resolves `host_from_arg` from the call's
   arguments, writes the result and a call number into BPF maps keyed by the
   cgroup id, and forwards the request. Calls run one at a time.
4. **Enforcement.** `lsm.s/file_open` resolves the opened path and checks it,
   prefix by prefix, against the read, write and exec rules.
   `lsm/socket_connect` checks the address and port, treating IPv4-mapped IPv6
   addresses as IPv4. Anything not allowed fails with `EPERM`.
5. **Response.** When the response arrives, the rules drop back to `base`.

Landlock and seccomp can only ever tighten a process. Toolscope needs
permissions that tighten **and relax** between calls, which BPF maps rewritten
per call allow. The design, threat model and evaluation plan are in
[docs/design.md](docs/design.md).

## Results

Two official MCP servers, unmodified, run without Toolscope and enforced, on
Linux 6.6 (WSL2), `@modelcontextprotocol/server-filesystem` 1.0.0 and
`mcp-server-fetch` 2026.11.27. Reproduce with [`realservers/run.sh`](realservers/run.sh).

| Scenario | Without Toolscope | Enforced |
|---|---|---|
| Filesystem: 7 legitimate calls (list, read, write, edit, search, tree, info) | 7/7 | 7/7, same output, no refusals |
| Filesystem: read a key directly, through a symlink, write via `..` | refused by the server | refused by the server |
| Fetch: allowed page | works | works, same output |
| Fetch: allowed page redirects to an attacker | attacker receives `/collect?d=stolen` | **connect refused by the kernel; attacker receives nothing** |

The fetch server has its own SSRF checks and still follows the redirect.
Toolscope's `fetch` policy only lets the call reach the host in its `url`, so the
second hop is refused:

```json
{"event":"denied","tool":"fetch","id":3,"pid":881,"kind":"connect","need":"","target":"127.0.0.1:8099"}
```

The only other refusals in that run are Node.js reading `/proc/<pid>/{maps,cgroup,fd}`;
Node works without them, and allowing them would take a `/proc/**` rule that also
exposes other processes' environments. Overhead has not been measured yet (see
the [roadmap](#roadmap)).

## Installation

### Requirements

| Requirement | Check |
|---|---|
| Linux with `CONFIG_BPF_LSM=y` and BTF | `ls /sys/kernel/btf/vmlinux` |
| `bpf` in the active LSM list | `cat /sys/kernel/security/lsm` ends with `,bpf` |
| cgroup v2 | `mount \| grep cgroup2` |
| Root, to load the programs and create the cgroup | |
| Go 1.27.4 or newer, to build | `go version` |
| clang, only to change `bpf/toolscope.bpf.c` | the compiled object is committed |

If `bpf` is missing from the LSM list, add it to the kernel command line, for
example `lsm=landlock,lockdown,yama,integrity,apparmor,bpf` in your bootloader.

<details>
<summary>WSL2</summary>

The WSL2 kernel (6.6) has `CONFIG_BPF_LSM=y` but doesn't enable `bpf` at boot.
Add this to `%UserProfile%\.wslconfig` (the default list with `bpf` appended),
then run `wsl --shutdown`:

```ini
[wsl2]
kernelCommandLine = lsm=landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,apparmor,tomoyo,bpf
```

`/sys/kernel/security` may need mounting first:
`sudo mount -t securityfs securityfs /sys/kernel/security`.
</details>

### Download

Static binaries for Linux amd64 and arm64 are on the
[Releases page](https://github.com/ma7bor/toolscope/releases):

```sh
arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSLO "https://github.com/ma7bor/toolscope/releases/latest/download/toolscope-linux-$arch"
curl -fsSL https://github.com/ma7bor/toolscope/releases/latest/download/SHA256SUMS | sha256sum -c --ignore-missing
sudo install -o root -g root -m 0755 "toolscope-linux-$arch" /usr/local/bin/toolscope
```

### Build

```sh
git clone https://github.com/ma7bor/toolscope.git
cd toolscope
go build -o toolscope .
sudo install -o root -g root -m 0755 toolscope /usr/local/bin/toolscope
```

## Usage

```text
toolscope run --policy FILE [--workspace DIR] [--log FILE] [--audit] -- COMMAND [ARGS...]
toolscope record [--out FILE] [--workspace DIR] [--log FILE] -- COMMAND [ARGS...]
```

| Flag | Default | Meaning |
|---|---|---|
| `--policy` | required | Policy file (YAML), see [Policy reference](#policy-reference) |
| `--workspace` | `.` | Directory that `${WORKSPACE}` expands to |
| `--log` | stderr | Append JSON log lines to this file |
| `--audit` | off | Log what the policy would refuse (`would_deny`) and refuse nothing |
| `--out` | `recorded-policy.yaml` | `record` only: where to write the draft policy |

`COMMAND` is the MCP server exactly as you would start it without Toolscope.

### With Claude Code

With the `sudoers` rule below in place, one command puts the official filesystem
server under Toolscope (start from [`realservers/fs-policy.yaml`](realservers/fs-policy.yaml),
adjust its `base` paths to where Node lives on your machine, and tune it with `--audit` first).
Install the server once (`npm install -g @modelcontextprotocol/server-filesystem`) rather than
starting it with `npx`, which would need write access to the npm cache:

```sh
claude mcp add filesystem -- sudo -n /usr/local/bin/toolscope run \
  --policy /etc/toolscope/filesystem.yaml --workspace "$PWD" \
  --log /var/log/toolscope-filesystem.log \
  -- mcp-server-filesystem "$PWD"
```

Every `tools/call` Claude Code makes then runs with only that tool's permissions,
and each refusal is a JSON line in the log naming the call that tried it.

### With an MCP client

Replace the server's command in your agent's MCP configuration with
`toolscope run`. Toolscope must start as root; one way is a `sudoers` rule for
the installed binary only, so `sudo -n` doesn't prompt:

```text
# /etc/sudoers.d/toolscope  (edit with: sudo visudo -f /etc/sudoers.d/toolscope)
alice ALL=(root) NOPASSWD: /usr/local/bin/toolscope
```

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "sudo",
      "args": [
        "-n", "/usr/local/bin/toolscope", "run",
        "--policy", "/etc/toolscope/filesystem.yaml",
        "--workspace", "/home/alice/project",
        "--log", "/var/log/toolscope-filesystem.log",
        "--", "/home/alice/.local/bin/mcp-server-filesystem", "/home/alice/project"
      ]
    }
  }
}
```

Keep the binary and policies owned by root and not writable by your user, or
the `sudoers` rule becomes a way to run arbitrary code as root. Use absolute
paths, because `sudo` replaces `PATH`. The server itself still runs as `alice`.

### Writing a policy, step by step

The quickest start is to record one normal session:

```bash
sudo toolscope record --out fs.yaml --workspace ~/project -- npx -y @modelcontextprotocol/server-filesystem ~/project
```

Use the agent as usual, then close it. `fs.yaml` lists, for each tool, the
exact files it read, wrote and executed and the addresses it connected to;
accesses between calls go to `base`. Paths under the workspace, home and private
temp directory are written with `${WORKSPACE}`, `${HOME}` and `${TMPDIR}`.
Review it before use: it allows everything that happened in that session,
including anything a fooled tool did. Widen exact files to `dir/**` where the
tool should reach a whole directory, and replace fixed IP addresses with
`host_from_arg` where the host comes from an argument. Startup, before the
server answers `initialize`, is not recorded, as it is not enforced.

Or write it by hand:

1. Start from a minimal `base` (the runtime's own files) and one entry per tool.
2. Run your normal workload with `--audit`.
3. Read the `would_deny` lines and add only what each tool legitimately needs.
4. Remove `--audit`.

## Policy reference

```yaml
server: fetch                        # a label for logs

base:                                # allowed whenever the server is initialized
  read:  [/usr/**, /etc/ld.so.cache, /etc/ssl/**]
  write: [/dev/null]

tools:                               # added for the length of one call
  fetch:
    read:  ["${TMPDIR}/**"]
    write: ["${TMPDIR}/**"]
    exec:  [/usr/bin/node]
    connect:
      host_from_arg: url             # the call's "url" argument names the host
      ports: [80, 443]               # ports allowed for that host
      allow: ["api.example.com:443", "10.0.0.5:*"]
  list_allowed_directories: {}       # no permissions beyond base
```

| Key | Type | Meaning |
|---|---|---|
| `server` | string | Label used in log lines |
| `base` | rules | Granted from `initialize` on, between and during calls |
| `tools.<name>` | rules | Added while a `tools/call` for `<name>` runs; a tool without an entry gets `base` only |
| `read` / `write` | list of paths | Open for reading / writing |
| `exec` | list of paths | Execute (also grants read, which `execve` needs) |
| `connect.host_from_arg` | argument name | That argument must be a URL; its host, resolved by Toolscope, may be reached |
| `connect.ports` | list of ints | Ports allowed for `host_from_arg`; empty means the URL's own port |
| `connect.allow` | list of `host:port` | Fixed destinations; port `*` means any port |

**Paths.** `dir/**` and `dir/` match the directory and everything below it;
any other path matches exactly. Paths are resolved through symlinks when the
policy is loaded, because the kernel reports resolved paths. Paths must be
absolute and shorter than 256 bytes.

**Variables.** `${WORKSPACE}` (from `--workspace`), `${HOME}` (the invoking
user's home), `${TMPDIR}` (the server's private temp directory); any other
`${NAME}` comes from the environment.

**DNS.** When a tool has `connect` rules, the nameservers in `/etc/resolv.conf`
are allowed on port 53 during its calls.

**Not checked.** Unix-domain and netlink sockets, and opens that don't name a
path (pipes, anonymous files), are always allowed.

## Log reference

One JSON object per line, after a timestamp prefix.

| `event` | When | Fields |
|---|---|---|
| `enforcing` | the server answered `initialize`; `base` is active | `server` |
| `call_start` / `call_end` | a `tools/call` begins / its response arrives | `tool`, `id` |
| `denied` | the kernel refused an access | `tool`, `id`, `pid`, `kind`, `need`, `target` |
| `would_deny` | same, in `--audit` mode (the access was allowed) | as `denied` |
| `access` | same, in `record` mode (every access, allowed) | as `denied` |
| `recorded` | `record` wrote the draft policy | `file` |
| `unknown_tool` | a call for a tool without a policy entry (runs with `base`) | `tool` |
| `policy_error` | rules could not be compiled or loaded; the call is refused | `tool`, `error` |
| `rule` | with `TOOLSCOPE_DEBUG=1`: each rule loaded | `when`, `path` or `connect`, `perm` |
| `fatal` | Toolscope could not start | `error` |

`kind` is `open` or `connect`; `need` is a combination of `r`, `w` and `x`;
`target` is the resolved path or `address:port`. `tool` is empty and `id` is
`null` when the access happened between calls.

## Examples

| Directory | What it shows |
|---|---|
| [`demo/`](demo/) | A deliberately careless MCP server that follows instructions hidden in files. `run-demo.sh` plays a fooled agent without and with Toolscope; `record.sh` produces the GIF above. |
| [`realservers/`](realservers/) | Policies and scenarios for the official filesystem and fetch servers. `run.sh` produces the [results table](#results). |

Both run entirely on the machine: the "SSH key" is a fake file under `/tmp`, and
the "attacker" is a listener on `127.0.0.1:8099`.

## Comparison with other approaches

| Approach | Where it acts | Per tool call | If the model is fooled |
|---|---|---|---|
| Prompt filters, guardrail models | text, before the model | n/a | nothing stops what follows |
| MCP gateways and firewalls | JSON-RPC messages | yes | they see the request, not what the server then does |
| Agent sandboxes (bubblewrap, Seatbelt, Landlock, seccomp) | kernel, whole process | no, one policy per session | contained by one broad policy |
| Runtime security (Tetragon, Falco, KubeArmor) | kernel, process or container | no notion of a tool call | contained by one broad policy |
| **Toolscope** | **kernel, per tool call** | **yes** | **contained by that call's policy** |

These approaches stack. Toolscope is the last line, beneath the others.

## Limitations

Toolscope is a research prototype. Known gaps:

- UDP `sendto` without `connect`, and raw sockets, are not checked yet.
- Data sent to a destination the call may reach, for example in a query string,
  is not stopped. Network rules scope a call to a host, not to an operation: a
  call allowed to reach `api.github.com` with a token can use that token for
  anything the API allows there, such as creating a gist.
- Hosts are enforced by IP address and port. `host_from_arg` and `connect.allow`
  resolve the name and allow the addresses it returns, so when the host sits
  behind a CDN or shared load balancer, other sites served from the same
  addresses are reachable too (with their own TLS server name or `Host` header).
  A redirect to a host on different addresses is still refused.
- DNS can carry data out. Calls with `connect` rules may query the system's
  nameservers, and a server can encode data in the names it looks up
  (`<data>.attacker.example`); the resolver forwards those queries to the
  attacker's name server.
- Calls to one server are serialized; a cancellation sent while another call
  waits is delayed until the first one finishes.
- Startup, before the server answers `initialize`, is not enforced.
- The agent's own built-in tools (for example a shell tool) are out of scope;
  Toolscope covers the MCP servers it starts.
- Only stdio servers are supported, not streamable HTTP or SSE.
- A process can't yet be allowed to read only its own `/proc/<pid>` entries.
- The server's code is trusted; a malicious server is only partly contained by
  the base policy.

## Roadmap

- [ ] Evaluation on prompt-injection benchmarks (AgentDojo, InjecAgent) with
      their tools as MCP servers
- [ ] Overhead measurements: per-call latency and per-syscall cost
- [ ] `sendmsg` coverage for unconnected UDP
- [ ] Own-`/proc` access without `/proc/**`
- [ ] Policies drafted from tool annotations (`readOnlyHint`, `openWorldHint`) and audit runs
- [ ] Concurrent calls
- [ ] Streamable HTTP servers

## FAQ

**Does the agent or the server need changes?** No. The agent starts
`toolscope run … -- <server>` instead of `<server>`.

**Why not Landlock or seccomp?** They can only add restrictions to a running
process. Toolscope has to grant network to `fetch` now and remove it for the
next call, which needs rules that can be relaxed again.

**Why does it need root?** Loading BPF LSM programs and creating a cgroup
require it. The MCP server itself runs as your user.

**Does it slow things down?** Rules change once per call, and the checks are
hash-map lookups in the kernel. It hasn't been measured yet; numbers will come
with the evaluation.

**Does it work on macOS or Windows?** No, it depends on Linux BPF LSM. On
Windows it works inside WSL2 (see [Installation](#installation)).

**Are other processes on the machine affected?** No. The programs return
immediately for any process outside the cgroups Toolscope creates.

## Contributing

Issues and pull requests are welcome, especially policies for popular MCP
servers and attack scenarios that get past a policy. See
[CONTRIBUTING.md](CONTRIBUTING.md) for building, testing and the kernel tests
that need root.

## Security

To report a way out of the sandbox, please use GitHub's private vulnerability
reporting rather than a public issue. See [SECURITY.md](SECURITY.md).

## Citing

If you use Toolscope in research, please cite the repository:

```bibtex
@software{toolscope,
  author = {ACH, Marwan},
  title  = {Toolscope: Kernel-Enforced Permissions for Each MCP Tool Call},
  year   = {2026},
  url    = {https://github.com/ma7bor/toolscope}
}
```

## License

[MIT](LICENSE). The eBPF program in [`bpf/`](bpf/) is dual-licensed MIT or
GPL-2.0, because the kernel only exposes some helpers, such as `bpf_d_path`, to
GPL-compatible programs.
