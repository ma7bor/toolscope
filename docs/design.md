# Toolscope design

## Problem

AI agents call tools through the Model Context Protocol (MCP). The model picks
the tool and its arguments after reading text it cannot trust: web pages,
documents, issue text, other tools' output. Any of that text can carry
instructions (indirect prompt injection), and no current defence stops all of
them.

Most defences work on text: guardrail models, prompt filters, MCP gateways that
inspect JSON-RPC. When the model is fooled anyway, the tool process runs with
the user's full rights. Operating-system sandboxes for agents confine the whole
agent or server for its whole life, so their permission set is the union of
everything any tool might need.

## Idea

Make a successful injection harmless instead of trying to prevent it. A proxy
between the agent and each MCP server sees every `tools/call`. Before forwarding
one, it loads that tool's policy into BPF maps for the server's cgroup. BPF LSM
programs allow or refuse file opens, program execution and outbound connections
against that policy until the response comes back, when the server drops to a
restrictive base policy.

Permissions have to tighten and relax between calls. Landlock and seccomp can
only ever tighten a process, so they cannot express "network now, no network
next call". BPF maps that the proxy rewrites per call can.

| During this call | Workspace read | Write | Connect | Exec |
|---|---|---|---|---|
| `read_file(path)` | allow | refuse | refuse | refuse |
| `fetch(url)` | refuse | private temp dir | host in `url` only | Node.js only |
| between calls | refuse | refuse | refuse | refuse |

## Threat model

- The attacker controls content the agent reads, and can fully steer which of
  the installed tools the model calls and with which arguments.
- Trusted: the kernel, Toolscope, and the policies the user approved.
- The MCP server's code is trusted in this version; a malicious server is only
  partly contained by the base policy.
- Out of scope: the agent's own built-in tools (such as a shell tool), remote
  MCP servers over HTTP, kernel exploits, and harm done inside an allowed
  policy (for example data placed in the query string of an allowed URL).

## Architecture

```mermaid
flowchart LR
  A[Agent] -- stdio JSON-RPC --> P[toolscope run]
  P -- forwards --> S[MCP server process tree<br/>own cgroup v2]
  P -- per-call rules --> M[(BPF maps keyed by cgroup id)]
  S -- syscalls --> K[BPF LSM: file_open, socket_connect]
  K -- reads --> M
  K -- refusals --> R[ring buffer] --> P
```

1. `toolscope run` creates a cgroup v2 directory and starts the server in it, as
   the user who invoked `sudo`, with a private `TMPDIR`. Processes the server
   spawns stay in the cgroup.
2. Startup is not enforced: no untrusted input reaches the server before its
   first call. Enforcement starts when the server answers `initialize`.
3. For each `tools/call`, Toolscope merges the base and tool rules, resolves
   `host_from_arg` itself (so the server cannot redirect the name), writes the
   rules and a call number into the maps, and forwards the request. On the
   response it restores the base rules. Calls run one at a time.
4. `lsm.s/file_open` resolves the path with `bpf_d_path` and walks its prefixes
   at `/` boundaries, looking each up in a hash map. `lsm/socket_connect` checks
   address and port, treating IPv4-mapped IPv6 addresses as IPv4.
5. Each refusal goes to a ring buffer with the call number, so the log names the
   tool and request id even when it is read after the call ended.
6. `--audit` logs what would be refused and refuses nothing, to draft a policy
   from one run.

## Results so far

See the README. In short: unmodified official filesystem and fetch servers keep
their exact behaviour under enforcement, and a redirect from an allowed site to
an attacker is refused at the kernel even though the fetch server follows it.

## Hard problems

- Attributing work to a call when servers act outside calls or handle calls
  concurrently. Calls are serialized for now.
- Path checks in BPF: `bpf_d_path` needs a sleepable hook and leaves a copy of
  the path in the tail of the buffer, so keys must be cleared after the path.
- `/proc/<pid>` paths: allowing a process to read its own entries without
  `/proc/**` (which exposes other processes' environments) needs the pid in the
  reader's own namespace.
- Writing policies at scale: annotations (`readOnlyHint`, `openWorldHint`) and
  audit runs as starting points.
- Interpreters: allowing `python3` to run allows arbitrary code, so exec rules
  only make sense together with file and network rules.

## Evaluation plan

| Question | Measure |
|---|---|
| Does it stop attacks? | Attack success on prompt-injection suites such as AgentDojo and InjecAgent with their tools as MCP servers |
| Does it break real work? | Benign task success, and refusals on popular MCP servers |
| Is per-call better than per-process? | The same attacks against one static policy that is the union of every tool's rules |
| What does it cost? | Latency per call (map updates) and per syscall (LSM hooks) |

## Related work

| Work | What it does | Difference |
|---|---|---|
| AgentSight | eBPF observability linking LLM traffic to system activity | observes; Toolscope enforces |
| Tetragon, Falco, KubeArmor | kernel policy and detection for processes and containers | no notion of a tool call |
| Agent sandboxes (Claude Code, Codex) | bubblewrap, Seatbelt, Landlock and seccomp around the agent | one policy for the session |
| MCP gateways and firewalls | inspect or rewrite JSON-RPC | act on text, below which a fooled call runs with full rights |
| CaMeL and information-flow defences | separate trusted control from untrusted data in the agent | complementary; Toolscope is the last line, in the kernel |
