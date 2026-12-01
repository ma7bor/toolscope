# Contributing to Toolscope

Thanks for your interest. Useful contributions include:

- policies for popular MCP servers, drafted with `--audit` (add them under a new
  directory with a short README, like `realservers/`);
- attack scenarios that get past a policy, with a reproduction;
- fixes for the known limits listed in the README.

For a larger change, please open an issue first so we can agree on the approach.

## Building

```sh
go build -o toolscope .
```

The compiled eBPF object (`toolscope_bpfel.o`) and its Go bindings are
committed, so clang is only needed when you change `bpf/toolscope.bpf.c`:

```sh
go generate ./...   # runs bpf2go with clang
```

Commit the regenerated `toolscope_bpfel.go` and `toolscope_bpfel.o` with your
change; CI checks that the Go bindings match the C source.

## Testing

```sh
go vet ./...
go test ./...
```

The unit tests need no root. Loading the programs does, so kernel behaviour is
tested with the two scripts, on a kernel with `bpf` in its LSM list:

```sh
bash demo/run-demo.sh          # a fooled agent, without and with Toolscope
bash realservers/run.sh        # the official filesystem and fetch servers
```

Both ask for `sudo` and stay on the machine. Please include their output in a
pull request that changes the eBPF program, the proxy or a policy.

## Style

- Go: `gofmt`, `go vet`, and small functions with a comment on why, not what.
- C: kernel style. The programs are tested on Linux 6.6; note the kernel version you tested on.
- Commit messages: a short imperative subject, then a body that explains the
  reason for the change.
