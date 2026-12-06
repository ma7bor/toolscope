package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// recorder collects every access the server makes, by tool, and writes them
// as a draft policy: base for accesses between calls, one entry per tool.
type recorder struct {
	mu    sync.Mutex
	vars  map[string]string
	base  set
	tools map[string]set
}

// set is one tool's accesses: kind ("read", "write", "exec", "connect") -> targets.
type set map[string]map[string]bool

func newRecorder(vars map[string]string) *recorder {
	return &recorder{vars: vars, base: set{}, tools: map[string]set{}}
}

func (r *recorder) add(tool string, ev Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.base
	if tool != "" {
		if r.tools[tool] == nil {
			r.tools[tool] = set{}
		}
		s = r.tools[tool]
	}
	if ev.Kind == "connect" {
		s.put("connect", ev.Target)
		return
	}
	p := r.generalize(ev.Target)
	switch {
	case strings.Contains(ev.Need, "x"):
		s.put("exec", p) // exec rules also grant read
	default:
		if strings.Contains(ev.Need, "r") {
			s.put("read", p)
		}
		if strings.Contains(ev.Need, "w") {
			s.put("write", p)
		}
	}
}

func (s set) put(kind, target string) {
	if s[kind] == nil {
		s[kind] = map[string]bool{}
	}
	s[kind][target] = true
}

// generalize rewrites a path under the private temp directory, the workspace
// or the home directory with its variable, so the policy works on the next run.
func (r *recorder) generalize(path string) string {
	for _, name := range []string{"TMPDIR", "WORKSPACE", "HOME"} {
		v := r.vars[name]
		if v == "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(v); err == nil {
			v = real // the kernel reports resolved paths
		}
		rest, ok := strings.CutPrefix(path, v)
		if !ok || (rest != "" && rest[0] != '/') {
			continue
		}
		if name == "TMPDIR" {
			return "${TMPDIR}/**" // file names there change every run
		}
		return "${" + name + "}" + rest
	}
	return path
}

// policy builds the draft. A tool lists only what base does not already allow.
func (r *recorder) policy(server string) *Policy {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := &Policy{Server: server, Base: r.base.rules(nil), Tools: map[string]Rules{}}
	for tool, s := range r.tools {
		p.Tools[tool] = s.rules(r.base)
	}
	return p
}

func (s set) rules(skip set) Rules {
	list := func(kind string) []string {
		var out []string
		for t := range s[kind] {
			if !skip[kind][t] {
				out = append(out, t)
			}
		}
		sort.Strings(out)
		return out
	}
	r := Rules{Read: list("read"), Write: list("write"), Exec: list("exec")}
	if c := list("connect"); len(c) > 0 {
		r.Connect = &Connect{Allow: c}
	}
	return r
}

func (r *recorder) write(file, server string) error {
	out, err := yaml.Marshal(r.policy(server))
	if err != nil {
		return err
	}
	head := "# Recorded by toolscope record. Review it before use: it allows everything\n" +
		"# the server did in this session, including anything a fooled tool did.\n" +
		"# Connect entries are the IP addresses seen; host_from_arg is often better.\n"
	if err := os.WriteFile(file, append([]byte(head), out...), 0o644); err != nil {
		return err
	}
	if uid, gid, ok := sudoIDs(); ok {
		return os.Chown(file, uid, gid)
	}
	return nil
}
