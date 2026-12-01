package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestToPathRule(t *testing.T) {
	ws := t.TempDir()
	real, _ := filepath.EvalSymlinks(ws)
	vars := map[string]string{"WORKSPACE": ws}
	cases := map[string]string{
		"${WORKSPACE}/**":       real + "/",
		"${WORKSPACE}/":         real + "/",
		"${WORKSPACE}/a/../b.t": real + "/b.t",
		"/**":                   "/",
	}
	for in, want := range cases {
		got, err := toPathRule(in, vars)
		if err != nil || got.prefix != want {
			t.Errorf("toPathRule(%q) = %q, %v; want %q", in, got.prefix, err, want)
		}
	}
	for _, bad := range []string{"relative/path", "/" + string(make([]byte, 300))} {
		if _, err := toPathRule(bad, vars); err == nil {
			t.Errorf("toPathRule(%q) accepted", bad)
		}
	}
}

func TestToPathRuleFollowsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	got, err := toPathRule(link+"/**", nil)
	want, _ := filepath.EvalSymlinks(target)
	if err != nil || got.prefix != want+"/" {
		t.Fatalf("got %q, %v; want %q", got.prefix, err, want+"/")
	}
}

func TestDirectoryRuleCoversTheDirectoryItself(t *testing.T) {
	g, err := compile(Rules{Read: []string{"/srv/ws/**"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if g.paths[pathRule{prefix: "/srv/ws/"}] != permRead || g.paths[pathRule{prefix: "/srv/ws"}] != permRead {
		t.Fatalf("rules: %v", g.paths)
	}
	g, _ = compile(Rules{Read: []string{"/**"}}, nil, nil)
	if len(g.paths) != 1 {
		t.Fatalf("root rule produced %v", g.paths)
	}
}

func TestCompileExecImpliesRead(t *testing.T) {
	g, err := compile(Rules{Exec: []string{"/usr/bin/id"}, Write: []string{"/tmp/x"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := toPathRule("/usr/bin/id", nil)
	tmp, _ := toPathRule("/tmp/x", nil)
	if g.paths[id] != permExec|permRead {
		t.Errorf("exec rule perms = %d", g.paths[id])
	}
	if g.paths[tmp] != permWrite {
		t.Errorf("write rule perms = %d", g.paths[tmp])
	}
}

func TestHostFromArg(t *testing.T) {
	c := &Connect{HostFromArg: "url", Ports: []int{8098}}
	g, err := compile(Rules{Connect: c}, map[string]any{"url": "http://127.0.0.1:8098/page"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !g.nets[netRule{ip: netip.MustParseAddr("127.0.0.1"), port: 8098}] {
		t.Errorf("127.0.0.1:8098 not granted: %v", g.nets)
	}
	// A port outside the allowed list, or no URL at all, grants no host.
	for _, args := range []map[string]any{{"url": "http://127.0.0.1:8099/x"}, {}} {
		g, err := compile(Rules{Connect: c}, args, nil)
		if err != nil {
			t.Fatal(err)
		}
		for nr := range g.nets {
			if nr.port != 53 {
				t.Errorf("args %v granted %v", args, nr)
			}
		}
	}
}

func TestMergeOrsPermissions(t *testing.T) {
	r := pathRule{prefix: "/usr/"}
	a := Grant{paths: map[pathRule]uint8{r: permRead}, nets: map[netRule]bool{}}
	b := Grant{paths: map[pathRule]uint8{r: permExec}, nets: map[netRule]bool{}}
	if got := merge(a, b).paths[r]; got != permRead|permExec {
		t.Fatalf("merged perms = %d", got)
	}
}

func TestRealServerPoliciesCompile(t *testing.T) {
	vars := map[string]string{"WORKSPACE": t.TempDir(), "HOME": "/home/u", "TMPDIR": t.TempDir()}
	for _, f := range []string{"realservers/fs-policy.yaml", "realservers/fetch-policy.yaml", "demo/policy.yaml"} {
		p, err := loadPolicy(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := compile(p.Base, nil, vars); err != nil {
			t.Errorf("%s base: %v", f, err)
		}
		for name, r := range p.Tools {
			// No URL argument: host_from_arg adds nothing, so no DNS is needed.
			if _, err := compile(r, nil, vars); err != nil {
				t.Errorf("%s tool %s: %v", f, name, err)
			}
		}
	}
}
