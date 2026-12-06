package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRecorderDraftsPolicy(t *testing.T) {
	ws, tmp := t.TempDir(), t.TempDir()
	rws, _ := filepath.EvalSymlinks(ws)
	rtmp, _ := filepath.EvalSymlinks(tmp)
	r := newRecorder(map[string]string{"WORKSPACE": ws, "TMPDIR": tmp, "HOME": "/home/u"})

	r.add("", Event{Kind: "open", Need: "r", Target: "/etc/hosts"})
	r.add("read_file", Event{Kind: "open", Need: "r", Target: "/etc/hosts"}) // already in base
	r.add("read_file", Event{Kind: "open", Need: "r", Target: rws + "/a.txt"})
	r.add("read_file", Event{Kind: "open", Need: "r", Target: rws + "/a.txt"})
	r.add("write_file", Event{Kind: "open", Need: "rw", Target: rtmp + "/x123"})
	r.add("write_file", Event{Kind: "open", Need: "w", Target: rws + "x/not-ws"}) // sibling, not the workspace
	r.add("run", Event{Kind: "open", Need: "rx", Target: "/usr/bin/git"})
	r.add("fetch", Event{Kind: "connect", Target: "93.184.216.34:443"})

	p := r.policy("srv")
	want := &Policy{
		Server: "srv",
		Base:   Rules{Read: []string{"/etc/hosts"}},
		Tools: map[string]Rules{
			"read_file":  {Read: []string{"${WORKSPACE}/a.txt"}},
			"write_file": {Read: []string{"${TMPDIR}/**"}, Write: []string{"${TMPDIR}/**", rws + "x/not-ws"}},
			"run":        {Exec: []string{"/usr/bin/git"}},
			"fetch":      {Connect: &Connect{Allow: []string{"93.184.216.34:443"}}},
		},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("draft policy\n got %+v\nwant %+v", p, want)
	}

	// The written file loads back as a policy that compiles.
	file := filepath.Join(t.TempDir(), "p.yaml")
	if err := r.write(file, "srv"); err != nil {
		t.Fatal(err)
	}
	back, err := loadPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"WORKSPACE": ws, "TMPDIR": tmp}
	for name, rules := range back.Tools {
		if _, err := compile(rules, nil, vars); err != nil {
			t.Errorf("tool %s: %v", name, err)
		}
	}
	if os.Getenv("SHOW") != "" {
		b, _ := os.ReadFile(file)
		t.Log("\n" + string(b))
	}
}
