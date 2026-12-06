// Command toolscope runs an MCP stdio server under per-tool-call kernel policy.
//
//	sudo toolscope run --policy server.yaml --workspace DIR -- COMMAND [ARGS...]
//
//	sudo toolscope record --out server.yaml --workspace DIR -- COMMAND [ARGS...]
//
// The agent starts toolscope in place of the server. Between calls the server
// keeps only the policy's base permissions; during a tools/call it also gets
// that tool's permissions, and the kernel refuses everything else. record
// refuses nothing and writes every access, by tool, as a draft policy.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "run" && os.Args[1] != "record") {
		fmt.Fprintln(os.Stderr, "usage: toolscope run --policy FILE [--workspace DIR] [--log FILE] [--audit] -- COMMAND [ARGS...]\n"+
			"       toolscope record [--out FILE] [--workspace DIR] [--log FILE] -- COMMAND [ARGS...]")
		os.Exit(2)
	}
	record := os.Args[1] == "record"
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	policyFile := fs.String("policy", "", "policy YAML file")
	workspace := fs.String("workspace", ".", "directory that ${WORKSPACE} expands to")
	logFile := fs.String("log", "", "append JSON log lines here instead of stderr")
	audit := fs.Bool("audit", false, "log what the policy would refuse, but refuse nothing")
	out := fs.String("out", "recorded-policy.yaml", "record: write the draft policy here")
	_ = fs.Parse(os.Args[2:])
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 || (!record && *policyFile == "") {
		fmt.Fprintln(os.Stderr, "toolscope: a server command is required, and run needs --policy")
		os.Exit(2)
	}
	pol := &Policy{Server: filepath.Base(cmdArgs[0])}
	if record {
		// Allow nothing in audit mode: every access is logged and none refused.
		*audit = true
	} else {
		var err error
		if pol, err = loadPolicy(*policyFile); err != nil {
			fmt.Fprintln(os.Stderr, "toolscope:", err)
			os.Exit(1)
		}
		*out = ""
	}
	os.Exit(run(pol, *workspace, *logFile, *audit, *out, cmdArgs))
}

// run starts the server under pol. A non-empty recordOut records every access
// and writes them there as a draft policy when the server exits.
func run(pol *Policy, workspace, logFile string, audit bool, recordOut string, cmdArgs []string) int {
	logOut := os.Stderr
	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "toolscope:", err)
			return 1
		}
		defer f.Close()
		logOut = f
	}
	lg := log.New(logOut, "toolscope ", log.LstdFlags|log.Lmicroseconds)
	fail := func(err error) int {
		lg.Printf(`{"event":"fatal","error":%q}`, err.Error())
		return 1
	}

	if os.Geteuid() != 0 {
		return fail(fmt.Errorf("needs root to load BPF programs and create a cgroup"))
	}
	ws, err := filepath.Abs(workspace)
	if err != nil {
		return fail(err)
	}
	// A private temp directory, so a policy can allow ${TMPDIR}/** instead of
	// all of /tmp, where other programs keep their files.
	tmp, err := os.MkdirTemp("", "toolscope-tmp-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(tmp)
	if uid, gid, ok := sudoIDs(); ok {
		if err := os.Chown(tmp, uid, gid); err != nil {
			return fail(err)
		}
	}
	vars := map[string]string{"WORKSPACE": ws, "HOME": userHome(), "TMPDIR": tmp}
	var rec *recorder
	if recordOut != "" {
		rec = newRecorder(vars)
	}

	cg, cgid, err := makeCgroup()
	if err != nil {
		return fail(err)
	}
	defer os.Remove(cg)

	enf, err := newEnforcer(cgid, audit)
	if err != nil {
		return fail(err)
	}
	defer enf.Close()

	proxy, err := newProxy(pol, vars, enf, lg)
	if err != nil {
		return fail(err)
	}

	events := make(chan Event, 1024)
	if err := enf.Events(events); err != nil {
		return fail(err)
	}
	go func() {
		for ev := range events {
			tool, id := proxy.Label(ev.Call)
			if id == "" {
				id = "null"
			}
			event := "denied"
			switch {
			case rec != nil:
				rec.add(tool, ev)
				event = "access"
			case audit:
				event = "would_deny"
			}
			lg.Printf(`{"event":%q,"tool":%q,"id":%s,"pid":%d,"kind":%q,"need":%q,"target":%q}`,
				event, tool, id, ev.Pid, ev.Kind, ev.Need, ev.Target)
		}
	}()

	cgFD, err := os.Open(cg)
	if err != nil {
		return fail(err)
	}
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgFD.Fd())}
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	dropToSudoUser(cmd)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return fail(err)
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	cgFD.Close()

	agentOut := &lockedWriter{w: os.Stdout}
	go func() {
		_ = proxy.FromAgent(os.Stdin, serverIn, agentOut)
		serverIn.Close() // agent closed stdin: let the server exit
	}()
	go func() { _ = proxy.FromServer(serverOut, agentOut) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}()

	err = cmd.Wait()
	time.Sleep(50 * time.Millisecond) // let the last denial events drain
	if rec != nil {
		if werr := rec.write(recordOut, pol.Server); werr != nil {
			lg.Printf(`{"event":"fatal","error":%q}`, werr.Error())
		} else {
			lg.Printf(`{"event":"recorded","file":%q}`, recordOut)
		}
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode()
	}
	return 0
}

// makeCgroup creates a cgroup v2 directory for the server. Its inode number
// is the id bpf_get_current_cgroup_id() returns for processes inside it.
func makeCgroup() (string, uint64, error) {
	parent := "/sys/fs/cgroup/toolscope"
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", 0, fmt.Errorf("create %s: %w", parent, err)
	}
	dir := filepath.Join(parent, strconv.Itoa(os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", 0, fmt.Errorf("create %s: %w", dir, err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		return "", 0, err
	}
	return dir, st.Ino, nil
}

// dropToSudoUser runs the server as the user who invoked sudo, so the policy
// is not its only barrier.
func dropToSudoUser(cmd *exec.Cmd) {
	uid, gid, ok := sudoIDs()
	if !ok {
		return
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	cmd.Env = append(cmd.Env, "HOME="+userHome())
}

func sudoIDs() (int, int, bool) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	return uid, gid, err1 == nil && err2 == nil
}

func userHome() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		return filepath.Join("/home", u)
	}
	h, _ := os.UserHomeDir()
	return h
}
