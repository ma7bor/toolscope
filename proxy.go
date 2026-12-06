package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
)

// message holds the JSON-RPC fields the proxy needs; the line itself is
// forwarded unchanged.
type message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// Proxy relays newline-delimited JSON-RPC between the agent and the server
// and switches the kernel policy around each tools/call.
type Proxy struct {
	pol  *Policy
	vars map[string]string
	enf  *Enforcer
	base Grant
	log  *log.Logger

	mu       sync.Mutex
	idle     *sync.Cond
	initID   []byte
	started  bool
	callID   []byte // id of the tools/call in flight, nil when none
	callTool string
	seq      uint32            // number of the last call started
	labels   map[uint32]string // call number -> "tool id", for labelling events
}

func newProxy(pol *Policy, vars map[string]string, enf *Enforcer, lg *log.Logger) (*Proxy, error) {
	base, err := compile(pol.Base, nil, vars)
	if err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	p := &Proxy{pol: pol, vars: vars, enf: enf, base: base, log: lg, labels: map[uint32]string{}}
	p.idle = sync.NewCond(&p.mu)
	return p, nil
}

// FromAgent forwards agent→server lines. Calls run one at a time so exactly
// one tool's policy is active.
func (p *Proxy) FromAgent(agent io.Reader, server io.Writer, reply io.Writer) error {
	rd := bufio.NewReader(agent)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) > 0 {
			var m message
			isObj := json.Unmarshal(line, &m) == nil
			switch {
			case isObj && m.Method == "initialize":
				p.mu.Lock()
				p.initID = compact(m.ID)
				p.mu.Unlock()
			case isObj && m.Method == "tools/call" && len(m.ID) > 0:
				if err := p.beginCall(m); err != nil {
					p.log.Printf(`{"event":"policy_error","tool":%q,"error":%q}`, m.Params.Name, err.Error())
					writeError(reply, m.ID, "toolscope: "+err.Error())
					continue
				}
			}
			// Anything else, including batches, runs under the base policy.
			if _, werr := server.Write(line); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (p *Proxy) beginCall(m message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.callID != nil {
		p.idle.Wait()
	}
	if !p.started {
		return fmt.Errorf("tools/call before the server finished initializing")
	}
	g := p.base
	if r, ok := p.pol.Tools[m.Params.Name]; ok {
		tg, err := compile(r, m.Params.Arguments, p.vars)
		if err != nil {
			return err
		}
		g = merge(p.base, tg)
	} else if p.pol.Tools != nil { // nil when recording: every tool is unknown
		p.log.Printf(`{"event":"unknown_tool","tool":%q,"note":"base policy only"}`, m.Params.Name)
	}
	if err := p.enf.Set(g); err != nil {
		return err
	}
	p.seq++
	if err := p.enf.SetCall(p.seq); err != nil {
		return err
	}
	p.debugGrant("call "+m.Params.Name, g)
	p.callID, p.callTool = compact(m.ID), m.Params.Name
	p.labels[p.seq] = fmt.Sprintf("%s %s", m.Params.Name, p.callID)
	p.log.Printf(`{"event":"call_start","tool":%q,"id":%s}`, p.callTool, p.callID)
	return nil
}

// FromServer forwards server→agent lines and drops back to the base policy
// when the response to the call in flight arrives.
func (p *Proxy) FromServer(server io.Reader, agent io.Writer) error {
	rd := bufio.NewReader(server)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) > 0 {
			var m message
			if json.Unmarshal(line, &m) == nil && len(m.ID) > 0 && (m.Result != nil || m.Error != nil) {
				p.onResponse(compact(m.ID))
			}
			if _, werr := agent.Write(line); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (p *Proxy) onResponse(id []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case !p.started && p.initID != nil && bytes.Equal(id, p.initID):
		// No untrusted input has reached the server before its first call,
		// so startup runs unrestricted and enforcement begins here.
		err := p.enf.Set(p.base)
		if err == nil {
			err = p.enf.Enable()
		}
		if err != nil {
			p.log.Printf(`{"event":"policy_error","error":%q}`, err.Error())
		}
		p.debugGrant("base", p.base)
		p.started = true
		p.log.Printf(`{"event":"enforcing","server":%q}`, p.pol.Server)
	case p.callID != nil && bytes.Equal(id, p.callID):
		err := p.enf.Set(p.base)
		if err == nil {
			err = p.enf.SetCall(0)
		}
		if err != nil {
			p.log.Printf(`{"event":"policy_error","error":%q}`, err.Error())
		}
		p.log.Printf(`{"event":"call_end","tool":%q,"id":%s}`, p.callTool, p.callID)
		p.callID, p.callTool = nil, ""
		p.idle.Broadcast()
	}
}

// debugGrant logs every rule loaded into the kernel when TOOLSCOPE_DEBUG is set.
func (p *Proxy) debugGrant(when string, g Grant) {
	if os.Getenv("TOOLSCOPE_DEBUG") == "" {
		return
	}
	for pr, perm := range g.paths {
		p.log.Printf(`{"event":"rule","when":%q,"path":%q,"len":%d,"perm":%q}`, when, pr.prefix, len(pr.prefix), permString(perm))
	}
	for nr := range g.nets {
		p.log.Printf(`{"event":"rule","when":%q,"connect":%q}`, when, netip.AddrPortFrom(nr.ip, nr.port).String())
	}
}

// Label returns the tool name and request id of call number n, or empty
// strings when n is 0 (the server was between calls).
func (p *Proxy) Label(n uint32) (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tool, id, _ := strings.Cut(p.labels[n], " ")
	return tool, id
}

func compact(raw json.RawMessage) []byte {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return append([]byte(nil), raw...)
	}
	return b.Bytes()
}

func writeError(w io.Writer, id json.RawMessage, msg string) {
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32001, "message": msg},
	})
	_, _ = w.Write(append(out, '\n'))
}

// lockedWriter keeps whole lines from both relay directions from interleaving
// on the agent's stdout.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}
