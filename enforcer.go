package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -no-strip -target bpfel toolscope bpf/toolscope.bpf.c -- -O2 -g -Wall

// Layouts must match the structs in bpf/toolscope.bpf.c byte for byte.
type scopeVal struct {
	Enforce uint32 // modeEnforce or modeAudit
	Call    uint32 // tool call in flight, 0 when idle; copied into events
}

type pathKey struct {
	Cgid uint64
	Len  uint32
	Pad  uint32
	Path [pathMax]byte
}

type netKey struct {
	Cgid   uint64
	Port   uint16 // network byte order
	Family uint8
	Pad    [5]uint8
	Addr   [16]byte
}

type rawEvent struct {
	Cgid   uint64
	Pid    uint32
	Kind   uint32
	Need   uint32
	Call   uint32
	Port   uint16
	Family uint8
	Pad    uint8
	Addr   [16]byte
	Path   [pathMax]byte
	Tail   uint32 // C pads struct event to a multiple of 8
}

const (
	afInet  = 2
	afInet6 = 10

	evOpen    = 1
	evConnect = 2

	modeEnforce = 1
	modeAudit   = 2 // the kernel logs what it would refuse and allows it
)

// Enforcer owns the loaded programs and the rules of one cgroup.
type Enforcer struct {
	objs  toolscopeObjects
	links []link.Link
	cgid  uint64
	mode  uint32
	cur   Grant
}

func newEnforcer(cgid uint64, audit bool) (*Enforcer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	mode := uint32(modeEnforce)
	if audit {
		mode = modeAudit
	}
	e := &Enforcer{cgid: cgid, mode: mode, cur: Grant{paths: map[pathRule]uint8{}, nets: map[netRule]bool{}}}
	if err := loadToolscopeObjects(&e.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier: %+v", ve)
		}
		return nil, err
	}
	for _, p := range []*ebpf.Program{e.objs.TsFileOpen, e.objs.TsSocketConnect} {
		l, err := link.AttachLSM(link.LSMOptions{Program: p})
		if err != nil {
			e.Close()
			return nil, fmt.Errorf("attach %s: %w (is \"bpf\" in the kernel's lsm= list?)", p, err)
		}
		e.links = append(e.links, l)
	}
	return e, nil
}

// Enable starts enforcing the cgroup with whatever rules are loaded.
func (e *Enforcer) Enable() error {
	return e.objs.Scopes.Put(e.cgid, scopeVal{Enforce: e.mode})
}

// SetCall records which tool call is in flight (0 for none), so the kernel
// tags each refusal with it even if the event is read after the call ended.
func (e *Enforcer) SetCall(call uint32) error {
	return e.objs.Scopes.Put(e.cgid, scopeVal{Enforce: e.mode, Call: call})
}

// Set replaces the cgroup's rules with g, changing only what differs.
func (e *Enforcer) Set(g Grant) error {
	for pr := range e.cur.paths {
		if _, keep := g.paths[pr]; !keep {
			if err := e.objs.PathRules.Delete(e.pathKey(pr)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	for nr := range e.cur.nets {
		if !g.nets[nr] {
			if err := e.objs.NetRules.Delete(e.netKey(nr)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
	}
	for pr, perm := range g.paths {
		if e.cur.paths[pr] != perm {
			if err := e.objs.PathRules.Put(e.pathKey(pr), perm); err != nil {
				return err
			}
		}
	}
	for nr := range g.nets {
		if !e.cur.nets[nr] {
			if err := e.objs.NetRules.Put(e.netKey(nr), uint8(1)); err != nil {
				return err
			}
		}
	}
	e.cur = g
	return nil
}

func (e *Enforcer) pathKey(pr pathRule) pathKey {
	k := pathKey{Cgid: e.cgid, Len: uint32(len(pr.prefix))}
	copy(k.Path[:], pr.prefix)
	return k
}

func (e *Enforcer) netKey(nr netRule) netKey {
	// The kernel compares the port in network order; this little-endian field
	// is written as-is, so store it byte-swapped.
	k := netKey{Cgid: e.cgid, Port: nr.port>>8 | nr.port<<8}
	if nr.ip.Is4() {
		k.Family = afInet
		a := nr.ip.As4()
		copy(k.Addr[:], a[:])
	} else {
		k.Family = afInet6
		a := nr.ip.As16()
		copy(k.Addr[:], a[:])
	}
	return k
}

// Event is one refused access, decoded from the kernel.
type Event struct {
	Call   uint32
	Pid    uint32
	Kind   string
	Need   string
	Target string
}

func (e *Enforcer) Events(out chan<- Event) error {
	rd, err := ringbuf.NewReader(e.objs.Events)
	if err != nil {
		return err
	}
	go func() {
		defer rd.Close()
		for {
			rec, err := rd.Read()
			if err != nil {
				close(out)
				return
			}
			var r rawEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &r); err != nil {
				continue
			}
			if r.Cgid != e.cgid {
				continue
			}
			out <- decode(r)
		}
	}()
	return nil
}

func decode(r rawEvent) Event {
	ev := Event{Call: r.Call, Pid: r.Pid}
	switch r.Kind {
	case evOpen:
		ev.Kind = "open"
		ev.Need = permString(uint8(r.Need))
		path := r.Path[:]
		if i := bytes.IndexByte(path, 0); i >= 0 {
			path = path[:i]
		}
		ev.Target = string(path)
	case evConnect:
		ev.Kind = "connect"
		port := uint16(r.Port>>8) | uint16(r.Port<<8) // stored in network order, read little-endian
		var ip net.IP
		if r.Family == afInet {
			ip = net.IP(r.Addr[:4])
		} else {
			ip = net.IP(r.Addr[:])
		}
		ev.Target = net.JoinHostPort(ip.String(), fmt.Sprint(port))
	}
	return ev
}

func permString(p uint8) string {
	s := ""
	if p&permRead != 0 {
		s += "r"
	}
	if p&permWrite != 0 {
		s += "w"
	}
	if p&permExec != 0 {
		s += "x"
	}
	return s
}

func (e *Enforcer) Close() {
	_ = e.objs.Scopes.Delete(e.cgid)
	_ = e.Set(Grant{paths: map[pathRule]uint8{}, nets: map[netRule]bool{}})
	for _, l := range e.links {
		_ = l.Close()
	}
	_ = e.objs.Close()
}
