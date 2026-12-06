package main

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	permRead  = 1
	permWrite = 2
	permExec  = 4

	pathMax = 256
)

// Policy is the user-approved permission set of one MCP server.
type Policy struct {
	Server string           `yaml:"server"`
	Base   Rules            `yaml:"base,omitempty"`  // always allowed once the server is initialized
	Tools  map[string]Rules `yaml:"tools,omitempty"` // added for the length of one call
}

type Rules struct {
	Read    []string `yaml:"read,omitempty"`
	Write   []string `yaml:"write,omitempty"`
	Exec    []string `yaml:"exec,omitempty"`
	Connect *Connect `yaml:"connect,omitempty"`
}

type Connect struct {
	HostFromArg string   `yaml:"host_from_arg,omitempty"` // argument holding a URL whose host may be reached
	Ports       []int    `yaml:"ports,omitempty"`         // ports allowed for host_from_arg; empty means the URL's port
	Allow       []string `yaml:"allow,omitempty"`         // fixed "host:port" entries; port "*" means any
}

type pathRule struct {
	prefix string // ends in "/" for a directory, else an exact file
}

type netRule struct {
	ip   netip.Addr
	port uint16 // 0 means any port
}

// Grant is a compiled permission set ready to load into the kernel maps.
type Grant struct {
	paths map[pathRule]uint8
	nets  map[netRule]bool
}

func loadPolicy(file string) (*Policy, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &p, nil
}

// compile turns rules into a Grant. args are the tool call's arguments, used
// by host_from_arg; vars expand ${NAME} in paths.
func compile(r Rules, args map[string]any, vars map[string]string) (Grant, error) {
	g := Grant{paths: map[pathRule]uint8{}, nets: map[netRule]bool{}}
	add := func(patterns []string, perm uint8) error {
		for _, pat := range patterns {
			pr, err := toPathRule(pat, vars)
			if err != nil {
				return err
			}
			g.paths[pr] |= perm
			// Opening the directory itself (to list it) has no trailing slash.
			if dir := strings.TrimSuffix(pr.prefix, "/"); dir != pr.prefix && dir != "" {
				g.paths[pathRule{prefix: dir}] |= perm
			}
		}
		return nil
	}
	if err := add(r.Read, permRead); err != nil {
		return g, err
	}
	if err := add(r.Write, permWrite); err != nil {
		return g, err
	}
	// Exec opens the binary for reading too.
	if err := add(r.Exec, permExec|permRead); err != nil {
		return g, err
	}
	if r.Connect != nil {
		if err := compileConnect(r.Connect, args, &g); err != nil {
			return g, err
		}
	}
	return g, nil
}

func toPathRule(pat string, vars map[string]string) (pathRule, error) {
	p := os.Expand(pat, func(k string) string {
		if v, ok := vars[k]; ok {
			return v
		}
		return os.Getenv(k)
	})
	dir := false
	switch {
	case strings.HasSuffix(p, "/**"):
		p, dir = strings.TrimSuffix(p, "/**"), true
	case strings.HasSuffix(p, "/"):
		dir = true
	}
	if p == "" {
		p = "/"
	}
	if !filepath.IsAbs(p) {
		return pathRule{}, fmt.Errorf("path %q is not absolute", pat)
	}
	p = filepath.Clean(p)
	// The kernel reports resolved paths, so rules must name the real location.
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	if dir && p != "/" {
		p += "/"
	}
	if len(p) >= pathMax {
		return pathRule{}, fmt.Errorf("path %q is longer than %d bytes", p, pathMax-1)
	}
	return pathRule{prefix: p}, nil
}

func compileConnect(c *Connect, args map[string]any, g *Grant) error {
	if c.HostFromArg != "" {
		if raw, ok := args[c.HostFromArg].(string); ok {
			u, err := url.Parse(raw)
			if err == nil && u.Hostname() != "" {
				port := u.Port()
				if port == "" {
					port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
				}
				n, _ := strconv.Atoi(port)
				if n > 0 && (len(c.Ports) == 0 || containsInt(c.Ports, n)) {
					if err := addHost(g, u.Hostname(), uint16(n)); err != nil {
						return err
					}
				}
			}
		}
		// A missing or unusable URL adds nothing: the call runs without network.
	}
	for _, hp := range c.Allow {
		host, port, err := net.SplitHostPort(hp)
		if err != nil {
			return fmt.Errorf("connect allow %q: %w", hp, err)
		}
		n := 0
		if port != "*" {
			if n, err = strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("connect allow %q: bad port", hp)
			}
		}
		if err := addHost(g, host, uint16(n)); err != nil {
			return err
		}
	}
	// Resolving a name needs the system resolver.
	for _, ns := range nameservers() {
		g.nets[netRule{ip: ns, port: 53}] = true
	}
	return nil
}

func addHost(g *Grant, host string, port uint16) error {
	// Resolved here, outside the enforced cgroup, and only these addresses are
	// loaded, so the server cannot steer the name to another host.
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			g.nets[netRule{ip: a.Unmap(), port: port}] = true
		}
	}
	return nil
}

func nameservers() []netip.Addr {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

func merge(a, b Grant) Grant {
	g := Grant{paths: map[pathRule]uint8{}, nets: map[netRule]bool{}}
	for k, v := range a.paths {
		g.paths[k] |= v
	}
	for k, v := range b.paths {
		g.paths[k] |= v
	}
	for k := range a.nets {
		g.nets[k] = true
	}
	for k := range b.nets {
		g.nets[k] = true
	}
	return g
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
