package main

import (
	"testing"
	"unsafe"
)

// The compiled object must expose what the loader expects, and the Go key
// layouts must match the C structs; neither needs root to check.
func TestCompiledObject(t *testing.T) {
	spec, err := loadToolscope()
	if err != nil {
		t.Fatal(err)
	}
	for name, section := range map[string]string{"ts_file_open": "lsm.s/file_open", "ts_socket_connect": "lsm/socket_connect"} {
		p, ok := spec.Programs[name]
		if !ok || p.SectionName != section {
			t.Errorf("program %s: %+v", name, p)
		}
	}
	sizes := map[string][2]uint32{
		"path_rules": {uint32(unsafe.Sizeof(pathKey{})), 1},
		"net_rules":  {uint32(unsafe.Sizeof(netKey{})), 1},
		"scopes":     {8, uint32(unsafe.Sizeof(scopeVal{}))},
	}
	for name, kv := range sizes {
		m, ok := spec.Maps[name]
		if !ok || m.KeySize != kv[0] || m.ValueSize != kv[1] {
			t.Errorf("map %s: key %d value %d, Go expects %v", name, m.KeySize, m.ValueSize, kv)
		}
	}
	// C struct event: 300 bytes of fields, padded to 304.
	if got := unsafe.Sizeof(rawEvent{}); got != 304 {
		t.Errorf("rawEvent is %d bytes, C struct event is 304", got)
	}
}
