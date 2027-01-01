package sysconfig

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSocketPorts(t *testing.T) {
	for text, want := range map[string]struct {
		ports []int
		local bool
	}{
		"ListenStream=80": {[]int{80}, false},
		"ListenStream=80\nListenStream=\nListenStream=7500":        {[]int{7500}, false}, // an empty one clears
		"ListenStream=127.0.0.1:80\nListenStream=[::1]:81":         {[]int{80, 81}, true},
		"ListenStream=127.0.0.1:80\nListenStream=192.0.2.1:81":     {[]int{80, 81}, false},
		"ListenStream=/run/tang.sock\nListenDatagram=82":           {nil, false},
		"ListenStream=70000\nListenStream=a:b:c\nListenStream=0\n": {nil, false},
	} {
		root := t.TempDir()
		folder := filepath.Join(root, "etc/systemd/system")
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "x.socket"), []byte("[Socket]\n"+text+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if ports, local := SocketPorts(root, "x.socket"); !slices.Equal(ports, want.ports) || local != want.local {
			t.Errorf("%q: got %v, %v", text, ports, local)
		}
	}
	if ports, local := SocketPorts(t.TempDir(), "x.socket"); ports != nil || local {
		t.Errorf("no such unit: got %v, %v", ports, local)
	}
}
