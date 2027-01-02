package certificates

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProxmox: the certificate that an administrator added is used before the one that Proxmox made,
// and its key may be elsewhere. Proxmox's folder for this machine is a link to one with its name.
func TestProxmox(t *testing.T) {
	t.Parallel()
	const node, local = "/etc/pve/nodes/pve/", "/etc/pve/local/"
	type want struct{ service, store, key string }
	own := want{"Proxmox VE", local + "pve-ssl.pem", local + "pve-ssl.key"}
	for name, c := range map[string]struct {
		files    []string
		settings string
		want     []want
		problems int
	}{
		"not installed": {},
		"its own":       {files: []string{node + "pve-ssl.pem", node + "pve-ssl.key"}, want: []want{own}},
		"its own, which the setting is not for": {files: []string{node + "pve-ssl.pem", node + "pve-ssl.key"},
			settings: "TLS_KEY_FILE=/secrets/a.key\n", want: []want{own}},
		"added": {files: []string{node + "pve-ssl.pem", node + "pve-ssl.key", node + "pveproxy-ssl.pem", node + "pveproxy-ssl.key"},
			want: []want{{"Proxmox VE", local + "pveproxy-ssl.pem", local + "pveproxy-ssl.key"}}},
		"added, with its key elsewhere": {files: []string{node + "pveproxy-ssl.pem", "/secrets/b.key"},
			settings: "#TLS_KEY_FILE=\"/secrets/c.key\"\nTLS_KEY_FILE=\"/secrets/a.key\"\n TLS_KEY_FILE='/secrets/b.key'\nCIPHERS=\"x\"\n",
			want:     []want{{"Proxmox VE", local + "pveproxy-ssl.pem", "/secrets/b.key"}}},
		"no key": {files: []string{node + "pveproxy-ssl.pem"}, want: []want{{"Proxmox VE", local + "pveproxy-ssl.pem", ""}}, problems: 1},
		"both products": {files: []string{node + "pve-ssl.pem", node + "pve-ssl.key", "/etc/proxmox-backup/proxy.pem", "/etc/proxmox-backup/proxy.key"},
			want: []want{own, {"Proxmox Backup Server", "/etc/proxmox-backup/proxy.pem", "/etc/proxmox-backup/proxy.key"}}},
	} {
		root := t.TempDir()
		for _, file := range c.files {
			if filepath.Ext(file) == ".pem" {
				write(t, root, file, certPEM(t, file, false))
			} else {
				write(t, root, file, []byte("no key: nothing decodes it"))
			}
		}
		if c.settings != "" {
			write(t, root, "/etc/default/pveproxy", []byte(c.settings))
		}
		if len(c.files) > 0 {
			if err := os.Symlink("nodes/pve", filepath.Join(root, "etc", "pve", "local")); err != nil {
				t.Skip("no symbolic links here:", err) // Windows, without the right to make one
			}
		}
		result := &Result{}
		result.addProxmox(root)
		if len(result.Certificates) != len(c.want) || len(result.Problems) != c.problems {
			t.Errorf("%s: got %+v, problems %q", name, result.Certificates, result.Problems)
			continue
		}
		for i, w := range c.want {
			got := result.Certificates[i]
			if got.Store != w.store || got.Provider != w.key || len(got.Services) != 1 || got.Services[0].Service != w.service {
				t.Errorf("%s: got %+v, want %+v", name, got, w)
			}
		}
	}
}
