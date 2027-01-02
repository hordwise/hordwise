package certificates

// The certificates of Proxmox's web pages, which are also its API. Each product has fixed files for
// them. Proxmox VE has one that an administrator can add, and one that it makes for itself and uses if
// the other is not there. Proxmox Backup Server has one file for both.

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/hordwise/hordwise/internal/scan/host/rootfs"
)

const (
	proxmoxVE     = "Proxmox VE"
	proxmoxBackup = "Proxmox Backup Server"

	// proxmoxVEPort is where the web pages of Proxmox VE are. The port tells whether they are
	// running, as the program is Perl, which others use too.
	proxmoxVEPort = 8006

	// proxmoxVESettings can name another file for the key of the certificate that an administrator
	// added (proxmoxKeySetting).
	proxmoxVESettings = "/etc/default/pveproxy"
	proxmoxKeySetting = "TLS_KEY_FILE"
)

// addProxmox adds the certificates of Proxmox's web pages, where a product of theirs is installed.
func (r *Result) addProxmox(root string) {
	uses := []ServiceUse{}
	// The first that is there is used. One that may not be read is there too, and is a problem to report.
	for _, name := range []string{"/etc/pve/local/pveproxy-ssl", "/etc/pve/local/pve-ssl"} {
		if _, err := rootfs.Stat(root, name+".pem"); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		use := ServiceUse{Service: proxmoxVE, Config: name + ".pem", Certificate: name + ".pem", Key: name + ".key", Port: proxmoxVEPort}
		if key := proxmoxKey(root); key != "" && strings.HasSuffix(name, "/pveproxy-ssl") {
			use.Key = key
		}
		uses = append(uses, use)
		break
	}
	const backup = "/etc/proxmox-backup/proxy"
	if _, err := rootfs.Stat(root, backup+".pem"); !errors.Is(err, fs.ErrNotExist) {
		uses = append(uses, ServiceUse{Service: proxmoxBackup, Config: backup + ".pem", Certificate: backup + ".pem", Key: backup + ".key",
			Programs: []string{"proxmox-backup-proxy"}})
	}
	r.addServices(root, uses, r.positions())
}

// proxmoxKey is the key file that the settings of Proxmox VE's web pages name, "" if none. The file has
// lines as a shell does, NAME="value", of which the last counts.
func proxmoxKey(root string) string {
	data, err := rootfs.ReadFile(root, proxmoxVESettings, maxFile)
	if err != nil {
		return "" // it is there only if somebody changed a setting
	}
	key := ""
	for line := range strings.Lines(string(data)) {
		if name, value, found := strings.Cut(strings.TrimSpace(line), "="); found && name == proxmoxKeySetting {
			key = strings.Trim(strings.TrimSpace(value), `"'`)
		}
	}
	return key
}
