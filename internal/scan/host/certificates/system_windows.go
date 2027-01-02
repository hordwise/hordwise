package certificates

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"github.com/hordwise/hordwise/internal/scan/host/libfiles"
)

// rootRegistry reads one registry root (the machine's), always its 64-bit
// view, so the 32-bit build of hordwise sees the same stores as the 64-bit
// one.
type rootRegistry struct{ root registry.Key }

func (r rootRegistry) open(key string) (registry.Key, bool) {
	k, err := registry.OpenKey(r.root, key, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	return k, err == nil
}

func (r rootRegistry) SubKeys(key string) []string {
	k, ok := r.open(key)
	if !ok {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	return names
}

func (r rootRegistry) Binary(key, name string) ([]byte, bool) {
	k, ok := r.open(key)
	if !ok {
		return nil, false
	}
	defer k.Close()
	value, _, err := k.GetBinaryValue(name)
	return value, err == nil
}

func (r rootRegistry) Number(key, name string) (uint32, bool) {
	k, ok := r.open(key)
	if !ok {
		return 0, false
	}
	defer k.Close()
	value, _, err := k.GetIntegerValue(name)
	return uint32(value), err == nil
}

func (r rootRegistry) Text(key, name string) (string, bool) {
	k, ok := r.open(key)
	if !ok {
		return "", false
	}
	defer k.Close()
	value, _, err := k.GetStringValue(name)
	return value, err == nil
}

// ReadSystem reads this machine's own certificates. Its users' are in files in their profiles:
// the disk search finds those that protect data (collectors/encryptionkeys), and the others only
// say who a user is.
func ReadSystem() *Result {
	machine := rootRegistry{root: registry.LOCAL_MACHINE}
	result := Read(machine, "HKLM", "machine")
	bindings := ReadWindowsServices(machine)
	folder, shown := iisSettingsFolder()
	bindings = append(bindings, result.readIISFTP(folder, shown)...)
	bindings = append(bindings, readRADIUS()...)
	result.AttachWindowsServices(bindings)
	if programData := os.Getenv("ProgramData"); programData != "" {
		result.addAnyDesk("", anyDeskWindowsFolders(programData))
	}
	if programFiles := os.Getenv("ProgramFiles"); programFiles != "" {
		result.addNoMachine("", noMachineWindowsFolders(programFiles))
	}
	return result
}

// iisSettingsFolder is where IIS keeps its settings, and what the report calls
// that folder. A 32-bit hordwise reaches System32 as "Sysnative".
func iisSettingsFolder() (folder, shown string) {
	windowsFolder := os.Getenv("SystemRoot")
	shown = filepath.Join(windowsFolder, "System32", "inetsrv", "config")
	if libfiles.Uses32BitView() {
		return filepath.Join(windowsFolder, "Sysnative", "inetsrv", "config"), shown
	}
	return shown, shown
}

// ReadOtherSystemStores reads the machine's other certificate stores (see
// ReadOtherStores).
func ReadOtherSystemStores() ([]StoreCertificate, []string) {
	return ReadOtherStores(rootRegistry{root: registry.LOCAL_MACHINE})
}
