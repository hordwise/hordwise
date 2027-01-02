package certificates

import (
	"path/filepath"
	"testing"
)

// TestNoMachine: each certificate is tied to the program that uses it, and a missing one is no problem.
func TestNoMachine(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	const folder = "/usr/NX/etc/keys/host/"
	write(t, root, folder+"nx_host_rsa_key.crt", certPEM(t, "localhost", false))
	write(t, root, folder+"nx_host_rsa_key", []byte("no key: nothing decodes it"))
	write(t, root, folder+"ht_host_rsa_key.crt", certPEM(t, "localhost", false))
	write(t, root, folder+"ht_host_rsa_key", []byte("nor this"))
	const mac = "/Applications/NoMachine.app/Contents/Frameworks/etc/keys/host/nx_host_rsa_key"
	write(t, root, mac+".crt", certPEM(t, "mac", false))
	write(t, root, mac, []byte("nor this"))

	result := ReadFiles(root, nil)
	if len(result.Problems) != 0 || len(result.Certificates) != 3 {
		t.Fatalf("got %+v, problems %q", result.Certificates, result.Problems)
	}
	for i, want := range []struct{ service, store, program string }{
		{"NoMachine", folder + "nx_host_rsa_key.crt", "nxd"}, {"NoMachine's web pages", folder + "ht_host_rsa_key.crt", "nxhtd"}, {"NoMachine", mac + ".crt", "nxd"},
	} {
		own := result.Certificates[i]
		if own.Store != want.store || own.Key != KeyFile || own.Provider+".crt" != own.Store || len(own.Services) != 1 ||
			own.Services[0].Service != want.service || own.Services[0].Programs[0] != want.program {
			t.Errorf("got %+v, want %+v", own, want)
		}
	}
	if none := ReadFiles(t.TempDir(), nil); len(none.Certificates) != 0 || len(none.Problems) != 0 {
		t.Errorf("without NoMachine: %+v", none)
	}
}

// TestNoMachineOnWindows: the folder is in the one for programs, and a user's own certificate is named as it is.
func TestNoMachineOnWindows(t *testing.T) {
	t.Parallel()
	programs := t.TempDir()
	write(t, programs, "NoMachine/etc/keys/host/nx_host_rsa_key.crt", certPEM(t, "windows", false))
	result := &Result{}
	result.addNoMachine("", noMachineWindowsFolders(programs))
	want := filepath.Join(programs, "NoMachine", "etc", "keys", "host", "nx_host_rsa_key.crt")
	if len(result.Certificates) != 1 || result.Certificates[0].Store != want || result.Certificates[0].Key != KeyMissing || len(result.Problems) != 1 {
		t.Errorf("got %+v, problems %q", result.Certificates, result.Problems)
	}
}
