package containers

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writePlace(t *testing.T, root, name, text string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlaces(t *testing.T) {
	root := t.TempDir()
	writePlace(t, root, "etc/docker/daemon.json", `{"data-root": "/srv/docker/", "proxies": {"http-proxy": "x"}}`)
	writePlace(t, root, "home/ann/.config/docker/daemon.json", `{"graph": "/data/ann"}`)
	writePlace(t, root, "etc/containerd/config.toml", "version = 3\n#root = '/no'\nimports = [ 'conf.d/*.toml', # \"/no\"\n  \"/etc/more.toml\",\n]\nroot = '/srv/containerd' # moved\n[plugins]\nroot = \"/no\"\n")
	writePlace(t, root, "etc/containerd/conf.d/50-disk.toml", "imports = [\"../config.toml\"]\nroot = \"/srv/imported\"\n") // round again
	writePlace(t, root, "etc/containerd/not-named.toml", "root = \"/no\"\n")
	writePlace(t, root, "etc/more.toml", "root = \"/srv/more\"\n")
	writePlace(t, root, "etc/containers/storage.conf", "graphroot = \"/no\"\n[storage]\ndriver = \"overlay\"\n graphroot = \"/srv/podman\"\nrootless_storage_path = \"/data/$USER/pods\"\n[storage.options]\ngraphroot = \"/no\"\n")
	writePlace(t, root, "home/ann/.config/containers/storage.conf", "[storage]\ngraphroot = \"$HOME/pods\"\n")
	writePlace(t, root, "etc/containers/storage.conf.d/50-disk.conf", "[storage]\ngraphroot = \"/srv/added\"\n")
	writePlace(t, root, "etc/crio/crio.conf", "[crio]\nroot = \"/srv/crio\"\n[crio.image]\nroot = \"/no\"\n")
	writePlace(t, root, "etc/crio/crio.conf.d/10-crio.conf", "[crio]\nroot = \"/srv/crio2\"\n")
	writePlace(t, root, "etc/rancher/k3s/config.yaml", "node-label:\n  data-dir: /no\n# data-dir: /no\ndata-dir: /srv/k3s # moved\n")
	writePlace(t, root, "etc/rancher/rke2/config.yaml.d/a.yaml", "\"data-dir\": '/srv/rke2'\n")
	docker := []string{"/var/lib/docker", "/var/snap/docker/common/var-lib-docker", "/srv/docker", "/root/.local/share/docker", "/home/ann/.local/share/docker", "/data/ann"}
	if got := dockerBases(root); !slices.Equal(got, docker) {
		t.Errorf("docker: %q", got)
	}
	want := []string{"/var/lib/containerd", "/var/lib/rancher/k3s/agent/containerd", "/var/lib/rancher/rke2/agent/containerd", "/srv/containerd", "/srv/imported", "/srv/more",
		"/srv/k3s/agent/containerd", "/srv/rke2/agent/containerd"}
	for _, base := range docker {
		want = append(want, base+"/containerd/daemon")
	}
	if got := containerdBases(root); !slices.Equal(got, want) {
		t.Errorf("containerd: %q", got)
	}
	want = []string{"/var/lib/containers/storage", "/srv/podman", "/srv/added", "/srv/crio", "/srv/crio2", "/root/.local/share/containers/storage", "/data/root/pods",
		"/home/ann/.local/share/containers/storage", "/home/ann/pods", "/data/ann/pods"}
	if got := storageBases(root); !slices.Equal(got, want) {
		t.Errorf("storage: %q", got)
	}
}

// Settings that name nothing usable add nothing.
func TestPlacesUnusable(t *testing.T) {
	root := t.TempDir()
	usual := len(dockerBases(root))
	for _, text := range []string{`{`, `{"data-root": 5}`, `{"data-root": "relative"}`, `{"data-root": "/"}`, `{"data-root": "/var/lib/docker"}`, `{"data-root": "/$X"}`} {
		writePlace(t, root, "etc/docker/daemon.json", text)
		if got := dockerBases(root); len(got) != usual {
			t.Errorf("%s: %q", text, got)
		}
	}
	for _, text := range []string{"root", "root =", "root = 5", "root = \"", "[", "=", "[]\nroot = '/x"} {
		tomlValue(text, "", "root") // no panic
		tomlList(text, "root")
	}
}

// The usual folder is often a link to another disk. The files are then named by where they
// really are, as the disk search finds them.
func TestMovedByALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("making a symbolic link needs a right that a Windows account may not have")
	}
	root := t.TempDir()
	id := strings.Repeat("a", 64)
	d := "data/docker/"
	writePlace(t, root, d+"image/overlay2/layerdb/mounts/"+id+"/mount-id", "own")
	writePlace(t, root, d+"containers/"+id+"/config.v2.json", `{"Name":"/web","State":{"Running":true},"Config":{"Labels":{"a":"b"}}}`)
	if err := os.MkdirAll(filepath.Join(root, "var/lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../data/docker", filepath.Join(root, "var/lib/docker")); err != nil {
		t.Fatal(err)
	}
	folder, is := Read(root).Of("/data/docker/overlay2/own/diff/usr/lib/libssl.so.3")
	if folder != "/data/docker/overlay2/own/diff" || !strings.HasPrefix(is, "Docker container web") {
		t.Errorf("got %q in %q", is, folder)
	}
	if got := dockerContainerName(root, id); got != "web" {
		t.Errorf("name %q", got)
	}
	if got := RunningLabels(root, func(string) bool { return true }); len(got) != 1 {
		t.Errorf("labels: %v", got)
	}
}

func TestTOMLList(t *testing.T) {
	for text, want := range map[string]string{
		`imports = ["/a", '/b']`:                          "/a /b",
		"imports=[\n# \"/no\"\n\"/a\",\n]\nx = [\"/no\"]": "/a",
		"imports = []":                                    "",
		`imports = "/a"`:                                  "",
		`imports = ["/a", "/b`:                            "/a",
		"[plugins]\nimports = [\"/no\"]":                  "",
		`others = ["/no"]`:                                "",
	} {
		if got := strings.Join(tomlList(text, "imports"), " "); got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
}

// CRI-O keeps its images as Podman does, so its settings and Podman's program tell whose
// they are.
func TestStorageEngine(t *testing.T) {
	const usual = "/var/lib/containers/storage"
	for name, test := range map[string]struct {
		files []string
		moved bool // CRI-O's own setting names /srv/crio
		base  string
		want  string
	}{
		"Podman alone":       {files: []string{"usr/bin/podman"}, base: usual, want: "Podman"},
		"nothing left":       {base: usual, want: "Podman"},
		"CRI-O alone":        {files: []string{"etc/crio/policy.json"}, base: usual, want: "CRI-O"},
		"both":               {files: []string{"etc/crio/policy.json", "usr/bin/podman"}, base: usual, want: "Podman or CRI-O"},
		"both, a user's":     {files: []string{"etc/crio/policy.json", "usr/bin/podman"}, base: "/home/ann/pods", want: "Podman"},
		"CRI-O's own folder": {files: []string{"usr/bin/podman"}, moved: true, base: "/srv/crio", want: "CRI-O"},
		"and the usual one":  {files: []string{"usr/bin/podman"}, moved: true, base: usual, want: "Podman"},
	} {
		root := t.TempDir()
		for _, file := range test.files {
			writePlace(t, root, file, "")
		}
		if test.moved {
			writePlace(t, root, "etc/crio/crio.conf.d/50-disk.conf", "[crio]\nroot = \"/srv/crio\"\n")
		}
		if got := storageEngine(root, test.base); got != test.want {
			t.Errorf("%s: got %q, want %q", name, got, test.want)
		}
	}
	root := t.TempDir()
	writePlace(t, root, "etc/crio/policy.json", "")
	writePlace(t, root, "var/lib/containers/storage/overlay-images/images.json", `[{"id":"i","names":["alpine:latest"],"layer":"a"}]`)
	writePlace(t, root, "var/lib/containers/storage/overlay-layers/layers.json", `[{"id":"a"},{"id":"b","parent":"a"},{"id":"c","parent":"a"}]`)
	writePlace(t, root, "var/lib/containers/storage/overlay-containers/containers.json", `[{"id":"1","names":["k8s_web_shop_default_x_0"],"layer":"b"},{"id":"2","names":["db"],"layer":"c"}]`)
	names := []string{}
	for _, image := range Read(root).Images {
		names = append(names, image.Name)
	}
	want := []string{"CRI-O image alpine:latest", "CRI-O container k8s_web_shop_default_x_0 (its own files)", "Podman container db (its own files)"}
	if !slices.Equal(names, want) {
		t.Errorf("got %q", names)
	}
}
