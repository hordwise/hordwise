package rootfinds

import (
	"reflect"
	"testing"

	"github.com/dernspur/dernspur/internal/scan/host/collecting"
)

// TestOpenSSL: what one part of the scan keeps, a later one gets; before that
// there is nothing.
func TestOpenSSL(t *testing.T) {
	work := collecting.NewWorkspace()
	if got := OpenSSLIn(work); len(got.Folders) != 0 || len(got.Users) != 0 {
		t.Errorf("nothing kept: %+v", got)
	}
	want := OpenSSL{Folders: []string{"/etc/ssl"}, Users: map[string][]string{"/etc/ssl": {"/lib/libssl.so.3"}}}
	KeepOpenSSL(work, want)
	if got := OpenSSLIn(work); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
