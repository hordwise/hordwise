package cbom

import (
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/data/report/vncreport"
	"github.com/dernspur/dernspur/internal/scan/protocols/tlsscan"
	"github.com/dernspur/dernspur/internal/subject/list"
	"github.com/dernspur/dernspur/internal/subject/vnc"
)

// A VNC server that offers TLS must have both parts in its CBOM.
func TestVNCWithTLSHasBoth(t *testing.T) {
	report := &netreport.Service{
		Protocol: vnc.Name,
		TLS:      tlsscan.NewTLS13Report("", true),
		VNC: &vncreport.Report{ProtocolVersion: "3.8", SecurityTypes: []vncreport.TypeReport{
			{ID: 5, Name: "RSA-AES", KeyBits: 3072, Primitives: []string{"RSA", "RSA-3072"}},
		}},
	}

	found := map[string]bool{}
	for _, component := range Build(list.All(), report).Components {
		found[component.BOMRef] = true
	}
	for _, ref := range []string{"protocol:VNC", "algorithm:vnc:RSA-3072 (VNC RSA-AES)", "protocol:TLS 1.3"} {
		if !found[ref] {
			t.Errorf("%s is missing: %v", ref, found)
		}
	}
}
