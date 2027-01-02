package policy

import (
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
)

// TestVNCWithoutCryptography: a way in with no cryptography is not judged, unless a policy file
// has a rule for its name. A VNC password is judged by its DES.
func TestVNCWithoutCryptography(t *testing.T) {
	judged := func(text string) map[string]string {
		p, err := loadText(t, text)
		if err != nil {
			t.Fatal(err)
		}
		types := []vncreport.TypeReport{vncreport.DescribeType(1), vncreport.DescribeType(2), vncreport.DescribeType(16)}
		verdicts := p.JudgeServer(&netreport.Service{VNC: &vncreport.Report{SecurityTypes: types}}).Subjects["vnc"]
		found := map[string]string{}
		for _, kind := range types {
			found[kind.Name] = verdicts.Of(vncreport.PartSecurityType, kind.Name).Classification
		}
		return found
	}
	usual := judged(`{"name": "t", "extends": "standard"}`)
	if usual["None"] != "" || usual["Tight"] != "" || usual["VNC password"] != NonCompliant {
		t.Errorf("by the standard policy: %v", usual)
	}
	own := judged(`{"name": "t", "extends": "standard", "algorithms": {"vnc": {"None": {"classification": "non-compliant", "reason": "no encryption"}}}}`)
	if own["None"] != NonCompliant || own["Tight"] != "" {
		t.Errorf("by a policy that refuses it: %v", own)
	}
}
