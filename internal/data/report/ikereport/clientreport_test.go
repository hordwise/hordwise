package ikereport

import "testing"

// TestSplitVendorID: each way the scan writes a vendor ID comes apart, and text without
// an ID stays whole.
func TestSplitVendorID(t *testing.T) {
	for entry, want := range map[string][2]string{
		"strongSwan (882fe56d)":                     {"strongSwan", "882fe56d"},
		"dead peer detection (RFC 3706) (afcad713)": {"dead peer detection (RFC 3706)", "afcad713"},
		`"Test (VPN)" (0102)`:                       {`"Test (VPN)"`, "0102"},
		"0102":                                      {"", "0102"},
		"strongSwan":                                {"strongSwan", ""},
		"NAT traversal (draft 2)":                   {"NAT traversal (draft 2)", ""},
	} {
		if name, id := SplitVendorID(entry); name != want[0] || id != want[1] {
			t.Errorf("%q: %q and %q", entry, name, id)
		}
	}
}

// TestSplitTransforms: one transform that does not have four parts, and there is no table.
func TestSplitTransforms(t *testing.T) {
	whole := "3DES-CBC, SHA-1, pre-shared key, MODP-1024"
	if rows := (&ClientReport{IKEv1Transforms: []string{whole, whole}}).SplitTransforms(); len(rows) != 2 || rows[1][3] != "MODP-1024" {
		t.Errorf("%q", rows)
	}
	if rows := (&ClientReport{IKEv1Transforms: []string{whole, "3DES, SHA-1, MODP-1024"}}).SplitTransforms(); rows != nil {
		t.Errorf("a table with a short row: %q", rows)
	}
}
