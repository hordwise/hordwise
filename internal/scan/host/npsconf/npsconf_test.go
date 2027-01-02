package npsconf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

const thumbprint = "0102030405060708090a0b0c0d0e0f1011121314"

// saved is a settings file with these parts, as Windows writes one: in UTF-16, which it calls UNICODE.
func saved(parts string) []byte {
	text := `<?xml version="1.0" encoding="UNICODE"?>` + "\r\n" + `<Root xmlns:dt="urn:schemas-microsoft-com:datatypes"><Children>` +
		`<Microsoft_Internet_Authentication_Service name="Microsoft Internet Authentication Service"><Children>` + parts +
		`</Children></Microsoft_Internet_Authentication_Service></Children></Root>`
	data := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(text)) {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return data
}

// part is one of the places, with its entries.
func part(name string, entries ...string) string {
	return fmt.Sprintf("<%s name=%q><Children>\r\n %s</Children></%s>", name, name, strings.Join(entries, "\r\n "), name)
}

// named is an entry, with its properties as "name=value".
func named(element, name string, values ...string) string {
	text := "<" + element + ` name="` + name + `"><Properties>`
	for _, value := range values {
		property, value, _ := strings.Cut(value, "=")
		text += "\r\n  <" + property + ` xmlns:dt="urn:schemas-microsoft-com:datatypes" dt:dt="string">` + value + "</" + property + ">"
	}
	return text + "</Properties></" + element + ">"
}

const (
	peap    = "19000000000000000000000000000000"
	mschap  = "1a000000000000000000000000000000"
	withKey = peap + "3800000002000000380000000100000014000000" + thumbprint + "0100000001000000100000001a00000000000000"
)

// TestPolicies: the two halves of each policy are put together, in the server's order, without those
// that are off. Nothing is read of the clients and their secrets.
func TestPolicies(t *testing.T) {
	t.Parallel()
	file := saved(part("Clients", named("Access_point", "Access point", "Shared_Secret=hunter2", "msNPAllowDialin=1")) +
		part(profiles,
			named("Old___odd", "Old &amp; odd é", "msNPAllowDialin=1", "msNPAuthenticationType2=1", "msNPAuthenticationType2=4"),
			named("Wi_Fi", "Wi-Fi", "msNPAllowDialin=1", "msNPAuthenticationType2=5", "msNPAllowedEapType="+peap, "msNPAllowedEapType="+mschap, "msEAPConfiguration="+withKey, "msRADIUSServiceType=2"),
			named("Off", "Off", "msNPAllowDialin=1", "msNPAuthenticationType2=1"),
			named("Others", "Others", "msNPAllowDialin=0", "msNPAuthenticationType2=3")) +
		part(policies,
			named("Others", "Others", "msNPAction=Others", "msNPSequence=999999"),
			named("Old___odd", "Old &amp; odd é", "Policy_Enabled=1", "msNPAction=Old &amp; odd é", "msNPSequence=10"),
			named("Off", "Off", "Policy_Enabled=0", "msNPAction=Off", "msNPSequence=1"),
			named("Lost", "Lost", "Policy_Enabled=1", "msNPAction=Gone", "msNPSequence=3"),
			named("Wi_Fi", "Wi-Fi", "Policy_Enabled=1", "msNPAction=Wi-Fi", "msNPSequence=2")))
	path := filepath.Join(t.TempDir(), "ias.xml")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%+v", found)
	want := "[{Name:Wi-Fi Allows:true Methods:[5] EAP:[25 26] Certificates:[" + strings.ToUpper(thumbprint) + "]} " +
		"{Name:Old & odd é Allows:true Methods:[1 4] EAP:[] Certificates:[]} {Name:Others Allows:false Methods:[3] EAP:[] Certificates:[]}]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCertificate(t *testing.T) {
	t.Parallel()
	for settings, want := range map[string]string{
		withKey: strings.ToUpper(thumbprint),
		"":      "", "xyz": "", peap: "",
		peap + "14000000" + thumbprint[:38]:          "", // cut short
		peap + "14000000" + strings.Repeat("00", 20): "", // none chosen
	} {
		if got := certificate(settings); got != want {
			t.Errorf("%q: %q, want %q", settings, got, want)
		}
	}
}

// FuzzParse: no file makes it fail badly.
func FuzzParse(f *testing.F) {
	f.Add(saved(part(policies, named("A", "A", "msNPAction=A")) + part(profiles, named("A", "A", "msEAPConfiguration="+withKey, "msNPAllowedEapType="+peap))))
	f.Add([]byte("<NetworkPolicy><Children><A/></Children></NetworkPolicy><RadiusProfiles/>"))
	f.Add([]byte("<NetworkPolicy><a><b><Properties><msNPAction>x"))
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = parse(bytes.NewReader(data)) })
}
