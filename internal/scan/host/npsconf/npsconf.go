// Package npsconf reads the policies of Windows' RADIUS server, Network Policy Server (NPS), from its
// settings file, ias.xml. (Its first name was Internet Authentication Service.)
//
// Each network policy is in two places of that file, under the same name: NetworkPolicy has whether it
// is on and its order, and RadiusProfiles has what it allows. This was read from a Windows Server 2022,
// in this form:
//
//	<RadiusProfiles name="RadiusProfiles"><Children>
//	    <Wi_Fi name="Wi-Fi"><Properties>
//	        <msNPAllowDialin dt:dt="boolean">1</msNPAllowDialin>
//	        <msNPAuthenticationType2 dt:dt="int">5</msNPAuthenticationType2>
//	        <msNPAllowedEapType dt:dt="bin.hex">19000000000000000000000000000000</msNPAllowedEapType>
//
// The file also has the secrets that the server shares with Wi-Fi access points and other clients.
// Nothing is kept but the properties named here, of those two places.
//
// Only administrators can read the file. Not read: the policies of requests that are passed on to
// another server, and what PEAP asks for inside its TLS.
package npsconf

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hordwise/hordwise/internal/scan/host/libfiles"
	"github.com/hordwise/hordwise/internal/scan/host/regularfile"
	"github.com/hordwise/hordwise/internal/scan/host/sysconfig"
	"github.com/hordwise/hordwise/internal/util/xmltext"
)

// Policy is a network policy that is switched on.
type Policy struct {
	Name   string
	Allows bool // whether it lets people in
	// Methods are the numbers of the ways of logging in (NP-Authentication-Type), and EAP those of
	// the methods of EAP.
	Methods, EAP []int
	// Certificates are the SHA-1 thumbprints chosen for EAP's methods, in upper case.
	Certificates []string
}

// The two places, and the properties that are read.
const (
	policies = "NetworkPolicy"
	profiles = "RadiusProfiles"

	enabled     = "Policy_Enabled" // "0" is off. Windows' own policies do not have it
	order       = "msNPSequence"
	profile     = "msNPAction" // the name of the policy's entry in the other place
	allows      = "msNPAllowDialin"
	method      = "msNPAuthenticationType2"
	eapType     = "msNPAllowedEapType"
	eapSettings = "msEAPConfiguration"
)

var wanted = []string{enabled, order, profile, allows, method, eapType, eapSettings}

const (
	// maxFile is the largest file read: one with thousands of clients has a few megabytes.
	maxFile = 64 << 20

	serviceKey      = `SYSTEM\CurrentControlSet\Services\IAS`
	serviceDisabled = 4
	thumbprintSize  = 20
)

// IsOn says whether the RADIUS server is installed, and not switched off.
func IsOn(registry sysconfig.Registry) bool {
	start, found := registry.Integer(serviceKey, "Start")
	return found && start != serviceDisabled
}

// Path is where the settings file is, and what the report calls it. A 32-bit hordwise reaches
// System32 as "Sysnative".
func Path() (path, shown string) {
	windows := os.Getenv("SystemRoot")
	shown = filepath.Join(windows, "System32", "ias", "ias.xml")
	if libfiles.Uses32BitView() {
		return filepath.Join(windows, "Sysnative", "ias", "ias.xml"), shown
	}
	return shown, shown
}

// Read reads the policies that are switched on, in the order that the server tries them.
func Read(path string) ([]Policy, error) {
	data, err := regularfile.ReadLimit(path, maxFile)
	if err != nil {
		return nil, err
	}
	return parse(bytes.NewReader(data))
}

// properties are those of one entry, by name. One can have several values.
type properties map[string][]string

// first is the first value of a property, or "".
func (p properties) first(name string) string {
	if len(p[name]) == 0 {
		return ""
	}
	return p[name][0]
}

// entry is a policy or a profile, as the file has it.
type entry struct {
	name   string
	values properties
}

func parse(from io.Reader) ([]Policy, error) {
	found, err := entries(from)
	if err != nil {
		return nil, err
	}
	on := slices.DeleteFunc(found[policies], func(e entry) bool { return e.values.first(enabled) == "0" })
	slices.SortStableFunc(on, func(a, b entry) int { return cmp.Compare(number(a.values.first(order)), number(b.values.first(order))) })

	read := []Policy{}
	for _, e := range on {
		i := slices.IndexFunc(found[profiles], func(p entry) bool { return p.name == e.values.first(profile) })
		if i < 0 {
			continue // the server cannot use it
		}
		p := found[profiles][i].values
		policy := Policy{Name: e.name, Allows: p.first(allows) == "1"}
		for _, value := range p[method] {
			policy.Methods = append(policy.Methods, number(value))
		}
		for _, value := range p[eapType] {
			// 16 bytes, the first of which is the number.
			if raw, err := hex.DecodeString(value); err == nil && len(raw) > 0 {
				policy.EAP = append(policy.EAP, int(raw[0]))
			}
		}
		for _, value := range p[eapSettings] {
			if thumbprint := certificate(value); thumbprint != "" && !slices.Contains(policy.Certificates, thumbprint) {
				policy.Certificates = append(policy.Certificates, thumbprint)
			}
		}
		read = append(read, policy)
	}
	return read, nil
}

// number reads a whole number, or gives 0.
func number(text string) int {
	value, _ := strconv.Atoi(text)
	return value
}

// certificate finds the certificate in the settings of a method of EAP. They start with the
// method's 16 bytes. A thumbprint comes after its own length, 20, at a multiple of 4 bytes. The rest
// differs between methods.
func certificate(settings string) string {
	raw, err := hex.DecodeString(settings)
	if err != nil {
		return ""
	}
	for at := 16; at+4+thumbprintSize <= len(raw); at += 4 {
		thumbprint := raw[at+4 : at+4+thumbprintSize]
		if binary.LittleEndian.Uint32(raw[at:]) == thumbprintSize && !bytes.Equal(thumbprint, make([]byte, thumbprintSize)) {
			return strings.ToUpper(hex.EncodeToString(thumbprint))
		}
	}
	return ""
}

// entries reads the entries of the two places. It goes through the file piece by piece, and passes
// over everything else, such as the secrets.
func entries(from io.Reader) (map[string][]entry, error) {
	found := map[string][]entry{}
	decoder := xmltext.NewDecoder(from)
	place := ""             // which of the two it is in
	path := []string{}      // the elements it is in, from the place down
	current := properties{} // those of the entry it is in
	property := ""          // the one that the text that comes next belongs to, or ""
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return found, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := token.(type) {
		case xml.StartElement:
			if place == "" {
				if t.Name.Local == policies || t.Name.Local == profiles {
					place = t.Name.Local
				}
				continue
			}
			path = append(path, t.Name.Local)
			switch { // Children > entry > Properties > property
			case len(path) == 2 && path[0] == "Children":
				current = properties{}
				found[place] = append(found[place], entry{name: nameOf(t), values: current})
			case len(path) == 4 && path[0] == "Children" && path[2] == "Properties" && slices.Contains(wanted, t.Name.Local):
				property = t.Name.Local
				current[property] = append(current[property], "")
			}
		case xml.CharData:
			if values := current[property]; property != "" {
				values[len(values)-1] += strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			property = ""
			switch {
			case place == "":
			case len(path) == 0:
				place = ""
			default:
				path = path[:len(path)-1]
			}
		}
	}
}

// nameOf is the entry's own name. The element's has other characters taken out.
func nameOf(t xml.StartElement) string {
	for _, attribute := range t.Attr {
		if attribute.Name.Local == "name" {
			return attribute.Value
		}
	}
	return t.Name.Local
}
