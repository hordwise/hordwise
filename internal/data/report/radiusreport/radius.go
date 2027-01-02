// Package radiusreport is what the reports hold about Windows' RADIUS server (Network Policy Server),
// which decides who may log in to Wi-Fi, VPNs and network equipment: its policies, and how each lets
// people prove who they are.
package radiusreport

import (
	"fmt"
	"slices"

	"github.com/hordwise/hordwise/internal/data/report/settingreport"
)

// Server is the RADIUS server of a machine.
type Server struct {
	// File is its settings file. Its secrets are never read into the report.
	File string `json:"file"`
	// Policies are those that are switched on, in the order that the server tries them.
	Policies []Policy `json:"policies"`
}

// Policy is one network policy: whom it is for is not reported.
type Policy struct {
	Name string `json:"name"`
	// Allows is true if the policy lets people in who log in well. One that does not turns everyone
	// away, except a user whose own account allows it.
	Allows bool `json:"allows"`
	// Methods are the ways of logging in that it accepts, each with the cryptography of its own. One
	// that works inside TLS has none.
	Methods []settingreport.Algorithm `json:"methods"`
	// Certificates are the SHA-1 thumbprints of those chosen for the methods that use TLS.
	Certificates []string `json:"certificates"`
}

// PartMethod is the part of the report that has verdicts.
const PartMethod = "radius_method"

// The ways of logging in that use TLS, and so the server's certificate.
const (
	eapTLS  = "EAP-TLS (a certificate)"
	eapTTLS = "EAP-TTLS"
	eapPEAP = "PEAP"
	eapFAST = "EAP-FAST"
)

// NoLogin is the setting that lets a client in without one.
const NoLogin = "No login"

// authentication are the numbers of the settings (NP-Authentication-Type). RADIUS hides a PAP
// password with MD5, and the others make a reply from the password. 9 and 10 are MS-CHAP with an
// expired password, which can then be changed. 5 is EAP, which has a list of its own.
var authentication = map[int]settingreport.Algorithm{
	1:  {Name: "PAP", Primitives: []string{"MD5"}},
	2:  {Name: "CHAP", Primitives: []string{"MD5"}},
	3:  {Name: "MS-CHAP", Primitives: []string{"DES"}},
	4:  {Name: "MS-CHAP v2", Primitives: []string{"DES"}},
	7:  {Name: NoLogin, Primitives: []string{}},
	9:  {Name: "MS-CHAP", Primitives: []string{"DES"}},
	10: {Name: "MS-CHAP v2", Primitives: []string{"DES"}},
}

// EAP is the number of the setting that allows the methods of the second list.
const EAP = 5

// eap are the numbers of the methods of EAP, as registered with IANA.
var eap = map[int]settingreport.Algorithm{
	4:  {Name: "EAP-MD5", Primitives: []string{"MD5"}},
	13: {Name: eapTLS, Primitives: []string{}},
	21: {Name: eapTTLS, Primitives: []string{}},
	25: {Name: eapPEAP, Primitives: []string{}},
	26: {Name: "EAP-MS-CHAP v2", Primitives: []string{"DES"}},
	43: {Name: eapFAST, Primitives: []string{}},
}

// Method is the way of logging in with this number, and EAPMethod the same for EAP. One that is not
// known is named by its number.
func Method(number int) settingreport.Algorithm {
	return named(authentication, number, "Login type %d")
}

func EAPMethod(number int) settingreport.Algorithm { return named(eap, number, "EAP type %d") }

func named(from map[int]settingreport.Algorithm, number int, otherwise string) settingreport.Algorithm {
	found, known := from[number]
	if !known {
		return settingreport.Algorithm{Name: fmt.Sprintf(otherwise, number), Primitives: []string{}}
	}
	found.Primitives = slices.Clone(found.Primitives)
	return found
}

// UsesTLS says whether a method works inside TLS.
func UsesTLS(method string) bool {
	return slices.Contains([]string{eapTLS, eapTTLS, eapPEAP, eapFAST}, method)
}

// AllPrimitives lists every building block that the report can name. A test checks that the
// built-in policy covers them.
func AllPrimitives() []string { return []string{"MD5", "DES"} }
