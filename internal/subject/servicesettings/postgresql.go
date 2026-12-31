package servicesettings

// PostgreSQL. Unlike the web servers', its default itself rules post-quantum key
// exchange out, so what an unset setting does is in the report too, with the server's
// version.

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/opensslrules"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/servicerules"
	"github.com/hordwise/hordwise/internal/util/vercmp"
)

var postgreSQL = service{
	names:   []string{servicereport.PostgreSQL},
	ciphers: listIn("ssl_ciphers"),
	groups:  groupsIn("ssl_groups"),
	oneSet:  true,
	restriction: func(s servicereport.Setting, _ []servicereport.Setting) (why, fix string) {
		const set18 = "set `ssl_groups = 'X25519MLKEM768:SecP256r1MLKEM768:prime256v1'`"
		const only35 = " (OpenSSL before 3.5 does not know ML-KEM, and PostgreSQL will not start)"
		switch s.Name {
		case "ssl_ecdh_curve":
			major := vercmp.Major(s.Version)
			if major >= 18 && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with OpenSSL 3.5 or later, " + set18 + only35
			}
			if major > 0 && major < 18 {
				return "is a single classical curve, and PostgreSQL before 18 cannot be given an ML-KEM group", "upgrade to PostgreSQL 18 or later with OpenSSL 3.5 or later, and " + set18
			}
			// A classical curve rules it out whatever the version.
			if major == 0 && !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with PostgreSQL 18 and OpenSSL 3.5, or later, " + set18 + only35
			}
		case "ssl_groups":
			if !opensslrules.AllowsMLKEM(s.Value) {
				return noMLKEM, "with OpenSSL 3.5 or later, " + set18 + only35
			}
		case "ssl_max_protocol_version":
			if slices.Contains(servicerules.BelowTLS13, strings.ToLower(s.Value)) {
				return noTLS13, "set it to `TLSv1.3`, or remove the line"
			}
		}
		return "", ""
	},
	versions: func(s servicereport.Setting) []string {
		if s.Name == "ssl_min_protocol_version" {
			return []string{s.Value}
		}
		return nil
	},
}
