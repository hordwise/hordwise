package certificates

import "github.com/hordwise/hordwise/internal/scan/host/npsconf"

// radiusPort is the UDP port that a RADIUS server answers logins on.
const radiusPort = 1812

// radiusBindings gives one binding for each policy of Windows' RADIUS server and certificate chosen
// in it. file is the settings file, for the report.
func radiusBindings(policies []npsconf.Policy, file string) []WindowsBinding {
	bindings := []WindowsBinding{}
	for _, policy := range policies {
		for _, thumbprint := range policy.Certificates {
			bindings = append(bindings, WindowsBinding{Service: "RADIUS (Network Policy Server)", Where: file + " (policy " + policy.Name + ")",
				Thumbprint: thumbprint, Port: radiusPort, UDP: true})
		}
	}
	return bindings
}
