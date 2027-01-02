// Package vpnreport is the part of a machine's report about its VPNs: the
// IPsec connections, the WireGuard tunnels, Windows' VPN server and the software.
package vpnreport

import (
	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/settingreport"
)

// Settings is what the machine's VPN settings say.
type Settings struct {
	IPsec     []IPsecConnection `json:"ipsec"`
	WireGuard []WireGuardTunnel `json:"wireguard"`
	// NotRead lists settings files or folders that exist but could not be
	// read (usually because only root may), so some may be missing.
	NotRead []string `json:"not_read"`
	// WindowsServer is Windows' own VPN server; nil if it is not set up.
	WindowsServer *WindowsServer `json:"windows_server,omitempty"`
}

// WindowsServer is the VPN server that is part of Windows, Routing and Remote Access (RRAS).
type WindowsServer struct {
	// Running says whether the service ran during the scan. One that does not is still
	// listed if it is not disabled, as it can be started at any time.
	Running bool `json:"running"`
	// Types are all four types of VPN, those that are off too.
	Types []WindowsVPNType `json:"types"`
}

// The types of VPN that Windows' server has.
const (
	TypeIKEv2 = "IKEv2"
	TypeSSTP  = "SSTP"
	TypeL2TP  = "L2TP"
	TypePPTP  = "PPTP"
)

// WindowsVPNType is one type of VPN of Windows' server.
type WindowsVPNType struct {
	Name string `json:"name"` // TypeIKEv2 and the others
	On   bool   `json:"on"`
	// EncryptionLevel is what the server asks of the traffic's encryption (IKEv2 and L2TP):
	// "none", "optional" (Windows' default), "required" or "maximum".
	EncryptionLevel string `json:"encryption_level,omitempty"`
	// CustomPolicy is the one policy allowed, if an administrator has set one. Without
	// it Windows' own default ones apply.
	CustomPolicy *WindowsIPsecPolicy `json:"custom_policy,omitempty"`
	// TLSElsewhere says that the server does not use TLS itself, as another machine in front
	// of it does (SSTP).
	TLSElsewhere bool `json:"tls_elsewhere"`
}

// WindowsIPsecPolicy is how the two sides set up a connection (IKE). Windows' names are
// written as those that a network scan of IKE gives.
type WindowsIPsecPolicy struct {
	KeyEstablishment ikereport.AlgorithmReport `json:"key_establishment"`
	Encryption       string                    `json:"encryption"`
	Integrity        string                    `json:"integrity"`
}

// What Program.MLKEMSetting says.
const (
	On  = "on"
	Off = "off"
)

// Program is VPN software found on the machine: what it is, which
// version, and the daemon that runs it.
type Program struct {
	Name string `json:"name"` // "strongSwan", "Libreswan", "Tailscale" or "NetBird"
	// Version is the software's own version ("5.4.2"), from its package.
	// Empty if no package was found (built from source).
	Version string `json:"version,omitempty"`
	// Program is the daemon's file, which a running program is seen to use.
	// Empty if only the package was found.
	Program string `json:"program,omitempty"`
	// MLKEMSetting is On or Off if the running program was told to use ML-KEM or not to
	// (NetBird), "" if nothing says.
	MLKEMSetting string `json:"mlkem_setting,omitempty"`
}

// IPsecConnection is one strongSwan or Libreswan connection.
type IPsecConnection struct {
	Software   string `json:"software"` // "strongSwan" or "Libreswan"
	Name       string `json:"name"`
	File       string `json:"file"`
	IKEVersion string `json:"ike_version"` // "IKEv2", "IKEv1", "IKEv1 or IKEv2"

	// Proposals are the IKE proposals as written; empty if not set, so the
	// program's default ones apply. ProposalsSetIn is the file they come
	// from (Red Hat's crypto policy file, for example).
	Proposals      string `json:"proposals,omitempty"`
	ProposalsSetIn string `json:"proposals_set_in,omitempty"`
	// AddsDefault: strongSwan's ipsec.conf adds its default proposals to a
	// list that does not end with "!".
	AddsDefault  bool     `json:"adds_default_proposals"`
	ESPProposals []string `json:"esp_proposals"`

	// KeyEstablishment are the key exchanges the proposals name, classified, as
	// a network scan of IKE reports them (with their IANA number).
	KeyEstablishment []ikereport.AlgorithmReport `json:"key_establishment"`
	// PostQuantum and Why are worked out from the
	// fields above, and records leave them out (Report.Facts).
	PostQuantum string `json:"-"` // "yes", "no"
	Why         string `json:"-"`
}

// WireGuardTunnel is one WireGuard tunnel.
type WireGuardTunnel struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Source string `json:"source"` // "wg-quick", "systemd-networkd", "NetworkManager"
	Peers  int    `json:"peers"`
	// PeersWithPresharedKey counts the peers with a pre-shared key, and
	// PeersKeyElsewhere those whose key is kept outside the file.
	PeersWithPresharedKey int `json:"peers_with_preshared_key"`
	PeersKeyElsewhere     int `json:"peers_preshared_key_elsewhere"`

	KeyEstablishment []settingreport.Algorithm `json:"key_establishment"` // X25519, always
	// PostQuantum and Why are worked out from the peer counts, and records
	// leave them out (Report.Facts).
	PostQuantum string `json:"-"` // "yes", "no", "unknown"; "" with no peers
	Why         string `json:"-"`
}

// The names the policy's verdicts use for these (judgement.Item.Part), and in
// each comment what the item is.
const (
	// The algorithm's name, for each of the ways a connection can use it, as the verdicts
	// differ: alone, as a fallback behind ML-KEM, and as half of a required hybrid.
	PartVPNKex         = "vpn_ipsec_key_establishment"
	PartVPNKexFallback = "vpn_ipsec_key_establishment_fallback"
	PartVPNKexHybrid   = "vpn_ipsec_key_establishment_hybrid"

	// The algorithm's name, for a tunnel where every peer has a pre-shared key and for
	// any other. A tunnel with no peers is not judged.
	PartWireGuardKex          = "wireguard_key_establishment"
	PartWireGuardKexPreshared = "wireguard_key_establishment_preshared"

	// The protocol's name ("PPTP"), for one that is judged as a whole. Windows' server.
	PartVPNProtocol = "vpn_protocol"
)

// LibreswanPackage is the name of the package that Libreswan comes in.
const LibreswanPackage = "libreswan"
