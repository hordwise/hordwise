package scanner

// This file says what scans each protocol, beside plain TLS and STARTTLS.
//
// Each protocol is a package under scan/protocols, which fills in a part of the report. How
// that part is judged and drawn is for the subject of the same name (package subject), which a
// scan knows nothing of.

import (
	"github.com/dernspur/dernspur/internal/scan/protocol"
	"github.com/dernspur/dernspur/internal/scan/protocols/dtls"
	"github.com/dernspur/dernspur/internal/scan/protocols/ike"
	"github.com/dernspur/dernspur/internal/scan/protocols/openvpn"
	"github.com/dernspur/dernspur/internal/scan/protocols/oracle"
	"github.com/dernspur/dernspur/internal/scan/protocols/pptp"
	"github.com/dernspur/dernspur/internal/scan/protocols/quic"
	"github.com/dernspur/dernspur/internal/scan/protocols/ssh"
	"github.com/dernspur/dernspur/internal/scan/protocols/vnc"
)

// carriers are the protocols whose scan fills in a TLS report. They have no part of
// the report of their own, as the TLS subject judges and draws what they find.
var carriers = protocol.Carriers{
	openvpn.Carrier{},
	quic.Carrier{},
	dtls.Carrier{},
}

// scans are the protocols with a part of the report of their own. The order is that of the
// protocols in the help and in messages.
var scans = protocol.Scannings{
	vnc.Scanning{},
	ssh.Scanning{},
	ike.Scanning{},
	oracle.Scanning{},
	pptp.Scanning{},
}
