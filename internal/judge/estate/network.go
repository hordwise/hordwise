package estate

// This file answers for what was seen on the network: a server scan, or a
// client that connected in listening mode.

import (
	"github.com/dernspur/dernspur/internal/data/report/netreport"
	"github.com/dernspur/dernspur/internal/subject"
)

// clientItem answers for a client, from what it offered.
func clientItem(subjects subject.Set, client *netreport.Client) Item {
	item := Item{ProtocolName: netreport.ProtocolLabel(client.Protocol)}
	item.Summary = subjects.ClientSummary(client)
	answer, why := Unknown, "Dernspur could not read what the client offered"
	// The protocols that are subjects answer for themselves.
	for _, s := range subjects.Clients {
		if s.Present(client) {
			answered := s.Readiness(client)
			answer, why = answered.Answer, answered.Why
			if answered.Service != "" {
				item.ProtocolName = answered.Service
			}
			break
		}
	}
	item.Answer, item.Reasons = answer, plainLines(why)
	if client.TLS != nil {
		item.AskedFor = client.TLS.ServerNameRequested
	}
	return item
}
