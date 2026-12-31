package sshreport

import "slices"

// Why a client's greeting (its SSH banner) did not come, as the problems of its
// report say it.
const (
	noGreeting       = "Hordwise did not receive the client's SSH greeting, as the client "
	ClientClosed     = noGreeting + "closed the connection"
	ClientSilent     = noGreeting + "sent nothing in time"
	ClientSentOthers = noGreeting + "sent something else"
)

// SentNothing says whether a client sent nothing at all.
func SentNothing(report *ClientReport) bool {
	return slices.Contains(report.Problems, ClientClosed) || slices.Contains(report.Problems, ClientSilent)
}
