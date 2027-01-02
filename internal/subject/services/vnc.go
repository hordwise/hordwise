package services

// This file is about the VNC servers among the listening services. A VNC server offers ways to log in
// ("security types"), some of which use TLS. Each type is judged as a network scan judges it (package
// subject/vnc), and has a row in a table of its own, as a type is no TLS version or group.

import (
	"slices"
	"strings"

	"github.com/hordwise/hordwise/internal/data/report/judgement"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/vncreport"
	"github.com/hordwise/hordwise/internal/judge/tlsanswer"
	"github.com/hordwise/hordwise/internal/subject"
	"github.com/hordwise/hordwise/internal/subject/vnc"
	"github.com/hordwise/hordwise/internal/util/wording"
)

// asScanned is a VNC server's answer as a network scan reports it, which is what package subject/vnc reads.
func asScanned(s servicereport.Service, trust judgement.Trust) *netreport.Service {
	return &netreport.Service{VNC: s.VNC, TLS: s.TLS, Trust: trust}
}

// answerOf is how ready a service that answered is.
func answerOf(s servicereport.Service, trust judgement.Trust) subject.Answer {
	if s.VNC != nil {
		return vnc.Subject{}.Readiness(asScanned(s, trust))
	}
	return tlsanswer.Answer(trust, s.TLS)
}

// countsForTLS says whether a service has a part in the machine's answer about TLS. A VNC server without
// TLS has none, as with a web server without it: its row in the table says that it is not ready.
func countsForTLS(s servicereport.Service) bool {
	return s.TLS != nil || s.VNC != nil && vncreport.OffersTLS(s.VNC.SecurityTypes)
}

// typeItem names a security type of one service, for its verdict: the key of the same type can have
// another size elsewhere.
func typeItem(s entry, t vncreport.TypeReport) string { return label(s) + ": " + t.Name }

// judgingTypes gathers the findings about a VNC server's security types with the service's others, and
// keeps the verdict of each type under the service's name.
type judgingTypes struct {
	*serviceFindings
	about entry
}

func (j judgingTypes) Judge(part, item string, verdict judgement.Verdict) {
	j.host.Judge(part, label(j.about)+": "+item, verdict)
}

// drawVNC writes the table of what the VNC servers offer, if there are any, with what the scan says of them.
func drawVNC(services []entry, v *judgement.Report, d subject.Drawing) {
	rows, sized := [][]string{}, false
	remarks, ports := []string{}, map[string][]string{} // the ports that each problem or note is about
	for _, s := range services {
		if s.VNC == nil {
			continue
		}
		for _, t := range s.VNC.SecurityTypes {
			judged := v.Of(vncreport.PartSecurityType, typeItem(s, t))
			size, verdict := vnc.TypeCells(t, judged, s.TLS != nil, d)
			if vncreport.UsesScannedTLS(t) && s.TLS != nil && judged.Classification == "" {
				verdict = "see its TLS"
			}
			sized = sized || t.HasKey()
			rows = append(rows, []string{where(s), t.Name, size, verdict})
		}
		for _, remark := range slices.Concat(s.VNC.Problems, s.VNC.Notes) {
			if ports[remark] == nil {
				remarks = append(remarks, remark)
			}
			ports[remark] = append(ports[remark], where(s))
		}
	}
	if len(rows) == 0 {
		return
	}
	d.Subheading("Ways to log in to VNC")
	d.Explain("This table shows the ways to log in (security types) that each VNC server offers. A viewer can choose any of them.")
	columns := []string{"PORT", "NAME", "KEY SIZE", d.VerdictColumn()}
	if !sized {
		columns = slices.Delete(columns, 2, 3)
		for i := range rows {
			rows[i] = slices.Delete(rows[i], 2, 3)
		}
	}
	d.NamedTable(2, columns, rows)
	for _, remark := range remarks {
		start := "Port "
		if len(ports[remark]) > 1 {
			start = "Ports "
		}
		d.Note(start + wording.List(ports[remark]) + ": " + strings.TrimSuffix(remark, ".") + ".")
	}
}
