package layout

import (
	"slices"
	"strings"

	"github.com/dernspur/dernspur/internal/data/report/judgement"
	"github.com/dernspur/dernspur/internal/subject"
)

// SelfSignedReason is why the signature of a self-signed certificate is not judged.
const SelfSignedReason = "self-signed, which does not show who issued the certificate"

// KeyAndSignatureCell is the verdict cell of a certificate: its key's verdict and its
// signature's, as one when they agree. A signature that was not judged is left out. The
// reasons name what they are about ("DSA: no longer approved for making signatures", "SHA-1:
// no longer safe for signatures"), as the reader could not tell otherwise whether each is
// about the key or the signature.
func KeyAndSignatureCell(key, signature judgement.Verdict, d subject.Drawing) string {
	if signature.Classification == "" || signature.Classification == key.Classification {
		// The key's reasons, then those of the signature's that the key's do
		// not give already.
		reasons := []string{}
		for _, reason := range slices.Concat(namedReasons(key, nil, d), namedReasons(signature, d.ExtraReasons(key), d)) {
			if !slices.Contains(reasons, reason) {
				reasons = append(reasons, reason)
			}
		}
		return d.ClassCell(key.Classification, reasons)
	}
	return d.CellList("key "+d.ClassCell(key.Classification, namedReasons(key, nil, d)),
		"signature "+d.ClassCell(signature.Classification, namedReasons(signature, nil, d)))
}

// namedReasons is d.ExtraReasons with the names of the algorithms each reason is about,
// without the reasons that were given already. A reason that starts with the name itself
// ("RSA key too small") does not repeat it.
func namedReasons(v judgement.Verdict, given []string, d subject.Drawing) []string {
	extra, named := d.ExtraReasons(v), []string{}
	for _, reason := range v.Reasons {
		if slices.Contains(extra, reason.Text) && !slices.Contains(given, reason.Text) {
			if namesItself(reason) {
				named = append(named, reason.Text)
			} else {
				named = append(named, reason.String())
			}
		}
	}
	return named
}

// namesItself says whether a reason's own words start with the kind of algorithm it is
// about: "RSA key too small", for RSA-1024.
func namesItself(reason judgement.Reason) bool {
	return slices.ContainsFunc(reason.Primitives, func(name string) bool {
		kind, _, _ := strings.Cut(name, "-")
		return strings.HasPrefix(reason.Text, kind+" ")
	})
}

// WithoutEmptyColumns leaves out the columns of a table that have no cell with anything in
// it. The first row is the headings.
func WithoutEmptyColumns(rows [][]string) [][]string {
	kept := make([][]string, len(rows))
	for column := range rows[0] {
		if !slices.ContainsFunc(rows[1:], func(row []string) bool { return row[column] != "" }) {
			continue
		}
		for i, row := range rows {
			kept[i] = append(kept[i], row[column])
		}
	}
	return kept
}
