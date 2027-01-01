package certfiles

// The inventory's part of the disk search: noting the files to read.

import (
	"io/fs"

	"github.com/hordwise/hordwise/internal/data/containerpaths"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/scan/host/certificates"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
	"github.com/hordwise/hordwise/internal/scan/host/collectors/truststore"
	"github.com/hordwise/hordwise/internal/scan/host/keyfiles"
)

// Search notes the files whose names suit the inventory, to be read once the
// trust stores and the machine's certificates are known, or counts them as
// left out by where they are.
func (Collector) Search(_ *machinereport.Report, _ string, found collecting.Found) collecting.Search {
	return &search{found: found}
}

// search is the inventory's part of one disk search.
type search struct{ found collecting.Found }

// ByName never picks a file out: the files noted are also read by others.
func (*search) ByName(string, string, fs.DirEntry) collecting.Outcome { return collecting.Continue }

// Inspect looks at a regular file whose name suits the inventory.
func (s *search) Inspect(path, _ string, entry fs.DirEntry) {
	if !entry.Type().IsRegular() || !(certificates.MayBeCertificateFile(path) || keyfiles.MayBeKey(path)) {
		return
	}
	reason := ""
	switch {
	case truststore.MayBeBundle(path) || truststore.IsRubyGemsCertificate(path):
		reason = leftTrustLists
	case containerpaths.Top(path) != "":
		reason = leftContainers
	default:
		reason = LeftOutByFolder(path)
	}
	if reason != "" {
		s.found.Note(leftOutTopic+collecting.Topic(reason), path)
		return
	}
	s.found.Note(FileTopic, path)
}

// Finish has nothing to do.
func (*search) Finish() {}
