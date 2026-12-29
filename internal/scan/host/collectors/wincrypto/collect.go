// Package wincrypto reads Windows' own cryptography, for the host scan
// ("dernspur host") on Windows:
//
//   - the system files that hold it, with their versions: CNG ("Cryptography
//     API: Next Generation", bcrypt.dll and bcryptprimitives.dll, with the
//     kernel's copy cng.sys), its key storage (ncrypt.dll), SChannel
//     (schannel.dll and its CNG provider ncryptsslp.dll), the older
//     CryptoAPI providers (rsaenh.dll, dssenh.dll) and the certificate
//     functions (crypt32.dll). They are updated with Windows, so their
//     versions follow the Windows build and update;
//   - the public-key algorithms CNG offers, asked from CNG itself, which
//     shows directly whether this Windows has ML-KEM and ML-DSA (added to
//     CNG in Windows 11 24H2 and Windows Server 2025 updates).
//
// Nothing is changed, and no keys are made: CNG is only asked for its
// list. The Windows code is in wincrypto_windows.go; on other systems
// there is nothing to report. subject/wincrypto draws what was read.
package wincrypto

import (
	"runtime"

	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/data/report/windowsreport"
	"github.com/dernspur/dernspur/internal/scan/host/collecting"
	"github.com/dernspur/dernspur/internal/scan/host/problem"
)

// SystemFile is one of Windows' cryptography files.
type SystemFile struct {
	Name        string // "bcryptprimitives.dll"
	Path        string
	Version     string // the file version, "10.0.26100.33648"
	Description string // Microsoft's description, "Windows Cryptographic Primitives Library"
	Role        string // what it does, in plain words (systemFiles in wincrypto_windows.go)
}

// Algorithm is one public-key algorithm CNG offers.
type Algorithm struct {
	Name string // as CNG names it: "RSA", "ECDH_P256", "ML-KEM"
	Kind string // "key agreement", "signature", "encryption", "key encapsulation"
}

// Collector reads Windows' cryptography files and CNG's algorithms. It holds nothing.
type Collector struct{}

var _ collecting.Collecting = Collector{}

// Collect lists the system files and CNG's algorithms. On other systems
// than Windows there is nothing, and the report has no such part.
func (Collector) Collect(report *machinereport.Report, root string, _ *collecting.Workspace) {
	if runtime.GOOS != "windows" {
		return
	}
	files, problems := SystemFiles()
	algorithms, err := Algorithms()
	record(report, files, problems, algorithms, err)
}

// record puts what was read in the report. problems and err are what could
// not be read. It is apart from Collect so that any system can test it.
func record(report *machinereport.Report, files []SystemFile, problems []string, algorithms []Algorithm, err error) {
	report.Problems = append(report.Problems, problems...)
	windowsCrypto := &windowsreport.Crypto{SystemFiles: []windowsreport.File{}, CNGAlgorithms: []windowsreport.CNGAlgorithm{}}
	for _, f := range files {
		windowsCrypto.SystemFiles = append(windowsCrypto.SystemFiles, windowsreport.File{
			Name: f.Name, Path: f.Path, Version: f.Version, Description: f.Description, Role: f.Role})
	}
	if err != nil {
		report.Problems = append(report.Problems, problem.CouldNot("list CNG's algorithms", err))
	}
	for _, a := range algorithms {
		windowsCrypto.CNGAlgorithms = append(windowsCrypto.CNGAlgorithms, windowsreport.CNGAlgorithm{Name: a.Name, Kind: a.Kind})
	}
	report.WindowsCrypto = windowsCrypto
}
