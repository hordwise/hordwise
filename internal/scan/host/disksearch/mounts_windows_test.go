package disksearch

import "testing"

// Windows.old (the previous system kept after an upgrade) and downloaded updates are left out of
// the search, with a reason that appears in the report.
func TestFoldersOfWindowsAreSkipped(t *testing.T) {
	skips := skipFolders(`C:\`)
	for _, folder := range []string{`C:\Windows.old`, `C:\Windows\SoftwareDistribution\Download`} {
		if skips[folder] == "" {
			t.Errorf("%s is not skipped; skips = %v", folder, skips)
		}
	}
}
