package namedfiles

import (
	"errors"
	"runtime"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/scan/host/collecting"
)

// The programs are read once however many ask, and only for this machine itself.
func TestReadOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nothing is read on Windows")
	}
	defer func(was func([]processreport.StartSetting) (processreport.Result, error)) { read = was }(read)
	times := 0
	result, failure := processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/sshd", Settings: map[string]string{"sshd -f": `["/s/two"]`}}}}, error(nil)
	read = func([]processreport.StartSetting) (processreport.Result, error) {
		times++
		return result, failure
	}
	work := collecting.NewWorkspace()
	if got := Here(work, t.TempDir()); len(got) != 0 || times != 0 {
		t.Errorf("another folder's files are not this machine's: %v, read %d times", got, times)
	}
	for range 2 {
		if got := Here(work, "/")["OpenSSH"]; len(got) != 1 || got[0].Files[0] != "/s/two" {
			t.Errorf("got %v", got)
		}
	}
	if times != 1 {
		t.Errorf("read %d times", times)
	}
	failure = errors.New("no")
	if got := Here(collecting.NewWorkspace(), "/"); len(got) != 0 {
		t.Errorf("the programs could not be read: %v", got)
	}
}
