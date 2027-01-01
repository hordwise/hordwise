package regularfile

import (
	"errors"
	"runtime"
	"testing"
)

func TestIsNetwork(t *testing.T) {
	for path, want := range map[string]bool{
		`\\192.0.2.1\share\a`: true, `//192.0.2.1/share/a`: true, `\/192.0.2.1\share`: true, `\\?\UNC\192.0.2.1\share`: true,
		`\\.\pipe\x`: true, `\??\UNC\192.0.2.1\share`: true, `\\`: true, `\\?\GLOBALROOT\Device\Mup\x`: true,
		`C:\Windows`: false, `\Windows`: false, `/etc/x`: false, `a\\b`: false, ``: false, `\\?\C:\long`: false, `\\?\Volume{1}\a`: false, `\??\C:\a`: false,
	} {
		if isNetwork(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}

func TestNetworkIsRefused(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows has such paths")
	}
	// Were any of these looked at, Windows would take seconds to find nobody there.
	const file = `\\192.0.2.1\share\folder\a`
	_, stat := Stat(file)
	_, open := Open(file)
	_, dir := ReadDir(file)
	_, names := Names(file)
	for _, err := range []error{stat, open, dir, names, Check(file)} {
		if !errors.Is(err, ErrNetwork) {
			t.Errorf("got %v", err)
		}
	}
	AllowNetwork([]string{`//192.0.2.1/Share/folder/`, `C:\x`})
	defer AllowNetwork(nil)
	for path, refused := range map[string]bool{file: false, `\\192.0.2.1\share\folder`: false, `\\192.0.2.1\share\folder2`: true, `\\192.0.2.1\share\folder\..\b`: true, `\\192.0.2.2\share\folder\a`: true} {
		if err := notOnNetwork(path); (err != nil) != refused {
			t.Errorf("%s: %v", path, err)
		}
	}
}
