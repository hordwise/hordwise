package dotnet

import (
	"strings"
	"testing"

	"github.com/dernspur/dernspur/internal/data/report/dotnetreport"
	"github.com/dernspur/dernspur/internal/data/report/machinereport"
	"github.com/dernspur/dernspur/internal/subject"
)

// drawn is a Drawing that keeps what the section writes. Whatever it does not
// use is left to the embedded nil interface.
type drawn struct {
	subject.Drawing
	text *strings.Builder
}

func (d drawn) Heading(title string) { d.text.WriteString(title + "\n") }
func (d drawn) Explain(string)       {}
func (d drawn) Table(_ int, rows [][]string) {
	for _, row := range rows {
		d.text.WriteString(strings.Join(row, "|") + "\n")
	}
}
func (d drawn) Subheading(title string) { d.text.WriteString("== " + title + "\n") }
func (d drawn) NamedTable(indent int, names []string, rows [][]string) {
	d.Table(indent, append([][]string{names}, rows...))
}

// TestDraw checks the section, with a value that is set and some that are not.
func TestDraw(t *testing.T) {
	const four = "== Programs that run on .NET Framework 4\n"
	for _, test := range []struct {
		framework dotnetreport.Framework
		want      string
	}{
		{dotnetreport.Framework{Version: "4.8", Version35: true, Settings: []dotnetreport.Setting{
			{Runtime: runtime4, Programs: "64-bit", SystemDefaultTLSVersions: "1"}, {Runtime: runtime4, Programs: "32-bit", AppContextStrongCrypto: "1"},
			{Runtime: "v2.0.50727", Programs: "64-bit"}}},
			"Installed:|4.8, 3.5\n" + four + "SETTING|64-BIT PROGRAMS|32-BIT PROGRAMS\n" +
				"`SystemDefaultTlsVersions`|1|not set\n`SchUseStrongCrypto`|not set|1 (AppContext)\n" +
				"Effect|programs can use TLS 1.3 and ML-KEM, if SChannel allows them|programs can use TLS 1.3 and ML-KEM, if SChannel allows them\n" +
				"== Programs that run on .NET Framework 3.5\nSETTING|64-BIT PROGRAMS\n`SystemDefaultTlsVersions`|not set\n`SchUseStrongCrypto`|not set\n" +
				"Effect|these programs do not use TLS 1.3 or ML-KEM\n"},
		{dotnetreport.Framework{Version35: true}, "Installed:|3.5\n"},
		{dotnetreport.Framework{Version: "4.8"}, "Installed:|4.8\n"},
	} {
		d := drawn{text: &strings.Builder{}}
		Subject{}.Draw(&machinereport.Report{DotNet: &test.framework}, nil, nil, d)
		if got, want := d.text.String(), ".NET FRAMEWORK\n"+test.want; got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	}
}

// TestEffect: the effect names the newest programs that stay below TLS 1.3, and says if
// weak cryptography is allowed.
func TestEffect(t *testing.T) {
	const weak = ". Weak cryptography is allowed in the connections that they make"
	for _, test := range []struct{ version, system, strong, want string }{
		{"4.8", "", "", "programs built for 4.5.2 or older do not use TLS 1.3 or ML-KEM by default"},
		{"4.8", "0", "", "programs built for 4.5.2 or older do not use TLS 1.3 or ML-KEM by default"},
		{"4.8", "", "1", "programs can use TLS 1.3 and ML-KEM, if SChannel allows them"},
		{"4.8", "1", "", "programs can use TLS 1.3 and ML-KEM, if SChannel allows them"},
		{"4.8", "", "0", "programs built for 4.6.2 or older do not use TLS 1.3 or ML-KEM by default" + weak},
		{"4.8", "0", "0", "programs do not use TLS 1.3 or ML-KEM by default" + weak},
		{"4.7.2", "", "1", "programs built for 4.6.2 or older do not use TLS 1.3 or ML-KEM by default"},
		{"4.7.2", "0", "1", "programs do not use TLS 1.3 or ML-KEM by default"},
	} {
		if got := effectOf(test.version, dotnetreport.Setting{Runtime: runtime4, SystemDefaultTLSVersions: test.system, SchUseStrongCrypto: test.strong}); got != test.want {
			t.Errorf("%+v: %q", test, got)
		}
	}
}
