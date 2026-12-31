package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Each command takes only its own options, and a command line that would not
// do what it says is refused with exit code 2 before anything is scanned.
func TestRefusedCommandLines(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, c := range []struct {
		line string
		want string // part of the message
	}{
		// options belonging to other commands
		{"report --sni x", "the option --sni does not exist"},
		{"report --save x", "the option --save does not exist"},
		{"host --sni x", "the option --sni does not exist"},
		{"listen :0 --openvpn-key k", "--openvpn-key: could not read k: "},
		{"listen :0 --sni x", "the option --sni does not exist"},
		{"scan --count 2 example.com 443", "the option --count does not exist"},
		{"example.com 443 --name web01", "the option --name does not exist"},
		{"policy write --format html", "the option --format does not exist"},
		{"version --compact", "the option --compact does not exist"},
		// one dash, and short forms: there are none but -h
		{"-report html example.com 443", `"report" is a command, and is written with no dash`},
		{"-sni x example.com 443", "Use --sni, with two dashes"},
		{"-format=html example.com 443", "Use --format, with two dashes"},
		{"host -format html", "Use --format, with two dashes"},
		{"host -sni x", "the option -sni does not exist"}, // not an option of this command
		{"-listen :8443", "\"listen\" is a command"},
		{"-host", "\"host\" is a command"},
		{"-nonsense", "the option -nonsense does not exist"},
		{"-v", "the option -v does not exist"},
		// combinations that would do nothing or contradict each other
		{"example.com 443 --compact", "--compact works only with"},
		{"report --format html --compact", "--compact works only with"},
		{"example.com 443 --format json --warning off", "--warning cannot be used with --format json"},
		{"example.com 443 --warning off", "--warning works only with a full report"},
		{"host --format text --warning fixed", "--warning works only with a full report"},
		{"listen :8443 --warning random", "--warning works only with a full report"},
		{"report --format csv --warning fixed", "--warning cannot be used with --format csv"},
		{"report --format html --warning ofr", "Use random, fixed or off"},
		{"report --format html --warning=", "--warning needs"},
		{"scan example.com 443 --parallel 2", "--parallel works only with --targets"},
		{"scan --targets t.txt example.com 443", "Give one or the other"},
		{"host --save x --no-save", "cannot be used together"},
		{"host --save none", "use --no-save"},
		{"host --save=", "needs a file name"},
		{"host --save - --format json", "leave --full and --format out"},
		{"host --save - --full", "leave --full and --format out"},
		{"report --full --format csv", "--full gives the full reports"},
		{"report --name web01 --format csv", "cannot be written as CSV"},
		{"report --name=", "--name needs the name"},
		// values
		{"example.com 443 --format csv", "csv is only for the overview"},
		{"example.com 443 --quic-check maybe", "--quic-check must be on or off"},
		{"example.com 443 --redirect-check maybe", "--redirect-check must be"},
		{"example.com 443 --timeout 0s", "--timeout needs"},
		{"scan --targets t.txt --parallel 0", "--parallel must be at least 1"},
		{"listen :0 --count -1", "--count cannot be negative"},
		{"listen :0 --protocol nonsense", "listening mode does not support the protocol \"nonsense\". Use one of auto, tls"},
		// the words
		{"hots", "is not a command. To scan a service, give its host and port, as in \"example.com 443\"."},
		{"help hots", "there is no command \"hots\".\nFor help, run: hordwise --help"},
		{"help policy hots", "there is no command \"policy hots\""},
		{"scan example.com", "\"example.com\" has no port. Give both a host and a port, as in \"example.com 443\"."},
		{"scan ::1", "\"::1\" has no port"},
		{"scan a:b:c", "could not read"},
		{"scan example.com 443 --sni", "--sni needs a value"},
		{"scan example.com 443 --timeout abc", "--timeout must be a length of time, such as 10s or 1m30s, not \"abc\""},
		{"scan --targets t --parallel x", "--parallel must be a whole number, not \"x\""},
		{"host --full=maybe", "--full must be true or false, not \"maybe\""},
		{"scan --targets none.txt", "could not read none.txt: "},
		{"example.com 443 --policy none.json", "error: could not read none.json: "},
		{"scan", "give a host and a port"},
		{"--timeout 3s", "give a host and a port"},
		{"example.com --policy missing.json 443", "missing.json"},
		{"host example.com", "takes no host or port. To scan a service, leave out the word host: hordwise example.com 443"},
		{"listen", "give the one address"},
		{"report a.jsonl b.jsonl", "one results file"},
		{"policy wrte", "Use \"policy write\" or"},
		{"version x y", `"x y" is not needed. Run "hordwise version" on its own`},
		{"licenses x", `"x" is not needed. Run "hordwise licences" on its own`},
		{"completion bash x", `"x" is not needed. Run "hordwise completion bash" on its own`},
		{"completion bogus", `there is no script for "bogus". Use bash, zsh, fish or powershell`},
		{"policy check only-one", "give your policy file and then a results file"},
		{"policy check strict results.jsonl", "strict is a built-in policy"},
		{"nmap-to-list", "give the nmap XML file"},
		{"example.com nonsense-port", "not a port"},
		{"example.com 99999", "not a port"},
		{"example.com 0", "not a port"},
		{"[] 443", "there is no host before the port"},
		{"example.com 443 --protocol nonsense", "the protocol \"nonsense\" is unknown. Use one of auto, tls"},
		{"example.com 443 --openvpn-key missing.key", "--openvpn-key: "},
		{"scan --targets missing.txt", "missing.txt"},
		{"example.com 443 --policy missing.json", "missing.json"},
		{"listen example.com", "such as :8443"},
		{"listen :99999", "\"99999\" is not a port"},
		{"listen :0 --timeout 0s", "--timeout needs"},
		{"listen :0 --format csv", "cannot be used for listening"},
		{"listen :0 --policy missing.json", "missing.json"},
		{"listen :0 --save x --no-save", "cannot be used together"},
		{"report --format nonsense", "Use --format text, json"},
		{"report --policy missing.json", "missing.json"},
		{"policy write mine", "standard or strict"},
		{"policy write standard strict", "standard or strict"},
		{"policy check missing.json results.jsonl", "missing.json"},
		{"host --format csv", "cannot be used for hordwise host"},
		{"host --policy missing.json", "missing.json"},
		// Folders that would make the scan one of nothing, or of everything.
		{"host --search-path=", "--search-path needs a folder"},
		{"host --search-path ,", "--search-path needs a folder"},
		{"host --search-path nosuch", "which does not exist"},
	} {
		var code int
		message := errorOutput(t, func() { code = run(strings.Fields(c.line)) })
		if code != 2 || !strings.Contains(message, c.want) || !strings.Contains(message, "--help") {
			t.Errorf("%q: exit code %d, message %q; want 2 and %q", c.line, code, message, c.want)
		}
	}
	if files, _ := os.ReadDir("."); len(files) != 0 {
		t.Errorf("a refused command line made %d files", len(files))
	}
}

// Something that fails while doing what was asked ends with exit code 1, and
// does not send the reader to the help.
func TestFailures(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("mine.json", []byte(`{"name": "Mine", "extends": "strict"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// In this order: the scan leaves a results file behind.
	for _, c := range []struct{ line, want string }{
		{"report", "there is no hordwise.jsonl in this folder"},
		{"report missing.jsonl", "could not read missing.jsonl: "},
		{"report .", "could not read .: "},
		{"nmap-to-list missing.xml", "could not read missing.xml: "},
		{"nmap-to-list .", "could not read .: "},
		{"report --name web01 x.json", "x.json"},
		{"127.0.0.1 1", "127.0.0.1"},
		{"policy check mine.json missing.jsonl", "could not read missing.jsonl: "},
		{"nmap-to-list hordwise.jsonl", "not nmap's XML output"},
		{"listen 192.0.2.1:0", "192.0.2.1"},
		{"listen 192.0.2.1:0 --protocol ike", "192.0.2.1"},
	} {
		line, want := c.line, c.want
		var code int
		message := errorOutput(t, func() { code = run(strings.Fields(line)) })
		if code != 1 || !strings.Contains(message, want) || strings.Contains(message, "--help") {
			t.Errorf("%q: exit code %d, message %q; want 1 and %q", line, code, message, want)
		}
	}
}

// "hordwise" alone shows the commands, "host" first, and not the options of
// a scan, which the root also takes for the short form.
func TestHelp(t *testing.T) {
	help := runHordwise(t)
	at := 0
	for _, command := range []string{"host", "scan", "listen", "report", "policy", "nmap-to-list", "version", "completion", "help"} {
		found := strings.Index(help[at:], "\n  "+command+" ")
		if found < 0 {
			t.Fatalf("%q is not listed, or not in its place:\n%s", command, help)
		}
		at += found
	}
	if strings.Contains(help, "--sni") || strings.Contains(help, "--targets") {
		t.Errorf("the scan's options are in the program's help:\n%s", help)
	}
	if other := runHordwise(t, "--help"); other != help {
		t.Errorf("--help differs:\n%s", other)
	}
	if strings.Contains(help, "Aliases:") {
		t.Errorf("the program's help lists other names for itself:\n%s", help)
	}

	scan := runHordwise(t, "scan", "--help")
	wantAll(t, "scan --help", scan, "--sni NAME", "--targets FILE", "--format FORMAT", "-h, --help")
	// Help fits a terminal.
	for _, command := range [][]string{{}, {"host"}, {"scan"}, {"listen"}, {"report"}, {"policy", "check"}} {
		for _, line := range strings.Split(runHordwise(t, append(command, "--help")...), "\n") {
			if len(line) > 110 {
				t.Errorf("%v --help: a line of %d characters: %s", command, len(line), line)
			}
		}
	}
}

func TestVersion(t *testing.T) {
	version := runHordwise(t, "version")
	if option := runHordwise(t, "--version"); option != version || strings.TrimSpace(version) == "" {
		t.Errorf("version %q, --version %q", version, option)
	}
}

// Tab completion's answers reach the shell as Cobra writes them, tabs and all.
func TestCompletion(t *testing.T) {
	answers := runHordwise(t, "__complete", "ho")
	if !strings.HasPrefix(answers, "host\tScan this machine\n") {
		t.Errorf("completing \"ho\": %q", answers)
	}
	options := runHordwise(t, "__complete", "scan", "--")
	wantAll(t, "completing scan's options", options, "--format\t", "--sni\t")
	if strings.Contains(options, "`") {
		t.Errorf("backquotes in the descriptions of options:\n%s", options)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if script := runHordwise(t, "completion", shell); !strings.Contains(script, "hordwise") {
			t.Errorf("no %s script: %.200s", shell, script)
		}
	}
}

// The short form, and a server whose name is also a command.
func TestWaysToScan(t *testing.T) {
	t.Chdir(t.TempDir())
	args, address := scanArgs(t, "--no-save", "--format", "json")
	for name, prefix := range map[string][]string{"short": nil, "scan": {"scan"}} {
		printed := runHordwise(t, append(slices.Clone(prefix), args...)...)
		if !json.Valid([]byte(printed)) {
			t.Errorf("%s: %.300s", name, printed)
		}
	}
	options := args[:len(args)-2]
	wantAll(t, "host:port", runHordwise(t, append(slices.Clone(options), address)...), `"TLS 1.3"`)
	wantAll(t, "after --", runHordwise(t, append(slices.Clone(options), "--", address)...), `"TLS 1.3"`)
}
