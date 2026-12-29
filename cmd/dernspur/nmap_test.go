package main

// These tests cover reading nmap's XML (nmap.go), leaving out the ports and
// services that can misbehave when probed (risky.go), and writing the list
// (nmapcmd.go).

import (
	"strings"
	"testing"
	"time"
)

// nmapSample is nmap 7.95's XML output (cut down), with a UDP scan and an
// IPv6 host added: localhost given by name, a host with only a reverse-DNS
// name, a VPN gateway with IKE on UDP, and a host with nothing open.
const nmapSample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan initiated as: nmap -Pn -sS -sU -p T:22,443,8443,U:500,4500,53 -oX - ... -->
<nmaprun scanner="nmap" args="nmap ..." version="7.95" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="3" services="22,8443,9999"/>
<host><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames>
<hostname name="localhost" type="user"/>
<hostname name="localhost" type="PTR"/>
</hostnames>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="8443"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="https-alt" method="table" conf="3"/></port>
<port protocol="tcp" portid="9999"><state state="closed" reason="conn-refused" reason_ttl="0"/><service name="abyss" method="table" conf="3"/></port>
</ports>
</host>
<host><status state="up"/>
<address addr="127.0.0.2" addrtype="ipv4"/>
<hostnames><hostname name="dev" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="8443"><state state="filtered"/></port></ports>
</host>
<host><status state="up"/>
<address addr="192.0.2.7" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac" vendor="Example"/>
<hostnames><hostname name="vpn.example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="udp" portid="53"><state state="open"/></port>
<port protocol="udp" portid="500"><state state="open|filtered"/></port>
<port protocol="udp" portid="4500"><state state="closed"/></port></ports>
</host>
<host><status state="up"/>
<address addr="2001:db8::5" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="22"><state state="open"/></port>
<port protocol="udp" portid="22"><state state="open"/></port></ports>
</host>
<host><status state="down"/><address addr="192.0.2.99" addrtype="ipv4"/></host>
<runstats><finished time="1796570030" exit="success"/><hosts up="4" down="1" total="5"/></runstats>
</nmaprun>
`

// entryNames writes entries as "host:port/transport" for comparing.
func entryNames(entries []nmapEntry) string {
	names := []string{}
	for _, entry := range entries {
		name := entry.Host + ":" + entry.Port + "/" + entry.Transport
		if entry.Service != "" {
			name += "(" + entry.Service + ")"
		}
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

func TestParseNmapXML(t *testing.T) {
	// A byte order mark and blank lines first, as some tools write.
	entries, err := parseNmapXML(strings.NewReader("\uFEFF\n  \n"+nmapSample), "scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	want := "localhost:22/tcp(ssh) localhost:8443/tcp(https-alt) 127.0.0.2:443/tcp " +
		"vpn.example.com:443/tcp vpn.example.com:500/udp 2001:db8::5:22/tcp"
	if got := entryNames(entries); got != want {
		t.Errorf("entries:\n got %s\nwant %s", got, want)
	}
}

func TestParseNmapXMLMistakes(t *testing.T) {
	stopped := nmapSample[:strings.Index(nmapSample, `<host><status state="up"/>
<address addr="192.0.2.7"`)+40] // nmap stopped part-way through a host
	tests := map[string]string{
		stopped:                    "is not complete, as it ends after 2 hosts",
		"<html><body>hello</body>": "not nmap's output",
		"<html></html>":            "is XML, but not nmap's output",
		"example.com 443\n":        "not nmap's XML output",
		"<nmaprun><host><status state=\"up\"/><address addr=\"192.0.2.1\" addrtype=\"ipv4\"/></host></nmaprun>": "no open ports",
		"<nmaprun <<": "not nmap's output",
	}
	for input, want := range tests {
		_, err := parseNmapXML(strings.NewReader(input), "scan.xml")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: got error %v, want one containing %q", input, err, want)
		}
	}
}

// TestTargetsRefusesNmapXML: --targets no longer scans nmap's output
// directly, and says what to do instead.
func TestTargetsRefusesNmapXML(t *testing.T) {
	for _, input := range []string{nmapSample, "\uFEFF\n  " + nmapSample, "<html>"} {
		_, err := readTargetsFrom(strings.NewReader(input), "scan.xml")
		if err == nil || !strings.Contains(err.Error(), "dernspur nmap-to-list scan.xml") {
			t.Errorf("%.30q: got error %v, want one that points to nmap-to-list", input, err)
		}
	}
}

// riskySample has a printer, an industrial controller, a printer on an odd
// port (told apart only by nmap's service name), a hidden newline in a
// service name, a UDP 443 (QUIC), an IPv6 host, and two names that cannot
// be written in a list.
const riskySample = `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><address addr="192.0.2.7" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect"/></port>
<port protocol="tcp" portid="502"><state state="open"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="JetDirect"/></port>
<port protocol="tcp" portid="8081"><state state="open"/><service name="http&#10;evil.example 22"/></port>
<port protocol="udp" portid="443"><state state="open"/></port>
</ports></host>
<host><address addr="2001:db8::5" addrtype="ipv6"/>
<ports><port protocol="tcp" portid="104"><state state="open"/><service name="dicom"/></port>
<port protocol="tcp" portid="22"><state state="open"/></port></ports></host>
<host><address addr="192.0.2.9" addrtype="ipv4"/><hostnames><hostname name="bad name # x=1" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>
</nmaprun>
`

func TestConvertNmap(t *testing.T) {
	entries, err := parseNmapXML(strings.NewReader(riskySample), "scan.xml")
	if err != nil {
		t.Fatal(err)
	}
	list := convertNmap(entries, "scan.xml", time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

	want := `# Targets for Dernspur, made from nmap's output (scan.xml) on 2026-12-10.
# Dernspur has not scanned them yet. Read and edit this list, and then run:
#   dernspur scan --targets FILE
# You can add settings after a port: protocol=, sni=, site=, openvpn-key=,
# timeout=, redirect-check= and quic-check=.
#
# 4 lines are marked LEFT OUT, and will not be scanned. Their ports may belong to
# printers or to industrial or medical equipment, which can react badly to a scan.
# To scan one, delete the "# " at the start of its line.

192.0.2.7 22   # nmap's name for it: ssh
192.0.2.7 443
# 192.0.2.7 9100   # LEFT OUT: often a printer, which may print what a scan sends
# 192.0.2.7 502   # LEFT OUT: often industrial control equipment, which may react badly to a scan
# 192.0.2.7 8080   # LEFT OUT: nmap calls it "JetDirect". It may be a printer, which may print what a scan sends
192.0.2.7 8081   # nmap's name for it: http evil.example 22
192.0.2.7 443 protocol=quic
# [2001:db8::5]:104   # LEFT OUT: often medical equipment, which may react badly to a scan
[2001:db8::5]:22
`
	if list.Text != want {
		t.Errorf("the list:\n%s\nwant:\n%s", list.Text, want)
	}
	if list.Written != 5 || list.leftOutTotal() != 4 || list.Unusable != 1 {
		t.Errorf("written %d, left out %d, unusable %d", list.Written, list.leftOutTotal(), list.Unusable)
	}
	summary := list.Summary("scan.xml")
	for _, want := range []string{"The list has 5 targets from scan.xml. Dernspur has not scanned them yet.", "4 more are marked LEFT OUT, and will not be scanned, as they may react badly",
		"industrial control equipment (1), medical equipment (1), printer (2)", `delete the "# "`, "1 port was skipped, as its host name or number is not valid."} {
		if !strings.Contains(summary, want) {
			t.Errorf("the summary lacks %q:\n%s", want, summary)
		}
	}
}

// TestConvertedListIsSafeAndSwitchable: the list can be read back; the lines
// left out are not scanned; deleting the "# " scans one; and text from
// nmap's output cannot add a target of its own.
func TestConvertedListIsSafeAndSwitchable(t *testing.T) {
	entries, _ := parseNmapXML(strings.NewReader(riskySample), "scan.xml")
	text := convertNmap(entries, "scan.xml", time.Now()).Text

	names := func(list string) string {
		targets, err := parseTargets(strings.NewReader(list), "targets.txt")
		if err != nil {
			t.Fatalf("the list cannot be read back: %v\n%s", err, list)
		}
		got := []string{}
		for _, target := range targets {
			got = append(got, targetName(target)+" "+target.Protocol)
		}
		return strings.Join(got, ", ")
	}
	want := "192.0.2.7 port 22 , 192.0.2.7 port 443 , 192.0.2.7 port 8081 , 192.0.2.7 port 443 quic, [2001:db8::5] port 22 "
	if got := names(text); got != want {
		t.Errorf("targets:\n got %s\nwant %s", got, want)
	}
	if strings.Contains(names(text), "evil") || strings.Contains(names(text), "9100") {
		t.Error("a risky port, or text from nmap's output, became a target")
	}

	// Un-comment the printer and the controller.
	edited := strings.Replace(text, "# 192.0.2.7 9100", "192.0.2.7 9100", 1)
	edited = strings.Replace(edited, "# [2001:db8::5]:104", "[2001:db8::5]:104", 1)
	got := names(edited)
	if !strings.Contains(got, "192.0.2.7 port 9100") || !strings.Contains(got, "[2001:db8::5] port 104") ||
		strings.Contains(got, "port 502") {
		t.Errorf("after deleting the # on two lines: %s", got)
	}
}

func TestRiskyReason(t *testing.T) {
	for _, test := range []struct {
		entry nmapEntry
		kind  string
	}{
		{nmapEntry{Port: "9100", Transport: "tcp"}, kindPrinter},
		{nmapEntry{Port: "515", Transport: "tcp"}, kindPrinter},
		{nmapEntry{Port: "502", Transport: "tcp"}, kindIndustrial},
		{nmapEntry{Port: "44818", Transport: "tcp"}, kindIndustrial},
		{nmapEntry{Port: "104", Transport: "tcp"}, kindMedical},
		{nmapEntry{Port: "8080", Transport: "tcp", Service: "jetdirect"}, kindPrinter},
		{nmapEntry{Port: "8080", Transport: "tcp", Service: "Modbus"}, kindIndustrial},
		{nmapEntry{Port: "443", Transport: "tcp", Service: "dicom"}, kindMedical},
		{nmapEntry{Port: "443", Transport: "tcp", Service: "https"}, ""},
		{nmapEntry{Port: "22", Transport: "tcp"}, ""},
		{nmapEntry{Port: "9100", Transport: "udp"}, ""}, // only TCP ports are on the list
	} {
		if kind, _ := riskyReason(test.entry); kind != test.kind {
			t.Errorf("%+v: kind %q, want %q", test.entry, kind, test.kind)
		}
	}
}

// TestNothingLeftOut: no warning when nothing is commented out.
func TestNothingLeftOut(t *testing.T) {
	entries := []nmapEntry{{Host: "192.0.2.1", Port: "443", Transport: "tcp"}}
	list := convertNmap(entries, "scan.xml", time.Now())
	if strings.Contains(list.Text, "LEFT OUT") || strings.Contains(list.Summary("scan.xml"), "LEFT OUT") {
		t.Errorf("a warning with nothing left out:\n%s\n%s", list.Text, list.Summary("scan.xml"))
	}
}

func TestNmapToListMistakes(t *testing.T) {
	if code := run([]string{"nmap-to-list"}); code != 2 {
		t.Errorf("no file: exit code %d, want 2", code)
	}
	if code := run([]string{"nmap-to-list", "/no/such/file.xml"}); code != 1 {
		t.Errorf("missing file: exit code %d, want 1", code)
	}
}

// TestNmapSummaryCounts: the summary reads well for none, one and several.
func TestNmapSummaryCounts(t *testing.T) {
	for _, c := range []struct {
		list nmapList
		want string
	}{
		{nmapList{Written: 1, LeftOut: map[string]int{kindPrinter: 1}, Unusable: 2}, "The list has 1 target from x.xml. Dernspur has not scanned it yet.\n" +
			"1 more is marked LEFT OUT, and will not be scanned, as it may react badly to a scan: printer (1).\n" +
			"To scan one, delete the \"# \" at the start of its line.\n2 ports were skipped, as their host names or numbers are not valid.\n"},
		{nmapList{}, "The list has 0 targets from x.xml.\n"},
	} {
		if got := c.list.Summary("x.xml"); got != c.want {
			t.Errorf("got  %q\nwant %q", got, c.want)
		}
	}
}
