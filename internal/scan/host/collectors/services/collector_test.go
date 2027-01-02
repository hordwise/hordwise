package services

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/processreport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
)

func TestTargets(t *testing.T) {
	processes := processreport.Result{
		Processes: []processreport.Process{
			{Program: "/usr/sbin/sshd", Ports: []int{22, 2222}},
			{Program: "/usr/sbin/nginx", Ports: []int{80, 443, 8081}, Addresses: map[int]string{443: "::1"}},
			{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: "192.0.2.1"}},
			{Program: "/usr/libexec/postfix/master", Ports: []int{25, 10025}},
			{Program: "/opt/thing/master", Ports: []int{9000}},
			{Program: "/usr/bin/postgres", Ports: []int{5433}},
			{Program: "/usr/bin/qemu-system-x86_64", Ports: []int{1234, 5905, 61000, 62000}}, // 1234: connecting would stop the virtual machine
		},
		KernelPorts: []int{445},
	}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		line := strings.Join(s.Programs, "+") + " " + s.Address + " " + s.Protocol + s.NotChecked
		got = append(got, line)
	}
	want := []string{
		"master 127.0.0.1 smtp",
		"nginx 127.0.0.1 " + servicereport.PlainHTTP,
		"nginx 192.0.2.1 tls",
		"System 127.0.0.1 " + servicereport.NotRecognised,
		"qemu-system-x86_64 127.0.0.1 " + servicereport.NotRecognised,
		"postgres 127.0.0.1 postgres",
		"qemu-system-x86_64 127.0.0.1 auto",
		"nginx 127.0.0.1 auto",
		"master 127.0.0.1 " + servicereport.NotRecognised,
		"master 127.0.0.1 auto",
		"qemu-system-x86_64 127.0.0.1 auto",
		"qemu-system-x86_64 127.0.0.1 " + servicereport.NotRecognised,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A program at another address of a service's port must not take its place, or hide it:
// any user can start one.
func TestTargetsSamePort(t *testing.T) {
	at := func(program, address string, ordinary bool) processreport.Process {
		return processreport.Process{Program: program, Ports: []int{8443}, Addresses: map[int]string{8443: address}, Ordinary: ordinary}
	}
	for name, c := range map[string]struct {
		others []processreport.Process
		want   []string
	}{
		"alone":                        {nil, []string{"nginx 192.0.2.5"}},
		"a copy at a lower address":    {[]processreport.Process{at("/home/m/nginx", "127.0.0.1", true)}, []string{"nginx 127.0.0.1", "nginx 192.0.2.5"}},
		"called sshd":                  {[]processreport.Process{at("/home/m/sshd", "127.0.0.1", true)}, []string{"nginx 192.0.2.5"}},
		"its own second process":       {[]processreport.Process{at("/usr/sbin/nginx", "192.0.2.5", false)}, []string{"nginx 192.0.2.5"}},
		"IPv4 and IPv6 of one":         {[]processreport.Process{at("/usr/bin/caddy", "::1", false), at("/usr/bin/caddy", "127.0.0.1", false)}, []string{"caddy 127.0.0.1", "nginx 192.0.2.5"}},
		"IPv4 and IPv6 of two users":   {[]processreport.Process{at("/usr/bin/caddy", "::1", false), at("/usr/bin/caddy", "127.0.0.1", true)}, []string{"caddy 127.0.0.1", "nginx 192.0.2.5", "caddy ::1"}},
		"two containers":               {[]processreport.Process{at("/usr/bin/docker-proxy", "192.0.2.7", false), at("/usr/bin/docker-proxy", "192.0.2.6", false)}, []string{"nginx 192.0.2.5", "docker-proxy 192.0.2.6", "docker-proxy 192.0.2.7"}},
		"two containers on loopback":   {[]processreport.Process{at("/usr/bin/docker-proxy", "127.0.0.2", false), at("/usr/bin/docker-proxy", "127.0.0.1", false)}, []string{"docker-proxy 127.0.0.1", "docker-proxy 127.0.0.2", "nginx 192.0.2.5"}},
		"IPv4 and IPv6 of a container": {[]processreport.Process{at("/usr/bin/docker-proxy", "::1", false), at("/usr/bin/docker-proxy", "127.0.0.1", false)}, []string{"docker-proxy 127.0.0.1", "nginx 192.0.2.5"}},
	} {
		got := []string{}
		for _, s := range (Collector{}).Targets(processreport.Result{Processes: append(c.others, at("/usr/sbin/nginx", "192.0.2.5", false))}) {
			got = append(got, strings.Join(s.Programs, "+")+" "+s.Address)
			if s.NotChecked != "" {
				t.Errorf("%s: %+v not checked", name, s)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// Windows lets nobody read a protected process, and only an administrator
// read most others: their ports are still listed, and judged by the port
// number and the program's name.
func TestTargetsUnreadProcesses(t *testing.T) {
	processes := processreport.Result{Unread: []processreport.Process{
		{Program: "svchost.exe", Ports: []int{3389}},
		{Program: "wininit.exe", Ports: []int{49665}},
	}}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		got = append(got, strings.Join(s.Programs, "+")+" "+s.Protocol+s.NotChecked)
	}
	want := []string{"svchost.exe rdp", "wininit.exe " + servicereport.NotRecognised}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// MySQL's port is left alone when the program is not known.
func TestTargetsUnknownProgram(t *testing.T) {
	processes := processreport.Result{Unread: []processreport.Process{{
		Program: processreport.UnknownProgram, Ports: []int{443, 3306, 8443, 9999},
		Addresses: map[int]string{3306: "192.0.2.1"},
	}}}
	got := []string{}
	for _, s := range (Collector{}).Targets(processes) {
		got = append(got, s.Protocol+s.NotChecked)
	}
	want := []string{"tls", servicereport.MayBeBanned, "tls", servicereport.NotRecognised}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// What listens on MySQL's port may pass connections on to a server that
// blocks this machine for them, so only the server itself is connected to.
func TestTargetsMySQLPort(t *testing.T) {
	for program, want := range map[string]string{
		"/usr/sbin/docker-proxy":     servicereport.MayBeBanned,
		"/usr/sbin/haproxy":          servicereport.MayBeBanned,
		processreport.UnknownProgram: servicereport.MayBeBanned,
		"/usr/sbin/mariadbd":         "",
		"/usr/sbin/mysqld":           "",
	} {
		targets := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{{Program: program, Ports: []int{3306}}}})
		if len(targets) != 1 || targets[0].NotChecked != want {
			t.Errorf("%s: got %+v, want %q", program, targets, want)
		}
	}
}

// A database that would block the machine's own address is left alone.
func TestDatabaseOnOneAddress(t *testing.T) {
	targets := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/mariadbd", Ports: []int{3306}, Addresses: map[int]string{3306: "192.0.2.5"}},
		{Program: "/usr/sbin/mysqld", Ports: []int{3307}, Addresses: map[int]string{3307: "127.0.0.1"}},
	}})
	if len(targets) != 2 || targets[0].NotChecked != servicereport.WouldBeBanned || targets[1].NotChecked != "" {
		t.Errorf("got %+v", targets)
	}
	// Only the server itself on loopback is exempt from the greeting check.
	if targets[0].IsMySQLServer || !targets[1].IsMySQLServer {
		t.Errorf("IsMySQLServer: got %v and %v, want false and true", targets[0].IsMySQLServer, targets[1].IsMySQLServer)
	}
}

// A Java program told to be a web server is connected to on any of its
// ports; any other Java program is left alone.
func TestTargetsJavaApplication(t *testing.T) {
	processes := processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/lib/jvm/java-17/bin/java", Ports: []int{8444}, Addresses: map[int]string{8444: "127.0.0.1"}, Application: "Tomcat", Home: "/srv/tomcat"},
		{Program: "/usr/lib/jvm/java-17/bin/java", Ports: []int{9092}, Addresses: map[int]string{9092: "127.0.0.1"}},
	}}
	got := Collector{}.Targets(processes)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].Port != 8444 || got[0].NotChecked != "" || got[0].Protocol != protocolAuto || got[0].Application != "Tomcat" || got[0].Home != "/srv/tomcat" {
		t.Errorf("Tomcat: %+v", got[0])
	}
	if got[1].Port != 9092 || got[1].NotChecked == "" {
		t.Errorf("another Java program: %+v", got[1])
	}
}

// Proxmox's web pages are connected to, and named. Its SPICE proxy, which starts without TLS, is not, and
// nor is another program on the same port.
func TestTargetsProxmox(t *testing.T) {
	got := []string{}
	for _, program := range []processreport.Process{
		{Program: "/usr/bin/perl", Ports: []int{3128, 8006}},
		{Program: "/usr/bin/qemu-system-x86_64", Ports: []int{8006}},
		{Program: "/usr/lib/x86_64-linux-gnu/proxmox-backup/proxmox-backup-proxy", Ports: []int{8007}},
	} {
		for _, target := range (Collector{}).Targets(processreport.Result{Processes: []processreport.Process{program}}) {
			got = append(got, strings.Join([]string{strconv.Itoa(target.Port), target.Application, target.Protocol, target.NotChecked}, "|"))
		}
	}
	want := []string{"3128|||" + servicereport.NotRecognised, "8006|Proxmox VE|tls|", "8006|||" + servicereport.NotRecognised, "8007||tls|"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// Of a port's addresses, one that is known beats none, IPv4 beats IPv6, and
// then the lower is taken, whichever order they are seen in.
func TestAddressChosen(t *testing.T) {
	inOrder := []string{"10.0.0.1", "10.0.0.2", "127.0.0.1", "2001:db8::1", "::1", ""}
	for i, first := range inOrder {
		for j, second := range inOrder {
			processes := processreport.Result{Processes: []processreport.Process{
				{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: first}},
				{Program: "/usr/sbin/nginx", Ports: []int{443}, Addresses: map[int]string{443: second}},
			}}
			want := inOrder[min(i, j)]
			if want == "" {
				want = "127.0.0.1"
			}
			got := Collector{}.Targets(processes)
			if len(got) != 1 || got[0].Address != want || len(got[0].Programs) != 1 {
				t.Errorf("%q then %q: got %+v, want %q", first, second, got, want)
			}
		}
	}
}

func TestSeveralProgramsOnOnePort(t *testing.T) {
	got := Collector{}.Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/sbin/unknown", Ports: []int{8081, 2222}, Application: "Jetty", Home: "/opt/jetty"},
		{Program: "/usr/sbin/nginx", Ports: []int{8081}},
		{Program: "/usr/sbin/sshd-session", Ports: []int{2222}},
		{Program: "/usr/sbin/exim4", Ports: []int{22}}, // the port is SSH's, whoever has it
		{Program: "/usr/sbin/MARIADBD.EXE", Ports: []int{3307, 3308}, Addresses: map[int]string{3307: "::1", 3308: "192.0.2.1"}},
	}})
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	// Programs are in name order, with what is known of the Java server kept.
	if web := got[2]; !slices.Equal(web.Programs, []string{"nginx", "unknown"}) || web.Application != "Jetty" || web.Home != "/opt/jetty" || web.Protocol != "auto" || web.IsMySQLServer {
		t.Errorf("got %+v", web)
	}
	if own := got[0]; !own.IsMySQLServer || own.NotChecked != "" || own.Protocol != "auto" {
		t.Errorf("a database on loopback: %+v", own)
	}
	if open := got[1]; open.IsMySQLServer || open.NotChecked != servicereport.WouldBeBanned {
		t.Errorf("a database on one address: %+v", open)
	}
}

// Of a RustDesk server's ports, only the main one is connected to: the one for a network test is a
// console for whoever connects from the machine itself. The program's own port is for direct IP access.
func TestTargetsOfRustDesk(t *testing.T) {
	for _, target := range (Collector{}).Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/hbbs", Ports: []int{21115, 21116, 21118}},
		{Program: "/usr/share/rustdesk/rustdesk", Ports: []int{21120}},
		{Program: "/opt/other", Ports: []int{21116}, Addresses: map[int]string{21116: "192.0.2.1"}},
	}}) {
		want := ""
		switch {
		case target.Programs[0] == "hbbs" && target.Port == 21116:
			want = "rustdesk"
		case target.Programs[0] == "rustdesk":
			want = protocolAuto
		}
		if target.Protocol != want || (want == "") != (target.NotChecked == servicereport.NotRecognised) {
			t.Errorf("%s on %d: protocol %q, %q", target.Programs[0], target.Port, target.Protocol, target.NotChecked)
		}
	}
}

// TestTargetsOfNoMachine: its programs are known at any port, and another program on its usual port is not
// taken for it.
func TestTargetsOfNoMachine(t *testing.T) {
	targets := (Collector{}).Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/node", Ports: []int{3999, 4000}},
		{Program: "/usr/NX/bin/nxd", Ports: []int{4001}},
		{Program: `/usr/NX/bin/nxhtd.bin`, Ports: []int{4444}},
	}})
	got := []string{}
	for _, target := range targets {
		got = append(got, target.Protocol+"/"+target.NotChecked)
	}
	none := "/" + servicereport.NotRecognised
	if want := []string{none, none, "nomachine/", "auto/"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestTargetsOfAnyDesk: its port is looked at whatever its number, as the user can choose it.
func TestTargetsOfAnyDesk(t *testing.T) {
	targets := (Collector{}).Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/anydesk", Ports: []int{7070}},
		{Program: "/Applications/AnyDesk.app/Contents/MacOS/AnyDesk", Ports: []int{7171}},
	}})
	if len(targets) != 2 {
		t.Fatalf("got %+v", targets)
	}
	for _, target := range targets {
		if target.Protocol != protocolAuto || target.NotChecked != "" {
			t.Errorf("got %+v", target)
		}
	}
}

// TestTargetsOfVNC: a VNC server is known by its program or its port. Its other ports are left alone, and
// a virtual machine's screen is looked at, as it can be SPICE.
func TestTargetsOfVNC(t *testing.T) {
	targets := (Collector{}).Targets(processreport.Result{Processes: []processreport.Process{
		{Program: "/usr/bin/Xtigervnc", Ports: []int{5901, 5950, 6001}},
		{Program: "/usr/bin/docker-proxy", Ports: []int{5902, 5951}},
		{Program: "/sbin/launchd", Ports: []int{5900}},
		{Program: "/usr/bin/qemu-system-x86_64", Ports: []int{5903}},
		{Program: "tvnserver.exe", Ports: []int{5800, 5904}},
	}})
	got := []string{}
	for _, target := range targets {
		got = append(got, strconv.Itoa(target.Port)+" "+target.Protocol+target.NotChecked)
	}
	none := " " + servicereport.NotRecognised
	if want := []string{"5800" + none, "5900 auto", "5901 vnc", "5902 auto", "5903 auto", "5904 vnc", "5950 vnc", "5951" + none, "6001" + none}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
