package services

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/javareport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/servicereport"
	"github.com/hordwise/hordwise/internal/data/report/tlsreport"
	"github.com/hordwise/hordwise/internal/data/report/windowsreport"
)

// accepting is a TLS result with TLS 1.3 and one key exchange group.
func accepting(group string, primitives ...string) *tlsreport.Report {
	return &tlsreport.Report{
		ProtocolVersions: []tlsreport.VersionReport{{Version: "TLS 1.3", Supported: true}},
		KeyEstablishment: tlsreport.KeyEstablishmentReport{TLS13Groups: []tlsreport.GroupReport{{Name: group, Primitives: primitives}}},
	}
}

// A service that is not ready says whether the library it uses is why.
func TestCause(t *testing.T) {
	library := func(path, answer string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: "lib " + path, Path: path, PostQuantum: answer}
	}
	off := library("/off", "")
	off.NotReadyBySettings("why")
	parts := []machinereport.PQPart{library("/new", machinereport.ReadyYes), library("/old", machinereport.ReadyNo), off}
	for _, test := range []struct {
		name  string
		files []string // the libraries the program has loaded
		want  string
	}{
		{"setting", []string{"/new"}, "its settings or the service itself. Its library, lib /new, supports ML-KEM"},
		{"library", []string{"/old"}, "The cause is the library (lib /old cannot"},
		{"library's settings", []string{"/off"}, "The cause is the library's settings (lib /off does not offer"},
		{"both", []string{"/new", "/old"}, "not all of them"},
		{"none", nil, "was not identified"},
	} {
		report := &machinereport.Report{
			ReadinessFacts: &machinereport.ReadinessFacts{},
			ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
				{Port: 443, Programs: []string{"web"}, TLS: accepting("x25519", "X25519")},
				{Port: 444, Programs: []string{"web"}, NotChecked: "no answer"},
			}},
		}
		for _, file := range test.files {
			report.ReadinessFacts.Files = append(report.ReadinessFacts.Files, machinereport.FileUse{Path: file, Programs: []string{"web"}})
		}
		got := Subject{}.Conclude(report, parts)
		if len(got) != 1 || got[0].PostQuantum != machinereport.ReadyNo || !strings.Contains(got[0].Why, test.want) {
			t.Errorf("%s: got %+v, want a reason with %q", test.name, got, test.want)
		}
	}
}

// A Java server's answer rests on the Java installation, not on the NSS
// library that Java has loaded for its PKCS #11 support.
func TestCauseOfJavaServer(t *testing.T) {
	parts := []machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, Name: "NSS", What: "NSS 3.124", Path: "/lib/libnss.so", PostQuantum: machinereport.ReadyYes},
		{Protocol: machinereport.AnswerTLS, Name: javareport.NameJava, What: "Java 21.0.13", Path: "/jvm", PostQuantum: machinereport.ReadyNo, Why: "X25519MLKEM768 is not in this Java's TLS code"},
	}
	report := &machinereport.Report{
		ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{
			{Path: "/lib/libnss.so", Programs: []string{"java"}}, {Path: "/jvm", Programs: []string{"java"}}}},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 8443, Programs: []string{"java"}, Application: "Jetty", TLS: accepting("x25519", "X25519")},
			{Port: 9443, Programs: []string{"java"}, TLS: accepting("x25519", "X25519")}, // not recognised
		}},
	}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Why, "The cause is its Java installation, Java 21.0.13. X25519MLKEM768 is not in") {
		t.Errorf("recognised: %+v", got[0])
	}
	if !strings.Contains(got[1].Why, "not all of them") {
		t.Errorf("not recognised, both libraries count: %+v", got[1])
	}
}

// Proxmox goes by its own name too, as its program is Perl, but is no Java server.
func TestCauseOfProxmox(t *testing.T) {
	parts := []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Name: "OpenSSL", What: "OpenSSL 3.0.17", Path: "/lib/libssl.so", PostQuantum: machinereport.ReadyNo, Why: "ML-KEM needs OpenSSL 3.5"}}
	report := &machinereport.Report{
		ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{{Path: "/lib/libssl.so", Programs: []string{"perl"}}}},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 8006, Programs: []string{"perl"}, Application: "Proxmox VE", TLS: accepting("x25519", "X25519")}}}}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 1 || got[0].Title() != "Proxmox VE on port 8006" || !strings.Contains(got[0].Why, "The cause is the library (OpenSSL 3.0.17 cannot do ML-KEM here)") {
		t.Errorf("got %+v", got)
	}
}

// On Windows, a service with no library of its own uses SChannel.
func TestCauseOnWindows(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "windows"},
		ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 443, Programs: []string{"System"}, TLS: accepting("x25519", "X25519")},
		}}}
	parts := []machinereport.PQPart{{Protocol: machinereport.AnswerTLS, Name: windowsreport.NameSChannel, What: "Windows SChannel (build 29706)", PostQuantum: machinereport.ReadyYes}}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 1 || !strings.Contains(got[0].Why, "The cause is its settings or the service itself. Its library, Windows SChannel (build 29706), supports ML-KEM") {
		t.Errorf("got %+v", got)
	}
}

// Postfix's listening program is "master", though its layout gives the folder
// too.
func TestSettingsProgramInFolder(t *testing.T) {
	report := &machinereport.Report{ServiceSettings: []servicereport.Setting{
		{Service: "HAProxy", Programs: []string{"postfix/master"}, File: "/etc/x", Line: 3, Name: "bind curves", Value: "prime256v1"},
	}}
	got := settingsOf(report, servicereport.Service{Programs: []string{"master"}})
	if got.names != "its setting `bind curves`" || len(got.causes) != 1 || got.causes[0].Where != "/etc/x line 3" {
		t.Errorf("got %+v", got)
	}
}

// A site that answered differently is a part of its own, named for the site;
// a port without other sites gives the one part it always did.
// A service's cause names the settings of its own port, and those whose port is not known.
func TestSettingsPort(t *testing.T) {
	setting := func(line int, ports ...int) servicereport.Setting {
		return servicereport.Setting{Service: servicereport.Nginx, Programs: []string{"nginx"}, File: "/f", Line: line,
			Name: "ssl_ecdh_curve", Value: "P-256", Ports: ports}
	}
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}}
	for name, test := range map[string]struct {
		settings     []servicereport.Setting
		cause, where string
	}{
		"its own port":   {[]servicereport.Setting{setting(1, 443, 8443), setting(2, 8444)}, "The cause is its setting `ssl_ecdh_curve`", "/f line 1"},
		"one not known":  {[]servicereport.Setting{setting(1, 443), setting(3)}, "The cause may be its setting `ssl_ecdh_curve` (which may be for another of its ports)", "/f line 1; /f line 3"},
		"all for others": {[]servicereport.Setting{setting(2, 8444)}, "", ""},
	} {
		got := settingsOf(&machinereport.Report{ServiceSettings: test.settings}, service)
		if where := (machinereport.PQPart{Causes: got.causes}).Place(); where != test.where {
			t.Errorf("%s: at %q", name, where)
		}
		if test.cause == "" {
			if got.names+got.advice != "" {
				t.Errorf("%s: got %+v", name, got)
			}
		} else if got.isCause() != test.cause {
			t.Errorf("%s: got %q", name, got.isCause())
		}
	}
}

func TestConcludeSites(t *testing.T) {
	plain := &tlsreport.Report{}
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}, TLS: plain}
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{service}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 1 || strings.Contains(got[0].What, " for ") {
		t.Fatalf("a port with one answer: %+v", got)
	}

	service.Sites = []servicereport.SiteResult{{Name: "old.example.com", TLS: &tlsreport.Report{}}}
	report.ServiceCheck.Services = []servicereport.Service{service}
	got = Subject{}.Conclude(report, nil)
	if len(got) != 2 || got[1].What != "nginx on port 443 for old.example.com" {
		t.Fatalf("a port with another site: %+v", got)
	}
}

// A service in a container is named for it, and its cause is not worked out
// from the machine's libraries.
func TestConcludeContainer(t *testing.T) {
	service := servicereport.Service{Port: 443, Programs: []string{"nginx"}, Container: "Podman container web", TLS: &tlsreport.Report{}}
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{service}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 1 || got[0].What != "nginx on port 443 in Podman container web" {
		t.Fatalf("%+v", got)
	}
	if got[0].PostQuantum == machinereport.ReadyNo && !strings.Contains(got[0].Why, "in a container") {
		t.Errorf("cause: %q", got[0].Why)
	}
}

// A Traefik in Kubernetes that refuses ML-KEM can be told to by a resource of the
// cluster, so the reader is told where to look, unless a file it uses says why.
func TestConcludeTraefikInKubernetes(t *testing.T) {
	const pod = "Kubernetes pod kube-system/traefik-1 (container d24b2833eb14)"
	for name, test := range map[string]struct {
		program, container string
		setting            string // the container of a setting that rules ML-KEM out
		hint, cause        bool
	}{
		"in Kubernetes":              {"traefik", pod, "", true, false},
		"a setting was found":        {"traefik", pod, pod, false, true},
		"another container's":        {"traefik", pod, "Docker container web", true, false},
		"the machine's own Traefik":  {"traefik", "", pod, false, false},
		"in Docker":                  {"traefik", "Docker container web", "", false, false},
		"another program in the pod": {"nginx", pod, "", false, false},
	} {
		report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
			{Port: 8443, Programs: []string{test.program}, Container: test.container, TLS: accepting("X25519")}}}}
		if test.setting != "" {
			report.ServiceSettings = []servicereport.Setting{{Service: "Traefik", Programs: []string{"traefik"}, File: "/tls.yml", Line: 4,
				Name: "curvePreferences", Value: "X25519", Container: test.setting}}
		}
		got := Subject{}.Conclude(report, nil)
		if len(got) != 1 || got[0].PostQuantum != machinereport.ReadyNo {
			t.Fatalf("%s: %+v", name, got)
		}
		if hint := strings.Contains(got[0].Why, "kubectl get tlsoptions.traefik.io -A -o yaml"); hint != test.hint {
			t.Errorf("%s: %q", name, got[0].Why)
		}
		if cause := len(got[0].Causes) == 1 && got[0].Place() == "/tls.yml line 4 in "+pod && strings.Contains(got[0].Why, "Its setting `curvePreferences`"); cause != test.cause {
			t.Errorf("%s: %q", name, got[0].Why)
		}
	}
}

// A service that is ready has nothing to explain, in a container or not.
func TestNoCauseWhenReady(t *testing.T) {
	report := &machinereport.Report{ServiceCheck: &servicereport.Check{Services: []servicereport.Service{
		{Port: 443, Programs: []string{"nginx"}, TLS: accepting("X25519MLKEM768", "X25519", "ML-KEM-768")},
		{Port: 444, Programs: []string{"nginx"}, Container: "web", TLS: accepting("X25519MLKEM768", "X25519", "ML-KEM-768")},
	}}}
	got := Subject{}.Conclude(report, nil)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, part := range got {
		if part.PostQuantum != machinereport.ReadyYes || strings.Contains(part.Why, "Cause") {
			t.Errorf("%s: %s (%s), want ready with no cause", part.What, part.PostQuantum, part.Why)
		}
	}
}

// On Windows, a program that has loaded a library of its own is not blamed on
// SChannel.
func TestOwnLibraryOnWindows(t *testing.T) {
	report := &machinereport.Report{Machine: machinereport.Machine{OS: "windows"},
		ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{{Path: `C:\web\libssl.dll`, Programs: []string{"httpd.exe"}}}},
		ServiceCheck:   &servicereport.Check{Services: []servicereport.Service{{Port: 443, Programs: []string{"httpd.exe"}, TLS: accepting("x25519", "X25519")}}}}
	parts := []machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, Name: windowsreport.NameSChannel, What: "Windows SChannel", PostQuantum: machinereport.ReadyYes},
		{Protocol: machinereport.AnswerTLS, Name: "OpenSSL", What: "OpenSSL 3.0.2", Path: `C:\web\libssl.dll`, PostQuantum: machinereport.ReadyNo}}
	got := Subject{}.Conclude(report, parts)
	if len(got) != 1 || !strings.Contains(got[0].Why, "The cause is the library (OpenSSL 3.0.2 cannot") {
		t.Errorf("got %+v", got)
	}
}

// TestCauseWithSettings: a setting is the whole cause only of a service whose library
// supports ML-KEM.
func TestCauseWithSettings(t *testing.T) {
	part := func(name, answer, kind string) machinereport.PQPart {
		return machinereport.PQPart{Protocol: machinereport.AnswerTLS, What: name, Path: "/" + name, PostQuantum: answer, Kind: kind}
	}
	const yes, no = machinereport.ReadyYes, machinereport.ReadyNo
	one := ruling{causes: make([]machinereport.Cause, 1), names: "its setting `a`"}
	two := ruling{causes: make([]machinereport.Cause, 2), names: "its settings `a` and `b`", several: true, unsure: true}
	for name, test := range map[string]struct {
		parts  []machinereport.PQPart
		ruling ruling
		want   string
	}{
		"a library that is ready": {[]machinereport.PQPart{part("X 1", yes, "")}, one, "The cause is its setting `a`. Its library, X 1, supports ML-KEM"},
		"two libraries, not sure": {[]machinereport.PQPart{part("X 1", yes, ""), part("Y 2", yes, "")}, two,
			"The cause may be its settings `a` and `b` (which may be for another of its ports). Its libraries, X 1 and Y 2, support ML-KEM"},
		"a program with its own": {[]machinereport.PQPart{part("Go program web", yes, machinereport.KindProgram)}, one, "The cause is its setting `a`. Go program web supports ML-KEM"},
		"a program and a library": {[]machinereport.PQPart{part("Go program web", yes, machinereport.KindProgram), part("X 1", yes, "")}, one,
			"The cause is its setting `a`. Go program web and X 1 support ML-KEM"},
		"no library known":  {nil, one, "Its setting `a` allows no ML-KEM. Its TLS library may be a cause too, as Hordwise did not identify it"},
		"a library without": {[]machinereport.PQPart{part("X 1", no, "")}, two, "The cause is the library (X 1 cannot do ML-KEM here). Its settings `a` and `b` (which may be for another of its ports) allow no ML-KEM"},
	} {
		files := []machinereport.FileUse{}
		for _, p := range test.parts {
			files = append(files, machinereport.FileUse{Path: p.Path, Programs: []string{"web"}})
		}
		report := &machinereport.Report{ReadinessFacts: &machinereport.ReadinessFacts{Files: files}}
		if got := cause(report, servicereport.Service{Programs: []string{"web"}}, test.parts, test.ruling); got != test.want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// TestLabel: a list of reasons names a service by its programs and port.
func TestLabel(t *testing.T) {
	for want, s := range map[string]entry{
		"mariadbd and mysqld on port 3306":                  {service: servicereport.Service{Port: 3306, Programs: []string{"mariadbd", "mysqld"}}},
		"Tomcat on port 8444 in Podman container web for x": {service: servicereport.Service{Port: 8444, Programs: []string{"java"}, Application: "Tomcat", Container: "Podman container web"}, site: "x"},
	} {
		if got := label(s); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestTitleOfJavaServer: the kind of Java server is named with the program.
func TestTitleOfJavaServer(t *testing.T) {
	tomcat := servicereport.Service{Port: 8444, Programs: []string{"java"}, Application: "Tomcat"}
	if got := title(entry{service: tomcat}); got != "service Tomcat on port 8444" {
		t.Errorf("title %q", got)
	}
}

// A service that runs an old copy of a library uses that copy, and one that runs the
// new file at the same path does not.
func TestServiceOnOldCopy(t *testing.T) {
	const path = "/lib/libssl.so.3"
	parts := []machinereport.PQPart{
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.10", Path: path, PostQuantum: machinereport.ReadyYes},
		{Protocol: machinereport.AnswerTLS, What: "OpenSSL 3.5.9 (old copy, still running)", Path: path, PostQuantum: machinereport.ReadyYes, OldCopy: true, Programs: []string{"httpd"}},
	}
	report := &machinereport.Report{ReadinessFacts: &machinereport.ReadinessFacts{Files: []machinereport.FileUse{{Path: path, Programs: []string{"nginx"}}}}}
	for program, want := range map[string]string{"httpd": parts[1].What, "nginx": parts[0].What} {
		got := librariesOf(report, servicereport.Service{Programs: []string{program}}, parts)
		if len(got) != 1 || got[0].What != want {
			t.Errorf("%s: %+v, want %s", program, got, want)
		}
	}
}
