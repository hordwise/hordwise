package results

import (
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/netreport"
	"github.com/hordwise/hordwise/internal/data/report/scalar"
)

// findFixtures is a small set of newest records: two servers on one host,
// a client and a machine.
func findFixtures() (servers, clients, hosts []Record) {
	server := func(host, port string) Record {
		return Record{Kind: KindService, Service: &netreport.Service{Target: netreport.Target{Host: host, Port: scalar.ParsePort(port)}}}
	}
	servers = []Record{server("www.example.com", "443"), server("www.example.com", "22"), server("db.example.com", "5432")}
	clients = []Record{{Kind: KindClient, ScannedFrom: "laptop1", Client: &netreport.Client{Client: netreport.ClientAddress{IPAddress: "192.0.2.9"}}}}
	hosts = []Record{{Kind: KindMachine, MachineID: "3f2a9c0d41b7e865", Machine: &machinereport.Report{Machine: machinereport.Machine{HostName: "Web01"}}}}
	return servers, clients, hosts
}

func TestFindByEachName(t *testing.T) {
	servers, clients, hosts := findFixtures()
	for name, wantKind := range map[string]string{
		"www.example.com:443": KindService,
		"DB.example.com":      KindService, // case is ignored; the host alone is enough when only one
		"192.0.2.9":           KindClient,
		"web01":               KindMachine,
		"machine Web01":       KindMachine,
		"3f2a9c0d41b7e865":    KindMachine,
	} {
		records, err := FindAll(servers, clients, hosts, name)
		if err != nil || len(records) != 1 || records[0].Kind != wantKind {
			t.Errorf("FindAll %q = %d records, error %v; want one of kind %q", name, len(records), err, wantKind)
		}
	}
}

func TestFindErrors(t *testing.T) {
	servers, clients, hosts := findFixtures()
	for name, want := range map[string]string{
		"":       "needs the name",
		"nosuch": "no result has the name",
	} {
		_, err := FindAll(servers, clients, hosts, name)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("FindAll %q: error %v, want one containing %q", name, err, want)
		}
	}
	// The error lists what the file holds, so the person can pick.
	_, err := FindAll(servers, clients, hosts, "nosuch")
	if !strings.Contains(err.Error(), "www.example.com:443") || !strings.Contains(err.Error(), "machine Web01") {
		t.Errorf("the error should list the choices: %v", err)
	}
}

// TestFindAllMatches checks that a name that fits several results gives all
// of them: here one host on two ports.
func TestFindAllMatches(t *testing.T) {
	servers, clients, hosts := findFixtures()
	records, err := FindAll(servers, clients, hosts, "WWW.example.com")
	if err != nil || len(records) != 2 {
		t.Errorf("FindAll = %d records, error %v; want both ports", len(records), err)
	}
}

// TestFindReadsATarget: --name takes a server as a scan takes it, whatever else its
// label says, such as the machine it was scanned from.
func TestFindReadsATarget(t *testing.T) {
	servers := []Record{
		NewServiceRecord(server("www.example.com", "443", ""), laptop, "london"),
		NewServiceRecord(server("www.example.com", "8443", ""), laptop, ""),
		NewServiceRecord(server("::1", "443", ""), laptop, ""),                    // its label names the machine
		NewServiceRecord(server("2001:db8::1", "443", "web.example"), laptop, ""), // and this one's the name asked for
	}
	for name, want := range map[string]int{
		"www.example.com 443":      1,
		"www.example.com   443":    1,
		"WWW.example.com:443":      1,
		"www.example.com:0443":     1,
		"www.example.com.:443":     1,
		"www.example.com.":         2,
		"www.example.com":          2,
		"[::1]:443":                1,
		"[::1] 443":                1,
		"::1 443":                  1,
		"::1:443":                  1, // as an earlier version took it
		"[::1]":                    1,
		"0:0::1":                   1,
		"[2001:db8::1]:443":        1,
		"[2001:0DB8:0::1]:443":     1,
		"www.example.com 80":       0,
		"www.example.com:":         2,
		"www.example.com port 443": 0,
		"example.com:443":          0,
		"[::2]:443":                0,
		":443":                     0,
		"[]":                       0,
	} {
		found, err := FindAll(servers, nil, nil, name)
		if len(found) != want || (err == nil) != (want > 0) {
			t.Errorf("%q: found %d, want %d (error %v)", name, len(found), want, err)
		}
	}
}
