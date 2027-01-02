package vpn

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/ikereport"
	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/vpnreport"
)

// fakeRegistry is a registry made of maps, for the tests. The keys are "key|name".
type fakeRegistry struct {
	integers map[string]uint64
	strings  map[string]string
	cards    []string
}

func (r fakeRegistry) Integer(key, name string) (uint64, bool) {
	v, ok := r.integers[key+"|"+name]
	return v, ok
}

func (r fakeRegistry) Strings(key, name string) ([]string, bool) {
	v, ok := r.strings[key+"|"+name]
	return strings.Split(v, ","), ok
}

func (r fakeRegistry) SubKeys(key string) []string {
	if key == networkCardsKey {
		return r.cards
	}
	return nil
}

// vpnServer is the registry of Windows Server 2028's preview with the VPN server set up, where
// IKEv2 and SSTP were on, and L2TP and PPTP off.
func vpnServer() fakeRegistry {
	r := fakeRegistry{integers: map[string]uint64{
		routingKey + "|Start":                                2,
		routingKey + `\Parameters|RouterType`:                1,
		routingKey + `\Parameters\IKEV2|EncryptionType`:      1,
		routingKey + `\Parameters\L2TP|EncryptionType`:       1,
		sstpKey + "|UseHttps":                                1,
		networkCardsKey + `\0005|WanEndpoints`:               1, // PPPoE
		networkCardsKey + `\0005|EnableForRas`:               1,
		networkCardsKey + `\0000|SomethingElse`:              1, // a real network card
		networkCardsKey + `\Properties|AnUnreadableKeysName`: 1,
	}, strings: map[string]string{
		networkCardsKey + `\0000|MatchingDeviceId`: `pci\ven_1af4&dev_1000`,
		networkCardsKey + `\0005|MatchingDeviceId`: "ms_pppoeminiport",
	}, cards: []string{"0000", "0005", "Properties"}}
	r.set("0001", "ms_sstpminiport", 128, 1, 1)
	r.set("0002", "ms_agilevpnminiport", 128, 1, 0)
	r.set("0003", "ms_l2tpminiport", 0, 0, 0)
	r.set("0004", "ms_pptpminiport", 0, 0, 0)
	r.cards = append(r.cards, "0001", "0002", "0003", "0004")
	return r
}

// set gives a miniport its settings.
func (r fakeRegistry) set(card, device string, connections, users, networks uint64) {
	key := networkCardsKey + `\` + card
	r.strings[key+"|MatchingDeviceId"] = device
	r.integers[key+"|WanEndpoints"], r.integers[key+"|EnableForRas"], r.integers[key+"|EnableForRouting"] = connections, users, networks
}

// policy gives a type of VPN a custom policy, as Set-VpnServerConfiguration writes it.
func (r fakeRegistry) policy(key string, group, encryption, integrity uint64) {
	key = routingKey + `\Parameters\` + key
	r.integers[key+"|DHGroup"], r.integers[key+"|EncryptionMethod"], r.integers[key+"|IntegrityMethod"] = group, encryption, integrity
}

func TestReadWindowsServer(t *testing.T) {
	got := readWindowsServer(vpnServer(), true)
	want := &vpnreport.WindowsServer{Running: true, Types: []vpnreport.WindowsVPNType{
		{Name: "IKEv2", Enabled: true, EncryptionLevel: "optional"}, {Name: "SSTP", Enabled: true}, {Name: "L2TP", EncryptionLevel: "optional"}, {Name: "PPTP"}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// TestNoWindowsServer: a VPN server that is not installed, is switched off, was taken away, or has
// every type of VPN off is not listed. What Server 2022 had after its server was taken away is
// the third: its ports were left as they were.
func TestNoWindowsServer(t *testing.T) {
	for name, change := range map[string]func(fakeRegistry){
		"not installed": func(r fakeRegistry) { delete(r.integers, routingKey+"|Start") },
		"disabled":      func(r fakeRegistry) { r.integers[routingKey+"|Start"] = serviceDisabled },
		"taken away":    func(r fakeRegistry) { r.integers[routingKey+`\Parameters|RouterType`] = 0 },
		"a router only": func(r fakeRegistry) {
			r.set("0001", "ms_sstpminiport", 128, 0, 0)
			r.set("0002", "ms_agilevpnminiport", 0, 1, 0)
		},
	} {
		registry := vpnServer()
		change(registry)
		if got := readWindowsServer(registry, true); got != nil {
			t.Errorf("%s: %+v", name, got)
		}
		report := &machinereport.Report{}
		collectWindows(report, registry, true)
		if report.VPN != nil || !reflect.DeepEqual(report.Notes, []string{windowsNote}) {
			t.Errorf("%s: VPN %+v, notes %q", name, report.VPN, report.Notes)
		}
	}
	report := &machinereport.Report{}
	collectWindows(report, vpnServer(), false)
	if report.VPN == nil || report.VPN.WindowsServer == nil || report.VPN.WindowsServer.Running || !reflect.DeepEqual(report.Notes, []string{serverNote}) {
		t.Errorf("a server: VPN %+v, notes %q", report.VPN, report.Notes)
	}
}

// TestWindowsPolicies: the numbers of a custom policy are those of Windows' own command. The first
// two were set with it on Server 2028.
func TestWindowsPolicies(t *testing.T) {
	registry := vpnServer()
	registry.policy(`IKEV2\IKEv2CustomPolicy`, 5, 6, 3) // ECP384, GCMAES256, SHA384
	registry.policy(`L2TP\L2TPCustomPolicy`, 3, 4, 2)   // Group14, AES256, SHA256
	types := readWindowsServer(registry, true).Types
	want := &vpnreport.WindowsIPsecPolicy{KeyEstablishment: ikereport.DescribeKeyEstablishment(20), Encryption: "AES-GCM-16 (256-bit key)", Integrity: "SHA-384"}
	if !reflect.DeepEqual(types[0].CustomPolicy, want) {
		t.Errorf("IKEv2: %+v", types[0].CustomPolicy)
	}
	want = &vpnreport.WindowsIPsecPolicy{KeyEstablishment: ikereport.DescribeKeyEstablishment(14), Encryption: "AES-CBC (256-bit key)", Integrity: "SHA-256"}
	if !reflect.DeepEqual(types[2].CustomPolicy, want) {
		t.Errorf("L2TP: %+v", types[2].CustomPolicy)
	}

	// What a later Windows may add is not taken for something else.
	registry.policy(`IKEV2\IKEv2CustomPolicy`, 7, 7, 4)
	registry.integers[routingKey+`\Parameters\IKEV2|EncryptionType`] = 9
	registry.integers[sstpKey+"|UseHttps"] = 0
	types = readWindowsServer(registry, true).Types
	policy := types[0].CustomPolicy
	if policy.KeyEstablishment.Name != "not known (7)" || len(policy.KeyEstablishment.Primitives) != 0 || policy.Encryption != "not known (7)" ||
		policy.Integrity != "not known (4)" || types[0].EncryptionLevel != "not known (9)" || !types[1].TLSElsewhere {
		t.Errorf("later numbers: %+v, %+v", types[0], *policy)
	}
}
