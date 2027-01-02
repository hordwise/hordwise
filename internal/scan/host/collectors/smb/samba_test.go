package smb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/machinereport"
	"github.com/hordwise/hordwise/internal/data/report/smbreport"
)

// What the library files of real Sambas have in them, as far as it is read.
const (
	samba49  = "\x00SAMBA_4.9.5_DEBIAN\x00"
	samba416 = "\x00SAMBA_4.16.11_SAMBA4\x00server smb3 signing algorithms\x00AES-128-GMAC AES-128-CMAC HMAC-SHA256\x00"
	samba423 = "\x00SAMBA_4.23.6_UBUNTU\x00server smb3 signing algorithms\x00AES-128-CMAC HMAC-SHA256\x00"
	withSMB1 = "\x00NT LM 0.12\x00"
)

// sambaMachine is the root of a machine with these files.
func sambaMachine(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// sambaSaid is a report's one side in a line, or "" for none.
func sambaSaid(t *testing.T, report *machinereport.Report) string {
	t.Helper()
	if len(report.SMB) == 0 {
		return ""
	}
	side := report.SMB[0]
	if len(report.SMB) != 1 || side.Software != smbreport.Samba || !side.Server || side.Versions == nil || side.Ciphers == nil {
		t.Errorf("%+v", report.SMB)
	}
	text := ""
	for _, v := range side.Versions {
		text += strings.TrimPrefix(v.Name, "SMB ") + " (" + strings.Join(v.Primitives, " ") + "), "
	}
	for _, c := range side.Ciphers {
		text += strings.TrimPrefix(c.Name, "AES-") + " "
	}
	if side.EncryptionRequired {
		text += "required"
	}
	return strings.TrimRight(text, ", ")
}

// TestSamba: the settings were tried on real servers, and these are what those accepted.
func TestSamba(t *testing.T) {
	const (
		v311, v30, v2 = "3.1.1 (AES-CMAC HMAC-SHA-256), ", "3.0 (AES-CMAC), ", "2.0 and 2.1 (HMAC-SHA-256)"
		usual         = v311 + v30 + v2
		four          = ", 128-GCM 128-CCM 256-GCM 256-CCM"
	)
	for name, c := range map[string]struct {
		library, server, settings, want string
	}{
		"nothing set":                  {samba423, withSMB1, "", usual + four},
		"SMB 1":                        {samba423, withSMB1, "min protocol = NT1", usual + ", 1 (MD5)" + four},
		"SMB 1, older names":           {samba423, withSMB1, "server min protocol = LANMAN1", usual + ", 1 (MD5)" + four},
		"SMB 1, left out of it":        {samba423, "", "server min protocol = NT1", usual + four},
		"SMB3 is 3.1.1":                {samba423, "", "Server Min  Protocol=smb3", strings.TrimSuffix(v311, ", ") + four},
		"SMB2 is 2.1":                  {samba423, "", "server min protocol = SMB2\nserver max protocol = SMB3_00", v30 + v2 + ", 128-CCM"},
		"without the cipher of 3.0":    {samba423, "", "protocol = SMB3_02\nserver smb3 encryption algorithms = AES-256-GCM", v2},
		"a list":                       {samba423, "", "server smb3 encryption algorithms = aes-256-gcm;AES-128-CCM, bogus", usual + ", 256-GCM 128-CCM"},
		"a list that takes away":       {samba423, "", "server smb3 encryption algorithms = -AES-128-CCM -AES-128-GCM", v311 + v2 + ", 256-GCM 256-CCM"},
		"a list with none left":        {samba423, "", "server smb3 encryption algorithms = bogus", ""},
		"an empty list":                {samba423, "", "server smb3 encryption algorithms =\nserver smb3 signing algorithms =", usual + four},
		"signing":                      {samba423, "", "server smb3 signing algorithms = HMAC-SHA256", "3.1.1 (HMAC-SHA-256), " + v2 + four},
		"signing, not as SMB 2 does":   {samba423, "", "server smb3 signing algorithms = AES-128-CMAC", "3.1.1 (AES-CMAC), " + strings.TrimSuffix(v30, ", ") + four},
		"GMAC alone":                   {samba416, "", "server smb3 signing algorithms = AES-128-GMAC", "3.1.1 (AES-GMAC)" + four},
		"GMAC alone, taken out":        {samba423, "", "server smb3 signing algorithms = AES-128-GMAC", ""},
		"GMAC, before that":            {samba416, withSMB1, "", "3.1.1 (AES-GMAC AES-CMAC HMAC-SHA-256), " + v30 + v2 + four},
		"no encryption":                {samba423, "", "smb encrypt = No", usual},
		"encryption required":          {samba423, "", "server smb encrypt = Mandatory", usual + four + " required"},
		"a wrong value":                {samba423, "", "server max protocol = SMB4\nserver smb encrypt = maybe", usual + four},
		"the last one counts":          {samba423, "", "smb encrypt = off\nserver smb encrypt = default", usual + four},
		"carried on":                   {samba423, "", "server smb \\\nencrypt = off", usual},
		"a share's own":                {samba423, withSMB1, "[files]\nserver min protocol = NT1\nsmb encrypt = off", usual + four},
		"back in the global section":   {samba423, "", "[files]\npath = /x\n[GLOBAL]\nsmb encrypt = off", usual},
		"only older than SMB 1":        {samba423, withSMB1, "server min protocol = CORE\nserver max protocol = LANMAN2", ""},
		"before 4.11, SMB 1 is on":     {samba49, withSMB1, "", "3.1.1 (AES-CMAC), " + v30 + v2 + ", 1 (MD5), 128-GCM 128-CCM"},
		"before 4.15, no such setting": {samba49, "", "server min protocol = SMB3\nserver smb3 encryption algorithms = AES-256-GCM", "3.1.1 (AES-CMAC), 128-GCM 128-CCM"},
		"no library to read":           {"", "", "", usual + four},
	} {
		files := map[string]string{"/usr/sbin/smbd": "x", "/etc/samba/smb.conf": "[global]\n" + c.settings + "\n", "/usr/lib/x86_64-linux-gnu/samba/libsmbd-base-private-samba.so.0": c.server}
		if c.library != "" {
			files["/usr/lib/x86_64-linux-gnu/libsamba-hostconfig.so.0"] = c.library
		}
		report := &machinereport.Report{}
		collectSamba(report, sambaMachine(t, files))
		if got := sambaSaid(t, report); got != c.want || len(report.Notes) > 0 {
			t.Errorf("%s:\n got %s\nwant %s\n%q", name, got, c.want, report.Notes)
		}
	}
}

// TestSambaFound: only an installed server with a settings file is reported, wherever it is.
func TestSambaFound(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		file  string
	}{
		"FreeBSD":                  {map[string]string{"/usr/local/sbin/smbd": "x", "/usr/local/etc/smb4.conf": "[global]\n"}, "/usr/local/etc/smb4.conf"},
		"settings left behind":     {map[string]string{"/etc/samba/smb.conf": "[global]\n"}, ""},
		"a client's alone":         {map[string]string{"/usr/bin/smbclient": "x", "/etc/samba/smb.conf": "[global]\n"}, ""},
		"no settings":              {map[string]string{"/usr/sbin/smbd": "x"}, ""},
		"a folder, and no program": {map[string]string{"/usr/sbin/smbd/x": "x", "/etc/samba/smb.conf": "[global]\n"}, ""},
		"settings in another file": {map[string]string{"/usr/sbin/smbd": "x", "/etc/samba/smb.conf": "[global]\ninclude = /etc/samba/more.conf\n", "/etc/samba/more.conf": "smb encrypt = off\n"}, "/etc/samba/smb.conf"},
		"settings in its registry": {map[string]string{"/usr/sbin/smbd": "x", "/etc/samba/smb.conf": "[global]\nconfig backend = registry\n"}, "/etc/samba/smb.conf"},
		"its registry is read too": {map[string]string{"/usr/sbin/smbd": "x", "/etc/samba/smb.conf": "[global]\ninclude = registry\n"}, "/etc/samba/smb.conf"},
	} {
		report := &machinereport.Report{}
		collectSamba(report, sambaMachine(t, c.files))
		file := ""
		if len(report.SMB) > 0 {
			file = report.SMB[0].File
		}
		if file != c.file {
			t.Errorf("%s: %q, want %q", name, file, c.file)
		}
		if strings.Contains(name, "registry") != (len(report.Notes) == 1) {
			t.Errorf("%s: notes %q", name, report.Notes)
		}
		if name == "settings in another file" && len(report.SMB[0].Ciphers) > 0 {
			t.Errorf("%s: not read", name)
		}
	}
}
