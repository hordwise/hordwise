package truststore

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// anchorList makes an Anchors.plist, as macOS has it: under a key identifier, a list of
// certificates, each with its type and fingerprint. There are few enough objects for a
// one-byte number each.
func anchorList(entries ...[2]string) string {
	objects := []string{"", "\x51k", ""} // the dictionary, its one key, its list
	add := func(object string) string {
		objects = append(objects, object)
		return string(rune(len(objects) - 1))
	}
	text := func(s string) string {
		if len(s) < 15 {
			return string([]byte{0x50 | byte(len(s))}) + s
		}
		return "\x5f\x10" + string([]byte{byte(len(s))}) + s
	}
	typeKey, sumKey := add(text("type")), add(text("sha2"))
	list := ""
	for _, entry := range entries {
		kind, sum := add(text(entry[0])), add(text(entry[1]))
		list += add("\xd2" + typeKey + sumKey + kind + sum)
	}
	objects[0], objects[2] = "\xd1\x01\x02", string([]byte{0xa0 | byte(len(entries))})+list

	data, table := []byte("bplist00"), []byte{}
	for _, object := range objects {
		table = binary.BigEndian.AppendUint16(table, uint16(len(data)))
		data = append(data, object...)
	}
	start := uint64(len(data))
	data = append(append(data, table...), 0, 0, 0, 0, 0, 0, 2, 1)
	data = binary.BigEndian.AppendUint64(data, uint64(len(objects)))
	data = binary.BigEndian.AppendUint64(data, 0)
	return string(binary.BigEndian.AppendUint64(data, start))
}

// Only the certificates that programs trust are macOS's trust store, and a name in the
// list never leads out of its folder.
func TestReadMacOS(t *testing.T) {
	root := t.TempDir()
	trusted, other, missing := newRoot(t, "Trusted"), newRoot(t, "For one use"), newRoot(t, "Missing")
	sum := func(der []byte) string { return fmt.Sprintf("%X", sha256.Sum256(der)) }
	put(t, root, MacOSAnchors+"/"+sum(trusted)+".cer", string(trusted))
	put(t, root, MacOSAnchors+"/"+sum(other)+".cer", string(other))
	put(t, root, macOSAnchorList, anchorList([2]string{"system", sum(trusted)}, [2]string{"custom", sum(other)},
		[2]string{"system", "../../secret"}, [2]string{"system", sum(missing)}))

	result := Read(root, nil)
	if len(result.Stores) != 1 {
		t.Fatalf("got %d stores: %v", len(result.Stores), result.Problems)
	}
	store := result.Stores[0]
	if store.Path != MacOSAnchors || store.Kind != KindSystem || len(store.Certificates) != 1 || store.Certificates[0].Subject.CommonName != "Trusted" {
		t.Errorf("got %+v", store)
	}
	if want := "Hordwise could not read 1 certificate in " + MacOSAnchors; len(result.Problems) != 1 || result.Problems[0] != want {
		t.Errorf("got %q, want %q", result.Problems, want)
	}
}

// A list that cannot be read is a problem, never a missing store without a word.
func TestReadMacOSList(t *testing.T) {
	for name, text := range map[string]string{
		"XML":            "<?xml version=\"1.0\"?><plist><dict></dict></plist> with some more text",
		"damaged":        "bplist00" + strings.Repeat("\xff", 40),
		"nothing in it":  anchorList(),
		"none are roots": anchorList([2]string{"custom", strings.Repeat("A", 64)}),
	} {
		root := t.TempDir()
		put(t, root, macOSAnchorList, text)
		if result := Read(root, nil); len(result.Stores) != 0 || len(result.Problems) != 1 || !strings.HasPrefix(result.Problems[0], "Hordwise could not read macOS's own list") {
			t.Errorf("%s: %+v", name, result)
		}
	}
}
