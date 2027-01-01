package running

import (
	"os"
	"reflect"
	"testing"
)

func TestIsOrdinary(t *testing.T) {
	for uid, want := range map[int]bool{0: false, 33: false, 999: false, 1000: true, 1001: true, 60000: true,
		61184: false, 65519: false, 65534: false, 65536: true, 200001104: true} {
		if isOrdinary(uid) != want {
			t.Errorf("%d: want %v", uid, want)
		}
	}
}

func TestStartedByOrdinary(t *testing.T) {
	for status, want := range map[string]bool{
		"Name:\tnginx\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n": false,
		"Name:\tnginx\nUid:\t33\t33\t33\t33\n":               false,
		"Name:\tnginx\nUid:\t1000\t1000\t1000\t1000\n":       true,
		"Name:\tsudo\nUid:\t1000\t0\t0\t0\n":                 true, // started by a person, with root's rights
		"Name:\tUid: 0\n":                                    true,
		"Uid:\n":                                             true,
	} {
		folder := t.TempDir()
		if err := os.WriteFile(folder+"/status", []byte(status), 0o600); err != nil {
			t.Fatal(err)
		}
		if startedByOrdinary(folder) != want {
			t.Errorf("%q: want %v", status, want)
		}
	}
	if !startedByOrdinary(t.TempDir()) {
		t.Error("one that has ended is not to be trusted")
	}
}

func TestFreeBSDUsers(t *testing.T) {
	if got := freebsdUsers("    1     0\n  812    80\n 2001  1001\nx y\n\n"); !reflect.DeepEqual(got, map[int]int{1: 0, 812: 80, 2001: 1001}) {
		t.Errorf("got %v", got)
	}
}
