package netreport

import (
	"reflect"
	"slices"
	"testing"

	"github.com/hordwise/hordwise/internal/data/report/coverage"
)

// parts gives the parts of a report that have this field: pointers to a struct with it, but
// for a report inside the report, and for the coverage, which is made from the parts.
func parts(report reflect.Value, field string) []reflect.Value {
	found := []reflect.Value{}
	for i := range report.NumField() {
		part := report.Field(i)
		if part.Kind() != reflect.Pointer || part.Type().Elem().Kind() != reflect.Struct || part.Type() == reflect.PointerTo(report.Type()) ||
			part.Type() == reflect.TypeFor[*coverage.Server]() || part.Type() == reflect.TypeFor[*coverage.Client]() {
			continue
		}
		if f, has := part.Type().Elem().FieldByName(field); has && f.Type == reflect.TypeFor[[]string]() && f.PkgPath == "" {
			found = append(found, part)
		}
	}
	return found
}

// TestEveryPartCounts: a part that was left out of Incomplete or AllProblems would be taken
// for one that was read in full.
func TestEveryPartCounts(t *testing.T) {
	service := &Service{}
	if got := service.Incomplete(); got != nil {
		t.Errorf("no parts, but incomplete: %q", got)
	}
	all := parts(reflect.ValueOf(service).Elem(), "Incomplete")
	want := []string{}
	for i := range all {
		word := string(rune('a' + i))
		all[i].Set(reflect.New(all[i].Type().Elem()))
		all[i].Elem().FieldByName("Incomplete").Set(reflect.ValueOf([]string{word}))
		want = append(want, word)
	}
	got := service.Incomplete()
	slices.Sort(got)
	if len(want) != 10 || !slices.Equal(got, want) {
		t.Errorf("a service: %q, want the 10 of %q", got, want)
	}

	client := &Client{Problems: []string{"0"}}
	if got := client.AllProblems(); !slices.Equal(got, []string{"0"}) {
		t.Errorf("no parts: %q", got)
	}
	want = []string{"0"}
	for i, part := range parts(reflect.ValueOf(client).Elem(), "Problems") {
		word := string(rune('a' + i))
		part.Set(reflect.New(part.Type().Elem()))
		part.Elem().FieldByName("Problems").Set(reflect.ValueOf([]string{word}))
		want = append(want, word)
	}
	got = client.AllProblems()
	slices.Sort(got)
	if len(want) != 4 || !slices.Equal(got, want) {
		t.Errorf("a client: %q, want the 4 of %q", got, want)
	}
}
