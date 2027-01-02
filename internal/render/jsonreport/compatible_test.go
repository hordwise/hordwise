package jsonreport

// A program that reads Hordwise's records must go on working when Hordwise is
// updated. Within one format, a field that has been released is therefore never
// removed, renamed or given another type (see results.CurrentFormat). The tests in
// this file hold the Go types to that.
//
// They compare them with testdata/released.schema.json, a copy of
// docs/schema/record.schema.json as the newest release has it. A field added since
// then is not in it, and can still be changed.
//
// The copy for v0.4.0 differs from that release's own in one way: four fields that
// v0.1.0 or a later release did not write yet are not under "required" (image_signing,
// tang_server and encryption_keys of a machine, and public_only of an encryption key).
// The schema has left such fields out by itself since then (see relaxNewFields).
//
// As part of each release, once these tests pass, copy the schema there:
//
//	cp docs/schema/record.schema.json internal/render/jsonreport/testdata/released.schema.json
//
// Never copy it to make a failing test pass: that hides the change from the test, but
// not from the programs that read the records.

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hordwise/hordwise/internal/data/results"
)

const releasedSchemaFile = "testdata/released.schema.json"

// TestReleasedFieldsStay fails when a released field is gone, has another type, or
// may now be left out of a record that always had it.
func TestReleasedFieldsStay(t *testing.T) {
	released := releasedSchema()
	format := formatOf(released)
	if fmt.Sprint(format) != fmt.Sprint(results.CurrentFormat) {
		// A new format is there to make such changes. It is held to its own
		// fields from its first release on.
		t.Skipf("the newest release writes format %v, and this version format %d", format, results.CurrentFormat)
	}

	// Through JSON, so that both are made of the same Go types.
	data, err := json.Marshal(recordSchema())
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range brokenPromises(released, decodeSchema(t, data)) {
		t.Errorf("%s. Programs that read the records rely on it: keep it as it was, and add a new field instead", problem)
	}
}

// releasedSchema is the schema of the newest release's records.
func releasedSchema() node {
	data, err := os.ReadFile(releasedSchemaFile)
	if err != nil {
		panic(err)
	}
	var s node
	if err := json.Unmarshal(data, &s); err != nil {
		panic(err)
	}
	return s
}

// formatOf gives the record format that a schema is for.
func formatOf(s node) any { return s["properties"].(node)["format"].(node)["const"] }

func decodeSchema(t *testing.T, data []byte) node {
	t.Helper()
	var s node
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// brokenPromises lists what a reader of the old schema's records could not rely on in
// those of the new one. New fields are no problem, as readers pass over them.
func brokenPromises(before, now node) []string {
	c := comparison{before: before, now: now, seen: map[[2]string]bool{}}
	c.compare(before, now, "record")
	return c.problems
}

// comparison walks through two schemas together, from the record down. It goes by the
// names in the JSON and not by those of the definitions, which are Go's: renaming a Go
// type changes nothing for a reader.
type comparison struct {
	before, now node

	// seen has the pairs of definitions compared already. Many fields share a
	// definition, and some definitions hold themselves.
	seen     map[[2]string]bool
	problems []string
}

func (c *comparison) problem(where, format string, args ...any) {
	c.problems = append(c.problems, where+" "+fmt.Sprintf(format, args...))
}

// compare compares the schemas of one value. where is its place in the record.
func (c *comparison) compare(before, now node, where string) {
	if was, is := kindOf(before), kindOf(now); was != is {
		c.problem(where, "was %s and is now %s", was, is)
		return
	}
	before, now = withoutNull(before), withoutNull(now)

	from, _ := before["$ref"].(string)
	to, _ := now["$ref"].(string)
	if from != "" || to != "" {
		pair := [2]string{from, to}
		if c.seen[pair] {
			return
		}
		c.seen[pair] = true
		before, now = definition(c.before, before), definition(c.now, now)
	}

	// What a list or a map holds.
	for key, name := range map[string]string{"items": where + "[]", "additionalProperties": where + ".*"} {
		if inside, ok := before[key].(node); ok {
			// Only an object can lack it here, if it was a map and now has fixed fields.
			if insideNow, ok := now[key].(node); ok {
				c.compare(inside, insideNow, name)
			} else {
				c.problem(where, "was a map and is now an object with fixed fields")
			}
		}
	}

	fields, _ := before["properties"].(node)
	fieldsNow, _ := now["properties"].(node)
	required, _ := before["required"].([]any)
	requiredNow, _ := now["required"].([]any)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		place := where + "." + name
		field, ok := fieldsNow[name].(node)
		if !ok {
			c.problem(place, "was removed or renamed")
			continue
		}
		if slices.Contains(required, any(name)) && !slices.Contains(requiredNow, any(name)) {
			c.problem(place, "was always written and can now be left out")
		}
		c.compare(fields[name].(node), field, place)
	}
}

// kindOf says what kind of value a schema describes, in words that differ when a reader
// would notice: "string (date-time)", "integer or null". It does not look inside.
func kindOf(s node) string {
	inner := withoutNull(s)
	kind := "any value"
	switch t := inner["type"].(type) {
	case string:
		kind = t
	case []any: // such as "integer" and "null"
		names := []string{}
		for _, name := range t {
			names = append(names, fmt.Sprint(name))
		}
		slices.Sort(names)
		kind = strings.Join(names, " or ")
	default:
		if inner["$ref"] != nil {
			kind = "object" // every definition is a struct
		} else if value, ok := inner["const"]; ok {
			kind = fmt.Sprintf("always %v", value)
		}
	}
	for _, key := range []string{"format", "contentEncoding"} {
		if value, ok := inner[key].(string); ok {
			kind += " (" + value + ")"
		}
	}
	if _, ok := s["anyOf"]; ok {
		kind += " or null"
	}
	return kind
}

// withoutNull gives the schema inside one that orNull made, and any other as it is.
func withoutNull(s node) node {
	if choices, ok := s["anyOf"].([]any); ok {
		return choices[0].(node)
	}
	return s
}

// definition gives what a reference points to, and any other schema as it is.
func definition(schema, s node) node {
	reference, ok := s["$ref"].(string)
	if !ok {
		return s
	}
	return schema["$defs"].(node)[strings.TrimPrefix(reference, "#/$defs/")].(node)
}

// TestBrokenPromises tries the comparison itself on small schemas, as the real one
// should never have anything to find.
func TestBrokenPromises(t *testing.T) {
	const before = `{"type": "object", "required": ["port", "parts"], "properties": {
		"port": {"type": ["integer", "null"]},
		"when": {"type": "string", "format": "date-time"},
		"parts": {"type": "array", "items": {"$ref": "#/$defs/a.Part"}},
		"named": {"type": "object", "additionalProperties": {"type": "string"}},
		"part": {"anyOf": [{"$ref": "#/$defs/a.Part"}, {"type": "null"}]}},
		"$defs": {"a.Part": {"type": "object", "required": ["name"], "properties": {
			"name": {"type": "string"}, "inner": {"$ref": "#/$defs/a.Part"}}}}}`
	for _, c := range []struct {
		name string
		// Pairs of old and new text, as strings.NewReplacer takes them.
		change []string
		want   []string
	}{
		{"nothing changed", nil, nil},
		{"a new field", []string{`"when":`, `"extra": {"type": "string"}, "when":`}, nil},
		{"a field now always written", []string{`"required": ["port", "parts"]`, `"required": ["port", "parts", "when"]`}, nil},
		{"another name for the Go type", []string{"a.Part", "b.Piece"}, nil},
		{"renamed", []string{`"when":`, `"at":`}, []string{"record.when was removed or renamed"}},
		{"removed from a shared part", []string{`"name": {"type": "string"}, `, ""}, []string{"record.part.name was removed or renamed"}},
		{"another type", []string{`["integer", "null"]`, `"string"`}, []string{"record.port was integer or null and is now string"}},
		{"no longer null", []string{`["integer", "null"]`, `"integer"`}, []string{"record.port was integer or null and is now integer"}},
		{"another form of text", []string{`, "format": "date-time"`, ""}, []string{"record.when was string (date-time) and is now string"}},
		{"another type in a list", []string{`"items": {"$ref": "#/$defs/a.Part"}`, `"items": {"type": "string"}`}, []string{"record.parts[] was object and is now string"}},
		{"another type in a map", []string{`"additionalProperties": {"type": "string"}`, `"additionalProperties": {"type": "integer"}`}, []string{"record.named.* was string and is now integer"}},
		{"a map made an object", []string{`"additionalProperties": {"type": "string"}`, `"properties": {}`}, []string{"record.named was a map and is now an object with fixed fields"}},
		{"now left out at times", []string{`"required": ["port", "parts"]`, `"required": ["parts"]`}, []string{"record.port was always written and can now be left out"}},
	} {
		now := strings.NewReplacer(c.change...).Replace(before)
		if len(c.change) > 0 && now == before {
			t.Fatalf("%s: the change was not made", c.name)
		}
		got := brokenPromises(decodeSchema(t, []byte(before)), decodeSchema(t, []byte(now)))
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, not %q", c.name, got, c.want)
		}
	}
}
