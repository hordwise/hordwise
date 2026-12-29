package policy

// How a mistake in a policy file is worded.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// inFile says which policy file has a mistake, and what it is, as a sentence.
func inFile(path string, err error) error {
	what := err.Error()
	first, size := utf8.DecodeRuneInString(what)
	return fmt.Errorf("there is a mistake in %s. %s", path, string(unicode.ToUpper(first))+what[size:])
}

// errMoreText is the error for text after the end of the policy.
var errMoreText = errors.New("there is more text after the end of the policy")

// notJSON words an error for a file that is not JSON, with the line of the
// mistake. It gives nil if the file is JSON.
func notJSON(data []byte) error {
	var anything any
	var syntax *json.SyntaxError
	if !errors.As(json.Unmarshal(data, &anything), &syntax) {
		return nil
	}
	// Offset counts the bytes read, the wrong one included.
	before := min(max(int(syntax.Offset)-1, 0), len(data))
	line := 1 + strings.Count(string(data[:before]), "\n")
	return fmt.Errorf("the file is not valid JSON (line %d, %w)", line, syntax)
}

// wrongField words the errors Go's JSON reader gives for valid JSON that is not a
// policy: a field that a policy does not have, or one with the wrong kind of value.
func wrongField(err error) error {
	if _, field, found := strings.Cut(err.Error(), "unknown field "); found {
		return fmt.Errorf("a policy has no field called %s", field)
	}
	var wrong *json.UnmarshalTypeError
	if !errors.As(err, &wrong) {
		return err
	}
	kind, _, _ := strings.Cut(wrong.Value, " ") // "number 1.5"
	if plain := map[string]string{"string": "text", "number": "a number", "bool": "true or false", "array": "a list", "object": "an object"}[kind]; plain != "" {
		kind = plain
	}
	if wrong.Field == "" {
		return fmt.Errorf("a policy cannot be %s", kind)
	}
	return fmt.Errorf("%q cannot be %s", wrong.Field, kind)
}
