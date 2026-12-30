package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Messages go through the cleaning writers in messages.go. A file that used
// os.Stderr itself would send a scanned machine's control codes on to the
// terminal.
func TestMessagesAreCleaned(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("no source files found", err)
	}
	for _, file := range files {
		if file == "messages.go" || strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "os.Stderr") {
			t.Errorf("%s writes to os.Stderr: use stderr (messages.go)", file)
		}
	}
}

// TestErrorsHaveNoBackticks: a report puts an option in backticks, which only look like
// something to type in a message on the terminal.
func TestErrorsHaveNoBackticks(t *testing.T) {
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("HELLO THERE\r\n"))
			defer conn.Close() // stays open until the test ends
		}
	}()

	printed := errorOutput(t, func() { _ = run([]string{server.Addr().String(), "--no-save"}) })
	if !strings.Contains(printed, "such as --protocol smtp") || strings.Contains(printed, "`") {
		t.Errorf("printed %q", printed)
	}
}
