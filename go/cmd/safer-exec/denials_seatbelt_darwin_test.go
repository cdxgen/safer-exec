package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func TestTagDenials(t *testing.T) {
	got := tagDenials("(deny default)\n(allow process-fork)\n(deny file-read* (regex #\"/\\.[^/]+\"))\n", "t")
	want := "(deny default (with message \"t\"))\n(allow process-fork)\n(deny file-read* (regex #\"/\\.[^/]+\") (with message \"t\"))\n"
	if got != want {
		t.Errorf("tagDenials = %q", got)
	}
}

func TestParseSeatbeltDenials(t *testing.T) {
	line := func(pid int, message string) string {
		data, _ := json.Marshal(map[string]any{"processID": pid, "eventMessage": message})
		return string(data) + "\n"
	}
	out := line(0, "Sandbox: node(12) deny(1) file-write-create /private/tmp/a b\ntag") +
		line(0, "3 duplicate reports for Sandbox: Code Helper(13) deny(1) network-outbound remote:*:443\ntag") +
		line(0, "Sandbox: node(12) deny(1) file-write-create /private/tmp/new\nline\ntag") +
		line(0, "Sandbox: cat(14) deny(1) file-read-data /private/etc/hosts\nother-run") +
		// Text that a process logged itself is not a report.
		line(99, "Sandbox: x(1) deny(1) file-read-data /forged\ntag") +
		line(0, "Sandbox: cat(15) deny(1) file-read-data /private/etc/hosts\ntag-probe")
	found, caughtUp := parseSeatbeltDenials([]byte(out), "tag")
	want := []config.Denial{
		{Operation: "file-write", Detail: "file-write-create", Path: "/private/tmp/a b", PID: 12, Process: "node", Confidence: "reported", Source: "seatbelt", Count: 1},
		{Operation: "network-connect", Detail: "network-outbound", Host: "*", Port: 443, PID: 13, Process: "Code Helper", Confidence: "reported", Source: "seatbelt", Count: 3},
		{Operation: "file-write", Detail: "file-write-create", Path: "/private/tmp/new\nline", PID: 12, Process: "node", Confidence: "reported", Source: "seatbelt", Count: 1},
	}
	if !caughtUp || !slices.Equal(found, want) {
		t.Errorf("caughtUp %v, found %+v", caughtUp, found)
	}
}

// TestReportDenials allows a few runs, because the kernel drops reports when
// it is busy.
func TestReportDenials(t *testing.T) {
	var last config.DenialReport
	for range 4 {
		refused := filepath.Join(t.TempDir(), "refused")
		// The command hides the refusal behind exit code 0.
		cfg := config.ExecConfig{
			Cmd:           "/bin/sh",
			Args:          []string{"-c", `echo x > "$1" 2>/dev/null; true`, "sh", refused},
			ReportDenials: true,
		}
		code, stdout, stderr := runEngine(t, cfg)
		_, data, found := strings.Cut(stdout, "DENIALS:")
		if code != 0 || !found {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if _, err := os.Stat(refused); !os.IsNotExist(err) {
			t.Fatal("the file was written")
		}
		last = config.DenialReport{}
		if err := json.Unmarshal([]byte(data), &last); err != nil {
			t.Fatal(err)
		}
		want := resolvePath(filepath.Dir(refused)) + "/refused"
		if slices.ContainsFunc(last.Denials, func(d config.Denial) bool {
			return d.Operation == "file-write" && d.Path == want && d.Process != ""
		}) {
			return
		}
	}
	if last.Coverage != "logged" {
		t.Skipf("the unified log is not readable here: %s", last.Note)
	}
	t.Errorf("no refusal of the write in %+v", last.Denials)
}
