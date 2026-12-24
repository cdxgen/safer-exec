package main

import (
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func resetDenials(t *testing.T) {
	t.Helper()
	reset := func() {
		denials.coverage, denials.method, denials.note = "", "", ""
		denials.entries, denials.index, denials.truncated = nil, nil, false
	}
	reset()
	t.Cleanup(reset)
}

func TestAddDenial(t *testing.T) {
	resetDenials(t)
	read := config.Denial{Operation: "file-read", Path: "/a"}
	addDenial(read)
	addDenial(read)
	read.Count = 3
	addDenial(read)
	addProxyDenial("CONNECT example.com:443")
	if len(denials.entries) != 2 || denials.entries[0].Count != 5 {
		t.Fatalf("entries = %+v", denials.entries)
	}
	if d := denials.entries[1]; d.Host != "example.com" || d.Port != 443 || d.Source != "egress-proxy" {
		t.Errorf("proxy entry = %+v", d)
	}
	addProxyDenial("GET http://other.example/path")
	if d := denials.entries[2]; d.Host != "other.example" || d.Port != 80 || d.Detail != "GET" {
		t.Errorf("proxy entry of a URL = %+v", d)
	}
	for i := range maxDenials {
		addDenial(config.Denial{Operation: "file-read", PID: i + 1})
	}
	if len(denials.entries) != maxDenials || !denials.truncated {
		t.Errorf("%d entries, truncated %v", len(denials.entries), denials.truncated)
	}
}

func TestProxyMakesCoveragePartial(t *testing.T) {
	resetDenials(t)
	noteProxy()
	if denials.coverage != "partial" {
		t.Errorf("coverage = %q", denials.coverage)
	}
	setDenialCoverage("logged", "seatbelt-log", "")
	noteProxy()
	if denials.coverage != "logged" {
		t.Errorf("a proxy lowered the coverage to %q", denials.coverage)
	}
}
