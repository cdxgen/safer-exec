package main

import (
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// platformWritable returns the paths that the command can write without a
// grant.
func platformWritable(cfg config.ExecConfig) []string {
	_, writable := systemGrants(cfg)
	return writable
}

// setReportPath is for platforms that check the report file from inside the
// sandbox. unveil's rules are known in advance.
func setReportPath(string) {}

// gapNames are the names in the isolation record of what unenforced reports,
// by the start of its text.
var gapNames = []struct{ start, name string }{
	{"allowHosts", "host-filtering"},
	{"allowPorts", "network-rules"},
	{"allowListen", "listen-rules"},
	{"proxyEgress", "egress-proxy"},
	{"allowURLRules", "url-rules"},
	{"maxCPUCores", "resource-limits"},
	{"maxProcesses", "resource-limits"},
	{"I/O rate limits", "resource-limits"},
	{"allowExec", "allow-exec"},
	{"blockExec", "block-exec"},
	{"blockJIT", "block-jit"},
	{"seccompFilters", "seccomp-filters"},
	{"blockCrypto", "block-crypto"},
	{"strictFIPS", "strict-fips"},
	{"lockFiles", "lock-files"},
	{"privateTmp", "private-tmp"},
	{"protectHome", "protect-home"},
	{"protectSystem", "protect-system"},
	{"denyPersistenceWrites", "persistence-writes"},
}

// noteGaps records what unenforced reports. What only observes the command
// does not weaken the sandbox and becomes a note.
func noteGaps(missing []string) {
	for _, text := range missing {
		name := ""
		for _, gap := range gapNames {
			if strings.HasPrefix(text, gap.start) {
				name = gap.name
				break
			}
		}
		if name == "" {
			contract2.note("not available on OpenBSD: " + text)
			continue
		}
		contract2.miss(name, "not enforced on OpenBSD: "+text)
	}
}

// platformFeatures are the features that not every platform has.
var platformFeatures []string
