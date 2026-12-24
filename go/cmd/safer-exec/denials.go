// The answer to "did the sandbox refuse something", for reportDenials.

package main

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// maxDenials bounds the entries of one report.
const maxDenials = 1000

// denials collects what the run was refused. The platform engine says how much
// of that it can see; an engine that says nothing reports coverage "none".
var denials struct {
	sync.Mutex
	coverage, method, note string
	entries                []config.Denial
	index                  map[config.Denial]int
	truncated              bool
}

// setDenialCoverage records how the refusals of the sandbox's own rules were
// found: "logged", "partial" or "none".
func setDenialCoverage(coverage, method, note string) {
	denials.Lock()
	defer denials.Unlock()
	denials.coverage, denials.method, denials.note = coverage, method, note
}

// addDenial adds d, or its count to the entry that is otherwise the same.
func addDenial(d config.Denial) {
	denials.Lock()
	defer denials.Unlock()
	count := max(d.Count, 1)
	d.Count = 0
	if i, ok := denials.index[d]; ok {
		denials.entries[i].Count += count
		return
	}
	if len(denials.entries) >= maxDenials {
		denials.truncated = true
		return
	}
	if denials.index == nil {
		denials.index = map[config.Denial]int{}
	}
	denials.index[d] = len(denials.entries)
	d.Count = count
	denials.entries = append(denials.entries, d)
}

// addProxyDenial records a request that the egress proxy refused. subject is
// the method and the target, a host with its port or a URL.
func addProxyDenial(subject string) {
	d := config.Denial{Operation: "network-connect", Host: subject, Confidence: "reported", Source: "egress-proxy"}
	if method, target, ok := strings.Cut(subject, " "); ok {
		d.Detail, d.Host = method, target
	}
	if u, err := url.Parse(d.Host); err == nil && u.Host != "" {
		d.Host = u.Host
		if u.Port() == "" && u.Scheme == "http" {
			d.Host += ":80"
		}
	}
	if host, port, err := net.SplitHostPort(d.Host); err == nil {
		d.Host = host
		d.Port, _ = strconv.Atoi(port)
	}
	addDenial(d)
}

// noteProxy records that a proxy judged the run's connections, which covers
// those even where nothing else is seen.
func noteProxy() {
	denials.Lock()
	defer denials.Unlock()
	if denials.coverage == "" || denials.coverage == "none" {
		denials.coverage, denials.method = "partial", "egress-proxy"
		denials.note = "Only connections that the egress proxy refused are listed. " + unreported
	}
}

// emitDenials writes the report of a run that asked for one.
func emitDenials(cfg config.ExecConfig) {
	if !cfg.ReportDenials || cfg.DumpProfile || cfg.ValidateProfile {
		return
	}
	denials.Lock()
	defer denials.Unlock()
	report := config.DenialReport{
		Coverage:  denials.coverage,
		Method:    denials.method,
		Note:      denials.note,
		Truncated: denials.truncated,
		Denials:   denials.entries,
	}
	if report.Coverage == "" {
		report.Coverage, report.Note = "none", unreported
	}
	if report.Denials == nil {
		report.Denials = []config.Denial{}
	}
	data, err := json.Marshal(report)
	if err != nil {
		warnf("reportDenials: %v", err)
		return
	}
	writeStructured(cfg, "DENIALS:", data)
}
