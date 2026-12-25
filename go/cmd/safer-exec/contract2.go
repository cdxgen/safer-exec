// The state of a run under contract 2 (see contract/README.md) and the records
// of its report. All of it does nothing for a run under contract 1, which is
// the behavior of the engine before the contract had a number.

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/contract"
)

// features lists what --describe names besides the contracts.
var features = append([]string{
	"config-file", "config-fd", "report-file", "check-config", "stdin", "accept-reduced", "hidden-read-paths",
	"accept-namespaces", "allow-hidden-below", "read-only-paths", "denied-paths", "proxy-ports",
}, platformFeatures...)

// limits are the fields of contract 2 that a platform's engine applies itself.
type limits struct {
	HiddenRead  []string `json:"hiddenRead,omitempty"`
	HiddenBelow []string `json:"hiddenBelow,omitempty"`
	ReadOnly    []string `json:"readOnly,omitempty"`
	Denied      []string `json:"denied,omitempty"`
	Sockets     []string `json:"sockets,omitempty"`
	ProxyPorts  []int    `json:"proxyPorts,omitempty"`
}

// session is what a run under contract 2 has to remember until its report is
// complete.
type session struct {
	mu     sync.Mutex
	active bool
	// accept names the missing protections that a strict run goes ahead with.
	accept  []string
	limits  limits
	missing []string
	notes   []string
	// published is set once the isolation record has been written.
	published bool
	// started is set when the command was started, signal to the signal that
	// ended it, and timedOut when the engine's timeout stopped it.
	started  bool
	signal   int
	timedOut bool
	// stopped is set when the engine was told to end and stopped the command,
	// or left it running: its result is then not known.
	stopped bool
}

var contract2 session

// enabled reports whether the run is under contract 2.
func (s *session) enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// miss records a protection that the run asks for, or that the platform
// normally gives, and that is not applied. note says why, and can be empty.
func (s *session) miss(name, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return
	}
	if !slices.Contains(s.missing, name) {
		s.missing = append(s.missing, name)
	}
	s.addNote(note)
}

// accepts reports whether the run goes ahead without the protection, so that a
// strict refusal of the engine's own does not apply to it.
func (s *session) accepts(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active && slices.Contains(s.accept, name)
}

// note records something about the isolation that does not weaken it.
func (s *session) note(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		s.addNote(text)
	}
}

func (s *session) addNote(text string) {
	if text != "" && !slices.Contains(s.notes, text) {
		s.notes = append(s.notes, text)
	}
}

// publishIsolation writes the isolation record. It has to be called once all
// restrictions are in place and before the command starts. A strict run is
// refused here when a protection is missing that the config does not accept.
func publishIsolation(cfg config.ExecConfig) error {
	s := &contract2
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.published {
		return nil
	}
	if cfg.Strict {
		var refused []string
		for _, name := range s.missing {
			if !slices.Contains(s.accept, name) {
				refused = append(refused, name)
			}
		}
		if len(refused) > 0 {
			return fmt.Errorf("strict mode: the sandbox cannot be applied in full, missing: %s (%s)", strings.Join(refused, ", "), strings.Join(s.notes, "; "))
		}
	}
	record := contract.Isolation{Level: contract.LevelFull, Missing: []string{}, Notes: []string{}}
	record.Missing = append(record.Missing, s.missing...)
	record.Notes = append(record.Notes, s.notes...)
	if len(record.Missing) > 0 {
		record.Level = contract.LevelReduced
	}
	reportLine(struct {
		Isolation contract.Isolation `json:"isolation"`
	}{record})
	s.published = true
	return nil
}

// commandStarted records that the command runs.
func commandStarted() {
	contract2.mu.Lock()
	defer contract2.mu.Unlock()
	contract2.started = true
}

// commandSignal records the signal that ended the command.
func commandSignal(signal int) {
	contract2.mu.Lock()
	defer contract2.mu.Unlock()
	contract2.signal = signal
}

// commandTimedOut records that the engine's timeout stopped the command.
func commandTimedOut() {
	contract2.mu.Lock()
	defer contract2.mu.Unlock()
	contract2.timedOut = true
}

// engineStopped records that the engine was told to end, so that the result of
// the command is not known.
func engineStopped() {
	contract2.mu.Lock()
	defer contract2.mu.Unlock()
	contract2.stopped = true
}

// exitRecord returns how a run ended, given what its engine returned. The code
// is the one that the engine exits with.
func (s *session) exitRecord(runErr error) contract.Exit {
	s.mu.Lock()
	defer s.mu.Unlock()
	var exit *ExitError
	switch {
	case runErr == nil && s.started && !s.stopped:
		return contract.Exit{By: contract.ByCommand, TimedOut: s.timedOut, Signal: signalOrNil(s.signal)}
	case runErr == nil:
		// A run that only prints the profile starts no command.
		return contract.Exit{By: contract.ByEngine, TimedOut: s.timedOut}
	case errors.As(runErr, &exit) && s.started:
		record := contract.Exit{By: contract.ByCommand, Code: exit.Code, TimedOut: s.timedOut, Signal: signalOrNil(s.signal)}
		if s.stopped {
			record.By, record.Signal = contract.ByEngine, nil
		}
		return record
	case errors.As(runErr, &exit) && s.stopped:
		return contract.Exit{By: contract.ByEngine, Code: exit.Code}
	}
	return contract.Exit{By: contract.ByEngine, Code: contract.EngineFailureCode, TimedOut: s.timedOut}
}

func signalOrNil(signal int) *int {
	if signal == 0 {
		return nil
	}
	return &signal
}

// finishReport writes the exit record, after which nothing else is reported.
func finishReport(record contract.Exit) {
	reportLine(struct {
		Exit contract.Exit `json:"exit"`
	}{record})
	sealReport()
}

// reportDropped lists the grants that were left out.
func reportDropped(dropped []contract.Dropped) {
	if len(dropped) == 0 {
		return
	}
	reportLine(struct {
		Dropped []contract.Dropped `json:"dropped"`
	}{dropped})
}

// noteNetworkGaps records the network rules of cfg that the platform cannot
// keep. proxied says whether the egress proxy runs, and confined whether the
// command can reach nothing but that proxy.
func noteNetworkGaps(cfg config.ExecConfig, proxied, confined bool) {
	if cfg.DisableNetwork {
		return
	}
	if pinsHosts(cfg) && !(proxied && confined) {
		contract2.miss("host-filtering", "hosts and addresses are not filtered: every host is reachable on the allowed ports (proxyEgress without allowPorts filters them)")
	}
	pathRules := slices.ContainsFunc(cfg.AllowURLRules, func(r config.AllowURLRule) bool {
		return r.PathPrefix != "" && r.PathPrefix != "/" || len(r.Methods) > 0 || r.Protocol != ""
	})
	if len(cfg.AllowURLRules) > 0 && (!proxied || !confined || pathRules) {
		contract2.miss("url-rules", "allowURLRules are reported and not enforced beyond their host names")
	}
}

// listensOnAnyAddress reports whether an entry of allowListen names an address
// that a platform which only filters ports cannot hold the command to.
func listensOnAnyAddress(entries []string) bool {
	return slices.ContainsFunc(entries, func(entry string) bool {
		host, _, err := net.SplitHostPort(entry)
		if err != nil {
			host = entry
			if strings.Trim(entry, "0123456789") == "" {
				return false // a port alone asks for every address
			}
		}
		switch host {
		case "*", "", "0.0.0.0", "::":
			return false
		}
		return true
	})
}

// silenceStdin gives the engine, and with it everything it starts, end of file
// as its standard input.
func silenceStdin() error {
	null, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	return replaceStdin(null)
}
