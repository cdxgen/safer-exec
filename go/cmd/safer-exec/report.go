package main

// The report channel carries the engine's results to the Node runner: audit
// entries, the structured results (FSDIFF, LEARNED, CRYPTO, DRYRUN, PROFILE)
// and the engine's own messages. The workload writes to the same stdout and
// stderr as the engine, so anything parsed from those streams can be forged;
// the report channel is a separate pipe (cfg.ReportFd) that the workload
// never inherits. Without it (an engine run by hand or from a test) audit
// lines and messages go to stderr and structured results to stdout, as
// before.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

var (
	reportMu  sync.Mutex
	reportOut *os.File
	// reportSealed is set once the process has let go of the channel for
	// good (sealReport). Later messages are dropped rather than printed to
	// the stderr the workload shares.
	reportSealed bool
)

// openReport attaches the report channel the runner passed as fd.
func openReport(fd int) error {
	if fd <= 0 {
		return nil
	}
	f, err := reportFile(fd)
	if err != nil {
		return err
	}
	openReportStream(f)
	return nil
}

// openReportStream makes f the report channel.
func openReportStream(f *os.File) {
	protectReportFd()
	reportOut = f
	// The first line tells the reader that the channel is live; without it the
	// runner knows it is talking to an engine that predates the channel. It
	// names the contract under which the records are to be read.
	if contract2.enabled() {
		reportLine(struct {
			Report int    `json:"report"`
			Engine string `json:"engine"`
		}{2, version})
		return
	}
	reportLine(struct {
		Report int `json:"report"`
	}{1})
}

// sealReport closes the report channel in this process. The Linux PID 1
// reaper calls it just before forking the target: the reaper stays alive for
// the whole run in the workload's PID namespace and, holding the channel,
// would let a workload that can reach it (pidfd_getfd, /proc/1/fd) write
// records of its own. After sealing nothing here can send one.
func sealReport() {
	reportMu.Lock()
	defer reportMu.Unlock()
	if reportOut != nil {
		_ = reportOut.Close()
		reportOut = nil
	}
	reportSealed = true
}

// reportState returns whether the channel is open and whether it was sealed,
// read under the lock sealReport takes, so the engine's goroutines (egress
// watch, proxy, detections) never race a seal.
func reportState() (open, sealed bool) {
	reportMu.Lock()
	defer reportMu.Unlock()
	return reportOut != nil, reportSealed
}

// reportActive reports whether results go over the report channel.
func reportActive() bool {
	open, _ := reportState()
	return open
}

func reportLine(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	reportMu.Lock()
	defer reportMu.Unlock()
	if reportOut == nil {
		return
	}
	_, _ = reportOut.Write(append(data, '\n'))
}

// emitAuditLine sends one audit entry, a JSON object, over the report channel
// when there is one and to fallback (normally stderr) otherwise.
func emitAuditLine(entry []byte, fallback io.Writer) {
	open, sealed := reportState()
	if sealed {
		return
	}
	if !open {
		line := make([]byte, 0, len(entry)+1)
		_, _ = fallback.Write(append(append(line, entry...), '\n'))
		return
	}
	if !json.Valid(entry) {
		return
	}
	reportLine(struct {
		Audit json.RawMessage `json:"audit"`
	}{entry})
}

// reportStructured sends a structured result over the report channel and
// reports whether it did. PROFILE is text; every other result is JSON.
func reportStructured(marker string, data []byte) bool {
	open, sealed := reportState()
	if sealed {
		return true // nothing may go anywhere else once the channel is sealed
	}
	if !open {
		return false
	}
	name := strings.TrimSuffix(marker, ":")
	payload := json.RawMessage(data)
	if name == "PROFILE" || !json.Valid(data) {
		payload, _ = json.Marshal(string(data))
	}
	reportLine(struct {
		Result string          `json:"result"`
		Data   json.RawMessage `json:"data"`
	}{name, payload})
	return true
}

// writeStructured writes a structured result ("FSDIFF:" and its JSON):
// over the report channel when there is one, else to the file at
// cfg.StructuredOutputPath, else to stdout.
func writeStructured(cfg config.ExecConfig, marker string, data []byte) {
	if reportStructured(marker, data) {
		return
	}
	line := marker + string(data) + "\n"
	if cfg.StructuredOutputPath != "" {
		f, err := os.OpenFile(cfg.StructuredOutputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: warning: open structured-output file: %v\n", err)
			return
		}
		defer f.Close()
		if _, err := f.WriteString(line); err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: warning: write structured-output file: %v\n", err)
		}
		return
	}
	fmt.Print(line)
}

// reportOpenError explains a report channel the runner asked for but the
// engine could not use; the run must not go ahead without it, or its results
// would silently be lost.
func reportOpenError(err error) error {
	return fmt.Errorf("report channel: %w", err)
}

// emitMessage sends one engine message: a warning, the terminal error of a
// failed run, or an informational line. Over the report channel it is a
// record the runner returns as result.messages, so a consumer never has to
// pick the engine's lines out of the stderr the workload also writes to;
// there, any "safer-exec: " line is the workload's own. Without the channel
// the message goes to stderr in the shape the engine has always printed.
func emitMessage(level, text string) {
	open, sealed := reportState()
	if sealed {
		return
	}
	if !open {
		if level == "warning" {
			fmt.Fprintf(os.Stderr, "safer-exec: warning: %s\n", text)
		} else {
			fmt.Fprintf(os.Stderr, "safer-exec: %s\n", text)
		}
		return
	}
	reportLine(struct {
		Message engineMessage `json:"message"`
	}{engineMessage{Level: level, Text: text}})
}

// engineMessage is one message record on the report channel.
type engineMessage struct {
	// Level is "warning", "error" or "info".
	Level string `json:"level"`
	// Text is the message without the "safer-exec: " prefix: the record
	// itself says who wrote it.
	Text string `json:"text"`
}

// warnf reports a warning that does not stop the run ("could not apply
// RLIMIT_AS ...").
func warnf(format string, args ...any) {
	emitMessage("warning", fmt.Sprintf(format, args...))
}

// infof reports an informational line ("egress proxy listening on ...").
func infof(format string, args ...any) {
	emitMessage("info", fmt.Sprintf(format, args...))
}

// errorf reports an engine error that ends the run.
func errorf(format string, args ...any) {
	emitMessage("error", fmt.Sprintf(format, args...))
}
