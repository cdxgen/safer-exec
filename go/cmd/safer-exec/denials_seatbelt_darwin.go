// Seatbelt's refusals, read back from the unified log.
//
// Every deny rule of the profile carries a message that is new for the run,
// and the kernel puts it into its report of each refusal. That ties a report to
// the run, which the process id of the audit entries cannot.

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

const (
	seatbeltCoverage = "Read from the unified log. The kernel may drop reports under load, rules of Apple's own system.sb that suppress logging are not seen, and neither is a process that is still running."
	// denialProbeSuffix marks the refusal that the engine causes itself to
	// see that the log works.
	denialProbeSuffix = "-probe"
	denialLogAttempts = 4
	// denialLogLimit is shorter than what the wrapper waits for the report.
	denialLogLimit = 15 * time.Second
)

func newDenialTag() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "safer-exec-denial-" + hex.EncodeToString(b[:])
}

// tagDenials gives every deny rule of profile the message tag.
func tagDenials(profile, tag string) string {
	lines := strings.Split(profile, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "(deny ") && strings.HasSuffix(line, ")") {
			lines[i] = fmt.Sprintf("%s (with message %q))", line[:len(line)-1], tag)
		}
	}
	return strings.Join(lines, "\n")
}

// collectSeatbeltDenials lists the refusals that carry tag. To know that the
// log is readable and has caught up with the run, it first has a process
// refused and waits for that report. The kernel can drop this report too, so
// every attempt causes another one.
func collectSeatbeltDenials(since time.Time, tag string) {
	probe := fmt.Sprintf("(version 1)(allow default)(deny file-read-data (literal \"/private/etc/hosts\") (with message %q))", tag+denialProbeSuffix)
	ctx, cancel := context.WithTimeout(context.Background(), denialLogLimit)
	defer cancel()
	for attempt := 0; attempt < denialLogAttempts; attempt++ {
		if attempt > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		_ = exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", probe, "/bin/cat", "/etc/hosts").Run()
		// Only the kernel's reports count: the command can log any text.
		out, err := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "ndjson",
			"--start", since.Add(-time.Second).Format("2006-01-02 15:04:05"),
			"--predicate", fmt.Sprintf("processID == 0 AND eventMessage CONTAINS %q", tag)).Output()
		if err != nil {
			setDenialCoverage("none", "seatbelt-log", fmt.Sprintf("The unified log cannot be read: %v.", err))
			return
		}
		found, caughtUp := parseSeatbeltDenials(out, tag)
		if caughtUp {
			for _, d := range found {
				addDenial(d)
			}
			setDenialCoverage("logged", "seatbelt-log", seatbeltCoverage)
			return
		}
	}
	setDenialCoverage("none", "seatbelt-log", "The unified log did not show a refusal that the engine caused to test it.")
}

var seatbeltDenial = regexp.MustCompile(`(?s)^(?:(\d+) duplicate reports? for )?Sandbox: (.+?)\((\d+)\) deny\(\d+\) (\S+)(?: (.*))?$`)

// parseSeatbeltDenials reads `log show --style ndjson` output. caughtUp says
// that the probe's report is in it.
func parseSeatbeltDenials(out []byte, tag string) (found []config.Denial, caughtUp bool) {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var event struct {
			ProcessID    *int   `json:"processID"`
			EventMessage string `json:"eventMessage"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.ProcessID == nil || *event.ProcessID != 0 {
			continue
		}
		// The tag is the last line. A path can hold line breaks of its own.
		message := strings.TrimSpace(event.EventMessage)
		last := strings.LastIndexByte(message, '\n')
		switch message[last+1:] {
		case tag + denialProbeSuffix:
			caughtUp = true
		case tag:
			if d, ok := seatbeltDenialFromLine(message[:max(last, 0)]); ok {
				found = append(found, d)
			}
		}
	}
	return found, caughtUp
}

func seatbeltDenialFromLine(line string) (config.Denial, bool) {
	m := seatbeltDenial.FindStringSubmatch(line)
	if m == nil {
		return config.Denial{}, false
	}
	d := config.Denial{Process: m[2], Detail: m[4], Confidence: "reported", Source: "seatbelt", Count: 1}
	if m[1] != "" {
		d.Count, _ = strconv.Atoi(m[1])
	}
	d.PID, _ = strconv.Atoi(m[3])
	op, target := m[4], m[5]
	switch {
	case strings.HasPrefix(op, "file-read"):
		d.Operation = "file-read"
	case strings.HasPrefix(op, "file-write"):
		d.Operation = "file-write"
	case strings.HasPrefix(op, "process-exec"):
		d.Operation = "process-exec"
	case op == "network-outbound":
		d.Operation = "network-connect"
	case op == "network-bind", op == "network-inbound":
		d.Operation = "network-bind"
	default:
		d.Operation = op
	}
	if strings.HasPrefix(op, "network-") && !strings.HasPrefix(target, "/") {
		target = strings.TrimPrefix(strings.TrimPrefix(target, "remote:"), "local:")
		if host, port, err := net.SplitHostPort(target); err == nil {
			d.Host = host
			d.Port, _ = strconv.Atoi(port)
			return d, true
		}
		d.Host = target
		return d, true
	}
	d.Path = target
	return d, true
}
