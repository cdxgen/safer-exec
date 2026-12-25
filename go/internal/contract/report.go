package contract

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ReportVersion is the number in the first record of a report of contract 2.
const ReportVersion = 2

// The values of Isolation.Level and Exit.By.
const (
	LevelFull    = "full"
	LevelReduced = "reduced"
	ByCommand    = "command"
	ByEngine     = "engine"
)

// EngineFailureCode is the engine's exit code for a failure of its own.
const EngineFailureCode = 125

// Isolation says which protections the command runs with.
type Isolation struct {
	Level   string   `json:"level"`
	Missing []string `json:"missing"`
	Notes   []string `json:"notes"`
}

// Exit says how a run ended.
type Exit struct {
	By       string `json:"by"`
	Code     int    `json:"code"`
	Signal   *int   `json:"signal"`
	TimedOut bool   `json:"timedOut"`
}

// Message is a warning, an error or a note of the engine.
type Message struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Report is what a client reads from a report.
type Report struct {
	Engine    string
	Isolation *Isolation
	Dropped   []Dropped
	Messages  []Message
	// Exit is nil when the engine was killed before it could say how the run
	// ended.
	Exit *Exit
}

// ReadReport reads a report as a client does. It is an error when the report
// does not start with the header of contract 2 or contradicts itself, so that
// nothing of it can be relied on. Lines that are not understood are skipped,
// and nothing after the exit record counts.
func ReadReport(data []byte) (*Report, error) {
	r := &Report{}
	lines := bytes.Split(data, []byte("\n"))
	// The text after the last newline is a record that was not written to its
	// end.
	lines = lines[:len(lines)-1]
	if len(lines) == 0 {
		return nil, errors.New("the report is empty")
	}
	var header struct {
		Report int    `json:"report"`
		Engine string `json:"engine"`
	}
	if json.Unmarshal(lines[0], &header) != nil || header.Report != ReportVersion {
		return nil, errors.New("the report does not start with the header of contract 2")
	}
	r.Engine = header.Engine
	for _, line := range lines[1:] {
		var rec struct {
			Isolation *Isolation `json:"isolation"`
			Dropped   []Dropped  `json:"dropped"`
			Message   *Message   `json:"message"`
			Exit      *Exit      `json:"exit"`
		}
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		switch {
		case rec.Isolation != nil:
			if r.Isolation != nil {
				return nil, errors.New("the report has two isolation records")
			}
			r.Isolation = rec.Isolation
		case rec.Dropped != nil:
			r.Dropped = append(r.Dropped, rec.Dropped...)
		case rec.Message != nil:
			r.Messages = append(r.Messages, *rec.Message)
		case rec.Exit != nil:
			r.Exit = rec.Exit
		}
		if r.Exit != nil {
			break
		}
	}
	if r.Exit != nil && r.Exit.By == ByCommand && r.Isolation == nil {
		return nil, errors.New("the report has a result of a command without an isolation record")
	}
	return r, nil
}
