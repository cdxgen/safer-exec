// How the engine is invoked under contract 2: --describe, --config-file and
// --check-config, and a config on stdin or --config-fd that asks for it.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/contract"
)

const (
	describeArg    = "--describe"
	checkConfigArg = "--check-config"
	configFileArg  = "--config-file="
)

// description is what --describe prints.
type description struct {
	Version   string   `json:"version"`
	Contracts []int    `json:"contracts"`
	Platform  string   `json:"platform"`
	Arch      string   `json:"arch"`
	Features  []string `json:"features"`
}

func describe(w io.Writer) error {
	return json.NewEncoder(w).Encode(description{version, []int{1, 2}, runtime.GOOS, runtime.GOARCH, features})
}

// invocation is a config of contract 2 and where it came from.
type invocation struct {
	raw []byte
	// file is the config file, or "" for stdin and --config-fd.
	file string
	// stdinTaken is set when the config came over stdin.
	stdinTaken bool
	// check asks to validate and print the config, and to start nothing.
	check bool
}

// configFileRequest reads the arguments that name a config file. ok is false
// when args ask for neither a config file nor a check.
func configFileRequest(args []string) (req invocation, ok bool, err error) {
	for _, a := range args {
		if a == checkConfigArg || strings.HasPrefix(a, "--config-file") {
			ok = true
		}
	}
	if !ok {
		return req, false, nil
	}
	for _, a := range args {
		switch {
		case a == checkConfigArg && !req.check:
			req.check = true
		case strings.HasPrefix(a, configFileArg) && req.file == "":
			req.file = strings.TrimPrefix(a, configFileArg)
		default:
			return req, true, fmt.Errorf("invalid argument %s", a)
		}
	}
	if !filepath.IsAbs(req.file) {
		return req, true, fmt.Errorf("%s needs an absolute path", strings.TrimSuffix(configFileArg, "="))
	}
	req.raw, err = readConfigFile(req.file)
	return req, true, err
}

func readConfigFile(path string) ([]byte, error) {
	f, err := openOwned(path, false)
	if err != nil {
		return nil, fmt.Errorf("config file: %w", err)
	}
	// Closed before anything is started.
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, contract.MaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config file: %w", err)
	}
	return raw, nil
}

// refuseContract2 ends a run whose config was refused: nothing has been
// started. The report gets the reason when its channel can be told from the
// config.
func refuseContract2(req invocation, sel contract.Selection, reason error) int {
	if !req.check {
		openRefusalReport(sel)
	}
	text := "invalid config: " + reason.Error()
	if reportActive() {
		errorf("%s", text)
		finishReport(contract.Exit{By: contract.ByEngine, Code: contract.EngineFailureCode})
	} else {
		fmt.Fprintf(os.Stderr, "safer-exec: %s\n", text)
	}
	return contract.EngineFailureCode
}

// openRefusalReport attaches the report channel of a refused config, when it
// names exactly one that can be used.
func openRefusalReport(sel contract.Selection) {
	switch {
	case reportActive() || (sel.ReportFile != "") == (sel.ReportFd != 0):
	case sel.ReportFile != "" && filepath.IsAbs(sel.ReportFile):
		if f, err := openEmpty(sel.ReportFile); err == nil {
			openReportStream(f)
		}
	case sel.ReportFd > 2:
		if f, err := reportFile(sel.ReportFd); err == nil {
			openReportStream(f)
		}
	}
}

// openEmpty opens a report file, which the caller made and left empty, so that
// the engine never adds to a file that holds something else.
func openEmpty(path string) (*os.File, error) {
	f, err := openOwned(path, true)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || info.Size() != 0 {
		f.Close()
		return nil, errors.New("an empty file is expected")
	}
	return f, nil
}

// engineHost describes the run to contract.Apply.
func engineHost() (contract.Host, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return contract.Host{}, fmt.Errorf("working directory: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return contract.Host{}, fmt.Errorf("finding the engine: %w", err)
	}
	executables := []string{self}
	if real, err := filepath.EvalSymlinks(self); err == nil && real != self {
		executables = append(executables, real)
	}
	return contract.Host{GOOS: runtime.GOOS, Cwd: cwd, Executables: executables, Path: os.Getenv("PATH")}, nil
}

// runContract2 runs one request under contract 2 and returns the engine's exit
// code.
func runContract2(req invocation) int {
	contract2.mu.Lock()
	contract2.active = true
	contract2.mu.Unlock()

	sel, selErr := contract.Select(req.raw)
	if selErr == nil && sel.Version != 2 {
		selErr = &contract.FieldError{Field: "contract", Reason: "2 is expected with " + strings.TrimSuffix(configFileArg, "=")}
	}
	if selErr != nil {
		return refuseContract2(req, sel, selErr)
	}
	c, err := contract.Parse(req.raw)
	if err != nil {
		return refuseContract2(req, sel, err)
	}
	if req.stdinTaken && c.InheritStdin {
		return refuseContract2(req, sel, &contract.FieldError{Field: "stdin", Reason: `"inherit" needs --config-file or --config-fd: stdin holds the config`})
	}
	host, err := engineHost()
	if err != nil {
		return refuseContract2(req, contract.Selection{}, err)
	}
	if err := contract.CheckHost(c, host.GOOS); err != nil {
		return refuseContract2(req, sel, err)
	}
	dropped := contract.Apply(c, host)

	report, err := openRequestReport(req, c)
	if err != nil {
		// A file that was refused must not be written to.
		return refuseContract2(req, contract.Selection{ReportFd: c.ReportFd}, err)
	}
	if req.check {
		if report != nil {
			report.Close()
		}
		return printEffective(c, dropped)
	}
	if report != nil {
		openReportStream(report)
		if c.ReportFile != "" {
			setReportPath(c.ReportFile)
		}
	}
	if err := openReport(c.ReportFd); err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: %v\n", reportOpenError(err))
		return contract.EngineFailureCode
	}
	reportDropped(dropped)
	contract2.accept = c.AcceptReduced
	contract2.limits = limits{
		HiddenRead: c.HiddenReadPaths, HiddenBelow: c.AllowHiddenBelow, ReadOnly: c.ReadOnlyPaths,
		Denied: c.DeniedPaths, Sockets: c.UnixSockets, ProxyPorts: c.ProxyPorts,
	}

	runErr := startRun(c)
	record := contract2.exitRecord(runErr)
	finishReport(record)
	return record.Code
}

// startRun hands the config to the platform's engine.
func startRun(c *contract.Config) error {
	cfg := c.ExecConfig
	if !cfg.InheritStdin {
		if err := silenceStdin(); err != nil {
			err = fmt.Errorf("standard input: %w", err)
			errorf("%v", err)
			return err
		}
	}
	checkSensitiveEnv(cfg.Env)
	runErr := run(cfg)
	emitDenials(cfg)
	var exit *ExitError
	if runErr != nil && !errors.As(runErr, &exit) {
		errorf("%v", runErr)
	}
	return runErr
}

// openRequestReport opens the report file of c, after the checks that keep it
// and the config file out of the command's reach. It returns nil without a
// report file.
func openRequestReport(req invocation, c *contract.Config) (*os.File, error) {
	writable := writableGrants(c.ExecConfig)
	if req.file != "" {
		if grant := contract.Below(req.file, writable); grant != "" {
			return nil, fmt.Errorf("the config file %s lies below %s, which the command can write", req.file, grant)
		}
	}
	if c.ReportFile == "" {
		return nil, nil
	}
	refused := func(reason string, args ...any) (*os.File, error) {
		return nil, &contract.FieldError{Field: "reportFile", Reason: fmt.Sprintf(reason, args...)}
	}
	if c.EnableLearn {
		return refused("a learning run does not restrict the command, which could write the report")
	}
	f, err := openEmpty(c.ReportFile)
	if err != nil {
		return refused("%v", err)
	}
	if grant := contract.Below(c.ReportFile, writable); grant != "" {
		f.Close()
		return refused("lies below %s, which the command can write", grant)
	}
	return f, nil
}

// printEffective prints the config with everything that the engine does applied,
// in a form that is itself a config of contract 2.
func printEffective(c *contract.Config, dropped []contract.Dropped) int {
	data, err := effectiveJSON(c)
	if err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: %v\n", err)
		return contract.EngineFailureCode
	}
	fmt.Println(string(data))
	for _, d := range dropped {
		fmt.Fprintf(os.Stderr, "safer-exec: dropped grant (%s): %s\n", d.Reason, d.Path)
	}
	return 0
}

// effectiveJSON encodes c without the engine's own fields and without the
// fields that hold nothing, which contract 2 refuses as null.
func effectiveJSON(c *contract.Config) ([]byte, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	delete(fields, "inheritStdin")
	delete(fields, "configFilePath")
	for name, value := range fields {
		if bytes.Equal(value, []byte("null")) {
			delete(fields, name)
		}
	}
	return json.MarshalIndent(fields, "", "  ")
}

// writableGrants returns the paths below which the command of cfg can write.
func writableGrants(cfg config.ExecConfig) []string {
	writable := append([]string{}, cfg.WritePaths...)
	return append(writable, platformWritable(cfg)...)
}
