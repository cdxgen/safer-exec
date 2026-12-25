package main

// Tests of contract 2 that run the engine as a program, as its callers do.

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/contract"
)

var builtEngine struct {
	once sync.Once
	path string
	err  error
}

// engineBinary builds the engine once for the tests of this package.
func engineBinary(t *testing.T) string {
	t.Helper()
	builtEngine.once.Do(func() {
		dir, err := os.MkdirTemp("", "safer-exec-engine-*")
		if err != nil {
			builtEngine.err = err
			return
		}
		name := "safer-exec-rt"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		builtEngine.path = filepath.Join(dir, name)
		if out, err := exec.Command("go", "build", "-o", builtEngine.path, ".").CombinedOutput(); err != nil {
			builtEngine.err = errors.New(string(out))
		}
	})
	if builtEngine.err != nil {
		t.Fatalf("building the engine: %v", builtEngine.err)
	}
	return builtEngine.path
}

// contractRun is the private directory of one run, with the config and report
// files in it, and a working directory beside it.
type contractRun struct {
	t                    *testing.T
	private, work        string
	configFile, report   string
	stdout, stderr       string
	code                 int
	stdin                io.Reader
	skipReportFileCreate bool
}

// newContractRun makes the directories under the package directory, which no
// run can write without a grant, unlike the system's temporary directory.
func newContractRun(t *testing.T) *contractRun {
	t.Helper()
	root, err := os.MkdirTemp(".", "contract-run-*")
	if err != nil {
		t.Fatal(err)
	}
	if root, err = filepath.Abs(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	r := &contractRun{t: t, private: filepath.Join(root, "private"), work: filepath.Join(root, "work")}
	for _, dir := range []string{r.private, r.work} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.configFile = filepath.Join(r.private, "config.json")
	r.report = filepath.Join(r.private, "report.jsonl")
	return r
}

// config returns a config of contract 2 with the report file of the run.
func (r *contractRun) config(cmd string, args ...string) map[string]any {
	c := map[string]any{"contract": 2, "reportFile": r.report, "cmd": cmd}
	if len(args) > 0 {
		c["args"] = args
	}
	return c
}

func (r *contractRun) write(path, content string) {
	r.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// exec runs the engine with args in the working directory of the run.
func (r *contractRun) exec(args ...string) {
	r.t.Helper()
	cmd := exec.Command(engineBinary(r.t), args...)
	cmd.Dir = r.work
	cmd.Stdin = r.stdin
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		r.t.Fatal(err)
	}
	r.stdout, r.stderr, r.code = out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

// run runs c through a config file, with a new, empty report file, and returns
// the report.
func (r *contractRun) run(c map[string]any) contract.Report {
	r.t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.runText(string(data))
}

func (r *contractRun) runText(text string) contract.Report {
	r.t.Helper()
	r.write(r.configFile, text)
	if !r.skipReportFileCreate {
		os.Remove(r.report)
		r.write(r.report, "")
	}
	r.exec("--config-file=" + r.configFile)
	return r.read()
}

func (r *contractRun) read() contract.Report {
	r.t.Helper()
	data, err := os.ReadFile(r.report)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(data) == 0 {
		return contract.Report{}
	}
	report, err := contract.ReadReport(data)
	if err != nil {
		r.t.Fatalf("report: %v\n%s", err, data)
	}
	return *report
}

func messages(report contract.Report) string {
	var out []string
	for _, m := range report.Messages {
		out = append(out, m.Level+": "+m.Text)
	}
	return strings.Join(out, "\n")
}

// wantExit checks the exit record and the engine's exit code.
func (r *contractRun) wantExit(report contract.Report, by string, code, signal int, timedOut bool) {
	r.t.Helper()
	if report.Exit == nil {
		r.t.Fatalf("no exit record, engine exit %d, stderr %q\n%s", r.code, r.stderr, messages(report))
	}
	got, gotSignal := *report.Exit, 0
	if got.Signal != nil {
		gotSignal = *got.Signal
	}
	if got.By != by || got.Code != code || gotSignal != signal || got.TimedOut != timedOut || r.code != code {
		r.t.Errorf("exit = {by %s, code %d, signal %d, timedOut %v}, engine exit %d; want {by %s, code %d, signal %d, timedOut %v}\nstderr %q\n%s",
			got.By, got.Code, gotSignal, got.TimedOut, r.code, by, code, signal, timedOut, r.stderr, messages(report))
	}
}

func TestDescribe(t *testing.T) {
	out, err := exec.Command(engineBinary(t), "--describe").Output()
	if err != nil {
		t.Fatal(err)
	}
	var d description
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if d.Version != version || !slices.Equal(d.Contracts, []int{1, 2}) || d.Platform != runtime.GOOS || d.Arch != runtime.GOARCH {
		t.Errorf("--describe = %s", out)
	}
	for _, f := range []string{"config-file", "report-file", "config-fd"} {
		if !slices.Contains(d.Features, f) {
			t.Errorf("feature %s is not listed", f)
		}
	}
}

func TestContract2RefusedConfigs(t *testing.T) {
	r := newContractRun(t)
	marker := filepath.Join(r.work, "started")
	base, err := json.Marshal(r.config(os.Args[0], "-test.run=TestNothing", marker))
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]string{
		"unknown":  `"bogus":1`,
		"case":     `"ReadPaths":[]`,
		"twice":    `"cmd":"x"`,
		"null":     `"readPaths":null`,
		"relative": `"writePaths":["tmp"]`,
		"engine":   `"inheritStdin":true`,
		"report":   `"reportFd":3`,
	} {
		t.Run(name, func(t *testing.T) {
			report := r.runText(strings.TrimSuffix(string(base), "}") + "," + extra + "}")
			if name == "report" {
				// Both channels: neither is written to.
				if r.code != contract.EngineFailureCode || report.Engine != "" || !strings.Contains(r.stderr, "invalid config") {
					t.Errorf("exit %d, report %+v, stderr %q", r.code, report, r.stderr)
				}
				return
			}
			r.wantExit(report, contract.ByEngine, contract.EngineFailureCode, 0, false)
			if report.Isolation != nil || !strings.Contains(messages(report), "invalid config: field ") {
				t.Errorf("isolation %+v, messages %q", report.Isolation, messages(report))
			}
			if r.stderr != "" {
				t.Errorf("stderr = %q, want nothing", r.stderr)
			}
		})
	}
}

func TestContract2ConfigFile(t *testing.T) {
	r := newContractRun(t)
	r.write(r.configFile, `{"contract":2,"cmd":"x"}`)
	r.write(r.report, "")
	refused := func(t *testing.T, args ...string) {
		t.Helper()
		r.exec(args...)
		if r.code != contract.EngineFailureCode || !strings.Contains(r.stderr, "invalid config") {
			t.Errorf("%v: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
	refused(t, "--config-file=config.json")
	refused(t, "--config-file="+filepath.Join(r.private, "missing"))
	refused(t, "--config-file="+r.private)
	refused(t, "--config-file="+r.configFile, "--config-fd=3")
	refused(t, "--config-file="+r.configFile, "--init")
	refused(t, "--check-config")

	// A config file asks for contract 2.
	r.write(r.configFile, `{"cmd":"x"}`)
	refused(t, "--config-file="+r.configFile)

	link := filepath.Join(r.private, "link.json")
	if err := os.Symlink(r.configFile, link); err != nil {
		t.Skipf("no symbolic links: %v", err)
	}
	r.write(r.configFile, `{"contract":2,"cmd":"x"}`)
	refused(t, "--config-file="+link)
}

func TestContract2ReportFileRefused(t *testing.T) {
	r := newContractRun(t)
	r.skipReportFileCreate = true
	check := func(name string, c map[string]any) {
		t.Run(name, func(t *testing.T) {
			r.t = t
			data, _ := json.Marshal(c)
			r.write(r.configFile, string(data))
			r.exec("--config-file=" + r.configFile)
			if r.code != contract.EngineFailureCode || !strings.Contains(r.stderr, "invalid config") {
				t.Errorf("exit %d, stderr %q", r.code, r.stderr)
			}
		})
	}
	c := r.config(os.Args[0])

	check("missing", c)

	r.write(r.report, "kept\n")
	check("content", c)
	if data, _ := os.ReadFile(r.report); string(data) != "kept\n" {
		t.Errorf("the refused report file was changed: %q", data)
	}
	// Nor is it written to when the config is refused for another reason.
	c["bogus"] = true
	check("content of a refused config", c)
	delete(c, "bogus")
	if data, _ := os.ReadFile(r.report); string(data) != "kept\n" {
		t.Errorf("the refused report file was changed: %q", data)
	}

	r.write(r.report, "")
	c["writePaths"] = []string{r.private}
	check("below a write grant", c)
	c["writePaths"] = []string{filepath.Dir(r.private)}
	check("below a parent", c)
	if data, _ := os.ReadFile(r.report); len(data) != 0 {
		t.Errorf("the refused report file was written to: %q", data)
	}
	delete(c, "writePaths")

	second := filepath.Join(r.private, "second")
	if err := os.Link(r.report, second); err == nil {
		check("two names", c)
		os.Remove(second)
	}
	os.Remove(r.report)
	r.write(second, "")
	if err := os.Symlink(second, r.report); err == nil {
		check("link", c)
	}
}

func TestContract2CheckConfig(t *testing.T) {
	r := newContractRun(t)
	r.write(r.report, "")
	c := r.config("go", "version")
	c["readPaths"] = []string{filepath.Join(r.work, "missing")}
	data, _ := json.Marshal(c)
	r.write(r.configFile, string(data))
	r.exec("--check-config", "--config-file="+r.configFile)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if report, _ := os.ReadFile(r.report); len(report) != 0 {
		t.Errorf("--check-config wrote a report: %s", report)
	}
	effective, err := contract.Parse([]byte(r.stdout))
	if err != nil {
		t.Fatalf("the printed config is not a config of contract 2: %v\n%s", err, r.stdout)
	}
	if effective.WorkingDir != r.work && !sameDir(effective.WorkingDir, r.work) {
		t.Errorf("workingDir = %q, want %q", effective.WorkingDir, r.work)
	}
	if effective.Env[contract.SandboxEnvVar] != "true" {
		t.Errorf("env = %v", effective.Env)
	}
	if !strings.Contains(r.stderr, "dropped grant (missing)") {
		t.Errorf("stderr = %q", r.stderr)
	}
}

func sameDir(a, b string) bool {
	x, errA := os.Stat(a)
	y, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(x, y)
}

// Contract 1 stays as it was: unknown fields pass, and the report starts with
// version 1.
func TestContract1Unchanged(t *testing.T) {
	r := newContractRun(t)
	r.stdin = strings.NewReader(`{"cmd":"","bogus":1}`)
	r.exec()
	if r.code != 1 || !strings.Contains(r.stderr, "cmd is required") {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
}

func TestContract2OverStdin(t *testing.T) {
	r := newContractRun(t)
	r.stdin = strings.NewReader(`{"contract":2,"cmd":"x","bogus":1}`)
	r.exec()
	if r.code != contract.EngineFailureCode || !strings.Contains(r.stderr, `field "bogus"`) {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
	r.stdin = strings.NewReader(`{"contract":2,"cmd":"x","stdin":"inherit"}`)
	r.exec()
	if r.code != contract.EngineFailureCode || !strings.Contains(r.stderr, `field "stdin"`) {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
	r.stdin = strings.NewReader(`{"contract":3,"cmd":"x"}`)
	r.exec()
	if r.code != contract.EngineFailureCode || !strings.Contains(r.stderr, `field "contract"`) {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
}

// An inner mode that is started by hand is given no contract by its config.
func TestInnerModeIgnoresContract(t *testing.T) {
	cmd := exec.Command(engineBinary(t), "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG_PATH=", `SAFER_EXEC_CONFIG={"contract":2,"cmd":""}`)
	out, _ := cmd.CombinedOutput()
	if strings.Contains(string(out), `"report":2`) {
		t.Errorf("output = %s", out)
	}
}
