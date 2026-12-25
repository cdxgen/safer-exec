// Package main is the entrypoint for the safer-exec Go binary.
// It reads a JSON config from stdin, a descriptor or a file and delegates to
// the platform-specific engine to execute the sandboxed command.
// contract/README.md describes the config and the report.
//
// Usage:
//
//	echo '{"cmd":"npm","args":["install"],...}' | safer-exec
//
// Re-exec modes (Linux only):
//
//	safer-exec --init
//
//	When --init is passed, the binary skips stdin parsing and
//	re-reads config from SAFER_EXEC_CONFIG to set up namespaces
//	and execute the target command inside the new namespace.
//
//	safer-exec --init-reduced
//
//	Reduced isolation fallback used when user namespaces are
//	unavailable. Applies seccomp-bpf and Landlock only; skips
//	filesystem, PID, and network namespace isolation.
//
// Output modes:
//
//	When EnableDiff is true, the binary writes an fsDiff JSON report
//	to stdout after execution (prefixed with "FSDIFF:" marker).
//
//	When EnableLearn is true, the binary writes a learnedPolicy JSON
//	report to stdout after execution (prefixed with "LEARNED:" marker).
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/contract"
)

// version is the engine's release, reported by --version and in the CBOM.
const version = "1.4.5"

type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("sandboxed process exited with code %d", e.Code)
}

// exitCodeOf returns the exit code of a finished process, or 128 plus the
// signal number, as shells do, when a signal ended it.
func exitCodeOf(state *os.ProcessState) int {
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return state.ExitCode()
}

// killedBySignal reports whether a run ended with the exit code of a command
// that a signal killed, such as the kernel's SIGKILL at the memory limit.
func killedBySignal(err error) bool {
	exitErr, ok := err.(*ExitError)
	return ok && exitErr.Code > 128
}

// pinsHosts reports whether cfg limits egress to certain hosts or addresses.
func pinsHosts(cfg config.ExecConfig) bool {
	return len(cfg.AllowIPs) > 0 ||
		slices.ContainsFunc(cfg.AllowHosts, func(h string) bool { return h != "*" })
}

func init() {
	// Handle the re-exec patterns for Linux sandboxing.
	// We intercept in init() so it works even when running under `go test`
	// (where the test binary's generated main would otherwise call flag.Parse()
	// and fail on "--init" / "--init-reduced").
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--init":
			initMain()
			os.Exit(0)
		case "--init-reduced":
			initReducedMain()
			os.Exit(0)
		case "--init-dryrun":
			initDryRunMain()
			os.Exit(0)
		}
	}
}

func main() {
	// Handle Linux re-exec patterns for namespace setup
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--init":
			initMain()
			return
		case "--init-reduced":
			initReducedMain()
			return
		case "--init-dryrun":
			initDryRunMain()
			return
		}
	}

	// Handle diagnostics flag
	if len(os.Args) > 1 && os.Args[1] == "--diagnostics" {
		result := runDiagnostics()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: diagnostics encoding error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Handle version flag
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("safer-exec " + version)
		return
	}

	// What a caller can ask of this engine. An engine that does not know the
	// option reads stdin for a config and ends with an error, so a caller can
	// tell before it sends anything.
	if len(os.Args) > 1 && os.Args[1] == "--features" {
		fmt.Println("config-fd")
		return
	}

	if len(os.Args) > 1 && os.Args[1] == describeArg {
		if err := describe(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: %v\n", err)
			os.Exit(contract.EngineFailureCode)
		}
		return
	}

	if req, ok, err := configFileRequest(os.Args[1:]); ok {
		if err != nil {
			fmt.Fprintf(os.Stderr, "safer-exec: invalid config: %v\n", err)
			os.Exit(contract.EngineFailureCode)
		}
		os.Exit(runContract2(req))
	}

	// The config comes on stdin, or on an inherited descriptor, which leaves
	// stdin to the command.
	raw, fromFd, err := configBytes(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: invalid config: %v\n", err)
		os.Exit(1)
	}
	// A config that asks for contract 2, or for a contract that this engine
	// does not have, is read by the rules of contract 2.
	if sel, selErr := contract.Select(raw); sel.Version == 2 || selErr != nil {
		os.Exit(runContract2(invocation{raw: raw, stdinTaken: !fromFd}))
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: invalid config: %v\n", err)
		os.Exit(1)
	}
	cfg.InheritStdin = fromFd

	if err := openReport(cfg.ReportFd); err != nil {
		fmt.Fprintf(os.Stderr, "safer-exec: %v\n", reportOpenError(err))
		os.Exit(1)
	}

	// Sanitize environment variables by default
	cfg.Env = config.SanitizeEnv(cfg.Env, cfg.AllowEnvs, cfg.SettingsEnvs...)

	// Detect and warn about sensitive environment variables prior to execution
	checkSensitiveEnv(cfg.Env)

	// Delegate to the platform-specific engine
	runErr := run(cfg)
	emitDenials(cfg)
	if runErr != nil {
		if exitErr, ok := runErr.(*ExitError); ok {
			os.Exit(exitErr.Code)
		}
		// The run's terminal error is a message record, not a stderr line the
		// workload could have written itself.
		errorf("%v", runErr)
		os.Exit(1)
	}
}

// checkSensitiveEnv scans the environment variables map for keys containing
// sensitive suffixes/substrings case-insensitively and prints a consolidated warning to Stderr.
func checkSensitiveEnv(env map[string]string) {
	if len(env) == 0 {
		return
	}
	var detected []string
	patterns := []string{"TOKEN", "PASSWORD", "SECRET", "API_KEY", "CLIENT_SECRET", "SESSION", "COOKIE", "AUTH", "KEY"}
	for k := range env {
		uk := strings.ToUpper(k)
		for _, p := range patterns {
			if strings.Contains(uk, p) {
				detected = append(detected, k)
				break
			}
		}
	}
	if len(detected) > 0 {
		sort.Strings(detected)
		warnf("sensitive environment variables detected: %s", strings.Join(detected, ", "))
	}
}

// configFdArg names the descriptor to read the config from.
const configFdArg = "--config-fd="

// configBytes reads the config from the descriptor that args name, and then
// fromFd is set and the command gets the engine's stdin, or from stdin.
func configBytes(args []string) (raw []byte, fromFd bool, err error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], configFdArg) {
		raw, err = readConfigBytes(os.Stdin)
		return raw, false, err
	}
	fd, err := strconv.Atoi(strings.TrimPrefix(args[0], configFdArg))
	if err != nil || fd < 3 {
		return nil, false, fmt.Errorf("invalid argument %s", args[0])
	}
	f, err := inheritedFile(fd, "config")
	if err != nil {
		return nil, false, err
	}
	// Closed before anything is started, so nothing inherits it.
	defer f.Close()
	raw, err = readConfigBytes(f)
	return raw, true, err
}

func readConfigBytes(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("reading the config: %w", err)
	}
	return raw, nil
}

// giveStdin passes the engine's stdin on to cmd when the config did not come
// through it. Without that the command reads end of file.
func giveStdin(cmd *exec.Cmd, cfg config.ExecConfig) {
	if cfg.InheritStdin {
		cmd.Stdin = os.Stdin
	}
}

// readConfig reads and parses a config of contract 1.
func readConfig(r io.Reader) (config.ExecConfig, error) {
	raw, err := readConfigBytes(r)
	if err != nil {
		return config.ExecConfig{}, err
	}
	return parseConfig(raw)
}

// parseConfig parses the JSON ExecConfig of contract 1.
// It validates required fields and returns a populated config struct.
func parseConfig(raw []byte) (config.ExecConfig, error) {
	if len(raw) == 0 {
		return config.ExecConfig{}, fmt.Errorf("empty config provided")
	}

	var cfg config.ExecConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return config.ExecConfig{}, fmt.Errorf("parsing JSON: %w", err)
	}

	// Validate required fields
	if cfg.Cmd == "" {
		return config.ExecConfig{}, fmt.Errorf("cmd is required")
	}

	// Rules and mounts need absolute paths. Windows paths have forms of their
	// own, which its engine handles.
	if runtime.GOOS != "windows" {
		for _, paths := range [][]string{cfg.ReadPaths, cfg.WritePaths, cfg.SettingsPaths, {cfg.WorkingDir}} {
			for i, p := range paths {
				if p != "" && !filepath.IsAbs(p) {
					abs, err := filepath.Abs(p)
					if err != nil {
						return config.ExecConfig{}, fmt.Errorf("resolving %s: %w", p, err)
					}
					paths[i] = abs
				}
			}
		}
	}

	return cfg, nil
}

// reportInitFailure reports how an inner process ended as a message record.
// A target's non-zero exit is information (its code is the run's result); any
// other failure is an engine error.
func reportInitFailure(stage string, err error) {
	if _, ok := err.(*ExitError); ok {
		infof("%s: %v", stage, err)
		return
	}
	errorf("%s: %v", stage, err)
}

// initMain is called when the binary re-executes itself with --init.
// It reads config from the SAFER_EXEC_CONFIG_PATH environment variable
// (or SAFER_EXEC_CONFIG as fallback), sets up namespaces, and executes
// the target command.
func initMain() {
	adoptInner()
	adoptReportFd()
	cfgPath := os.Getenv("SAFER_EXEC_CONFIG_PATH")
	var cfgJSON string
	if cfgPath != "" {
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			errorf("init config read: %v", err)
			os.Exit(1)
		}
		cfgJSON = string(data)
		os.Remove(cfgPath)
	} else {
		cfgJSON = os.Getenv("SAFER_EXEC_CONFIG")
	}
	if cfgJSON == "" {
		errorf("init config not set")
		os.Exit(1)
	}

	var cfg config.ExecConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		errorf("init config parse: %v", err)
		os.Exit(1)
	}

	if err := runInit(cfg); err != nil {
		reportInitFailure("init", err)
		if exitErr, ok := err.(*ExitError); ok {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}

// initReducedMain is called when the binary re-executes itself with --init-reduced.
// It applies only seccomp-bpf and Landlock (no namespace or filesystem isolation)
// and executes the target command directly.
func initReducedMain() {
	adoptInner()
	adoptReportFd()
	cfgPath := os.Getenv("SAFER_EXEC_CONFIG_PATH")
	var cfgJSON string
	if cfgPath != "" {
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			errorf("init-reduced config read: %v", err)
			os.Exit(1)
		}
		cfgJSON = string(data)
		os.Remove(cfgPath)
	} else {
		cfgJSON = os.Getenv("SAFER_EXEC_CONFIG")
	}
	if cfgJSON == "" {
		errorf("init-reduced config not set")
		os.Exit(1)
	}

	var cfg config.ExecConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		errorf("init-reduced config parse: %v", err)
		os.Exit(1)
	}

	if err := runInitReduced(cfg); err != nil {
		reportInitFailure("init-reduced", err)
		if exitErr, ok := err.(*ExitError); ok {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}

// initDryRunMain is called when the binary re-executes itself with --init-dryrun.
func initDryRunMain() {
	adoptInner()
	adoptReportFd()
	configData := os.Getenv("SAFER_EXEC_CONFIG")
	if configData == "" {
		data, _ := io.ReadAll(os.Stdin)
		configData = string(data)
	}
	var cfg config.ExecConfig
	if err := json.Unmarshal([]byte(configData), &cfg); err != nil {
		errorf("init-dryrun config parse: %v", err)
		os.Exit(1)
	}

	// Set no_new_privs before Landlock (required for unprivileged use).
	setNoNewPrivs()

	// Dry-run: deny all filesystem and network access via Landlock.
	// Clear read/write paths and ports so Landlock rulesets are empty (deny-all).
	// Allow read+exec on system paths so programs can bootstrap.
	cfg.ReadPaths = []string{"/usr", "/bin", "/sbin", "/lib", "/lib64"}
	cfg.WritePaths = nil
	cfg.AllowHosts = nil
	cfg.AllowIPs = nil
	cfg.AllowPorts = nil
	cfg.AllowLoopback = false
	cfg.DisableNetwork = true
	cfg.StructuredOutputPath = ""
	cfg.EnableAudit = true

	// Run with reduced isolation (seccomp + Landlock deny-all)
	if err := runInitReduced(cfg); err != nil {
		errorf("init-dryrun: %v", err)
		os.Exit(1)
	}
	os.Exit(0)
}
