//go:build openbsd

// Package main_openbsd implements the OpenBSD sandbox engine using unveil(2)
// for filesystem access control and pledge(2) for syscall promises.
//
// OpenBSD's native sandbox primitives provide simple but effective isolation:
//   - unveil(path, "r")      — restrict to read-only access
//   - unveil(path, "rwc")    — allow read, write, and create
//   - unveil(path, "rx")     — allow read and execute
//   - unveil(path, "rwcx")   — allow read, write, create, and execute
//   - pledge(promises, promises) — restrict the syscall surface, also after execve
//
// Unlike Linux/macOS engines, the OpenBSD engine does not use a separate
// sandbox wrapper binary. It applies unveil/pledge directly before execve.
//
// Resource limits on OpenBSD are enforced via setrlimit(2), similar to macOS.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"golang.org/x/sys/unix"
)

// OpenBSD has no RLIMIT_AS. Its memory allocations count towards RLIMIT_DATA.
const (
	rlimitDATA  = 2 // RLIMIT_DATA
	rlimitNPROC = 7 // RLIMIT_NPROC
)

// systemReadPaths can be read in every run. ld.so finds the libraries of
// /usr/local/lib through its hints file. Of /etc only what ordinary programs
// read is listed, so that the command, also as root, cannot read the password
// hashes, host keys and private keys next to it.
var systemReadPaths = []string{
	"/usr/lib", "/usr/libexec", "/usr/share", "/usr/local/lib", "/var/run/ld.so.hints", "/tmp",
	// users and groups, without their passwords
	"/etc/group", "/etc/passwd", "/etc/pwd.db",
	// names of hosts and services
	"/etc/hosts", "/etc/protocols", "/etc/resolv.conf", "/etc/rpc", "/etc/services",
	// public certificates and the TLS configuration
	"/etc/ssl/cert.pem", "/etc/ssl/openssl.cnf", "/etc/ssl/x509v3.cnf",
	// configuration of the C library, the shell and common tools
	"/etc/gitconfig", "/etc/ksh.kshrc", "/etc/localtime", "/etc/login.conf", "/etc/login.conf.d",
	"/etc/magic", "/etc/malloc.conf", "/etc/man.conf", "/etc/mime.types", "/etc/shells", "/etc/termcap",
}

// systemWritePaths can be written in every run.
var systemWritePaths = []string{"/tmp"}

// systemLinks is empty: OpenBSD ships no link that a grant has to name.
var systemLinks map[string]bool

// checkGrants returns the real paths of the read and write paths of cfg, and
// warns about those that a link, which an earlier run may have planted, leads
// out of the grants. unveil follows every link in a path, so no other path may
// reach it.
func checkGrants(cfg config.ExecConfig) (read, write []string) {
	cfg.WorkingDir = "" // not a grant on OpenBSD
	links := newLinkFollower(cfg)
	check := func(kind string, paths, allowed []string) []string {
		var out []string
		for _, p := range paths {
			if p == "" {
				continue
			}
			if real, ok := links.check(kind, p, allowed); ok {
				out = append(out, real)
			}
		}
		return out
	}
	return check("read path", cfg.ReadPaths, links.readable), check("write path", cfg.WritePaths, links.writable)
}

// run applies unveil(2) and pledge(2) sandboxing, then executes the target command.
func run(cfg config.ExecConfig) error {
	// These modes ask for the command not to run, and none of them exists here.
	switch {
	case cfg.EnableDryRun:
		return errors.New("dry run is not supported on OpenBSD, the command was not run")
	case cfg.DumpProfile, cfg.ValidateProfile:
		return errors.New("OpenBSD has no sandbox profile to print or validate, the command was not run")
	}
	// execve replaces the engine with the command, so a timeout needs a second
	// process that waits for it.
	if cfg.TimeoutMs > 0 {
		return supervise(cfg)
	}

	readPaths, writePaths := checkGrants(cfg)

	if missing := unenforced(cfg, readPaths, writePaths); len(missing) > 0 {
		if cfg.Strict {
			return fmt.Errorf("strict mode: not enforceable on OpenBSD: %s", strings.Join(missing, "; "))
		}
		for _, m := range missing {
			warnf("not enforced on OpenBSD: %s", m)
		}
	}
	warnUnsupported(cfg)

	// The working directory and the command are looked up before unveil, which
	// would hide any of them that is not granted from the engine as well. A
	// command that is not granted then fails to start.
	if cfg.WorkingDir != "" {
		if err := os.Chdir(cfg.WorkingDir); err != nil {
			return fmt.Errorf("working directory: %w", err)
		}
	}
	cmdPath, err := exec.LookPath(cfg.Cmd)
	if err != nil {
		// execve would take a bare name for a file in the working directory.
		return fmt.Errorf("finding the command: %w", err)
	}

	// The process limit is counted with ps, which unveil hides.
	processLimit, err := processLimit(cfg)
	if err != nil {
		if cfg.Strict {
			return fmt.Errorf("process limit (RLIMIT_NPROC): %w", err)
		}
		warnf("could not apply process limit (RLIMIT_NPROC): %v", err)
	}

	// A later unveil of the same path replaces the permissions of an earlier
	// one, so the write paths come last.
	// The first unveil already hides other paths from the engine, so whether
	// a system path exists is found out before it.
	system := slices.DeleteFunc(slices.Clone(systemReadPaths), func(path string) bool {
		_, err := os.Stat(path)
		return err != nil
	})
	for _, path := range system {
		unveil(path, "rx")
	}
	for _, path := range readPaths {
		unveil(path, "rx")
	}
	for _, path := range slices.Concat(systemWritePaths, writePaths) {
		unveil(path, "rwcx")
	}
	// Redirecting output to /dev/null needs "c" besides "w". As root that
	// also lets the command remove the device.
	unveil("/dev/null", "rwc")
	if err := unix.UnveilBlock(); err != nil {
		return fmt.Errorf("locking unveil: %w", err)
	}

	// Build pledge promises based on config. prot_exec lets a program load
	// shared objects at run time, which interpreters do for their modules.
	// "tape" allows the ioctl with which dd asks a character device such as
	// /dev/zero whether it is a tape drive. A tape drive itself is reached only
	// through a grant.
	promises := []string{"stdio", "rpath", "wpath", "cpath", "fattr", "flock", "dpath", "tty", "getpw", "proc", "exec", "prot_exec", "tape"}
	if cfg.DisableNetwork {
		// No network promises — no inet/dns access
	} else {
		promises = append(promises, "inet", "dns")
	}
	promiseStr := strings.Join(promises, " ")

	// The engine itself needs "exec" to start the command. The kernel aborts a
	// command that starts a process or a program without the promise for it.
	// Many programs pledge themselves with "proc exec", sh among them, and
	// would fail to start once one of the two is withheld. The "error" promise
	// makes the kernel ignore that request, and refuses a forbidden call with
	// an error instead of aborting the program.
	kept := slices.DeleteFunc(slices.Clone(promises), func(promise string) bool {
		return promise == "proc" && cfg.BlockFork || promise == "exec" && slices.Contains(cfg.BlockExec, "*")
	})
	if len(kept) < len(promises) {
		kept = append(kept, "error")
	}
	execPromises := strings.Join(kept, " ")

	argv := append([]string{cfg.Cmd}, cfg.Args...)
	env := config.BuildEnv(cfg.Env)

	// The limits come last: the engine's own memory counts against
	// RLIMIT_DATA, so it must not need more once that is set.
	if err := setResourceLimitsOpenBSD(cfg, processLimit); err != nil {
		return fmt.Errorf("setting resource limits: %w", err)
	}

	// execve drops both pledge and unveil unless execpromises are set, and the
	// command would run without any restriction.
	if err := unix.Pledge(promiseStr, execPromises); err != nil {
		return fmt.Errorf("pledge(%s): %w", promiseStr, err)
	}

	err = syscall.Exec(cmdPath, argv, env)
	if errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("starting %s: %w (a program outside the read paths is hidden)", cmdPath, err)
	}
	return fmt.Errorf("starting %s: %w", cmdPath, err)
}

// supervise runs cfg in a second engine process and ends it, with exit code
// 124, when the timeout passes. The command shares the user with this process,
// so the timeout does not hold against a command that works to escape it.
func supervise(cfg config.ExecConfig) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding the engine for the timeout: %w", err)
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	cfg.TimeoutMs = 0
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "--init")
	cmd.Env = append(os.Environ(), "SAFER_EXEC_CONFIG_PATH=", "SAFER_EXEC_CONFIG="+string(data))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if reportActive() {
		cmd.ExtraFiles = []*os.File{reportOut}
		cmd.Env = append(cmd.Env, "SAFER_EXEC_REPORT_FD=3")
	}
	// Without a terminal the command gets a process group of its own, which the
	// timeout kills with everything in it. With one it stays in the foreground
	// group, where it can read and gets Ctrl-C itself.
	_, noTerminal := unix.IoctlGetTermios(0, unix.TIOCGETA)
	group := noTerminal != nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: group}

	signals := make(chan os.Signal, 8)
	for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		if !signal.Ignored(s) {
			signal.Notify(signals, s)
		}
	}
	defer signal.Stop(signals)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting the engine: %w", err)
	}
	target := cmd.Process.Pid
	if group {
		target = -target
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	expired := time.After(timeout)
	for {
		select {
		case s := <-signals:
			if group || s == syscall.SIGTERM || s == syscall.SIGHUP {
				_ = syscall.Kill(target, s.(syscall.Signal))
			}
		case <-expired:
			_ = syscall.Kill(target, syscall.SIGKILL)
			<-done
			return &ExitError{Code: 124}
		case err := <-done:
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return &ExitError{Code: exitCodeOf(exit.ProcessState)}
			}
			return err
		}
	}
}

// unenforced returns the protections that cfg asks for and this engine cannot
// give. read and write are the grants of the run.
func unenforced(cfg config.ExecConfig, read, write []string) []string {
	var out []string
	add := func(asked bool, what string) {
		if asked {
			out = append(out, what)
		}
	}

	// pledge allows the network as a whole or not at all.
	if !cfg.DisableNetwork {
		add(pinsHosts(cfg), "allowHosts/allowIPs (pledge cannot tell destinations apart, every host is reachable; disableNetwork cuts the network)")
		add(len(cfg.AllowPorts) > 0 && !slices.Contains(cfg.AllowPorts, 0), "allowPorts (every port is reachable)")
		add(len(cfg.AllowListen) > 0, "allowListen (the command can listen on any address)")
		add(cfg.ProxyEgress, "proxyEgress (no proxy is started, and nothing would confine the command to it)")
		add(len(cfg.AllowURLRules) > 0, "allowURLRules (Linux-only)")
	}

	add(cfg.MaxCPUCores > 0, "maxCPUCores (OpenBSD has no CPU share limit)")
	add(cfg.MaxProcesses > 0 && os.Getuid() == 0, "maxProcesses (the kernel does not apply RLIMIT_NPROC to root)")
	add(cfg.MaxReadIOPS > 0 || cfg.MaxWriteIOPS > 0 || cfg.MaxReadBps > 0 || cfg.MaxWriteBps > 0, "I/O rate limits (OpenBSD has none)")

	add(len(cfg.AllowExec) > 0 && !slices.Contains(cfg.AllowExec, "*"), "allowExec (every program in a granted path can be started)")
	named := slices.DeleteFunc(slices.Clone(cfg.BlockExec), func(entry string) bool {
		return entry == "" || entry == "*" || namesEngine(entry)
	})
	if len(named) > 0 && !slices.Contains(cfg.BlockExec, "*") {
		add(true, fmt.Sprintf("blockExec for %s (only \"*\" is enforced)", strings.Join(named, ", ")))
	}

	add(cfg.BlockJIT, "blockJIT (the command keeps the prot_exec promise)")
	add(len(cfg.SeccompFilters) > 0, "seccompFilters (Linux-only)")
	add(cfg.BlockCrypto || cfg.BlockCryptoEntropy, "blockCrypto/blockCryptoEntropy (every program can load the system libraries and read random data)")
	add(cfg.StrictFIPS, "strictFIPS (OpenBSD has no FIPS mode)")
	add(len(cfg.LockFiles) > 0, "lockFiles (no lock is taken)")

	// /tmp is the host's and writable in every run.
	add(cfg.PrivateTmp, "privateTmp (/tmp is shared with the host)")
	home, _ := os.UserHomeDir()
	if home != "" {
		home = resolvePath(home)
	}
	if mode := cfg.ProtectHome; home != "" && (mode == "read-only" || mode == "tmpfs") {
		grants := write
		if mode == "tmpfs" {
			grants = slices.Concat(read, write)
		}
		if exposed := reaching(home, grants); len(exposed) > 0 {
			add(true, fmt.Sprintf("protectHome %s for %s (granted in the home directory)", mode, strings.Join(exposed, ", ")))
		}
	}
	switch cfg.ProtectSystem {
	case "strict":
		if exposed := slices.Concat(reaching("/usr", write), reaching("/etc", write)); len(exposed) > 0 {
			add(true, fmt.Sprintf("protectSystem strict for %s (granted as writable)", strings.Join(exposed, ", ")))
		}
	case "full":
		add(len(write) > 0, fmt.Sprintf("protectSystem full for %s (granted as writable)", strings.Join(write, ", ")))
	}
	if cfg.DenyPersistenceWrites && home != "" {
		for _, grant := range write {
			add(withinAny(home, []string{grant}), fmt.Sprintf("denyPersistenceWrites for %s (the grant covers the shell's start-up files)", grant))
		}
	}

	// Nothing observes the command.
	add(cfg.EnableAudit, "audit (no violations are reported)")
	add(cfg.EnableDiff, "filesystem diff (no report is made)")
	add(cfg.EnableLearn, "learning mode (no policy is written)")
	add(cfg.TraceExec, "traceExec")
	add(cfg.TraceLibraries, "traceLibraries")
	add(cfg.TraceHTTPURLs, "traceHTTPURLs (Linux-only)")
	add(cfg.TraceCrypto || cfg.CBOMOutputPath != "" || cfg.FetchTLS13Chains || cfg.CryptoProbeMode == "operations", "crypto tracing and CBOM output")
	add(len(cfg.AllowCiphers) > 0, "allowCiphers (no cipher is observed)")
	return out
}

// reaching returns the grants that expose part of dir: dir itself, a path
// inside it, or a directory above it.
func reaching(dir string, grants []string) []string {
	var out []string
	for _, grant := range grants {
		if withinAny(grant, []string{dir}) || withinAny(dir, []string{grant}) {
			out = append(out, grant)
		}
	}
	return out
}

// warnUnsupported reports the requested features, other than protections, that
// this engine does not have.
func warnUnsupported(cfg config.ExecConfig) {
	if cfg.DisableNetwork && cfg.AllowLoopback {
		warnf("allowLoopback is not supported with disableNetwork on OpenBSD, loopback is cut off too")
	}
	if len(cfg.TmpOverlayPaths) > 0 {
		warnf("tmpOverlayPaths are not supported on OpenBSD; those paths are not writable")
	}
	if len(cfg.BindFds) > 0 {
		warnf("bindFds is not supported on OpenBSD")
	}
	if cfg.SpoofAntiVM {
		warnf("spoofAntiVM is not supported on OpenBSD")
	}
	if cfg.DetectFIPS {
		warnf("detectFIPS is not supported on OpenBSD")
	}
}

// unveil makes path visible with the given permissions. A path that cannot be
// unveiled stays hidden.
func unveil(path, permissions string) {
	if err := unix.Unveil(path, permissions); err != nil {
		warnf("unveil(%s, %s): %v", path, permissions, err)
	}
}

// processLimit returns the RLIMIT_NPROC value for cfg, or 0 for none. The
// kernel compares the limit with all processes of the user, so it counts those
// that exist now.
func processLimit(cfg config.ExecConfig) (uint64, error) {
	if cfg.MaxProcesses <= 0 || os.Getuid() == 0 {
		return 0, nil
	}
	own, err := exec.Command("/bin/ps", "-U", strconv.Itoa(os.Getuid()), "-o", "pid=").Output()
	if err != nil {
		return 0, err
	}
	return uint64(bytes.Count(own, []byte("\n")) + cfg.MaxProcesses + 10), nil
}

// setResourceLimitsOpenBSD applies the setrlimit quotas for memory and processes.
func setResourceLimitsOpenBSD(cfg config.ExecConfig, processes uint64) error {
	if cfg.MaxMemoryMB > 0 {
		if err := lowerLimit(rlimitDATA, uint64(cfg.MaxMemoryMB)<<20); err != nil {
			return fmt.Errorf("RLIMIT_DATA: %w", err)
		}
	}
	if processes > 0 {
		if err := lowerLimit(rlimitNPROC, processes); err != nil {
			if cfg.Strict {
				return fmt.Errorf("RLIMIT_NPROC: %w", err)
			}
			warnf("could not apply process limit (RLIMIT_NPROC): %v", err)
		}
	}
	return nil
}

// lowerLimit sets a resource limit for good, unless a lower one is in place,
// which only root could raise.
func lowerLimit(resource int, value uint64) error {
	var current syscall.Rlimit
	if err := syscall.Getrlimit(resource, &current); err != nil {
		return err
	}
	value = min(value, current.Max)
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: value, Max: value})
}

// runInit is a no-op on OpenBSD (re-exec pattern is Linux-specific).
func runInit(cfg config.ExecConfig) error {
	return run(cfg)
}

// runInitReduced is a no-op on OpenBSD (re-exec pattern is Linux-specific).
func runInitReduced(cfg config.ExecConfig) error {
	return run(cfg)
}

// runDiagnostics probes OpenBSD capabilities and returns a structured report.
func runDiagnostics() config.DiagnosticsResult {
	result := config.DiagnosticsResult{
		Platform:     "openbsd",
		Arch:         runtime.GOARCH,
		Capabilities: make(map[string]config.CapabilityInfo),
		Features:     make(map[string]bool),
	}

	// Kernel version
	if uname, err := exec.Command("uname", "-r").Output(); err == nil {
		result.Kernel = strings.TrimSpace(string(uname))
	}
	result.Release = "OpenBSD " + result.Kernel

	// unveil(2) — available since OpenBSD 6.4
	result.Capabilities["unveil"] = config.CapabilityInfo{Available: true, Detail: "unveil(2) filesystem access control"}

	// pledge(2) — available since OpenBSD 5.9
	result.Capabilities["pledge"] = config.CapabilityInfo{Available: true, Detail: "pledge(2) syscall restriction"}

	// setrlimit
	result.Capabilities["rlimit_data"] = config.CapabilityInfo{Available: true, Detail: "RLIMIT_DATA memory limit of each process"}
	processes := os.Getuid() != 0
	detail := "RLIMIT_NPROC, counted over all processes of the user"
	if !processes {
		detail = "the kernel does not apply RLIMIT_NPROC to root"
	}
	result.Capabilities["rlimit_nproc"] = config.CapabilityInfo{Available: processes, Detail: detail}

	// Map capabilities to features
	result.Features["network_isolation"] = true
	result.Features["file_read_restriction"] = true
	result.Features["file_write_restriction"] = true
	result.Features["memory_limit"] = true
	result.Features["cpu_limit"] = false
	result.Features["process_limit"] = processes
	result.Features["exec_control"] = false // only blockExec "*", not allowExec or names
	result.Features["fork_control"] = true
	result.Features["audit_tracing"] = false
	result.Features["filesystem_diff"] = false
	result.Features["learning_mode"] = false
	result.Features["strict_mode"] = true
	result.Features["crypto_control"] = false
	result.Features["fips_detection"] = false
	result.Features["gpu_control"] = false
	result.Features["tpm_control"] = false
	result.Features["antivm_spoofing"] = false
	result.Features["trace_libraries"] = false
	result.Features["trace_http_urls"] = false
	result.Features["allow_url_rules"] = false
	result.Features["trace_crypto"] = false
	result.Features["time_isolation"] = false
	result.Features["ipc_isolation"] = false
	result.Features["io_limit"] = false
	result.Features["landlock_filesystem"] = false
	result.Features["landlock_layers"] = false
	result.Features["apparmor_safer_exec"] = false
	result.Features["proc_hidepid"] = false
	result.Features["profile_validation"] = false

	return result
}
