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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"golang.org/x/sys/unix"
)

// OpenBSD has no RLIMIT_AS. Its memory allocations count towards RLIMIT_DATA.
const (
	rlimitDATA  = 2 // RLIMIT_DATA
	rlimitNPROC = 7 // RLIMIT_NPROC
)

// systemReadPaths can be read in every run. ld.so finds the libraries of
// /usr/local/lib through its hints file.
var systemReadPaths = []string{"/usr/lib", "/usr/libexec", "/usr/share", "/usr/local/lib", "/var/run/ld.so.hints", "/etc", "/tmp"}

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
	if cfg.EnableLearn {
		warnf("learning mode is not yet supported on OpenBSD")
	}

	if len(cfg.AllowExec) > 0 && !slices.Contains(cfg.AllowExec, "*") {
		if cfg.Strict {
			return errors.New("allowExec cannot be enforced on OpenBSD")
		}
		warnf("allowExec is not enforced on OpenBSD, every program in a granted path can be started")
	}

	named := slices.DeleteFunc(slices.Clone(cfg.BlockExec), func(entry string) bool {
		return entry == "" || entry == "*" || namesEngine(entry)
	})
	if len(named) > 0 && !slices.Contains(cfg.BlockExec, "*") {
		if cfg.Strict {
			return errors.New("blockExec can only be enforced for \"*\" on OpenBSD")
		}
		warnf("blockExec is only enforced for \"*\" on OpenBSD, these can start: %s", strings.Join(named, ", "))
	}

	// Apply resource limits via setrlimit
	if err := setResourceLimitsOpenBSD(cfg); err != nil {
		return fmt.Errorf("setting resource limits: %w", err)
	}

	readPaths, writePaths := checkGrants(cfg)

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
	if err := unix.UnveilBlock(); err != nil {
		return fmt.Errorf("locking unveil: %w", err)
	}

	// Build pledge promises based on config. prot_exec lets a program load
	// shared objects at run time, which interpreters do for their modules.
	promises := []string{"stdio", "rpath", "wpath", "cpath", "fattr", "flock", "dpath", "tty", "getpw", "proc", "exec", "prot_exec"}
	if cfg.DisableNetwork {
		// No network promises — no inet/dns access
	} else {
		promises = append(promises, "inet", "dns")
	}
	promiseStr := strings.Join(promises, " ")

	// The engine itself needs "exec" to start the command. The kernel aborts a
	// command that starts a process or a program without the promise for it.
	execPromises := strings.Join(slices.DeleteFunc(promises, func(promise string) bool {
		return promise == "proc" && cfg.BlockFork || promise == "exec" && slices.Contains(cfg.BlockExec, "*")
	}), " ")

	// execve drops both pledge and unveil unless execpromises are set, and the
	// command would run without any restriction.
	if err := unix.Pledge(promiseStr, execPromises); err != nil {
		return fmt.Errorf("pledge(%s): %w", promiseStr, err)
	}

	// Set up environment
	env := config.BuildEnv(cfg.Env)

	// Resolve command
	cmdPath, err := exec.LookPath(cfg.Cmd)
	if err != nil {
		cmdPath = cfg.Cmd
	}

	// Execute the target command
	if cfg.WorkingDir != "" {
		_ = os.Chdir(cfg.WorkingDir)
	}
	return syscall.Exec(cmdPath, append([]string{cfg.Cmd}, cfg.Args...), env)
}

// unveil makes path visible with the given permissions. A path that cannot be
// unveiled stays hidden.
func unveil(path, permissions string) {
	if err := unix.Unveil(path, permissions); err != nil {
		warnf("unveil(%s, %s): %v", path, permissions, err)
	}
}

// setResourceLimitsOpenBSD applies setrlimit quotas for memory, CPU, and processes.
func setResourceLimitsOpenBSD(cfg config.ExecConfig) error {
	if cfg.MaxMemoryMB > 0 {
		bytes := uint64(cfg.MaxMemoryMB * 1024 * 1024)
		limit := syscall.Rlimit{Cur: bytes, Max: bytes}
		if err := syscall.Setrlimit(rlimitDATA, &limit); err != nil {
			return fmt.Errorf("RLIMIT_DATA: %w", err)
		}
	}
	if cfg.MaxProcesses > 0 {
		// The kernel compares the limit with all processes of the user.
		own, err := exec.Command("/bin/ps", "-U", strconv.Itoa(os.Getuid()), "-o", "pid=").Output()
		if err == nil {
			count := uint64(bytes.Count(own, []byte("\n")) + cfg.MaxProcesses + 10)
			err = syscall.Setrlimit(rlimitNPROC, &syscall.Rlimit{Cur: count, Max: count})
		}
		if err != nil && cfg.Strict {
			return fmt.Errorf("RLIMIT_NPROC: %w", err)
		} else if err != nil {
			warnf("could not apply process limit (RLIMIT_NPROC): %v", err)
		}
	}
	return nil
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
	if uname, err := exec.Command("uname", "-s").Output(); err == nil {
		result.Release = "OpenBSD " + strings.TrimSpace(string(uname)) + " " + result.Kernel
	}

	// unveil(2) — available since OpenBSD 6.4
	result.Capabilities["unveil"] = config.CapabilityInfo{Available: true, Detail: "unveil(2) filesystem access control"}

	// pledge(2) — available since OpenBSD 5.9
	result.Capabilities["pledge"] = config.CapabilityInfo{Available: true, Detail: "pledge(2) syscall restriction"}

	// setrlimit
	result.Capabilities["rlimit_as"] = config.CapabilityInfo{Available: true, Detail: "setrlimit(2) available"}
	result.Capabilities["rlimit_nproc"] = config.CapabilityInfo{Available: true, Detail: "setrlimit(2) available"}

	// Map capabilities to features
	result.Features["network_isolation"] = true
	result.Features["file_read_restriction"] = true
	result.Features["file_write_restriction"] = true
	result.Features["memory_limit"] = true
	result.Features["cpu_limit"] = false
	result.Features["process_limit"] = true
	result.Features["exec_control"] = true
	result.Features["fork_control"] = true
	result.Features["audit_tracing"] = false
	result.Features["filesystem_diff"] = true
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
