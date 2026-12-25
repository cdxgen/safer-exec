//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/fsdiff"
	"github.com/cdxgen/safer-exec/go/internal/httptrace"
	"github.com/cdxgen/safer-exec/go/internal/learner"
	"github.com/cdxgen/safer-exec/go/internal/tlsobserve"
)

const cgroupV2Root = "/sys/fs/cgroup"

// sysPIDFD_GETFD copies a descriptor out of another process, as ptrace and
// kcmp can. It is 438 on every architecture (the unified syscall table).
const sysPIDFD_GETFD = 438

const (
	sysKCMP        = sysKCMP_unified
	sysSYSCALL     = sysSYSCALL_unified
	sysFORK        = sysFORK_unified
	sysVFORK       = sysVFORK_unified
	sysEXECVEAT    = sysEXECVEAT_unified
	sysCLONE3      = sysCLONE3_unified
	sysBPF         = sysBPF_unified
	sysUSERFAULTFD = sysUSERFAULTFD_unified
	sysIOPERM      = sysIOPERM_unified
	sysIOPL        = sysIOPL_unified

	sysLOOKUP_DCOOKIE    = sysLOOKUP_DCOOKIE_unified
	sysFANOTIFY_INIT     = sysFANOTIFY_INIT_unified
	sysINOTIFY_INIT      = sysINOTIFY_INIT_unified
	sysINOTIFY_INIT1     = sysINOTIFY_INIT1_unified
	sysIO_URING_SETUP    = sysIO_URING_SETUP_unified
	sysIO_URING_ENTER    = sysIO_URING_ENTER_unified
	sysIO_URING_REGISTER = sysIO_URING_REGISTER_unified
	sysREQUEST_KEY       = sysREQUEST_KEY_unified
	sysPROCESS_VM_READV  = sysPROCESS_VM_READV_unified
	sysPROCESS_VM_WRITEV = sysPROCESS_VM_WRITEV_unified
	sysFINIT_MODULE      = sysFINIT_MODULE_unified

	sysGETRANDOM  = sysGETRANDOM_unified
	sysMEMBARRIER = sysMEMBARRIER_unified
	sysOPENAT2    = sysOPENAT2_unified

	sysMEMFD_CREATE  = sysMEMFD_CREATE_unified
	sysPKEY_MPROTECT = sysPKEY_MPROTECT_unified
)

const (
	seccompRetKill        = 0x00000000
	seccompRetKillProcess = 0x80000000 // SECCOMP_RET_KILL_PROCESS: terminate the whole process group
	seccompRetTrap        = 0x00030000
	seccompRetErrno       = 0x00050000
	seccompRetAllow       = 0x7fff0000
)

// Clone flag constants used by the seccomp clone()/clone3() flag inspection.
const (
	cloneNewNSFlag   = 0x00020000 // CLONE_NEWNS: new mount namespace
	cloneNewUserFlag = 0x10000000 // CLONE_NEWUSER: new user namespace
)

// seccompData field offsets (struct seccomp_data) used by the BPF program.
const (
	seccompDataNROffset   = 0  // int nr
	seccompDataArchOffset = 4  // __u32 arch
	seccompDataArg0Offset = 16 // __u64 args[0] (low 32 bits at offset 16 on LE)
	seccompDataArg2Offset = 32 // __u64 args[2] (low 32 bits at offset 32 on LE)
)

// Memory-protection bits used by the W^X (BlockJIT) seccomp checks.
const (
	protExec  = 0x4 // PROT_EXEC
	protWrite = 0x2 // PROT_WRITE
)

const sysSeccomp = sysSeccomp_unified

const (
	bpfLoadWordAbsolute = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJmpEq            = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJmpSet           = 0x45 // BPF_JMP | BPF_JSET | BPF_K
	bpfJmpReturn        = 0x06 // BPF_RET | BPF_K
	bpfAluAnd           = 0x54 // BPF_ALU | BPF_AND | BPF_K
)

// cloneThreadFlag is CLONE_THREAD: set when clone creates a thread, not a child process.
// On arm64, glibc and Node.js use clone() for thread creation (not clone3), so blocking
// SYS_CLONE unconditionally kills the sandboxed process. We only block forks (no CLONE_THREAD).
const cloneThreadFlag = 0x00010000

const oPathFlag = 0x200000 // O_PATH on Linux (not in syscall package)

// trustedSystemDirs are the standard absolute locations for core system
// utilities. Helper binaries that safer-exec runs before the sandbox is
// established (unshare, ip) are resolved only from these directories.
var trustedSystemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// lookTrustedTool resolves a system helper to an absolute path from a fixed set
// of standard directories, deliberately ignoring $PATH. These helpers run before
// the sandbox exists and with the launching user's privileges, so resolving them
// via the inherited PATH would let a caller that prepends an attacker-controlled
// directory (e.g. a CI job with "./node_modules/.bin" or "." on PATH) substitute
// a malicious "unshare"/"ip" and gain pre-sandbox code execution. The candidate
// must be a regular file (after symlink resolution) that is not group- or
// world-writable. Returns "" when no suitable binary is found.
func lookTrustedTool(name string) string {
	// Reject anything that is not a bare tool name.
	if name == "" || strings.ContainsRune(name, '/') {
		return ""
	}
	for _, dir := range trustedSystemDirs {
		p := filepath.Join(dir, name)
		st, err := os.Stat(p) // follows symlinks
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if st.Mode().Perm()&0o022 != 0 {
			// Group- or world-writable system binary: do not trust it.
			continue
		}
		return p
	}
	return ""
}

// unshareTool returns the absolute path to a trusted `unshare`, or "unshare" as
// a last resort on exotic systems where it is not in a standard directory. The
// fallback preserves functionality without making PATH hijacking any easier than
// the historical behavior, and the common case is fully pinned.
func unshareTool() string {
	if p := lookTrustedTool("unshare"); p != "" {
		return p
	}
	return "unshare"
}

// isUserNamespaceRestricted returns true when the kernel or security policy
// prevents unprivileged processes from creating user namespaces. Covers the
// three common Linux mechanisms:
//   - Ubuntu 24.04+ AppArmor restriction (apparmor_restrict_unprivileged_userns)
//   - Debian/some-kernel explicit disable (unprivileged_userns_clone)
//   - Kernel compiled with user namespaces disabled (max_user_namespaces = 0)
func isUserNamespaceRestricted() bool {
	cmd := exec.Command(unshareTool(), "-U", "-r", "/bin/true")
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run() != nil
}

// userNamespacesRestricted is isUserNamespaceRestricted. Tests replace it to
// run in reduced isolation.
var userNamespacesRestricted = isUserNamespaceRestricted

// isUnshareFlagSupported checks whether the kernel and the system's unshare
// binary support the namespace of the given flag ("-T" for time, "-i" for IPC).
// An ordinary user can only create one together with a user namespace.
func isUnshareFlagSupported(flag string) bool {
	cmd := exec.Command(unshareTool(), "-U", "-r", flag, "/bin/true")
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run() == nil
}

// run forks the Go binary using the system 'unshare' to bypass Go's multi-threading EINVAL issues.
// If user namespaces are unavailable it falls back to reduced isolation (seccomp + landlock only).
func run(cfg config.ExecConfig) (err error) {
	life, err := newLifetime(cfg)
	if err != nil {
		return err
	}
	// Deferred first, so that it runs after the cleanup.
	defer func() {
		if stopped := life.err(); stopped != nil {
			err = stopped
			life.note()
		}
		life.close()
	}()
	reg := registerRun(cfg)
	defer reg.close()
	if cfg.EnableAudit {
		emitDetections(reg.check())
		defer func() { emitDetections(reg.check()) }()
	}
	if cfg.EnableLearn {
		if contract2.enabled() {
			contract2.miss("sandbox", "a learning run allows what it records")
			if _, err := exec.LookPath(cfg.Cmd); err != nil {
				return fmt.Errorf("finding the command: %w", err)
			}
			if err := publishIsolation(cfg); err != nil {
				return err
			}
		}
		err := runLearn(cfg, life)
		if err == nil {
			commandStarted()
		}
		return err
	}
	if err := prepareLimits(cfg); err != nil {
		return err
	}
	if err := checkCgroupGrants(cfg); err != nil {
		return err
	}
	noteRequested(cfg)
	// Handle dry-run mode
	if cfg.EnableDryRun {
		return runDryRun(cfg, life)
	}
	// Take pre-execution snapshot for filesystem diffing
	var beforeSnap fsdiff.Snapshot
	var snapper *fsdiff.Snapshotter
	if cfg.EnableDiff && len(cfg.WritePaths) > 0 {
		if snapper, _ = fsdiff.NewSnapshotter(cfg.WritePaths...); snapper != nil {
			beforeSnap, _ = snapper.Snapshot()
		}
	}

	// Egress proxy: enforce the hostname allowlist at CONNECT time. Landlock
	// NET rules are port-granular, so the proxy adds hostname-level control
	// for proxy-aware clients. It needs the sandbox to share the host network
	// namespace, so it is skipped when DisableNetwork created an isolated one.
	var proxy *egressProxy
	givenPorts := len(cfg.AllowPorts)
	if cfg.ProxyEgress {
		if cfg.DisableNetwork {
			warnf("proxy egress requires a shared network namespace; skipping (network namespace isolation is stronger)")
			if cfg.FetchTLS13Chains {
				warnf("fetch-tls13-chains: chains are fetched for targets the egress proxy observed; network namespace isolation leaves no proxy to observe them")
			}
		} else if p, pErr := startEgressProxy(cfg); pErr != nil {
			contract2.miss("egress-proxy", "the egress proxy could not be started")
			warnf("egress proxy unavailable (%v); continuing with Landlock port confinement only", pErr)
		} else {
			proxy = p
			defer p.Close()
			// Deferred flush prints proxy-violation audit entries to stderr
			// before Close tears down the listener (defers run LIFO).
			defer p.flushViolations()
			p.injectEnv(&cfg)
			// Landlock NET connect rules are port-only; whitelist the proxy
			// port so the sandboxed process can reach 127.0.0.1:<port>.
			//
			// When AllowPorts was empty, this is also what makes the proxy
			// enforcing: Landlock then restricts connect() to the proxy port
			// alone, so nothing can reach the network except through the
			// hostname allowlist. When the caller has already opened ports,
			// Landlock keeps allowing them and a process that simply ignores
			// HTTP(S)_PROXY can connect straight out — the proxy degrades to
			// advisory. Say so rather than letting the stronger claim stand.
			if len(cfg.AllowPorts) > 0 {
				warnf("--proxy-egress combined with explicit allowed ports (%v) does not pin hostnames: Landlock still permits direct connections on those ports, so a client that ignores HTTP(S)_PROXY bypasses the allowlist. Drop the port allowlist for enforcing egress control.", cfg.AllowPorts)
			}
			cfg.AllowPorts = append(cfg.AllowPorts, p.port)
			infof("egress proxy listening on 127.0.0.1:%d; HTTP(S)_PROXY injected and hostname allowlist enforced at CONNECT time", p.port)
		}
	}

	// Landlock filters ports only, so only a proxy that the command cannot go
	// around keeps a host list.
	noteNetworkGaps(cfg, proxy != nil, givenPorts == 0)

	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	selfPath, err := engineExecutable()
	if err != nil {
		return fmt.Errorf("finding self: %w", err)
	}

	var auditR, auditW *os.File
	if cfg.EnableAudit {
		auditR, auditW, err = os.Pipe()
		if err != nil {
			return fmt.Errorf("creating audit pipe: %w", err)
		}
	}

	// Start eBPF HTTP URL tracer BEFORE the user namespace check so it works
	// in both full and reduced isolation mode. Loading BPF takes ~10-50ms.
	var httpTracer httptrace.Tracer
	var httpEvents []config.HTTPAccessEntry
	var httpEventsDone <-chan struct{} // closed when httpEvents is complete
	var stopPIDRefresh chan struct{}
	var followed bool // the tracer follows the processes this one starts
	var cryptoResult *config.CryptoResult

	// emitDiff and reportTrace report a finished run's filesystem diff and
	// traced observations, in full and in reduced isolation alike.
	emitDiff := func() {
		if !cfg.EnableDiff || beforeSnap == nil {
			return
		}
		if afterSnap, err := snapper.Snapshot(); err == nil {
			if data, err := json.Marshal(fsdiff.Diff(beforeSnap, afterSnap)); err == nil {
				writeStructured(cfg, "FSDIFF:", data)
			}
		}
	}
	// reportTrace is called once the tracer is closed. It combines the eBPF
	// observations with the TLS parameters the egress proxy saw (the only
	// source when eBPF is missing).
	reportTrace := func() {
		if httpTracer != nil {
			reportURLViolations(cfg.AllowURLRules, httpEvents)
			if cfg.TraceCrypto {
				cryptoResult = buildCryptoResult(httpTracer, httpEvents, cfg.CryptoProbeMode == "operations")
			}
			warnTraceGaps(httpTracer, cfg.TraceCrypto, httpEvents)
		}
		if !cfg.TraceCrypto {
			return
		}
		if proxy != nil {
			proxy.fetchMissingChains(cfg)
			cryptoResult = withProxyCiphers(cryptoResult, "linux", proxy)
		}
		emitCryptoResult(cfg, cryptoResult)
	}
	// reduced runs the command in reduced isolation and reports its results.
	reduced := func() error {
		err := runReduced(cfg, life, cfgJSON, selfPath, proxy, httpTracer, followed, &httpEvents, &httpEventsDone, &stopPIDRefresh)
		if err == nil || killedBySignal(err) {
			emitDiff()
		}
		reportTrace()
		return err
	}

	// Auto-enable HTTP URL tracing if crypto tracing is requested
	if cfg.TraceCrypto && !cfg.TraceHTTPURLs {
		cfg.TraceHTTPURLs = true
	}

	if cfg.TraceHTTPURLs {
		if tr, err2 := httptrace.New(); err2 == nil {
			httpTracer = tr
			followed = traceDescendants(tr)

			// Enable crypto tracing if requested
			if cfg.TraceCrypto {
				if err3 := httpTracer.EnableCryptoTracing(cfg.CryptoProbeMode == "operations"); err3 != nil {
					warnf("crypto-trace: %v", err3)
				} else if !followed {
					// Cipher probes run against all PIDs so they fire before we
					// know the child PID; bypass the per-PID filter here.
					_ = httpTracer.SetTraceAll(true)
				}
			}

			attachCommandProbes(tr, cfg)
		} else {
			warnf("http-trace: %v", err2)
		}
	}

	// Fall back to reduced isolation when user namespaces are blocked by kernel policy.
	// Reduced mode skips mount/PID/network/UTS namespace isolation and filesystem pivot,
	// but still applies seccomp-bpf syscall filtering and Landlock network confinement.
	if userNamespacesRestricted() {
		if auditR != nil {
			auditR.Close()
		}
		if auditW != nil {
			auditW.Close()
		}
		if cfg.Strict && !acceptsNoNamespaces() {
			if httpTracer != nil {
				httpTracer.Close()
			}
			return fmt.Errorf("user namespaces unavailable")
		}
		warnf("user namespaces unavailable — running with reduced isolation (seccomp + landlock only; no filesystem, PID, or network namespace isolation). Install the safer-exec AppArmor profile for full isolation. See README for details.")
		return reduced()
	}

	// Use system unshare to create namespaces before Go starts
	// (the PID namespace comes from spawnInit)
	unshareArgs := []string{"-U", "-m", "--fork", "-u", "-r"}
	if isUnshareFlagSupported("-T") {
		unshareArgs = append(unshareArgs, "-T")
	} else {
		contract2.note("the kernel has no time namespaces")
	}
	if isUnshareFlagSupported("-i") {
		unshareArgs = append(unshareArgs, "-i")
	} else {
		contract2.miss("ipc-namespace", "the kernel has no IPC namespaces")
	}
	if cfg.DisableNetwork {
		unshareArgs = append(unshareArgs, "-n")
	}
	unshareArgs = append(unshareArgs, "--", selfPath, spawnInitArg)

	// Write config to a temp file to avoid exposing secrets in /proc/self/environ.
	// Falls back to env var if temp file cannot be created.
	configPath, err := writeConfigToTempFile(cfgJSON)
	var envVar string
	if err == nil {
		defer os.Remove(configPath)
		envVar = fmt.Sprintf("SAFER_EXEC_CONFIG_PATH=%s", configPath)
	} else {
		envVar = fmt.Sprintf("SAFER_EXEC_CONFIG=%s", string(cfgJSON))
	}
	startPipe, err := newStartedPipe()
	if err != nil {
		return err
	}
	defer startPipe.close()
	cmd := exec.Command(unshareTool(), unshareArgs...)
	// A process group goes across PID namespaces, and before Landlock ABI 6 the
	// command can signal its own, which would be the caller's too.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: ownProcessGroup(cfg)}
	cmd.Env = append(config.FilteredEnviron(), envVar)
	if cfg.EnableAudit {
		cmd.Env = append(cmd.Env, "SAFER_EXEC_AUDIT_FD=3")
	}
	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{auditW}
	libPipe := newLibLoadPipe(cfg)
	libPipe.attach(cmd)
	defer libPipe.finish()
	cgWatch, egress := attachDetections(cfg, cmd, proxy, holdExecs(httpTracer, followed)...)
	attachReportToInner(cmd)
	startPipe.attach(cmd)
	life.attach(cmd)
	status, err := newStatusPipe(cmd)
	if err != nil {
		return err
	}
	defer status.close()

	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}

	if life.stopped() != 0 {
		if httpTracer != nil {
			httpTracer.Close()
		}
		egress.abandon()
		return life.err()
	}
	if err := cmd.Start(); err != nil {
		if cfg.EnableAudit && auditR != nil {
			auditR.Close()
		}
		if httpTracer != nil {
			httpTracer.Close()
		}
		egress.abandon()
		return fmt.Errorf("starting sandboxed process: %w", err)
	}
	libPipe.started()
	defer startDetections(cfg, cmd, cgWatch, egress)()

	if cfg.EnableAudit && auditW != nil {
		auditW.Close()
	}

	var stopMonitor chan struct{}
	if cfg.TraceLibraries && isMusl() {
		stopMonitor = make(chan struct{})
		go monitorMaps(cmd.Process.Pid, stopMonitor)
	}

	if httpTracer != nil {
		if !followed {
			rootPID := uint32(cmd.Process.Pid)
			_ = httpTracer.AddPID(rootPID)
			stopPIDRefresh = make(chan struct{})
			go func() {
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
				for {
					for p := range httptrace.PidDescendants(rootPID) {
						_ = httpTracer.AddPID(p)
					}
					select {
					case <-stopPIDRefresh:
						return
					case <-ticker.C:
					}
				}
			}()
		}

		httpEventsDone = collectHTTPEvents(httpTracer, cfg.EnableAudit, &httpEvents)
	}

	// closeHTTPTracer shuts down HTTP tracing and waits for the event goroutine
	// to finish draining and writing all audit entries before returning.
	// Must be called instead of httpTracer.Close() everywhere in this function.
	closeHTTPTracer := func() {
		if httpTracer == nil {
			return
		}
		httpTracer.Close()
		if httpEventsDone != nil {
			<-httpEventsDone
		}
	}

	err = cmd.Wait()
	life.disarm()
	status.collect()
	if stopPIDRefresh != nil {
		close(stopPIDRefresh)
	}
	if stopMonitor != nil {
		close(stopMonitor)
	}

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if cfg.EnableAudit && auditR != nil {
				collectAuditLog(auditR)
			}
			code := exitCodeOf(exitErr.ProcessState)
			if (code == 126 || code == 127) && !startPipe.started() && life.stopped() == 0 {
				// unshare could not execute the engine (126) or did not find it (127).
				// This can happen on systems where user+mount namespaces block exec
				// (e.g. OrbStack VMs, certain container runtimes). Fall back to
				// reduced isolation mode instead of failing. A command that ends
				// with one of these codes itself has run, and must not run again.
				if cfg.Strict {
					closeHTTPTracer()
					return fmt.Errorf("the engine could not run in new namespaces (unshare exit code %d)", code)
				}
				warnf("unshare namespace exec failed (exit %d) — falling back to reduced isolation mode", code)
				// Clean up the audit pipe created for this attempt; runReduced creates its own.
				if auditR != nil {
					auditR.Close()
				}
				// Do NOT close httpTracer here — pass it to runReduced so HTTP tracing
				// continues working in reduced isolation mode.
				return reduced()
			}
			closeHTTPTracer()
			err := &ExitError{Code: code}
			if killedBySignal(err) {
				// Report the changes of a command stopped by a limit too.
				emitDiff()
			}
			reportTrace()
			if life.stopped() == 0 {
				noteSignalExit(code)
			}
			return err
		}
		closeHTTPTracer()
		reportTrace()
		return fmt.Errorf("running sandboxed process: %w", err)
	}

	// Take post-execution snapshot and output diff on success
	emitDiff()

	if cfg.EnableAudit && auditR != nil {
		collectAuditLog(auditR)
	}

	closeHTTPTracer()

	// If EnableLearn was true, send the learning events to the learner
	if cfg.EnableLearn && len(httpEvents) > 0 {
		// Ensure learner gets http events as file access events
		for _, e := range httpEvents {
			infof("learn: http-request: %s %s", e.Method, e.Host+e.Path)
		}
	}

	reportTrace()

	return nil
}

// attachCommandProbes attaches uprobes to the command's own executable, and to
// the interpreter that runs it, for the TLS libraries they are linked with
// statically.
func attachCommandProbes(tracer httptrace.Tracer, cfg config.ExecConfig) {
	var cmdPath string
	if filepath.IsAbs(cfg.Cmd) {
		cmdPath = cfg.Cmd
	} else if cfg.WorkingDir != "" {
		cmdPath = filepath.Join(cfg.WorkingDir, cfg.Cmd)
		if _, err := os.Stat(cmdPath); err != nil {
			cmdPath, _ = exec.LookPath(cfg.Cmd)
		}
	} else {
		cmdPath, _ = exec.LookPath(cfg.Cmd)
	}
	if cmdPath == "" {
		cmdPath = cfg.Cmd
	}

	// Collect all candidate binary paths and deduplicate before
	// attaching uprobes, to avoid attaching the same probe twice.
	probeTargets := make(map[string]bool)
	if cmdPath != "" {
		probeTargets[cmdPath] = true

		// Resolve shebang if the command is a script
		if data, err := os.ReadFile(cmdPath); err == nil && len(data) > 2 && data[0] == '#' && data[1] == '!' {
			shebang, _, _ := bytes.Cut(data[2:], []byte{'\n'})
			parts := strings.Fields(string(shebang))
			if len(parts) > 0 {
				interp := parts[0]
				if strings.HasSuffix(interp, "/env") && len(parts) > 1 {
					interp = parts[1]
				}
				if interpPath, err := exec.LookPath(interp); err == nil {
					probeTargets[interpPath] = true
				}
			}
		}
		// Add well-known interpreter paths for package managers
		switch filepath.Base(cmdPath) {
		case "npm", "npx", "yarn", "pnpm", "corepack":
			if nodePath, err := exec.LookPath("node"); err == nil {
				probeTargets[nodePath] = true
			}
		case "bun":
			if bunPath, err := exec.LookPath("bun"); err == nil {
				probeTargets[bunPath] = true
			}
		case "deno":
			if denoPath, err := exec.LookPath("deno"); err == nil {
				probeTargets[denoPath] = true
			}
		case "pip", "pip3", "pipenv", "poetry", "uv":
			if pythonPath, err := exec.LookPath("python3"); err == nil {
				probeTargets[pythonPath] = true
			}
		}
	}
	for p := range probeTargets {
		_ = tracer.AttachProgram(p)
	}
}

// traceDescendants has the tracer follow every process started from now on by
// this one, and reports whether it can. Without that the callers select
// processes from /proc, or record all of them.
func traceDescendants(tracer httptrace.Tracer) bool {
	if err := tracer.TraceDescendants(); err != nil {
		warnf("http-trace: cannot follow the command's processes (%v); requests of other processes may be recorded and those of short-lived ones missed", err)
		return false
	}
	return true
}

// collectHTTPEvents appends the tracer's HTTP events to entries, and with audit
// also reports each as it arrives. The returned channel is closed once the
// tracer has been closed and entries holds every event.
func collectHTTPEvents(tracer httptrace.Tracer, audit bool, entries *[]config.HTTPAccessEntry) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ev := range tracer.Events() {
			entry := config.HTTPAccessEntry{
				Method:               ev.Method,
				Host:                 ev.Host,
				Path:                 ev.Path,
				Protocol:             ev.Protocol,
				Port:                 ev.Port,
				Query:                ev.Query,
				Body:                 ev.Body,
				Source:               ev.Source.String(),
				PID:                  ev.PID,
				Cipher:               ev.CipherName,
				CipherIANAName:       httptrace.IANACipherName(ev.CipherName),
				CipherIANAID:         ev.CipherSuite,
				TLSVersion:           ev.TLSVersion,
				CipherBits:           ev.CipherBits,
				CryptoLibrary:        ev.CryptoLibrary,
				CryptoLibraryVersion: ev.CryptoLibraryVersion,
			}
			if audit {
				logAuditHTTPEntry(entry)
			}
			*entries = append(*entries, entry)
		}
	}()
	return done
}

// reportURLViolations marks and reports the requests no rule allows. It is an
// audit, not a block: Landlock restricts the ports, and the request has already
// been made. Without rules every request is allowed.
func reportURLViolations(rules []config.AllowURLRule, httpEvents []config.HTTPAccessEntry) {
	if len(rules) == 0 {
		return
	}
	compiled := config.CompileURLRules(rules)
	for i := range httpEvents {
		e := &httpEvents[i]
		if config.MatchesAny(compiled, e.Method, e.Protocol, e.Host, e.Port, e.Path) {
			continue
		}
		e.Blocked = true
		logAuditEntry("url-violation", e.Protocol+"://"+e.Host+e.Path)
		infof("url-violation: %s %s://%s%s (pid %d): no matching AllowURLRule",
			e.Method, e.Protocol, e.Host, e.Path, e.PID)
	}
}

// buildCryptoResult aggregates detected libraries, the cipher suites of every
// TLS handshake and request and, with operations, the primitives each process
// called. Call it after closing the tracer: only then has every handshake been
// processed.
func buildCryptoResult(tracer httptrace.Tracer, httpEvents []config.HTTPAccessEntry, operations bool) *config.CryptoResult {
	result := &config.CryptoResult{Platform: "linux"}

	// Collect libraries from tracer
	for _, lib := range tracer.DetectedLibraries() {
		result.Libraries = append(result.Libraries, config.CryptoLibrary{
			Name:    lib.Name,
			Version: lib.Version,
			Path:    lib.Path,
			Source:  lib.Source,
		})
	}

	// A client may hand its request to SSL_write before the handshake has
	// finished, and the two kinds of event travel through separate ring buffers,
	// so a request can be reported before its cipher is known. Fill it in now.
	for i := range httpEvents {
		e := &httpEvents[i]
		if e.Cipher != "" {
			continue
		}
		if cr, found := tracer.CipherForConnID(0, e.PID); found && cr.Name != "" {
			e.Cipher = cr.Name
			e.CipherIANAName = cr.IANAName
			e.CipherIANAID = cr.IANAID
			e.TLSVersion = cr.Protocol
			e.CipherBits = cr.Bits
		}
	}

	result.Ciphers = tracedCiphers(tracer.Handshakes(), httpEvents)

	if operations {
		for _, pid := range tracer.OperationPIDs() {
			for _, op := range tracer.OperationsForPID(pid) {
				result.Operations = append(result.Operations, config.CryptoOperation{
					Type:      op.Type,
					Algorithm: op.Algorithm,
					Library:   "OpenSSL/Go internal",
					PID:       pid,
					Count:     uint64(op.Count),
				})
			}
		}
	}

	if result.Libraries == nil {
		result.Libraries = []config.CryptoLibrary{}
	}
	if result.Ciphers == nil {
		result.Ciphers = []config.CipherInfo{}
	}
	if result.Operations == nil {
		result.Operations = []config.CryptoOperation{}
	}

	return result
}

// tracedCiphers describes what was negotiated: every handshake, then what only
// a request shows. A handshake does not name its library, so it takes the one
// its process's requests went through, when they agree on one. A suite a
// process negotiated with a known protocol version is not repeated without one.
func tracedCiphers(handshakes []httptrace.CipherResult, httpEvents []config.HTTPAccessEntry) []config.CipherInfo {
	type library struct{ name, version string }
	libraries := map[uint32]library{}
	mixed := map[uint32]bool{}
	for _, e := range httpEvents {
		if e.CryptoLibrary == "" {
			continue
		}
		l := library{e.CryptoLibrary, e.CryptoLibraryVersion}
		if known, ok := libraries[e.PID]; ok && known != l {
			mixed[e.PID] = true
		}
		libraries[e.PID] = l
	}
	for pid := range mixed {
		delete(libraries, pid)
	}

	type negotiation struct {
		pid             uint32
		suite, protocol string
	}
	covered := map[negotiation]bool{}
	var all []config.CipherInfo
	for _, h := range handshakes {
		if h.Name == "" && h.Protocol == "" {
			continue
		}
		covered[negotiation{h.PID, h.Name, h.Protocol}] = true
		info := tracedCipher(h)
		info.Library, info.LibraryVersion = libraries[h.PID].name, libraries[h.PID].version
		all = append(all, info)
	}
	for _, e := range httpEvents {
		if e.Cipher == "" || covered[negotiation{e.PID, e.Cipher, e.TLSVersion}] {
			continue
		}
		info := tracedCipher(httptrace.CipherResult{
			Name:     e.Cipher,
			IANAName: e.CipherIANAName,
			IANAID:   e.CipherIANAID,
			Protocol: e.TLSVersion,
			Bits:     e.CipherBits,
			PID:      e.PID,
		})
		info.Library, info.LibraryVersion = e.CryptoLibrary, e.CryptoLibraryVersion
		all = append(all, info)
	}

	versioned := map[negotiation]bool{}
	for _, c := range all {
		if c.Protocol != "" {
			versioned[negotiation{pid: c.PID, suite: c.Name}] = true
		}
	}
	return deduplicateCiphers(slices.DeleteFunc(all, func(c config.CipherInfo) bool {
		return c.Protocol == "" && versioned[negotiation{pid: c.PID, suite: c.Name}]
	}))
}

// tracedCipher describes a traced negotiation in the form proxyCipherInfo uses
// for the egress proxy's observations.
func tracedCipher(h httptrace.CipherResult) config.CipherInfo {
	info := config.CipherInfo{
		Name:     h.Name,
		IANAName: h.IANAName,
		IANAID:   h.IANAID,
		Protocol: h.Protocol,
		Bits:     h.Bits,
		PID:      h.PID,
	}
	if s := tlsobserve.Suite(h.IANAID); s.Known {
		info.KeyExchange, info.Authentication = s.KeyExchange, s.Authentication
		info.Encryption, info.EncryptionBits = s.Encryption, s.EncryptionBits
		info.Hash, info.Mode = s.Hash, s.Mode
	} else {
		d := httptrace.DecomposeCipherName(h.Name)
		info.KeyExchange, info.Authentication = d.KeyExchange, d.Authentication
		info.Encryption, info.EncryptionBits = d.Encryption, d.EncryptionBits
		info.Hash, info.Mode = d.Hash, d.Mode
	}
	if h.Group != 0 {
		info.Group = tlsobserve.GroupName(h.Group)
		info.PostQuantum = tlsobserve.GroupPostQuantum(h.Group)
		if info.KeyExchange == "" {
			info.KeyExchange = tlsobserve.GroupKeyExchange(h.Group)
		}
	}
	return info
}

// deduplicateCiphers keeps the first of each distinct suite, protocol version,
// group and library.
func deduplicateCiphers(ciphers []config.CipherInfo) []config.CipherInfo {
	type key struct{ name, protocol, group, library string }
	seen := make(map[key]bool, len(ciphers))
	var result []config.CipherInfo
	for _, c := range ciphers {
		k := key{c.Name, c.Protocol, c.Group, c.Library}
		if !seen[k] {
			seen[k] = true
			result = append(result, c)
		}
	}
	return result
}

// warnTraceGaps says what a closed tracer's report is missing, so that an
// incomplete or empty one is not read as the whole of the run's traffic. With
// crypto, the requests in httpEvents have been through buildCryptoResult.
func warnTraceGaps(tracer httptrace.Tracer, crypto bool, httpEvents []config.HTTPAccessEntry) {
	if lost := tracer.LostEvents(); lost > 0 {
		warnf("http-trace: %d events were lost because a ring buffer was full; the report may be incomplete", lost)
	}
	if !crypto {
		return
	}
	unknown := 0
	for _, e := range httpEvents {
		if e.Protocol == "https" && e.Cipher == "" && e.TLSVersion == "" {
			unknown++
		}
	}
	if unknown > 0 {
		warnf("crypto-trace: %d HTTPS requests were recorded without TLS details; the report does not cover their connections", unknown)
	}
}

// runLearn executes the command in learning mode using strace to observe behavior.
func runLearn(cfg config.ExecConfig, life *lifetime) error {
	l := learner.New()
	if life != nil {
		l.Prepare = life.supervise
		l.Stopped = func() bool { return life.stopped() != 0 }
	}

	proxy, err := startLearningProxy(cfg)
	if err != nil {
		return err
	}
	if proxy != nil {
		defer proxy.Close()
		l.UseProxy(proxy.port, proxy.envVars())
	}

	// Auto-enable HTTP URL tracing if crypto tracing is requested
	if cfg.TraceCrypto && !cfg.TraceHTTPURLs {
		cfg.TraceHTTPURLs = true
	}

	// Set up eBPF HTTP tracer if requested
	var httpTracer httptrace.Tracer
	var httpEntries []config.HTTPAccessEntry
	var httpEntriesDone <-chan struct{}
	if cfg.TraceHTTPURLs {
		if tr, err := httptrace.New(); err == nil {
			httpTracer = tr

			// Enable crypto tracing if requested
			if cfg.TraceCrypto {
				if err2 := httpTracer.EnableCryptoTracing(cfg.CryptoProbeMode == "operations"); err2 != nil {
					warnf("crypto-trace: %v", err2)
				}
			}

			// The learner starts the command itself, possibly under strace.
			// Without fork tracing its PIDs are not known in time.
			if !traceDescendants(tr) {
				_ = tr.SetTraceAll(true)
			}
			attachCommandProbes(tr, cfg)
			httpEntriesDone = collectHTTPEvents(tr, cfg.EnableAudit, &httpEntries)
		} else {
			warnf("http-trace unavailable: %v", err)
		}
	}

	policy, err := l.Learn(cfg)

	if httpTracer != nil {
		httpTracer.Close()
		<-httpEntriesDone
	}

	if life.stopped() != 0 {
		return life.err()
	}
	if err != nil {
		return fmt.Errorf("learning mode: %w", err)
	}

	// Preserve the hardening/isolation flags this run was configured with so
	// the learned policy can be re-applied without silently dropping them.
	// The learner already merged (and wrote) the on-disk policy file without
	// these flags, so write the overlaid result back when merging was active.
	policy = config.OverlayExecConfigToPolicy(cfg, policy)
	if proxy != nil {
		proxy.flushViolations()
		config.AddProxyTargets(policy, proxy.connectedTargets(), false)
	}

	// The crypto result comes first: building it completes the entries.
	var cryptoResult *config.CryptoResult
	if httpTracer != nil {
		if cfg.TraceCrypto {
			cryptoResult = buildCryptoResult(httpTracer, httpEntries, cfg.CryptoProbeMode == "operations")
		}
		warnTraceGaps(httpTracer, cfg.TraceCrypto, httpEntries)
	}
	if proxy != nil && cfg.TraceCrypto {
		cryptoResult = withProxyCiphers(cryptoResult, "linux", proxy)
	}
	addTracedObservations(policy, httpEntries, cryptoResult)
	if cfg.PolicyFilePath != "" {
		if err := config.WritePolicyFile(cfg.PolicyFilePath, policy); err != nil {
			warnf("write merged policy file: %v", err)
		}
	}
	emitCryptoResult(cfg, cryptoResult)

	data, _ := json.Marshal(policy)
	writeStructured(cfg, "LEARNED:", data)
	return nil
}

// runDryRun executes the command in dry-run mode on Linux: clears allow lists
// so Landlock denies all filesystem and network operations, applies seccomp-bpf,
// and returns synthetic exit 0. The --init-dryrun flag handles the child side.
// When strace is available, the denied child runs under strace so every
// attempted file/network/exec operation is captured into the DRYRUN report —
// Landlock denials are silent (plain EACCES), so without the tracer there is
// nothing to observe.
func runDryRun(cfg config.ExecConfig, life *lifetime) error {
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	selfPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding self: %w", err)
	}

	// Dry-run event capture via strace (best effort — needs ptrace permissions).
	stracePath := ""
	var straceFile string
	if p, lookErr := exec.LookPath("strace"); lookErr == nil {
		if f, ferr := os.CreateTemp("", "safer-exec-dryrun-strace-*.log"); ferr == nil {
			stracePath = p
			straceFile = f.Name()
			f.Close()
			defer os.Remove(straceFile)
		}
	}
	if stracePath == "" {
		warnf("strace unavailable — dry-run cannot capture attempted operations; reporting an empty report (install strace or relax ptrace_scope)")
	}

	// Run self with --init-dryrun (applies Landlock deny-all + seccomp)
	var cmd *exec.Cmd
	if stracePath != "" {
		cmd = exec.Command(stracePath, "-f", "-qq", "-s", "4096",
			"-e", "trace=%file,%network,%process", "-o", straceFile,
			selfPath, "--init-dryrun")
	} else {
		cmd = exec.Command(selfPath, "--init-dryrun")
	}
	// The inner process creates the cgroup under this name and execs the
	// command, so this process removes it.
	cg, env := prepareCgroupWatch(cfg, append(config.BuildEnv(cfg.Env), "SAFER_EXEC_CONFIG="+string(cfgJSON)))
	cmd.Env = env
	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}
	// The inner process's own audit entries travel over a pipe it marks
	// close-on-exec, as in an enforced run.
	var auditR *os.File
	if r, w, perr := os.Pipe(); perr == nil {
		auditR = r
		cmd.ExtraFiles = []*os.File{w}
		cmd.Env = append(cmd.Env, "SAFER_EXEC_AUDIT_FD=3")
		defer w.Close()
	}
	// The dry-run child reports its own setup problems over the report
	// channel too; the DRYRUN result itself is written by this process.
	// Under strace the descriptor would stay open in the tracer, a process
	// the traced workload can reach, so the child then goes without it and
	// its messages take the legacy stderr form.
	if stracePath == "" {
		attachReportToInner(cmd)
	}

	if contract2.enabled() {
		for _, name := range []string{"user-namespaces", "mount-namespace", "pid-namespace"} {
			contract2.miss(name, "a dry run uses Landlock and seccomp only")
		}
		notePathGaps(cfg, "Landlock cannot take away a part of a grant")
		noteSocketGap(true)
		if landlockABI() < 1 {
			contract2.miss("landlock-filesystem", "the kernel does not provide Landlock")
		}
		if _, err := exec.LookPath(cfg.Cmd); err != nil {
			return fmt.Errorf("finding the command: %w", err)
		}
		if err := publishIsolation(cfg); err != nil {
			return err
		}
	}

	life.supervise(cmd)
	if life.stopped() != 0 {
		return life.err()
	}
	status, err := newStatusPipe(cmd)
	if err != nil {
		return err
	}
	defer status.close()

	if err := cmd.Start(); err == nil {
		defer func() { emitDetections(cg.finish(cfg)) }()
		if auditR != nil {
			cmd.ExtraFiles[0].Close()
		}
		_ = cmd.Wait() // ignore real exit code
		life.disarm()
		status.collect()
	}
	if contract2.enabled() {
		if !contract2.started {
			return errors.New("the dry run did not start the command")
		}
		// The exit code of a dry run does not depend on the command's.
		commandSignal(0)
	}
	if auditR != nil {
		collectAuditLog(auditR)
	}

	var events []config.DryRunEvent
	if straceFile != "" {
		events = parseStraceDryRunEvents(straceFile)
		// The child writes the resource limits before it runs the command.
		events = slices.DeleteFunc(events, func(ev config.DryRunEvent) bool {
			return strings.HasPrefix(ev.Path, cgroupV2Root) && strings.Contains(ev.Path, "/"+cg.name)
		})
	}
	result := buildDryRunResult(events, cfg.Cmd, cfg.Args)
	data, _ := json.Marshal(result)
	writeStructured(cfg, "DRYRUN:", data)
	return nil
}

// parseStraceDryRunEvents converts an strace log of the dry-run child into
// DryRunEvents. Under the deny-all Landlock ruleset every effectful syscall
// returns EACCES/EPERM, and those failures are exactly the operations the
// report should list. Bootstrap reads of the explicitly allowed system trees
// succeed and are not reported.
func parseStraceDryRunEvents(path string) []config.DryRunEvent {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var events []config.DryRunEvent
	const maxEvents = 2000
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() && len(events) < maxEvents {
		line := scanner.Text()
		// Strip the pid prefix ("1234  " or "[pid 1234] ") if present.
		if ev, ok := straceLineToEvent(line); ok {
			events = append(events, ev)
		}
	}
	return events
}

// straceLineToEvent classifies a single strace line. It returns ok=false for
// non-file/network/exec syscalls and for successful read-only opens (which
// dry-run allows for bootstrap).
func straceLineToEvent(line string) (config.DryRunEvent, bool) {
	switch {
	case strings.Contains(line, "openat(") || strings.Contains(line, " open(") || strings.HasPrefix(line, "open("):
		return straceOpenEvent(line)
	case strings.Contains(line, "execve(") || strings.Contains(line, "execveat("):
		path := firstQuoted(line)
		if path == "" {
			return config.DryRunEvent{}, false
		}
		return config.DryRunEvent{Type: "process-exec", Path: path}, true
	case strings.Contains(line, "connect("):
		return straceConnectEvent(line)
	case strings.Contains(line, "bind("):
		return straceBindEvent(line)
	default:
		return config.DryRunEvent{}, false
	}
}

func straceOpenEvent(line string) (config.DryRunEvent, bool) {
	path := firstQuoted(line)
	if path == "" {
		return config.DryRunEvent{}, false
	}
	flagsStart := strings.Index(line, ", ")
	if flagsStart == -1 {
		return config.DryRunEvent{}, false
	}
	flags := line[flagsStart:]
	if eq := strings.Index(flags, ") ="); eq >= 0 {
		flags = flags[:eq]
	}
	denied := strings.Contains(line, "EACCES") || strings.Contains(line, "EPERM")
	writeIntent := strings.Contains(flags, "O_WRONLY") || strings.Contains(flags, "O_RDWR") ||
		strings.Contains(flags, "O_CREAT") || strings.Contains(flags, "O_TRUNC") ||
		strings.Contains(flags, "O_APPEND") || strings.Contains(flags, "O_EXCL")
	if writeIntent {
		// Report every write attempt: dry-run denies them all, success is
		// impossible for paths outside the bootstrap trees.
		return config.DryRunEvent{Type: "file-write", Path: path}, true
	}
	if denied {
		return config.DryRunEvent{Type: "file-read", Path: path}, true
	}
	return config.DryRunEvent{}, false
}

func straceConnectEvent(line string) (config.DryRunEvent, bool) {
	ev := config.DryRunEvent{Type: "network-outbound"}
	if idx := strings.Index(line, "inet_addr(\""); idx >= 0 {
		rest := line[idx+len("inet_addr(\""):]
		if end := strings.Index(rest, "\""); end >= 0 {
			ev.Target = rest[:end]
		}
	} else if idx := strings.Index(line, "inet_pton("); idx >= 0 {
		// inet_pton(AF_INET, "1.2.3.4", ...) — first quoted string after it.
		rest := line[idx:]
		if ip := firstQuoted(rest); ip != "" {
			ev.Target = ip
		}
	} else if idx := strings.Index(line, "sun_path=\""); idx >= 0 {
		rest := line[idx+len("sun_path=\""):]
		if end := strings.Index(rest, "\""); end >= 0 {
			ev.Target = rest[:end]
			return ev, true
		}
	}
	if idx := strings.Index(line, "htons("); idx >= 0 {
		rest := line[idx+len("htons("):]
		if end := strings.Index(rest, ")"); end >= 0 {
			ev.Port, _ = strconv.Atoi(strings.TrimSpace(rest[:end]))
		}
	}
	if ev.Target == "" && ev.Port == 0 {
		return config.DryRunEvent{}, false
	}
	return ev, true
}

func straceBindEvent(line string) (config.DryRunEvent, bool) {
	ev, ok := straceConnectEvent(line)
	if !ok {
		return config.DryRunEvent{}, false
	}
	ev.Type = "network-bind"
	return ev, true
}

// firstQuoted returns the first double-quoted substring of s, or "".
func firstQuoted(s string) string {
	start := strings.Index(s, "\"")
	if start == -1 {
		return ""
	}
	rest := s[start+1:]
	end := strings.Index(rest, "\"")
	if end == -1 {
		return ""
	}
	return rest[:end]
}

// addTracedObservations adds a learning run's requests, the URL rules that
// allow them and its crypto observations to what the policy already holds.
func addTracedObservations(policy *config.PolicyFile, httpEntries []config.HTTPAccessEntry, crypto *config.CryptoResult) {
	// MergePolicies is given only these fields: merging whole policies would
	// drop the relaxations that both sides have to ask for.
	held := &config.PolicyFile{
		AllowURLRules:    policy.AllowURLRules,
		CryptoLibraries:  policy.CryptoLibraries,
		CryptoOperations: policy.CryptoOperations,
	}
	observed := &config.PolicyFile{AllowURLRules: config.SynthesiseURLRules(httpEntries)}
	if crypto != nil {
		observed.CryptoLibraries = crypto.Libraries
		observed.CryptoOperations = crypto.Operations
		policy.CryptoCiphers = deduplicateCiphers(append(policy.CryptoCiphers, crypto.Ciphers...))
	}
	merged := config.MergePolicies(held, observed)
	policy.AllowURLRules = merged.AllowURLRules
	policy.CryptoLibraries = merged.CryptoLibraries
	policy.CryptoOperations = merged.CryptoOperations
	policy.HTTPAccess = deduplicateHTTPAccess(append(policy.HTTPAccess, httpEntries...))
}

// deduplicateHTTPAccess removes duplicate (method, protocol, host, port, path)
// tuples, keeping the first occurrence. It is for learned policies, which are
// stored and shared, so query strings and request bodies are removed.
func deduplicateHTTPAccess(entries []config.HTTPAccessEntry) []config.HTTPAccessEntry {
	type key struct {
		method, protocol, host string
		port                   int
		path                   string
	}
	seen := make(map[key]bool, len(entries))
	var result []config.HTTPAccessEntry
	for _, e := range entries {
		k := key{e.Method, e.Protocol, e.Host, e.Port, e.Path}
		if !seen[k] {
			seen[k] = true
			e.Query, e.Body = "", ""
			result = append(result, e)
		}
	}
	return result
}

// runReduced executes the target command with reduced isolation when user namespaces
// are unavailable. It spawns self with --init-reduced, which applies seccomp-bpf and
// Landlock network confinement without any namespace or filesystem isolation.
func runReduced(cfg config.ExecConfig, life *lifetime, cfgJSON []byte, selfPath string, proxy *egressProxy, httpTracer httptrace.Tracer, followed bool, httpEvents *[]config.HTTPAccessEntry, httpEventsDone *<-chan struct{}, stopPIDRefresh *chan struct{}) error {
	noteReducedGaps(cfg)
	// Filesystem diffing requires OverlayFS (mount namespace). Skip and warn.
	if cfg.EnableDiff {
		warnf("--diff requires mount namespace isolation; skipped in reduced isolation mode")
	}

	// Provision the library-tracing helper directory here in the parent, which
	// survives to reap the child. The child execs and therefore cannot run its
	// own cleanup, so doing it here ensures the extracted helper is removed after
	// the run instead of leaking. The child sees TraceTempDir via the re-marshaled
	// config and reuses it rather than creating its own.
	defer provisionAuditHelperDir(&cfg)()
	if cj, mErr := json.Marshal(cfg); mErr == nil {
		cfgJSON = cj
	}

	var auditR, auditW *os.File
	if cfg.EnableAudit {
		var err error
		auditR, auditW, err = os.Pipe()
		if err != nil {
			if httpTracer != nil {
				httpTracer.Close()
			}
			return fmt.Errorf("creating audit pipe: %w", err)
		}
	}

	// Write config to a temp file to avoid exposing secrets in /proc/self/environ.
	// Falls back to env var if temp file cannot be created.
	configPath, err := writeConfigToTempFile(cfgJSON)
	var envVar string
	if err == nil {
		defer os.Remove(configPath)
		envVar = fmt.Sprintf("SAFER_EXEC_CONFIG_PATH=%s", configPath)
	} else {
		envVar = fmt.Sprintf("SAFER_EXEC_CONFIG=%s", string(cfgJSON))
	}
	// The supervisor kills the command if the engine's process group is killed
	// and the command has left it, as with newSession.
	cmd := exec.Command(selfPath, spawnInitArg, selfPath, "--init-reduced")
	// There is no PID namespace that would end with the supervisor, so with
	// dieWithParent it has to outlive that kill to find the command's other
	// processes. With a controlling terminal and without newSession it stays:
	// the command would be in the background and stop when it reads.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: ownProcessGroup(cfg)}
	cmd.Env = append(config.FilteredEnviron(), envVar)
	if cfg.EnableAudit {
		cmd.Env = append(cmd.Env, "SAFER_EXEC_AUDIT_FD=3")
	}
	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{auditW}
	libPipe := newLibLoadPipe(cfg)
	libPipe.attach(cmd)
	defer libPipe.finish()
	cgWatch, egress := attachDetections(cfg, cmd, proxy)
	attachReportToInner(cmd)
	life.attach(cmd)
	status, err := newStatusPipe(cmd)
	if err != nil {
		return err
	}
	defer status.close()

	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}

	if life.stopped() != 0 {
		if httpTracer != nil {
			httpTracer.Close()
		}
		egress.abandon()
		return life.err()
	}
	if err := cmd.Start(); err != nil {
		if auditR != nil {
			auditR.Close()
		}
		if httpTracer != nil {
			httpTracer.Close()
		}
		egress.abandon()
		return fmt.Errorf("starting reduced sandbox: %w", err)
	}
	libPipe.started()
	defer startDetections(cfg, cmd, cgWatch, egress)()

	if auditW != nil {
		auditW.Close()
	}

	var stopMonitor chan struct{}
	if cfg.TraceLibraries && isMusl() {
		stopMonitor = make(chan struct{})
		go monitorMaps(cmd.Process.Pid, stopMonitor)
	}

	// Start event capture (reduced mode). Without fork tracing, SetTraceAll is
	// used here because there is no PID namespace isolation, and PIDs read from
	// /proc are not those the probes see when the engine runs in a PID
	// namespace of its own.
	if httpTracer != nil {
		if !followed {
			rootPID := uint32(cmd.Process.Pid)
			_ = httpTracer.AddPID(rootPID)
			_ = httpTracer.SetTraceAll(true)
			*stopPIDRefresh = make(chan struct{})
			go func() {
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
				for {
					for p := range httptrace.PidDescendants(rootPID) {
						_ = httpTracer.AddPID(p)
					}
					select {
					case <-*stopPIDRefresh:
						return
					case <-ticker.C:
					}
				}
			}()
		}

		// After a failed full-isolation attempt the collector is already running.
		if *httpEventsDone == nil {
			*httpEventsDone = collectHTTPEvents(httpTracer, cfg.EnableAudit, httpEvents)
		}
	}

	waitErr := cmd.Wait()
	life.disarm()
	status.collect()
	if stopPIDRefresh != nil && *stopPIDRefresh != nil {
		close(*stopPIDRefresh)
	}
	if stopMonitor != nil {
		close(stopMonitor)
	}
	if httpTracer != nil {
		httpTracer.Close()
		<-*httpEventsDone
	}

	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			if auditR != nil {
				collectAuditLog(auditR)
			}
			code := exitCodeOf(exitErr.ProcessState)
			if life.stopped() == 0 {
				noteSignalExit(code)
			}
			return &ExitError{Code: code}
		}
		return fmt.Errorf("reduced sandbox: %w", waitErr)
	}

	if auditR != nil {
		collectAuditLog(auditR)
	}
	return nil
}

// reducedIsolation is set in a process that sets up a sandbox without namespaces,
// where Landlock and seccomp are all that restricts the command.
var reducedIsolation bool

// runInitReduced is the inner init for reduced isolation mode. It skips namespace
// and filesystem setup, applying only seccomp-bpf and Landlock network confinement.
func runInitReduced(cfg config.ExecConfig) error {
	reducedIsolation = true
	// See runInit: the restrictions must land on the thread that execs.
	runtime.LockOSThread()
	adoptAuditFd()
	adoptLibPipeFd()
	adoptDetectionEnv()
	cgroupPath, v1Paths, err := setupCgroup(cfg)
	if err != nil {
		return fmt.Errorf("setting up cgroup: %w", err)
	}
	if cgroupPath != "" {
		defer cleanupCgroup(cgroupPath)
	}
	if len(v1Paths) > 0 {
		defer cleanupCgroupV1(v1Paths)
	}

	// Provision the library-tracing helper directory before Landlock so the
	// extraction target (used later in prepareExecEnv) is an allowed write path.
	defer provisionAuditHelperDir(&cfg)()

	cfg = resolvedGrants(cfg)

	warnUnenforcedBlockExec(cfg)

	// Landlock restrict_self requires no_new_privs when the process is
	// unprivileged (reduced-isolation mode has no user namespace / CAP_SYS_ADMIN),
	// so it must be set before any Landlock call rather than later in applySeccomp.
	setNoNewPrivs()

	if cfg.DisableNetwork && cfg.AllowLoopback {
		warnf("disableNetwork with allowLoopback stops only TCP connections in reduced isolation, and only on Linux 6.7 or later")
	}
	if err := applyLandlockNetwork(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock network: %w", err)
		}
		contract2.miss("network-rules", err.Error())
		warnf("landlock network: %v", err)
	}

	if err := applyLandlockFilesystem(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock filesystem: %w", err)
		}
		contract2.miss("landlock-filesystem", err.Error())
		warnf("landlock filesystem: %v", err)
	}

	if err := applyLandlockExec(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("allowExec cannot be enforced: %w", err)
		}
		contract2.miss("allow-exec", "allowExec: "+err.Error())
		warnf("allowExec is not enforced, every program can be started: %v", err)
	}

	if err := applyLandlockScoped(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock scoped: %w", err)
		}
		contract2.miss("landlock-scope", err.Error())
		warnf("landlock scoped: %v", err)
	}

	restoreFileLimit() // before the filter, which may refuse execve
	if err := applySeccomp(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("seccomp: %w", err)
		}
		contract2.miss("seccomp", err.Error())
		warnf("seccomp: %v", err)
	}

	if cfg.TraceExec && cfg.EnableAudit {
		logAuditEntry("process-exec", cfg.Cmd)
	}
	if err := beforeExec(cfg); err != nil {
		return err
	}
	return execCommand(cfg)
}

// libLoadPipe carries the LD_AUDIT helper's lib-load events to the outer
// engine when results go over the report channel. The helper runs inside the
// workload, so the workload can write anything into this pipe; the relay
// passes on only well-formed lib-load entries, rebuilt from their target, so
// the most a workload can do is add lib-load entries of its own.
type libLoadPipe struct {
	r, w *os.File
	done chan struct{}
}

// maxRelayedLibLoads bounds the distinct lib-load entries one run relays.
const maxRelayedLibLoads = 10000

func newLibLoadPipe(cfg config.ExecConfig) *libLoadPipe {
	if !cfg.TraceLibraries || !reportActive() || isMusl() {
		return nil
	}
	r, w, err := os.Pipe()
	if err != nil {
		warnf("trace-libraries: lib-load pipe: %v", err)
		return nil
	}
	return &libLoadPipe{r: r, w: w}
}

// attach passes the write end to cmd as fd 4 (fd 3 is the audit pipe).
func (p *libLoadPipe) attach(cmd *exec.Cmd) {
	if p == nil {
		return
	}
	for len(cmd.ExtraFiles) < 1 {
		cmd.ExtraFiles = append(cmd.ExtraFiles, nil)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles[:1], p.w)
	cmd.Env = append(cmd.Env, "SAFER_EXEC_LIBPIPE_FD=4")
}

// started closes the engine's write end and starts the relay.
func (p *libLoadPipe) started() {
	if p == nil {
		return
	}
	p.w.Close()
	p.w = nil
	p.done = make(chan struct{})
	go p.relay()
}

func (p *libLoadPipe) relay() {
	defer close(p.done)
	sc := bufio.NewScanner(p.r)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	seen := make(map[string]bool)
	for sc.Scan() {
		var e struct {
			Type   string `json:"type"`
			Target string `json:"target"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Type != "lib-load" || e.Target == "" || seen[e.Target] || len(seen) >= maxRelayedLibLoads {
			continue
		}
		seen[e.Target] = true
		if data, err := json.Marshal(map[string]string{"type": "lib-load", "target": e.Target}); err == nil {
			emitAuditLine(data, os.Stderr)
		}
	}
	// An over-long line stops the scanner; keep draining so the workload's
	// helper never blocks on a full pipe.
	_, _ = io.Copy(io.Discard, p.r)
}

// finish waits briefly for the relay to drain (a process the workload left
// running can hold the pipe open indefinitely) and closes the pipe.
func (p *libLoadPipe) finish() {
	if p == nil {
		return
	}
	if p.w != nil {
		p.w.Close()
	}
	if p.done != nil {
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
		}
	}
	p.r.Close()
}

// collectAuditLog relays the inner process's audit pipe, line by line. Only
// the inner process holds the pipe (it is close-on-exec there), so the
// target cannot write into it.
func collectAuditLog(r *os.File) {
	defer r.Close()
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimRight(line, "\r\n"); len(line) > 0 {
			emitAuditLine(line, os.Stderr)
		}
		if err != nil {
			return
		}
	}
}

func runInit(cfg config.ExecConfig) error {
	// Landlock restrict_self and seccomp without TSYNC apply to the calling
	// thread only, so everything up to the exec must stay on one thread.
	runtime.LockOSThread()
	reportStarted()
	adoptAuditFd()
	adoptLibPipeFd()
	adoptDetectionEnv()

	// Bring up loopback interface if network is disabled but loopback is allowed.
	if cfg.DisableNetwork && cfg.AllowLoopback {
		if err := bringUpLoopback(); err != nil {
			warnf("the loopback interface of the sandbox stays down: %v", err)
		}
	}

	cgroupPath, v1Paths, err := setupCgroup(cfg)
	if err != nil {
		return fmt.Errorf("setting up cgroup: %w", err)
	}
	if cgroupPath != "" {
		defer cleanupCgroup(cgroupPath)
	}
	if len(v1Paths) > 0 {
		defer cleanupCgroupV1(v1Paths)
	}

	cfg, _ = checkGrants(cfg)
	if cfg.EnableDiff {
		if err := setupFilesystemDiff(cfg); err != nil {
			return fmt.Errorf("setting up filesystem diff: %w", err)
		}
	} else {
		if err := setupFilesystem(cfg); err != nil {
			return fmt.Errorf("setting up filesystem: %w", err)
		}
	}

	if err := applyBlockExec(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("blockExec cannot be enforced: %w", err)
		}
		contract2.miss("block-exec", "blockExec: "+err.Error())
		warnf("blockExec is not enforced for child processes: %v", err)
	}

	// MapToTargetUid: map UID 0 inside namespace to caller's real UID.
	// This makes the sandboxed process appear as the caller's UID (not root),
	// reducing the attack surface for root-in-namespace kernel bugs.
	if cfg.MapToTargetUid {
		uid := os.Getuid()
		gid := os.Getgid()
		uidMapping := fmt.Sprintf("0 %d 1", uid)
		gidMapping := fmt.Sprintf("0 %d 1", gid)
		if err := os.WriteFile("/proc/self/uid_map", []byte(uidMapping), 0); err != nil {
			warnf("uid_map: %v", err)
		}
		if err := os.WriteFile("/proc/self/setgroups", []byte("deny"), 0); err != nil {
			warnf("setgroups deny: %v", err)
		}
		if err := os.WriteFile("/proc/self/gid_map", []byte(gidMapping), 0); err != nil {
			warnf("gid_map: %v", err)
		}
	}

	// When TraceLibraries is active and a precompiled .so helper exists, mount a
	// dedicated exec-capable tmpfs for the LD_AUDIT helper before Landlock locks
	// in. The sandbox root tmpfs is mounted MS_NOEXEC, so the dynamic linker
	// cannot mmap(PROT_EXEC) a .so placed directly in /tmp. We mount a fresh
	// tmpfs (without MS_NOEXEC) on a well-known path, add it to WritePaths so
	// Landlock explicitly permits it, and unmount+remove it on exit.
	const auditMountPath = "/tmp/safer-exec-ld-audit"
	if cfg.TraceLibraries && hasPrecompiledSo && len(auditHelperSo) > 0 && cfg.TraceTempDir == "" {
		if err := os.MkdirAll(auditMountPath, 0o700); err == nil {
			mountErr := syscall.Mount("tmpfs", auditMountPath, "tmpfs",
				syscall.MS_NODEV|syscall.MS_NOSUID, "size=4m,mode=0700")
			if mountErr == nil {
				cfg.TraceTempDir = auditMountPath
				cfg.WritePaths = append(cfg.WritePaths, auditMountPath)
				defer func() {
					syscall.Unmount(auditMountPath, syscall.MNT_DETACH)
					os.Remove(auditMountPath)
				}()
			} else {
				os.Remove(auditMountPath)
				warnf("could not mount audit helper tmpfs: %v", mountErr)
			}
		}
	}

	// Set no_new_privs before applying Landlock so restrict_self succeeds even on
	// kernels/configurations where the namespaced root lacks the needed privilege;
	// it is also a precondition for the seccomp filter applied later.
	setNoNewPrivs()

	if err := applyLandlockNetwork(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock network: %w", err)
		}
		contract2.miss("network-rules", err.Error())
		warnf("landlock network: %v", err)
	}

	if err := applyLandlockFilesystem(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock filesystem: %w", err)
		}
		contract2.miss("landlock-filesystem", err.Error())
		warnf("landlock filesystem: %v", err)
	}

	if err := applyLandlockExec(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("allowExec cannot be enforced: %w", err)
		}
		contract2.miss("allow-exec", "allowExec: "+err.Error())
		warnf("allowExec is not enforced, every program can be started: %v", err)
	}

	if err := applyLandlockScoped(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("landlock scoped: %w", err)
		}
		contract2.miss("landlock-scope", err.Error())
		warnf("landlock scoped: %v", err)
	}

	restoreFileLimit() // before the filter, which may refuse execve
	if err := applySeccomp(cfg); err != nil {
		if cfg.Strict {
			return fmt.Errorf("seccomp: %w", err)
		}
		contract2.miss("seccomp", err.Error())
		warnf("seccomp: %v", err)
	}

	// Emit synthetic audit entry for traceExec because seccomp SIGSYS
	// kills the process before it can log natively.
	if cfg.TraceExec && cfg.EnableAudit {
		logAuditEntry("process-exec", cfg.Cmd)
	}

	if err := beforeExec(cfg); err != nil {
		return err
	}

	// Use the legacy direct-exec path by default. The new reaper-based
	// execution is opt-in via UseReaper because it is incompatible with
	// blockFork (seccomp kills the reaper's own clone syscall).
	if !cfg.UseReaper {
		return execCommand(cfg)
	}

	// Acquire advisory file locks for concurrent sandbox coordination.
	locks, lockErr := acquireFileLocks(cfg.LockFiles)
	if lockErr != nil {
		if cfg.Strict {
			return lockErr
		}
		warnf("file lock: %v", lockErr)
		contract2.note("a file lock could not be taken")
	}
	defer releaseFileLocks(locks)

	// Emit JSON status notification on sandbox start.
	writeJsonStatus(cfg.JsonStatusFd, map[string]interface{}{
		"child-pid": os.Getpid(),
		"type":      "sandbox-start",
	})

	// Fork a PID 1 reaper to correctly handle child process exit codes and
	// zombie reaping within the PID namespace. The reaper (parent) waits for
	// the target command (child) and propagates its exit status.
	exitCode := runWithReaper(cfg)

	writeJsonStatus(cfg.JsonStatusFd, map[string]interface{}{
		"exit-code": exitCode,
		"type":      "sandbox-exit",
	})

	if exitCode != 0 {
		return &ExitError{Code: exitCode}
	}
	return nil
}

// runWithReaper forks a child process to execute the target command while the
// parent acts as PID 1, reaping orphaned children and propagating the target's
// exit code. This ensures correct process lifecycle management within the PID
// namespace.
func runWithReaper(cfg config.ExecConfig) int {
	// Prepare the full exec environment in the parent (before fork) so all
	// Go runtime operations (LD_AUDIT extraction, path resolution, env
	// construction) happen safely. Only raw syscalls are used post-fork.
	cmdPath, argv, env, prepCleanup, prepErr := prepareExecEnv(cfg)
	if prepErr != nil {
		infof("exec prep: %v", prepErr)
		_ = execCommand(cfg)
		return 1
	}
	defer prepCleanup()
	workingDir := cfg.WorkingDir

	// The reaper outlives the setup and shares the PID namespace with the
	// workload, so it must not keep the report channel: a workload could copy
	// it out of PID 1 (pidfd_getfd, /proc/1/fd) and forge records. Seal it
	// before the fork, so neither the target nor a window after the fork
	// ever sees it; nothing is reported once the reaper is waiting.
	sealReport()
	sealAuditFd()
	// The command can read /proc, and so could read the memory and the
	// environment of the reaper. A process in a Landlock domain cannot look into
	// one that is outside it, so the command enters a domain of its own.
	barrier := newReaperBarrier()

	// The reaper shares the PID namespace with the command, so it keeps no end
	// of the status pipe either. The child holds it until the exec, to say that
	// the command could not be started.
	sync := newExecSync()
	writeStatus(statusFd, "R")
	failed := []byte("F\n")

	pid, _, errno := syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0)
	if errno != 0 {
		// No workload runs yet, so this stderr line is the engine's own; the
		// channel is already sealed.
		fmt.Fprintf(os.Stderr, "safer-exec: fork failed: %v; falling back to direct exec\n", errno)
		_ = execCommand(cfg)
		writeStatus(statusFd, "F")
		return 1
	}

	if pid == 0 {
		if sync.r >= 0 {
			// The end of the pipe means that the reaper has closed its copy of
			// the status pipe.
			var b [1]byte
			syscall.RawSyscall(syscall.SYS_CLOSE, uintptr(sync.w), 0, 0)
			syscall.RawSyscall(syscall.SYS_READ, uintptr(sync.r), uintptr(unsafe.Pointer(&b[0])), 1)
		}
		if barrier >= 0 {
			syscall.RawSyscall(sysLandlockRestrictSelf, uintptr(barrier), 0, 0)
		}
		closeChildFds()
		if workingDir != "" {
			syscall.Chdir(workingDir)
		}
		// The reaper only ends early when it is killed, as at a timeout, and
		// without a PID namespace the command would outlive it.
		syscall.Syscall6(uintptr(syscall.SYS_PRCTL), uintptr(syscall.PR_SET_PDEATHSIG), uintptr(syscall.SIGKILL), 0, 0, 0, 0)
		if cfg.NewSession {
			syscall.RawSyscall(syscall.SYS_SETSID, 0, 0, 0)
		}
		err := rawExecveat(cmdPath, argv, env)
		if err != nil {
			rawExecve(cmdPath, argv, env)
		}
		if statusFd >= 0 {
			syscall.RawSyscall(syscall.SYS_WRITE, uintptr(statusFd), uintptr(unsafe.Pointer(&failed[0])), uintptr(len(failed)))
		}
		syscall.RawSyscall(syscall.SYS_EXIT, 1, 0, 0)
	}

	if statusFd >= 0 {
		syscall.Close(statusFd)
		statusFd = -1
	}
	if sync.r >= 0 {
		syscall.Close(sync.r)
		syscall.Close(sync.w)
	}

	var wstatus syscall.WaitStatus
	exitCode := 1
	for {
		wpid, err := syscall.Wait4(-1, &wstatus, 0, nil)
		if err != nil || wpid < 0 {
			break
		}
		if wpid == int(pid) {
			if wstatus.Exited() {
				exitCode = wstatus.ExitStatus()
			} else if wstatus.Signaled() {
				exitCode = 128 + int(wstatus.Signal())
			}
			break
		}
	}
	return exitCode
}

// newReaperBarrier returns a Landlock ruleset that restricts nothing that the
// sandbox does not, or -1 where the kernel has none. Entering it puts a process
// into a domain below that of the others, which the kernel then keeps it from
// inspecting.
//
// A domain refuses to move files between directories unless it allows that, so
// the ruleset handles that right and grants it everywhere. Before Landlock ABI
// 2 every domain refuses it, the sandbox's too, and the ruleset handles a right
// that seccomp and the user namespace already withhold.
func newReaperBarrier() int {
	abi := landlockABI()
	if abi < 1 {
		return -1
	}
	handled := uint64(landlockAccessFSMakeBlock)
	if abi >= 2 {
		handled = landlockAccessFSRefer
	}
	attr := landlockRulesetAttr{HandledAccessFS: handled}
	rid, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		warnf("landlock: the command can inspect the reaper: %v", errno)
		return -1
	}
	if abi >= 2 {
		if err := addLandlockPathBeneath(int(rid), landlockAccessFSRefer, "/"); err != nil {
			syscall.Close(int(rid))
			warnf("landlock: the command can inspect the reaper: %v", err)
			return -1
		}
	}
	return int(rid)
}

// provisionAuditHelperDir prepares a writable location for the precompiled
// LD_AUDIT library-tracing helper in reduced-isolation mode. The helper is
// extracted at exec time (in prepareExecEnv), which runs AFTER the Landlock
// filesystem ruleset is installed, so its target directory must be an allowed
// write path or the extraction is denied. When tracing needs the helper and no
// explicit TraceTempDir was provided, this creates a bespoke temp directory
// under the system temp location (guaranteed writable), records it in
// TraceTempDir so it is used first, and adds it to WritePaths so Landlock
// permits writing the helper into it. It is the reduced-mode counterpart to the
// exec-capable tmpfs that runInit mounts in full-isolation mode. Returns a
// cleanup function (always non-nil).
func provisionAuditHelperDir(cfg *config.ExecConfig) func() {
	noop := func() {}
	if !cfg.TraceLibraries || cfg.TraceTempDir != "" || isMusl() || !hasPrecompiledSo || len(auditHelperSo) == 0 {
		return noop
	}
	dir, err := os.MkdirTemp("", "safer-exec-ld-audit-*")
	if err != nil {
		warnf("trace-libraries: could not create helper temp dir (continuing without library tracing): %v", err)
		return noop
	}
	cfg.TraceTempDir = dir
	cfg.WritePaths = append(cfg.WritePaths, dir)
	return func() { os.RemoveAll(dir) }
}

// prepareExecEnv builds the final execution environment from the config:
// resolves the command path, checks blockExec, constructs the env (including
// LD_AUDIT injection for TraceLibraries), and returns a cleanup function.
// All Go runtime operations happen here — this must be called before any raw
// clone/fork.
func prepareExecEnv(cfg config.ExecConfig) (cmdPath string, argv []string, env []string, cleanup func(), err error) {
	noop := func() {}
	cmdBase := filepath.Base(cfg.Cmd)
	for _, blocked := range cfg.BlockExec {
		if blocked == cmdBase || blocked == cfg.Cmd {
			return "", nil, nil, noop, fmt.Errorf("command %s is blocked by blockExec policy", cfg.Cmd)
		}
	}
	// Command resolution is best-effort: an unresolved command falls back to the
	// raw name (the kernel will report ENOENT at exec time). This is not a setup
	// failure, so the lookup error must not propagate as a fatal error.
	if resolved, lookErr := exec.LookPath(cfg.Cmd); lookErr == nil {
		cmdPath = resolved
	} else if contract2.enabled() {
		// execve would take a bare name for a file in the working directory.
		return "", nil, nil, noop, fmt.Errorf("finding the command: %w", lookErr)
	} else {
		cmdPath = cfg.Cmd
	}
	env = config.BuildEnv(cfg.Env)
	var auditCleanup string
	if cfg.TraceLibraries {
		if !isMusl() {
			infof("trace-libraries: enabled (LD_AUDIT).")
			var soPath string
			if hasPrecompiledSo && len(auditHelperSo) > 0 {
				var candidates []string
				// 1. Explicit override. In full-isolation mode the engine mounts a
				//    dedicated exec-capable tmpfs and points TraceTempDir at it,
				//    because the sandbox root tmpfs is MS_NOEXEC and the dynamic
				//    linker must mmap(PROT_EXEC) the helper.
				if cfg.TraceTempDir != "" {
					candidates = append(candidates, cfg.TraceTempDir)
				}
				// 2. A bespoke temp directory created fresh under the system temp
				//    location (os.TempDir(), honoring $TMPDIR, default /tmp). Passing
				//    "" makes os.MkdirTemp create a unique 0700 directory there, which
				//    is guaranteed writable. This is the primary target in
				//    reduced-isolation mode, where no dedicated mount exists and the
				//    working directory / cwd may be read-only (e.g. CI runners).
				candidates = append(candidates, "")
				// 3. CI-provided temp locations, used only if the system temp dir is
				//    somehow unavailable.
				envVars := []string{"RUNNER_TEMP", "WORKSPACE_TMP", "CI_PROJECT_DIR", "BITBUCKET_CLONE_DIR", "CCI_TEMP_DIR", "TMPDIR", "TEMP", "TMP"}
				for _, ev := range envVars {
					if val := os.Getenv(ev); val != "" {
						candidates = append(candidates, val)
					}
				}
				// 4. Working directory / cwd as last resorts.
				if cfg.WorkingDir != "" {
					candidates = append(candidates, cfg.WorkingDir)
				}
				candidates = append(candidates, ".")
				// Library tracing is an observability feature, not a confinement
				// control. The bespoke temp directory above should always succeed;
				// if every candidate somehow fails we degrade gracefully and run
				// without tracing rather than failing the sandboxed command.
				// extractErr is kept local so it never leaks into the fatal return.
				var extractErr error
				for _, dir := range candidates {
					soPath, extractErr = extractPrecompiledAuditHelper(dir)
					if extractErr == nil {
						break
					}
				}
				if extractErr != nil {
					infof("trace-libraries: failed to extract precompiled helper (continuing without library tracing): %v", extractErr)
					soPath = ""
				} else {
					infof("trace-libraries: using precompiled helper -> %s", soPath)
				}
			} else {
				infof("trace-libraries: precompiled helper not available for this platform")
			}
			if soPath != "" {
				if _, statErr := os.Stat(soPath); statErr == nil {
					env = append(env, fmt.Sprintf("LD_AUDIT=%s", soPath))
					if fd := dupLibLoadFd(); fd >= 0 {
						env = append(env, fmt.Sprintf("SAFER_EXEC_LIBLOAD_FD=%d", fd))
					}
					auditCleanup = soPath
				} else {
					infof("trace-libraries: precompiled .so not found, skipping injection")
				}
			}
		}
	}
	cleanup = func() {
		if auditCleanup != "" {
			os.RemoveAll(filepath.Dir(auditCleanup))
		}
		if libLoadFd >= 0 {
			syscall.Close(libLoadFd)
			libLoadFd = -1
		}
	}
	argv = append([]string{cfg.Cmd}, cfg.Args...)
	// Only genuine setup failures (e.g. a blockExec match, handled above) are
	// fatal; reaching here means preparation succeeded.
	return cmdPath, argv, env, cleanup, nil
}

// libLoadFd is the descriptor the LD_AUDIT helper writes lib-load events to
// (-1 when library tracing is off). It is a duplicate of the lib-load pipe
// the outer engine passed (libPipeFd) or, without one, of stderr, taken
// before the target runs, so the events reach the engine even when the
// traced program redirects its own stderr to a file or pipe.
var libLoadFd = -1

// libPipeFd is the lib-load pipe from the outer engine (SAFER_EXEC_LIBPIPE_FD),
// close-on-exec in this process; -1 without one.
var libPipeFd = -1

// adoptLibPipeFd takes over the lib-load pipe and marks it close-on-exec, so
// only the duplicate handed to the LD_AUDIT helper reaches the target.
func adoptLibPipeFd() {
	v := os.Getenv("SAFER_EXEC_LIBPIPE_FD")
	os.Unsetenv("SAFER_EXEC_LIBPIPE_FD")
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	syscall.CloseOnExec(fd)
	libPipeFd = fd
}

// libLoadFdMin keeps the descriptor clear of the low numbers programs use
// for their own files and redirections.
const libLoadFdMin = 100

// dupLibLoadFd duplicates the lib-load pipe (or stderr) to the lowest free
// descriptor at or above libLoadFdMin, without close-on-exec so it survives
// into the target and its children. Returns -1 when duplication fails
// (events then fall back to the helper's own handling).
func dupLibLoadFd() int {
	if libLoadFd >= 0 {
		return libLoadFd
	}
	src := 2
	if libPipeFd >= 0 {
		src = libPipeFd
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(src), syscall.F_DUPFD, libLoadFdMin)
	if errno != 0 {
		return -1
	}
	libLoadFd = int(fd)
	return libLoadFd
}

// closeChildFds closes all file descriptors above stderr (fd 2) using only
// raw syscalls, except the lib-load descriptor handed to the LD_AUDIT helper.
// Must be called only in a forked child where the Go runtime is undefined.
func closeChildFds() {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return
	}
	maxFd := int(rlim.Cur)
	if maxFd > 4096 {
		maxFd = 4096
	}
	keep := libLoadFd
	for fd := 3; fd < maxFd; fd++ {
		// The status pipe is closed by the exec.
		if fd != keep && fd != statusFd {
			syscall.Close(fd)
		}
	}
}

// rawExecveat invokes the execveat syscall directly. Returns the errno on
// failure; on success the calling process is replaced and never returns.
func rawExecveat(path string, argv, envp []string) error {
	pathPtr, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	argvPtrs, err := syscall.SlicePtrFromStrings(argv)
	if err != nil || len(argvPtrs) == 0 {
		return err
	}
	envpPtrs, _ := syscall.SlicePtrFromStrings(envp)
	_, _, errno := syscall.Syscall6(sysEXECVEAT, ^uintptr(100-1), uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&argvPtrs[0])), uintptr(unsafe.Pointer(&envpPtrs[0])), 0, 0)
	return errno
}

// rawExecve invokes the execve syscall directly.
func rawExecve(path string, argv, envp []string) error {
	pathPtr, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	argvPtrs, err := syscall.SlicePtrFromStrings(argv)
	if err != nil || len(argvPtrs) == 0 {
		return err
	}
	envpPtrs, _ := syscall.SlicePtrFromStrings(envp)
	_, _, errno := syscall.Syscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&argvPtrs[0])), uintptr(unsafe.Pointer(&envpPtrs[0])))
	return errno
}

func setupCgroupV2Internal(cfg config.ExecConfig) (string, error) {
	noLimits := len(limitControllers(cfg)) == 0
	// An audited run gets a cgroup without limits too, so the engine can
	// sample its aggregate CPU and IO for timing channels (cgroupWatch).
	if noLimits && !cgroupMonitor {
		return "", nil
	}
	// On a host with cgroup v1 this directory is an ordinary tmpfs, in which the
	// files below could be created without limiting anything.
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err != nil {
		return "", nil
	}

	// Unprivileged users cannot create cgroups in the root /sys/fs/cgroup, only
	// where systemd has delegated a cgroup to them (see prepareLimits).
	baseDir := sandboxCgroupParent()
	if baseDir == "" {
		baseDir = cgroupV2Root
	}

	name := cgroupName
	if name == "" {
		name = fmt.Sprintf("safer-exec-%d", os.Getpid())
	}
	cgroupPath := filepath.Join(baseDir, name)

	if err := os.Mkdir(cgroupPath, 0o755); err != nil {
		if noLimits {
			// Monitoring only: nothing to warn about, nothing enforced.
			return "", nil
		}
		// Without permission, skip the limits instead of failing the sandbox.
		if cfg.Strict {
			return "", fmt.Errorf("cgroup v2 not available: %w", err)
		}
		contract2.miss("resource-limits", "no cgroup could be made")
		warnf("cgroup v2 not available (mkdir %s: %v), skipping resource limits", cgroupPath, err)
		return "", nil
	}

	if err := writeCgroupFile(cgroupPath, "cgroup.procs", strconv.Itoa(os.Getpid())); err != nil {
		cleanupCgroup(cgroupPath)
		if noLimits {
			return "", nil
		}
		if cfg.Strict {
			return "", fmt.Errorf("cannot join the cgroup: %w", err)
		}
		contract2.miss("resource-limits", "the cgroup could not be joined")
		warnf("cannot join the cgroup (%v), skipping resource limits", err)
		return "", nil
	}

	var failures []error
	limit := func(file, value string) {
		if err := writeCgroupFile(cgroupPath, file, value); err != nil {
			failures = append(failures, fmt.Errorf("failed to set %s: %w", file, err))
		}
	}
	if cfg.MaxCPUCores > 0 {
		period := 100000
		limit("cpu.max", fmt.Sprintf("%d %d", int(cfg.MaxCPUCores*float64(period)), period))
	}
	if cfg.MaxMemoryMB > 0 {
		limit("memory.max", strconv.Itoa(cfg.MaxMemoryMB*1024*1024))
		// Swap is not part of memory.max: without this the command could use swap
		// beyond its limit. The file is missing where the kernel has no swap
		// accounting.
		if _, err := os.Stat(filepath.Join(cgroupPath, "memory.swap.max")); err == nil {
			limit("memory.swap.max", "0")
		}
	}
	if cfg.MaxProcesses > 0 {
		limit("pids.max", strconv.Itoa(cfg.MaxProcesses))
	}
	if cfg.MaxReadIOPS > 0 || cfg.MaxWriteIOPS > 0 || cfg.MaxReadBps > 0 || cfg.MaxWriteBps > 0 {
		var ioMax string
		for _, l := range []struct {
			key   string
			value int64
		}{
			{"rbps", cfg.MaxReadBps}, {"wbps", cfg.MaxWriteBps},
			{"riops", int64(cfg.MaxReadIOPS)}, {"wiops", int64(cfg.MaxWriteIOPS)},
		} {
			if l.value > 0 {
				ioMax += fmt.Sprintf(" %s=%d", l.key, l.value)
			}
		}
		// The kernel accepts one device per write.
		for _, dev := range ioLimitDevices(cfg) {
			limit("io.max", dev+ioMax)
		}
	}
	if len(failures) > 0 && cfg.Strict {
		// This process is still in the cgroup, so the outer engine removes it.
		return "", errors.Join(failures...)
	}
	for _, err := range failures {
		contract2.miss("resource-limits", err.Error())
		warnf("%v", err)
	}
	return cgroupPath, nil
}

// ioLimitDevices returns the "major:minor" identifiers of the block devices
// backing the sandbox's write paths (plus the working directory), so io.max
// lines target the devices the workload actually writes to. The historical
// hardcode of "8:0" silently no-op'd IOPS/bandwidth limits on NVMe-era
// systems (device 259:x) and virtio storage (254:x). Falls back to 8:0 when
// no path resolves.
func ioLimitDevices(cfg config.ExecConfig) []string {
	candidates := make([]string, 0, len(cfg.WritePaths)+1)
	candidates = append(candidates, cfg.WritePaths...)
	if cfg.WorkingDir != "" {
		candidates = append(candidates, cfg.WorkingDir)
	} else if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}

	seen := make(map[string]bool)
	var devices []string
	for _, path := range candidates {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			continue
		}
		dev := wholeDisk(fmt.Sprintf("%d:%d", unixMajor(st.Dev), unixMinor(st.Dev)))
		if dev == "0:0" || seen[dev] {
			continue
		}
		seen[dev] = true
		devices = append(devices, dev)
	}
	if len(devices) == 0 {
		devices = append(devices, "8:0")
	}
	return devices
}

// wholeDisk returns the disk that holds a partition, and any other device
// unchanged. The kernel refuses I/O limits for partitions.
func wholeDisk(dev string) string {
	sysfs, err := filepath.EvalSymlinks(filepath.Join("/sys/dev/block", dev))
	if err != nil {
		return dev
	}
	if _, err := os.Stat(filepath.Join(sysfs, "partition")); err != nil {
		return dev
	}
	if disk, err := os.ReadFile(filepath.Join(filepath.Dir(sysfs), "dev")); err == nil {
		return strings.TrimSpace(string(disk))
	}
	return dev
}

// unixMajor/unixMinor decode a Linux expanded-encoded dev_t into its
// traditional major:minor pair. st_dev of a path carries the block device id
// in this encoding.
func unixMajor(dev uint64) uint64 {
	return ((dev >> 8) & 0xfff) | ((dev >> 32) & ^uint64(0xfff))
}

func unixMinor(dev uint64) uint64 {
	return (dev & 0xff) | ((dev >> 12) & ^uint64(0xff))
}

func setupCgroupV2(cfg config.ExecConfig) (string, error) {
	return setupCgroupV2Internal(cfg)
}

func setupCgroupV1(cfg config.ExecConfig) ([]string, error) {
	if len(limitControllers(cfg)) == 0 {
		return nil, nil
	}
	if _, err := os.Stat("/sys/fs/cgroup/memory"); err != nil {
		if cfg.Strict {
			return nil, errors.New("resource limits cannot be applied: no cgroups at " + cgroupV2Root)
		}
		contract2.miss("resource-limits", "there are no cgroups")
		warnf("no cgroups at %s, skipping resource limits", cgroupV2Root)
		return nil, nil
	}

	pid := os.Getpid()
	pidStr := strconv.Itoa(pid)
	// The engine's unique name: under the PID namespace every pid is 1.
	name := cgroupName
	if name == "" {
		name = fmt.Sprintf("safer-exec-%d", pid)
	}
	var cleanupPaths []string
	var failures []error
	write := func(dir, file, value string) {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value+"\n"), 0o644); err != nil {
			failures = append(failures, err)
		}
	}
	create := func(controller string) (string, bool) {
		dir := filepath.Join(cgroupV2Root, controller, name)
		if err := os.Mkdir(dir, 0o755); err != nil {
			failures = append(failures, err)
			return "", false
		}
		cleanupPaths = append(cleanupPaths, dir)
		return dir, true
	}

	if cfg.MaxMemoryMB > 0 {
		if dir, ok := create("memory"); ok {
			limit := strconv.Itoa(cfg.MaxMemoryMB * 1024 * 1024)
			write(dir, "memory.limit_in_bytes", limit)
			// Memory and swap together. It cannot be below the limit above, and
			// the file is missing without swap accounting.
			if _, err := os.Stat(filepath.Join(dir, "memory.memsw.limit_in_bytes")); err == nil {
				write(dir, "memory.memsw.limit_in_bytes", limit)
			}
			write(dir, "cgroup.procs", pidStr)
		}
	}

	if cfg.MaxCPUCores > 0 {
		if dir, ok := create("cpu"); ok {
			period := 100000
			write(dir, "cpu.cfs_period_us", strconv.Itoa(period))
			write(dir, "cpu.cfs_quota_us", strconv.Itoa(int(cfg.MaxCPUCores*float64(period))))
			write(dir, "cgroup.procs", pidStr)
		}
	}

	if cfg.MaxProcesses > 0 {
		if dir, ok := create("pids"); ok {
			write(dir, "pids.max", strconv.Itoa(cfg.MaxProcesses))
			write(dir, "cgroup.procs", pidStr)
		}
	}

	if cfg.MaxReadBps > 0 || cfg.MaxWriteBps > 0 || cfg.MaxReadIOPS > 0 || cfg.MaxWriteIOPS > 0 {
		if blkioPath, ok := create("blkio"); ok {
			// Throttle the devices actually backing the write paths rather
			// than a hardcoded 8:0 (see ioLimitDevices).
			devices := ioLimitDevices(cfg)
			throttle := func(file string, value int64) {
				if err := writeBlkioThrottle(blkioPath, file, devices, value); err != nil {
					failures = append(failures, err)
				}
			}
			if cfg.MaxReadBps > 0 {
				throttle("blkio.throttle.read_bps_device", cfg.MaxReadBps)
			}
			if cfg.MaxWriteBps > 0 {
				throttle("blkio.throttle.write_bps_device", cfg.MaxWriteBps)
			}
			if cfg.MaxReadIOPS > 0 {
				throttle("blkio.throttle.read_iops_device", int64(cfg.MaxReadIOPS))
			}
			if cfg.MaxWriteIOPS > 0 {
				throttle("blkio.throttle.write_iops_device", int64(cfg.MaxWriteIOPS))
			}
			write(blkioPath, "cgroup.procs", pidStr)
		}
	}

	if err := errors.Join(failures...); err != nil {
		if cfg.Strict {
			cleanupCgroupV1(cleanupPaths)
			return nil, fmt.Errorf("cgroup v1: %w", err)
		}
		contract2.miss("resource-limits", "some limits could not be set")
		warnf("some resource limits are not applied: %s", strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	return cleanupPaths, nil
}

// writeBlkioThrottle writes one cgroup v1 blkio throttle line per device.
func writeBlkioThrottle(blkioPath, file string, devices []string, value int64) error {
	var lines string
	for _, dev := range devices {
		lines += fmt.Sprintf("%s %d\n", dev, value)
	}
	return os.WriteFile(filepath.Join(blkioPath, file), []byte(lines), 0o644)
}

func setupCgroup(cfg config.ExecConfig) (path string, v1 []string, err error) {
	defer func() {
		// Some hosts leave no trace of why there is no cgroup.
		if err == nil && path == "" && len(v1) == 0 && len(limitControllers(cfg)) > 0 {
			contract2.miss("resource-limits", "no cgroup was available for the limits")
		}
	}()
	cgroupV2Path, err := setupCgroupV2Internal(cfg)
	if err != nil {
		return "", nil, err
	}
	if cgroupV2Path != "" {
		return cgroupV2Path, nil, nil
	}
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err == nil {
		return "", nil, nil // cgroup v2 host: the reason has been reported
	}
	v1Paths, err := setupCgroupV1(cfg)
	if err != nil {
		return "", nil, err
	}
	return "", v1Paths, nil
}

func cleanupCgroup(path string) {
	os.RemoveAll(path)
}

func cleanupCgroupV1(paths []string) {
	for _, p := range paths {
		os.RemoveAll(p)
	}
}

// setupFilesystem mounts the grants of cfg, which has to come from checkGrants,
// in a new root. The mounts use the real path of each grant, so that no link is
// followed that was not checked.
func setupFilesystem(cfg config.ExecConfig) error {
	// Make root mount slave so sandbox mounts never propagate to the host.
	syscall.Mount("", "/", "", syscall.MS_SLAVE|syscall.MS_REC, "")

	// ProtectSystem: automatically make system directories read-only.
	// This mirrors systemd's ProtectSystem=strict/full directive.
	if cfg.ProtectSystem == "strict" || cfg.ProtectSystem == "full" {
		systemPaths := []string{"/usr", "/boot", "/etc", "/lib"}
		if _, err := os.Stat("/lib64"); err == nil {
			systemPaths = append(systemPaths, "/lib64")
		}
		if cfg.ProtectSystem == "full" {
			systemPaths = append(systemPaths, "/")
		}
		for _, sp := range systemPaths {
			alreadyInRead := false
			for _, rp := range cfg.ReadPaths {
				if rp == sp {
					alreadyInRead = true
					break
				}
			}
			if !alreadyInRead {
				if _, err := os.Stat(sp); err == nil {
					cfg.ReadPaths = append(cfg.ReadPaths, sp)
				}
			}
		}
	}

	if cwd := workingDir(cfg); cwd != "" && !slices.Contains(cfg.WritePaths, cwd) {
		// A link to the working directory that may have been planted must not
		// make a read-only path writable.
		links := grantFollower(cfg)
		if real, planted := links.followGrant(cwd); !planted || withinAny(real, links.writable) {
			cfg.WritePaths = append(cfg.WritePaths, cwd)
		} else if _, ok := links.check("working directory", cwd, links.readable); ok && !slices.Contains(cfg.ReadPaths, cwd) {
			cfg.ReadPaths = append(cfg.ReadPaths, cwd)
		}
	}

	// ProtectHome: isolate $HOME directory inside the sandbox.
	// "read-only" adds home to read paths and removes from write paths.
	// "tmpfs" removes home from both read and write paths (mount handled in finalizeFilesystem).
	homeDir := os.Getenv("HOME")
	if cfg.ProtectHome == "read-only" && homeDir != "" {
		alreadyInRead := false
		for _, rp := range cfg.ReadPaths {
			if rp == homeDir {
				alreadyInRead = true
				break
			}
		}
		if !alreadyInRead {
			cfg.ReadPaths = append(cfg.ReadPaths, homeDir)
		}
		filteredWrites := make([]string, 0, len(cfg.WritePaths))
		for _, wp := range cfg.WritePaths {
			if wp != homeDir && !strings.HasPrefix(wp, homeDir+"/") {
				filteredWrites = append(filteredWrites, wp)
			}
		}
		cfg.WritePaths = filteredWrites
	} else if cfg.ProtectHome == "tmpfs" && homeDir != "" {
		filteredReads := make([]string, 0, len(cfg.ReadPaths))
		for _, rp := range cfg.ReadPaths {
			if rp != homeDir && !strings.HasPrefix(rp, homeDir+"/") {
				filteredReads = append(filteredReads, rp)
			}
		}
		cfg.ReadPaths = filteredReads
		filteredWrites := make([]string, 0, len(cfg.WritePaths))
		for _, wp := range cfg.WritePaths {
			if wp != homeDir && !strings.HasPrefix(wp, homeDir+"/") {
				filteredWrites = append(filteredWrites, wp)
			}
		}
		cfg.WritePaths = filteredWrites
	}

	cfg, sources := checkGrants(cfg)

	newRoot, err := os.MkdirTemp("", "safer-exec-root-*")
	if err != nil {
		return fmt.Errorf("mkdir temp root: %w", err)
	}
	// The old root is left behind below another path, where a link would lead
	// elsewhere.
	if real, err := filepath.EvalSymlinks(newRoot); err == nil {
		newRoot = real
	}

	if err := syscall.Mount("tmpfs", newRoot, "tmpfs", syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID, "size=64m"); err != nil {
		return fmt.Errorf("mount tmpfs: %w", err)
	}

	if err := os.MkdirAll(filepath.Join(newRoot, "tmp"), 0o777); err != nil {
		return fmt.Errorf("mkdir tmp: %w", err)
	}

	if cfg.PrivateTmp {
		os.MkdirAll(filepath.Join(newRoot, "var", "tmp"), 0o777)
	}

	// BindUseFd is opt-in (default false).
	bindUseFd := cfg.BindUseFd

	var readTargets []string
	for _, path := range cfg.ReadPaths {
		sourcePath, ok := sources[path]
		if path == "/" || !ok {
			continue
		}
		target := pathInRoot(newRoot, path)
		fi, err := os.Lstat(sourcePath)
		if err != nil {
			continue
		}

		createMountPoint(target, fi.IsDir())

		if err := bindMount(sourcePath, target, bindUseFd); err != nil {
			if cfg.Strict {
				return fmt.Errorf("bind mount %s: %w", sourcePath, err)
			}
			warnf("bind mount %s: %v", sourcePath, err)
			continue
		}
		if err := remountReadOnly(target); err != nil {
			contract2.miss("read-only-mounts", fmt.Sprintf("%s could not be made read-only: %v", path, err))
		}
		readTargets = append(readTargets, target)
	}

	// The mounts below the read paths have options of their own. This comes
	// before the write paths, which may lie below a read path.
	if cfg.SubmountEnforce {
		enforceAllSubmountsReadOnly(readTargets)
	}

	for _, path := range cfg.WritePaths {
		sourcePath, ok := sources[path]
		if path == "/" || !ok {
			continue
		}
		target := pathInRoot(newRoot, path)
		fi, err := os.Lstat(sourcePath)
		if err != nil {
			continue
		}

		createMountPoint(target, fi.IsDir())

		if err := bindMount(sourcePath, target, bindUseFd); err != nil {
			if cfg.Strict {
				return fmt.Errorf("bind mount %s: %w", sourcePath, err)
			}
			warnf("bind mount %s: %v", sourcePath, err)
			continue
		}
	}

	// Registry settings files stay read-only even inside a writable mount, so
	// they are bound again on top of the write paths.
	for _, path := range cfg.SettingsPaths {
		resolved, ok := sources[path]
		if !ok || !slices.Contains(cfg.ReadPaths, path) {
			continue
		}
		if _, err := os.Lstat(resolved); err != nil {
			continue
		}
		target := pathInRoot(newRoot, path)
		if err := bindMount(resolved, target, bindUseFd); err == nil {
			err = remountReadOnly(target)
			if err != nil {
				return fmt.Errorf("remount %s read-only: %w", path, err)
			}
		} else if cfg.Strict {
			return fmt.Errorf("bind mount %s: %w", path, err)
		} else {
			contract2.miss("read-only-mounts", "a registry settings file could not be made read-only")
			warnf("bind mount %s: %v", path, err)
		}
	}

	if err := protectPaths(newRoot, cfg, sources); err != nil {
		return err
	}

	// Bind pre-opened FDs into the sandbox.
	for _, spec := range cfg.BindFds {
		target := pathInRoot(newRoot, spec.Target)
		createMountPoint(target, false)
		if err := bindMountFd(spec.Fd, target, spec.ReadOnly); err != nil {
			if cfg.Strict {
				return fmt.Errorf("bind fd %d to %s: %w", spec.Fd, spec.Target, err)
			}
			contract2.note("a descriptor of bindFds could not be mounted")
			warnf("bind fd %d to %s: %v", spec.Fd, spec.Target, err)
		}
	}

	return finalizeFilesystem(newRoot, cfg)
}

// pathInRoot returns where path lies once root is the root directory. A grant that
// is mounted already may contain links, and the kernel would follow an absolute
// link, or one with enough "..", out of root.
func pathInRoot(root, path string) string {
	current, rest := "/", filepath.Clean("/"+path)
	for links := 0; rest != ""; {
		name, tail, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
		rest = tail
		at := filepath.Join(current, name) // ".." stops at the root directory
		target, err := os.Readlink(filepath.Join(root, at))
		if err != nil {
			current = at
			continue
		}
		if links++; links > 64 {
			return filepath.Join(root, path)
		}
		if filepath.IsAbs(target) {
			current = "/"
		}
		rest = target + "/" + tail
	}
	return filepath.Join(root, current)
}

// createMountPoint creates an empty directory or file at target unless something
// is there.
func createMountPoint(target string, dir bool) {
	if dir {
		_ = os.MkdirAll(target, 0o755)
		return
	}
	_ = os.MkdirAll(filepath.Dir(target), 0o755)
	if f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err == nil {
		f.Close()
	}
}

// bindMount performs a recursive bind mount from source to target. When useFd
// is true, the source is opened first via O_PATH and mounted through
// /proc/self/fd/N. After mounting, fstat(fd) is compared against lstat(target)
// to detect TOCTTOU races where the path was swapped between resolution and
// the mount syscall.
func bindMount(source, target string, useFd bool) error {
	if !useFd {
		return syscall.Mount(source, target, "", syscall.MS_BIND|syscall.MS_REC, "")
	}
	fd, err := syscall.Open(source, oPathFlag|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
	if err := syscall.Mount(fdPath, target, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return err
	}
	var fdStat, targetStat syscall.Stat_t
	if err := syscall.Fstat(fd, &fdStat); err != nil {
		return nil
	}
	if err := syscall.Lstat(target, &targetStat); err != nil {
		return nil
	}
	if fdStat.Ino != targetStat.Ino || fdStat.Dev != targetStat.Dev {
		syscall.Unmount(target, syscall.MNT_DETACH)
		return fmt.Errorf("path %s swapped between open and mount", source)
	}
	return nil
}

// Mount options as statfs reports them, with the matching mount flags. The
// kernel locks these on a mount that comes from another user namespace.
var lockedMountFlags = []struct {
	statfs int64
	mount  uintptr
}{
	{0x2, syscall.MS_NOSUID},
	{0x4, syscall.MS_NODEV},
	{0x8, syscall.MS_NOEXEC},
	{0x400, syscall.MS_NOATIME},
	{0x800, syscall.MS_NODIRATIME},
	{0x1000, syscall.MS_RELATIME},
}

func readOnlyRemountFlags(statfsFlags int64) uintptr {
	flags := uintptr(syscall.MS_REMOUNT | syscall.MS_BIND | syscall.MS_RDONLY)
	for _, f := range lockedMountFlags {
		if statfsFlags&f.statfs != 0 {
			flags |= f.mount
		}
	}
	return flags
}

// remountReadOnly makes a bind mount read-only and keeps the options it has.
// Leaving out a locked one, such as the nosuid and nodev many systems put on
// /home, makes the kernel refuse the remount, and the mount stays writable.
func remountReadOnly(target string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(target, &st); err != nil {
		return err
	}
	return syscall.Mount("", target, "", readOnlyRemountFlags(int64(st.Flags)), "")
}

// bindMountFd bind-mounts a file descriptor (from the parent namespace) to
// a target path inside the sandbox. The fd must already be opened. This is
// used for privilege-separated FD handoff where a privileged parent opens
// special files and passes fds to the sandbox via BindFds.
func bindMountFd(fd int, target string, readOnly bool) error {
	fdPath := fmt.Sprintf("/proc/self/fd/%d", fd)
	flags := uintptr(syscall.MS_BIND | syscall.MS_REC)
	if err := syscall.Mount(fdPath, target, "", flags, ""); err != nil {
		return err
	}
	if readOnly {
		return remountReadOnly(target)
	}
	return nil
}

// unescapeMountField decodes the octal escape sequences the kernel uses for
// whitespace and backslashes in /proc/self/mountinfo fields (space -> \040,
// tab -> \011, newline -> \012, backslash -> \134). Without decoding, a mount
// point whose path contains a space is compared in its escaped form against the
// real configured path and never matches — silently skipping the read-only
// remount of a submount. Returns the decoded path.
func unescapeMountField(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '7' &&
			s[i+2] >= '0' && s[i+2] <= '7' &&
			s[i+3] >= '0' && s[i+3] <= '7' {
			v := (int(s[i+1]-'0') << 6) | (int(s[i+2]-'0') << 3) | int(s[i+3]-'0')
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// enforceAllSubmountsReadOnly reads /proc/self/mountinfo once and remounts
// every submount under any of the given readPaths as read-only. This is a
// batched replacement for per-path enforceSubmountReadOnly, avoiding quadratic
// overhead from repeated mountinfo parsing when many read paths are declared.
func enforceAllSubmountsReadOnly(readPaths []string) {
	if len(readPaths) == 0 {
		return
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		contract2.miss("submount-readonly", "the mounts below the read paths are unknown")
		return
	}
	// Track already-remounted paths to avoid redundant syscalls when
	// multiple read paths overlap (e.g. /usr and /usr/lib both cover
	// submount /usr/lib/python3).
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountField(fields[4])
		if seen[mp] {
			continue
		}
		for _, rp := range readPaths {
			if mp == rp || strings.HasPrefix(mp, rp+"/") {
				seen[mp] = true
				if err := remountReadOnly(mp); err != nil {
					contract2.miss("submount-readonly", mp+" could not be made read-only")
				}
				break
			}
		}
	}
}

// enforceSubmountReadOnly parses /proc/self/mountinfo to discover submounts
// under target and individually remounts each as read-only. This closes an
// MS_REC loophole where the kernel remount propagation may leave existing
// submounts writable after a parent remount to read-only.
func enforceSubmountReadOnly(target string) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountField(fields[4])
		if mp == target || strings.HasPrefix(mp, target+"/") {
			remountReadOnly(mp)
		}
	}
}

func setupFilesystemDiff(cfg config.ExecConfig) error {
	newRoot, err := os.MkdirTemp("", "safer-exec-diff-*")
	if err != nil {
		return fmt.Errorf("mkdir diff root: %w", err)
	}

	if err := syscall.Mount("tmpfs", newRoot, "tmpfs", 0, "size=64m"); err != nil {
		return fmt.Errorf("mount diff tmpfs: %w", err)
	}

	upperDir := filepath.Join(newRoot, ".upper")
	workDir := filepath.Join(newRoot, ".work")
	_ = os.MkdirAll(upperDir, 0o755)
	_ = os.MkdirAll(workDir, 0o755)

	var lowerDirs []string
	for _, path := range cfg.ReadPaths {
		if fi, err := os.Stat(path); err == nil && fi.IsDir() {
			lowerDirs = append(lowerDirs, path)
		}
	}

	if len(lowerDirs) > 0 {
		opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", strings.Join(lowerDirs, ":"), upperDir, workDir)
		if err := syscall.Mount("overlay", newRoot, "overlay", 0, opts); err != nil {
			return setupFilesystem(cfg) // Fallback
		}
	}
	return finalizeFilesystem(newRoot, cfg)
}

// dropOldRoot takes the host's root, which pivot_root left at old, out of the
// sandbox. While it is mounted there the command could reach every file of the
// host, so a failure ends the run, and the directory is only ever removed as an
// empty one.
func dropOldRoot(old string) error {
	if err := syscall.Unmount(old, syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("unmounting the host's root: %w", err)
	}
	_ = os.Remove(old)
	return nil
}

func finalizeFilesystem(newRoot string, cfg config.ExecConfig) error {
	putOld := filepath.Join(newRoot, ".oldroot")
	_ = os.Mkdir(putOld, 0o755)

	// First pivot_root: make the tmpfs newRoot the new filesystem root.
	if err := syscall.PivotRoot(newRoot, putOld); err != nil {
		// A chroot-based root is escapable and therefore not a safe substitute
		// for pivot_root. Fail closed by default; only degrade to chroot when the
		// caller has explicitly opted in via AllowChrootFallback.
		if !cfg.AllowChrootFallback {
			return fmt.Errorf("pivot_root failed: %w (set allowChrootFallback to degrade to escapable chroot, or fix namespace support)", err)
		}
		warnf("pivot_root failed, falling back to ESCAPABLE chroot (allowChrootFallback enabled): %v", err)
		_ = os.Chdir(newRoot)
		_ = syscall.Chroot(".")
		_ = os.Chdir("/")
		_ = syscall.Unmount(newRoot, syscall.MNT_DETACH)
		// Only the empty mount point: the directory is one of the host's.
		_ = os.Remove(newRoot)
		contract2.miss("pivot-root", "pivot_root failed and the chroot that replaces it can be escaped")
		for name, asked := range map[string]bool{
			"private-tmp": cfg.PrivateTmp, "protect-home": cfg.ProtectHome == "tmpfs",
			"proc-hardening": cfg.ProcHardening, "dev": cfg.SetUpDev,
		} {
			if asked {
				contract2.miss(name, "not applied after the chroot fallback")
			}
		}
		return nil
	}

	_ = os.Chdir("/")

	// Mount a fresh proc filesystem that shows only the processes of the
	// sandbox. In a user namespace many kernels allow this only while another
	// proc mount is visible, so it has to come before the old root goes away.
	_ = syscall.Unmount("/proc", syscall.MNT_DETACH)
	_ = os.MkdirAll("/proc", 0o555)
	const procFlags = syscall.MS_NOSUID | syscall.MS_NOEXEC | syscall.MS_NODEV
	if err := syscall.Mount("proc", "/proc", "proc", procFlags, "hidepid=2,subset=pid"); err != nil {
		if err = syscall.Mount("proc", "/proc", "proc", procFlags, ""); err != nil {
			contract2.note("/proc is empty, because it could not be mounted")
			warnf("/proc is empty in the sandbox, because it could not be mounted: %v", err)
		}
	} else {
		ownProc = true
	}

	// Make old root private to break mount propagation before unmounting.
	syscall.Mount("", "/.oldroot", "", syscall.MS_PRIVATE|syscall.MS_REC, "")
	// The directory on which the new root was mounted is empty and no longer used.
	_ = os.Remove(filepath.Join("/.oldroot", newRoot))
	if err := dropOldRoot("/.oldroot"); err != nil {
		return err
	}

	// PrivateTmp: replace /tmp and /var/tmp with fresh tmpfs mounts so
	// temporary files are not shared with the host or other sandbox instances.
	if cfg.PrivateTmp {
		_ = syscall.Unmount("/tmp", syscall.MNT_DETACH)
		if err := syscall.Mount("tmpfs", "/tmp", "tmpfs", syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID, "size=32m"); err != nil {
			contract2.miss("private-tmp", "/tmp could not be replaced: "+err.Error())
		}
		_ = os.MkdirAll("/var/tmp", 01777)
		_ = syscall.Unmount("/var/tmp", syscall.MNT_DETACH)
		if err := syscall.Mount("tmpfs", "/var/tmp", "tmpfs", syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID, "size=32m"); err != nil {
			contract2.miss("private-tmp", "/var/tmp could not be replaced: "+err.Error())
		}
	}

	// ProtectHome tmpfs: replace $HOME with blank tmpfs so the home
	// directory is ephemeral and empty.
	if cfg.ProtectHome == "tmpfs" {
		if home := os.Getenv("HOME"); home != "" {
			_ = os.MkdirAll(home, 01755)
			_ = syscall.Unmount(home, syscall.MNT_DETACH)
			if err := syscall.Mount("tmpfs", home, "tmpfs", syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID, "size=16m"); err != nil {
				contract2.miss("protect-home", "the home directory could not be replaced: "+err.Error())
			}
		}
	}

	// Harden /proc: cover dangerous writable entries with read-only bind mounts.
	if cfg.ProcHardening {
		dangerousProcs := []string{"/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus"}
		for _, dp := range dangerousProcs {
			if _, err := os.Stat(dp); err == nil {
				err := syscall.Mount(dp, dp, "", syscall.MS_BIND|syscall.MS_REC, "")
				if err == nil {
					err = remountReadOnly(dp)
				}
				if err != nil {
					contract2.miss("proc-hardening", dp+" could not be made read-only")
				}
			}
		}
	}

	// Set up minimal /dev with essential device nodes unless disabled.
	if cfg.SetUpDev {
		if err := setupDev(cfg); err != nil {
			if cfg.Strict {
				return fmt.Errorf("dev setup: %w", err)
			}
			contract2.miss("dev", "/dev could not be set up: "+err.Error())
			warnf("dev setup: %v", err)
		}
	}

	return nil
}

// setupDev creates a minimal /dev inside the sandbox with essential device
// nodes (/dev/null, /dev/zero, /dev/full, /dev/random, /dev/urandom, /dev/tty),
// /dev/shm, and stdio symlinks. Device nodes are bind-mounted from the host;
// only those that exist on the host are created.
//
// The new /dev is assembled on a staging tmpfs while the host /dev is still
// visible, then moved over /dev. Mounting the tmpfs on /dev first (as earlier
// versions did) hid the host nodes before they were checked, so no device was
// ever created: every "cmd > /dev/null" failed with EACCES and the Landlock
// /dev/null rule was silently skipped.
func setupDev(cfg config.ExecConfig) error {
	essentialDevices := []string{"null", "zero", "full", "random", "urandom", "tty"}
	var present []string
	for _, devName := range essentialDevices {
		if _, err := os.Stat("/dev/" + devName); err == nil {
			present = append(present, devName)
		}
	}

	staging, err := os.MkdirTemp("", "safer-exec-dev-")
	if err != nil {
		return err
	}
	defer os.Remove(staging)
	if err := syscall.Mount("tmpfs", staging, "tmpfs", syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, "size=2m,mode=0755"); err != nil {
		return err
	}
	moved := false
	defer func() {
		if !moved {
			syscall.Unmount(staging, syscall.MNT_DETACH)
		}
	}()

	for _, devName := range present {
		target := filepath.Join(staging, devName)
		f, _ := os.Create(target)
		if f != nil {
			f.Close()
		}
		// The bind mount carries the host mount's flags, so the node stays
		// usable even though the staging tmpfs is MS_NODEV.
		syscall.Mount("/dev/"+devName, target, "", syscall.MS_BIND, "")
	}

	os.Symlink("/proc/self/fd/0", filepath.Join(staging, "stdin"))
	os.Symlink("/proc/self/fd/1", filepath.Join(staging, "stdout"))
	os.Symlink("/proc/self/fd/2", filepath.Join(staging, "stderr"))
	os.Symlink("/proc/self/fd", filepath.Join(staging, "fd"))
	_ = os.MkdirAll(filepath.Join(staging, "shm"), 0o777)

	if _, err := os.Stat("/dev"); err == nil {
		syscall.Unmount("/dev", syscall.MNT_DETACH)
	}
	_ = os.MkdirAll("/dev", 0o755)
	if err := syscall.Mount(staging, "/dev", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move staged /dev: %w", err)
	}
	moved = true
	return nil
}

type landlockRulesetAttr struct{ HandledAccessFS, HandledAccessNet, Scoped uint64 }
type landlockNetPortAttr struct{ AllowedAccess, Port uint64 }
type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFd      int32
}

const (
	landlockCreateRulesetVersion = 1 << 0
	landlockAccessNetBindTCP     = 1 << 0
	landlockAccessNetConnectTCP  = 1 << 1
	landlockRuleNetPort          = 2
	landlockRulePathBeneath      = 1
)

// Landlock filesystem access rights (ABI v3+).
const (
	landlockAccessFSExecute    = 1 << 0
	landlockAccessFSWriteFile  = 1 << 1
	landlockAccessFSReadFile   = 1 << 2
	landlockAccessFSReadDir    = 1 << 3
	landlockAccessFSRemoveDir  = 1 << 4
	landlockAccessFSRemoveFile = 1 << 5
	landlockAccessFSMakeChar   = 1 << 6
	landlockAccessFSMakeDir    = 1 << 7
	landlockAccessFSMakeReg    = 1 << 8
	landlockAccessFSMakeSock   = 1 << 9
	landlockAccessFSMakeFIFO   = 1 << 10
	landlockAccessFSMakeBlock  = 1 << 11
	landlockAccessFSMakeSym    = 1 << 12
	landlockAccessFSRefer      = 1 << 13
	landlockAccessFSTruncate   = 1 << 14
)

// Landlock ABI v5+ IOCTL device control (Linux 6.12+).
const landlockAccessFSIoctlDev = 1 << 15

// UDP network flags removed: LANDLOCK_ACCESS_NET_BIND_UDP and
// LANDLOCK_ACCESS_NET_CONNECT_UDP do not exist in any released kernel.
// When they land, add them here gated behind the appropriate ABI version.

func getBindPortsAndWildcard(allowListen []string) ([]int, bool) {
	var ports []int
	hasWildcard := false
	for _, item := range allowListen {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if item == "*" || !strings.Contains(item, ":") {
			if p, err := strconv.Atoi(item); err == nil && p > 0 && p <= 65535 {
				ports = append(ports, p)
			} else {
				hasWildcard = true
			}
		} else {
			var portStr string
			if strings.Contains(item, "]") {
				parts := strings.Split(item, "]:")
				if len(parts) == 2 {
					portStr = parts[1]
				}
			} else {
				parts := strings.Split(item, ":")
				portStr = parts[len(parts)-1]
			}
			if portStr == "*" {
				hasWildcard = true
			} else {
				var p int
				if _, err := fmt.Sscanf(portStr, "%d", &p); err == nil && p > 0 && p <= 65535 {
					ports = append(ports, p)
				}
			}
		}
	}
	return ports, hasWildcard
}

// newLandlockRuleset creates a ruleset that restricts only what attr handles.
// The kernel refuses to move and link files between directories in every domain
// that does not allow it, even in one that is only about the network, so a
// ruleset that does not handle that right grants it everywhere. The kernel still
// refuses a move that would give a file more rights than it had.
func newLandlockRuleset(attr landlockRulesetAttr) (int, error) {
	keepMoves := attr.HandledAccessFS&landlockAccessFSRefer == 0 && landlockABI() >= 2
	if keepMoves {
		attr.HandledAccessFS |= landlockAccessFSRefer
	}
	rid, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return -1, errno
	}
	if keepMoves {
		if err := addLandlockPathBeneath(int(rid), landlockAccessFSRefer, "/"); err != nil {
			syscall.Close(int(rid))
			return -1, err
		}
	}
	return int(rid), nil
}

// bringUpLoopback turns on the loopback interface of the current network namespace.
func bringUpLoopback() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	request := struct {
		name  [syscall.IFNAMSIZ]byte
		flags uint16
		_     [22]byte
	}{flags: syscall.IFF_UP | syscall.IFF_RUNNING}
	copy(request.name[:], "lo")
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return errno
	}
	return nil
}

func applyLandlockNetwork(cfg config.ExecConfig) error {
	// Prevent unit tests from accidentally poisoning the Go test runner.
	if os.Getenv("SAFER_EXEC_CONFIG_PATH") == "" && os.Getenv("SAFER_EXEC_CONFIG") == "" && strings.HasSuffix(os.Args[0], ".test") {
		return nil
	}

	var handledAccess uint64 = 0

	bindPorts, bindWildcard := getBindPortsAndWildcard(cfg.AllowListen)
	if bindWildcard && !slices.Contains(cfg.AllowListen, "*") {
		warnf("allowListen without a port lets the command listen on every port, and Linux cannot limit the address; name the ports to limit it")
	}
	// The loopback interface of a network namespace of its own reaches nobody else.
	ownLoopback := cfg.DisableNetwork && cfg.AllowLoopback && !reducedIsolation
	restrictBind := !bindWildcard && !ownLoopback
	if restrictBind {
		handledAccess |= landlockAccessNetBindTCP
	}

	// A host that does not resolve must not lift the restriction.
	restrictConnect := !ownLoopback && (pinsHosts(cfg) || len(cfg.AllowPorts) > 0 || len(cfg.AllowURLRules) > 0 || cfg.DisableNetwork)
	if restrictConnect {
		handledAccess |= landlockAccessNetConnectTCP
	}

	if handledAccess == 0 {
		return nil
	}

	if landlockABI() < 4 {
		// A network namespace, or the seccomp filter in reduced isolation, takes
		// the network away without Landlock.
		if restrictConnect && (!cfg.DisableNetwork || reducedIsolation && cfg.AllowLoopback) {
			return errors.New("the kernel cannot limit connections (it needs Linux 6.7 with Landlock): the command can connect to every host and port")
		}
		return nil
	}

	attr := landlockRulesetAttr{HandledAccessNet: handledAccess}
	rid, err := newLandlockRuleset(attr)
	if err != nil {
		return fmt.Errorf("create landlock net ruleset: %w", err)
	}
	defer syscall.Close(rid)

	portAccess := make(map[int]uint64)

	if restrictConnect {
		connectPorts := cfg.AllowPorts
		for _, r := range cfg.AllowURLRules {
			if r.Port > 0 {
				found := false
				for _, p := range connectPorts {
					if p == r.Port {
						found = true
						break
					}
				}
				if !found {
					connectPorts = append(connectPorts, r.Port)
				}
			}
		}
		if len(connectPorts) == 0 && !cfg.DisableNetwork {
			connectPorts = []int{80, 443}
		}
		for _, p := range connectPorts {
			portAccess[p] |= landlockAccessNetConnectTCP
		}
	}

	// When URL rules are present, always permit ports 80 and 443 at the Landlock
	// layer so the eBPF tracer can capture HTTP(S) requests for URL-rule matching.
	// Landlock is coarse (port-level); URL rules are fine-grained (host/path/port).
	// Without this, a rule like {port:8443} would block Landlock port 443 before
	// the tracer can see the request, preventing url-violation from firing.
	if restrictConnect && len(cfg.AllowURLRules) > 0 && !cfg.DisableNetwork {
		portAccess[80] |= landlockAccessNetConnectTCP
		portAccess[443] |= landlockAccessNetConnectTCP
	}

	if restrictBind {
		for _, p := range bindPorts {
			portAccess[p] |= landlockAccessNetBindTCP
		}
	}

	for port, access := range portAccess {
		access &= handledAccess
		if access > 0 {
			ruleAttr := landlockNetPortAttr{AllowedAccess: access, Port: uint64(port)}
			syscall.Syscall6(sysLandlockAddRules, uintptr(rid), uintptr(landlockRuleNetPort), uintptr(unsafe.Pointer(&ruleAttr)), 0, 0, 0)
		}
	}

	if _, _, errno := syscall.RawSyscall(sysLandlockRestrictSelf, uintptr(rid), 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict self (net): %v", errno)
	}
	return nil
}

// applyLandlockScoped keeps the command from sending signals to processes outside
// the sandbox and from connecting to their abstract Unix sockets. It needs
// Landlock ABI 6 (Linux 6.12). In full isolation the PID namespace already hides
// other processes.
func applyLandlockScoped(cfg config.ExecConfig) error {
	// Prevent unit tests from accidentally poisoning the Go test runner.
	if os.Getenv("SAFER_EXEC_CONFIG_PATH") == "" && os.Getenv("SAFER_EXEC_CONFIG") == "" && strings.HasSuffix(os.Args[0], ".test") {
		return nil
	}
	if landlockABI() < 6 {
		return nil
	}

	const (
		landlockScopeAbstractUnixSocket = 1 << 0
		landlockScopeSignal             = 1 << 1
	)
	attr := landlockRulesetAttr{Scoped: landlockScopeAbstractUnixSocket | landlockScopeSignal}
	rid, err := newLandlockRuleset(attr)
	if err != nil {
		return fmt.Errorf("create ruleset: %w", err)
	}
	defer syscall.Close(rid)
	if _, _, errno := syscall.RawSyscall(sysLandlockRestrictSelf, uintptr(rid), 0, 0); errno != 0 {
		return fmt.Errorf("restrict self: %w", errno)
	}
	return nil
}

// landlockABI returns the version of the kernel's Landlock interface, or 0 when
// Landlock is missing or was not enabled at boot.
func landlockABI() int {
	abi, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

// landlockLayersRemaining returns the estimated number of remaining Landlock layers
// available. Landlock supports up to 16 stacked layers; returns -1 if the count
// cannot be determined. When fewer than 3 layers remain, subsequent restrict_self
// calls may fail with E2BIG.
func landlockLayersRemaining() int {
	// There is no direct kernel interface to query the current layer count.
	// We estimate by reading /proc/self/attr/landlock/layers when available.
	if data, err := os.ReadFile("/proc/self/attr/landlock/layers"); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		current := len(lines)
		if current > 0 {
			return 16 - current
		}
	}
	return -1
}

// warnLandlockLayers prints a diagnostic if Landlock layers are nearly exhausted.
func warnLandlockLayers() {
	remaining := landlockLayersRemaining()
	if remaining >= 0 && remaining < 3 {
		warnf("landlock layers nearly exhausted (%d remaining of 16). Subsequent sandboxing tools may fail with E2BIG.", remaining)
	}
}

// ownProc is set in the inner process once /proc is a mount of the sandbox's
// own that holds nothing but the processes of its PID namespace.
var ownProc bool

// grantProc lets the command read what runtimes need of /proc to start: a
// program built with GraalVM native-image reads /proc/self/maps.
//
// With ownProc that is all of /proc, which holds only the processes of the
// sandbox. Otherwise /proc is the host's, or one with the files of the whole
// system, and only the command's own memory map is granted. Landlock rules name
// inodes: the rule covers the map of the process that applies it, which becomes
// the command, and not those of the processes the command starts.
func grantProc(rulesetFd int) {
	path, access := "/proc/self/maps", uint64(landlockAccessFSReadFile)
	if ownProc {
		path, access = "/proc", uint64(landlockAccessFSReadFile|landlockAccessFSReadDir)
	}
	// A kernel or container without the file leaves nothing to grant.
	_ = addLandlockPathBeneath(rulesetFd, access, path)
}

// applyLandlockFilesystem applies Landlock filesystem access rules as a
// defense-in-depth layer within the mount namespace. It restricts file
// read, write, execute, and truncate operations to the declared read and
// write paths. This catches symlink escapes and missed bind-mount paths.
//
// In full isolation the mounts restrict the command already, and the rules are
// left out before ABI 3: older versions refuse every rename between directories
// or cannot restrict truncation. In reduced isolation nothing else protects the
// files, so there every version is used, and the error says what stays open.
func applyLandlockFilesystem(cfg config.ExecConfig) error {
	// Prevent unit tests from accidentally poisoning the Go test runner.
	if os.Getenv("SAFER_EXEC_CONFIG_PATH") == "" && os.Getenv("SAFER_EXEC_CONFIG") == "" && strings.HasSuffix(os.Args[0], ".test") {
		return nil
	}

	abi := landlockABI()
	if abi < 1 && reducedIsolation {
		return errors.New("the kernel does not provide Landlock (Linux 5.13 or later, enabled at boot): the command can read and write all files that the user can")
	}
	if abi < 1 || abi < 3 && !reducedIsolation {
		return nil
	}

	// Warn if layers are nearly exhausted
	warnLandlockLayers()

	// Select handled access rights based on ABI version
	handledFS := uint64(
		landlockAccessFSExecute |
			landlockAccessFSWriteFile |
			landlockAccessFSReadFile |
			landlockAccessFSReadDir |
			landlockAccessFSRemoveDir |
			landlockAccessFSRemoveFile |
			landlockAccessFSMakeChar |
			landlockAccessFSMakeDir |
			landlockAccessFSMakeReg |
			landlockAccessFSMakeSock |
			landlockAccessFSMakeFIFO |
			landlockAccessFSMakeBlock |
			landlockAccessFSMakeSym)
	if abi >= 2 {
		handledFS |= landlockAccessFSRefer
	}
	if abi >= 3 {
		handledFS |= landlockAccessFSTruncate
	}
	if abi >= 5 {
		handledFS |= landlockAccessFSIoctlDev
	}

	attr := landlockRulesetAttr{HandledAccessFS: handledFS}
	rid, _, errno := syscall.RawSyscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("create landlock fs ruleset: %v", errno)
	}
	defer syscall.Close(int(rid))

	// Access masks split by inode type: Landlock rejects rights that don't apply
	// to the inode kind (e.g. READ_DIR on a regular file returns EINVAL and
	// silently drops the rule, leaving the file inaccessible).
	readOnlyDirAccess := uint64(
		landlockAccessFSExecute|
			landlockAccessFSReadFile|
			landlockAccessFSReadDir|
			landlockAccessFSRefer) & handledFS
	readOnlyFileAccess := uint64(
		landlockAccessFSExecute |
			landlockAccessFSReadFile)

	grant := func(access uint64, path string) {
		if err := addLandlockPathBeneath(int(rid), access, path); err != nil {
			warnf("landlock filesystem: no access to %s: %v", path, err)
		}
	}
	for _, path := range cfg.ReadPaths {
		fi, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			grant(readOnlyDirAccess, path)
		} else {
			grant(readOnlyFileAccess, path)
		}
	}

	grantProc(int(rid))

	// /dev/null is a universal write sink (2>/dev/null, shell redirects).
	// Grant write access unconditionally without opening the whole /dev tree.
	// A shell ">" redirect opens with O_TRUNC; grant TRUNCATE (ABI 3+) as well
	// so such opens are never refused on kernels that check it.
	devNullAccess := uint64(landlockAccessFSReadFile | landlockAccessFSWriteFile)
	if abi >= 3 {
		devNullAccess |= landlockAccessFSTruncate
	}
	_ = addLandlockPathBeneath(int(rid), devNullAccess, "/dev/null")

	// /dev/shm belongs to this run, and semaphores and shared memory live there.
	if cfg.SetUpDev && !reducedIsolation {
		_ = addLandlockPathBeneath(int(rid), handledFS&^landlockAccessFSExecute, "/dev/shm")
	}

	// Write paths: strip directory-only rights when the target is a regular file.
	writeDirAccess := handledFS
	writeFileAccess := handledFS & uint64(
		landlockAccessFSExecute|
			landlockAccessFSReadFile|
			landlockAccessFSWriteFile|
			landlockAccessFSTruncate|
			landlockAccessFSIoctlDev)
	for _, path := range cfg.WritePaths {
		fi, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if fi.IsDir() {
			grant(writeDirAccess, path)
		} else {
			grant(writeFileAccess, path)
		}
	}

	// Apply the ruleset
	if _, _, errno := syscall.RawSyscall(sysLandlockRestrictSelf, rid, 0, 0); errno != 0 {
		return fmt.Errorf("landlock restrict self (fs): %v", errno)
	}
	if abi < 3 {
		return errors.New("the kernel cannot restrict truncation (it needs Linux 6.2): the command can empty files outside the write paths that the user can write to")
	}
	return nil
}

// addLandlockPathBeneath adds a path_beneath rule for the given path and access rights.
func addLandlockPathBeneath(rulesetFd int, allowedAccess uint64, path string) error {
	const oPath = 0x200000 // O_PATH on Linux
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	attr := landlockPathBeneathAttr{
		AllowedAccess: allowedAccess,
		ParentFd:      int32(fd),
	}
	_, _, errno := syscall.Syscall6(sysLandlockAddRules, uintptr(rulesetFd),
		uintptr(landlockRulePathBeneath), uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("add rule: %v", errno)
	}
	return nil
}

func resolveHosts(hosts []string) []string {
	ips := make(map[string]bool)
	for _, host := range hosts {
		if addrs, err := net.LookupIP(host); err == nil {
			for _, addr := range addrs {
				ips[addr.String()] = true
			}
		}
	}
	result := make([]string, 0, len(ips))
	for ip := range ips {
		result = append(result, ip)
	}
	return result
}

// buildSeccompProgram constructs the classic-BPF seccomp filter program for the
// given config. It is a pure function (no syscalls, no global state) so it can
// be unit-tested directly. The returned program:
//
//   - pins the architecture and rejects x32-ABI syscall numbers, so the filter
//     cannot be bypassed via the i386 compat gate or the x32 ABI;
//   - forces clone3 to ENOSYS and inspects clone() flags to block nested
//     user/mount namespaces (unless AllowUserns) and process forks (BlockFork);
//   - restricts socket families and applies the default syscall hardening
//     blocklist, returning EPERM so runtimes can degrade gracefully.
func buildSeccompProgram(cfg config.ExecConfig) []syscall.SockFilter {
	blockCalls := []int{
		syscall.SYS_PTRACE, sysKCMP, sysPIDFD_GETFD, syscall.SYS_UNSHARE, syscall.SYS_MOUNT, syscall.SYS_PIVOT_ROOT, sysSYSCALL,
		// Block the other ways to change mounts, which would undo the read-only
		// and noexec ones of the sandbox
		syscall.SYS_UMOUNT2, sysOPEN_TREE, sysMOVE_MOUNT, sysFSOPEN, sysFSPICK, sysMOUNT_SETATTR,
		// Block execution domain changes and kernel profiling
		syscall.SYS_PERSONALITY, sysLOOKUP_DCOOKIE,
		// Block privilege elevation (sudo/user/group changes)
		syscall.SYS_SETUID, syscall.SYS_SETGID, syscall.SYS_SETREUID, syscall.SYS_SETREGID,
		syscall.SYS_SETRESUID, syscall.SYS_SETRESGID, syscall.SYS_SETFSUID, syscall.SYS_SETFSGID,
		syscall.SYS_CAPSET,
		// Block file capability changes (setcap)
		syscall.SYS_SETXATTR, syscall.SYS_LSETXATTR, syscall.SYS_FSETXATTR,
		syscall.SYS_REMOVEXATTR, syscall.SYS_LREMOVEXATTR, syscall.SYS_FREMOVEXATTR,
		// Block eBPF, perf monitoring, tracepoints, userfaultfd, and kernel key manager
		sysBPF, syscall.SYS_PERF_EVENT_OPEN, sysUSERFAULTFD, syscall.SYS_KEYCTL,
		// Block file change monitoring (fanotify + inotify)
		sysFANOTIFY_INIT, sysINOTIFY_INIT, sysINOTIFY_INIT1,
		syscall.SYS_INOTIFY_ADD_WATCH, syscall.SYS_INOTIFY_RM_WATCH,
		// Block io_uring (can bypass seccomp on some kernels)
		sysIO_URING_SETUP, sysIO_URING_ENTER, sysIO_URING_REGISTER,
		// Block cross-process memory access
		sysPROCESS_VM_READV, sysPROCESS_VM_WRITEV,
		// Block kernel module loading
		syscall.SYS_DELETE_MODULE, syscall.SYS_INIT_MODULE, sysFINIT_MODULE,
		// Block disk quota manipulation
		syscall.SYS_QUOTACTL,
		// Block swap device control
		syscall.SYS_SWAPOFF, syscall.SYS_SWAPON,
		// Block kernel key management (supplements keyctl)
		sysREQUEST_KEY,
		// Block time manipulation
		syscall.SYS_SETTIMEOFDAY, syscall.SYS_CLOCK_SETTIME, syscall.SYS_ADJTIMEX,
		// Block kernel logging / dmesg address leaks
		syscall.SYS_SYSLOG,
		// Block raw port IO and hardware control
		sysIOPERM, sysIOPL,
		// Block accounting, reboot, and chroot
		syscall.SYS_ACCT, syscall.SYS_REBOOT, syscall.SYS_KEXEC_LOAD, syscall.SYS_CHROOT,
	}
	if cfg.BlockFork {
		// SYS_CLONE and SYS_CLONE3 are handled separately below with a flag check
		// to allow thread creation; clone3 is forced to ENOSYS so libc falls back
		// to the inspectable clone() path.
		blockCalls = append(blockCalls, sysFORK, sysVFORK)
	}
	if cfg.BlockJIT {
		// memfd_create backs the anonymous-file exec trick (write code to an
		// in-memory fd, then execveat it). Deny it outright; the mmap/mprotect
		// W^X checks below close the in-place code-generation path.
		blockCalls = append(blockCalls, sysMEMFD_CREATE)
	}
	hasBlockExecWildcard := false
	for _, item := range cfg.BlockExec {
		if item == "*" {
			hasBlockExecWildcard = true
			break
		}
	}
	// Exec control. Stateless seccomp cannot allow the target's own launch
	// while blocking every descendant: the launcher and any child share the same
	// two exec syscalls (execve/execveat), so exactly one must stay open and a
	// child can use whichever that is. We therefore make the guarantee precise:
	//
	//   - blockExec='*' WITH blockFork: no child process can be created at all,
	//     so the only exec is the target's own launch (in-place self-replacement
	//     stays inside the same sandbox and cannot escalate). We block the
	//     execveat evasion vector; execve remains open purely for the launcher.
	//   - blockExec='*' WITHOUT blockFork: children can exist and inherit this
	//     filter. We block execve (the libc exec path used by sh/system/posix_spawn)
	//     and warn that a child calling the execveat syscall directly is an
	//     irreducible residual — blockFork closes it.
	//   - traceExec: tracing must OBSERVE, not block, so we add no exec syscall
	//     here; exec events are captured by the eBPF/audit layer.
	if hasBlockExecWildcard {
		if cfg.BlockFork {
			blockCalls = append(blockCalls, sysEXECVEAT)
		} else {
			blockCalls = append(blockCalls, syscall.SYS_EXECVE)
			contract2.miss("block-exec", `blockExec "*" without blockFork leaves execveat open`)
			warnf("blockExec='*' without blockFork: a child can still exec via the execveat syscall directly. Enable blockFork (recommended) to fully prevent subprocess execution.")
		}
	}

	// Filter out the dummy arm64 syscall numbers to avoid trapping unused kernel paths
	var actualBlockCalls []int
	for _, call := range blockCalls {
		if call != 9999 {
			actualBlockCalls = append(actualBlockCalls, call)
		}
	}

	var insts []syscall.SockFilter

	// Pin the execution architecture. A seccomp filter that matches only on
	// the syscall number is bypassable on x86_64 via the i386 compat gate
	// (int 0x80), where syscall numbers differ entirely, and via the x32 ABI.
	// We reject any syscall whose seccomp_data.arch is not our native arch BEFORE
	// inspecting the number, then (on x86_64) reject x32 syscall numbers which
	// share AUDIT_ARCH_X86_64. Violations kill the whole process — there is no
	// legitimate reason for the sandboxed program to issue cross-arch syscalls.
	insts = append(insts,
		syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArchOffset},
		syscall.SockFilter{Code: bpfJmpEq, Jt: 1, Jf: 0, K: uint32(seccompAuditArch)},
		syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetKillProcess)},
	)
	// Load the syscall number for all subsequent comparisons.
	insts = append(insts, syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataNROffset})
	if seccompX32SyscallBit != 0 {
		insts = append(insts,
			syscall.SockFilter{Code: bpfJmpSet, Jt: 0, Jf: 1, K: uint32(seccompX32SyscallBit)},
			syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetKillProcess)},
		)
	}

	// restrictClone is true whenever we need to inspect clone() flags — either to
	// block nested user/mount namespaces (default unless AllowUserns) or to
	// block process forks (BlockFork). When set we also force clone3 to ENOSYS so
	// the flag inspection cannot be evaded via the un-inspectable clone3 path.
	blockUserns := !cfg.AllowUserns
	restrictClone := blockUserns || cfg.BlockFork
	if restrictClone {
		// clone3 passes its flags behind a struct pointer that BPF cannot deref.
		// Returning ENOSYS makes glibc/musl transparently fall back to clone(),
		// which we inspect below. This is the same technique container runtimes
		// use in their default seccomp profiles.
		if sysCLONE3 != 9999 {
			insts = append(insts,
				syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: 1, K: uint32(sysCLONE3)},
				syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetErrno) | uint32(syscall.ENOSYS)},
			)
		}

		// clone() flag inspection. `inner` runs only when A == SYS_CLONE; a
		// trailing reload of the nr follows it so later checks see the number.
		var inner []syscall.SockFilter
		inner = append(inner, syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg0Offset}) // A = clone flags
		if blockUserns {
			// Deny creation of nested user or mount namespaces. EPERM lets
			// runtimes degrade gracefully rather than dying with SIGSYS.
			inner = append(inner,
				syscall.SockFilter{Code: bpfJmpSet, Jt: 0, Jf: 1, K: cloneNewUserFlag | cloneNewNSFlag},
				syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetErrno) | uint32(syscall.EPERM)},
			)
		}
		if cfg.BlockFork {
			// Allow thread creation (CLONE_THREAD set); kill genuine process forks.
			retKillOrTrap := uint32(seccompRetKill)
			if cfg.EnableAudit {
				trapVal := uint16(6 | (syscall.SYS_CLONE&0xFF)<<8)
				retKillOrTrap = uint32(seccompRetTrap) | uint32(trapVal)
			}
			inner = append(inner,
				syscall.SockFilter{Code: bpfJmpSet, Jt: 1, Jf: 0, K: cloneThreadFlag},
				syscall.SockFilter{Code: bpfJmpReturn, K: retKillOrTrap},
			)
		}
		// If A != SYS_CLONE, jump past the whole inner block to the reload.
		insts = append(insts, syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: uint8(len(inner)), K: uint32(syscall.SYS_CLONE)})
		insts = append(insts, inner...)
		insts = append(insts, syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataNROffset}) // reload nr
	}

	// Socket filtering (UNIX domain socket AF_UNIX, Netlink AF_NETLINK, RAW SOCK_RAW)
	{
		const (
			afUnix       = 1
			afNetlink    = 16
			sockRaw      = 3
			sockTypeMask = 0xf
		)

		retKillOrTrapSocket := uint32(seccompRetErrno) | uint32(syscall.EACCES)

		// The filter cannot see which socket a program connects to. The mounts
		// show the command no others than those of unixSockets.
		unixTo := uint8(4)
		if len(contract2.limits.Sockets) > 0 {
			unixTo = 5
		}

		insts = append(insts,
			syscall.SockFilter{Code: bpfJmpEq, Jf: 7, K: uint32(syscall.SYS_SOCKET)},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: 16}, // args[0] (domain)
			syscall.SockFilter{Code: bpfJmpEq, Jt: unixTo, K: afUnix},
			syscall.SockFilter{Code: bpfJmpEq, Jt: 3, K: afNetlink},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: 24}, // args[1] (type)
			syscall.SockFilter{Code: bpfAluAnd, K: sockTypeMask},
			syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: 1, K: sockRaw},
			syscall.SockFilter{Code: bpfJmpReturn, K: retKillOrTrapSocket},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: 0}, // reload
		)
	}

	// Without a network namespace, disableNetwork refuses internet sockets. The
	// loopback interface cannot be told apart here, so allowLoopback leaves the
	// rules to Landlock, which covers TCP only.
	if reducedIsolation && cfg.DisableNetwork && !cfg.AllowLoopback {
		insts = append(insts,
			syscall.SockFilter{Code: bpfJmpEq, Jf: 5, K: uint32(syscall.SYS_SOCKET)},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: 16}, // args[0] (domain)
			syscall.SockFilter{Code: bpfJmpEq, Jt: 1, K: syscall.AF_INET},
			syscall.SockFilter{Code: bpfJmpEq, Jf: 1, K: syscall.AF_INET6},
			syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetErrno) | uint32(syscall.EACCES)},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataNROffset}, // reload
		)
	}

	// W^X enforcement (BlockJIT). Deny the two in-place code-generation paths
	// at the syscall level: mprotect/pkey_mprotect that adds PROT_EXEC, and
	// mmap that requests PROT_WRITE|PROT_EXEC at once. memfd_create is denied
	// via the blocklist above. EPERM (not SIGSYS) lets a runtime that probes
	// for JIT support degrade gracefully. This breaks legitimate JITs, so it
	// is only emitted when explicitly requested.
	if cfg.BlockJIT {
		jitErrno := uint32(seccompRetErrno) | uint32(syscall.EPERM)

		// mprotect / pkey_mprotect: kill if prot (arg2) has PROT_EXEC. Layout
		// per call: jeq, ld arg2, jset, ret, reload-nr.
		for _, nr := range []int{syscall.SYS_MPROTECT, sysPKEY_MPROTECT} {
			insts = append(insts,
				syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: 3, K: uint32(nr)},         // not this call -> reload
				syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg2Offset}, // A = prot
				syscall.SockFilter{Code: bpfJmpSet, Jt: 0, Jf: 1, K: protExec},          // PROT_EXEC set -> ret
				syscall.SockFilter{Code: bpfJmpReturn, K: jitErrno},                     //
				syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataNROffset},   // reload nr
			)
		}

		// mmap: kill if prot (arg2) has both PROT_EXEC and PROT_WRITE.
		insts = append(insts,
			syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: 4, K: uint32(syscall.SYS_MMAP)}, // not mmap -> reload
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg2Offset},       // A = prot
			syscall.SockFilter{Code: bpfJmpSet, Jt: 0, Jf: 2, K: protExec},                // no PROT_EXEC -> reload
			syscall.SockFilter{Code: bpfJmpSet, Jt: 0, Jf: 1, K: protWrite},               // no PROT_WRITE -> reload
			syscall.SockFilter{Code: bpfJmpReturn, K: jitErrno},                           //
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataNROffset},         // reload nr
		)
	}

	insts = append(insts, allowOwnIDs(uint32(os.Getuid()), uint32(os.Getgid()))...)
	for _, call := range actualBlockCalls {
		insts = append(insts, syscall.SockFilter{Code: bpfJmpEq, Jf: 1, K: uint32(call)})
		// Always return EPERM for the default hardening blocklist.
		// This allows runtime engines (like Node.js/V8, Go, Python) to handle
		// the permission error gracefully and fallback, rather than crashing
		// with SIGSYS (bad system call) when audit is enabled.
		insts = append(insts, syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetErrno) | uint32(syscall.EPERM)})
	}
	insts = append(insts, syscall.SockFilter{Code: bpfJmpReturn, K: seccompRetAllow})
	return insts
}

// allowOwnIDs lets a program set the user and group that it already has, and
// nothing else, which posix_spawn does with POSIX_SPAWN_RESETIDS. GNU make starts
// every command that way.
func allowOwnIDs(uid, gid uint32) []syscall.SockFilter {
	const unchanged = ^uint32(0)
	const arg1Offset = seccompDataArg0Offset + 8
	allow := syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetAllow)}
	deny := syscall.SockFilter{Code: bpfJmpReturn, K: uint32(seccompRetErrno) | uint32(syscall.EPERM)}
	var insts []syscall.SockFilter
	for _, call := range []struct {
		set, setRes int
		id          uint32
	}{{syscall.SYS_SETUID, syscall.SYS_SETRESUID, uid}, {syscall.SYS_SETGID, syscall.SYS_SETRESGID, gid}} {
		insts = append(insts,
			syscall.SockFilter{Code: bpfJmpEq, Jf: 4, K: uint32(call.set)},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg0Offset},
			syscall.SockFilter{Code: bpfJmpEq, Jf: 1, K: call.id},
			allow,
			deny,
			syscall.SockFilter{Code: bpfJmpEq, Jf: 8, K: uint32(call.setRes)},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg0Offset},
			syscall.SockFilter{Code: bpfJmpEq, Jf: 5, K: unchanged},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: arg1Offset},
			syscall.SockFilter{Code: bpfJmpEq, Jf: 3, K: call.id},
			syscall.SockFilter{Code: bpfLoadWordAbsolute, K: seccompDataArg2Offset},
			syscall.SockFilter{Code: bpfJmpEq, Jf: 1, K: unchanged},
			allow,
			deny,
		)
	}
	return insts
}

// setNoNewPrivs sets PR_SET_NO_NEW_PRIVS on the calling thread. This is a
// precondition for an unprivileged process to install Landlock and seccomp
// restrictions. It must run BEFORE the Landlock restrict_self calls: in
// reduced-isolation mode (no user namespace, hence no CAP_SYS_ADMIN) those calls
// fail with EPERM unless no_new_privs is already set. The call is idempotent, so
// applySeccomp may safely set it again. The prctl number 38 is PR_SET_NO_NEW_PRIVS.
func setNoNewPrivs() {
	syscall.Syscall6(syscall.SYS_PRCTL, 38, 1, 0, 0, 0, 0)
}

func applySeccomp(cfg config.ExecConfig) error {
	// Prevent unit tests from accidentally applying seccomp filters to the Go test runner process,
	// which permanently poisons the OS thread and causes other tests to fail with EPERM or SIGSYS.
	if os.Getenv("SAFER_EXEC_CONFIG_PATH") == "" && os.Getenv("SAFER_EXEC_CONFIG") == "" && strings.HasSuffix(os.Args[0], ".test") {
		return nil
	}

	// Ensure no_new_privs is set (idempotent; also set earlier before Landlock).
	setNoNewPrivs()

	// The notify filter of the egress watch and the exec hold goes first: its
	// listener must be the only one in the chain, and the sandbox's filter,
	// installed next, still wins wherever it denies (ERRNO and KILL outrank
	// USER_NOTIF).
	installNotify()

	insts := buildSeccompProgram(cfg)

	prog := syscall.SockFprog{Len: uint16(len(insts)), Filter: &insts[0]}
	_, _, errno := syscall.RawSyscall(sysSeccomp, 1, 0, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp filter: %v", errno)
	}

	// Stack additional seccomp filters from policy (evaluated before base filter
	// by LIFO kernel order). This enables composition across organizational
	// boundaries — a base security policy, org-mandated filter, and
	// project-specific filter can all coexist.
	for i := len(cfg.SeccompFilters) - 1; i >= 0; i-- {
		spec := cfg.SeccompFilters[i]
		var extraProg syscall.SockFprog
		var extraInsts []syscall.SockFilter

		if spec.Path != "" {
			data, err := os.ReadFile(spec.Path)
			if err != nil {
				contract2.miss("seccomp-filters", "a filter of seccompFilters is not applied")
				warnf("seccomp filter path %s: %v", spec.Path, err)
				continue
			}
			extraInsts = parseSeccompProgram(data)
		} else if spec.Program != "" {
			decoded, err := decodeBase64Seccomp(spec.Program)
			if err != nil {
				contract2.miss("seccomp-filters", "a filter of seccompFilters is not applied")
				warnf("seccomp filter decode: %v", err)
				continue
			}
			extraInsts = decoded
		} else if spec.Policy != "" {
			var err error
			extraInsts, err = compileKafelPolicy(spec.Policy)
			if err != nil {
				contract2.miss("seccomp-filters", "a filter of seccompFilters is not applied")
				warnf("seccomp policy compile: %v", err)
				continue
			}
		}
		if len(extraInsts) == 0 {
			contract2.miss("seccomp-filters", "a filter of seccompFilters is empty or could not be read")
			continue
		}
		extraProg = syscall.SockFprog{Len: uint16(len(extraInsts)), Filter: &extraInsts[0]}
		_, _, errno := syscall.RawSyscall(sysSeccomp, 1, 0, uintptr(unsafe.Pointer(&extraProg)))
		if errno != 0 {
			if cfg.Strict {
				return fmt.Errorf("stack seccomp filter %d: %v", i, errno)
			}
			contract2.miss("seccomp-filters", "a filter of seccompFilters is not applied")
			warnf("stack seccomp filter %d: %v", i, errno)
		}
	}

	return nil
}

// parseSeccompProgram reads raw BPF bytecode from data and converts it to a
// slice of syscall.SockFilter. Each SockFilter is 8 bytes (2 bytes code,
// 1 byte jt, 1 byte jf, 4 bytes k). Returns nil if data is malformed.
func parseSeccompProgram(data []byte) []syscall.SockFilter {
	if len(data)%8 != 0 || len(data) == 0 {
		return nil
	}
	n := len(data) / 8
	filters := make([]syscall.SockFilter, n)
	for i := 0; i < n; i++ {
		off := i * 8
		code := uint16(data[off]) | uint16(data[off+1])<<8
		jt := data[off+2]
		jf := data[off+3]
		k := uint32(data[off+4]) | uint32(data[off+5])<<8 | uint32(data[off+6])<<16 | uint32(data[off+7])<<24
		filters[i] = syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	return filters
}

// decodeBase64Seccomp decodes a base64-encoded BPF program string to SockFilter
// slice. The encoded string uses standard base64 (RFC 4648). Returns nil on
// decode errors or if the decoded data is not a multiple of 8 bytes.
func decodeBase64Seccomp(encoded string) ([]syscall.SockFilter, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(data)%8 != 0 {
		return nil, fmt.Errorf("decoded length %d is not a multiple of 8", len(data))
	}
	return parseSeccompProgram(data), nil
}

// compileKafelPolicy compiles a minimal Kafel-style policy string to BPF bytecode.
// Supported syntax:
//
//	"ALLOW syscall1, syscall2, ...; DEFAULT KILL|ERRNO"
//	"KILL syscall1, syscall2; DEFAULT ALLOW"
//
// Valid actions: ALLOW, KILL, ERRNO(n)
// Masks for ALLOW/KILL are implicit (match syscall number exactly).
//
// This is a simplified subset of the full Kafel grammar sufficient for
// common policy expression needs. For complex policies, use raw BPF or
// base64-encoded programs via SeccompFilterSpec.Program.
func compileKafelPolicy(policy string) ([]syscall.SockFilter, error) {
	policy = strings.TrimSpace(policy)
	if policy == "" {
		return nil, fmt.Errorf("empty policy")
	}

	actions := map[string]uint32{
		"ALLOW": seccompRetAllow,
		"KILL":  seccompRetKill,
	}

	statements := strings.Split(policy, ";")
	var defaultAction uint32 = seccompRetKill
	var ruleSets []struct {
		syscalls []int
		action   uint32
	}

	for _, stmt := range statements {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}

		if strings.HasPrefix(strings.ToUpper(stmt), "DEFAULT ") {
			actionStr := strings.TrimSpace(stmt[8:])
			actionStr = strings.ToUpper(actionStr)
			if strings.HasPrefix(actionStr, "ERRNO") {
				errnoStr := strings.TrimPrefix(actionStr, "ERRNO")
				errnoStr = strings.Trim(errnoStr, "() ")
				errnoVal, err := strconv.Atoi(errnoStr)
				if err != nil {
					return nil, fmt.Errorf("invalid ERRNO value: %s", errnoStr)
				}
				defaultAction = uint32(seccompRetErrno) | uint32(errnoVal)
			} else if action, ok := actions[actionStr]; ok {
				defaultAction = action
			} else {
				return nil, fmt.Errorf("unknown default action: %s", actionStr)
			}
			continue
		}

		parts := strings.SplitN(stmt, " ", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid statement: %s", stmt)
		}
		actionStr := strings.ToUpper(strings.TrimSpace(parts[0]))
		syscallList := strings.TrimSpace(parts[1])

		var action uint32
		if strings.HasPrefix(actionStr, "ERRNO") {
			errnoStr := strings.TrimPrefix(actionStr, "ERRNO")
			errnoStr = strings.Trim(errnoStr, "() ")
			errnoVal, err := strconv.Atoi(errnoStr)
			if err != nil {
				return nil, fmt.Errorf("invalid ERRNO value: %s", errnoStr)
			}
			action = uint32(seccompRetErrno) | uint32(errnoVal)
		} else if a, ok := actions[actionStr]; ok {
			action = a
		} else {
			return nil, fmt.Errorf("unknown action: %s", actionStr)
		}

		var syscalls []int
		for _, name := range strings.Split(syscallList, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			nr := resolveSyscallName(name)
			if nr == -1 {
				return nil, fmt.Errorf("unknown syscall: %s", name)
			}
			syscalls = append(syscalls, nr)
		}
		if len(syscalls) > 0 {
			ruleSets = append(ruleSets, struct {
				syscalls []int
				action   uint32
			}{syscalls, action})
		}
	}

	var insts []syscall.SockFilter
	insts = append(insts, syscall.SockFilter{Code: bpfLoadWordAbsolute, K: 0})

	for _, rs := range ruleSets {
		for i, nr := range rs.syscalls {
			var jf uint8 = 1
			if i == len(rs.syscalls)-1 {
				jf = 2
			}
			insts = append(insts, syscall.SockFilter{Code: bpfJmpEq, Jt: 0, Jf: jf, K: uint32(nr)})
			if i == len(rs.syscalls)-1 {
				insts = append(insts, syscall.SockFilter{Code: bpfJmpReturn, K: rs.action})
			}
		}
	}
	insts = append(insts, syscall.SockFilter{Code: bpfJmpReturn, K: defaultAction})

	return insts, nil
}

func logAuditEntry(entryType, target string) {
	entry := map[string]string{"type": entryType, "target": target, "details": fmt.Sprintf("violation detected at %s", target)}
	data, _ := json.Marshal(entry)
	writeAuditLine(data)
}

// initAuditFd is the audit pipe an inner process (--init, --init-reduced,
// --init-dryrun) writes to; the outer engine relays it. It is -1 in the outer
// engine, which writes to the report channel (or stderr) itself.
var initAuditFd = -1

// adoptAuditFd takes over the audit pipe the outer engine passed in
// SAFER_EXEC_AUDIT_FD and marks it close-on-exec. The inner process execs the
// target in its own place, so without this the target would inherit a
// descriptor through which it could write audit entries of its choosing.
func adoptAuditFd() {
	v := os.Getenv("SAFER_EXEC_AUDIT_FD")
	os.Unsetenv("SAFER_EXEC_AUDIT_FD")
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	syscall.CloseOnExec(fd)
	initAuditFd = fd
}

// sealAuditFd closes the audit pipe in the PID 1 reaper, for the reason the
// report channel is sealed: the reaper outlives setup, and a workload that
// reaches its descriptors (/proc/1/fd/3) could write audit entries of its
// choosing into a pipe the outer engine relays as the engine's own.
func sealAuditFd() {
	if initAuditFd >= 0 {
		syscall.Close(initAuditFd)
		initAuditFd = -1
	}
}

// writeAuditLine writes one audit entry: into the audit pipe from an inner
// process, else over the report channel or to stderr.
func writeAuditLine(data []byte) {
	if initAuditFd >= 0 {
		line := append(append(make([]byte, 0, len(data)+1), data...), '\n')
		syscall.Write(initAuditFd, line)
		return
	}
	emitAuditLine(data, os.Stderr)
}

// attachReportToInner hands the report channel to the inner engine process
// (--init, --init-reduced, --init-dryrun), most of whose messages — the
// namespace, seccomp and Landlock setup warnings — would otherwise stay on
// the stderr the workload shares. adoptReportFd takes it over in the inner
// process and marks it close-on-exec, so the target execs without it, as
// with the audit pipe. Without an open channel there is nothing to pass.
func attachReportToInner(cmd *exec.Cmd) {
	if !reportActive() {
		return
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, reportOut)
	cmd.Env = append(cmd.Env, fmt.Sprintf("SAFER_EXEC_REPORT_FD=%d", 3+len(cmd.ExtraFiles)-1))
}

// logAuditHTTPEntry emits an "http-request" audit entry for a captured HTTP call.
func logAuditHTTPEntry(e config.HTTPAccessEntry) {
	entry := map[string]interface{}{
		"type":     "http-request",
		"method":   e.Method,
		"host":     e.Host,
		"path":     e.Path,
		"protocol": e.Protocol,
		"port":     e.Port,
		"source":   e.Source,
		"pid":      e.PID,
	}
	if e.Query != "" {
		entry["query"] = e.Query
	}
	if e.Body != "" {
		entry["body"] = e.Body
	}
	if e.Cipher != "" {
		entry["cipher"] = e.Cipher
	}
	if e.CipherIANAName != "" {
		entry["cipherIanaName"] = e.CipherIANAName
	}
	if e.CipherIANAID != 0 {
		entry["cipherIanaId"] = e.CipherIANAID
	}
	if e.TLSVersion != "" {
		entry["tlsVersion"] = e.TLSVersion
	}
	if e.CipherBits != 0 {
		entry["cipherBits"] = e.CipherBits
	}
	if e.CryptoLibrary != "" {
		entry["cryptoLibrary"] = e.CryptoLibrary
	}
	if e.CryptoLibraryVersion != "" {
		entry["cryptoLibraryVersion"] = e.CryptoLibraryVersion
	}
	data, _ := json.Marshal(entry)
	writeAuditLine(data)
}

// restoreFileLimit gives this process back the soft limit on open files it was
// started with, for the command to inherit. The Go runtime raises it, and
// restores it only in syscall.Exec and os/exec, which the exec of the command
// does not go through. An exec that cannot succeed does the restore.
func restoreFileLimit() {
	_ = syscall.Exec("", []string{""}, nil)
}

func execCommand(cfg config.ExecConfig) error {
	cmdPath, argv, env, prepCleanup, prepErr := prepareExecEnv(cfg)
	if prepErr != nil {
		return prepErr
	}
	defer prepCleanup()

	if cfg.WorkingDir != "" {
		_ = os.Chdir(cfg.WorkingDir)
	}

	// TraceLibraries diagnostic messages are printed by prepareExecEnv.
	// On musl we emit a fallback diagnostic here.
	if cfg.TraceLibraries && isMusl() {
		infof("trace-libraries: enabled (proc maps fallback under musl).")
	}

	// Signal the sandboxed process with SIGKILL when the parent dies.
	// This prevents orphaned sandbox processes in CI/CD cancellation scenarios.
	if cfg.DieWithParent {
		_, _, errno := syscall.Syscall6(uintptr(syscall.SYS_PRCTL), uintptr(syscall.PR_SET_PDEATHSIG), uintptr(syscall.SIGKILL), 0, 0, 0, 0)
		if errno != 0 {
			warnf("PR_SET_PDEATHSIG: %v", errno)
		}
	}
	// Disconnect from the controlling terminal to prevent terminal-based
	// signal injection (SIGHUP, SIGINT) and TTY ioctl attacks.
	if cfg.NewSession {
		_, _, errno := syscall.RawSyscall(syscall.SYS_SETSID, 0, 0, 0)
		if errno != 0 {
			warnf("setsid: %v", errno)
		}
	}

	writeStatus(statusFd, "R")
	// Try execveat to allow seccomp filtering to block standard execve
	err := execveat(-100, cmdPath, argv, env, 0)
	if err == syscall.ENOSYS || err == syscall.EPERM || err == syscall.EACCES {
		err = syscall.Exec(cmdPath, argv, env)
	}
	if err != nil {
		writeStatus(statusFd, "F")
		infof("execCommand failed: %v", err)
	}
	return err
}

func execveat(dirfd int, pathname string, argv []string, envp []string, flags int) error {
	pathnamePtr, err := syscall.BytePtrFromString(pathname)
	if err != nil {
		return err
	}

	argvPtrs, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}

	envpPtrs, err := syscall.SlicePtrFromStrings(envp)
	if err != nil {
		return err
	}

	if len(argvPtrs) == 0 {
		return fmt.Errorf("empty argv")
	}

	_, _, errno := syscall.Syscall6(sysEXECVEAT, uintptr(dirfd), uintptr(unsafe.Pointer(pathnamePtr)), uintptr(unsafe.Pointer(&argvPtrs[0])), uintptr(unsafe.Pointer(&envpPtrs[0])), uintptr(flags), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func writeConfigToTempFile(data []byte) (string, error) {
	f, err := os.CreateTemp("", "safer-exec-config-*.json")
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	f.Close()
	return f.Name(), nil
}

// Linux grants no path by default.
var systemReadPaths, systemWritePaths []string

// systemLinks are links that Linux distributions ship. Their directories belong
// to root.
var systemLinks = map[string]bool{
	"/bin": true, "/sbin": true,
	"/lib": true, "/lib32": true, "/lib64": true, "/libx32": true,
	"/etc/nsswitch.conf": true, "/etc/resolv.conf": true,
}

// workingDir returns the directory the command starts in, or "" for the root
// directory, which is never mounted.
func workingDir(cfg config.ExecConfig) string {
	dir := cfg.WorkingDir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if dir == "/" {
		return ""
	}
	return dir
}

// grantFollower returns the link follower for the grants of cfg. Links may also
// have been planted in the working directory, which full isolation mounts
// writable.
func grantFollower(cfg config.ExecConfig) *linkFollower {
	dir := workingDir(cfg)
	cfg.WorkingDir = "" // Landlock does not grant it
	if dir == "" {
		return newLinkFollower(cfg)
	}
	return newLinkFollower(cfg, resolvePath(dir))
}

// checkGrants returns cfg without the read and write paths that a link, which an
// earlier run may have planted, leads out of the grants, and warns about each.
// The map holds the real path of the others.
func checkGrants(cfg config.ExecConfig) (config.ExecConfig, map[string]string) {
	links := grantFollower(cfg)
	sources := make(map[string]string)
	check := func(kind string, paths, allowed []string) []string {
		var kept []string
		for _, p := range paths {
			if p == "" {
				continue
			}
			if real, ok := links.check(kind, p, allowed); ok {
				sources[p] = real
				kept = append(kept, p)
			}
		}
		return kept
	}
	cfg.ReadPaths = check("read path", cfg.ReadPaths, links.readable)
	cfg.WritePaths = check("write path", cfg.WritePaths, links.writable)
	return cfg, sources
}

// resolvedGrants is checkGrants for reduced isolation: it returns cfg with the
// real path of each remaining grant, which is what Landlock rules apply to.
func resolvedGrants(cfg config.ExecConfig) config.ExecConfig {
	cfg, sources := checkGrants(cfg)
	for _, paths := range [][]string{cfg.ReadPaths, cfg.WritePaths} {
		for i, p := range paths {
			paths[i] = sources[p]
		}
	}
	return cfg
}

func dedupPaths(paths []string) []string {
	sort.Strings(paths)
	var result []string
	for _, p := range paths {
		covered := false
		for _, parent := range result {
			if strings.HasPrefix(p, parent+"/") || p == parent {
				covered = true
				break
			}
		}
		if !covered {
			result = append(result, p)
		}
	}
	return result
}

func isMusl() bool {
	for _, dir := range []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"} {
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if strings.Contains(f.Name(), "libc.musl") || strings.Contains(f.Name(), "ld-musl") {
				return true
			}
		}
	}
	return false
}

// monitorMaps periodically scans /proc/<pid>/maps of a process and its
// descendants for newly loaded libraries under musl (which does not support
// LD_AUDIT). The function receives a channel to signal clean shutdown.
func monitorMaps(parentPid int, stopChan chan struct{}) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	seen := make(map[string]bool)
	scan := func() {
		var lines []string
		for pid := range httptrace.PidDescendants(uint32(parentPid)) {
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
			if err == nil {
				lines = append(lines, strings.Split(string(data), "\n")...)
			}
		}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			pathname := fields[len(fields)-1]
			if !strings.HasPrefix(pathname, "/") {
				continue
			}
			if strings.Contains(pathname, ".so") && !seen[pathname] {
				seen[pathname] = true
				entry := map[string]string{"type": "lib-load", "target": pathname}
				if jsonData, err := json.Marshal(entry); err == nil {
					emitAuditLine(jsonData, os.Stderr)
				}
			}
		}
	}

	// Scan immediately
	scan()

	for {
		select {
		case <-stopChan:
			// Final scan at exit
			scan()
			return
		case <-ticker.C:
			scan()
		}
	}
}

// acquireFileLocks acquires advisory locks on each path in lockFiles.
// Shared (read) locks are used by default; exclusive (write) locks are used
// when spec.Exclusive is true. The locks are held for the lifetime of the
// returned file handles. Close the files to release. This enables concurrent
// sandbox coordination when multiple processes need serialized access to
// shared directories.
func acquireFileLocks(lockFiles []config.LockFileSpec) ([]*os.File, error) {
	if len(lockFiles) == 0 {
		return nil, nil
	}
	var files []*os.File
	for _, spec := range lockFiles {
		f, err := os.OpenFile(spec.Path, os.O_RDONLY|os.O_CREATE, 0o644)
		if err != nil {
			for _, prev := range files {
				prev.Close()
			}
			return nil, fmt.Errorf("lock-file %s: %w", spec.Path, err)
		}
		lockOp := syscall.LOCK_SH
		if spec.Exclusive {
			lockOp = syscall.LOCK_EX
		}
		if err := syscall.Flock(int(f.Fd()), lockOp); err != nil {
			f.Close()
			for _, prev := range files {
				prev.Close()
			}
			return nil, fmt.Errorf("flock %s: %w", spec.Path, err)
		}
		files = append(files, f)
	}
	return files, nil
}

// releaseFileLocks closes all lock file handles, releasing the advisory locks.
func releaseFileLocks(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// writeJsonStatus writes a JSON object to the status fd if configured.
// Each write is a single JSON-lines entry terminated by newline.
func writeJsonStatus(fd int, msg map[string]interface{}) {
	if fd <= 0 {
		return
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	data = append(data, '\n')
	syscall.Write(fd, data)
}

// closeExtraFds closes all file descriptors above stderr (fd 2) that the
// process may have inherited. Leaked fds can expose internal state, hold
// locks, or enable sandbox escapes via /proc/self/fd. Must be called in the
// child process just before exec.
func closeExtraFds() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, entry := range entries {
		fd, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || fd <= 2 {
			continue
		}
		syscall.Close(fd)
	}
}

// parseKernelVersion extracts the kernel major version as a float from a version string.
func parseKernelVersion(version string) float64 {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return 0
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0
	}
	return float64(maj) + float64(min)/100.0
}

// runDiagnostics probes Linux kernel capabilities and returns a structured report.
func runDiagnostics() config.DiagnosticsResult {
	result := config.DiagnosticsResult{
		Platform:     "linux",
		Arch:         runtime.GOARCH,
		Capabilities: make(map[string]config.CapabilityInfo),
		Features:     make(map[string]bool),
	}

	// Kernel version
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		result.Kernel = strings.TrimSpace(string(data))
	}
	// OS release
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				result.Release = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				break
			}
		}
	}
	if result.Release == "" {
		if data, err := os.ReadFile("/etc/lsb-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "DISTRIB_DESCRIPTION=") {
					result.Release = strings.Trim(strings.TrimPrefix(line, "DISTRIB_DESCRIPTION="), "\"")
					break
				}
			}
		}
	}

	// Namespace support
	nsTypes := []struct {
		name string
		path string
	}{
		{"user_namespace", "/proc/self/ns/user"},
		{"mount_namespace", "/proc/self/ns/mnt"},
		{"pid_namespace", "/proc/self/ns/pid"},
		{"net_namespace", "/proc/self/ns/net"},
		{"uts_namespace", "/proc/self/ns/uts"},
		{"time_namespace", "/proc/self/ns/time"},
		{"ipc_namespace", "/proc/self/ns/ipc"},
	}
	for _, ns := range nsTypes {
		if _, err := os.Stat(ns.path); err == nil {
			result.Capabilities[ns.name] = config.CapabilityInfo{Available: true, Detail: "namespace file present"}
		} else {
			result.Capabilities[ns.name] = config.CapabilityInfo{Available: false, Detail: err.Error()}
		}
	}

	// cgroup v2
	if data, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		controllers := strings.Fields(string(data))
		hasMem, hasCPU, hasPIDs := false, false, false
		for _, c := range controllers {
			switch c {
			case "memory":
				hasMem = true
			case "cpu":
				hasCPU = true
			case "pids":
				hasPIDs = true
			}
		}
		result.Capabilities["cgroup_v2"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("controllers: %s", strings.Join(controllers, ", "))}
		result.Capabilities["cgroup_v2_memory"] = config.CapabilityInfo{Available: hasMem, Detail: "memory controller"}
		result.Capabilities["cgroup_v2_cpu"] = config.CapabilityInfo{Available: hasCPU, Detail: "cpu controller"}
		result.Capabilities["cgroup_v2_pids"] = config.CapabilityInfo{Available: hasPIDs, Detail: "pids controller"}
		// IO controller
		hasIO := false
		for _, c := range controllers {
			if c == "io" {
				hasIO = true
				break
			}
		}
		result.Capabilities["cgroup_v2_io"] = config.CapabilityInfo{Available: hasIO, Detail: "io controller"}
	} else {
		result.Capabilities["cgroup_v2"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// cgroup v1
	if _, err := os.Stat("/sys/fs/cgroup/memory"); err == nil {
		result.Capabilities["cgroup_v1"] = config.CapabilityInfo{Available: true, Detail: "cgroup v1 memory controller present"}
		if _, cpuErr := os.Stat("/sys/fs/cgroup/cpu"); cpuErr == nil {
			result.Capabilities["cgroup_v1_cpu"] = config.CapabilityInfo{Available: true, Detail: "cgroup v1 cpu controller present"}
		} else {
			result.Capabilities["cgroup_v1_cpu"] = config.CapabilityInfo{Available: false, Detail: cpuErr.Error()}
		}
		if _, pidsErr := os.Stat("/sys/fs/cgroup/pids"); pidsErr == nil {
			result.Capabilities["cgroup_v1_pids"] = config.CapabilityInfo{Available: true, Detail: "cgroup v1 pids controller present"}
		} else {
			result.Capabilities["cgroup_v1_pids"] = config.CapabilityInfo{Available: false, Detail: pidsErr.Error()}
		}
		if _, blkioErr := os.Stat("/sys/fs/cgroup/blkio"); blkioErr == nil {
			result.Capabilities["cgroup_v1_blkio"] = config.CapabilityInfo{Available: true, Detail: "cgroup v1 blkio controller present"}
		} else {
			result.Capabilities["cgroup_v1_blkio"] = config.CapabilityInfo{Available: false, Detail: blkioErr.Error()}
		}
	} else {
		result.Capabilities["cgroup_v1"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// Landlock
	abi := landlockABI()
	landlock := func(name string, needed int, detail string) {
		if abi < needed {
			detail = fmt.Sprintf("requires ABI v%d, current: v%d", needed, abi)
		}
		result.Capabilities[name] = config.CapabilityInfo{Available: abi >= needed, Detail: detail}
	}
	landlock("landlock", 1, fmt.Sprintf("ABI v%d", abi))
	landlock("landlock_filesystem", 3, "filesystem rules")
	landlock("landlock_network", 4, "TCP connect and bind rules")
	landlock("landlock_ioctl", 5, "IOCTL device control (ABI v5+)")
	landlock("landlock_scoped", 6, "IPC scoped rules (ABI v6+)")

	// Landlock layer count
	if remaining := landlockLayersRemaining(); remaining >= 0 {
		detail := fmt.Sprintf("%d layers remaining (of 16)", remaining)
		available := remaining > 0
		result.Capabilities["landlock_layers_remaining"] = config.CapabilityInfo{Available: available, Detail: detail}
	}

	// AppArmor profile detection
	if data, err := os.ReadFile("/sys/module/apparmor/parameters/enabled"); err == nil {
		enabled := strings.TrimSpace(string(data)) == "Y"
		result.Capabilities["apparmor"] = config.CapabilityInfo{Available: enabled, Detail: "AppArmor LSM enabled"}
		// Check if our profile is loaded
		if enabled {
			if profileData, profErr := os.ReadFile("/sys/kernel/security/apparmor/profiles"); profErr == nil {
				profileLoaded := strings.Contains(string(profileData), "safer-exec")
				result.Capabilities["apparmor_safer_exec"] = config.CapabilityInfo{Available: profileLoaded, Detail: "safer-exec AppArmor profile loaded"}
			}
		}
	} else {
		result.Capabilities["apparmor"] = config.CapabilityInfo{Available: false, Detail: "AppArmor not detected"}
	}

	// Seccomp
	if data, err := os.ReadFile("/proc/sys/kernel/seccomp/actions_avail"); err == nil {
		actions := strings.TrimSpace(string(data))
		result.Capabilities["seccomp"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("actions: %s", actions)}
		result.Capabilities["seccomp_bpf"] = config.CapabilityInfo{Available: true, Detail: "seccomp-BPF via /proc/sys/kernel/seccomp"}
	} else if _, err := os.Stat("/proc/sys/kernel/seccomp"); err == nil {
		result.Capabilities["seccomp"] = config.CapabilityInfo{Available: true, Detail: "seccomp directory present"}
		result.Capabilities["seccomp_bpf"] = config.CapabilityInfo{Available: true, Detail: "seccomp implies BPF support"}
	} else {
		result.Capabilities["seccomp"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
		result.Capabilities["seccomp_bpf"] = config.CapabilityInfo{Available: false, Detail: "seccomp not available"}
	}

	// pivot_root
	// stat /proc/1/root fails in containers (permission denied) even though
	// pivot_root works fine from within a mount namespace. Check mount namespace
	// availability as a reliable proxy: pivot_root has been available on all
	// Linux kernels since 2.3.99 and always works with a mount namespace.
	if result.Capabilities["mount_namespace"].Available {
		result.Capabilities["pivot_root"] = config.CapabilityInfo{Available: true, Detail: "pivot_root available via mount namespace"}
	} else {
		result.Capabilities["pivot_root"] = config.CapabilityInfo{Available: false, Detail: "mount namespace not available"}
	}

	// tmpfs
	if data, err := os.ReadFile("/proc/filesystems"); err == nil {
		if strings.Contains(string(data), "tmpfs") {
			result.Capabilities["tmpfs"] = config.CapabilityInfo{Available: true, Detail: "tmpfs filesystem available"}
		} else {
			result.Capabilities["tmpfs"] = config.CapabilityInfo{Available: false, Detail: "tmpfs not in /proc/filesystems"}
		}
	} else {
		result.Capabilities["tmpfs"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// eBPF
	if data, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled"); err == nil {
		val := strings.TrimSpace(string(data))
		detail := "unprivileged_bpf_disabled=" + val
		switch val {
		case "0":
			detail += " (unprivileged BPF enabled)"
		case "1":
			detail += " (CAP_BPF/CAP_SYS_ADMIN required)"
		case "2":
			detail += " (CAP_BPF/CAP_SYS_ADMIN required, locked)"
		}
		// Verify if we have actually load privilege or if root/sudo is needed
		if os.Getuid() != 0 {
			detail += " - WARNING: running as non-root user (UID != 0). eBPF tracing requires sudo or CAP_BPF+CAP_PERFMON+CAP_SYS_ADMIN+CAP_SYS_RESOURCE capabilities."
		}
		result.Capabilities["ebpf"] = config.CapabilityInfo{Available: true, Detail: detail}
	} else {
		result.Capabilities["ebpf"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// eBPF HTTP URL tracing needs kernel >= 5.8
	kernelVer := parseKernelVersion(result.Kernel)
	bpfForTrace := kernelVer >= 5.08
	result.Capabilities["bpf_trace_http_urls"] = config.CapabilityInfo{
		Available: bpfForTrace,
		Detail:    fmt.Sprintf("kernel %.2f %s 5.08", kernelVer, map[bool]string{true: ">=", false: "<"}[bpfForTrace]),
	}

	// unshare command
	if _, err := exec.LookPath("unshare"); err == nil {
		result.Capabilities["unshare_command"] = config.CapabilityInfo{Available: true, Detail: "unshare is in PATH"}
	} else {
		result.Capabilities["unshare_command"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// LD_AUDIT for library tracing
	result.Capabilities["ld_audit"] = config.CapabilityInfo{Available: true, Detail: "LD_AUDIT supported on glibc"}

	// FIPS mode detection on Linux
	if data, err := os.ReadFile("/proc/sys/crypto/fips_enabled"); err == nil {
		fipsVal := strings.TrimSpace(string(data))
		if fipsVal == "1" {
			result.Capabilities["fips_detection"] = config.CapabilityInfo{Available: true, Detail: "FIPS mode enabled"}
		} else {
			result.Capabilities["fips_detection"] = config.CapabilityInfo{Available: true, Detail: "FIPS mode disabled (fips_enabled=0)"}
		}
	} else {
		result.Capabilities["fips_detection"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// System-wide Go runtime binary check
	systemBin := "/usr/local/bin/safer-exec-rt"
	if _, err := os.Stat(systemBin); err == nil {
		result.Capabilities["system_runtime_binary"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("safer-exec-rt found at %s", systemBin)}
	} else {
		result.Capabilities["system_runtime_binary"] = config.CapabilityInfo{Available: false, Detail: fmt.Sprintf("safer-exec-rt NOT found at %s. Consider running: sudo cp <path>/safer-exec-rt %s", systemBin, systemBin)}
	}

	// Map capabilities to features
	hasUnshare := result.Capabilities["unshare_command"].Available
	hasUserNS := result.Capabilities["user_namespace"].Available
	hasMountNS := result.Capabilities["mount_namespace"].Available
	hasPidNS := result.Capabilities["pid_namespace"].Available
	hasNetNS := result.Capabilities["net_namespace"].Available
	hasCGv2 := result.Capabilities["cgroup_v2"].Available
	hasCGv1 := result.Capabilities["cgroup_v1"].Available
	hasLandlock := result.Capabilities["landlock"].Available
	hasSeccomp := result.Capabilities["seccomp"].Available
	hasTmpfs := result.Capabilities["tmpfs"].Available
	hasPivotRoot := result.Capabilities["pivot_root"].Available

	fullIsolation := hasUnshare && hasUserNS && hasMountNS && hasPidNS && hasNetNS && hasTmpfs && hasPivotRoot
	reducedIsolation := hasSeccomp && hasLandlock

	result.Features["network_isolation"] = fullIsolation
	result.Features["file_read_restriction"] = fullIsolation || reducedIsolation
	result.Features["file_write_restriction"] = fullIsolation || reducedIsolation
	result.Features["memory_limit"] = (hasCGv2 && result.Capabilities["cgroup_v2_memory"].Available) || hasCGv1
	result.Features["cpu_limit"] = (hasCGv2 && result.Capabilities["cgroup_v2_cpu"].Available) || (hasCGv1 && result.Capabilities["cgroup_v1_cpu"].Available)
	result.Features["process_limit"] = (hasCGv2 && result.Capabilities["cgroup_v2_pids"].Available) || (hasCGv1 && result.Capabilities["cgroup_v1_pids"].Available)
	result.Features["io_limit"] = (hasCGv2 && result.Capabilities["cgroup_v2_io"].Available) || (hasCGv1 && result.Capabilities["cgroup_v1_blkio"].Available)
	result.Features["exec_control"] = hasSeccomp
	result.Features["fork_control"] = hasSeccomp
	result.Features["audit_tracing"] = hasSeccomp
	result.Features["filesystem_diff"] = true
	result.Features["learning_mode"] = fullIsolation || reducedIsolation
	result.Features["strict_mode"] = true
	result.Features["crypto_control"] = fullIsolation || reducedIsolation
	result.Features["fips_detection"] = result.Capabilities["fips_detection"].Available
	result.Features["gpu_control"] = fullIsolation || reducedIsolation
	result.Features["tpm_control"] = fullIsolation || reducedIsolation
	result.Features["antivm_spoofing"] = fullIsolation || reducedIsolation
	result.Features["trace_libraries"] = true
	result.Features["trace_http_urls"] = bpfForTrace
	result.Features["allow_url_rules"] = bpfForTrace
	result.Features["trace_crypto"] = bpfForTrace
	// The egress proxy reads each tunnel's TLS handshake (traceCrypto).
	result.Features["proxy_tls_observation"] = true
	result.Features["time_isolation"] = result.Capabilities["time_namespace"].Available
	result.Features["ipc_isolation"] = result.Capabilities["ipc_namespace"].Available
	result.Features["landlock_filesystem"] = result.Capabilities["landlock_filesystem"].Available
	result.Features["apparmor_safer_exec"] = result.Capabilities["apparmor_safer_exec"].Available
	result.Features["proc_hidepid"] = true // fresh proc mount always attempted after pivot_root
	result.Features["lsm_bpf"] = bpfForTrace
	result.Features["crypto_ops_auditing"] = true
	result.Features["dev_setup"] = fullIsolation || reducedIsolation
	result.Features["die_with_parent"] = true
	result.Features["new_session"] = true
	result.Features["tmp_overlay"] = fullIsolation
	result.Features["file_locks"] = true
	result.Features["json_status"] = true
	result.Features["bind_use_fd"] = fullIsolation
	result.Features["seccomp_stacking"] = hasSeccomp
	result.Features["pid_reaper"] = fullIsolation
	result.Features["mount_propagation_control"] = fullIsolation
	result.Features["submount_readonly_enforcement"] = fullIsolation
	result.Features["proc_hardening"] = fullIsolation
	result.Features["extra_fd_cleanup"] = true
	result.Features["landlock_ioctl_control"] = result.Capabilities["landlock_ioctl"].Available
	result.Features["landlock_scoped_rules"] = result.Capabilities["landlock_scoped"].Available
	result.Features["protect_system"] = true
	result.Features["protect_home"] = fullIsolation
	result.Features["private_tmp"] = fullIsolation
	result.Features["cross_ns_fd_binding"] = fullIsolation
	result.Features["exclusive_file_locks"] = true
	result.Features["map_to_target_uid"] = hasUserNS
	result.Features["kafel_seccomp_policy"] = hasSeccomp
	result.Features["cgroup_v1_fallback"] = result.Capabilities["cgroup_v1"].Available

	return result
}
