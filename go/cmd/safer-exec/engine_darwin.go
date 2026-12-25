//go:build darwin

// Package main_darwin implements the macOS sandbox engine using Seatbelt profiles,
// RLIMIT resource quotas, Shadow Directory filesystem diffing,
// and Seatbelt trace-based learning mode.
//
// Seatbelt is the macOS sandboxing mechanism used by system processes.
// We generate a profile file, pass it to sandbox-exec, and stream output.
//
// Resource quotas are enforced via unix.Setrlimit, see setResourceLimits.
//
// Shadow Directory pattern for filesystem diffing
// Seatbelt (trace ...) rules for behavioral auto-profiling
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cdxgen/safer-exec/go/internal/config"
	"github.com/cdxgen/safer-exec/go/internal/fsdiff"
	"github.com/cdxgen/safer-exec/go/internal/learnermac"
)

// run generates a Seatbelt profile from the config, applies RLIMIT quotas,
// and executes the command under sandbox-exec with the generated profile.
func run(cfg config.ExecConfig) error {
	// Handle dump profile mode: output profile and exit
	if cfg.DumpProfile {
		profile := buildSeatbeltProfile(cfg, 0)
		writeStructured(cfg, "PROFILE:", []byte(profile))
		return nil
	}

	signals := watchSignals()
	defer signals.stop()

	reg := registerRun(cfg)
	defer reg.close()
	if cfg.EnableAudit {
		emitDetections(reg.check())
	}

	// Handle validate profile mode: syntax-check the Seatbelt profile
	if cfg.ValidateProfile {
		return runValidateProfile(cfg)
	}

	if err := checkUnsupported(cfg); err != nil {
		return err
	}

	// Apply resource limits via RLIMIT before spawning
	if err := setResourceLimits(cfg); err != nil {
		return fmt.Errorf("setting resource limits: %w", err)
	}

	// Handle FIPS controls on macOS
	if cfg.DetectFIPS || cfg.StrictFIPS {
		fipsVal := "0"
		// Query FIPSMode setting from macOS security defaults plist
		// When FIPS mode is activated via MDM profiles, FIPSMode defaults to 1.
		out, err := exec.Command("defaults", "read", "/Library/Preferences/com.apple.security", "FIPSMode").Output()
		if err == nil {
			fipsVal = strings.TrimSpace(string(out))
		} else {
			// Fallback: check user preferences plist
			out, err = exec.Command("defaults", "read", "com.apple.security", "FIPSMode").Output()
			if err == nil {
				fipsVal = strings.TrimSpace(string(out))
			}
		}

		if cfg.StrictFIPS && fipsVal != "1" {
			contract2.note("strictFIPS: the host does not run in FIPS mode")
			emitFIPSViolation("macOS host is not running in FIPS-compliant mode")
			if cfg.Strict {
				return fmt.Errorf("FIPS strict enforcement failed: macOS has FIPSMode disabled")
			}
		} else {
			infof("audit: fips-check: macOS FIPS mode status: %s", fipsVal)
		}
	}

	// Handle learning mode separately
	if cfg.EnableLearn {
		contract2.miss("sandbox", "a learning run allows what it records")
		if err := publishBeforeStart(cfg); err != nil {
			return err
		}
		return runLearn(cfg, signals)
	}

	// Handle dry-run mode
	if cfg.EnableDryRun {
		if err := publishBeforeStart(cfg); err != nil {
			return err
		}
		return runDryRun(cfg, signals)
	}

	if err := checkEnforceable(cfg); err != nil {
		return err
	}

	// Egress proxy: enforce the hostname allowlist at CONNECT time and confine
	// all outbound traffic to the loopback proxy port. This is the only way to
	// get hostname-level egress control on macOS (Seatbelt is port-only).
	// Must run before BuildEnv so the injected HTTP(S)_PROXY variables reach
	// the sandboxed process.
	var proxy *egressProxy
	proxyPort := 0
	if cfg.ProxyEgress && cfg.DisableNetwork {
		// The proxy would reach the hosts on the command's behalf.
		warnf("proxy egress has no effect with the network disabled; the proxy is not started")
	} else if cfg.ProxyEgress {
		if p, err := startEgressProxy(cfg); err != nil {
			if cfg.Strict {
				return fmt.Errorf("egress proxy unavailable: %w", err)
			}
			contract2.miss("egress-proxy", "the egress proxy could not be started")
			warnf("egress proxy unavailable (%v); falling back to port-only egress confinement", err)
		} else {
			proxy = p
			defer p.Close()
			proxyPort = p.port
			p.injectEnv(&cfg)
			// The sandboxed process must be able to reach 127.0.0.1:proxyPort.
			cfg.AllowLoopback = true
			infof("egress proxy listening on 127.0.0.1:%d; outbound traffic is confined to it and hostnames are enforced at CONNECT time", proxyPort)
		}
	}

	// The profile may grant one directory more than the config: the private
	// TMPDIR, which is no part of the diff or of a learned policy.
	granted := cfg
	if cfg.NoDefaultTmp {
		dir, err := privateTmpDir(&cfg)
		if err != nil {
			return fmt.Errorf("noDefaultTmp: %w", err)
		}
		if dir != "" {
			defer os.RemoveAll(dir)
			granted = cfg
			granted.WritePaths = append(slices.Clone(cfg.WritePaths), dir)
		}
	}

	// Set environment securely using filtered environment (includes any proxy
	// variables injected above)
	env := config.BuildEnv(cfg.Env)

	// Library tracing on macOS: modern macOS (Big Sur+) hardened runtime prevents
	// DYLD_INSERT_LIBRARIES injection into any binary protected by SIP or the
	// CS_RESTRICT code-signing flag. This covers virtually all system tools
	// (/bin/sh, /usr/bin/python3, node, etc.).
	//
	// We use the Seatbelt audit mechanism instead: enabling TraceLibraries
	// activates audit mode so that file-read events for .dylib and .framework
	// paths are captured in the audit log. Callers can filter by file extension
	// to identify which libraries were loaded.
	if cfg.TraceLibraries {
		cfg.EnableAudit = true
		infof("trace-libraries: enabled on macOS. Library loads appear as file-read audit events (.dylib/.framework paths).")
	}

	if cfg.TraceHTTPURLs || len(cfg.AllowURLRules) > 0 {
		warnf("http-trace: eBPF HTTP tracing and fine-grained URL rules are only supported on Linux. These settings will be ignored on macOS.")
	}
	if (cfg.TraceCrypto || cfg.CBOMOutputPath != "") && !cfg.ProxyEgress && !cfg.DisableNetwork {
		warnf("trace-crypto: macOS records TLS parameters only for connections through the egress proxy; enable proxyEgress")
	}
	if cfg.FetchTLS13Chains && !cfg.ProxyEgress {
		warnf("fetch-tls13-chains: chains are fetched for targets the egress proxy observed; enable proxyEgress")
	}

	// Build the Seatbelt profile (after potentially adding the dylib path to ReadPaths)
	profile := buildSeatbeltProfile(granted, proxyPort)

	denialTag := ""
	if cfg.ReportDenials {
		denialTag = newDenialTag()
		profile = tagDenials(profile, denialTag)
	}

	// Write profile to a temporary file
	tmpFile, err := os.CreateTemp("", "safer-exec-profile-*.sb")
	if err != nil {
		return fmt.Errorf("creating temp profile: %w", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(profile); err != nil {
		tmpFile.Close()
		return fmt.Errorf("writing profile: %w", err)
	}
	tmpFile.Close()

	// Handle diff mode: snapshot before execution
	var beforeSnap fsdiff.Snapshot
	var snapper *fsdiff.Snapshotter
	if cfg.EnableDiff && len(cfg.WritePaths) > 0 {
		snapper, err = fsdiff.NewSnapshotter(cfg.WritePaths...)
		if err == nil {
			beforeSnap, err = snapper.Snapshot()
		}
		if err != nil {
			warnf("pre-snapshot: %v", err)
		}
	}

	// Resolve the command
	cmdPath, err := exec.LookPath(cfg.Cmd)
	if err != nil {
		cmdPath = cfg.Cmd
	}

	// Show warning if resolved path is a symlink (Bug #1)
	if realCmdPath, err := filepath.EvalSymlinks(cmdPath); err == nil && realCmdPath != cmdPath {
		warnf("%q is a symlink resolving to %q. macOS Seatbelt enforces rules against the real path. Please pass the real path directly or use 'readlink -f' to resolve it.", cmdPath, realCmdPath)
	}

	// Build the full command: sandbox-exec -f <profile> <cmd> <args...>
	fullArgs := append([]string{"-f", tmpFile.Name(), cmdPath}, cfg.Args...)
	cmd := exec.Command("sandbox-exec", fullArgs...)
	cmd.Env = env

	// Set working directory
	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}

	// Connect the standard streams to the parent's
	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	noteNetworkGaps(cfg, proxy != nil, true)
	if err := publishBeforeStart(cfg); err != nil {
		return err
	}

	auditStartedAt := time.Now()
	end, err := signals.supervise(cmd, cfg)
	if err != nil {
		return err
	}
	noteCommandEnd(end, true)
	if end.pid == 0 {
		return end.err()
	}

	// The sandboxed target keeps the sandbox-exec PID (the profile is applied
	// and the command exec'd in place), used here for audit attribution.
	if proxy != nil {
		proxy.flushViolations()
		if cfg.TraceCrypto || cfg.CBOMOutputPath != "" {
			proxy.fetchMissingChains(cfg)
			emitCryptoResult(cfg, withProxyCiphers(nil, "darwin", proxy))
		}
		proxy.Close()
	}
	reportDarwinAudit(cfg, auditStartedAt, end.pid)
	if cfg.ReportDenials {
		collectSeatbeltDenials(auditStartedAt, denialTag)
	}
	if cfg.EnableAudit {
		emitDetections(reg.check())
	}

	// As on Linux, the diff is written for a command that succeeded and for one
	// that a signal or the timeout stopped.
	runErr := end.err()
	if beforeSnap != nil && !end.running && (runErr == nil || end.timedOut || killedBySignal(runErr)) {
		afterSnap, err := snapper.Snapshot()
		if err != nil {
			warnf("post-snapshot: %v", err)
		} else {
			diff := fsdiff.Diff(beforeSnap, afterSnap)
			data, _ := json.Marshal(diff)
			writeStructured(cfg, "FSDIFF:", data)
		}
	}

	return runErr
}

// checkUnsupported reports the settings of cfg that the macOS engine cannot
// apply. A strict run is refused when one of them would have restricted the
// command.
func checkUnsupported(cfg config.ExecConfig) error {
	set := func(mode string) bool { return mode != "" && mode != "off" }
	var restrictions, others []string
	note := func(list *[]string, name string, present bool) {
		if present {
			*list = append(*list, name)
		}
	}
	note(&restrictions, "maxReadIOPS", cfg.MaxReadIOPS > 0)
	note(&restrictions, "maxWriteIOPS", cfg.MaxWriteIOPS > 0)
	note(&restrictions, "maxReadBps", cfg.MaxReadBps > 0)
	note(&restrictions, "maxWriteBps", cfg.MaxWriteBps > 0)
	note(&restrictions, "blockJIT", cfg.BlockJIT)
	note(&restrictions, "seccompFilters", len(cfg.SeccompFilters) > 0)
	note(&restrictions, "protectSystem", set(cfg.ProtectSystem))
	note(&restrictions, "protectHome", set(cfg.ProtectHome))
	note(&restrictions, "privateTmp", cfg.PrivateTmp)
	note(&restrictions, "procHardening", cfg.ProcHardening)
	note(&restrictions, "submountEnforce", cfg.SubmountEnforce)
	note(&restrictions, "tmpOverlayPaths", len(cfg.TmpOverlayPaths) > 0)
	note(&restrictions, "lockFiles", len(cfg.LockFiles) > 0)
	note(&restrictions, "bindFds", len(cfg.BindFds) > 0)
	note(&others, "useReaper", cfg.UseReaper)
	note(&others, "spoofAntiVM", cfg.SpoofAntiVM)
	note(&others, "mapToTargetUid", cfg.MapToTargetUid)
	note(&others, "allowUserns", cfg.AllowUserns)
	note(&others, "allowChrootFallback", cfg.AllowChrootFallback)
	note(&others, "jsonStatusFd", cfg.JsonStatusFd > 0)

	for _, name := range restrictions {
		contract2.miss(protectionNames[name], "macOS cannot apply "+name)
	}

	// allowURLRules has a warning of its own.
	if cfg.Strict {
		refused := restrictions
		note(&refused, "allowURLRules", len(cfg.AllowURLRules) > 0 && !contract2.accepts("url-rules"))
		if len(refused) > 0 {
			return fmt.Errorf("strict mode: macOS cannot apply %s", strings.Join(refused, ", "))
		}
	}
	if ignored := append(restrictions, others...); len(ignored) > 0 {
		warnf("not supported on macOS and ignored: %s", strings.Join(ignored, ", "))
	}
	return nil
}

// protectionNames are the names in the isolation record of the settings that
// restrict a command and that macOS cannot apply.
var protectionNames = map[string]string{
	"maxReadIOPS": "resource-limits", "maxWriteIOPS": "resource-limits",
	"maxReadBps": "resource-limits", "maxWriteBps": "resource-limits",
	"blockJIT": "block-jit", "seccompFilters": "seccomp-filters",
	"protectSystem": "protect-system", "protectHome": "protect-home",
	"privateTmp": "private-tmp", "procHardening": "proc-hardening",
	"submountEnforce": "submount-readonly", "tmpOverlayPaths": "tmp-overlay",
	"lockFiles": "lock-files", "bindFds": "bind-fds",
}

// publishBeforeStart writes the isolation record. Under contract 2 the command
// has to be there first: sandbox-exec would end with a status of its own for
// one that is missing.
func publishBeforeStart(cfg config.ExecConfig) error {
	if !contract2.enabled() {
		return nil
	}
	if _, err := exec.LookPath(cfg.Cmd); err != nil {
		return fmt.Errorf("finding the command: %w", err)
	}
	for _, entry := range cfg.AllowListen {
		if _, exact := seatbeltListenAddress(entry); !exact {
			contract2.miss("listen-address", fmt.Sprintf("macOS cannot limit listening to the address in %q", entry))
		}
	}
	if !hasWildcard(cfg.BlockExec) && len(blockedShared) > 0 {
		contract2.miss("block-exec", "blockExec cannot stop programs that share their file with other commands")
	}
	return publishIsolation(cfg)
}

// checkEnforceable refuses a strict run whose profile would be weaker than cfg
// asks for.
func checkEnforceable(cfg config.ExecConfig) error {
	if !cfg.Strict {
		return nil
	}
	for _, entry := range cfg.AllowListen {
		if _, exact := seatbeltListenAddress(entry); !exact && !contract2.accepts("listen-address") {
			return fmt.Errorf("strict mode: macOS cannot limit listening to the address in %q, only to localhost", entry)
		}
	}
	if !hasWildcard(cfg.BlockExec) {
		if _, shared := blockExecPrograms(cfg); len(shared) > 0 {
			return fmt.Errorf("strict mode: blockExec cannot be enforced, these share their file with other commands: %s", strings.Join(shared, ", "))
		}
	}
	return nil
}

// reportDarwinAudit emits Seatbelt violations recorded during the run as JSON
// audit lines on stderr (the protocol the Node runner parses with
// parseAuditLog: one {"type","target","details"} object per line, matching
// the Linux engine's logAuditEntry shape). macOS reports sandbox denials to
// the unified log rather than a pipe, so they are read back with
// /usr/bin/log show after the sandboxed process has exited. Best effort: on
// failure a warning is printed and the run result stands.
func reportDarwinAudit(cfg config.ExecConfig, startedAt time.Time, rootPID int) {
	if !cfg.EnableAudit {
		return
	}
	events := collectSandboxViolations(startedAt, rootPID)
	const maxAuditEntries = 1000
	if len(events) > maxAuditEntries {
		events = events[:maxAuditEntries]
	}
	for _, ev := range events {
		target := ev.Path
		if target == "" {
			target = ev.Target
		}
		if ev.Port != 0 {
			target = fmt.Sprintf("%s:%d", ev.Target, ev.Port)
		}
		if target == "" {
			continue
		}
		entry := map[string]string{
			"type":    ev.Type,
			"target":  target,
			"details": fmt.Sprintf("violation detected at %s", target),
		}
		if data, err := json.Marshal(entry); err == nil {
			emitAuditLine(data, os.Stderr)
		}
	}
}

// runValidateProfile has sandbox-exec compile the generated Seatbelt profile and
// reports any errors. It applies the profile to /usr/bin/true, not to the
// command of cfg.
func runValidateProfile(cfg config.ExecConfig) error {
	profile := buildSeatbeltProfile(cfg, 0)

	sandboxPath, err := exec.LookPath("sandbox-exec")
	if err != nil {
		result := config.ProfileValidationResult{
			Valid:   false,
			Profile: profile,
			Warning: fmt.Sprintf("sandbox-exec not found: %v", err),
		}
		data, _ := json.Marshal(result)
		writeStructured(cfg, "PROFILE:", data)
		return fmt.Errorf("sandbox-exec not found: %w", err)
	}

	// Write profile to temp file
	tmpFile, err := os.CreateTemp("", "safer-exec-validate-*.sb")
	if err != nil {
		return fmt.Errorf("creating temp profile: %w", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(profile); err != nil {
		tmpFile.Close()
		return fmt.Errorf("writing profile: %w", err)
	}
	tmpFile.Close()

	cmd := exec.Command(sandboxPath, "-f", tmpFile.Name(), "/usr/bin/true")
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	stderrStr := stderrBuf.String()

	result := config.ProfileValidationResult{
		Profile: profile,
	}

	// sandbox-exec exits with 65 (EX_DATAERR) for a profile it cannot compile.
	// Other failures come after that, such as a profile that does not allow
	// /usr/bin/true to start.
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() != 65 {
		runErr = nil
	}

	if runErr != nil {
		result.Valid = false
		if stderrStr != "" {
			result.Errors = strings.Split(strings.TrimSpace(stderrStr), "\n")
		} else {
			result.Errors = []string{runErr.Error()}
		}
	} else {
		result.Valid = true
	}

	data, _ := json.Marshal(result)
	writeStructured(cfg, "PROFILE:", data)

	if !result.Valid {
		return fmt.Errorf("seatbelt profile validation failed: %s", stderrStr)
	}
	return nil
}

// privateTmpDir points the command's TMPDIR into a granted directory. A
// TMPDIR that the caller set inside a write path stays, and the result is
// empty. Otherwise it is a new directory of the run's own, which the caller of
// this function grants and removes.
func privateTmpDir(cfg *config.ExecConfig) (string, error) {
	if own := cfg.Env["TMPDIR"]; own != "" {
		writable := make([]string, 0, len(cfg.WritePaths))
		for _, p := range cfg.WritePaths {
			writable = append(writable, resolvePath(p))
		}
		if withinAny(resolvePath(own), writable) {
			return "", nil
		}
	}
	dir, err := os.MkdirTemp("", "safer-exec-tmp-*")
	if err != nil {
		return "", err
	}
	dir = resolvePath(dir)
	env := maps.Clone(cfg.Env)
	if env == nil {
		env = map[string]string{}
	}
	env["TMPDIR"] = dir
	cfg.Env = env
	return dir, nil
}

// runLearn runs the command in learning mode with Seatbelt trace rules.
func runLearn(cfg config.ExecConfig, signals signalWatch) error {
	proxy, err := startLearningProxy(cfg)
	if err != nil {
		return err
	}
	env := maps.Clone(cfg.Env)
	if proxy != nil {
		defer proxy.Close()
		withProxy := config.ExecConfig{Env: env}
		proxy.injectEnv(&withProxy)
		env = withProxy.Env
	}

	// Create a trace log file
	traceFile, err := os.CreateTemp("", "safer-exec-trace-*.log")
	if err != nil {
		return fmt.Errorf("creating trace file: %w", err)
	}
	tracePath := traceFile.Name()
	traceFile.Close()
	defer os.Remove(tracePath)

	// Build Seatbelt profile with trace rules
	profile := buildLearnProfile(cfg, tracePath)

	// Write profile to a temporary file
	profFile, err := os.CreateTemp("", "safer-exec-learn-profile-*.sb")
	if err != nil {
		return fmt.Errorf("creating profile: %w", err)
	}
	defer os.Remove(profFile.Name())

	if _, err := profFile.WriteString(profile); err != nil {
		profFile.Close()
		return fmt.Errorf("writing profile: %w", err)
	}
	profFile.Close()

	// Resolve the command
	cmdPath, err := exec.LookPath(cfg.Cmd)
	if err != nil {
		cmdPath = cfg.Cmd
	}

	// Show warning if resolved path is a symlink (Bug #1)
	if realCmdPath, err := filepath.EvalSymlinks(cmdPath); err == nil && realCmdPath != cmdPath {
		warnf("%q is a symlink resolving to %q. macOS Seatbelt enforces rules against the real path. Please pass the real path directly or use 'readlink -f' to resolve it.", cmdPath, realCmdPath)
	}

	// Run under sandbox-exec with trace profile
	fullArgs := append([]string{"-f", profFile.Name(), cmdPath}, cfg.Args...)
	cmd := exec.Command("sandbox-exec", fullArgs...)

	// Set environment securely using filtered environment
	cmd.Env = config.BuildEnv(env)

	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}

	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// The exit code of a learning run does not depend on the command's.
	end, err := signals.supervise(cmd, cfg)
	if err != nil {
		return err
	}
	noteCommandEnd(end, false)
	if end.signal != 0 {
		return end.err()
	}

	// Parse the trace log
	parser := learnermac.NewTraceParser()
	if err := parser.ParseTraceFile(tracePath); err != nil {
		warnf("parsing trace: %v", err)
	}

	policy := parser.BuildPolicy(cfg.Cmd, cfg.Args)

	// Preserve the hardening/isolation flags this run was configured with so
	// the learned policy can be re-applied without silently dropping them.
	policy = config.OverlayExecConfigToPolicy(cfg, policy)
	if proxy != nil {
		proxy.flushViolations()
		config.AddProxyTargets(policy, proxy.connectedTargets(), true)
		if cfg.TraceCrypto || cfg.CBOMOutputPath != "" {
			emitCryptoResult(cfg, withProxyCiphers(nil, "darwin", proxy))
		}
	}

	// If --policy-file was also given, merge with existing file and write back
	if cfg.PolicyFilePath != "" {
		base, err := config.ReadPolicyFile(cfg.PolicyFilePath)
		if err == nil {
			policy = config.MergePolicies(base, policy)
		}
		if err := config.WritePolicyFile(cfg.PolicyFilePath, policy); err != nil {
			warnf("write merged policy file: %v", err)
		}
	}

	// Output the learned policy
	data, err := json.Marshal(policy)
	if err != nil {
		return fmt.Errorf("marshaling learned policy: %w", err)
	}
	writeStructured(cfg, "LEARNED:", data)

	if end.timedOut {
		return end.err()
	}
	return nil
}

// runDryRun executes the command in dry-run mode: most operations are denied
// via Seatbelt while system bootstrap paths stay readable so the binary can
// start and walk its control flow. Denied operations are reported by the
// kernel to the unified log (sandboxd / "Sandbox: proc(pid) deny ..." lines),
// which we collect via /usr/bin/log show after the run and turn into the
// DRYRUN report. The sandboxed process tree keeps the sandbox-exec PID and
// its descendants use higher PIDs, so attribution is "event pid >= root pid".
func runDryRun(cfg config.ExecConfig, signals signalWatch) error {
	// Resolve the command path and its real path (for symlinks)
	cmdPath, err := exec.LookPath(cfg.Cmd)
	if err != nil {
		cmdPath = cfg.Cmd
	}
	if realCmdPath, err := filepath.EvalSymlinks(cmdPath); err == nil && realCmdPath != cmdPath {
		warnf("%q is a symlink resolving to %q. macOS Seatbelt enforces rules against the real path.", cmdPath, realCmdPath)
	}

	// Build Seatbelt profile: deny-default with system allowances
	profile := buildDryRunProfile(cfg, cmdPath)

	profFile, err := os.CreateTemp("", "safer-exec-dryrun-profile-*.sb")
	if err != nil {
		return fmt.Errorf("creating profile: %w", err)
	}
	defer os.Remove(profFile.Name())

	if _, err := profFile.WriteString(profile); err != nil {
		profFile.Close()
		return fmt.Errorf("writing profile: %w", err)
	}
	profFile.Close()

	startedAt := time.Now()

	// Run under sandbox-exec with the dry-run profile
	fullArgs := append([]string{"-f", profFile.Name(), cmdPath}, cfg.Args...)
	cmd := exec.Command("sandbox-exec", fullArgs...)
	cmd.Env = config.BuildEnv(cfg.Env)
	if cfg.WorkingDir != "" {
		cmd.Dir = cfg.WorkingDir
	}
	giveStdin(cmd, cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// The command's exit code is ignored.
	end, err := signals.supervise(cmd, cfg)
	if err != nil {
		return fmt.Errorf("starting dry-run: %w", err)
	}
	noteCommandEnd(end, false)
	if end.signal != 0 {
		return end.err()
	}

	// sandbox-exec applies the profile and execs the target in-place, so the
	// target keeps this PID; every descendant gets a higher PID.
	events := collectSandboxViolations(startedAt, end.pid)
	result := buildDryRunResult(events, cfg.Cmd, cfg.Args)

	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshaling dry-run result: %w", err)
	}
	writeStructured(cfg, "DRYRUN:", data)

	if end.timedOut {
		return end.err()
	}
	return nil
}

// buildDryRunProfile generates a deny-default Seatbelt profile that:
// - Allows only system-level reads so the binary and dyld can load
// - Denies all writes, network, and process forking
// - Traces all operations to the system log
func buildDryRunProfile(cfg config.ExecConfig, cmdPath string) string {
	var sb strings.Builder

	sb.WriteString("(version 1)\n")
	sb.WriteString("(deny default)\n")
	sb.WriteString("(import \"system.sb\")\n")

	// Allow the target binary and its parent dir (needed for exec)
	sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", filepath.Dir(cmdPath)))
	sb.WriteString(fmt.Sprintf("(allow file-read* (literal %q))\n", cmdPath))

	// Allow essential system paths for process bootstrap only.
	// No /etc, /usr/bin, /bin, /sbin, /usr/share — those are not needed
	// for the binary to start and would leak system file contents.
	sb.WriteString("(allow file-read* (subpath \"/usr/lib\"))\n")
	sb.WriteString("(allow file-read* (subpath \"/System\"))\n")
	sb.WriteString("(allow file-read* (subpath \"/dev\"))\n")

	// Root-directory reads and metadata lookups happen during bootstrap path
	// resolution for every process. Without these allows the target aborts on
	// its first denied lookup (deny kills via SIGABRT before the program even
	// starts), which would reduce the whole report to bootstrap noise.
	sb.WriteString("(allow file-read-data (literal \"/\"))\n")
	sb.WriteString("(allow file-read-metadata)\n")

	// Allow dyld shared cache (needed for process bootstrap)
	sb.WriteString("(allow file-read* (subpath \"/private/var/db/dyld\"))\n")

	// Allow reading of the working directory if set
	// (dry-run blocks project reads by default; add working dir only if needed)
	_ = cfg.WorkingDir

	// Process operations needed for execution
	sb.WriteString("(allow process-exec)\n")
	sb.WriteString("(allow process-fork)\n")

	// System-level operations needed for process lifecycle
	sb.WriteString("(allow sysctl-read)\n")
	sb.WriteString(processRules)
	sb.WriteString("(allow mach-lookup)\n")
	sb.WriteString("(allow mach-register)\n")
	sb.WriteString("(allow ipc-posix-sem)\n")
	sb.WriteString("(allow ipc-posix-shm)\n")

	// Trace all operations for audit
	sb.WriteString("(trace file-read*)\n")
	sb.WriteString("(trace file-write*)\n")
	sb.WriteString("(trace file-read-metadata)\n")
	sb.WriteString("(trace network-outbound)\n")
	sb.WriteString("(trace network-inbound)\n")
	sb.WriteString("(trace network-bind)\n")
	sb.WriteString("(trace process-exec)\n")
	sb.WriteString("(trace process-fork)\n")
	sb.WriteString("(trace signal)\n")

	return sb.String()
}

// sandboxEventLine matches unified-log sandbox reports of the form
//
//	kernel[0:t] (Sandbox) Sandbox: cat(40289) deny(1) file-read-data /path
//
// capturing process name, pid, decision, operation, and the remainder
// (operation argument). Duplicate-report aggregation lines
// ("N duplicate reports for Sandbox: ...") do not match because they put the
// report count before "Sandbox:".
var sandboxEventLine = regexp.MustCompile(`Sandbox: ([^\s(]+)\((\d+)\) (allow|deny)(?:\(\d+\))? (\S+)(?: (.*))?$`)

// collectSandboxViolations reads Seatbelt deny reports for processes at or
// after rootPID from the unified log. Seatbelt violations are emitted by the
// kernel (sender "Sandbox") and aggregated by sandboxd; both forms are
// covered by matching on the "Sandbox: ..." message text. The log subsystem
// flushes asynchronously, so the query is retried once after a short delay
// when the first attempt returns nothing.
func collectSandboxViolations(since time.Time, rootPID int) []config.DryRunEvent {
	var events []config.DryRunEvent
	for attempt := 0; attempt < 2; attempt++ {
		events = querySandboxLog(since, rootPID)
		if len(events) > 0 {
			return events
		}
		time.Sleep(1200 * time.Millisecond)
	}
	return events
}

// querySandboxLog runs `/usr/bin/log show` for the window starting at since
// and converts matching deny lines into DryRunEvents attributed to the
// sandboxed tree (pid >= rootPID; PIDs are handed out in increasing order, so
// pre-existing noisy processes that started earlier sort themselves out).
func querySandboxLog(since time.Time, rootPID int) []config.DryRunEvent {
	cmd := exec.Command("/usr/bin/log", "show",
		"--start", since.Format("2006-01-02 15:04:05"),
		"--debug", "--info",
		"--predicate", `eventMessage BEGINSWITH "Sandbox" OR eventMessage CONTAINS "for Sandbox:"`,
		"--style", "compact")
	out, err := cmd.Output()
	if err != nil {
		// log show may be unavailable or slow on some systems; dry-run still
		// succeeds, just without the event report.
		warnf("reading unified log for sandbox events: %v", err)
		return nil
	}

	var events []config.DryRunEvent
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		pid, ev := sandboxEventFromLine(scanner.Text())
		if ev == nil || pid < rootPID {
			continue
		}
		events = append(events, *ev)
	}
	return events
}

// sandboxEventFromLine converts one unified-log line into the reporting PID
// and its deny event (nil when the line is not a reportable violation —
// allow lines, duplicate-report aggregation, and noisy op classes).
func sandboxEventFromLine(line string) (int, *config.DryRunEvent) {
	if strings.Contains(line, "duplicate report") {
		return 0, nil
	}
	m := sandboxEventLine.FindStringSubmatch(line)
	if m == nil {
		return 0, nil
	}
	if m[3] != "deny" {
		return 0, nil
	}
	pid, _ := strconv.Atoi(m[2])
	return pid, sandboxOpToEvent(m[4], m[5])
}

// sandboxOpToEvent converts a Seatbelt operation + argument into a
// DryRunEvent. Noisy bootstrap classes (mach-lookup, sysctl-read,
// user-preference-read, ipc-*, iokit-*, system-socket) are dropped: they
// flood the report and are not actionable for supply-chain auditing.
func sandboxOpToEvent(op, arg string) *config.DryRunEvent {
	var event config.DryRunEvent
	switch {
	case op == "network-outbound":
		event.Type = "network-outbound"
		parseNetworkArg(arg, &event)
		return &event
	case op == "network-bind" || op == "network-inbound":
		event.Type = "network-bind"
		parseNetworkArg(arg, &event)
		return &event
	case op == "process-exec":
		event.Type = "process-exec"
		event.Path = strings.TrimSpace(arg)
		return &event
	case op == "process-fork":
		event.Type = "process-fork"
		return &event
	case strings.HasPrefix(op, "file-read-metadata") || op == "file-read-meta":
		event.Type = "file-metadata"
		event.Path = strings.TrimSpace(arg)
		return &event
	case strings.HasPrefix(op, "file-read"):
		event.Type = "file-read"
		event.Path = strings.TrimSpace(arg)
		return &event
	case strings.HasPrefix(op, "file-write"):
		event.Type = "file-write"
		event.Path = strings.TrimSpace(arg)
		return &event
	default:
		return nil
	}
}

// parseNetworkArg fills Target/Port from a Seatbelt network argument. TCP
// denials look like "remote:IP:PORT" (or remote:*:port when a port-wide rule
// denied the connect); Unix-socket denials carry a plain filesystem path.
func parseNetworkArg(arg string, event *config.DryRunEvent) {
	arg = strings.TrimSpace(arg)
	if rest, ok := strings.CutPrefix(arg, "remote:"); ok {
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			event.Target = rest
			return
		}
		event.Target = host
		event.Port, _ = strconv.Atoi(port)
		return
	}
	event.Target = arg
}

// buildLearnProfile generates a permissive Seatbelt profile with trace rules.
func buildLearnProfile(cfg config.ExecConfig, tracePath string) string {
	var sb strings.Builder

	sb.WriteString("(version 1)\n")
	sb.WriteString("(import \"system.sb\")\n")

	// Trace file operations
	sb.WriteString("(trace file-read*)\n")
	sb.WriteString("(trace file-write*)\n")
	sb.WriteString("(trace network-outbound)\n")
	sb.WriteString("(trace process-exec)\n")

	// Allow all operations (permissive mode)
	sb.WriteString("(allow file-read*)\n")
	sb.WriteString("(allow file-write*)\n")
	sb.WriteString("(allow network-outbound)\n")
	sb.WriteString("(allow process-exec)\n")
	sb.WriteString("(allow process-fork)\n")
	sb.WriteString(processRules)
	sb.WriteString("(allow file-read-metadata)\n")
	sb.WriteString("(allow user-preference-read)\n")
	sb.WriteString(graalVMSignalRule)

	return sb.String()
}

// setResourceLimits applies the configured limits to the engine's own process,
// from which the command inherits them. A limit that cannot be applied is
// reported, and refused in strict mode.
func setResourceLimits(cfg config.ExecConfig) error {
	var failures []error
	fail := func(limit string, err error) {
		failures = append(failures, fmt.Errorf("could not apply %s: %w", limit, err))
	}

	if cfg.MaxMemoryMB > 0 {
		// The kernel refuses a limit below the address space already in use,
		// which on Apple silicon is hundreds of gigabytes for every process.
		if err := lowerLimit(unix.RLIMIT_AS, uint64(cfg.MaxMemoryMB)<<20); err != nil {
			fail("memory limit (RLIMIT_AS)", fmt.Errorf("%w, memory will not be capped on this host", err))
		}
	}

	if cfg.MaxCPUCores > 0 {
		// There is no limit on the share of the CPU. A process that stays within
		// its share uses at most this much time before the timeout.
		if cfg.TimeoutMs > 0 {
			seconds := math.Ceil(cfg.MaxCPUCores * float64(cfg.TimeoutMs) / 1000)
			if err := lowerLimit(unix.RLIMIT_CPU, uint64(seconds)); err != nil {
				fail("CPU limit (RLIMIT_CPU)", err)
			}
		} else {
			fail("CPU limit (RLIMIT_CPU)", errors.New("it needs a timeout on macOS"))
		}
	}

	if cfg.MaxProcesses > 0 {
		// The kernel compares the limit with all processes of the user.
		if own, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid()); err != nil {
			fail("process limit (RLIMIT_NPROC)", err)
		} else if err := lowerLimit(unix.RLIMIT_NPROC, uint64(len(own)+cfg.MaxProcesses+10)); err != nil {
			fail("process limit (RLIMIT_NPROC)", err)
		} else if os.Getuid() == 0 {
			fail("process limit (RLIMIT_NPROC)", errors.New("macOS does not apply it to root"))
		}
	}

	if cfg.Strict {
		return errors.Join(failures...)
	}
	for _, err := range failures {
		contract2.miss("resource-limits", err.Error())
		warnf("%v", err)
	}
	return nil
}

// lowerLimit sets a resource limit for good, unless a lower one is in place.
func lowerLimit(resource int, value uint64) error {
	var current unix.Rlimit
	if err := unix.Getrlimit(resource, &current); err != nil {
		return err
	}
	value = min(value, current.Max)
	return unix.Setrlimit(resource, &unix.Rlimit{Cur: value, Max: value})
}

// interpreterExecLiteralDenies lists the absolute paths of preinstalled
// Apple-signed scripting engines and com.apple.SamplingTools binaries that
// carry unsigned-executable-memory, library-validation, or task-port
// exemptions and so can be abused to run in-memory shellcode or attach to
// other processes. Denied for process-exec under BlockInterpreters.
var interpreterExecLiteralDenies = []string{
	"/usr/bin/tclsh",
	"/usr/bin/wish",
	"/usr/bin/expect",
	"/usr/bin/perl",
	"/usr/bin/ruby",
	"/usr/bin/python3", // system python (org.python.python); Homebrew/pyenv live elsewhere
	"/usr/bin/auvaltool",
	"/usr/bin/auval",
	// com.apple.SamplingTools — hold com.apple.system-task-ports (task_for_pid)
	"/usr/bin/symbols",
	"/usr/bin/vmmap",
	"/usr/bin/vmmap32",
	"/usr/bin/sample",
	"/usr/bin/leaks",
	"/usr/bin/leaks32",
	"/usr/bin/heap",
	"/usr/bin/heap32",
	"/usr/bin/atos",
	"/usr/bin/malloc_history",
	"/usr/bin/malloc_history32",
	"/usr/bin/stringdups",
	"/usr/bin/stringdups32",
	"/usr/bin/filtercalltree",
}

// interpreterExecSubpathDenies lists framework roots whose binaries must be
// denied for process-exec, covering direct-framework invocation that the
// /usr/bin shims above would miss (e.g. the versioned tclsh8.5).
var interpreterExecSubpathDenies = []string{
	"/System/Library/Frameworks/Tcl.framework",
	"/System/Library/Frameworks/Tk.framework",
	"/System/Library/Frameworks/AudioToolbox.framework/XPCServices",
}

// interpreterReadDenies lists framework/library trees that hold the FFI
// bridge (Ffidl) and Tcl/Tk runtime; denying reads prevents an allowed
// interpreter from loading them to make raw mmap/mprotect calls.
var interpreterReadDenies = []string{
	"/System/Library/Tcl", // Ffidl ships here
	"/System/Library/Frameworks/Tcl.framework",
	"/System/Library/Frameworks/Tk.framework",
}

// cmdRealPaths returns the candidate absolute paths a target command may run
// as: the resolved command and, when it is a symlink (e.g. /usr/bin/tclsh ->
// the Tcl.framework binary), its symlink target. Seatbelt matches rules
// against the real path, so the self-command guard must consider both.
func cmdRealPaths(resolvedCmd string) []string {
	paths := []string{resolvedCmd}
	if real, err := filepath.EvalSymlinks(resolvedCmd); err == nil && real != resolvedCmd {
		paths = append(paths, real)
	}
	return paths
}

// underAny reports whether p equals or is contained beneath any of the given
// candidate paths.
func underAny(prefix string, candidates []string) bool {
	for _, c := range candidates {
		if c == prefix || strings.HasPrefix(c, prefix+"/") {
			return true
		}
	}
	return false
}

// writeInterpreterExecDenies emits process-exec deny rules for the entitled
// interpreters and sampling tools. A path is skipped when it is the very
// command the caller asked to run (including via symlink), so deliberately
// running, say, perl is not silently broken; a warning is emitted instead.
func writeInterpreterExecDenies(sb *strings.Builder, resolvedCmd string) {
	cmdPaths := cmdRealPaths(resolvedCmd)
	for _, p := range interpreterExecLiteralDenies {
		if underAny(p, cmdPaths) {
			warnf("blockInterpreters is on but the target command is %q; allowing it to run while still blocking it as a child of others.", p)
			continue
		}
		sb.WriteString(fmt.Sprintf("(deny process-exec (literal %q))\n", p))
	}
	sb.WriteString("(deny process-exec (regex #\"^/usr/bin/perl5\\.[0-9.]+$\"))\n")
	for _, p := range interpreterExecSubpathDenies {
		if underAny(p, cmdPaths) {
			warnf("blockInterpreters is on but the target command resolves under %q; not blocking it.", p)
			continue
		}
		sb.WriteString(fmt.Sprintf("(deny process-exec (subpath %q))\n", p))
	}
}

// writeInterpreterReadDenies emits file-read deny rules for the Tcl/Tk/Ffidl
// trees, skipping a tree the target command itself lives under (so an
// explicitly-run interpreter can still load its own runtime).
func writeInterpreterReadDenies(sb *strings.Builder, resolvedCmd string) {
	cmdPaths := cmdRealPaths(resolvedCmd)
	for _, p := range interpreterReadDenies {
		if underAny(p, cmdPaths) {
			continue
		}
		sb.WriteString(fmt.Sprintf("(deny file-read* (subpath %q))\n", p))
	}
}

// persistenceWriteDenies returns the auto-execution and persistence
// directories that should be read-only to a confined build: LaunchAgents and
// LaunchDaemons, the plugin loader trees scanned by privileged daemons
// (DirectoryService, MIDIServer, QuickLook), preference stores that can be
// poisoned into launching code, and the world-writable /usr/local/bin that
// system diagnostic tools resolve helpers from. HOME-relative entries are
// added when HOME is set.
func persistenceWriteDenies() []string {
	paths := []string{
		"/Library/LaunchAgents",
		"/Library/LaunchDaemons",
		"/Library/DirectoryServices/PlugIns",
		"/Library/Audio/MIDI Drivers",
		"/Library/QuickLook",
		"/Library/Preferences",
		"/usr/local/bin",
		"/usr/local/sbin",
	}
	if home := os.Getenv("HOME"); home != "" {
		paths = append(paths,
			filepath.Join(home, "Library/LaunchAgents"),
			filepath.Join(home, "Library/LaunchDaemons"),
			filepath.Join(home, "Library/Audio/MIDI Drivers"),
			filepath.Join(home, "Library/QuickLook"),
			filepath.Join(home, "Library/Internet Plug-Ins"),
			filepath.Join(home, "Library/Spotlight"),
			filepath.Join(home, "Library/Services"),
			filepath.Join(home, "Library/Mail/Bundles"),
			filepath.Join(home, "Library/Preferences"),
		)
	}
	return paths
}

// writeExecRule writes an exec rule for the program at path. Seatbelt compares
// it with the resolved path of the program, so a link gets a rule for its
// target too.
func writeExecRule(sb *strings.Builder, verb, path string) {
	for _, p := range withResolved([]string{path}) {
		sb.WriteString(fmt.Sprintf("(%s process-exec (literal %q))\n", verb, p))
	}
}

// writeExecDeny blocks the program at path, or the programs below it when it is
// a directory. When path is a link to the very
// program the run is for, only the link is named, so that the command itself
// can still start.
func writeExecDeny(sb *strings.Builder, path, resolvedCmd string) {
	target := resolvePath(path)
	if target != filepath.Clean(path) && target == resolvePath(resolvedCmd) {
		warnf("blocked executable %q is a link to the command %q, which stays allowed", path, target)
		sb.WriteString(fmt.Sprintf("(deny process-exec (literal %q))\n", path))
		return
	}
	writeExecRule(sb, "deny", path)
	for _, p := range withResolved([]string{path}) {
		sb.WriteString(fmt.Sprintf("(deny process-exec (subpath %q))\n", p))
	}
}

// blockExecPrograms returns the paths that the blockExec entries of cfg stand
// for, and apart from them those that cannot be blocked: links to a multi-call
// program, which Seatbelt sees only as the program itself.
func blockExecPrograms(cfg config.ExecConfig) (programs, shared []string) {
	resolver := newBlockedResolver(cfg)
	for _, entry := range cfg.BlockExec {
		if entry == "" {
			continue
		}
		for _, path := range resolver.lookupBlocked(entry) {
			real := resolvePath(path)
			if real != path && slices.Contains(multiCallPrograms, filepath.Base(real)) {
				shared = append(shared, path)
			} else {
				programs = append(programs, path)
			}
		}
	}
	return programs, shared
}

// blockedShared are the programs of the profile's blockExec that cannot be
// blocked, for the isolation record.
var blockedShared []string

// writeBlockExec blocks the programs that the blockExec entries of cfg stand for.
func writeBlockExec(sb *strings.Builder, cfg config.ExecConfig, resolvedCmd string) {
	programs, shared := blockExecPrograms(cfg)
	blockedShared = shared
	warnUnknownBlocked(cfg)
	for _, path := range shared {
		warnf("blockExec: %s shares its file with other commands and can still be started", path)
	}
	for _, path := range programs {
		writeExecDeny(sb, path, resolvedCmd)
	}
}

// warnUnknownBlocked warns about each blocked name that no program has where it
// is looked up, since a program in another place would run.
func warnUnknownBlocked(cfg config.ExecConfig) {
	if hasWildcard(cfg.BlockExec) {
		return
	}
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}
	resolver := newBlockedResolver(cfg)
	for _, entry := range cfg.BlockExec {
		if entry == "" || strings.Contains(entry, "/") || namesEngine(entry) {
			continue
		}
		if !slices.ContainsFunc(resolver.lookupBlocked(entry), exists) {
			warnf("blockExec: no program %q was found; one in another place can still be started. Pass its path to block it.", entry)
		}
	}
}

// withResolved returns every path and, after it, its resolved form where that
// differs.
func withResolved(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p)
		if p == "" {
			continue
		}
		if real := resolvePath(p); real != filepath.Clean(p) {
			out = append(out, real)
		}
	}
	return dedupeStrings(out)
}

// pathGrants are the path grants of a run, as given and resolved.
type pathGrants struct {
	workingDir, read, write, settings, hidden []string
}

// systemReadPaths can be read in every run.
var systemReadPaths = []string{
	"/System", "/usr/lib", "/usr/share", "/bin", "/sbin",
	"/usr/bin", "/usr/sbin", "/private/etc", "/private/var",
	"/dev", "/Library", "/opt/homebrew/", "/usr/local/Cellar/",
}

// systemLinks are links that macOS itself ships.
var systemLinks = map[string]bool{"/tmp": true, "/var": true, "/etc": true}

// systemWritePaths can be written in every run.
var systemWritePaths = []string{"/private/tmp"}

// resolveGrants adds the resolved form of each path grant of cfg. Links are
// followed, except for one that is a grant itself or lies in a writable grant:
// it has to lead into another grant, and for a writable grant into a writable
// one. An earlier run may have planted it.
func resolveGrants(cfg config.ExecConfig) pathGrants {
	f := newLinkFollower(cfg)
	return pathGrants{
		workingDir: f.resolve("working directory", []string{cfg.WorkingDir}, f.readable),
		read:       f.resolve("read path", cfg.ReadPaths, f.readable),
		write:      f.resolve("write path", cfg.WritePaths, f.writable),
		settings:   f.resolve("settings path", cfg.SettingsPaths, f.readable),
		hidden:     f.resolve("hidden read path", contract2.limits.HiddenRead, f.readable),
	}
}

// seatbeltListenAddress translates an allowListen entry. Seatbelt knows only the
// hosts "localhost" and "*", so any other address stands for all of them, and
// exact is false.
func seatbeltListenAddress(entry string) (address string, exact bool) {
	host, port := entry, "*"
	if h, p, err := net.SplitHostPort(entry); err == nil {
		host, port = h, p
	} else if _, err := strconv.Atoi(entry); err == nil {
		host, port = "*", entry
	}
	if port == "" || port == "0" {
		port = "*"
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	switch {
	case host == "localhost" || ip != nil && ip.IsLoopback():
		return "localhost:" + port, true
	case host == "*" || host == "" || ip != nil && ip.IsUnspecified():
		return "*:" + port, true
	}
	return "*:" + port, false
}

// graalVMSignalRule allows the one named POSIX semaphore that every program
// built with GraalVM native-image opens at startup, to hand signals to a Java
// thread: "/cSunMiscSignal-<pid>", which it unlinks right away. Without it the
// program ends with "CSunMiscSignal.open() failed". Named semaphores are
// shared by all processes of the host, so no other name is allowed.
const graalVMSignalRule = `(allow ipc-posix-sem (ipc-posix-name-regex #"^/cSunMiscSignal-[0-9]+$"))` + "\n"

// processRules keep a command to the processes of its own sandbox: it can signal
// them and see their details, and no other process. A process can otherwise read
// the arguments and the environment of every process of the same user, with the
// API keys in it, through the sysctl kern.procargs2. The kernel lets that read
// pass while either process-info or the sysctl is allowed, so both are denied.
// "target others" would not do: it leaves out the process group of the command, in
// which the engine itself can be.
const processRules = "(allow signal (target same-sandbox))\n" +
	"(deny process-info*)\n" +
	"(allow process-info* (target same-sandbox))\n" +
	"(deny sysctl-read (sysctl-name-prefix \"kern.procargs\"))\n"

// buildSeatbeltProfile generates a macOS Seatbelt profile from the config.
// proxyPort is the loopback port of the egress proxy when ProxyEgress is
// active, 0 otherwise.
func buildSeatbeltProfile(cfg config.ExecConfig, proxyPort int) string {
	var sb strings.Builder

	sb.WriteString("(version 1)\n")
	sb.WriteString("(deny default)\n")
	sb.WriteString("(import \"system.sb\")\n")
	sb.WriteString(processRules)

	// Trust and network-configuration services. TLS stacks that use the
	// Security framework instead of reading certificate files directly
	// (e.g. anything going through SecTrust) evaluate the system trust store
	// via mach-lookup to trustd, and read proxy/interface configuration via
	// configd. Without these allows, HTTPS from such runtimes fails with
	// "bad certificate format". Both are read-only evaluation services: they
	// expose no user secrets and no code execution.
	sb.WriteString(`(allow mach-lookup (global-name "com.apple.trustd"))` + "\n")
	sb.WriteString(`(allow mach-lookup (global-name "com.apple.trustd.agent"))` + "\n")
	sb.WriteString(`(allow mach-lookup (global-name "com.apple.SystemConfiguration.configd"))` + "\n")

	// securityd and the user-database services stay OUT of the baseline.
	// com.apple.SecurityServer is the keychain endpoint — reachable securityd
	// means a sandboxed build script can ask an unlocked login keychain for
	// items whose ACL does not force a prompt. opendirectoryd/memberd expose
	// the user and group database. Certificate validation does not need any
	// of them (that is trustd, allowed above), so they are opt-in: .NET is
	// the known case, since its SslStream path talks to securityd and it
	// resolves the home directory through getpwuid() rather than $HOME.
	if cfg.AllowSecurityServices {
		sb.WriteString(`(allow mach-lookup (global-name "com.apple.SecurityServer"))` + "\n")
		sb.WriteString(`(allow mach-lookup (global-name "com.apple.system.opendirectoryd"))` + "\n")
		sb.WriteString(`(allow mach-lookup (global-name "com.apple.memberd"))` + "\n")
	}

	sb.WriteString(graalVMSignalRule)

	// Fork control — always allow fork (deny default blocks it);
	// only when BlockFork is true do we deny fork.
	if cfg.BlockFork {
		sb.WriteString("(deny process-fork)\n")
	} else {
		sb.WriteString("(allow process-fork)\n")
	}

	// Exec control
	resolvedCmd, err := exec.LookPath(cfg.Cmd)
	if err == nil {
		resolvedCmd, _ = filepath.Abs(resolvedCmd)
	} else {
		resolvedCmd = cfg.Cmd
	}

	if len(cfg.BlockExec) > 0 && (hasWildcard(cfg.BlockExec) || !allowExecActive(cfg)) {
		if hasWildcard(cfg.BlockExec) {
			// Wildcard blocks all subprocess execs, so we only allow the target command itself and common shell variants if it is a shell
			if resolvedCmd != "" {
				writeExecRule(&sb, "allow", resolvedCmd)
				if strings.HasSuffix(resolvedCmd, "/sh") || strings.HasSuffix(resolvedCmd, "/bash") || strings.HasSuffix(resolvedCmd, "/zsh") || strings.HasSuffix(resolvedCmd, "/fish") {
					sb.WriteString("(allow process-exec (literal \"/bin/bash\"))\n")
					sb.WriteString("(allow process-exec (literal \"/bin/zsh\"))\n")
					sb.WriteString("(allow process-exec (literal \"/bin/sh\"))\n")
					sb.WriteString("(allow process-exec (literal \"/usr/local/bin/fish\"))\n")
					sb.WriteString("(allow process-exec (literal \"/opt/homebrew/bin/fish\"))\n")
				}
			}
		} else {
			sb.WriteString("(allow process-exec)\n")
			writeBlockExec(&sb, cfg, resolvedCmd)
		}
	} else if allowExecActive(cfg) {
		// Only the command, the programs allowExec names and the interpreters
		// they need may start.
		allowed := resolveAllowExec(cfg, newLinkFollower(cfg))
		for _, p := range allowed.files {
			sb.WriteString(fmt.Sprintf("(allow process-exec (literal %q))\n", p))
		}
		for _, p := range allowed.dirs {
			sb.WriteString(fmt.Sprintf("(allow process-exec (subpath %q))\n", p))
		}
		writeBlockExec(&sb, cfg, resolvedCmd)
	} else {
		sb.WriteString("(allow process-exec)\n")
	}

	// Deny preinstalled Apple-signed scripting engines and sampling tools.
	// These carry unsigned-executable-memory, library-validation, or
	// task-port exemptions, so a confined process could re-exec one and load
	// in-memory shellcode or an unsigned dylib that bypasses our filesystem
	// and exec confinement. Emitted last so the denies win under Seatbelt's
	// last-match-wins evaluation, regardless of the allow rules above.
	if cfg.BlockInterpreters {
		writeInterpreterExecDenies(&sb, resolvedCmd)
	}

	// Trace exec if requested
	if cfg.TraceExec {
		sb.WriteString("(trace process-exec)\n")
	}

	// Seatbelt compares a rule with the resolved path of a file, so a grant
	// that leads through a link also gets a rule for where it leads.
	grants := resolveGrants(cfg)

	// File read/write rules — use per-path subpath rules.
	// We no longer fall back to blanket allows. If no paths are specified,
	// we allow standard system paths, the working directory, and temp directories.
	for _, p := range systemReadPaths {
		// If BlockCryptoEntropy is true, restrict /dev/random and /dev/urandom
		if cfg.BlockCryptoEntropy && p == "/dev" {
			sb.WriteString("(allow file-read* (subpath \"/dev\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/random\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/urandom\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/random.entropy\"))\n")
			continue
		}
		// Deny TPM device if BlockTPM is true
		if cfg.BlockTPM && p == "/dev" {
			sb.WriteString("(allow file-read* (subpath \"/dev\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/tpm0\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/tpmrm0\"))\n")
			continue
		}
		// Deny GPU nodes if AllowGPU is false
		if (!cfg.AllowGPU) && p == "/dev" {
			sb.WriteString("(allow file-read* (subpath \"/dev\"))\n")
			sb.WriteString("(deny file-read* (subpath \"/dev/dri\"))\n")
			sb.WriteString("(deny file-read* (literal \"/dev/opencl\"))\n")
			continue
		}
		sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", p))
	}

	// The temporary folders of all programs of the user lie below /private/var.
	// The grants that follow open what the run may use there.
	if cfg.NoDefaultTmp {
		sb.WriteString("(deny file-read* (subpath \"/private/var/folders\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/private/var/tmp\"))\n")
	}

	// Explicitly block crypto libraries if BlockCrypto is true
	if cfg.BlockCrypto {
		sb.WriteString("(deny file-read* (subpath \"/usr/lib/system/libcommonCrypto.dylib\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/usr/lib/libcrypto\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/usr/lib/libssl\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/etc/ssl\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/private/etc/ssl\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/etc/security\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/private/etc/security\"))\n")
		sb.WriteString("(deny file-read* (subpath \"/System/Library/Frameworks/Security.framework\"))\n")
	}

	// Starve the FFI bridge: deny reads of the Tcl/Tk frameworks and the Tcl
	// script library (where Ffidl lives), so even an allowed interpreter
	// cannot load the libffi binding used to call mmap/mprotect directly.
	// Emitted after the broad /System read allow so the denies win.
	if cfg.BlockInterpreters {
		writeInterpreterReadDenies(&sb, resolvedCmd)
	}

	// Allow reading the specific command binary if it's an absolute path
	if filepath.IsAbs(cfg.Cmd) {
		sb.WriteString(fmt.Sprintf("(allow file-read* (literal %q))\n", cfg.Cmd))
	}

	// Always allow reading the working directory if specified
	if cfg.WorkingDir != "" {
		for _, p := range grants.workingDir {
			sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", p))
		}
		dir := cfg.WorkingDir
		for {
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			sb.WriteString(fmt.Sprintf("(allow file-read-metadata (literal %q))\n", parent))
			dir = parent
		}
	}

	// Always allow read/write to temp directories
	tempDirs := []string{"/private/tmp", "/tmp", os.TempDir()}
	if cfg.NoDefaultTmp {
		tempDirs = nil
	}
	for _, p := range tempDirs {
		if p != "" {
			sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", p))
			sb.WriteString(fmt.Sprintf("(allow file-write* (subpath %q))\n", p))
			dir := p
			for {
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				sb.WriteString(fmt.Sprintf("(allow file-read-metadata (literal %q))\n", parent))
				dir = parent
			}
		}
	}

	for _, path := range grants.read {
		sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", path))
	}
	for _, path := range grants.write {
		sb.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", path))
		sb.WriteString(fmt.Sprintf("(allow file-write* (subpath %q))\n", path))
	}
	sb.WriteString("(allow user-preference-read)\n")
	sb.WriteString("(allow file-read-metadata)\n")

	// Deny hidden files/directories if AllowHidden is false
	if !cfg.AllowHidden {
		sb.WriteString("(deny file-read* (regex #\"/\\.[^/]+\"))\n")
		sb.WriteString("(deny file-write* (regex #\"/\\.[^/]+\"))\n")
		writeHiddenRules(&sb, cfg, grants)
	}

	// Registry configuration files are usually hidden, so these allows come
	// after the hidden-path denies. The write denies keep them read-only even
	// inside a write grant. The sensitive-location denies below still win.
	writeSettingsRules(&sb, grants.settings)
	writeProtectedRules(&sb, writableOnDarwin(cfg, grants))

	// The default system read paths above (/Library, /private/var, /private/etc)
	// are broad so that ordinary tooling can resolve DNS, load frameworks, and
	// read CA certificates. Several well-known locations under those trees hold
	// credentials and are never legitimately needed by a build or package
	// install, so they are denied here regardless of AllowHidden. Seatbelt uses
	// last-match-wins semantics, so these denies override the earlier allows.
	// For stricter confinement, pass explicit readPaths instead of relying on
	// the defaults.
	sensitiveReadDenies := []string{
		"/Library/Keychains",         // system keychain (e.g. System.keychain)
		"/private/var/db/dslocal",    // local directory service / shadow hashes
		"/private/etc/master.passwd", // shadow password file
		"/private/var/db/sudo",       // sudo timestamp store
		"/private/var/db/ConfigurationProfiles",
	}
	if home := os.Getenv("HOME"); home != "" {
		sensitiveReadDenies = append(sensitiveReadDenies,
			filepath.Join(home, "Library/Keychains"),                         // login keychain (login.keychain-db)
			filepath.Join(home, "Library/Cookies"),                           // saved cookies
			filepath.Join(home, "Library/Application Support/com.apple.TCC"), // TCC consent db
			filepath.Join(home, "Library/Application Support/Google/Chrome"),
			filepath.Join(home, "Library/Application Support/Firefox"),
		)
	}
	for _, p := range withResolved(sensitiveReadDenies) {
		sb.WriteString(fmt.Sprintf("(deny file-read* (subpath %q))\n", p))
		sb.WriteString(fmt.Sprintf("(deny file-write* (subpath %q))\n", p))
	}

	// Deny writes to auto-execution and persistence locations. A build or
	// package install never legitimately stages a LaunchAgent, a loader
	// plugin, or a binary in /usr/local/bin, but those are exactly where a
	// malicious script would drop a payload to survive the sandbox or be
	// picked up by a privileged system service. Emitted after the temp/write
	// allows so the denies win; a path the caller explicitly granted via
	// WritePaths is exempt.
	if cfg.DenyPersistenceWrites {
		writePathSet := make(map[string]bool, len(grants.write))
		for _, w := range grants.write {
			writePathSet[filepath.Clean(w)] = true
		}
		for _, p := range withResolved(persistenceWriteDenies()) {
			if writePathSet[filepath.Clean(p)] {
				continue
			}
			sb.WriteString(fmt.Sprintf("(deny file-write* (subpath %q))\n", p))
		}
	}

	// Under blockInterpreters, deny reading .dylib files from the writable and
	// temporary trees. The disable-library-validation exemption lets an
	// entitled interpreter dlopen an unsigned dylib; if it can only be read
	// from writable scratch space, that path is closed. Native-addon builds
	// that compile and immediately load a dylib from the build tree can opt
	// out with AllowWritableDylibLoad; loadable Node addons (.node) are never
	// matched.
	//
	// IMPORTANT: on current macOS the (subpath X) + (regex Y) combination does
	// NOT conjoin — the regex alone matches system-wide, so a bare `\.dylib$`
	// regex would deny loading every non-cached dylib on the host (dotnet's
	// libhostfxr, Homebrew libraries, ...). Each deny therefore uses a single
	// regex anchored to ^<tree>/ … \.dylib$.
	if cfg.BlockInterpreters && !cfg.AllowWritableDylibLoad {
		dylibDenyPaths := withResolved(append([]string{"/private/tmp", "/tmp", os.TempDir()}, grants.write...))
		seen := make(map[string]bool)
		for _, p := range dylibDenyPaths {
			if p == "" {
				continue
			}
			cp := filepath.Clean(p)
			if seen[cp] {
				continue
			}
			seen[cp] = true
			sb.WriteString(fmt.Sprintf("(deny file-read* (regex #\"^%s/.*\\.dylib$\"))\n", regexp.QuoteMeta(cp)))
		}
	}

	// The run registry (covert.go) must not be readable or writable by the
	// workload, even when a policy grants the cache directory around it:
	// planted records would make the engine report false overlaps, and a
	// deleted record hides this run from concurrent ones.
	sb.WriteString(registryDenyRule())

	// Network rules
	resolvedIPs := cfg.AllowIPs
	if len(cfg.AllowHosts) > 0 {
		resolvedIPs = append(resolvedIPs, resolveIPs(cfg.AllowHosts)...)
	}
	resolvedIPs = dedupeStrings(resolvedIPs)

	// Network binding / listening rules (blocked by default, even on loopback)
	for _, listenStr := range cfg.AllowListen {
		target, exact := seatbeltListenAddress(listenStr)
		if !exact {
			warnf("macOS cannot limit listening to the address in %q; the command can listen on all addresses", listenStr)
		}
		sb.WriteString(fmt.Sprintf("(allow network-bind (local ip %q))\n", target))
		sb.WriteString(fmt.Sprintf("(allow network-inbound (local ip %q))\n", target))
	}

	if cfg.AllowLoopback && proxyPort == 0 {
		sb.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	}

	// Egress proxy mode: ALL outbound traffic is forced through the loopback
	// proxy, which enforces the hostname allowlist at CONNECT time. This is
	// the only hostname-level egress control available on macOS — Seatbelt
	// cannot pin remote IPs. Everything not explicitly allowed below stays
	// denied by (deny default).
	if proxyPort > 0 {
		sb.WriteString(fmt.Sprintf("(allow network-outbound (remote ip \"localhost:%d\"))\n", proxyPort))
		// DNS to the system resolver is a unix-socket connection, not TCP;
		// keep it working so local name resolution inside the sandbox is
		// unaffected (target hostnames are resolved by the proxy in the
		// parent anyway).
		sb.WriteString("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n")
		if cfg.EnableAudit {
			sb.WriteString("(trace network-outbound)\n")
		}
		if cfg.EnableAudit {
			sb.WriteString("(trace file-read*)\n")
			sb.WriteString("(trace file-write*)\n")
		}
		writeSocketRules(&sb)
		return sb.String()
	}

	// macOS Seatbelt cannot express a remote-IP allowlist: its (remote ip ...)
	// filter only accepts "*" or "localhost" as the host, so egress can be
	// confined by port but not pinned to specific hosts. When the caller supplies
	// allowHosts/allowIPs they intend host pinning, which Seatbelt cannot honor.
	// Rather than silently allowing all hosts, we (a) restrict egress to the
	// requested ports (defaulting to the standard web ports) instead of falling
	// through to an unrestricted allow, and (b) emit a clear warning so the
	// operator knows host pinning is not enforced on this platform. Pin egress by
	// host on Linux (Landlock/eBPF) or run with disableNetwork on macOS.
	// Hosts that do not resolve count too: they must not widen the grant.
	hostPinningRequested := pinsHosts(cfg)
	if hostPinningRequested {
		warnf("macOS Seatbelt cannot restrict egress to specific IPs/hosts; egress is confined to the allowed ports only. Any host is reachable on those ports. Use disableNetwork for stricter isolation on macOS.")
	}

	writeOutboundRules := func() {
		ports := cfg.AllowPorts
		if hostPinningRequested && len(ports) == 0 {
			ports = []int{80, 443}
		}
		// DNS resolution on macOS connects to the system resolver over a
		// unix socket, not TCP — without this allow every getaddrinfo fails
		// (curl exit 6, dotnet NU1301) even when the target ports are open.
		// The lookup itself is name resolution, not egress to an arbitrary
		// host; the resolved destination is still gated by the port rules.
		sb.WriteString("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n")
		if len(ports) > 0 {
			for _, port := range ports {
				sb.WriteString(fmt.Sprintf("(allow network-outbound (remote ip \"*:%d\"))\n", port))
			}
			return
		}
		sb.WriteString("(allow network-outbound)\n")
	}

	if cfg.DisableNetwork {
		// disableNetwork is absolute: nothing is re-allowed except loopback
		// when explicitly requested. (Previously the requested ports were
		// re-allowed when host pinning was set, but Seatbelt cannot pin IPs,
		// so that made every host reachable on those ports — the opposite of
		// disabling the network. It only looked correct because DNS was
		// itself broken.) Linux semantics (a fresh network namespace) match.
		sb.WriteString("(deny network-outbound)\n")
		if cfg.AllowLoopback {
			sb.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
		}
		if cfg.EnableAudit {
			sb.WriteString("(trace network-outbound)\n")
		}
	} else {
		writeOutboundRules()
	}

	if cfg.EnableAudit {
		sb.WriteString("(trace file-read*)\n")
		sb.WriteString("(trace file-write*)\n")
		sb.WriteString("(trace network-outbound)\n")
	}
	writeSocketRules(&sb)

	return sb.String()
}

// writeSettingsRules grants read-only access to each registry settings path:
// a whole subtree for a directory, the single file otherwise. Tools resolve
// these paths component by component, so their parents stay visible to stat.
func writeSettingsRules(sb *strings.Builder, paths []string) {
	writeReadRules(sb, paths)
	for _, p := range paths {
		fmt.Fprintf(sb, "(deny file-write* (%s %q))\n", pathFilter(p), p)
	}
}

// writeReadRules lets the command read each path, and see its parents.
func writeReadRules(sb *strings.Builder, paths []string) {
	for _, p := range paths {
		fmt.Fprintf(sb, "(allow file-read* (%s %q))\n", pathFilter(p), p)
		for dir := filepath.Dir(p); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			fmt.Fprintf(sb, "(allow file-read-metadata (literal %q))\n", dir)
		}
	}
}

// pathFilter is the filter that matches all of path.
func pathFilter(path string) string {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return "subpath"
	}
	return "literal"
}

// writeHiddenRules opens the hidden paths that contract 2 exempts, after the
// rules that deny all of them: those of hiddenReadPaths for reading, and below
// the folders of allowHiddenBelow whatever a grant covers.
func writeHiddenRules(sb *strings.Builder, cfg config.ExecConfig, grants pathGrants) {
	writeReadRules(sb, grants.hidden)
	write := writableOnDarwin(cfg, grants)
	read := slices.Concat(grants.workingDir, grants.read, write)
	// common returns the paths that lie both in a grant and in a folder.
	common := func(granted []string) []string {
		var out []string
		for _, dir := range withResolved(contract2.limits.HiddenBelow) {
			for _, grant := range granted {
				if withinAny(grant, []string{dir}) {
					out = append(out, grant)
				} else if withinAny(dir, []string{grant}) {
					out = append(out, dir)
				}
			}
		}
		return dedupeStrings(out)
	}
	writeReadRules(sb, common(read))
	for _, p := range common(write) {
		fmt.Fprintf(sb, "(allow file-write* (%s %q))\n", pathFilter(p), p)
	}
}

// writableOnDarwin returns the write grants with the temporary folders.
func writableOnDarwin(cfg config.ExecConfig, grants pathGrants) []string {
	if cfg.NoDefaultTmp {
		return grants.write
	}
	return slices.Concat(grants.write, withResolved([]string{"/private/tmp", "/tmp", os.TempDir()}))
}

// writeProtectedRules keeps the readOnlyPaths and deniedPaths of contract 2 as
// they are inside a grant. The folders between a path and the grant cannot be
// moved away either, since the rules go by the path.
func writeProtectedRules(sb *strings.Builder, write []string) {
	readOnly, denied := withResolved(contract2.limits.ReadOnly), withResolved(contract2.limits.Denied)
	for _, p := range slices.Concat(readOnly, denied) {
		fmt.Fprintf(sb, "(deny file-write* (%s %q))\n", pathFilter(p), p)
		for dir := filepath.Dir(p); withinAny(dir, write); dir = filepath.Dir(dir) {
			fmt.Fprintf(sb, "(deny file-write-unlink (literal %q))\n", dir)
		}
	}
	for _, p := range denied {
		fmt.Fprintf(sb, "(deny file-read* (%s %q))\n", pathFilter(p), p)
	}
}

// writeSocketRules lets the command connect to the unixSockets of contract 2.
func writeSocketRules(sb *strings.Builder) {
	for _, p := range withResolved(contract2.limits.Sockets) {
		fmt.Fprintf(sb, "(allow network-outbound (literal %q))\n", p)
	}
}

// resolveIPs resolves hostnames to IP addresses.
func resolveIPs(hosts []string) []string {
	ips := make(map[string]bool)
	for _, host := range hosts {
		addrs, err := net.LookupIP(host)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ips[addr.String()] = true
		}
	}

	result := make([]string, 0, len(ips))
	for ip := range ips {
		result = append(result, ip)
	}
	return result
}

// runInit is a no-op on macOS (re-exec pattern is Linux-specific).
func runInit(cfg config.ExecConfig) error {
	return run(cfg)
}

// runInitReduced is a no-op on macOS (re-exec pattern is Linux-specific).
func runInitReduced(cfg config.ExecConfig) error {
	return run(cfg)
}

// dedupPaths returns the minimal set of parent directories covering all paths.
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

// runDiagnostics probes macOS capabilities and returns a structured report.
func runDiagnostics() config.DiagnosticsResult {
	result := config.DiagnosticsResult{
		Platform:     "darwin",
		Arch:         runtime.GOARCH,
		Capabilities: make(map[string]config.CapabilityInfo),
		Features:     make(map[string]bool),
	}

	// Kernel version
	if uname, err := exec.Command("uname", "-r").Output(); err == nil {
		result.Kernel = strings.TrimSpace(string(uname))
	}
	if swVers, err := exec.Command("sw_vers", "-productVersion").Output(); err == nil {
		result.Release = "macOS " + strings.TrimSpace(string(swVers))
	}

	// sandbox-exec
	if _, err := exec.LookPath("sandbox-exec"); err == nil {
		result.Capabilities["sandbox_exec"] = config.CapabilityInfo{Available: true, Detail: "sandbox-exec is in PATH"}
	} else {
		result.Capabilities["sandbox_exec"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// Seatbelt profile
	if result.Capabilities["sandbox_exec"].Available {
		result.Capabilities["seatbelt_profile"] = config.CapabilityInfo{Available: true, Detail: "Seatbelt (Sandbox) profile generation via sandbox-exec"}
	} else {
		result.Capabilities["seatbelt_profile"] = config.CapabilityInfo{Available: false, Detail: "sandbox-exec not found"}
	}

	// RLIMIT_AS is available when the kernel accepts a limit of ordinary size.
	var rlim unix.Rlimit
	err := unix.Getrlimit(unix.RLIMIT_AS, &rlim)
	if err == nil {
		if err = unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: min(1<<30, rlim.Max), Max: rlim.Max}); err == nil {
			_ = unix.Setrlimit(unix.RLIMIT_AS, &rlim)
		}
	}
	if err == nil {
		result.Capabilities["rlimit_as"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("max address space: %d bytes", rlim.Max)}
	} else {
		result.Capabilities["rlimit_as"] = config.CapabilityInfo{Available: false, Detail: "the kernel refuses a memory limit: " + err.Error()}
	}

	// RLIMIT_CPU
	if err := unix.Getrlimit(unix.RLIMIT_CPU, &rlim); err == nil {
		result.Capabilities["rlimit_cpu"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("max CPU time: %d seconds", rlim.Max)}
	} else {
		result.Capabilities["rlimit_cpu"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// RLIMIT_NPROC
	if err := unix.Getrlimit(unix.RLIMIT_NPROC, &rlim); err == nil {
		result.Capabilities["rlimit_nproc"] = config.CapabilityInfo{Available: true, Detail: fmt.Sprintf("max processes: %d", rlim.Max)}
	} else {
		result.Capabilities["rlimit_nproc"] = config.CapabilityInfo{Available: false, Detail: err.Error()}
	}

	// FIPS detection
	_, err = exec.Command("/usr/bin/defaults", "read", "/Library/Preferences/com.apple.security", "FIPSMode").Output()
	detail := "defaults read available"
	if err == nil {
		detail = "FIPSMode plist key found"
	}
	result.Capabilities["fips_detection"] = config.CapabilityInfo{Available: true, Detail: detail}

	// DYLD_INSERT_LIBRARIES
	result.Capabilities["dyld_insert_libraries"] = config.CapabilityInfo{Available: true, Detail: "DYLD_INSERT_LIBRARIES supported (SIP-restricted for protected binaries)"}

	// Map capabilities to features
	hasSandbox := result.Capabilities["sandbox_exec"].Available
	result.Features["network_isolation"] = hasSandbox
	result.Features["file_read_restriction"] = hasSandbox
	result.Features["file_write_restriction"] = hasSandbox
	result.Features["memory_limit"] = result.Capabilities["rlimit_as"].Available
	result.Features["cpu_limit"] = result.Capabilities["rlimit_cpu"].Available
	result.Features["process_limit"] = result.Capabilities["rlimit_nproc"].Available
	result.Features["exec_control"] = hasSandbox
	result.Features["fork_control"] = hasSandbox
	result.Features["audit_tracing"] = hasSandbox
	result.Features["filesystem_diff"] = true
	result.Features["learning_mode"] = hasSandbox
	result.Features["strict_mode"] = true
	result.Features["crypto_control"] = hasSandbox
	result.Features["fips_detection"] = true
	result.Features["gpu_control"] = hasSandbox
	result.Features["tpm_control"] = hasSandbox
	result.Features["antivm_spoofing"] = hasSandbox
	result.Features["trace_libraries"] = true
	result.Features["trace_http_urls"] = false
	result.Features["allow_url_rules"] = false
	result.Features["trace_crypto"] = false
	// The egress proxy reads each tunnel's TLS handshake (traceCrypto).
	result.Features["proxy_tls_observation"] = true
	result.Features["profile_validation"] = hasSandbox // sandbox-exec -n validates profiles
	result.Features["time_isolation"] = false          // not applicable on macOS
	result.Features["ipc_isolation"] = false           // not applicable on macOS
	result.Features["io_limit"] = false                // not applicable on macOS
	result.Features["landlock_filesystem"] = false     // Linux-only
	result.Features["landlock_layers"] = false         // Linux-only
	result.Features["apparmor_safer_exec"] = false     // Linux-only
	result.Features["proc_hidepid"] = false            // Linux-only

	return result
}

// Ensure imports are used
var _ = json.Marshal
var _ = bufio.Scanner{}

// registryDenyRule denies the workload every access to the run registry.
// Later rules win in a Seatbelt profile, so it follows the path grants.
func registryDenyRule() string {
	dir := registryDir()
	if resolved, err := filepath.EvalSymlinks(filepath.Dir(dir)); err == nil {
		dir = filepath.Join(resolved, filepath.Base(dir))
	}
	return fmt.Sprintf("(deny file-read* file-write* (subpath %q))\n", dir)
}
