// Package config merge utilities — policy file merge semantics.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// MergePolicies merges two PolicyFile values according to the canonical
// merge rules documented in the implementation plan. The "base" policy
// is the existing file on disk; "observed" is the newly learned policy.
//
// Merge rules:
//
//   - Slices (ReadPaths, WritePaths, AllowHosts, etc.): union, deduplicated
//   - AllowURLRules: union by (protocol,host,port,pathPrefix); methods unioned
//   - Env map: observed keys overwrite base keys
//   - Booleans (BlockFork, DisableNetwork): base OR observed (true wins)
//   - Resource limits: base wins if non-zero, else observed fills the gap
//   - Metadata (Name, Version, Description): base wins (preserve user metadata)
//   - Cmd, Args: observed (most recent run)
func MergePolicies(base, observed *PolicyFile) *PolicyFile {
	if base == nil {
		return observed
	}
	if observed == nil {
		return base
	}

	merged := &PolicyFile{}

	// Metadata — base wins (preserve user metadata)
	merged.Name = base.Name
	if merged.Name == "" {
		merged.Name = observed.Name
	}
	merged.Version = base.Version
	if merged.Version == "" {
		merged.Version = observed.Version
	}
	merged.Description = base.Description
	if merged.Description == "" {
		merged.Description = observed.Description
	}
	merged.Extends = base.Extends
	if merged.Extends == "" {
		merged.Extends = observed.Extends
	}

	merged.RegistrySettings = base.RegistrySettings
	if len(merged.RegistrySettings) == 0 {
		merged.RegistrySettings = observed.RegistrySettings
	}

	// Filesystem — union, dedup
	merged.ReadPaths = unionStrings(base.ReadPaths, observed.ReadPaths)
	merged.WritePaths = unionStrings(base.WritePaths, observed.WritePaths)

	// Network — union, dedup
	merged.AllowHosts = unionStrings(base.AllowHosts, observed.AllowHosts)
	merged.AllowIPs = unionStrings(base.AllowIPs, observed.AllowIPs)
	merged.AllowPorts = unionInts(base.AllowPorts, observed.AllowPorts)
	merged.AllowListen = unionStrings(base.AllowListen, observed.AllowListen)
	merged.AllowURLRules = mergeURLRules(base.AllowURLRules, observed.AllowURLRules)
	merged.DisableNetwork = base.DisableNetwork || observed.DisableNetwork
	merged.AllowLoopback = base.AllowLoopback || observed.AllowLoopback

	// Environment — merge maps; observed keys overwrite base keys
	if len(base.Env) > 0 || len(observed.Env) > 0 {
		merged.Env = make(map[string]string)
		for k, v := range base.Env {
			merged.Env[k] = v
		}
		for k, v := range observed.Env {
			merged.Env[k] = v
		}
	}
	merged.EnvVars = unionStrings(base.EnvVars, observed.EnvVars)

	// Exec / fork controls
	merged.AllowExec = unionStrings(base.AllowExec, observed.AllowExec)
	merged.BlockExec = unionStrings(base.BlockExec, observed.BlockExec)
	merged.BlockFork = base.BlockFork || observed.BlockFork

	// Resource limits — base wins if non-zero, else observed
	merged.MaxMemoryMB = pickNonZero(base.MaxMemoryMB, observed.MaxMemoryMB)
	merged.MaxCPUCores = pickNonZeroFloat(base.MaxCPUCores, observed.MaxCPUCores)
	merged.MaxProcesses = pickNonZero(base.MaxProcesses, observed.MaxProcesses)
	merged.MaxReadIOPS = pickNonZero(base.MaxReadIOPS, observed.MaxReadIOPS)
	merged.MaxWriteIOPS = pickNonZero(base.MaxWriteIOPS, observed.MaxWriteIOPS)
	merged.MaxReadBps = pickNonZeroInt64(base.MaxReadBps, observed.MaxReadBps)
	merged.MaxWriteBps = pickNonZeroInt64(base.MaxWriteBps, observed.MaxWriteBps)
	merged.TimeoutMs = pickNonZero(base.TimeoutMs, observed.TimeoutMs)

	// Observability — base OR observed
	merged.TraceExec = base.TraceExec || observed.TraceExec
	merged.EnableAudit = base.EnableAudit || observed.EnableAudit

	// Cryptographic Controls
	// AllowCrypto: default is true, if either restricts it (explicitly false), then false wins.
	// However, if one is unset (false) but the other is true, we should preserve the explicit user policy.
	// Since boolean defaults to false in Go, let's treat false as restricted ONLY if it was explicitly configured or if we implement it as "true unless disabled".
	// For simplicity: merged AllowCrypto is base.AllowCrypto && observed.AllowCrypto if they are both configured.
	// Since boolean zero value is false, if they are unconfigured, they default to false but conceptually mean "unrestricted".
	// Let's implement OR/AND logically:
	merged.AllowCrypto = base.AllowCrypto || observed.AllowCrypto
	merged.BlockCrypto = base.BlockCrypto || observed.BlockCrypto
	merged.BlockCryptoEntropy = base.BlockCryptoEntropy || observed.BlockCryptoEntropy
	merged.DetectFIPS = base.DetectFIPS || observed.DetectFIPS
	merged.StrictFIPS = base.StrictFIPS || observed.StrictFIPS
	merged.FIPSDetected = base.FIPSDetected || observed.FIPSDetected

	// Advanced Controls
	merged.AllowGPU = base.AllowGPU || observed.AllowGPU
	merged.BlockTPM = base.BlockTPM || observed.BlockTPM
	merged.SpoofAntiVM = base.SpoofAntiVM || observed.SpoofAntiVM
	merged.TraceLibraries = base.TraceLibraries || observed.TraceLibraries
	merged.GPUUsed = base.GPUUsed || observed.GPUUsed
	merged.TPMUsed = base.TPMUsed || observed.TPMUsed
	merged.AntiVMActive = base.AntiVMActive || observed.AntiVMActive

	// Hardening controls — restrictive flags OR together (any layer that
	// turns one on wins); AllowWritableDylibLoad is a relaxation, so it only
	// holds when both layers permit it.
	merged.BlockInterpreters = base.BlockInterpreters || observed.BlockInterpreters
	merged.DenyPersistenceWrites = base.DenyPersistenceWrites || observed.DenyPersistenceWrites
	merged.NoDefaultTmp = base.NoDefaultTmp || observed.NoDefaultTmp
	merged.BlockJIT = base.BlockJIT || observed.BlockJIT
	merged.AllowWritableDylibLoad = base.AllowWritableDylibLoad && observed.AllowWritableDylibLoad
	// AllowSecurityServices exposes securityd/opendirectoryd, so it is a
	// relaxation too: both layers must ask for it.
	merged.AllowSecurityServices = base.AllowSecurityServices && observed.AllowSecurityServices
	merged.ProxyEgress = base.ProxyEgress || observed.ProxyEgress
	// Consent to host-ACL mutation is a relaxation: both layers must grant it.
	merged.WindowsAllowDaclMutation = base.WindowsAllowDaclMutation && observed.WindowsAllowDaclMutation
	merged.WindowsBlockWin32k = base.WindowsBlockWin32k || observed.WindowsBlockWin32k

	// Linux hardening round-trip — opt-in hardening ORs together; escape
	// hatches (AllowChrootFallback weakens pivot_root fail-closed) require
	// both layers to permit them.
	merged.TmpOverlayPaths = unionStrings(base.TmpOverlayPaths, observed.TmpOverlayPaths)
	merged.SeccompFilters = mergeSeccompFilters(base.SeccompFilters, observed.SeccompFilters)
	merged.UseReaper = base.UseReaper || observed.UseReaper
	merged.ProcHardening = base.ProcHardening || observed.ProcHardening
	merged.SubmountEnforce = base.SubmountEnforce || observed.SubmountEnforce
	merged.DieWithParent = base.DieWithParent || observed.DieWithParent
	merged.NewSession = base.NewSession || observed.NewSession
	merged.SetUpDev = base.SetUpDev || observed.SetUpDev
	merged.BindUseFd = base.BindUseFd || observed.BindUseFd
	merged.AllowUserns = base.AllowUserns || observed.AllowUserns
	merged.AllowChrootFallback = base.AllowChrootFallback && observed.AllowChrootFallback
	merged.AllowEnvs = unionStrings(base.AllowEnvs, observed.AllowEnvs)

	// HTTP access — union, deduplicated by (method, host, path) key.
	merged.HTTPAccess = mergeHTTPAccess(base.HTTPAccess, observed.HTTPAccess)

	// Crypto — union, deduplicated
	merged.CryptoCiphers = mergeCiphers(base.CryptoCiphers, observed.CryptoCiphers)
	merged.CryptoLibraries = mergeLibraries(base.CryptoLibraries, observed.CryptoLibraries)
	merged.CryptoOperations = mergeCryptoOps(base.CryptoOperations, observed.CryptoOperations)

	// Informational — observed (most recent run)
	merged.Cmd = observed.Cmd
	merged.Args = observed.Args

	return merged
}

// mergeSeccompFilters unions two stacked-filter lists, deduplicating by the
// kafel policy string (the only form the learner persists; base64 programs
// and file paths are kept as-is and deduplicated verbatim).
func mergeSeccompFilters(a, b []SeccompFilterSpec) []SeccompFilterSpec {
	seen := make(map[string]bool)
	var result []SeccompFilterSpec
	for _, f := range append(a, b...) {
		key := f.Policy
		if key == "" {
			key = "program:" + f.Program
		}
		if key == "" {
			key = "path:" + f.Path
		}
		if !seen[key] {
			seen[key] = true
			result = append(result, f)
		}
	}
	if result == nil {
		result = []SeccompFilterSpec{}
	}
	return result
}

// OverlayExecConfigToPolicy copies the hardening and isolation flags the run
// was configured with onto a freshly learned policy so they survive the
// Discover -> Refine -> Iterate -> Deploy loop: without this, `--learn`
// output would silently drop controls like blockJIT or proxyEgress that the
// observed run itself had enabled. Only opt-in (non-default-true) flags are
// copied; boolean zero values are left untouched.
func OverlayExecConfigToPolicy(cfg ExecConfig, policy *PolicyFile) *PolicyFile {
	if policy == nil {
		return policy
	}
	if cfg.BlockInterpreters {
		policy.BlockInterpreters = true
	}
	if cfg.DenyPersistenceWrites {
		policy.DenyPersistenceWrites = true
	}
	if cfg.NoDefaultTmp {
		policy.NoDefaultTmp = true
	}
	if cfg.BlockJIT {
		policy.BlockJIT = true
	}
	if cfg.ProxyEgress {
		policy.ProxyEgress = true
	}
	// WindowsAllowDaclMutation is deliberately not overlaid: it is consent
	// given for one run on one host, and a learned policy carrying it would
	// apply it silently wherever the file is used next. Set it in the policy
	// file by hand when that is the intent.
	if cfg.WindowsBlockWin32k {
		policy.WindowsBlockWin32k = true
	}
	if cfg.TraceExec {
		policy.TraceExec = true
	}
	if cfg.EnableAudit {
		policy.EnableAudit = true
	}
	if cfg.UseReaper {
		policy.UseReaper = true
	}
	if cfg.ProcHardening {
		policy.ProcHardening = true
	}
	if cfg.SubmountEnforce {
		policy.SubmountEnforce = true
	}
	if cfg.DieWithParent {
		policy.DieWithParent = true
	}
	if cfg.NewSession {
		policy.NewSession = true
	}
	if cfg.SetUpDev {
		policy.SetUpDev = true
	}
	if cfg.BindUseFd {
		policy.BindUseFd = true
	}
	if cfg.AllowUserns {
		policy.AllowUserns = true
	}
	if cfg.AllowChrootFallback {
		policy.AllowChrootFallback = true
	}
	if len(cfg.TmpOverlayPaths) > 0 {
		policy.TmpOverlayPaths = unionStrings(policy.TmpOverlayPaths, cfg.TmpOverlayPaths)
	}
	if len(cfg.SeccompFilters) > 0 {
		var fromCfg []SeccompFilterSpec
		for _, f := range cfg.SeccompFilters {
			// Persist only kafel policy strings — base64 blobs and host file
			// paths are not portable across machines.
			if f.Policy != "" {
				fromCfg = append(fromCfg, SeccompFilterSpec{Policy: f.Policy})
			}
		}
		policy.SeccompFilters = mergeSeccompFilters(policy.SeccompFilters, fromCfg)
	}
	if len(cfg.AllowEnvs) > 0 {
		policy.AllowEnvs = unionStrings(policy.AllowEnvs, cfg.AllowEnvs)
	}
	if cfg.PrivateTmp {
		policy.PrivateTmp = true
	}
	if cfg.MapToTargetUid {
		policy.MapToTargetUid = true
	}
	if cfg.ProtectSystem != "" && cfg.ProtectSystem != "off" {
		policy.ProtectSystem = cfg.ProtectSystem
	}
	if cfg.ProtectHome != "" && cfg.ProtectHome != "off" {
		policy.ProtectHome = cfg.ProtectHome
	}
	return policy
}

// WritePolicyFile atomically writes a PolicyFile as JSON to the given path.
// It writes to a temporary sibling file first, then renames it to avoid
// corrupting the policy file on crash.
func WritePolicyFile(path string, policy *PolicyFile) error {
	data, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}

	// Write to a .tmp sibling file, then rename atomically
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("write temp policy file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		// Clean up temp file on rename failure
		os.Remove(tmpPath)
		return fmt.Errorf("rename policy file: %w", err)
	}
	return nil
}

// ReadPolicyFile reads and parses a PolicyFile from disk.
func ReadPolicyFile(path string) (*PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file: %w", err)
	}
	var policy PolicyFile
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("parse policy file: %w", err)
	}
	return &policy, nil
}

// --- helper functions ---

// unionStrings returns the sorted, deduplicated union of two string slices.
func unionStrings(a, b []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range a {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	for _, s := range b {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	sort.Strings(result)
	if result == nil {
		result = []string{}
	}
	return result
}

// unionInts returns the sorted, deduplicated union of two int slices.
func unionInts(a, b []int) []int {
	seen := make(map[int]bool)
	var result []int
	for _, n := range a {
		if !seen[n] {
			seen[n] = true
			result = append(result, n)
		}
	}
	for _, n := range b {
		if !seen[n] {
			seen[n] = true
			result = append(result, n)
		}
	}
	sort.Ints(result)
	if result == nil {
		result = []int{}
	}
	return result
}

// pickNonZero returns a if a != 0, else b.
func pickNonZero(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

// pickNonZeroFloat returns a if a != 0, else b.
func pickNonZeroFloat(a, b float64) float64 {
	if a != 0 {
		return a
	}
	return b
}

// pickNonZeroInt64 returns a if a != 0, else b.
func pickNonZeroInt64(a, b int64) int64 {
	if a != 0 {
		return a
	}
	return b
}

// mergeHTTPAccess returns the union of two HTTPAccessEntry slices, deduplicated
// by (method, protocol, host, port, path). Source and PID from the first occurrence are kept.
func mergeHTTPAccess(a, b []HTTPAccessEntry) []HTTPAccessEntry {
	type key struct {
		method, protocol, host string
		port                   int
		path                   string
	}
	seen := make(map[key]bool)
	var result []HTTPAccessEntry
	for _, e := range append(a, b...) {
		k := key{e.Method, e.Protocol, e.Host, e.Port, e.Path}
		if !seen[k] {
			seen[k] = true
			result = append(result, e)
		}
	}
	if result == nil {
		result = []HTTPAccessEntry{}
	}
	return result
}

// mergeURLRules returns the union of two AllowURLRule slices, deduplicated by
// (protocol, host, port, pathPrefix). Methods are unioned per matching group.
func mergeURLRules(a, b []AllowURLRule) []AllowURLRule {
	type key struct {
		protocol, host, pathPrefix string
		port                       int
	}
	type entry struct {
		rule    AllowURLRule
		idx     int
		methods map[string]bool
	}

	seen := make(map[key]*entry)
	var order []key

	for _, r := range append(a, b...) {
		k := key{r.Protocol, r.Host, r.PathPrefix, r.Port}
		if e, ok := seen[k]; ok {
			// Union methods
			for _, m := range r.Methods {
				e.methods[m] = true
			}
		} else {
			methods := make(map[string]bool)
			for _, m := range r.Methods {
				methods[m] = true
			}
			seen[k] = &entry{rule: r, idx: len(order), methods: methods}
			order = append(order, k)
		}
	}

	result := make([]AllowURLRule, len(order))
	for _, k := range order {
		e := seen[k]
		rule := e.rule
		ms := make([]string, 0, len(e.methods))
		for m := range e.methods {
			ms = append(ms, m)
		}
		sort.Strings(ms)
		rule.Methods = ms
		result[e.idx] = rule
	}
	return result
}

// mergeCiphers returns the union of two CipherInfo slices, deduplicated by
// (Name, IANAID, Protocol, Group).
func mergeCiphers(a, b []CipherInfo) []CipherInfo {
	type key struct {
		name            string
		ianaID          uint16
		protocol, group string
	}
	seen := make(map[key]bool)
	var result []CipherInfo
	for _, c := range append(a, b...) {
		k := key{c.Name, c.IANAID, c.Protocol, c.Group}
		if !seen[k] {
			seen[k] = true
			result = append(result, c)
		}
	}
	if result == nil {
		result = []CipherInfo{}
	}
	return result
}

// mergeLibraries returns the union of two CryptoLibrary slices, deduplicated by (Name, Version).
func mergeLibraries(a, b []CryptoLibrary) []CryptoLibrary {
	type key struct {
		name    string
		version string
	}
	seen := make(map[key]bool)
	var result []CryptoLibrary
	for _, lib := range append(a, b...) {
		k := key{lib.Name, lib.Version}
		if !seen[k] {
			seen[k] = true
			result = append(result, lib)
		}
	}
	if result == nil {
		result = []CryptoLibrary{}
	}
	return result
}

// mergeCryptoOps returns the union of two CryptoOperation slices, deduplicated by (Type, Algorithm, Library).
func mergeCryptoOps(a, b []CryptoOperation) []CryptoOperation {
	type key struct {
		opType    string
		algorithm string
		library   string
	}
	seen := make(map[key]bool)
	var result []CryptoOperation
	for _, op := range append(a, b...) {
		k := key{op.Type, op.Algorithm, op.Library}
		if !seen[k] {
			seen[k] = true
			result = append(result, op)
		}
	}
	if result == nil {
		result = []CryptoOperation{}
	}
	return result
}

// AddProxyTargets allows the targets a recording egress proxy forwarded, given
// as "host:port", and reports whether it allowed any. Host-local addresses are
// left out.
//
// Without allPorts the ports are left out when the policy works without them:
// it lists none, and the targets use 80 and 443, which are allowed by default.
// Linux needs that, as it lets a command connect to its allowed ports directly,
// past the proxy that checks the hosts.
func AddProxyTargets(policy *PolicyFile, targets []string, allPorts bool) bool {
	var ports []int
	named := allPorts || len(policy.AllowPorts) > 0
	for _, target := range targets {
		host, number, err := net.SplitHostPort(target)
		port, portErr := strconv.Atoi(number)
		if err != nil || portErr != nil || host == "" || port <= 0 || port > 65535 {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			policy.AllowIPs = append(policy.AllowIPs, ip.String())
		} else {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
			if host == "localhost" || strings.HasSuffix(host, ".localhost") {
				continue
			}
			policy.AllowHosts = append(policy.AllowHosts, host)
		}
		ports = append(ports, port)
		named = named || (port != 80 && port != 443)
	}
	if len(ports) == 0 {
		return false
	}
	if named {
		policy.AllowPorts = append(policy.AllowPorts, ports...)
	}
	slices.Sort(policy.AllowHosts)
	policy.AllowHosts = slices.Compact(policy.AllowHosts)
	slices.Sort(policy.AllowIPs)
	policy.AllowIPs = slices.Compact(policy.AllowIPs)
	slices.Sort(policy.AllowPorts)
	policy.AllowPorts = slices.Compact(policy.AllowPorts)
	return true
}
