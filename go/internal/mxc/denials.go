package mxc

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// DenialReport is the actionable report MXC writes for captureDenials: one
// entry per distinct (resource, accessType) the policy did not grant.
type DenialReport struct {
	Denials []Denial      `json:"denials"`
	Summary DenialSummary `json:"summary"`
}

// Denial is one denied (or, in permissive mode, allowed-and-recorded) access.
type Denial struct {
	// Resource is an absolute path for files, a capability name for
	// capabilities and the raw identifier otherwise.
	Resource string `json:"resource"`
	// ResourceType is one of file, ui, network, capability, other.
	ResourceType string `json:"resourceType"`
	// AccessType is one of read, write, execute, unknown.
	AccessType string `json:"accessType"`
	PID        uint32 `json:"pid"`
	Filetime   string `json:"filetime"`
	// Startup marks a write to a DLL of the Windows directory that Windows also
	// reports while a program starts, so that it may not be the command's doing.
	Startup bool `json:"-"`
}

// DenialSummary is the report summary.
type DenialSummary struct {
	ExitCode                 int64 `json:"exitCode"`
	TotalDenials             int   `json:"totalDenials"`
	DeniedResourcesTruncated bool  `json:"deniedResourcesTruncated"`
}

// ReadDenialReport parses a denial report file.
func ReadDenialReport(path string) (*DenialReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r DenialReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parse denial report %s: %w", path, err)
	}
	return &r, nil
}

// VerboseSibling returns the path of the redacted verbose report MXC writes
// next to an actionable report ("denials.<id>.json" ->
// "denials.<id>.verbose.json").
func VerboseSibling(path string) string {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		return path[:len(path)-len(".json")] + ".verbose.json"
	}
	return path + ".verbose.json"
}

// IsBaselineNoise reports whether a denial is one every console process
// produces while starting inside a BaseContainer, independent of what the
// workload does: a write-intent open of %SystemRoot% itself, a read of the
// per-user console settings key, and the Win32k GUI conversion that the UI
// lockdown refuses. Reporting them on every run would only bury real findings.
func IsBaselineNoise(d Denial, systemRoot string) bool {
	switch d.ResourceType {
	case "ui":
		return d.Resource == "ConvertToGui"
	case "other":
		r := strings.ToUpper(d.Resource)
		return strings.HasPrefix(r, `\REGISTRY\USER\`) && strings.HasSuffix(r, `\CONSOLE`)
	case "file":
		return d.AccessType == "write" && systemRoot != "" &&
			WinIsAbs(d.Resource) && WinEqual(d.Resource, systemRoot)
	}
	return false
}

// WithoutBaseline returns a copy of the report without baseline noise.
//
// Windows refuses every program in a BaseContainer one write check while it
// starts, and MXC names it after the DLL that was loaded last: KERNEL32.DLL,
// IMM32.DLL or Wldp.dll, depending on the program and the Windows build. MXC
// lists a resource once for all processes, so a real attempt to write to that
// DLL is merged into the same entry. checks, the result of ReadWriteChecks,
// tells the two apart where that is possible: the entry is dropped when no
// process was refused more than its startup check, kept as it is when it is the
// only file named for more checks than that, and otherwise kept with Startup
// set.
func (r *DenialReport) WithoutBaseline(systemRoot string, checks map[uint32]int) *DenialReport {
	if r == nil {
		return nil
	}
	out := &DenialReport{Summary: r.Summary}
	first := make(map[uint32]int) // PID to the index of its earliest write in out
	files := make(map[uint32]int) // PID to the number of files it was refused to write
	named := 0                    // files any process was refused to write
	for _, d := range r.Denials {
		if IsBaselineNoise(d, systemRoot) {
			if d.ResourceType == "file" {
				// Its write check is among those that are counted.
				named++
			}
			continue
		}
		if d.ResourceType == "file" && d.AccessType == "write" {
			named++
			files[d.PID]++
			if i, ok := first[d.PID]; !ok || earlier(d, out.Denials[i]) {
				first[d.PID] = len(out.Denials)
			}
		}
		out.Denials = append(out.Denials, d)
	}
	most := 0
	for _, n := range checks {
		most = max(most, n)
	}
	complete := !r.Summary.DeniedResourcesTruncated
	drop := make(map[int]bool)
	for pid, i := range first {
		switch {
		case !isSystemDLL(out.Denials[i].Resource, systemRoot):
		case complete && most == 1 && files[pid] == 1:
			drop[i] = true
		case complete && most > 1 && named == 1:
			// Some process was refused more than its startup check, and this
			// is the only file it can have been.
		default:
			out.Denials[i].Startup = true
		}
	}
	kept := out.Denials[:0]
	for i, d := range out.Denials {
		if !drop[i] {
			kept = append(kept, d)
		}
	}
	out.Denials = kept
	out.Summary.TotalDenials = len(out.Denials)
	return out
}

// isSystemDLL reports whether path is a DLL inside systemRoot.
func isSystemDLL(path, systemRoot string) bool {
	return systemRoot != "" && WinIsAbs(path) && WinHasPrefix(path, systemRoot) &&
		strings.HasSuffix(strings.ToLower(path), ".dll")
}

// earlier reports whether a was recorded before b. A Filetime is a decimal
// count of 100 ns intervals.
func earlier(a, b Denial) bool {
	x, errX := strconv.ParseUint(a.Filetime, 10, 64)
	y, errY := strconv.ParseUint(b.Filetime, 10, 64)
	return errX == nil && errY == nil && x < y
}

// ReadWriteChecks returns how many write checks on files each process was
// refused, from the verbose report. That report has the names removed, but
// unlike the denial report it counts repeated checks.
func ReadWriteChecks(path string) (map[uint32]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var report struct {
		Signatures []struct {
			Signature struct {
				Reason       string `json:"reason"`
				PID          uint32 `json:"pid"`
				AccessType   string `json:"accessType"`
				ResourceType string `json:"resourceType"`
			} `json:"signature"`
			Count int `json:"count"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse verbose denial report %s: %w", path, err)
	}
	checks := make(map[uint32]int)
	for _, s := range report.Signatures {
		if s.Signature.Reason == "actionable" && s.Signature.ResourceType == "file" && s.Signature.AccessType == "write" {
			checks[s.Signature.PID] += s.Count
		}
	}
	return checks, nil
}

// startupDetail explains an entry with Startup set.
const startupDetail = "Windows also reports this file while a program starts, so the command may not have tried to write to it"

// auditType maps a denial onto safer-exec's audit/dry-run vocabulary.
func auditType(d Denial) string {
	switch d.ResourceType {
	case "file":
		switch d.AccessType {
		case "read":
			return "file-read"
		case "write":
			return "file-write"
		case "execute":
			return "process-exec"
		default:
			return "file-access"
		}
	case "network":
		return "network-outbound"
	case "capability":
		return "capability"
	case "ui":
		return "ui"
	default:
		return "other"
	}
}

// AuditEntries converts the report into safer-exec audit entries.
func (r *DenialReport) AuditEntries() []config.AuditEntry {
	if r == nil {
		return nil
	}
	out := make([]config.AuditEntry, 0, len(r.Denials))
	for _, d := range r.Denials {
		if d.Resource == "" {
			continue
		}
		detail := fmt.Sprintf("violation detected at %s", d.Resource)
		if d.ResourceType == "capability" {
			detail = fmt.Sprintf("container capability %s was not granted", d.Resource)
		}
		if d.Startup {
			detail += "; " + startupDetail
		}
		out = append(out, config.AuditEntry{Type: auditType(d), Target: d.Resource, Detail: detail})
	}
	return out
}

// DryRunEvents converts the report into dry-run events.
func (r *DenialReport) DryRunEvents() []config.DryRunEvent {
	if r == nil {
		return nil
	}
	out := make([]config.DryRunEvent, 0, len(r.Denials))
	for _, d := range r.Denials {
		if d.Resource == "" {
			continue
		}
		ev := config.DryRunEvent{Type: auditType(d)}
		if d.Startup {
			ev.Detail = startupDetail
		}
		switch d.ResourceType {
		case "file":
			ev.Path = d.Resource
		case "network":
			host, port := splitHostPort(d.Resource)
			ev.Target, ev.Port = host, port
		default:
			ev.Target = d.Resource
		}
		out = append(out, ev)
	}
	return out
}

func splitHostPort(s string) (string, int) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}
	port, _ := strconv.Atoi(p)
	return h, port
}

// containerProfileMarker identifies paths inside the per-run container
// profile (its private TEMP/LOCALAPPDATA), which never belong in a policy.
const containerProfileMarker = `\packages\sandbox.{`

// LearnInput carries what a learning run observed.
type LearnInput struct {
	Cmd  string
	Args []string
	// Report is the learning run's denial report.
	Report *DenialReport
	// Plan is the plan the learning run executed; its grants were in effect
	// and therefore never appear in Report.
	Plan *Plan
	// ProxyTargets are "host:port" egress targets the learning proxy saw.
	ProxyTargets []string
	// NetworkDisabled reports whether the learning run had no network.
	NetworkDisabled bool
	// Forbidden are locations no learned grant may reach (the engine's run
	// directories, MXC's state); anything inside them is dropped.
	Forbidden []string
}

// LearnPolicy builds a policy from a learning run: the grants the run already
// had plus every recorded access, collapsed to minimal path sets, and the
// hostnames and ports the egress proxy observed.
//
// The workload chooses what it touches, so a learned grant must not be
// broader than a person would write by hand. Recorded paths are dropped when
// they are spelled through an alias that hides what they name (a UNC or
// device path, an 8.3 short name, trailing dots or spaces, a stream), when
// they are or contain a broad root (the user profile and its AppData roots,
// the Users directory, Program Files, ProgramData), and when they fall inside
// %SystemRoot% or a Forbidden path; writes are also never learned for a
// persistence location or a directory above one. Host-local
// network targets are never learned.
func LearnPolicy(in LearnInput) *config.PolicyFile {
	policy := &config.PolicyFile{
		Cmd:        in.Cmd,
		Args:       in.Args,
		ReadPaths:  []string{},
		WritePaths: []string{},
		AllowHosts: []string{},
		AllowIPs:   []string{},
		AllowPorts: []int{},
	}
	var reads, writes, anchors, pathDirs []string
	systemRoot := ""
	var broad, forbidden, noWrite []string
	forbidden = append(forbidden, in.Forbidden...)
	if in.Plan != nil {
		reads = append(reads, in.Plan.ReadPaths...)
		writes = append(writes, in.Plan.WritePaths...)
		anchors = append(anchors, in.Plan.Cwd, WinDir(in.Plan.Program))
		systemRoot = in.Plan.SystemRoot
		env := ParseEnviron(in.Plan.Request.Process.Env)
		broad = broadRoots(env)
		noWrite = persistencePaths(env, "")
		if pathList, ok := env.Get("PATH"); ok {
			for _, dir := range SplitPathList(pathList) {
				if WinIsAbs(dir) {
					pathDirs = append(pathDirs, WinClean(dir))
				}
			}
		}
	}
	anchors = append(anchors, reads...)
	anchors = append(anchors, writes...)

	type observed struct {
		path  string
		dir   bool
		write bool
	}
	var seen []observed
	if in.Report != nil {
		for _, d := range in.Report.Denials {
			if d.ResourceType != "file" || !WinIsAbs(d.Resource) || IsBaselineNoise(d, systemRoot) {
				continue
			}
			if aliasedPath(d.Resource) {
				continue
			}
			path := WinClean(d.Resource)
			switch {
			case strings.Contains(strings.ToLower(path), containerProfileMarker):
				// The container's private profile (TEMP, LOCALAPPDATA).
				continue
			case WinIsVolumeRoot(path):
				// Volume-root grants do not cascade and are never needed.
				continue
			case systemRoot != "" && WinHasPrefix(path, systemRoot):
				// The Windows directory is readable without a grant and must
				// never be granted for writing.
				continue
			case slices.ContainsFunc(broad, func(b string) bool { return WinHasPrefix(b, path) }):
				// A broad root itself, or an ancestor of one.
				continue
			case coveredBy(path, forbidden):
				continue
			case d.AccessType == "write" && (coveredBy(path, noWrite) || isAncestorOfAny(path, noWrite)):
				// Reading .npmrc is ordinary; learning write access to it, or
				// to a directory above it, is how persistence gets planted.
				continue
			}
			seen = append(seen, observed{
				path:  path,
				dir:   strings.HasSuffix(d.Resource, `\`) || strings.HasSuffix(d.Resource, "/"),
				write: d.AccessType == "write",
			})
		}
	}
	for _, o := range seen {
		if o.write {
			writes = append(writes, o.path)
			anchors = append(anchors, o.path)
		} else if !o.dir {
			anchors = append(anchors, o.path)
		}
	}
	for _, o := range seen {
		if o.write || !o.dir {
			if !o.write {
				reads = append(reads, o.path)
			}
			continue
		}
		// A read of a directory is learned only when it is not path-resolution
		// noise: opening the ancestors of a working path, or a shell probing
		// each PATH entry for a command, would otherwise turn into recursive
		// grants over whole profile trees.
		if isAncestorOfAny(o.path, anchors) || containsPath(pathDirs, o.path) {
			continue
		}
		reads = append(reads, o.path)
	}
	policy.WritePaths = collapsePaths(writes, nil)
	policy.ReadPaths = collapsePaths(reads, policy.WritePaths)

	if in.NetworkDisabled {
		policy.DisableNetwork = true
		return policy
	}
	hosts := map[string]bool{}
	ips := map[string]bool{}
	ports := map[int]bool{}
	for _, t := range in.ProxyTargets {
		h, port := splitHostPort(t)
		if h == "" || port <= 0 || port > 65535 {
			// The proxy records host:port authorities only.
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			ips[ip.String()] = true
		} else {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			if h == "localhost" || strings.HasSuffix(h, ".localhost") {
				continue
			}
			hosts[h] = true
		}
		if port > 0 {
			ports[port] = true
		}
	}
	for h := range hosts {
		policy.AllowHosts = append(policy.AllowHosts, h)
	}
	for ip := range ips {
		policy.AllowIPs = append(policy.AllowIPs, ip)
	}
	for port := range ports {
		policy.AllowPorts = append(policy.AllowPorts, port)
	}
	sort.Strings(policy.AllowHosts)
	sort.Strings(policy.AllowIPs)
	sort.Ints(policy.AllowPorts)
	if len(hosts) > 0 || len(ips) > 0 {
		// Hostnames are enforced at CONNECT time only through the proxy.
		policy.ProxyEgress = true
	}
	return policy
}

// broadRoots are directories too broad to learn as grants: the user profile
// and its AppData roots, the directory holding all profiles, Program Files
// and ProgramData. A learned path equal to one of them, or above one, is
// dropped; narrower paths inside them are still learned.
func broadRoots(env *EnvSet) []string {
	var out []string
	for _, name := range []string{"USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA", "PUBLIC"} {
		if v, ok := env.Get(name); ok && WinIsAbs(v) {
			out = appendUniquePath(out, WinClean(v))
		}
	}
	if v, ok := env.Get("USERPROFILE"); ok && WinIsAbs(v) && !WinIsVolumeRoot(WinDir(WinClean(v))) {
		out = appendUniquePath(out, WinDir(WinClean(v)))
	}
	return out
}

// aliasedPath reports whether a recorded path is spelled in a form whose
// meaning the lexical checks above cannot see: a UNC, device or \\?\ path
// (\\localhost\C$\Windows is C:\Windows), an alternate data stream, a
// component with trailing dots or spaces (C:\Windows. is C:\Windows), or an
// 8.3 short name (C:\PROGRA~1).
func aliasedPath(raw string) bool {
	s := strings.ReplaceAll(raw, "/", `\`)
	if strings.HasPrefix(s, `\\`) || IsDevicePath(s) {
		return true
	}
	if i := strings.LastIndexByte(s, ':'); i != 1 {
		return true
	}
	for _, part := range strings.Split(strings.TrimRight(s[2:], `\`), `\`) {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || shortNameComponent(part) {
			return true
		}
	}
	return false
}

// shortNameComponent matches the NAME~N[.EXT] shape of generated 8.3 names.
func shortNameComponent(part string) bool {
	base, _, _ := strings.Cut(part, ".")
	i := strings.LastIndexByte(base, '~')
	if i <= 0 || i == len(base)-1 || len(base) > 8 {
		return false
	}
	for _, r := range base[i+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isAncestorOfAny reports whether dir is a strict ancestor of any path.
func isAncestorOfAny(dir string, paths []string) bool {
	for _, p := range paths {
		if p != "" && !WinEqual(p, dir) && WinHasPrefix(p, dir) {
			return true
		}
	}
	return false
}

// collapsePaths de-duplicates paths case-insensitively and drops every path
// already covered by another entry or by one of the cover paths.
func collapsePaths(paths, cover []string) []string {
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		if WinIsAbs(p) {
			clean = append(clean, WinClean(p))
		}
	}
	sort.Slice(clean, func(i, j int) bool {
		if len(clean[i]) != len(clean[j]) {
			return len(clean[i]) < len(clean[j])
		}
		return strings.ToLower(clean[i]) < strings.ToLower(clean[j])
	})
	out := []string{}
	for _, p := range clean {
		if coveredBy(p, out) || coveredBy(p, cover) {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}
