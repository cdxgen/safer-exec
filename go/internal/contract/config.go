// Package contract reads and applies contract 2 of the engine's config, which
// fails closed: a config that the engine does not understand in full starts
// nothing. The contract is described in contract/README.md at the root of the
// repository. Contract 1, the ExecConfig that unknown fields are ignored in,
// is read by the engine as before.
package contract

import (
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// Config is the config of contract 2.
type Config struct {
	config.ExecConfig

	// Contract is 2.
	Contract int `json:"contract"`
	// Stdin is "inherit" when the command reads the engine's stdin, and "null",
	// the default, when it reads end of file.
	Stdin string `json:"stdin,omitempty"`
	// ReportFile is a file that the caller made for the report.
	ReportFile string `json:"reportFile,omitempty"`
	// AcceptReduced names the protections that a strict run goes ahead without,
	// each a value of Acceptable.
	AcceptReduced []string `json:"acceptReduced,omitempty"`
	// HiddenReadPaths are read paths that are granted although they are hidden
	// and allowHidden is off, such as the folder of a runtime below the home
	// directory.
	HiddenReadPaths []string `json:"hiddenReadPaths,omitempty"`

	// AllowHiddenBelow names folders in which hidden files are treated as any
	// other: a grant that covers them opens them. It grants nothing itself.
	AllowHiddenBelow []string `json:"allowHiddenBelow,omitempty"`
	// ReadOnlyPaths stay read-only and DeniedPaths out of reach inside a grant
	// that covers them. They have to exist.
	ReadOnlyPaths []string `json:"readOnlyPaths,omitempty"`
	DeniedPaths   []string `json:"deniedPaths,omitempty"`
	// UnixSockets are the Unix sockets that the command can connect to.
	UnixSockets []string `json:"unixSockets,omitempty"`
	// ProxyPorts are the ports that the egress proxy connects to, which the
	// command itself cannot reach. Without them it is 80 and 443.
	ProxyPorts []int `json:"proxyPorts,omitempty"`
}

// engineOnly are fields of ExecConfig that the engine sets itself.
var engineOnly = []string{"inheritStdin", "configFilePath"}

// Acceptable are the names that acceptReduced can hold: limits of a platform
// that a caller can decide to live with. Every other missing protection makes a
// strict run end.
var Acceptable = []string{
	"host-filtering", "listen-address", "url-rules",
	"user-namespaces", "mount-namespace", "pid-namespace", "ipc-namespace", "network-namespace",
	"read-only-paths", "denied-paths", "unix-sockets",
}

// The closed sets of the fields that name a mode. The empty string is the
// field's default.
var (
	StdinModes      = []string{"", "null", "inherit"}
	ProtectSystem   = []string{"", "off", "strict", "full"}
	ProtectHome     = []string{"", "off", "read-only", "tmpfs"}
	CryptoProbeMode = []string{"", "tls-only", "operations"}
)

// Parse reads a config of contract 2. The error is a *FieldError.
func Parse(raw []byte) (*Config, error) {
	var c Config
	if err := decodeStrict(raw, &c, engineOnly); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	c.InheritStdin = c.Stdin == "inherit"
	return &c, nil
}

func (c *Config) validate() error {
	if c.Contract != 2 {
		return refuse("contract", "2 is expected")
	}
	if c.Cmd == "" {
		return refuse("cmd", "cmd is required")
	}
	if hasSeparator(c.Cmd) && !filepath.IsAbs(c.Cmd) {
		return refuse("cmd", "a name or an absolute path is expected")
	}

	for field, set := range map[string]struct {
		value   string
		allowed []string
	}{
		"stdin":           {c.Stdin, StdinModes},
		"protectSystem":   {c.ExecConfig.ProtectSystem, ProtectSystem},
		"protectHome":     {c.ExecConfig.ProtectHome, ProtectHome},
		"cryptoProbeMode": {c.ExecConfig.CryptoProbeMode, CryptoProbeMode},
	} {
		if !slices.Contains(set.allowed, set.value) {
			return refuse(field, "one of %s is expected", quoteList(set.allowed[1:]))
		}
	}
	for i, name := range c.AcceptReduced {
		if !slices.Contains(Acceptable, name) {
			return refuse(index("acceptReduced", i), "one of %s is expected", quoteList(Acceptable))
		}
	}

	// Lists of paths, which have to be absolute.
	for _, list := range []struct {
		field string
		paths []string
	}{
		{"readPaths", c.ReadPaths}, {"writePaths", c.WritePaths}, {"settingsPaths", c.SettingsPaths},
		{"hiddenReadPaths", c.HiddenReadPaths}, {"tmpOverlayPaths", c.TmpOverlayPaths},
		{"allowHiddenBelow", c.AllowHiddenBelow}, {"readOnlyPaths", c.ReadOnlyPaths},
		{"deniedPaths", c.DeniedPaths}, {"unixSockets", c.UnixSockets},
	} {
		for i, p := range list.paths {
			if !filepath.IsAbs(p) {
				return refuse(index(list.field, i), "an absolute path is expected")
			}
		}
	}
	// Single paths, which can be left out.
	for field, p := range map[string]string{
		"workingDir": c.WorkingDir, "reportFile": c.ReportFile, "traceTempDir": c.TraceTempDir,
		"policyFilePath": c.PolicyFilePath, "cbomOutputPath": c.CBOMOutputPath,
		"structuredOutputPath": c.StructuredOutputPath,
	} {
		if p != "" && !filepath.IsAbs(p) {
			return refuse(field, "an absolute path is expected")
		}
	}
	for i, l := range c.LockFiles {
		if !filepath.IsAbs(l.Path) {
			return refuse(index("lockFiles", i)+".path", "an absolute path is expected")
		}
	}
	for i, b := range c.BindFds {
		if !filepath.IsAbs(b.Target) {
			return refuse(index("bindFds", i)+".target", "an absolute path is expected")
		}
	}
	for i, f := range c.SeccompFilters {
		at := index("seccompFilters", i)
		set := 0
		for _, v := range []string{f.Program, f.Path, f.Policy} {
			if v != "" {
				set++
			}
		}
		if set != 1 {
			return refuse(at, "exactly one of program, path and policy is expected")
		}
		if f.Path != "" && !filepath.IsAbs(f.Path) {
			return refuse(at+".path", "an absolute path is expected")
		}
	}
	// allowExec and blockExec take names, paths and "*".
	for _, list := range []struct {
		field   string
		entries []string
	}{{"allowExec", c.AllowExec}, {"blockExec", c.BlockExec}} {
		for i, e := range list.entries {
			if e == "" || hasSeparator(e) && !filepath.IsAbs(e) {
				return refuse(index(list.field, i), `a program name, an absolute path or "*" is expected`)
			}
		}
	}
	for i, p := range c.AllowPorts {
		if p > 65535 {
			return refuse(index("allowPorts", i), "a port is expected")
		}
	}
	for i, p := range c.ProxyPorts {
		if p < 1 || p > 65535 {
			return refuse(index("proxyPorts", i), "a port is expected")
		}
	}
	if len(c.ProxyPorts) > 0 && !c.ProxyEgress {
		return refuse("proxyPorts", "needs proxyEgress")
	}
	for i, r := range c.AllowURLRules {
		if r.Port > 65535 {
			return refuse(index("allowURLRules", i)+".port", "a port is expected")
		}
	}
	for name := range c.Env {
		// Windows keeps variables such as "=C:" in its environment block.
		if name == "" || strings.Contains(name, "=") {
			return refuse("env", "%q is not the name of a variable", name)
		}
	}
	if c.ReportFd == 1 || c.ReportFd == 2 {
		return refuse("reportFd", "a descriptor above stderr is expected")
	}
	if c.ReportFd != 0 && c.ReportFile != "" {
		return refuse("reportFile", "cannot be given together with reportFd")
	}
	return nil
}

// hasSeparator reports whether s is written as a path and not as a name.
func hasSeparator(s string) bool {
	if runtime.GOOS == "windows" {
		return strings.ContainsAny(s, `/\:`)
	}
	return strings.Contains(s, "/")
}

func index(field string, i int) string {
	return field + "[" + strconv.Itoa(i) + "]"
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = strconv.Quote(v)
	}
	return strings.Join(quoted, ", ")
}
