package contract

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// SandboxEnvVar tells a program that it runs in the sandbox.
const SandboxEnvVar = "RUNNING_IN_SAFER_EXEC_SANDBOX"

// Host is what the engine knows about the run that a config does not say.
type Host struct {
	// GOOS is the platform, as runtime.GOOS names it.
	GOOS string
	// Cwd is the engine's working directory, which the command starts in when
	// the config names none.
	Cwd string
	// Executables are the paths under which the engine's own file is known.
	Executables []string
	// Path is the engine's PATH.
	Path string
}

// Dropped is a grant that was left out.
type Dropped struct {
	Path string `json:"path"`
	// Reason is "missing" or "hidden".
	Reason string `json:"reason"`
}

// The paths that a program needs on Linux to start. /etc and /dev are not
// granted as a whole.
var linuxReadPaths = []string{
	"/bin", "/sbin", "/usr", "/lib", "/lib64",
	// configuration of the dynamic linker
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
	// public certificates
	"/etc/ssl", "/etc/pki",
	// what OpenSSL and others may use, which their configuration includes on
	// Fedora, RHEL and their relatives; Node.js does not start without it
	"/etc/crypto-policies",
	// configuration of the system
	"/etc/alternatives", "/etc/os-release", "/etc/nsswitch.conf",
	// the standard devices
	"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
}

// linuxNetworkPaths are needed to resolve names, and granted only with a
// network.
var linuxNetworkPaths = []string{"/etc/resolv.conf", "/etc/hosts"}

// openbsdReadPaths are the programs and their data; the libraries and the few
// files of /etc are granted by the OpenBSD engine itself.
var openbsdReadPaths = []string{
	"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
	"/usr/libdata", "/usr/local/libdata", "/usr/local/libexec", "/usr/local/share",
	"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom",
}

// engineNames are the names under which safer-exec is installed.
var engineNames = []string{"safer-exec", "safer-exec-rt"}

var (
	hiddenPath        = regexp.MustCompile(`(^|/)\.[^/]+`)
	hiddenWindowsPath = regexp.MustCompile(`(^|[\\/])\.[^\\/]+`)
)

// CheckHost refuses what c asks for and this host cannot give: a path to
// protect that does not exist, which the command could then make itself, and a
// socket that is none.
func CheckHost(c *Config, goos string) error {
	for _, list := range []struct {
		field string
		paths []string
	}{{"readOnlyPaths", c.ReadOnlyPaths}, {"deniedPaths", c.DeniedPaths}} {
		for i, p := range list.paths {
			if !exists(p) {
				return refuse(index(list.field, i), "an existing path is expected")
			}
		}
	}
	if len(c.UnixSockets) > 0 && goos != "linux" && goos != "darwin" {
		return refuse("unixSockets", "cannot be granted on this platform")
	}
	for i, p := range c.UnixSockets {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&os.ModeSocket == 0 {
			return refuse(index("unixSockets", i), "a socket is expected")
		}
	}
	return nil
}

// below reports whether path is dir or lies in it, going by the names.
func below(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Apply adds to a parsed config what contract 2 has the engine do for every
// client, and returns the grants of the caller that it left out.
//
// The working directory and the base paths of the system become readable,
// grants of paths that do not exist are left out, as are hidden ones unless
// allowHidden is set, the sandbox cannot start safer-exec (except on Windows,
// where a container cannot make another one), and the environment is filtered.
func Apply(c *Config, h Host) []Dropped {
	var dropped []Dropped
	if c.WorkingDir == "" {
		c.WorkingDir = h.Cwd
	}
	hidden := hiddenPath
	if h.GOOS == "windows" {
		hidden = hiddenWindowsPath
	}
	exempt := c.HiddenReadPaths
	seenDrop := map[Dropped]bool{}
	drop := func(path, reason string) {
		d := Dropped{Path: path, Reason: reason}
		if !seenDrop[d] {
			seenDrop[d] = true
			dropped = append(dropped, d)
		}
	}
	// filter returns the grants that are kept. Only those of the caller are
	// reported as left out.
	filter := func(paths []string, keepHidden []string, report bool) []string {
		out := []string{}
		for _, p := range paths {
			if p == "" || slices.Contains(out, p) {
				continue
			}
			if _, err := os.Stat(p); err != nil {
				if report {
					drop(p, "missing")
				}
				continue
			}
			exempt := slices.Contains(keepHidden, p) ||
				slices.ContainsFunc(c.AllowHiddenBelow, func(dir string) bool { return below(p, dir) })
			if !c.AllowHidden && hidden.MatchString(p) && !exempt {
				if report {
					drop(p, "hidden")
				}
				continue
			}
			out = append(out, p)
		}
		return out
	}

	reads := filter(c.ReadPaths, exempt, true)
	var base []string
	if c.WorkingDir != "" && c.WorkingDir != "/" {
		base = append(base, c.WorkingDir)
	}
	switch h.GOOS {
	case "linux":
		base = append(base, linuxReadPaths...)
		if !c.DisableNetwork {
			base = append(base, linuxNetworkPaths...)
		}
	case "openbsd":
		base = append(base, openbsdReadPaths...)
	}
	add := func(paths []string) {
		for _, p := range paths {
			if !slices.Contains(reads, p) {
				reads = append(reads, p)
			}
		}
	}
	add(filter(base, exempt, false))
	add(filter(c.HiddenReadPaths, c.HiddenReadPaths, true))
	// Registry configuration files are mostly hidden. The engine keeps them
	// read-only.
	c.SettingsPaths = filter(c.SettingsPaths, c.SettingsPaths, true)
	add(c.SettingsPaths)
	c.UnixSockets = filter(c.UnixSockets, c.UnixSockets, true)
	add(c.UnixSockets)
	c.ReadPaths = reads
	c.WritePaths = filter(c.WritePaths, nil, true)

	if h.GOOS != "windows" {
		var blocked []string
		blocked = append(blocked, h.Executables...)
		for _, dir := range filepath.SplitList(h.Path) {
			if !filepath.IsAbs(dir) {
				continue
			}
			for _, name := range engineNames {
				if p := filepath.Join(dir, name); exists(p) {
					blocked = append(blocked, p)
				}
			}
		}
		for _, entry := range append(blocked, engineNames...) {
			if entry != "" && !slices.Contains(c.BlockExec, entry) {
				c.BlockExec = append(c.BlockExec, entry)
			}
		}
	}

	env := config.SanitizeEnv(c.Env, c.AllowEnvs, c.SettingsEnvs...)
	if env == nil {
		env = map[string]string{}
	}
	env[SandboxEnvVar] = "true"
	c.Env = env
	return dropped
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
