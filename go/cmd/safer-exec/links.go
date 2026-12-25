//go:build darwin || linux || openbsd

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// resolvePath returns path with every link in it resolved. The part that does
// not exist is kept as it is.
func resolvePath(path string) string {
	path = filepath.Clean(path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path
	}
	return filepath.Join(resolvePath(parent), filepath.Base(path))
}

// absolutePath returns path relative to the root directory.
func absolutePath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// linkFollower follows the links in the path grants of a run. A link that an
// earlier run may have planted, because it lies in a writable grant, is followed
// only into another grant.
type linkFollower struct {
	writeRoots         []string // where links may have been planted
	granted            []string // those of them that this run may write to
	plantable          []string // the others
	readable, writable []string // where such a link may lead
}

// newLinkFollower returns the follower for the grants of cfg. Links may have been
// planted in its writable grants and in the plantable directories.
func newLinkFollower(cfg config.ExecConfig, plantable ...string) *linkFollower {
	read, write := systemGrants(cfg)
	if cfg.NoDefaultTmp {
		// Any other run can have written there.
		plantable = slices.Concat(plantable, systemWritePaths)
		// The temporary folders of others on macOS lie here, and are no grant now.
		read = slices.DeleteFunc(slices.Clone(read), func(path string) bool { return path == "/private/var" })
	}
	f := &linkFollower{granted: slices.Clone(write), plantable: plantable}
	for _, p := range cfg.WritePaths {
		if p != "" {
			p = absolutePath(p)
			at := filepath.Join(resolvePath(filepath.Dir(p)), filepath.Base(p))
			f.granted = append(f.granted, at, resolvePath(p))
		}
	}
	f.writeRoots = slices.Concat(f.granted, plantable)
	roots := func(paths []string) []string {
		var out []string
		for _, p := range paths {
			if p == "" {
				continue
			}
			if real, planted := f.followGrant(p); !planted {
				out = append(out, real)
			}
		}
		return out
	}
	f.writable = append(roots(cfg.WritePaths), write...)
	f.readable = slices.Concat(roots(append([]string{cfg.WorkingDir}, cfg.ReadPaths...)), f.writable, read)
	return f
}

// systemGrants returns the paths that the run gets without asking: those
// that can be read and those that can be written. noDefaultTmp leaves out the
// temporary directory.
func systemGrants(cfg config.ExecConfig) (read, write []string) {
	if !cfg.NoDefaultTmp {
		return systemReadPaths, systemWritePaths
	}
	temporary := func(path string) bool { return path == "/tmp" || path == "/private/tmp" }
	return slices.DeleteFunc(slices.Clone(systemReadPaths), temporary),
		slices.DeleteFunc(slices.Clone(systemWritePaths), temporary)
}

// followGrant resolves a path grant, and reports whether that led through a link
// that may have been planted. A grant that is a link itself counts as one
// wherever it lies.
func (f *linkFollower) followGrant(p string) (real string, planted bool) {
	p = absolutePath(p)
	if systemLinks[p] && !withinAny(filepath.Dir(p), f.writeRoots) {
		return resolvePath(p), false
	}
	dir, planted := f.follow(filepath.Dir(p))
	at := filepath.Join(dir, filepath.Base(p))
	if _, err := os.Readlink(at); err != nil {
		return at, planted
	}
	real, _ = f.follow(at)
	return real, true
}

// follow resolves every link in p, and reports whether one of them lies in a
// writable grant.
func (f *linkFollower) follow(p string) (real string, planted bool) {
	return followLinks(p, f.writeRoots)
}

// followLinks resolves every link in p, and reports whether one of them lies in
// roots.
func followLinks(p string, roots []string) (real string, within bool) {
	current, rest, links := "/", filepath.Clean(p), 0
	for rest != "" {
		name, tail, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
		rest = tail
		if name == ".." {
			current = filepath.Dir(current)
			continue
		}
		at := filepath.Join(current, name)
		target, err := os.Readlink(at)
		if err != nil {
			current = at
			continue
		}
		if links++; links > 64 {
			return p, true
		}
		within = within || withinAny(at, roots)
		if filepath.IsAbs(target) {
			current = "/"
		}
		rest = target + "/" + tail
	}
	return current, within
}

// withinAny reports whether path is one of roots or lies below one.
func withinAny(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		root = strings.TrimSuffix(root, "/")
		return path == root || strings.HasPrefix(path, root+"/")
	})
}

// check resolves a path grant. It warns and reports false when a link that may
// have been planted leads out of allowed.
func (f *linkFollower) check(kind, p string, allowed []string) (real string, ok bool) {
	real, planted := f.followGrant(p)
	if planted && !withinAny(real, allowed) {
		warnf("%s %s leads through a link to %s, which is outside the allowed paths; it is not followed. Pass the real path to allow it.", kind, p, real)
		return "", false
	}
	return real, true
}

// resolve returns each path and its resolved form, except for the paths that a
// link leads out of allowed.
func (f *linkFollower) resolve(kind string, paths, allowed []string) []string {
	var out []string
	for _, p := range paths {
		if p == "" {
			continue
		}
		out = append(out, p)
		if real, ok := f.check(kind, p, allowed); ok {
			out = append(out, real)
		}
	}
	return dedupeStrings(out)
}

// dedupeStrings returns the input with duplicate entries removed, preserving
// first-seen order.
func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// namesEngine reports whether a blockExec entry names safer-exec itself. The
// wrapper adds such entries to every run.
func namesEngine(entry string) bool {
	base := filepath.Base(entry)
	if base == "safer-exec" || strings.HasPrefix(base, "safer-exec-rt") {
		return true
	}
	self, err := os.Executable()
	return err == nil && filepath.IsAbs(entry) && resolvePath(entry) == resolvePath(self)
}
