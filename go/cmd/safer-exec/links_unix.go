//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// linkFollower follows the links in the path grants of a run. A link that an
// earlier run may have planted, because it lies in a writable grant, is followed
// only into another grant.
type linkFollower struct {
	writeRoots         []string // where links may have been planted
	readable, writable []string // where such a link may lead
}

// follow resolves every link in p, and reports whether one of them lies in a
// writable grant.
func (f *linkFollower) follow(p string) (real string, planted bool) {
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
		planted = planted || withinAny(at, f.writeRoots)
		if filepath.IsAbs(target) {
			current = "/"
		}
		rest = target + "/" + tail
	}
	return current, planted
}

// withinAny reports whether path is one of roots or lies below one.
func withinAny(path string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		root = strings.TrimSuffix(root, "/")
		return path == root || strings.HasPrefix(path, root+"/")
	})
}

// allowedExecutable returns path and, where links lead somewhere else, its
// resolved form. A link in a writable grant is followed only to a program that
// is writable as well: an earlier run may have planted it to have another
// program allowed. For any other such link the result is empty.
func (f *linkFollower) allowedExecutable(path string) []string {
	real, planted := f.follow(path)
	if real == filepath.Clean(path) {
		return []string{path}
	}
	if planted && !withinAny(real, f.writeRoots) {
		warnf("allowed executable %s leads through a link in a writable path to %s; it is not followed. Pass the real path to allow it.", path, real)
		return nil
	}
	return []string{path, real}
}
