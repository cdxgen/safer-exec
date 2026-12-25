package contract

import (
	"os"
	"path/filepath"
)

// Below returns the first of grants that path is, or lies below, or "" for none.
// It compares the files, so that a link, another spelling of a name on a file
// system that ignores case, or a short name of Windows does not hide that two
// paths are the same. path must exist.
func Below(path string, grants []string) string {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		real = path
	}
	var chain []os.FileInfo
	for _, start := range []string{filepath.Clean(path), real} {
		for dir := start; ; dir = filepath.Dir(dir) {
			if fi, err := os.Stat(dir); err == nil {
				chain = append(chain, fi)
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	for _, grant := range grants {
		if grant == "" {
			continue
		}
		fi, err := os.Stat(grant)
		if err != nil {
			continue
		}
		for _, at := range chain {
			if os.SameFile(fi, at) {
				return grant
			}
		}
	}
	return ""
}
