//go:build darwin || linux || openbsd

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// linkedTree creates real/, link -> real and outside/, and returns the
// directory that holds them by its resolved path.
func linkedTree(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"real/sub", "outside"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("real", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	return root
}
