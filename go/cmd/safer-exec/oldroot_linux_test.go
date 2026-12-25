package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A host root that cannot be unmounted ends the run, and nothing below it is
// removed.
func TestOldRootThatStaysMountedIsNotRemoved(t *testing.T) {
	old := t.TempDir()
	file := filepath.Join(old, "file of the host")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The directory is no mount point, so that the unmount fails.
	if err := dropOldRoot(old); err == nil {
		t.Error("the failed unmount was not reported")
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("a file below the old root was removed: %v", err)
	}
}
