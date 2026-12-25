//go:build linux || openbsd

package main

import (
	"os/exec"
	"testing"
)

// A config of contract 1 cannot hand the inner process a state of contract 2
// through its environment.
func TestInnerStateNotFromConfig(t *testing.T) {
	cmd := exec.Command("true")
	cmd.Env = []string{envInner + `={"published":true}`}
	if _, err := newStatusPipe(cmd); err != nil {
		t.Fatal(err)
	}
	if got := cmd.Environ(); len(got) == 0 || got[len(got)-1] != envInner+"=" {
		t.Errorf("environment = %q", got)
	}
}
