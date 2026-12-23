//go:build darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

func TestSeatbeltSettingsPathRules(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, ".npmrc")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	profile := buildSeatbeltProfile(config.ExecConfig{Cmd: "/bin/true", SettingsPaths: []string{file, dir}}, 0)

	allow := fmt.Sprintf("(allow file-read* (literal %q))", file)
	for _, rule := range []string{
		allow,
		fmt.Sprintf("(deny file-write* (literal %q))", file),
		fmt.Sprintf("(allow file-read* (subpath %q))", dir),
		fmt.Sprintf("(deny file-write* (subpath %q))", dir),
	} {
		if !strings.Contains(profile, rule) {
			t.Errorf("profile lacks %s", rule)
		}
	}
	// Seatbelt takes the last matching rule.
	if strings.Index(profile, allow) < strings.Index(profile, `(deny file-read* (regex #"/\.[^/]+"))`) {
		t.Error("the settings allow must follow the hidden-file deny")
	}
	if strings.Index(profile, allow) > strings.Index(profile, `(deny file-read* (subpath "/Library/Keychains"))`) {
		t.Error("the keychain deny must follow the settings allow")
	}
}
