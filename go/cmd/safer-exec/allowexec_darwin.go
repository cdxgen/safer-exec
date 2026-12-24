//go:build darwin

package main

import (
	"os"
	"path/filepath"
)

// platformProgramDirs returns the active developer directories. The compilers
// and git in /usr/bin are stubs that start the program of the same name there.
func platformProgramDirs() []string {
	dirs := []string{"/Library/Developer/CommandLineTools/usr/bin"}
	if active, err := os.Readlink("/var/db/xcode_select_link"); err == nil {
		dirs = append(dirs,
			filepath.Join(active, "usr/bin"),
			filepath.Join(active, "Toolchains/XcodeDefault.xctoolchain/usr/bin"))
	}
	return dirs
}

// isProgramLoader reports false: Seatbelt does not check the dynamic loader.
func isProgramLoader(string) bool { return false }

// platformHelpers returns the programs that the one at path starts to do its
// work. /bin/sh only starts the shell that the system selects.
func platformHelpers(path string) []string {
	if path != "/bin/sh" {
		return nil
	}
	if shell, err := os.Readlink("/private/var/select/sh"); err == nil {
		return []string{shell}
	}
	return []string{"/bin/bash"}
}
