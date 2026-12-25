//go:build !windows

package main

import (
	"slices"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// notePathGaps records the paths that the platform leaves writable or readable
// inside a grant although the run asks otherwise.
func notePathGaps(cfg config.ExecConfig, why string) {
	real := func(paths ...[]string) []string {
		var out []string
		for _, p := range slices.Concat(paths...) {
			if p != "" {
				out = append(out, resolvePath(p))
			}
		}
		return out
	}
	writable := real(cfg.WritePaths)
	for _, p := range real(contract2.limits.ReadOnly, cfg.SettingsPaths) {
		if withinAny(p, writable) {
			contract2.miss("read-only-paths", "a path that should stay read-only lies in a write grant: "+why)
		}
	}
	readable := real(cfg.ReadPaths, cfg.WritePaths, systemReadPaths, []string{cfg.WorkingDir})
	for _, p := range real(contract2.limits.Denied) {
		if withinAny(p, readable) {
			contract2.miss("denied-paths", "a path that should be out of reach lies in a grant: "+why)
		}
	}
}
