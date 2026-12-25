package main

import (
	"os"

	"github.com/cdxgen/safer-exec/go/internal/config"
)

// platformWritable returns the paths that the command can write without a
// grant, and those that the engine grants for it.
func platformWritable(cfg config.ExecConfig) []string {
	_, writable := systemGrants(cfg)
	if !cfg.NoDefaultTmp {
		writable = append([]string{"/tmp", os.TempDir()}, writable...)
	}
	if cfg.TraceTempDir != "" {
		writable = append(writable, cfg.TraceTempDir)
	}
	return writable
}

// platformFeatures are the features that not every platform has.
var platformFeatures = []string{"unix-sockets"}

// setReportPath is for platforms that check the report file from inside the
// sandbox. Seatbelt's rules are known in advance.
func setReportPath(string) {}
