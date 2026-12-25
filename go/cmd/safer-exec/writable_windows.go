package main

import "github.com/cdxgen/safer-exec/go/internal/config"

// platformWritable returns the paths that the command can write without a
// grant. A container has none.
func platformWritable(config.ExecConfig) []string { return nil }

// setReportPath is for platforms that check the report file from inside the
// sandbox.
func setReportPath(string) {}
