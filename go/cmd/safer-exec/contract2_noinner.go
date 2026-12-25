//go:build !linux && !openbsd

package main

// adoptInner does nothing: this platform restricts the command without an inner
// engine, and an inner mode that is started by hand is not given a contract.
func adoptInner() {}
