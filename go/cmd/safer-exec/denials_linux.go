//go:build linux

package main

// unreported says why the refusals of the sandbox's rules are not listed.
const unreported = "Landlock, mount and seccomp refusals are not reported to an unprivileged process. A dry run lists what a command tries."
