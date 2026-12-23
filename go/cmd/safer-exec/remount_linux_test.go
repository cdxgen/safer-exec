package main

import (
	"syscall"
	"testing"
)

func TestReadOnlyRemountKeepsLockedFlags(t *testing.T) {
	base := uintptr(syscall.MS_REMOUNT | syscall.MS_BIND | syscall.MS_RDONLY)
	cases := []struct {
		name   string
		statfs int64
		want   uintptr
	}{
		{"none", 0, base},
		{"nosuid and nodev", 0x2 | 0x4, base | syscall.MS_NOSUID | syscall.MS_NODEV},
		{"noexec", 0x8, base | syscall.MS_NOEXEC},
		{"access times", 0x400 | 0x800 | 0x1000, base | syscall.MS_NOATIME | syscall.MS_NODIRATIME | syscall.MS_RELATIME},
		{"unrelated bits", 0x1 | 0x20, base},
	}
	for _, c := range cases {
		if got := readOnlyRemountFlags(c.statfs); got != c.want {
			t.Errorf("%s: flags %#x, want %#x", c.name, got, c.want)
		}
	}
}
