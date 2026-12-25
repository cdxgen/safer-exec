//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// openOwned opens a file that the caller of the engine made: a regular file of
// the engine's user with one name, opened without following a link, for
// reading or for appending.
func openOwned(path string, appendTo bool) (*os.File, error) {
	flags := os.O_RDONLY
	if appendTo {
		flags = os.O_WRONLY | os.O_APPEND
	}
	// Without O_NONBLOCK the open of a FIFO would wait for its other end.
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) {
			return nil, fmt.Errorf("%s is a link", path)
		}
		return nil, err
	}
	var st unix.Stat_t
	err = unix.Fstat(int(f.Fd()), &st)
	switch {
	case err != nil:
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		err = fmt.Errorf("%s is not a regular file", path)
	case int(st.Uid) != os.Geteuid():
		err = fmt.Errorf("%s belongs to another user", path)
	case st.Nlink != 1:
		err = fmt.Errorf("%s has more than one name", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// replaceStdin makes f the standard input of the engine.
func replaceStdin(f *os.File) error {
	defer f.Close()
	return unix.Dup2(int(f.Fd()), 0)
}
