//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// openOwned opens a file that the caller of the engine made: a regular file
// with one name that is no link or other reparse point, for reading or for
// appending.
func openOwned(path string, appendTo bool) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	if appendTo {
		// Without FILE_WRITE_DATA every write goes to the end of the file.
		access = windows.FILE_APPEND_DATA | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE
	}
	h, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	kind, kindErr := windows.GetFileType(h)
	switch {
	case err != nil:
	case kindErr != nil || kind != windows.FILE_TYPE_DISK:
		err = fmt.Errorf("%s is not a regular file", path)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		err = fmt.Errorf("%s is a link", path)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		err = fmt.Errorf("%s is not a regular file", path)
	case info.NumberOfLinks != 1:
		err = fmt.Errorf("%s has more than one name", path)
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// replaceStdin makes f the standard input of the engine.
func replaceStdin(f *os.File) error {
	os.Stdin = f
	return windows.SetStdHandle(windows.STD_INPUT_HANDLE, windows.Handle(f.Fd()))
}
