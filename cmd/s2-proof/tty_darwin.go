package main

import (
	"os"
	"syscall"
	"unsafe"
)

// flush discards what was typed and not read yet (tcflush of the input).
func flush(f *os.File) {
	what := 1 // FREAD
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCFLUSH, uintptr(unsafe.Pointer(&what)))
}
