// Package confine shuts what could steer the program from outside its
// settings file, or carry its memory to a disk.
package confine

import (
	"os"
	"runtime/debug"
	"syscall"
)

const prSetDumpable = 4 // PR_SET_DUMPABLE, linux/prctl.h

// Start starts the program again in place, with the same arguments and an
// empty environment, if it has an environment at all. Go reads some variables
// before main runs: GODEBUG=http2debug=2 would print every request header, a
// store token among them. It then allows no core dump. It returns false if one
// of these could not be done.
func Start() bool {
	if len(os.Environ()) != 0 {
		_ = syscall.Exec("/proc/self/exe", os.Args, []string{})
		return false
	}
	debug.SetTraceback("none")
	if syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return false
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	return errno == 0
}
