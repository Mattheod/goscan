package main

import (
	"os"
	"syscall"
	"unsafe"
)

// enableColors turns on ANSI escape sequences in the classic Windows console.
// (Windows Terminal already supports them; older consoles need this flag.)
func enableColors() {
	const enableVirtualTerminalProcessing = 0x0004
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getMode := kernel32.NewProc("GetConsoleMode")
	setMode := kernel32.NewProc("SetConsoleMode")

	handle := os.Stdout.Fd()
	var mode uint32
	if ok, _, _ := getMode.Call(handle, uintptr(unsafe.Pointer(&mode))); ok == 0 {
		disableColors() // output is redirected to a file or a pipe
		return
	}
	setMode.Call(handle, uintptr(mode|enableVirtualTerminalProcessing))
}
