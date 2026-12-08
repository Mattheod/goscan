//go:build !windows

package main

import "os"

// enableColors keeps colours only when writing to a real terminal.
func enableColors() {
	if info, err := os.Stdout.Stat(); err != nil || info.Mode()&os.ModeCharDevice == 0 {
		disableColors()
	}
}
