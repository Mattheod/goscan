package main

// Tiny ANSI colour helpers: no external library needed.

var colors = true

func disableColors() { colors = false }

func paint(code, s string) string {
	if !colors {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func bold(s string) string   { return paint("1", s) }
func dim(s string) string    { return paint("2", s) }
func red(s string) string    { return paint("1;31", s) }
func green(s string) string  { return paint("1;32", s) }
func yellow(s string) string { return paint("1;33", s) }
func cyan(s string) string   { return paint("1;36", s) }
