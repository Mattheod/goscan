package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// parsePorts turns a port specification such as "22,80,8000-8010" into a
// sorted list of unique port numbers.
func parsePorts(spec string) ([]int, error) {
	seen := make(map[int]bool)

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// A range like "8000-8010"
		if start, end, isRange := strings.Cut(part, "-"); isRange {
			lo, err1 := strconv.Atoi(start)
			hi, err2 := strconv.Atoi(end)
			if err1 != nil || err2 != nil || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			if lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("port range %q out of bounds (1-65535)", part)
			}
			for p := lo; p <= hi; p++ {
				seen[p] = true
			}
			continue
		}

		// A single port like "443"
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		seen[p] = true
	}

	if len(seen) == 0 {
		return nil, fmt.Errorf("no port to scan")
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}
