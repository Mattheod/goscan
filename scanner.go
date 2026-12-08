package main

import (
	"bufio"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Result describes one open port.
type Result struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
	Risk    string `json:"risk,omitempty"`
}

// Options controls how a scan runs.
type Options struct {
	Workers    int           // how many ports are probed at the same time
	Timeout    time.Duration // connection and read timeout per port
	GrabBanner bool          // read what the service says once connected
	OnProgress func(done, total int)
}

// Scan probes every port of host with a TCP connect scan and returns the open
// ports, sorted. It uses a classic worker pool: a fixed number of goroutines
// read port numbers from a channel, so we never open thousands of sockets at once.
func Scan(host string, ports []int, opt Options) []Result {
	jobs := make(chan int)
	found := make(chan Result)
	var wg sync.WaitGroup

	// 1. Start the workers.
	for i := 0; i < opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if res, open := probe(host, port, opt); open {
					found <- res
				} else {
					found <- Result{Port: -1} // closed: still counts for progress
				}
			}
		}()
	}

	// 2. Feed them the ports, then close the channel so they stop.
	go func() {
		for _, p := range ports {
			jobs <- p
		}
		close(jobs)
	}()

	// 3. Close the results channel once every worker is done.
	go func() {
		wg.Wait()
		close(found)
	}()

	// 4. Collect results.
	var open []Result
	done := 0
	for r := range found {
		done++
		if opt.OnProgress != nil {
			opt.OnProgress(done, len(ports))
		}
		if r.Port != -1 {
			open = append(open, r)
		}
	}

	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open
}

// probe connects to a single port. It returns open=false if the port is
// closed or filtered (no answer before the timeout).
func probe(host string, port int, opt Options) (Result, bool) {
	address := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := net.DialTimeout("tcp", address, opt.Timeout)
	if err != nil {
		return Result{}, false
	}
	defer conn.Close()

	res := Result{Port: port, Service: serviceName(port)}
	if opt.GrabBanner {
		res.Banner = grabBanner(conn, opt.Timeout)
		res.Service = detectService(res.Banner, res.Service)
	}
	res.Risk = riskyServices[res.Service]
	return res, true
}

// grabBanner reads the greeting many services send right after the connection
// (SSH, FTP, SMTP...). If the service stays silent we send a tiny HTTP request,
// because web servers only talk after the client does.
func grabBanner(conn net.Conn, timeout time.Duration) string {
	reader := bufio.NewReader(conn)

	conn.SetReadDeadline(time.Now().Add(timeout))
	line, _ := reader.ReadString('\n')
	if strings.TrimSpace(line) != "" {
		return clean(line)
	}

	conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n")); err != nil {
		return ""
	}
	conn.SetReadDeadline(time.Now().Add(timeout))
	status, _ := reader.ReadString('\n')
	if !strings.HasPrefix(status, "HTTP/") {
		return clean(status)
	}
	// Look for the "Server:" header, it usually names the software.
	for {
		header, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(header) == "" {
			break
		}
		if name, value, ok := strings.Cut(header, ":"); ok && strings.EqualFold(name, "Server") {
			return clean(strings.TrimSpace(status) + " | " + strings.TrimSpace(value))
		}
	}
	return clean(status)
}

// detectService refines the port-based guess using the banner content.
func detectService(banner, guess string) string {
	b := strings.ToUpper(banner)
	switch {
	case strings.HasPrefix(b, "SSH-"):
		return "ssh"
	case strings.HasPrefix(b, "HTTP/"):
		if guess == "https" || guess == "https-alt" {
			return guess
		}
		return "http"
	case strings.HasPrefix(b, "220") && strings.Contains(b, "FTP"):
		return "ftp"
	case strings.HasPrefix(b, "220") && strings.Contains(b, "SMTP"):
		return "smtp"
	case strings.HasPrefix(b, "+OK"):
		return "pop3"
	case strings.HasPrefix(b, "* OK"):
		return "imap"
	case strings.HasPrefix(b, "-ERR") || strings.HasPrefix(b, "-NOAUTH"):
		return "redis"
	}
	return guess
}

// clean keeps the banner printable and short enough for a terminal table.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 60 {
		s = s[:57] + "..."
	}
	return s
}
