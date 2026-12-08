package main

import (
	"net"
	"reflect"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		spec string
		want []int
	}{
		{"80", []int{80}},
		{"443,22,80", []int{22, 80, 443}},
		{"20-23", []int{20, 21, 22, 23}},
		{"22, 20-22 ,22", []int{20, 21, 22}}, // duplicates and spaces
	}
	for _, tt := range tests {
		got, err := parsePorts(tt.spec)
		if err != nil {
			t.Fatalf("parsePorts(%q) returned error: %v", tt.spec, err)
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("parsePorts(%q) = %v, want %v", tt.spec, got, tt.want)
		}
	}
}

func TestParsePortsErrors(t *testing.T) {
	for _, spec := range []string{"", "abc", "0", "70000", "100-50", "1-99999"} {
		if _, err := parsePorts(spec); err == nil {
			t.Errorf("parsePorts(%q) should fail", spec)
		}
	}
}

func TestDetectService(t *testing.T) {
	tests := map[string]string{
		"SSH-2.0-OpenSSH_9.6":             "ssh",
		"220 (vsFTPd 3.0.5)":              "ftp",
		"220 mail.example.com ESMTP":      "smtp",
		"HTTP/1.1 200 OK | nginx":         "http",
		"-ERR unknown command 'HEAD'":     "redis",
		"something we do not know at all": "unknown",
	}
	for banner, want := range tests {
		if got := detectService(banner, "unknown"); got != want {
			t.Errorf("detectService(%q) = %q, want %q", banner, got, want)
		}
	}
}

// The lab starts real TCP servers on localhost: this is an end-to-end test of
// the scanner, banner grabbing and fingerprinting.
func TestScanLab(t *testing.T) {
	ports, stop, err := startLab()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	// Add a port that is (almost certainly) closed: we take a free port and release it.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()

	results := Scan("127.0.0.1", append(ports, closed), Options{
		Workers: 10, Timeout: time.Second, GrabBanner: true,
	})

	if len(results) != len(ports) {
		t.Fatalf("found %d open ports, want %d: %+v", len(results), len(ports), results)
	}
	services := map[string]bool{}
	for _, r := range results {
		services[r.Service] = true
		if r.Port == closed {
			t.Errorf("closed port %d reported open", closed)
		}
	}
	for _, want := range []string{"ssh", "ftp", "smtp", "redis", "http"} {
		if !services[want] {
			t.Errorf("service %q not detected, got %v", want, services)
		}
	}
}

func TestRiskyServiceIsFlagged(t *testing.T) {
	ports, stop, err := startLab()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	for _, r := range Scan("127.0.0.1", ports, Options{Workers: 5, Timeout: time.Second, GrabBanner: true}) {
		if (r.Service == "ftp" || r.Service == "redis") && r.Risk == "" {
			t.Errorf("%s should carry a risk warning", r.Service)
		}
		if r.Service == "ssh" && r.Risk != "" {
			t.Errorf("ssh should not be flagged")
		}
	}
}
