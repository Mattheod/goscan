// GoScan is a small, fast TCP port scanner written to learn Go concurrency
// and network programming. Only scan machines you own or are allowed to test.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const version = "1.0.0"

const logo = `
   ____       ____
  / ___| ___ / ___|  ___ __ _ _ __
 | |  _ / _ \\___ \ / __/ _' | '_ \
 | |_| | (_) |___) | (_| (_| | | | |
  \____|\___/|____/ \___\__,_|_| |_|  v` + version + `
`

func main() {
	host := flag.String("host", "", "target host name or IP address")
	portSpec := flag.String("p", "1-1024", `ports to scan, e.g. "22,80,443" or "1-65535"`)
	workers := flag.Int("w", 200, "number of concurrent workers")
	timeout := flag.Duration("timeout", 800*time.Millisecond, "timeout per port")
	noBanner := flag.Bool("no-banner", false, "do not grab service banners (faster)")
	jsonFile := flag.String("json", "", "also write the results to this JSON file")
	noColor := flag.Bool("no-color", false, "disable colours")
	lab := flag.Bool("lab", false, "start fake local services and scan them (safe demo)")
	flag.Parse()

	if *noColor || os.Getenv("NO_COLOR") != "" {
		disableColors()
	} else {
		enableColors()
	}
	fmt.Println(cyan(logo))

	// In lab mode we scan our own fake services on localhost.
	if *lab {
		ports, stop, err := startLab()
		if err != nil {
			fail("cannot start lab: %v", err)
		}
		defer stop()
		*host = "127.0.0.1"
		*portSpec = joinPorts(ports)
		fmt.Println(dim("[lab] fake SSH, FTP, SMTP, Redis and HTTP services started on 127.0.0.1"))
	}

	if *host == "" {
		fmt.Println("usage: goscan -host <target> [-p 1-1024] [-w 200] [-timeout 800ms] [-json out.json]")
		fmt.Println("       goscan -lab            # safe demo against local fake services")
		os.Exit(2)
	}
	ports, err := parsePorts(*portSpec)
	if err != nil {
		fail("%v", err)
	}
	ips, err := net.LookupHost(*host)
	if err != nil {
		fail("cannot resolve %s: %v", *host, err)
	}
	if *workers < 1 {
		*workers = 1
	}

	fmt.Printf("Target  : %s (%s)\n", bold(*host), ips[0])
	fmt.Printf("Ports   : %d   Workers: %d   Timeout: %s\n\n", len(ports), *workers, *timeout)

	start := time.Now()
	results := Scan(ips[0], ports, Options{
		Workers:    *workers,
		Timeout:    *timeout,
		GrabBanner: !*noBanner,
		OnProgress: progressBar,
	})
	elapsed := time.Since(start)

	printTable(results)
	fmt.Printf("\n%s open port(s) out of %d scanned in %s",
		bold(fmt.Sprint(len(results))), len(ports), elapsed.Round(time.Millisecond))
	if len(ports) >= 100 { // a speed is only meaningful on a real range of ports
		fmt.Printf(" (%.0f ports/s)", float64(len(ports))/elapsed.Seconds())
	}
	fmt.Println()

	if *jsonFile != "" {
		if err := writeJSON(*jsonFile, *host, ips[0], results, elapsed); err != nil {
			fail("cannot write JSON: %v", err)
		}
		fmt.Println("Results saved to", *jsonFile)
	}
}

// progressBar redraws a one-line progress bar on stderr.
func progressBar(done, total int) {
	if done%50 != 0 && done != total {
		return // redrawing for every single port would slow the scan down
	}
	const width = 30
	filled := done * width / total
	fmt.Fprintf(os.Stderr, "\r  [%s%s] %3d%%  %d/%d", strings.Repeat("█", filled),
		strings.Repeat("░", width-filled), done*100/total, done, total)
	if done == total {
		fmt.Fprint(os.Stderr, "\r"+strings.Repeat(" ", width+30)+"\r")
	}
}

func printTable(results []Result) {
	if len(results) == 0 {
		fmt.Println(yellow("No open port found."))
		return
	}
	fmt.Println(bold(fmt.Sprintf("%-10s %-8s %-15s %s", "PORT", "STATE", "SERVICE", "BANNER")))
	for _, r := range results {
		fmt.Printf("%-10s %s %-15s %s\n", fmt.Sprintf("%d/tcp", r.Port), green(fmt.Sprintf("%-8s", "open")),
			r.Service, dim(r.Banner))
		if r.Risk != "" {
			fmt.Printf("%-10s %s\n", "", red("⚠ "+r.Service+": "+r.Risk))
		}
	}
}

func writeJSON(path, host, ip string, results []Result, elapsed time.Duration) error {
	report := map[string]any{
		"scanner":    "GoScan " + version,
		"target":     host,
		"ip":         ip,
		"scanned_at": time.Now().Format(time.RFC3339),
		"duration":   elapsed.String(),
		"open_ports": results,
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func joinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprint(p)
	}
	return strings.Join(parts, ",")
}

func fail(format string, args ...any) {
	fmt.Fprintln(os.Stderr, red("error: "+fmt.Sprintf(format, args...)))
	os.Exit(1)
}
