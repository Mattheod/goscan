<div align="center">

# 📡 GoScan

**A small, fast TCP port scanner written in Go, with banner grabbing and service fingerprinting.**

[![CI](https://github.com/Mattheod/goscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Mattheod/goscan/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-success)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![License](https://img.shields.io/badge/license-MIT-blue)

<img src="docs/screenshot.png" alt="GoScan scanning the local lab" width="820">

</div>

---

I built GoScan to learn two things every security engineer uses daily:
**how TCP connections work** and **how to do concurrent work in Go**.
It is intentionally small (under 600 commented lines, standard library only) so that every line can be read and understood.

## Features

| | |
|---|---|
| ⚡ **Concurrent scanning** | a worker pool of goroutines scans hundreds of ports at once |
| 🔎 **Banner grabbing** | reads what SSH, FTP, SMTP... say on connect, and sends a small HTTP request to silent services |
| 🧠 **Service fingerprinting** | identifies the service from its banner, not only from the port number |
| ⚠️ **Risk hints** | flags services that should rarely be exposed (Telnet, FTP, SMB, RDP, Redis, MongoDB...) |
| 🧪 **Safe lab mode** | `-lab` starts fake services on `127.0.0.1` and scans them: try it without touching anyone's network |
| 📄 **JSON export** | machine-readable results for scripts and other tools |
| 🎨 **Coloured output** | progress bar and readable table, colours off with `-no-color` or `NO_COLOR` |

## Quick start

You need [Go 1.22+](https://go.dev/dl/).

```bash
git clone https://github.com/Mattheod/goscan.git
cd goscan
go run . -lab                      # safe demo against local fake services
```

```text
[lab] fake SSH, FTP, SMTP, Redis and HTTP services started on 127.0.0.1
Target  : 127.0.0.1 (127.0.0.1)
Ports   : 5   Workers: 200   Timeout: 800ms

PORT       STATE    SERVICE         BANNER
37495/tcp  open     smtp            220 mail.lab.local ESMTP Postfix
37547/tcp  open     redis           -ERR unknown command 'HEAD'
           ⚠ redis: often deployed without authentication
37875/tcp  open     ftp             220 (vsFTPd 3.0.5)
           ⚠ ftp: cleartext credentials
39153/tcp  open     ssh             SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
40511/tcp  open     http            HTTP/1.0 200 OK | nginx/1.24.0

5 open port(s) out of 5 scanned in 802ms
```

The lab picks random free ports, so the numbers change on every run. Notice how the
services are recognised **from their banner**, not from the port number.

Scan your own machine or a host you are allowed to test:

```bash
go build -o goscan .
./goscan -host 127.0.0.1 -p 1-10000
./goscan -host scanme.nmap.org -p 22,80,443 -json result.json   # host provided by the Nmap project for testing
```

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-host` | | target host name or IP |
| `-p` | `1-1024` | ports: `22,80,443`, `8000-8100` or a mix |
| `-w` | `200` | number of concurrent workers |
| `-timeout` | `800ms` | timeout per port (`300ms`, `2s`...) |
| `-no-banner` | `false` | skip banner grabbing (faster) |
| `-json` | | write results to a JSON file |
| `-lab` | `false` | start local fake services and scan them |
| `-no-color` | `false` | plain output |

## How it works

```
             ports channel                      results channel
 [22,80,...] ───────────────►  worker 1 ─┐
                               worker 2 ─┼──►  open port + banner ──► sorted table / JSON
                               worker N ─┘
```

1. **TCP connect scan**: each worker calls `net.DialTimeout`. If the three-way handshake
   completes, the port is open; a refusal or a timeout means closed or filtered.
   No raw packets, so no administrator rights are needed.
2. **Worker pool**: a fixed number of goroutines read ports from a channel, which keeps the
   number of open sockets under control (`scanner.go`).
3. **Banner grabbing**: many services greet the client first (`SSH-2.0-...`, `220 ...`).
   If nothing arrives before the timeout, GoScan sends `HEAD / HTTP/1.0` and reads the
   `Server:` header.
4. **Fingerprinting**: the banner prefix tells the real service, even on a non-standard port.

| File | Role |
|------|------|
| `main.go` | command-line flags, output, JSON export |
| `scanner.go` | worker pool, TCP connect, banner grabbing, fingerprinting |
| `ports.go` | parsing of `22,80,8000-8100` port lists |
| `services.go` | well-known ports and risky services |
| `lab.go` | fake SSH/FTP/SMTP/Redis/HTTP services for the demo and the tests |
| `color*.go` | ANSI colours (with Windows console support) |

## Tests

```bash
go test -v ./...
```

The tests start the lab and scan it for real, so they cover the whole chain: connection,
banner, fingerprint and risk hint. CI runs them on Linux, Windows and macOS.

## Roadmap

- [ ] Scan a whole subnet (`192.168.1.0/24`)
- [ ] `-top 100` preset with the most common ports
- [ ] UDP scan for DNS and SNMP
- [ ] TLS certificate details on HTTPS ports

## Legal notice

Port scanning a system without permission can be illegal. Only scan machines you own or
have written permission to test. `-lab` and `scanme.nmap.org` are there for practice.

## License

MIT
