package main

// commonServices maps well-known TCP ports to the service usually found there.
// It is only a guess: the banner (when there is one) tells the real story.
var commonServices = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	110:   "pop3",
	135:   "msrpc",
	139:   "netbios",
	143:   "imap",
	443:   "https",
	445:   "smb",
	587:   "smtp-submission",
	993:   "imaps",
	995:   "pop3s",
	1433:  "mssql",
	1521:  "oracle",
	2049:  "nfs",
	3306:  "mysql",
	3389:  "rdp",
	5432:  "postgresql",
	5900:  "vnc",
	6379:  "redis",
	8080:  "http-alt",
	8443:  "https-alt",
	9200:  "elasticsearch",
	27017: "mongodb",
}

// riskyServices are services that should rarely be exposed to a network.
// GoScan prints a warning next to them.
var riskyServices = map[string]string{
	"telnet":        "cleartext remote shell",
	"ftp":           "cleartext credentials",
	"smb":           "frequent target (EternalBlue, ransomware)",
	"rdp":           "brute-force target, keep behind a VPN",
	"redis":         "often deployed without authentication",
	"mongodb":       "often deployed without authentication",
	"elasticsearch": "often deployed without authentication",
	"vnc":           "weak authentication",
}

// serviceName returns the well-known service name for a port, or "unknown".
func serviceName(port int) string {
	if name, ok := commonServices[port]; ok {
		return name
	}
	return "unknown"
}
