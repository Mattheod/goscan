package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
)

// startLab launches a few fake services on 127.0.0.1 so GoScan can be tried
// (and tested) without scanning anybody else's machine. Each service listens on
// a random free port and behaves just enough like the real thing to be fingerprinted.
// It returns the ports in use and a function that stops everything.
func startLab() ([]int, func(), error) {
	greetings := []string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
		"220 (vsFTPd 3.0.5)\r\n",
		"220 mail.lab.local ESMTP Postfix\r\n",
	}

	var listeners []net.Listener
	var ports []int
	stop := func() {
		for _, l := range listeners {
			l.Close()
		}
	}

	listen := func() (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0") // port 0 = "pick any free port"
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
		return l, nil
	}

	// Services that greet the client first (SSH, FTP, SMTP).
	for _, greeting := range greetings {
		l, err := listen()
		if err != nil {
			stop()
			return nil, nil, err
		}
		go serve(l, func(c net.Conn) { fmt.Fprint(c, greeting) })
	}

	// A Redis server that answers every command with an error, like the real one.
	l, err := listen()
	if err != nil {
		stop()
		return nil, nil, err
	}
	go serve(l, func(c net.Conn) {
		if line, err := bufio.NewReader(c).ReadString('\n'); err == nil && line != "" {
			fmt.Fprint(c, "-ERR unknown command 'HEAD'\r\n")
		}
	})

	// A small web server.
	l, err = listen()
	if err != nil {
		stop()
		return nil, nil, err
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		fmt.Fprintln(w, "GoScan lab")
	}))

	return ports, stop, nil
}

// serve accepts connections forever and hands each one to handle.
func serve(l net.Listener, handle func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return // listener closed
		}
		go func() {
			defer c.Close()
			handle(c)
		}()
	}
}
