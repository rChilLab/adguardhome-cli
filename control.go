package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// The commands talk to the running daemon over a Unix socket. Protocol: one line
// with the command, answered by "ok\n" or "err\n" followed by text.

var controlSocket = "/run/adguard/control.sock"

type controller struct {
	res *resolver
	in  *integration // nil without dnsmasq integration
}

func (c *controller) command(name string) (string, error) {
	switch name {
	case "activate", "deactivate":
		if c.in == nil {
			return "", errors.New("the service is running without dnsmasq integration")
		}
		return "", c.in.setEnabled(name == "activate")
	case "upstream":
		if c.res.down() {
			return fmt.Sprintf("Quad9 (https://%s/dns-query), AdGuard Home is down\n", quad9Name), nil
		}
		if c.res.level.Load() > 0 {
			return fmt.Sprintf("AdGuard Home backup (%s), agh_url is down\n", c.res.cfg.aghBackupURL.Redacted()), nil
		}
		return fmt.Sprintf("AdGuard Home (%s)\n", c.res.cfg.aghURL.Redacted()), nil
	case "discovered":
		return c.res.clients.list(c.res.deviceName), nil
	case "cache-stats":
		return c.res.cache.stats(), nil
	case "cache-keys":
		return c.res.cache.keys(), nil
	case "trace":
		buf := make([]byte, 1<<20)
		return string(buf[:runtime.Stack(buf, true)]), nil
	}
	return "", fmt.Errorf("unknown command %q", name)
}

func (c *controller) serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(controlSocket), 0o755); err != nil {
		return err
	}
	os.Remove(controlSocket) // left over from a crash; port 5354 is already ours
	l, err := net.Listen("unix", controlSocket)
	if err != nil {
		return err
	}
	if err := os.Chmod(controlSocket, 0o600); err != nil {
		l.Close()
		return err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go c.handle(conn)
		}
	}()
	return nil
}

func (c *controller) handle(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	out, err := c.command(strings.TrimSpace(string(buf[:n])))
	if err != nil {
		fmt.Fprintf(conn, "err\n%v", err)
		return
	}
	io.WriteString(conn, "ok\n"+out)
}

// callDaemon sends a command to the running daemon.
func callDaemon(name string) (string, error) {
	conn, err := net.Dial("unix", controlSocket)
	if err != nil {
		return "", errors.New("the service is not running, see: adguard status")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Minute))
	fmt.Fprintln(conn, name)
	b, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	state, text, _ := strings.Cut(string(b), "\n")
	if state != "ok" {
		return "", errors.New(text)
	}
	return text, nil
}
