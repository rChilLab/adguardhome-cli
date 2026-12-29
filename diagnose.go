package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// diagnose finds out with which options the dnsmasq of this device is stable.
// Everything happens in two network namespaces without a connection to the real
// network: "r" is the router running dnsmasq, "c" is a client. The running
// dnsmasq, its config and the firewall are not touched.

const (
	nsRouter = "adguard-diag-r"
	nsClient = "adguard-diag-c"
)

type lab struct {
	exe, dir string
	ifaces   []string
	ipv6     bool
	stub     *exec.Cmd
}

type variant struct {
	name string
	port string
	args []string
}

func tool(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func confValues(path, key string) (vals []string) {
	b, _ := os.ReadFile(path)
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			vals = append(vals, v)
		}
	}
	return vals
}

func newLab(ifaces []string) (_ *lab, err error) {
	l := &lab{ifaces: ifaces}
	if l.exe, err = os.Executable(); err != nil {
		return nil, err
	}
	// Crashes are expected here and should not leave core files behind.
	syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	exec.Command("ip", "netns", "del", nsRouter).Run() // left over from an aborted run
	exec.Command("ip", "netns", "del", nsClient).Run()
	if l.dir, err = os.MkdirTemp("", "adguard-diag"); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			l.close()
		}
	}()
	if err = os.Chmod(l.dir, 0o755); err != nil {
		return nil, err
	}
	cmds := []string{
		"ip netns add " + nsRouter, "ip netns add " + nsClient,
		"ip -n " + nsRouter + " link set lo up",
	}
	for i, name := range ifaces {
		cmds = append(cmds,
			// Created inside the namespace, the main system never sees it.
			fmt.Sprintf("ip -n %s link add name %s type veth peer name e%d netns %s", nsRouter, name, i, nsClient),
			fmt.Sprintf("ip -n %s addr add 10.250.%d.1/24 dev %s", nsRouter, i, name),
			fmt.Sprintf("ip -n %s link set %s up", nsRouter, name),
			fmt.Sprintf("ip -n %s addr add 10.250.%d.50/24 dev e%d", nsClient, i, i),
			fmt.Sprintf("ip -n %s link set e%d up", nsClient, i))
	}
	for _, c := range cmds {
		if err = tool(strings.Fields(c)...); err != nil {
			return nil, err
		}
	}
	// IPv6 may be disabled on the device. The step is skipped then.
	l.ipv6 = tool("ip", "-n", nsRouter, "-6", "addr", "add", "fd00:250:0::1/64", "dev", ifaces[0], "nodad") == nil &&
		tool("ip", "-n", nsClient, "-6", "addr", "add", "fd00:250:0::50/64", "dev", "e0", "nodad") == nil
	l.stub = exec.Command("ip", "netns", "exec", nsRouter, l.exe, "diagnose-stub")
	l.stub.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = l.stub.Start(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *lab) close() {
	if l.stub != nil && l.stub.Process != nil {
		l.stub.Process.Kill()
		l.stub.Wait()
	}
	exec.Command("ip", "netns", "del", nsRouter).Run()
	exec.Command("ip", "netns", "del", nsClient).Run()
	os.RemoveAll(l.dir)
}

var diagSteps = []string{"start", "A", "A with EDNS", "AAAA", "HTTPS", "PTR", "TCP", "IPv6", "load"}

// run starts a variant and returns nil if dnsmasq survived and answered all
// steps.
func (l *lab) run(ctx context.Context, v variant) error {
	args := append([]string{"netns", "exec", nsRouter, "dnsmasq", "--keep-in-foreground",
		"--pid-file=" + filepath.Join(l.dir, "pid"), "--port=" + v.port}, v.args...)
	cmd := exec.Command("ip", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	running := true
	defer func() {
		if running {
			cmd.Process.Kill()
			<-exited
		}
	}()
	var unanswered []string
	for i, step := range diagSteps {
		if step == "IPv6" && !l.ipv6 {
			continue
		}
		wait := 150 * time.Millisecond
		if i == 0 {
			wait = 700 * time.Millisecond
		} else if err := exec.CommandContext(ctx, "ip", "netns", "exec", nsClient, l.exe, "diagnose-query", v.port, strconv.Itoa(i)).Run(); err != nil {
			unanswered = append(unanswered, step)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-exited:
			running = false
			return fmt.Errorf("EXITED at %q: %v %s", step, err, strings.TrimSpace(out.String()))
		case <-time.After(wait):
		}
	}
	if unanswered != nil {
		return fmt.Errorf("no answer for: %s", strings.Join(unanswered, ", "))
	}
	return nil
}

// diagStub is the upstream inside the namespace. It answers without a network.
func diagStub() error {
	const addr = "127.0.0.1:5354"
	answer := func(msg []byte) []byte {
		q, err := parseQuery(msg)
		if err != nil {
			return nil
		}
		hadOPT := q.hasOPT
		q.hasOPT = false
		b := q.message(q.id, flagQR|flagRA|q.flags&flagRD, 0)
		if q.qtype == typeA {
			b[7] = 1
			b = append(b, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
		}
		if hadOPT {
			b[11] = 1
			b = appendOPT(b, 1232, q.do)
		}
		return b
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					msg, err := readTCP(c)
					if err != nil || writeTCP(c, answer(msg)) != nil {
						return
					}
				}
			}()
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if b := answer(buf[:n]); b != nil {
			pc.WriteTo(b, from)
		}
	}
}

// diagQuery runs one step of diagSteps as a client.
func diagQuery(args []string) error {
	if len(args) != 2 {
		return errors.New("internal command")
	}
	port := args[0]
	step, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	ask := func(network, host, name string, qtype uint16, opt bool) error {
		q, err := newQuery(name, qtype)
		if err != nil {
			return err
		}
		q.hasOPT = opt
		c, err := net.DialTimeout(network, net.JoinHostPort(host, port), time.Second)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		msg := q.message(7, flagRD, 1232)
		if network == "tcp" {
			if err := writeTCP(c, msg); err != nil {
				return err
			}
			_, err := readTCP(c)
			return err
		}
		if _, err := c.Write(msg); err != nil {
			return err
		}
		_, err = c.Read(make([]byte, 4096))
		return err
	}
	const v4, v6 = "10.250.0.1", "fd00:250:0::1"
	switch step {
	case 1:
		return ask("udp", v4, "a.example.com", typeA, false)
	case 2:
		return ask("udp", v4, "b.example.com", typeA, true)
	case 3:
		return ask("udp", v4, "a.example.com", 28, false)
	case 4:
		return ask("udp", v4, "a.example.com", 65, false)
	case 5:
		return ask("udp", v4, "8.8.8.8.in-addr.arpa", 12, false)
	case 6:
		return ask("tcp", v4, "c.example.com", typeA, false)
	case 7:
		return ask("udp", v6, "d.example.com", typeA, false)
	}
	errs := make(chan error, 200)
	for i := range cap(errs) {
		go func() { errs <- ask("udp", v4, fmt.Sprintf("x%d.example.com", i%50), typeA, i%2 == 0) }()
	}
	for range cap(errs) {
		err = errors.Join(err, <-errs)
	}
	return err
}

// installVariant matches the config that install gives to the "main" dnsmasq. The
// DHCP files are left out so that the test does not touch any leases.
func installVariant(p paths, entry string) variant {
	return variant{"main.conf + entry as used by install", "53",
		[]string{"--conf-file=" + p.mainConf, "--conf-file=" + entry}}
}

func labInterfaces(p paths) []string {
	if l := confValues(p.mainConf, "interface"); len(l) > 0 {
		return l
	}
	return []string{"br0"}
}

// selfTest checks before install that dnsmasq is stable with our entry.
func (in *integration) selfTest(ctx context.Context) error {
	l, err := newLab(labInterfaces(in.paths))
	if err != nil {
		return fmt.Errorf("isolated test not possible: %w", err)
	}
	defer l.close()
	entry := filepath.Join(l.dir, "entry.conf")
	if err := os.WriteFile(entry, []byte(in.options()), 0o644); err != nil {
		return err
	}
	if err := l.run(ctx, installVariant(in.paths, entry)); err != nil {
		return fmt.Errorf("dnsmasq is not stable with the entry: %w", err)
	}
	return nil
}

func (in *integration) diagnose(ctx context.Context, out io.Writer) error {
	if v, err := exec.Command("dnsmasq", "--version").Output(); err == nil {
		for line := range strings.Lines(string(v)) {
			if strings.HasPrefix(line, "Dnsmasq version") || strings.HasPrefix(line, "Compile") {
				fmt.Fprint(out, line)
			}
		}
	}
	l, err := newLab(labInterfaces(in.paths))
	if err != nil {
		return fmt.Errorf("isolated test not possible: %w", err)
	}
	defer l.close()

	entry := func(name, text string) string {
		p := filepath.Join(l.dir, name)
		os.WriteFile(p, []byte(text), 0o644)
		return p
	}
	server := fmt.Sprintf("no-resolv\nserver=127.0.0.1#%d\n", in.port)
	main := "--conf-file=" + in.mainConf
	mainWith := func(name, opts string) variant {
		return variant{"main.conf " + name, "53", []string{main, "--conf-file=" + entry(strconv.Itoa(len(opts))+".conf", server+opts)}}
	}
	trial := func(name string, drop string, extra ...string) variant {
		var args []string
		for _, a := range trialArgs(l.ifaces[0], in.port) {
			if drop == "" || !strings.HasPrefix(a, drop) {
				args = append(args, a)
			}
		}
		return variant{"trial " + name, trialPort, append(args, extra...)}
	}
	failed := 0
	for _, v := range []variant{
		mainWith("without add-mac, add-subnet", ""),
		mainWith("+ add-mac", "add-mac\n"),
		mainWith("+ add-subnet", "add-subnet=32,128\n"),
		installVariant(in.paths, entry("entry.conf", in.options())),
		trial("with "+strings.TrimPrefix(bindOption(), "--"), ""),
		trial("without add-mac", "--add-mac"),
		trial("without add-subnet", "--add-subnet"),
		trial("without hostsdir", "--hostsdir"),
		trial("without "+strings.TrimPrefix(bindOption(), "--"), bindOption()),
		trial("without except-interface", "--except-interface"),
		trial("without bogus-priv", "--bogus-priv"),
		trial("with cache-size and log-async", "", "--cache-size=10000", "--log-async=100"),
	} {
		result := "ok"
		if err := l.run(ctx, v); err != nil {
			result = err.Error()
			failed++
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(out, "%-40s %s\n", v.name, result)
	}
	fmt.Fprintf(out, "%d variants failed\n", failed)
	if logs, err := exec.Command("journalctl", "-k", "-b", "--no-pager", "-g", "dnsmasq", "-n", "6").Output(); err == nil {
		fmt.Fprintf(out, "Kernel log for dnsmasq:\n%s", logs)
	}
	return nil
}
