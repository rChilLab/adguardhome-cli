package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const trialPort = "5355"

// trialRules redirects DNS of a single network to the test instance.
func trialRules(iface string) (rules [][]string) {
	for _, proto := range []string{"udp", "tcp"} {
		rules = append(rules,
			[]string{"nat", "PREROUTING", "-i", iface, "-p", proto, "--dport", "53",
				"-m", "addrtype", "--dst-type", "LOCAL", "-j", "REDIRECT", "--to-ports", trialPort},
			[]string{"filter", "INPUT", "-i", iface, "-p", proto, "--dport", trialPort, "-j", "ACCEPT"})
	}
	return rules
}

func iptables(cmd, op string, rule []string) error {
	args := append([]string{"-w", "5", "-t", rule[0], op, rule[1]}, rule[2:]...)
	if out, err := exec.Command(cmd, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s", cmd, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeTrialRules(iface string) {
	for _, cmd := range []string{"iptables", "ip6tables"} {
		for _, r := range trialRules(iface) {
			for range 10 { // also removes leftovers of an aborted trial
				if iptables(cmd, "-D", r) != nil {
					break
				}
			}
		}
	}
}

// bindOption returns the option that binds dnsmasq to the interface. The dnsmasq
// modified by Ubiquiti (UniFi OS 6.0.19) crashes on queries without its own
// bind-to-device option. The regular dnsmasq does not know that option.
func bindOption() string {
	if exec.Command("dnsmasq", "--test", "--conf-file=/dev/null", "--bind-to-device").Run() == nil {
		return "--bind-to-device"
	}
	return "--bind-interfaces"
}

// trialArgs are the options of the test instance without port and PID file.
func trialArgs(iface string, port uint16) []string {
	args := []string{
		"--conf-file=/dev/null",
		"--interface=" + iface, "--except-interface=lo", bindOption(),
		"--no-hosts", "--domain-needed", "--bogus-priv", "--no-resolv",
		"--server=127.0.0.1#" + fmt.Sprint(port), "--add-mac", "--add-subnet=32,128",
	}
	const leases = "/run/dnsmasq.dns.conf.d/hosts.d"
	if _, err := os.Stat(leases); err == nil {
		args = append(args, "--hostsdir="+leases)
	}
	return args
}

// runTrial tests adguard with a single network until ctx ends. The UniFi dnsmasq is
// not touched: a second instance without DHCP gets the DNS queries of that
// network.
func runTrial(ctx context.Context, iface string, port uint16, log *slog.Logger) error {
	// Pdeathsig is tied to the starting thread, not to the process.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if _, err := net.InterfaceByName(iface); err != nil {
		return fmt.Errorf("interface %q: %w", iface, err)
	}
	log.Debug("testing dnsmasq in isolation")
	l, err := newLab([]string{iface})
	if err != nil {
		return fmt.Errorf("isolated test not possible: %w", err)
	}
	err = l.run(ctx, variant{port: trialPort, args: trialArgs(iface, port)})
	l.close()
	if err != nil {
		return fmt.Errorf("trial not started, dnsmasq is not stable: %w", err)
	}

	args := append([]string{"--keep-in-foreground", "--pid-file=", "--port=" + trialPort}, trialArgs(iface, port)...)
	cmd := exec.Command("dnsmasq", args...)
	cmd.Stderr = os.Stderr
	// If adguard dies, the test instance ends as well. It has its own process
	// group so that Ctrl+C removes the redirect first.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer cmd.Process.Signal(syscall.SIGTERM)

	select {
	case err := <-exited:
		return fmt.Errorf("the dnsmasq test instance does not start: %v", err)
	case <-time.After(500 * time.Millisecond):
	}

	removeTrialRules(iface)
	defer removeTrialRules(iface)
	for _, r := range trialRules(iface) {
		if err := iptables("iptables", "-I", r); err != nil {
			return err
		}
	}
	for _, r := range trialRules(iface) {
		if err := iptables("ip6tables", "-I", r); err != nil {
			log.Warn("IPv6 DNS is not redirected in this trial", "err", err)
			break
		}
	}
	log.Info("trial running, press Ctrl+C to end it and restore everything", "network", iface)
	select {
	case <-ctx.Done():
		log.Info("trial ended, redirect removed")
		return nil
	case err := <-exited:
		return errors.Join(errors.New("the dnsmasq test instance has exited"), err)
	}
}
