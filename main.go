// adguardhome-cli (command: adguard) forwards DNS queries from dnsmasq to AdGuard Home (AGH) over DoH,
// reports the IP and MAC of the client and falls back to Quad9 if AGH is down.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

const usage = `adguard sends the DNS queries of a UniFi gateway to AdGuard Home.

Usage: adguard <command> [arguments]

Setup
    install         save settings, create the service and hook into dnsmasq
    uninstall       remove the service and the dnsmasq entry, keep the config
    upgrade         look for a newer release and install it after asking
    config          show or change settings

Service
    start           start the service
    stop            stop the service, DNS works as it did without adguard
    restart         restart the service, needed after config changes
    activate        add the dnsmasq entry
    deactivate      remove the dnsmasq entry, the service keeps running
    run             run in the foreground, used by the service

Information
    status          state of the service and the current upstream
    log             latest log entries, -f to follow
    discovered      devices with IP, MAC, name and number of queries
    cache-stats     size and hit rate of the cache
    cache-keys      names and types in the cache
    arp             IPv4 neighbors of the gateway
    ndp             IPv6 neighbors of the gateway
    trace           stacks of all goroutines, for troubleshooting
    version         installed version

Tests
    check           query AdGuard Home and the fallback once
    trial           use adguard for a single network, e.g. trial br3
    diagnose        test dnsmasq options in an isolated environment
`

func main() {
	if err := runMain(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func runMain(args []string, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return nil
	}
	name, args := args[0], args[1:]
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	path := fs.String("config", "/data/adguard/adguard.conf", "path of the config file")
	debug := fs.Bool("debug", false, "verbose log")
	clientIP := new(string)
	attach := new(bool)

	switch name {
	case "version":
		fmt.Fprintln(out, "adguard version", version)
		return nil
	case "start", "stop", "restart":
		return systemctl(name, service)
	case "log":
		return runTool(out, "journalctl", append([]string{"-u", service, "-u", "adguard-rescue", "-n", "100", "--no-pager"}, args...)...)
	case "arp":
		return runTool(out, "cat", arpTable)
	case "ndp":
		return runTool(out, "ip", "-6", "neigh", "show")
	case "upgrade":
		yes := fs.Bool("y", false, "upgrade without asking")
		fs.Parse(args)
		repo := ""
		if cfg, err := loadConfig(*path); err == nil {
			repo = cfg.upgradeRepo
		}
		return upgrade(repo, fs.Args(), *yes, out)
	case "uninstall":
		return uninstall(newIntegration(unifiPaths, 0, false, slog.Default()), out)
	case "activate", "deactivate", "discovered", "cache-stats", "cache-keys", "trace":
		text, err := callDaemon(name)
		fmt.Fprint(out, text)
		return err
	case "install":
		// Settings in NextDNS CLI style: install -agh-url=http://...
		var settings []string
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "-config="); ok {
				*path = v
				continue
			}
			settings = append(settings, a)
		}
		if len(settings) > 0 {
			if err := setConfig(*path, settings); err != nil {
				return err
			}
		}
	case "config":
		fs.Parse(args)
		return configCommand(*path, fs.Args(), out)
	case "check":
		clientIP = fs.String("client-ip", "", "client IP to report to AdGuard Home")
		fs.Parse(args)
	case "run":
		attach = fs.Bool("dnsmasq", false, "integrate into dnsmasq")
		fs.Parse(args)
	case "diagnose-stub": // internal
		return diagStub()
	case "diagnose-query": // internal
		return diagQuery(args)
	case "status", "trial", "diagnose":
		fs.Parse(args)
	default:
		fmt.Fprint(out, usage)
		return fmt.Errorf("unknown command %q", name)
	}

	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	res := newResolver(cfg, newAGH(cfg), newFallback(quad9Name, quad9Addrs), log)
	in := newIntegration(unifiPaths, cfg.listen.Port(), cfg.wanInstances, log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	switch name {
	case "check":
		return runCheck(ctx, res, *clientIP, out)
	case "diagnose":
		return in.diagnose(ctx, out)
	case "install":
		return install(ctx, *path, res, in, out)
	case "status":
		return status(ctx, res, in, out)
	}

	// run and trial from here on. The proxy only stops once no more queries are
	// sent to it.
	srv, err := listen(cfg, res, log)
	if err != nil {
		return err
	}
	log.Info("adguard started", "version", version, "listen", cfg.listen, "agh", cfg.aghURL.Host)
	srvCtx, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	served := make(chan error, 1)
	go func() {
		served <- srv.serve(srvCtx)
		stop()
	}()

	ctl := &controller{res: res}
	if *attach {
		in.enabled = cfg.autoActivate
		restoreLink(log)
		ctl.in = in
	}
	if name == "run" {
		if err := ctl.serve(srvCtx); err != nil {
			log.Warn("control socket not available", "err", err)
		}
	}
	switch {
	case name == "trial":
		err = runTrial(ctx, fs.Arg(0), cfg.listen.Port(), log)
	case *attach:
		in.run(ctx)
	default:
		<-ctx.Done()
	}
	stopServer()
	return errors.Join(err, <-served)
}

func runTool(out io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	return cmd.Run()
}

// errFallbackDown means that every address of AGH works, but Quad9 does not.
var errFallbackDown = errors.New("the fallback Quad9 does not answer")

func runCheck(ctx context.Context, res *resolver, clientIP string, out io.Writer) error {
	q, err := newQuery(res.cfg.healthDomain, typeA)
	if err != nil {
		return err
	}
	if clientIP != "" {
		if q.clientIP, err = netip.ParseAddr(clientIP); err != nil {
			return err
		}
	}
	aghFailed, fallbackFailed := false, false
	type target struct {
		name string
		ask  func(context.Context, *query) ([]byte, error)
	}
	var targets []target
	for i := range res.agh {
		targets = append(targets, target{[]string{"AdGuard Home", "Backup"}[i], func(ctx context.Context, q *query) ([]byte, error) {
			return res.askAGH(ctx, i, q)
		}})
	}
	for _, t := range append(targets, target{"Fallback", res.askFallback}) {
		start := time.Now()
		resp, err := t.ask(ctx, q)
		took := time.Since(start).Round(time.Millisecond)
		if err != nil || rcodeOf(resp) == rcodeServFail {
			if t.name == "Fallback" {
				fallbackFailed = true
			} else {
				aghFailed = true
			}
		}
		switch {
		case err != nil:
			fmt.Fprintf(out, "%-13s FAILED  %v\n", t.name, err)
		case rcodeOf(resp) == rcodeServFail:
			fmt.Fprintf(out, "%-13s FAILED  SERVFAIL (%s)\n", t.name, took)
		default:
			fmt.Fprintf(out, "%-13s OK      rcode %d (%s)\n", t.name, rcodeOf(resp), took)
		}
	}
	switch {
	case aghFailed:
		return errors.New("check failed")
	case fallbackFailed:
		return errFallbackDown
	}
	return nil
}
