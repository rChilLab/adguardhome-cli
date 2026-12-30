package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	service    = "adguard"
	linkPath   = "/usr/local/bin/adguard"
	unitPath   = "/etc/systemd/system/adguard.service"
	rescuePath = "/etc/systemd/system/adguard-rescue.service"
)

// If the service fails to start several times, the rescue unit removes the entry
// without help from the binary. DNS then works as it did without adguard. In
// units, $$ stands for a single $.
const unitText = `[Unit]
Description=adguard: DNS through AdGuard Home with fallback
After=network.target
RequiresMountsFor=%s
StartLimitIntervalSec=60
StartLimitBurst=5
OnFailure=adguard-rescue.service

[Service]
ExecStart=%s run -dnsmasq -config %s
Restart=always
RestartSec=1
TimeoutStopSec=90

[Install]
WantedBy=multi-user.target
`

const rescueText = `[Unit]
Description=adguard: remove entry from dnsmasq

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'if [ -e /run/dnsmasq.dhcp.conf.d/adguard.conf ]; then rm -f /run/dnsmasq.dhcp.conf.d/adguard.conf; kill "$$(cat /run/dnsmasq-main.pid)"; fi'
ExecStart=/bin/sh -c 'for f in $$(grep -l "^# BEGIN adguard" /run/dnsmasq.dns.conf.d/*.conf); do sed -i "/^# BEGIN adguard/,/^# END adguard/d" "$$f"; kill "$$(cat /run/dnsmasq-$$(basename "$$f" .conf).pid)"; done; true'
ExecStart=/bin/rm -rf /run/adguard
`

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func active(unit string) bool { return systemctl("is-active", "--quiet", unit) == nil }

// preflight checks everything that speaks against an installation.
func preflight(ctx context.Context, exe string, res *resolver, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("please run as root")
	}
	if !strings.HasPrefix(exe, "/data/") {
		return fmt.Errorf("%s is not below /data and might be gone after a reboot", exe)
	}
	if _, err := os.Stat(unifiPaths.mainConf); err != nil {
		return fmt.Errorf("unexpected dnsmasq setup: %w", err)
	}
	if st, err := os.Stat(filepath.Dir(unifiPaths.mainEntry)); err != nil || !st.IsDir() {
		return fmt.Errorf("unexpected dnsmasq setup: %s is missing", filepath.Dir(unifiPaths.mainEntry))
	}
	if _, err := os.Stat("/run/dnsfilter/dnsfilter"); err == nil {
		return errors.New("Content Filtering is enabled in UniFi, please disable it first")
	}
	if active("nextdns") {
		return errors.New("the NextDNS CLI is running, please uninstall it first")
	}
	err := runCheck(ctx, res, "", out)
	if errors.Is(err, errFallbackDown) {
		// AGH works, so this is no reason to abort.
		fmt.Fprintln(out, "Warning: Quad9 does not answer. If AdGuard Home fails, there is no DNS until Quad9 can be reached.")
		return nil
	}
	return err
}

func install(ctx context.Context, conf string, res *resolver, in *integration, out io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if conf, err = filepath.Abs(conf); err != nil {
		return err
	}
	if err := preflight(ctx, exe, res, out); err != nil {
		return err
	}
	if err := in.selfTest(ctx); err != nil {
		return fmt.Errorf("not installed: %w", err)
	}
	if err := os.WriteFile(unitPath, fmt.Appendf(nil, unitText, filepath.Dir(exe), exe, conf), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(rescuePath, []byte(rescueText), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", service}, {"restart", service}} {
		if err := systemctl(args...); err != nil {
			return err
		}
	}
	if err := linkBinary(exe); err != nil {
		fmt.Fprintln(out, "Note:", err)
	}
	if !res.cfg.autoActivate {
		fmt.Fprintln(out, "Installed. To activate: adguard activate")
		return nil
	}
	return waitLoaded(ctx, in, out)
}

// linkBinary makes the adguard command available without a path.
func linkBinary(exe string) error {
	if cur, err := os.Readlink(linkPath); err == nil && cur == exe {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return err
	}
	if err := os.Symlink(exe, linkPath); err != nil {
		return fmt.Errorf("%s not created: %w", linkPath, err)
	}
	return nil
}

// restoreLink adds the link again when the service starts. A firmware update keeps
// /data and /etc/systemd/system, but not /usr/local/bin.
func restoreLink(log *slog.Logger) {
	exe, err := os.Executable()
	if err == nil {
		err = linkBinary(exe)
	}
	if err != nil {
		log.Warn("adguard command not available without its path", "err", err)
	}
}

func waitLoaded(ctx context.Context, in *integration, out io.Writer) error {
	fmt.Fprintln(out, "Waiting for dnsmasq ...")
	for range 60 {
		if in.loaded(in.main()) {
			fmt.Fprintln(out, "Activated, adguard is running.")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("entry not loaded after 60s, see: adguard log")
}

func uninstall(in *integration, out io.Writer) error {
	var errs []error
	if _, err := os.Stat(unitPath); err == nil {
		// The daemon removes its entry itself when it is stopped.
		errs = append(errs, systemctl("disable", "--now", service))
	}
	errs = append(errs, in.detachAll())
	if exe, err := os.Executable(); err == nil {
		if cur, err := os.Readlink(linkPath); err == nil && cur == exe {
			errs = append(errs, os.Remove(linkPath))
		}
	}
	for _, p := range []string{unitPath, rescuePath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	errs = append(errs, os.RemoveAll(in.stateDir), systemctl("daemon-reload"))
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Fprintln(out, "Removed. The binary and config are still in /data/adguard.")
	return nil
}

// bypassWarning is empty as long as no DNS queries go through the WAN instances.
func bypassWarning(packets int64) string {
	if packets == 0 {
		return ""
	}
	return fmt.Sprintf("Warning, DNS queries bypass AdGuard Home through a policy-based route: %d packets\n"+
		"  To include them: adguard config set wan-instances=true && adguard restart\n", packets)
}

func status(ctx context.Context, res *resolver, in *integration, out io.Writer) error {
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	state := "running"
	if !active(service) {
		state = "stopped"
		if _, err := os.Stat(unitPath); err != nil {
			state = "not installed"
		}
	}
	fmt.Fprintf(out, "Service:                    %s\n", state)
	fmt.Fprintf(out, "Active in dnsmasq:          %s\n", yes(in.loaded(in.main())))
	if up, err := callDaemon("upstream"); err == nil {
		fmt.Fprintf(out, "Upstream:                   %s", up)
	}
	if in.wan {
		for _, i := range in.wanInstances() {
			fmt.Fprintf(out, "WAN instance %-14s %s\n", i.name+":", map[bool]string{true: "active", false: "not active"}[in.loaded(i)])
		}
	} else {
		fmt.Fprint(out, bypassWarning(bypassPackets()))
	}
	for _, s := range in.foreignServers() {
		fmt.Fprintf(out, "Warning, additional upstream in dnsmasq: %s\n", s)
	}
	runCheck(ctx, res, "", out) // an outage is a state here, not an error
	return nil
}
