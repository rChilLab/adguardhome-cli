package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Integration into dnsmasq on UniFi OS. dnsmasq only reads its config on start, so
// the process is terminated after every change and UniFi restarts it right away.
// The NextDNS CLI does the same.
//
// cache-size is left out of the entry on purpose: UniFi already sets it, and
// dnsmasq exits with "illegal repeated keyword" if it appears twice. It is not
// needed either, because dnsmasq does not cache answers when add-subnet is set.

const (
	blockBegin = "# BEGIN adguard\n"
	blockEnd   = "# END adguard\n"
)

type paths struct {
	mainEntry string // our entry for the "main" instance
	mainConf  string
	wanConfs  string // glob for the configs of all instances
	pidFile   string // %s: name of the instance
	stateDir  string // must be on the same file system as the configs
}

var unifiPaths = paths{
	mainEntry: "/run/dnsmasq.dhcp.conf.d/adguard.conf",
	mainConf:  "/run/dnsmasq.dns.conf.d/main.conf",
	wanConfs:  "/run/dnsmasq.dns.conf.d/*.conf",
	pidFile:   "/run/dnsmasq-%s.pid",
	stateDir:  "/run/adguard",
}

type integration struct {
	paths
	port   uint16
	wan    bool // also integrate into the per-WAN instances
	log    *slog.Logger
	next   map[string]time.Time // earliest next change per instance
	warned map[string]bool

	enabled  bool
	lastPID  int // last seen PID of "main"
	lastConf string
	trips    int         // how often the crash protection has triggered
	restarts []time.Time // restarts of "main" that we did not cause
	toggle   chan toggleRequest
	stopped  chan struct{}

	poll, respawn, minGap, failGap time.Duration
	dnsAddr                        string // where the dnsmasq of the gateway answers local queries
}

func newIntegration(p paths, port uint16, wan bool, log *slog.Logger) *integration {
	return &integration{
		paths: p, port: port, wan: wan, log: log,
		next: map[string]time.Time{}, warned: map[string]bool{},
		enabled: true, toggle: make(chan toggleRequest), stopped: make(chan struct{}),
		poll: 5 * time.Second, respawn: 20 * time.Second,
		minGap: 30 * time.Second, failGap: 5 * time.Minute,
		dnsAddr: "127.0.0.1:53",
	}
}

type toggleRequest struct {
	on   bool
	done chan error
}

// setEnabled turns the integration on or off in the running daemon.
func (in *integration) setEnabled(on bool) error {
	r := toggleRequest{on, make(chan error, 1)}
	select {
	case in.toggle <- r:
		return <-r.done
	case <-in.stopped:
		return errors.New("the service is shutting down")
	}
}

func (in *integration) handleToggle(on bool) error {
	in.enabled = on
	if !on {
		return in.detachAll()
	}
	clear(in.next)
	in.restarts, in.lastPID, in.trips = nil, 0, 0
	in.sync()
	if !in.loaded(in.main()) {
		return errors.New("activation failed, see: adguard log")
	}
	return nil
}

// instance is a dnsmasq process. "main" gets a file of its own. The WAN instances
// do not load a directory, so a marked block is appended to the UniFi file.
type instance struct {
	name, conf string
	ownFile    bool
}

// options is our dnsmasq config. Because of bogus-priv, dnsmasq only passes on
// reverse lookups for private addresses if there is a server for the zone. It still
// answers itself if it knows the name from DHCP.
func (in *integration) options() string {
	return fmt.Sprintf("no-resolv\nserver=127.0.0.1#%d\nserver=/%s/127.0.0.1#%[1]d\nadd-mac\nadd-subnet=32,128\n", in.port, strings.Join(clientZones(), "/"))
}

// clientZones are the reverse zones of the private networks that clients can be in.
func clientZones() []string {
	zones := []string{"10.in-addr.arpa", "168.192.in-addr.arpa", "c.f.ip6.arpa", "d.f.ip6.arpa"}
	for i := 16; i < 32; i++ {
		zones = append(zones, fmt.Sprintf("%d.172.in-addr.arpa", i))
	}
	return zones
}

func (in *integration) main() instance { return instance{"main", in.mainEntry, true} }

func (in *integration) wanInstances() (list []instance) {
	files, _ := filepath.Glob(in.wanConfs)
	for _, f := range files {
		if f != in.mainConf {
			list = append(list, instance{strings.TrimSuffix(filepath.Base(f), ".conf"), f, false})
		}
	}
	return list
}

// stripBlock removes our block from a UniFi file.
func stripBlock(s string) string {
	head, rest, ok := strings.Cut(s, blockBegin)
	if !ok {
		return s
	}
	_, tail, _ := strings.Cut(rest, blockEnd)
	return head + tail
}

// contents returns the current and the desired content of the file.
func (in *integration) contents(i instance) (cur, want string, err error) {
	b, err := os.ReadFile(i.conf)
	if i.ownFile {
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return string(b), "# Managed by adguard, changes will be overwritten.\n" + in.options(), err
	}
	base := stripBlock(string(b))
	if base != "" && !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return string(b), base + blockBegin + in.options() + blockEnd, err
}

func (in *integration) marker(i instance) string {
	return filepath.Join(in.stateDir, i.name+".loaded")
}

// loaded reports whether the entry is present and loaded by dnsmasq. The marker is
// only written after dnsmasq has been restarted.
func (in *integration) loaded(i instance) bool {
	cur, want, err := in.contents(i)
	if err != nil || cur != want {
		return false
	}
	_, err = os.Stat(in.marker(i))
	return err == nil
}

// pid returns the PID of the running instance or 0.
func (in *integration) pid(i instance) int {
	b, err := os.ReadFile(fmt.Sprintf(in.pidFile, i.name))
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(string(bytes.TrimSpace(b)))
	if err != nil || pid <= 1 {
		return 0
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil || strings.TrimSpace(string(comm)) != "dnsmasq" {
		return 0
	}
	return pid
}

// restart terminates the instance and waits until UniFi has restarted it.
func (in *integration) restart(i instance) error {
	old := in.pid(i)
	if old == 0 {
		return nil // not running, reads the config on its next start
	}
	if err := syscall.Kill(old, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	for end := time.Now().Add(in.respawn); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if p := in.pid(i); p != 0 && p != old {
			return nil
		}
	}
	return fmt.Errorf("dnsmasq %q did not restart within %s", i.name, in.respawn)
}

// syntaxCheck lets dnsmasq validate the new config. An error in it would take down
// DNS and DHCP for all networks.
func (in *integration) syntaxCheck(i instance, candidate string) error {
	args := []string{"--test", "--conf-file=" + candidate}
	if i.ownFile {
		dir, name := filepath.Split(i.conf)
		args = append(args, "--conf-file="+in.mainConf, "--conf-dir="+dir+","+name)
	}
	out, err := exec.Command("dnsmasq", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("dnsmasq rejects the config: %s", bytes.TrimSpace(out))
	}
	return nil
}

func (in *integration) attach(i instance) error {
	cur, want, err := in.contents(i)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(in.stateDir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(in.stateDir, i.name+".new")
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := in.syntaxCheck(i, tmp); err != nil {
		return err
	}
	worked := i.ownFile && in.answers()

	os.Remove(in.marker(i))
	if cur != want {
		if err := os.Rename(tmp, i.conf); err != nil {
			return err
		}
	}
	err = in.restart(i)
	if err == nil && worked && !in.answersSoon() {
		err = fmt.Errorf("dnsmasq stopped answering with the entry")
	}
	if err != nil {
		return errors.Join(err, in.detach(i))
	}
	return os.WriteFile(in.marker(i), nil, 0o644)
}

// detach restores the state without adguard.
func (in *integration) detach(i instance) error {
	os.Remove(in.marker(i))
	b, err := os.ReadFile(i.conf)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if i.ownFile {
		err = os.Remove(i.conf)
	} else {
		orig := stripBlock(string(b))
		if orig == string(b) {
			return nil
		}
		err = os.WriteFile(i.conf, []byte(orig), 0o644)
	}
	if err != nil {
		return err
	}
	return in.restart(i)
}

func (in *integration) detachAll() error {
	errs := []error{in.detach(in.main())}
	for _, i := range in.wanInstances() {
		errs = append(errs, in.detach(i))
	}
	return errors.Join(errs...)
}

const (
	crashLimit  = 3
	crashWindow = 2 * time.Minute
	maxPause    = 6 * time.Hour
)

// crashing detects whether dnsmasq keeps restarting with our entry. Restarts with
// a changed UniFi config do not count: UniFi restarts dnsmasq itself after
// changes, several times in a row while the gateway boots.
func (in *integration) crashing() bool {
	p := in.pid(in.main())
	if p == 0 {
		return false
	}
	conf := in.unifiConfig()
	if in.lastPID != 0 && p != in.lastPID && conf == in.lastConf && in.loaded(in.main()) {
		in.restarts = append(in.restarts, time.Now())
	}
	in.lastPID, in.lastConf = p, conf
	for len(in.restarts) > 0 && time.Since(in.restarts[0]) > crashWindow {
		in.restarts = in.restarts[1:]
	}
	return len(in.restarts) >= crashLimit
}

// unifiConfig identifies the state of the UniFi files read by "main".
func (in *integration) unifiConfig() string {
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(in.mainEntry), "*"))
	var sb strings.Builder
	for _, f := range append(files, in.mainConf) {
		if st, err := os.Stat(f); err == nil && f != in.mainEntry {
			fmt.Fprintf(&sb, "%s %d %d\n", f, st.Size(), st.ModTime().UnixNano())
		}
	}
	return sb.String()
}

// sync adds missing entries.
func (in *integration) sync() {
	if in.crashing() {
		pause := min(in.failGap<<min(in.trips, 10), maxPause)
		in.trips++
		in.restarts = nil
		err := in.detachAll()
		for _, i := range append(in.wanInstances(), in.main()) {
			in.next[i.name] = time.Now().Add(pause)
		}
		in.log.Error("dnsmasq keeps restarting with the entry, entry removed", "retry_in", pause, "err", err)
		return
	}
	list := []instance{in.main()}
	if in.wan {
		list = append(list, in.wanInstances()...)
	}
	for _, i := range list {
		if in.loaded(i) || time.Now().Before(in.next[i.name]) {
			continue
		}
		if i.ownFile && in.pid(i) == 0 {
			continue // during boot: dnsmasq is not running yet
		}
		if err := in.attach(i); err != nil {
			in.next[i.name] = time.Now().Add(in.failGap)
			in.log.Error("dnsmasq integration failed, entry removed", "instance", i.name, "err", err)
			continue
		}
		in.next[i.name] = time.Now().Add(in.minGap)
		if i.ownFile {
			in.lastPID = in.pid(i) // our own restart does not count
		}
		in.log.Info("integrated into dnsmasq", "instance", i.name)
	}
	for _, s := range in.foreignServers() {
		if !in.warned[s] {
			in.warned[s] = true
			in.log.Warn("additional upstream in dnsmasq, queries can bypass AdGuard Home", "entry", s)
		}
	}
}

// foreignServers finds general upstreams besides ours. Because of all-servers,
// dnsmasq would query them in parallel.
func (in *integration) foreignServers() (list []string) {
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(in.mainEntry), "*"))
	for _, f := range append(files, in.mainConf) {
		if f == in.mainEntry {
			continue
		}
		b, _ := os.ReadFile(f)
		for line := range strings.Lines(string(b)) {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "server="); ok && !strings.HasPrefix(v, "/") {
				list = append(list, line)
			}
		}
	}
	return list
}

// run maintains the integration until ctx ends and then removes it.
func (in *integration) run(ctx context.Context) {
	defer close(in.stopped)
	tick := time.NewTicker(in.poll)
	defer tick.Stop()
	lastBypass, nextBypass := int64(-1), time.Time{}
	for {
		if in.enabled {
			in.sync()
		}
		if now := time.Now(); in.enabled && !in.wan && now.After(nextBypass) {
			nextBypass = now.Add(5 * time.Minute)
			n := bypassPackets()
			if lastBypass >= 0 && n > lastBypass {
				in.log.Warn("DNS queries bypass AdGuard Home through WAN instances, see wan_instances in the config", "packets", n-lastBypass)
			}
			lastBypass = n
		}
		select {
		case <-ctx.Done():
			if err := in.detachAll(); err != nil {
				in.log.Error("entry not removed cleanly", "err", err)
			} else {
				in.log.Info("entry removed from dnsmasq")
			}
			return
		case r := <-in.toggle:
			err := in.handleToggle(r.on)
			in.log.Info("integration toggled", "active", r.on, "err", err)
			r.done <- err
		case <-tick.C:
		}
	}
}

// answers queries dnsmasq the way the gateway itself does.
func (in *integration) answers() bool {
	q, _ := newQuery(quad9Name, typeA)
	c, err := net.Dial("udp", in.dnsAddr)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	if _, err = c.Write(q.message(1, flagRD, 0)); err != nil {
		return false
	}
	n, err := c.Read(buf)
	return err == nil && n >= headerLen && rcodeOf(buf) != rcodeServFail
}

func (in *integration) answersSoon() bool {
	for end := time.Now().Add(in.respawn); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if in.answers() {
			return true
		}
	}
	return false
}

// bypassPackets counts DNS packets that UniFi redirects to WAN instances. This
// affects devices with a policy-based route.
func bypassPackets() int64 {
	var sum int64
	for _, cmd := range []string{"iptables-save", "ip6tables-save"} {
		out, _ := exec.Command(cmd, "-c", "-t", "nat").Output()
		sum += countRedirects(string(out))
	}
	return sum
}

func countRedirects(rules string) (sum int64) {
	for line := range strings.Lines(rules) {
		counter, rule, ok := strings.Cut(line, "] ")
		if !ok || !strings.Contains(rule, "--dport 53 ") || !strings.Contains(rule, "--mark ") ||
			!strings.Contains(rule, "-j REDIRECT") {
			continue
		}
		pkts, _, _ := strings.Cut(strings.TrimPrefix(counter, "["), ":")
		n, _ := strconv.ParseInt(pkts, 10, 64)
		sum += n
	}
	return sum
}
