package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The fallback is hardcoded because it has to work without DNS resolution.
const quad9Name = "dns.quad9.net"

var quad9Addrs = []string{"9.9.9.9:443", "149.112.112.112:443"}

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)

type config struct {
	listen          netip.AddrPort
	aghURL          *url.URL
	aghConnectIP    netip.Addr // only set if aghURL contains a host name
	aghBackupURL    *url.URL   // optional second way to AGH, nil if not set
	reportClient    bool
	clientIDFromMAC bool
	wanInstances    bool
	unifiNames      bool
	autoActivate    bool
	cacheSize       int
	cacheMaxAge     time.Duration
	aghTimeout      time.Duration
	healthInterval  time.Duration
	upgradeRepo     string // <owner>/<repo> on GitHub
	healthDomain    string
}

func defaultConfig() *config {
	return &config{
		listen:         netip.MustParseAddrPort("127.0.0.1:5354"),
		reportClient:   true,
		unifiNames:     true,
		autoActivate:   true,
		cacheMaxAge:    5 * time.Minute,
		aghTimeout:     2 * time.Second,
		healthInterval: 10 * time.Second,
		healthDomain:   quad9Name,
		upgradeRepo:    "rChilLab/adguardhome-cli",
	}
}

// parseConfig reads simple "key: value" lines. Unknown keys are an error so that
// typos are noticed.
func parseConfig(r io.Reader) (*config, error) {
	c := defaultConfig()
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", n)
		}
		val, _, _ = strings.Cut(val, " #")
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if err := c.set(strings.TrimSpace(key), val); err != nil {
			return nil, fmt.Errorf("line %d: %s: %w", n, key, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if c.aghURL == nil {
		return nil, fmt.Errorf("agh_url is missing")
	}
	// A host name would have to be resolved by DNS, which means by ourselves.
	_, err := netip.ParseAddr(c.aghURL.Hostname())
	switch isName := err != nil; {
	case isName && !c.aghConnectIP.IsValid():
		return nil, fmt.Errorf("agh_url contains a host name, so agh_connect_ip has to be set to the IP address")
	case !isName && c.aghConnectIP.IsValid():
		return nil, fmt.Errorf("agh_connect_ip is only allowed if agh_url contains a host name, clear it with agh_connect_ip=")
	}
	return c, nil
}

func (c *config) set(key, val string) (err error) {
	switch key {
	case "listen":
		c.listen, err = netip.ParseAddrPort(val)
		// The IP and MAC inside queries can only be trusted if they come from
		// dnsmasq on this device.
		if err == nil && !c.listen.Addr().IsLoopback() {
			err = fmt.Errorf("only loopback addresses are allowed")
		}
	case "agh_url":
		c.aghURL, err = parseAGHURL(val)
	case "agh_backup_url":
		c.aghBackupURL = nil
		if val == "" {
			break
		}
		if c.aghBackupURL, err = parseAGHURL(val); err == nil {
			if _, err = netip.ParseAddr(c.aghBackupURL.Hostname()); err != nil {
				err = fmt.Errorf("expected an IP address, not a host name")
			}
		}
	case "agh_connect_ip", "agh_ip": // agh_ip is the name used in 0.5.0
		c.aghConnectIP = netip.Addr{}
		if val != "" {
			c.aghConnectIP, err = netip.ParseAddr(val)
		}
	case "report_client_info":
		c.reportClient, err = strconv.ParseBool(val)
	case "client_id_from_mac":
		c.clientIDFromMAC, err = strconv.ParseBool(val)
	case "wan_instances":
		c.wanInstances, err = strconv.ParseBool(val)
	case "unifi_names":
		c.unifiNames, err = strconv.ParseBool(val)
	case "upgrade_repo":
		c.upgradeRepo = val
		if val != "" && !repoPattern.MatchString(val) {
			err = fmt.Errorf("expected <owner>/<repo>")
		}
	case "auto_activate":
		c.autoActivate, err = strconv.ParseBool(val)
	case "cache_size":
		c.cacheSize, err = parseSize(val)
	case "cache_max_age":
		c.cacheMaxAge, err = parseDuration(val, time.Second, 24*time.Hour)
	case "agh_timeout":
		c.aghTimeout, err = parseDuration(val, 100*time.Millisecond, 4*time.Second)
	case "health_interval":
		c.healthInterval, err = parseDuration(val, time.Second, 5*time.Minute)
	case "health_domain":
		c.healthDomain = val
		_, err = newQuery(val, typeA)
	default:
		err = fmt.Errorf("unknown key")
	}
	return err
}

// parseSize reads sizes such as 10MB. 0 disables the cache.
func parseSize(s string) (int, error) {
	num, unit := strings.ToUpper(s), 1
	for _, u := range []struct {
		suffix string
		factor int
	}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"B", 1}} {
		if v, ok := strings.CutSuffix(num, u.suffix); ok {
			num, unit = strings.TrimSpace(v), u.factor
			break
		}
	}
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 || n > 100<<20/unit {
		return 0, fmt.Errorf("expected a size between 0 and 100MB")
	}
	return n * unit, nil
}

func loadConfig(path string) (*config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := parseConfig(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// String shows all effective values, including defaults.
func (c *config) String() string {
	connectIP, backupURL := "", ""
	if c.aghConnectIP.IsValid() {
		connectIP = c.aghConnectIP.String()
	}
	if c.aghBackupURL != nil {
		backupURL = c.aghBackupURL.String()
	}
	return fmt.Sprintf(`agh_url: %s
agh_connect_ip: %s
agh_backup_url: %s
listen: %s
report_client_info: %t
client_id_from_mac: %t
auto_activate: %t
wan_instances: %t
unifi_names: %t
cache_size: %d
cache_max_age: %s
agh_timeout: %s
health_interval: %s
health_domain: %s
upgrade_repo: %s
`, c.aghURL, connectIP, backupURL, c.listen, c.reportClient, c.clientIDFromMAC, c.autoActivate, c.wanInstances, c.unifiNames,
		c.cacheSize, c.cacheMaxAge, c.aghTimeout, c.healthInterval, c.healthDomain, c.upgradeRepo)
}

func parseDuration(s string, lo, hi time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err == nil && (d < lo || d > hi) {
		err = fmt.Errorf("must be between %s and %s", lo, hi)
	}
	return d, err
}

func parseAGHURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("expected http:// or https://")
	}
	if _, err = netip.ParseAddr(u.Hostname()); err != nil {
		if _, err = newQuery(u.Hostname(), typeA); err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("invalid host name %q", u.Hostname())
		}
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	if u.Path == "" {
		u.Path = "/dns-query"
	}
	return u, nil
}
