package main

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

var leaseFile = "/run/dnsmasq.lease"

const maxClients = 4096

// clients tracks which devices have sent queries. Kept in memory only.
type clients struct {
	mu   sync.Mutex
	seen map[netip.Addr]*client
}

type client struct {
	mac     string
	queries int
	last    time.Time
}

func (c *clients) note(q *query) {
	if !q.clientIP.IsValid() || q.clientIP.IsLoopback() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[netip.Addr]*client{}
	}
	e := c.seen[q.clientIP]
	if e == nil {
		if len(c.seen) >= maxClients {
			return
		}
		e = &client{}
		c.seen[q.clientIP] = e
	}
	if q.clientMAC != nil {
		e.mac = q.clientMAC.String()
	}
	e.queries++
	e.last = time.Now()
}

// mac returns the MAC that dnsmasq has reported for ip, or "".
func (c *clients) mac(ip netip.Addr) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.seen[ip]; e != nil {
		return e.mac
	}
	return ""
}

// list shows all devices. The names come from DHCP or, if missing there, from
// deviceName.
func (c *clients) list(deviceName func(netip.Addr) string) string {
	names := leaseNames()
	fromUnifi := map[netip.Addr]string{}
	for _, ip := range c.ips() {
		fromUnifi[ip] = deviceName(ip)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var sb strings.Builder
	fmt.Fprintf(&sb, "%-39s %-17s %8s %-8s %s\n", "IP", "MAC", "QUERIES", "LAST", "NAME")
	for _, ip := range slices.SortedFunc(maps.Keys(c.seen), netip.Addr.Compare) {
		e := c.seen[ip]
		name := names[ip.String()]
		if name == "" {
			name = names[e.mac]
		}
		if name == "" {
			name = fromUnifi[ip]
		}
		fmt.Fprintf(&sb, "%-39s %-17s %8d %-8s %s\n", ip, e.mac, e.queries, e.last.Format("15:04:05"), name)
	}
	return sb.String()
}

func (c *clients) ips() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Collect(maps.Keys(c.seen))
}

// leaseNames reads device names from the DHCP leases, by IP and by MAC.
func leaseNames() map[string]string {
	names := map[string]string{}
	b, _ := os.ReadFile(leaseFile)
	for line := range strings.Lines(string(b)) {
		// expiry, MAC, IP, name, client ID
		if f := strings.Fields(line); len(f) >= 4 && f[3] != "*" {
			names[strings.ToLower(f[1])] = f[3]
			names[f[2]] = f[3]
		}
	}
	return names
}
