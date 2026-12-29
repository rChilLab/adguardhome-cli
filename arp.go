package main

import (
	"net"
	"net/netip"
	"os"
	"strings"
)

var arpTable = "/proc/net/arp"

// lookupMAC looks up the MAC of an IPv4 address in the ARP table. dnsmasq does
// not add a MAC to TCP queries until it knows the client from a UDP query (seen
// with 2.91). IPv6 is not listed here.
func lookupMAC(ip netip.Addr) net.HardwareAddr {
	if !ip.Is4() {
		return nil
	}
	data, err := os.ReadFile(arpTable)
	if err != nil {
		return nil
	}
	for line := range strings.Lines(string(data)) {
		// IP, type, flags, MAC, mask, interface. Flags 0x0: incomplete.
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != ip.String() || f[2] == "0x0" {
			continue
		}
		if mac, err := net.ParseMAC(f[3]); err == nil && len(mac) == 6 {
			return mac
		}
	}
	return nil
}
