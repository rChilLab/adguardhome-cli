package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Names of the devices from UniFi. AGH asks the gateway for the name of a
// client with a reverse lookup (PTR). dnsmasq knows the names from DHCP and passes
// the other lookups for private addresses on to us, see integration.options.

const (
	namesInterval = 5 * time.Minute
	namesRetry    = 30 * time.Second
	namesTTL      = 60
)

// The local database of UniFi Network. It is only read.
var (
	postgresSocket = "/run/postgresql/.s.PGSQL.5434"
	mongoShell     = "/usr/bin/mongo"
)

// to_jsonb instead of column names, so that a missing column is not an error.
const (
	postgresQuery = `SELECT json_build_object('mac', j->'mac', 'name', j->'name', 'hostname', j->'hostname')
FROM (SELECT to_jsonb(u) AS j FROM config.user_client u) t`
	mongoQuery = `db.user.find({}, {_id: 0, mac: 1, name: 1, hostname: 1}).forEach(function (u) { print(JSON.stringify(u)); })`
)

type unifiNames struct {
	mu    sync.RWMutex
	byMAC map[string]string
}

func (n *unifiNames) get(mac string) string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.byMAC[mac]
}

// run keeps the names up to date until ctx ends. Without UniFi Network it does nothing.
func (n *unifiNames) run(ctx context.Context, log *slog.Logger) {
	lastErr := ""
	for {
		wait := namesInterval
		names, err := readUnifiNames(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && names != nil:
			n.mu.Lock()
			n.byMAC = names
			n.mu.Unlock()
			lastErr = ""
		case err != nil:
			// The previous names stay valid.
			wait = namesRetry
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Warn("device names from UniFi not available", "err", err)
			}
		default:
			wait = namesRetry // the database may not have started yet
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// readUnifiNames returns the names by MAC. The result is nil without a database.
func readUnifiNames(ctx context.Context) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if _, err := os.Stat(postgresSocket); err == nil {
		dir, port := postgresSocket[:strings.LastIndexByte(postgresSocket, '/')], postgresSocket[strings.LastIndexByte(postgresSocket, '.')+1:]
		cmd = exec.CommandContext(ctx, "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align", "--no-password",
			"--host="+dir, "--port="+port, "--username=unifi_network_admin", "--dbname=unifi-network", "--command="+postgresQuery)
		cmd.Env = append(os.Environ(), "PGCONNECT_TIMEOUT=5",
			"PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=5s")
	} else if _, err := os.Stat(mongoShell); err == nil {
		cmd = exec.CommandContext(ctx, mongoShell, "--quiet", "127.0.0.1:27117/ace", "--eval", mongoQuery)
	} else {
		return nil, nil
	}
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return nil, fmt.Errorf("%w %s", err, msg)
	}
	return parseUnifiNames(out)
}

func parseUnifiNames(b []byte) (map[string]string, error) {
	names := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(b)); ; {
		var d struct{ MAC, Name, Hostname string }
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return names, nil
		} else if err != nil {
			return nil, errors.New("unexpected output of the UniFi database")
		}
		mac := strings.ToLower(d.MAC)
		if len(mac) != 17 {
			continue
		}
		// The name given in UniFi, then the one sent by the device. The default names
		// of the UniFi UI for other devices are not in the database.
		name := strings.TrimSpace(d.Name)
		if name == "" {
			name = strings.TrimSpace(d.Hostname)
		}
		if name != "" {
			names[mac] = name
		}
	}
}

var umlauts = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss", "'", "", "’", "")

// hostLabel turns a device name into a valid host name without dots.
func hostLabel(name string) string {
	var sb strings.Builder
	for _, r := range umlauts.Replace(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			sb.WriteRune(r)
		case sb.Len() > 0 && !strings.HasSuffix(sb.String(), "-"):
			sb.WriteByte('-')
		}
	}
	s := sb.String()
	return strings.Trim(s[:min(len(s), 63)], "-")
}

// reverseAddr returns the address of a complete reverse lookup name.
func reverseAddr(name string) (netip.Addr, bool) {
	if v4, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		p := strings.Split(v4, ".")
		if len(p) != 4 {
			return netip.Addr{}, false
		}
		a, err := netip.ParseAddr(p[3] + "." + p[2] + "." + p[1] + "." + p[0])
		return a, err == nil
	}
	v6, ok := strings.CutSuffix(name, ".ip6.arpa")
	if p := strings.Split(v6, "."); ok && len(p) == 32 {
		var a [16]byte
		for i, d := range p {
			n, err := strconv.ParseUint(d, 16, 4)
			if err != nil {
				return netip.Addr{}, false
			}
			a[15-i/2] |= byte(n) << (4 * (i % 2))
		}
		return netip.AddrFrom16(a), true
	}
	return netip.Addr{}, false
}

// deviceName returns the UniFi name of the device with this address.
func (r *resolver) deviceName(ip netip.Addr) string {
	mac := r.clients.mac(ip)
	if mac == "" {
		mac = lookupMAC(ip).String()
	}
	return r.names.get(mac)
}

// reverse answers lookups for private addresses. They are never forwarded.
func (r *resolver) reverse(q *query) []byte {
	ip, ok := reverseAddr(q.name)
	if !ok {
		return q.reply(rcodeNXDomain)
	}
	label := hostLabel(r.deviceName(ip))
	if label == "" {
		return q.reply(rcodeNXDomain)
	}
	if q.qtype != typePTR {
		return q.reply(rcodeSuccess)
	}
	plain := *q
	plain.hasOPT = false
	b := plain.reply(rcodeSuccess)
	b[7] = 1                                               // one answer
	b = append(b, 0xC0, headerLen, 0, typePTR, 0, classIN) // name: pointer to the question
	b = binary.BigEndian.AppendUint32(b, namesTTL)
	b = binary.BigEndian.AppendUint16(b, uint16(len(label)+2))
	b = append(b, byte(len(label)))
	return append(append(b, label...), 0)
}
