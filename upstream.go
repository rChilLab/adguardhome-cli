package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const dnsMessageType = "application/dns-message"

// errNoAnswer: AGH is reachable but deliberately does not answer the query (HTTP
// 200 without content, for example for blocked clients). This is not an outage.
var errNoAnswer = errors.New("no DNS answer")

// statusError is an HTTP response other than 200.
type statusError int

func (e statusError) Error() string {
	msg := fmt.Sprintf("HTTP status %d", int(e))
	if e == http.StatusNotFound {
		msg += " (is http.doh.insecure_enabled set in AdGuard Home?)"
	}
	return msg
}

// doh sends queries over DNS-over-HTTPS (RFC 8484).
type doh struct {
	url    string
	client *http.Client
}

func newDoH(url string, tr *http.Transport) *doh {
	return &doh{url: url, client: &http.Client{
		Transport: tr,
		// No redirects: client data only goes to the configured address.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// newAGH returns the ways to AGH in the order in which they are tried: agh_url and,
// if set, agh_backup_url.
func newAGH(c *config) []*doh {
	agh := []*doh{newAGHClient(c.aghURL, c.aghConnectIP)}
	if c.aghBackupURL != nil {
		agh = append(agh, newAGHClient(c.aghBackupURL, netip.Addr{}))
	}
	return agh
}

// newAGHClient connects to ip if it is valid. The certificate is always verified
// against the host in u.
func newAGHClient(u *url.URL, ip netip.Addr) *doh {
	d := &net.Dialer{KeepAlive: 15 * time.Second}
	dial := d.DialContext
	if ip.IsValid() {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	return newDoH(u.String(), &http.Transport{
		DialContext:         dial,
		TLSHandshakeTimeout: 2 * time.Second,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
	})
}

// newFallback always connects to the fixed addresses. The certificate is verified
// against the name in the URL.
func newFallback(name string, addrs []string) *doh {
	d := &net.Dialer{Timeout: time.Second}
	return newDoH("https://"+name+"/dns-query", &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var errs []error
			for _, a := range addrs {
				conn, err := d.DialContext(ctx, network, a)
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 2 * time.Second,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		// Detects dead connections, for example after a WAN failover.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 2 * time.Second},
	})
}

// exchange sends q to base+suffix and returns the adapted response.
func (d *doh) exchange(ctx context.Context, q *query, suffix string, hdr http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url+suffix, bytes.NewReader(q.upstreamMessage()))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)
	req.Header.Set("User-Agent", "adguard")
	// Empty value: not sent, but it lets net/http retry if a reused connection
	// has just been closed.
	req.Header["Idempotency-Key"] = nil

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, statusError(resp.StatusCode)
	}
	if len(body) == 0 {
		return nil, errNoAnswer
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, dnsMessageType) {
		return nil, fmt.Errorf("unexpected content type %q", ct)
	}
	return q.adoptResponse(body)
}
