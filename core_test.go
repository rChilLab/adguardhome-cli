package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testIP  = netip.MustParseAddr("10.1.2.3")
	testMAC = net.HardwareAddr{0xAA, 0xBB, 0xCC, 1, 2, 3}
)

// clientQuery builds a query the way dnsmasq forwards it.
func clientQuery(t testing.TB, name string, ip netip.Addr, mac net.HardwareAddr, size uint16) []byte {
	t.Helper()
	q, err := newQuery(name, typeA)
	if err != nil {
		t.Fatal(err)
	}
	q.hasOPT, q.do = true, true
	msg := q.message(0x1234, flagRD|flagCD, size)
	var opts []byte
	if ip.IsValid() {
		family, a := uint16(1), ip.AsSlice()
		if ip.Is6() {
			family = 2
		}
		opts = binary.BigEndian.AppendUint16(opts, optECS)
		opts = binary.BigEndian.AppendUint16(opts, uint16(4+len(a)))
		opts = binary.BigEndian.AppendUint16(opts, family)
		opts = append(append(opts, byte(len(a)*8), 0), a...)
	}
	if mac != nil {
		opts = binary.BigEndian.AppendUint16(opts, optMAC)
		opts = binary.BigEndian.AppendUint16(opts, uint16(len(mac)))
		opts = append(opts, mac...)
	}
	binary.BigEndian.PutUint16(msg[len(msg)-2:], uint16(len(opts)))
	return append(msg, opts...)
}

type seen struct {
	path, realIP, host string
	body               []byte
}

// upstream is a controllable DoH server.
type upstream struct {
	mu      sync.Mutex
	reqs    []seen
	respond http.HandlerFunc // nil: answer with rcode/last
	rcode   uint16
	last    byte // last octet of the A answer
	pad     int  // number of A records
}

func (u *upstream) set(fn func()) { u.mu.Lock(); fn(); u.mu.Unlock() }

func (u *upstream) take() []seen {
	u.mu.Lock()
	defer u.mu.Unlock()
	r := u.reqs
	u.reqs = nil
	return r
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.reqs = append(u.reqs, seen{r.URL.Path, r.Header.Get("X-Real-IP"), r.Host, body})
	respond, rcode, last, n := u.respond, u.rcode, u.last, max(u.pad, 1)
	u.mu.Unlock()
	if respond != nil {
		respond(w, r)
		return
	}
	w.Header().Set("Content-Type", dnsMessageType)
	w.Write(answer(body, rcode, last, n))
}

func answer(query []byte, rcode uint16, last byte, n int) []byte {
	q, err := parseQuery(query)
	if err != nil {
		panic(err)
	}
	q.hasOPT = false
	b := q.message(0, flagQR|flagRD|flagRA|rcode, 0)
	binary.BigEndian.PutUint16(b[6:], uint16(n))
	for range n {
		b = append(b, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last)
	}
	return b
}

type env struct {
	agh, fb *upstream
	aghSrv  *httptest.Server
	res     *resolver
	addr    string
}

// start runs the proxy. The CA of tlsAGH, if given, is trusted for AGH.
func start(t *testing.T, tweak func(*config), tlsAGH ...*httptest.Server) *env {
	t.Helper()
	e := &env{agh: &upstream{last: 1}, fb: &upstream{last: 9}}
	e.aghSrv = httptest.NewServer(e.agh)
	t.Cleanup(e.aghSrv.Close)
	fbSrv := httptest.NewTLSServer(e.fb)
	t.Cleanup(fbSrv.Close)

	cfg, err := parseConfig(strings.NewReader("agh_url: " + e.aghSrv.URL))
	if err != nil {
		t.Fatal(err)
	}
	cfg.listen = netip.MustParseAddrPort("127.0.0.1:0")
	cfg.aghTimeout = 300 * time.Millisecond
	cfg.healthInterval = 50 * time.Millisecond
	if tweak != nil {
		tweak(cfg)
	}
	// The httptest certificate is valid for example.com. The first address is dead.
	fb := newFallback("example.com", []string{"127.0.0.1:1", fbSrv.Listener.Addr().String()})
	fb.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
		RootCAs: fbSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
	log := slog.New(slog.DiscardHandler)
	agh := newAGH(cfg)
	for _, s := range tlsAGH {
		agh[0].client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{
			RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		}
	}
	e.res = newResolver(cfg, agh, fb, log)
	srv, err := listen(cfg, e.res, log)
	if err != nil {
		t.Fatal(err)
	}
	e.addr = srv.udp.LocalAddr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- srv.serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return e
}

func ask(t *testing.T, network, addr string, msg []byte) []byte {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if network == "tcp" {
		msg = append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
	}
	c.Write(msg)
	buf := make([]byte, 65537)
	if network == "tcp" {
		if _, err = io.ReadFull(c, buf[:2]); err != nil {
			t.Fatal(err)
		}
		n := binary.BigEndian.Uint16(buf)
		_, err = io.ReadFull(c, buf[:n])
		buf = buf[:n]
	} else {
		var n int
		n, err = c.Read(buf)
		buf = buf[:n]
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func last(b []byte) byte { return b[len(b)-1] }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}

// find returns the query for name, ignoring health checks.
func find(reqs []seen, name string) *seen {
	for i, r := range reqs {
		if q, err := parseQuery(r.body); err == nil && q.name == name {
			return &reqs[i]
		}
	}
	return nil
}

func assertClean(t *testing.T, body []byte) {
	t.Helper()
	if bytes.Contains(body, testIP.AsSlice()) || bytes.Contains(body, testMAC) {
		t.Errorf("client data in query: %x", body)
	}
	q, err := parseQuery(body)
	if err != nil || !q.hasOPT || !q.do || q.clientIP.IsValid() || q.clientMAC != nil || q.flags&flagCD == 0 {
		t.Errorf("unexpected query %+v, %v", q, err)
	}
}

func TestClientInfoToAGH(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		for _, tc := range []struct {
			name, ip, wantIP, wantPath string
			report, macID              bool
		}{
			{"ipv4", "10.1.2.3", "10.1.2.3", "/dns-query", true, false},
			{"ipv6", "2001:db8::5", "2001:db8::5", "/dns-query", true, false},
			{"clientid", "10.1.2.3", "10.1.2.3", "/dns-query/aa-bb-cc-01-02-03", true, true},
			{"off", "10.1.2.3", "", "/dns-query", false, false},
			{"gateway itself", "127.0.0.1", "", "/dns-query", true, false},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				e := start(t, func(c *config) { c.reportClient, c.clientIDFromMAC = tc.report, tc.macID })
				resp := ask(t, network, e.addr, clientQuery(t, "WwW.Example.org", netip.MustParseAddr(tc.ip), testMAC, 1232))
				if last(resp) != 1 || binary.BigEndian.Uint16(resp) != 0x1234 || !bytes.Contains(resp, []byte("WwW\x07Example")) {
					t.Errorf("response %x", resp)
				}
				got := find(e.agh.take(), "www.example.org")
				if got == nil || got.realIP != tc.wantIP || got.path != tc.wantPath {
					t.Fatalf("AGH saw %+v", got)
				}
				assertClean(t, got.body)
			})
		}
	}
}

func TestFallbackAndReturn(t *testing.T) {
	e := start(t, nil)
	msg := clientQuery(t, "a.test", testIP, testMAC, 1232)
	if last(ask(t, "udp", e.addr, msg)) != 1 {
		t.Fatal("AGH not used")
	}
	// Close the connection without a response: the first query has to succeed.
	e.agh.set(func() { e.agh.respond = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) } })
	if last(ask(t, "udp", e.addr, msg)) != 9 {
		t.Fatal("first query after outage did not use the fallback")
	}
	got := find(e.fb.take(), "a.test")
	if got == nil || got.realIP != "" || got.path != "/dns-query" {
		t.Fatalf("fallback saw %+v", got)
	}
	assertClean(t, got.body)

	eventually(t, "switch to fallback", e.res.down)
	e.agh.take()
	if last(ask(t, "udp", e.addr, msg)) != 9 || find(e.agh.take(), "a.test") != nil {
		t.Fatal("AGH queried although it is down")
	}
	e.agh.set(func() { e.agh.respond = nil })
	eventually(t, "return to AGH", func() bool { return !e.res.down() })
	if last(ask(t, "udp", e.addr, msg)) != 1 {
		t.Fatal("AGH not used after return")
	}
}

func TestHangingAGH(t *testing.T) {
	e := start(t, nil)
	e.agh.set(func() {
		e.agh.respond = func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}
	})
	if last(ask(t, "udp", e.addr, clientQuery(t, "a.test", testIP, nil, 1232))) != 9 {
		t.Fatal("no fallback on timeout")
	}
	eventually(t, "switch", e.res.down)
}

func TestDroppedByAGHIsNotAnOutage(t *testing.T) {
	e := start(t, nil)
	e.agh.set(func() { e.agh.respond = func(http.ResponseWriter, *http.Request) {} })
	resp := ask(t, "udp", e.addr, clientQuery(t, "a.test", testIP, nil, 1232))
	if rcodeOf(resp) != rcodeRefused {
		t.Errorf("rcode %d", rcodeOf(resp))
	}
	time.Sleep(700 * time.Millisecond)
	if e.res.down() || find(e.fb.take(), "a.test") != nil {
		t.Error("blocked client got out through the fallback")
	}
}

func TestHTTPErrorSwitches(t *testing.T) {
	e := start(t, nil)
	e.agh.set(func() { e.agh.respond = http.NotFound })
	eventually(t, "switch on HTTP 404", e.res.down)
}

func TestServFail(t *testing.T) {
	t.Run("AGH upstreams dead", func(t *testing.T) {
		e := start(t, nil)
		e.agh.set(func() { e.agh.rcode = rcodeServFail })
		eventually(t, "switch", e.res.down)
	})
	t.Run("internet dead", func(t *testing.T) {
		e := start(t, nil)
		e.agh.set(func() { e.agh.rcode = rcodeServFail })
		e.fb.set(func() { e.fb.rcode = rcodeServFail })
		time.Sleep(time.Second)
		if e.res.down() {
			t.Error("left AGH although the internet is down")
		}
	})
}

func TestBothDead(t *testing.T) {
	e := start(t, nil)
	e.aghSrv.Close()
	e.fb.set(func() { e.fb.respond = http.NotFound })
	if rc := rcodeOf(ask(t, "udp", e.addr, clientQuery(t, "a.test", testIP, nil, 1232))); rc != rcodeServFail {
		t.Errorf("rcode %d", rc)
	}
}

func TestFallbackRejectsWrongCert(t *testing.T) {
	e := start(t, nil)
	tr := e.res.fallback.client.Transport.(*http.Transport)
	wrong := newDoH("https://dns.quad9.net/dns-query", tr)
	q, _ := newQuery("a.test", typeA)
	if _, err := wrong.exchange(context.Background(), q, "", nil); err == nil {
		t.Error("accepted a wrong certificate")
	}
}

func TestAGHWithHostName(t *testing.T) {
	agh := &upstream{last: 7}
	srv := httptest.NewTLSServer(agh) // the certificate is valid for example.com
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for host, want := range map[string]byte{"example.com": 7, "wrong.test": 9} {
		t.Run(host, func(t *testing.T) {
			e := start(t, func(c *config) {
				if err := errors.Join(c.set("agh_url", "https://"+host+":"+port), c.set("agh_connect_ip", "127.0.0.1")); err != nil {
					t.Fatal(err)
				}
			}, srv)
			if got := last(ask(t, "udp", e.addr, clientQuery(t, "a.test", testIP, testMAC, 1232))); got != want {
				t.Errorf("answer from %d", got)
			}
			got := find(agh.take(), "a.test")
			if want == 9 {
				if got != nil {
					t.Error("query sent in spite of a wrong certificate")
				}
				eventually(t, "switch to fallback", e.res.down)
			} else if got == nil || got.realIP != "10.1.2.3" || got.host != host+":"+port {
				t.Errorf("AGH saw %+v", got)
			}
		})
	}
}

func TestBackup(t *testing.T) {
	backup := &upstream{last: 5}
	srv := httptest.NewServer(backup)
	t.Cleanup(srv.Close)
	e := start(t, func(c *config) {
		if err := c.set("agh_backup_url", srv.URL); err != nil {
			t.Fatal(err)
		}
	})
	msg := clientQuery(t, "a.test", testIP, testMAC, 1232)
	expect := func(what string, want byte) {
		t.Helper()
		if got := last(ask(t, "udp", e.addr, msg)); got != want {
			t.Fatalf("%s: answer from %d", what, got)
		}
	}
	level := func(want int32) func() bool { return func() bool { return e.res.level.Load() == want } }
	dead := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	expect("all up", 1)
	if find(backup.take(), "a.test") != nil {
		t.Error("backup used without need")
	}

	// A reverse proxy without its backend answers with an HTTP error.
	e.agh.set(func() {
		e.agh.respond = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	})
	expect("first query with a broken reverse proxy", 5)
	if got := find(backup.take(), "a.test"); got == nil || got.realIP != "10.1.2.3" {
		t.Errorf("backup saw %+v", got)
	}
	e.agh.set(func() { e.agh.respond = dead })
	expect("agh_url dead", 5)
	eventually(t, "switch to backup", level(1))
	e.agh.take()
	expect("on backup", 5)
	if find(e.agh.take(), "a.test") != nil {
		t.Error("agh_url queried although it is down")
	}
	if find(e.fb.take(), "a.test") != nil {
		t.Error("query sent to Quad9 although the backup works")
	}

	// A blocked client stays blocked on the backup.
	backup.set(func() { backup.respond = func(http.ResponseWriter, *http.Request) {} })
	if rc := rcodeOf(ask(t, "udp", e.addr, msg)); rc != rcodeRefused {
		t.Errorf("blocked client: rcode %d", rc)
	}

	backup.set(func() { backup.respond = dead })
	expect("both dead", 9)
	eventually(t, "switch to Quad9", level(2))
	backup.set(func() { backup.respond = nil })
	eventually(t, "return to backup", level(1))
	expect("backup is back", 5)
	e.agh.set(func() { e.agh.respond = nil })
	eventually(t, "return to agh_url", level(0))
	expect("agh_url is back", 1)
}

func TestTruncation(t *testing.T) {
	e := start(t, nil)
	e.agh.set(func() { e.agh.pad = 200 })
	msg := clientQuery(t, "a.test", testIP, nil, 1232)
	udp := ask(t, "udp", e.addr, msg)
	if len(udp) > 1232 || binary.BigEndian.Uint16(udp[2:])&flagTC == 0 {
		t.Errorf("UDP: %d bytes, flags %x", len(udp), udp[2:4])
	}
	if tcp := ask(t, "tcp", e.addr, msg); len(tcp) < 3200 || binary.BigEndian.Uint16(tcp[2:])&flagTC != 0 {
		t.Errorf("TCP: %d bytes", len(tcp))
	}
}

func TestPrivateReverse(t *testing.T) {
	for name, want := range map[string]bool{
		"1.0.168.192.in-addr.arpa": true, "168.192.in-addr.arpa": true,
		"lb._dns-sd._udp.0.0.168.192.in-addr.arpa": true,
		"1.1.16.172.in-addr.arpa":                  true, "1.1.31.172.in-addr.arpa": true,
		"1.1.32.172.in-addr.arpa": false, "1.1.15.172.in-addr.arpa": false,
		"1.1.64.100.in-addr.arpa": true, "1.1.128.100.in-addr.arpa": false,
		"8.8.8.8.in-addr.arpa": false, "10.example.org": false, "arpa": false,
		"1.0.0.0.d.f.ip6.arpa": true, "5.b.e.f.ip6.arpa": true, "1.0.0.2.ip6.arpa": false,
	} {
		if got := isPrivateReverse(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	e := start(t, nil)
	resp := ask(t, "udp", e.addr, clientQuery(t, "5.0.168.192.in-addr.arpa", testIP, nil, 1232))
	if rcodeOf(resp) != rcodeNXDomain || find(e.agh.take(), "5.0.168.192.in-addr.arpa") != nil {
		t.Errorf("rcode %d", rcodeOf(resp))
	}
}

func TestResponseLosesECS(t *testing.T) {
	msg := clientQuery(t, "a.test", testIP, testMAC, 1232)
	q, err := parseQuery(msg)
	if err != nil {
		t.Fatal(err)
	}
	resp := bytes.Clone(msg)
	resp[2] |= 0x80
	out, err := q.adoptResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	out[2] &^= 0x80
	got, err := parseQuery(out)
	if err != nil || got.clientIP.IsValid() || got.clientMAC == nil {
		t.Errorf("%+v %v", got, err)
	}
	other, _ := newQuery("b.test", typeA)
	if _, err := other.adoptResponse(answer(q.upstreamMessage(), 0, 1, 1)); err == nil {
		t.Error("accepted the answer to a different question")
	}
}

func TestMACFromARPTable(t *testing.T) {
	old := arpTable
	arpTable = filepath.Join(t.TempDir(), "arp")
	t.Cleanup(func() { arpTable = old })
	os.WriteFile(arpTable, []byte(`IP address       HW type     Flags       HW address            Mask     Device
10.1.2.4         0x1         0x0         00:00:00:00:00:00     *        br2
10.1.2.3         0x1         0x2         aa:bb:cc:01:02:03     *        br2
`), 0o600)
	e := start(t, func(c *config) { c.clientIDFromMAC = true })
	for ip, want := range map[string]string{
		"10.1.2.3": "/dns-query/aa-bb-cc-01-02-03", "10.1.2.4": "/dns-query", "10.1.2.5": "/dns-query",
	} {
		ask(t, "tcp", e.addr, clientQuery(t, "a.test", netip.MustParseAddr(ip), nil, 1232))
		if got := find(e.agh.take(), "a.test"); got == nil || got.path != want {
			t.Errorf("%s: %+v", ip, got)
		}
	}
}

func TestCache(t *testing.T) {
	e := start(t, func(c *config) { c.cacheSize = 5000 })
	ask1 := func(name string, ip string) []byte {
		return ask(t, "udp", e.addr, clientQuery(t, name, netip.MustParseAddr(ip), testMAC, 1232))
	}
	asked := func(name string) bool { return find(e.agh.take(), name) != nil }

	ask1("a.test", "10.1.2.3")
	if !asked("a.test") {
		t.Fatal("first query did not reach AGH")
	}
	if r := ask1("A.test", "10.1.2.3"); asked("a.test") || last(r) != 1 || !bytes.Contains(r, []byte("\x01A\x04test")) {
		t.Errorf("cache not used: %x", r)
	}
	if ask1("a.test", "10.1.2.4"); !asked("a.test") {
		t.Error("device got the answer of another one")
	}
	// The TTL counts down.
	c := e.res.cache
	c.mu.Lock()
	for _, el := range c.entries {
		el.Value.(*cacheEntry).stored = time.Now().Add(-20 * time.Second)
	}
	c.mu.Unlock()
	if r := ask1("a.test", "10.1.2.3"); binary.BigEndian.Uint32(r[len(r)-10:]) != 40 {
		t.Errorf("TTL: %x", r)
	}
	for i := range 50 {
		ask1(strings.Repeat("x", i+1)+".test", "10.1.2.3")
	}
	c.mu.Lock()
	size, n := c.bytes, len(c.entries)
	c.mu.Unlock()
	if size > 5000 || n == 0 || !strings.Contains(c.stats(), "hits:    2") || !strings.Contains(c.keys(), "10.1.2.3") {
		t.Errorf("%d bytes\n%s%s", size, c.stats(), c.keys())
	}

	// Fallback answers and SERVFAIL are not stored.
	e.agh.set(func() { e.agh.rcode = rcodeServFail })
	e.fb.set(func() { e.fb.rcode = rcodeServFail })
	ask1("sf.test", "10.1.2.3")
	e.agh.set(func() {
		e.agh.rcode = 0
		e.agh.respond = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	})
	e.fb.set(func() { e.fb.rcode = 0 })
	ask1("fb.test", "10.1.2.3")
	if k := c.keys(); strings.Contains(k, "sf.test") || strings.Contains(k, "fb.test") {
		t.Error(k)
	}
}

func TestNegativeTTL(t *testing.T) {
	q, _ := newQuery("nx.test", typeA)
	msg := q.reply(rcodeNXDomain)
	if _, ok := cacheTTL(msg); ok {
		t.Error("stored without SOA")
	}
	msg[9] = 1
	soa := append(make([]byte, 2+16), 0, 0, 0, 30) // empty names, numbers, minimum 30
	msg = append(msg, 0xC0, 12, 0, typeSOA, 0, 1, 0, 0, 0, 200, 0, byte(len(soa)))
	if d, ok := cacheTTL(append(msg, soa...)); !ok || d != 30*time.Second {
		t.Errorf("%v %v", d, ok)
	}
}

func TestConfig(t *testing.T) {
	c, err := parseConfig(strings.NewReader("# comment\nagh_url: http://[fd00::1]:3000 # NAS\nclient_id_from_mac: true\nagh_timeout: 1s\n"))
	if err != nil || c.aghURL.String() != "http://[fd00::1]:3000/dns-query" || !c.clientIDFromMAC || c.aghTimeout != time.Second {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range []string{
		"", "agh_url: http://nas.local", "agh_url: ftp://1.2.3.4", "nonsense",
		"agh_url: http://1.2.3.4\nlisten: 0.0.0.0:53", "agh_url: http://1.2.3.4\nreport_cleint_info: true",
		"agh_url: http://1.2.3.4\nagh_timeout: 1h",
		"agh_url: http://1.2.3.4\nagh_backup_url: http://nas",
		"agh_url: https://dns.example.com", "agh_url: https://dns.example.com\nagh_connect_ip: nas",
		"agh_url: https://1.2.3.4\nagh_connect_ip: 1.2.3.4", "agh_url: https://\nagh_connect_ip: 1.2.3.4",
	} {
		if _, err := parseConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

func FuzzMessages(f *testing.F) {
	f.Add(clientQuery(f, "www.example.org", testIP, testMAC, 1232))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := parseQuery(b); err == nil {
			up, err := parseQuery(q.upstreamMessage())
			if err != nil || up.name != q.name || up.clientIP.IsValid() || up.clientMAC != nil {
				t.Fatalf("%+v %v", up, err)
			}
		}
		q, _ := newQuery("www.example.org", typeA)
		if r, err := q.adoptResponse(bytes.Clone(b)); err == nil {
			q.fitUDP(r)
		}
	})
}

func TestRunCheck(t *testing.T) {
	for _, tc := range []struct {
		agh, fallback uint16
		want          string
	}{
		{0, 0, ""},
		{0, rcodeServFail, errFallbackDown.Error()},
		{rcodeServFail, 0, "check failed"},
		{rcodeServFail, rcodeServFail, "check failed"},
	} {
		e := start(t, nil)
		e.agh.set(func() { e.agh.rcode = tc.agh })
		e.fb.set(func() { e.fb.rcode = tc.fallback })
		got := ""
		if err := runCheck(context.Background(), e.res, "", io.Discard); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
}
