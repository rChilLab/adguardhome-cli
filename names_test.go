package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Living Room TV": "Living-Room-TV", "Küche (groß)": "Kueche-gross", "Anna's phone": "Annas-phone",
		"a.b_c": "a-b-c", "  ": "", "电视": "", strings.Repeat("x", 62) + " y": strings.Repeat("x", 62),
	} {
		if got := hostLabel(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestReverseAddr(t *testing.T) {
	v6 := "2.0.0.0." + strings.Repeat("0.", 26) + "d.f.ip6.arpa"
	for in, want := range map[string]string{
		"3.2.1.10.in-addr.arpa": "10.1.2.3", v6: "fd00::2",
		"2.1.10.in-addr.arpa": "", "x.2.1.10.in-addr.arpa": "", "d.f.ip6.arpa": "", "b._dns-sd._udp.0.1.10.in-addr.arpa": "",
	} {
		got, ok := reverseAddr(in)
		if ok != (want != "") || ok && got != netip.MustParseAddr(want) {
			t.Errorf("%s: %v %v", in, got, ok)
		}
	}
}

func TestParseUnifiNames(t *testing.T) {
	got, err := parseUnifiNames([]byte(`{"mac":"AA:BB:CC:00:00:01","name":"My Phone","hostname":"phone"}
{"mac":"aa:bb:cc:00:00:02","name":null,"hostname":"printer"}
{"mac":"aa:bb:cc:00:00:04","name":null,"hostname":null}`))
	if err != nil || len(got) != 2 || got["aa:bb:cc:00:00:01"] != "My Phone" || got["aa:bb:cc:00:00:02"] != "printer" {
		t.Errorf("%v %v", got, err)
	}
	if _, err := parseUnifiNames([]byte(`{"mac":"aa`)); err == nil {
		t.Error("accepted truncated output")
	}
}

func TestReadUnifiNames(t *testing.T) {
	dir := t.TempDir()
	oldSocket, oldMongo := postgresSocket, mongoShell
	t.Cleanup(func() { postgresSocket, mongoShell = oldSocket, oldMongo })
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	postgresSocket, mongoShell = filepath.Join(dir, ".s.PGSQL.5434"), filepath.Join(dir, "mongo")
	if got, err := readUnifiNames(context.Background()); got != nil || err != nil {
		t.Errorf("without a database: %v %v", got, err)
	}
	script := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script("mongo", `echo '{"mac":"aa:bb:cc:00:00:01","name":"from mongo"}'`)
	if got, err := readUnifiNames(context.Background()); err != nil || got["aa:bb:cc:00:00:01"] != "from mongo" {
		t.Errorf("%v %v", got, err)
	}
	os.WriteFile(postgresSocket, nil, 0o600)
	script("psql", `case "$PGOPTIONS $*" in *read_only=on*--host=`+dir+`*--port=5434*) echo '{"mac":"aa:bb:cc:00:00:01","name":"from postgres"}';; *) exit 9;; esac`)
	if got, err := readUnifiNames(context.Background()); err != nil || got["aa:bb:cc:00:00:01"] != "from postgres" {
		t.Errorf("%v %v", got, err)
	}
	script("psql", "echo no access >&2; exit 2")
	if _, err := readUnifiNames(context.Background()); err == nil || !strings.Contains(err.Error(), "no access") {
		t.Errorf("%v", err)
	}
}

func TestReverseLookup(t *testing.T) {
	e := start(t, func(c *config) { c.unifiNames = false })
	e.res.names.byMAC = map[string]string{testMAC.String(): "Living Room TV"}
	ptr := func(name string, qtype uint16) []byte {
		q, _ := newQuery(name, qtype)
		q.hasOPT = true
		return ask(t, "udp", e.addr, q.message(1, flagRD, 1232))
	}
	if rc := rcodeOf(ptr("3.2.1.10.in-addr.arpa", typePTR)); rc != rcodeNXDomain {
		t.Errorf("unknown device: rcode %d", rc)
	}
	ask(t, "udp", e.addr, clientQuery(t, "a.test", testIP, testMAC, 1232)) // now the MAC is known
	e.agh.take()
	r := ptr("3.2.1.10.in-addr.arpa", typePTR)
	if rcodeOf(r) != rcodeSuccess || binary.BigEndian.Uint16(r[6:]) != 1 || !strings.HasSuffix(string(r), "\x0eLiving-Room-TV\x00") {
		t.Errorf("%q", r)
	}
	if r := ptr("3.2.1.10.in-addr.arpa", typeA); rcodeOf(r) != rcodeSuccess || r[7] != 0 {
		t.Errorf("type A: %q", r)
	}
	if len(e.agh.take()) != 0 || len(e.fb.take()) != 0 {
		t.Error("reverse lookup was forwarded")
	}
	if out := e.res.clients.list(e.res.deviceName); !strings.Contains(out, "Living Room TV") {
		t.Error(out)
	}
}
