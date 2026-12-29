package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUpdateSettings(t *testing.T) {
	old := "# NAS\nagh_url: http://10.0.0.1:3000\ncache_size: 0\n"
	got, err := updateSettings(old, []string{"-cache-size=10MB", "wan_instances=true"})
	if want := "# NAS\nagh_url: http://10.0.0.1:3000\ncache_size: 10MB\nwan_instances: true\n"; err != nil || got != want {
		t.Errorf("%q %v", got, err)
	}
	for _, bad := range []string{"cache_size=lots", "nonsense=1", "cache_size", "agh_url=http://nas", "upgrade_repo=http://x/y", "listen=127.0.0.1:1\nx: y"} {
		if _, err := updateSettings(old, []string{bad}); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
	// To a host name and back.
	named, err := updateSettings(old, []string{"-agh-url=https://dns.example.com", "-agh-ip=10.0.0.1"})
	if err != nil || !strings.Contains(named, "agh_url: https://dns.example.com\n") || !strings.HasSuffix(named, "agh_connect_ip: 10.0.0.1\n") {
		t.Errorf("%q %v", named, err)
	}
	if _, err := updateSettings(named, []string{"agh_url=http://10.0.0.1:3000", "agh_connect_ip="}); err != nil {
		t.Error(err)
	}
	// A config of 0.5.0 keeps working, a change uses the new name.
	old050 := "agh_url: https://dns.example.com\nagh_ip: 10.0.0.1\n"
	got, err = updateSettings(old050, []string{"agh-connect-ip=10.0.0.2"})
	if want := "agh_url: https://dns.example.com\nagh_connect_ip: 10.0.0.2\n"; err != nil || got != want {
		t.Errorf("%q %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "x", "c.conf")
	if err := setConfig(path, []string{"agh_url=http://10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseConfig(strings.NewReader(c.String())); err != nil {
		t.Errorf("config list output not readable: %v", err)
	}
}

func TestUpstreamAddress(t *testing.T) {
	for conf, want := range map[string]string{
		"agh_url: http://10.0.0.1:3000": "AdGuard Home (http://10.0.0.1:3000/dns-query)\n",
		"agh_url: https://dns.example.com\nagh_ip: 10.0.0.1\nagh_backup_url: http://10.0.0.2:3000": "AdGuard Home (https://dns.example.com/dns-query)\n",
	} {
		cfg, err := parseConfig(strings.NewReader(conf))
		if err != nil {
			t.Fatal(err)
		}
		c := &controller{res: newResolver(cfg, newAGH(cfg), nil, nil)}
		if got, err := c.command("upstream"); err != nil || got != want {
			t.Errorf("%q %v", got, err)
		}
		if cfg.aghBackupURL != nil {
			c.res.level.Store(1)
			want = "AdGuard Home backup (http://10.0.0.2:3000/dns-query), agh_url is down\n"
			if got, err := c.command("upstream"); err != nil || got != want {
				t.Errorf("%q %v", got, err)
			}
		}
		c.res.level.Store(int32(len(c.res.agh)))
		want = "Quad9 (https://dns.quad9.net/dns-query), AdGuard Home is down\n"
		if got, err := c.command("upstream"); err != nil || got != want {
			t.Errorf("%q %v", got, err)
		}
	}
}

func TestCheckRelease(t *testing.T) {
	tag, bin, sums := "v2.0.0", "new binary", ""
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/repos/o/r/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"tag_name":"%s","assets":[{"name":"adguardhome-cli-linux-%s","browser_download_url":"%s/bin"},{"name":"SHA256SUMS","browser_download_url":"%s/sums"}]}`, tag, runtime.GOARCH, srv.URL, srv.URL)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, bin) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, sums) })
	old := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = old }()

	sums = fmt.Sprintf("%x  adguardhome-cli-linux-%s\n", sha256.Sum256([]byte(bin)), runtime.GOARCH)
	for _, tc := range []struct {
		current       string
		answer        bool
		asked, loaded bool
	}{
		{"1.9.9", true, true, true},
		{"1.9.9", false, true, false},
		{"dev", true, true, true},
		{"2.0.0", true, false, false},
		{"2.0.1", true, false, false},
		{"10.0.0", true, false, false},
	} {
		asked := false
		out := new(strings.Builder)
		b, err := checkRelease("o/r", tc.current, func(string, io.Writer) (bool, error) {
			asked = true
			return tc.answer, nil
		}, out)
		if err != nil || asked != tc.asked || (string(b) == bin) != tc.loaded || !strings.Contains(out.String(), "Latest:    2.0.0\n") {
			t.Errorf("%+v: asked %v, %q %v\n%s", tc, asked, b, err, out)
		}
	}
	yes := func(string, io.Writer) (bool, error) { return true, nil }
	bin = "tampered"
	if _, err := checkRelease("o/r", "1.0.0", yes, io.Discard); err == nil {
		t.Error("accepted a wrong checksum")
	}
	tag = "nightly"
	if _, err := checkRelease("o/r", "1.0.0", yes, io.Discard); err == nil {
		t.Error("accepted an unexpected tag")
	}
}

func TestReplaceBinary(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "adguard")
	os.WriteFile(exe, []byte("old"), 0o755)
	if _, err := replaceBinary(exe, []byte("#!/bin/sh\nexit 1\n")); err == nil {
		t.Error("accepted a broken binary")
	}
	if _, err := replaceBinary(exe, []byte("#!/bin/sh\necho adguard version 9\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe + ".old"); string(b) != "old" {
		t.Errorf("backup: %q", b)
	}
}
