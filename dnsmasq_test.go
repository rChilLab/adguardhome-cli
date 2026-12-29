package main

import (
	"strings"
	"testing"
)

func TestStripBlock(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb\n": "a\nb\n",
		"a\n" + blockBegin + "no-resolv\n" + blockEnd:         "a\n",
		"a\n" + blockBegin + "no-resolv\n" + blockEnd + "b\n": "a\nb\n",
	} {
		if got := stripBlock(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestCountRedirects(t *testing.T) {
	rules := `[5:300] -A UBIOS_WF_PRE_JUMP -p udp -m udp --dport 53 -m addrtype --dst-type LOCAL -m mark --mark 0x21960000/0x3ffe0000 -j REDIRECT --to-ports 20202
[2:120] -A UBIOS_WF_PRE_JUMP -p tcp -m tcp --dport 53 -m addrtype --dst-type LOCAL -m mark --mark 0x21940000/0x3ffe0000 -j REDIRECT --to-ports 20201
[9:900] -A UBIOS_DNS_PBR_JUMP -p tcp -m tcp --dport 20201 -m addrtype --dst-type LOCAL -m mark --mark 0x21940000/0x3ffe0000 -j ACCEPT
[7:700] -A PREROUTING -i br3 -p udp -m udp --dport 53 -m addrtype --dst-type LOCAL -j REDIRECT --to-ports 5355
`
	if n := countRedirects(rules); n != 7 {
		t.Errorf("%d", n)
	}
}

func TestBypassWarning(t *testing.T) {
	if got := bypassWarning(0); got != "" {
		t.Errorf("no packets: %q", got)
	}
	if got := bypassWarning(7); !strings.HasPrefix(got, "Warning, ") || !strings.Contains(got, "7 packets") {
		t.Errorf("7 packets: %q", got)
	}
}
