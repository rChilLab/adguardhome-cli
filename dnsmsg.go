package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Minimal DNS processing at wire level (RFC 1035, RFC 6891, RFC 7871).

const (
	headerLen = 12

	flagQR     = 1 << 15
	flagTC     = 1 << 9
	flagRD     = 1 << 8
	flagRA     = 1 << 7
	flagAD     = 1 << 5
	flagCD     = 1 << 4
	maskOpcode = 0xF << 11

	typeA   = 1
	typeSOA = 6
	typePTR = 12
	typeOPT = 41
	classIN = 1

	rcodeSuccess  = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeNotImp   = 4
	rcodeRefused  = 5

	optECS    = 8     // dnsmasq --add-subnet
	optMAC    = 65001 // dnsmasq --add-mac
	minUDPLen = 512
)

var (
	errMalformed = errors.New("malformed DNS message")
	errNotImp    = errors.New("unsupported opcode")
)

// query is a parsed query. The original message is never forwarded, only a new one
// built from these fields. The IP and MAC can therefore not leak by accident.
type query struct {
	id       uint16
	flags    uint16
	question []byte // name, type and class in original format
	name     string // lowercase, without trailing dot
	qtype    uint16

	hasOPT  bool
	udpSize uint16
	do      bool

	clientIP  netip.Addr
	clientMAC net.HardwareAddr
}

// parseQuery parses a query. If the header is readable, q is returned even on
// error so that an error response is possible.
func parseQuery(msg []byte) (q *query, err error) {
	if len(msg) < headerLen {
		return nil, errMalformed
	}
	q = &query{
		id:    binary.BigEndian.Uint16(msg[0:]),
		flags: binary.BigEndian.Uint16(msg[2:]),
	}
	if q.flags&flagQR != 0 {
		return nil, errMalformed // never respond to responses
	}
	if q.flags&maskOpcode != 0 {
		return q, errNotImp
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 {
		return q, errMalformed
	}

	name, off, err := readQuestionName(msg)
	if err != nil || off+4 > len(msg) {
		return q, errMalformed
	}
	q.name = name
	q.qtype = binary.BigEndian.Uint16(msg[off:])
	q.question = bytes.Clone(msg[headerLen : off+4])
	off += 4

	opt, err := findOPT(msg, off)
	if err != nil {
		return q, err
	}
	if opt == nil {
		return q, nil
	}
	q.hasOPT = true
	q.udpSize = binary.BigEndian.Uint16(msg[opt.start+3:])
	q.do = msg[opt.start+7]&0x80 != 0

	return q, eachOption(msg[opt.data:opt.end], func(code uint16, _, data []byte) {
		switch code {
		case optECS:
			q.clientIP = parseECS(data)
		case optMAC:
			if len(data) == 6 {
				q.clientMAC = net.HardwareAddr(bytes.Clone(data))
			}
		}
	})
}

// readQuestionName reads the uncompressed name right after the header.
func readQuestionName(msg []byte) (name string, off int, err error) {
	var sb strings.Builder
	off = headerLen
	for {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		l := int(msg[off])
		off++
		if l == 0 {
			return strings.ToLower(sb.String()), off, nil
		}
		if l > 63 || off+l > len(msg) || off+l-headerLen > 254 {
			return "", 0, errMalformed
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+l])
		off += l
	}
}

func skipName(msg []byte, off int) (int, error) {
	for off < len(msg) {
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errMalformed
			}
			return off + 2, nil
		case l > 63:
			return 0, errMalformed
		}
		off += 1 + l
	}
	return 0, errMalformed
}

// optRecord describes where the OPT record is: start points to the (empty) name,
// data to the options, end past the record.
type optRecord struct{ start, data, end int }

// findOPT searches for the OPT record from off, the end of the question section.
func findOPT(msg []byte, off int) (*optRecord, error) {
	n := int(binary.BigEndian.Uint16(msg[6:])) +
		int(binary.BigEndian.Uint16(msg[8:])) +
		int(binary.BigEndian.Uint16(msg[10:]))

	var opt *optRecord
	for range n {
		fixed, err := skipName(msg, off)
		if err != nil || fixed+10 > len(msg) {
			return nil, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[fixed:])
		data := fixed + 10
		end := data + int(binary.BigEndian.Uint16(msg[fixed+8:]))
		if end > len(msg) {
			return nil, errMalformed
		}
		if typ == typeOPT {
			if opt != nil || data-off != 11 {
				return nil, errMalformed
			}
			opt = &optRecord{off, data, end}
		}
		off = end
	}
	return opt, nil
}

// eachTTL calls fn for every record except OPT. ttl points into msg.
func eachTTL(msg []byte, fn func(ttl []byte, typ uint16, data []byte)) error {
	_, off, err := readQuestionName(msg)
	if err != nil {
		return err
	}
	off += 4
	n := int(binary.BigEndian.Uint16(msg[6:])) +
		int(binary.BigEndian.Uint16(msg[8:])) +
		int(binary.BigEndian.Uint16(msg[10:]))
	for range n {
		fixed, err := skipName(msg, off)
		if err != nil || fixed+10 > len(msg) {
			return errMalformed
		}
		data := fixed + 10
		off = data + int(binary.BigEndian.Uint16(msg[fixed+8:]))
		if off > len(msg) {
			return errMalformed
		}
		if typ := binary.BigEndian.Uint16(msg[fixed:]); typ != typeOPT {
			fn(msg[fixed+4:fixed+8], typ, msg[data:off])
		}
	}
	return nil
}

func eachOption(b []byte, fn func(code uint16, raw, data []byte)) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return errMalformed
		}
		end := 4 + int(binary.BigEndian.Uint16(b[2:]))
		if end > len(b) {
			return errMalformed
		}
		fn(binary.BigEndian.Uint16(b), b[:end], b[4:end])
		b = b[end:]
	}
	return nil
}

// parseECS returns the address only if it is complete (/32 or /128).
func parseECS(b []byte) netip.Addr {
	if len(b) < 4 {
		return netip.Addr{}
	}
	family, prefix, addr := binary.BigEndian.Uint16(b), b[2], b[4:]
	if (family == 1 && prefix == 32 && len(addr) == 4) ||
		(family == 2 && prefix == 128 && len(addr) == 16) {
		ip, _ := netip.AddrFromSlice(addr)
		return ip.Unmap()
	}
	return netip.Addr{}
}

func appendOPT(b []byte, udpSize uint16, do bool) []byte {
	var flags uint16
	if do {
		flags = 0x8000
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typeOPT)
	b = binary.BigEndian.AppendUint16(b, udpSize)
	b = append(b, 0, 0) // extended RCODE, version
	b = binary.BigEndian.AppendUint16(b, flags)
	return binary.BigEndian.AppendUint16(b, 0) // no options
}

func (q *query) message(id, flags uint16, udpSize uint16) []byte {
	b := make([]byte, headerLen, headerLen+len(q.question)+11)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	if len(q.question) > 0 {
		b[5] = 1
		b = append(b, q.question...)
	}
	if q.hasOPT {
		b[11] = 1
		b = appendOPT(b, udpSize, q.do)
	}
	return b
}

// upstreamMessage builds the query for AGH and the fallback, without EDNS options.
// The ID is 0 as recommended for DoH (RFC 8484, 4.1).
func (q *query) upstreamMessage() []byte {
	return q.message(0, q.flags&(flagRD|flagAD|flagCD), q.udpSize)
}

// reply builds our own response without records.
func (q *query) reply(rcode uint16) []byte {
	return q.message(q.id, flagQR|flagRA|q.flags&(maskOpcode|flagRD|flagCD)|rcode, 1232)
}

// adoptResponse validates an upstream response and adapts it to the query: ID, case
// of the name (dnsmasq varies and compares it), and no ECS option (dnsmasq drops
// responses with a different subnet).
func (q *query) adoptResponse(resp []byte) ([]byte, error) {
	qEnd := headerLen + len(q.question)
	if len(resp) < qEnd || len(resp) > 65535 ||
		binary.BigEndian.Uint16(resp[2:])&flagQR == 0 ||
		binary.BigEndian.Uint16(resp[4:]) != 1 {
		return nil, errMalformed
	}
	name, off, err := readQuestionName(resp)
	if err != nil || off+4 != qEnd || name != q.name ||
		!bytes.Equal(resp[off:qEnd], q.question[len(q.question)-4:]) {
		return nil, errMalformed
	}
	binary.BigEndian.PutUint16(resp, q.id)
	copy(resp[headerLen:], q.question)

	opt, err := findOPT(resp, qEnd)
	if err != nil {
		return nil, err
	}
	if opt == nil {
		return resp, nil
	}
	var kept []byte
	err = eachOption(resp[opt.data:opt.end], func(code uint16, raw, _ []byte) {
		if code != optECS {
			kept = append(kept, raw...)
		}
	})
	if err != nil {
		return nil, err
	}
	if len(kept) != opt.end-opt.data {
		binary.BigEndian.PutUint16(resp[opt.data-2:], uint16(len(kept)))
		resp = append(append(resp[:opt.data], kept...), resp[opt.end:]...)
	}
	return resp, nil
}

// fitUDP replaces oversized responses with an empty one that has the TC bit set.
// The client then retries over TCP.
func (q *query) fitUDP(resp []byte) []byte {
	limit := minUDPLen
	if q.hasOPT {
		limit = max(limit, int(q.udpSize))
	}
	if len(resp) <= limit {
		return resp
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	return q.message(q.id, flags|flagTC, 1232)
}

func rcodeOf(msg []byte) uint16 { return uint16(msg[3] & 0xF) }

// newQuery builds our own query, for example for the health check.
func newQuery(name string, qtype uint16) (*query, error) {
	b := make([]byte, headerLen, headerLen+len(name)+6)
	b[2], b[5] = flagRD>>8, 1
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errMalformed
		}
		b = append(append(b, byte(len(label))), label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)
	return parseQuery(b)
}

var privateReverseZones = buildPrivateReverseZones()

func buildPrivateReverseZones() map[string]bool {
	z := map[string]bool{
		"10.in-addr.arpa": true, "127.in-addr.arpa": true,
		"168.192.in-addr.arpa": true, "254.169.in-addr.arpa": true,
		"c.f.ip6.arpa": true, "d.f.ip6.arpa": true, // fc00::/7
		"8.e.f.ip6.arpa": true, "9.e.f.ip6.arpa": true, // fe80::/10
		"a.e.f.ip6.arpa": true, "b.e.f.ip6.arpa": true,
		"1." + strings.Repeat("0.", 31) + "ip6.arpa": true, // ::1
	}
	for i := 16; i < 32; i++ { // 172.16.0.0/12
		z[strconv.Itoa(i)+".172.in-addr.arpa"] = true
	}
	for i := 64; i < 128; i++ { // 100.64.0.0/10
		z[strconv.Itoa(i)+".100.in-addr.arpa"] = true
	}
	return z
}

// isPrivateReverse reports whether name is in a reverse zone for private addresses.
// Such queries never go to AGH. Otherwise there could be a loop:
// AGH -> gateway -> adguard -> AGH.
func isPrivateReverse(name string) bool {
	if !strings.HasSuffix(name, ".arpa") {
		return false
	}
	for {
		if privateReverseZones[name] {
			return true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = rest
	}
}
