package main

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// cache stores answers from AGH, separated by device because AGH can filter per
// client. Fallback answers are never stored.
type cache struct {
	maxBytes int
	maxAge   time.Duration

	mu           sync.Mutex
	entries      map[cacheKey]*list.Element
	lru          list.List // front: most recently used
	bytes        int
	hits, misses uint64
}

type cacheKey struct {
	question  string // lowercase name, type, class
	hasOPT    bool
	do, cd    bool
	clientIP  netip.Addr
	clientMAC string
	name      string
	qtype     uint16
}

type cacheEntry struct {
	key             cacheKey
	msg             []byte
	stored, expires time.Time
}

const entryOverhead = 300 // rough estimate for key and bookkeeping

func newCache(maxBytes int, maxAge time.Duration) *cache {
	return &cache{maxBytes: maxBytes, maxAge: maxAge, entries: map[cacheKey]*list.Element{}}
}

func keyOf(q *query) cacheKey {
	return cacheKey{
		question: q.name + string(q.question[len(q.question)-4:]),
		hasOPT:   q.hasOPT, do: q.do, cd: q.flags&flagCD != 0,
		clientIP: q.clientIP, clientMAC: string(q.clientMAC),
		name: q.name, qtype: q.qtype,
	}
}

func (c *cache) get(q *query) []byte {
	if c.maxBytes == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.entries[keyOf(q)]
	now := time.Now()
	if el != nil && !now.Before(el.Value.(*cacheEntry).expires) {
		c.remove(el)
		el = nil
	}
	if el == nil {
		c.misses++
		return nil
	}
	e := el.Value.(*cacheEntry)
	msg := slices.Clone(e.msg)
	age := uint32(now.Sub(e.stored) / time.Second)
	if eachTTL(msg, func(ttl []byte, _ uint16, _ []byte) {
		v := binary.BigEndian.Uint32(ttl)
		binary.BigEndian.PutUint32(ttl, v-min(v, age))
	}) != nil {
		return nil
	}
	msg, err := q.adoptResponse(msg)
	if err != nil {
		return nil
	}
	c.hits++
	c.lru.MoveToFront(el)
	return msg
}

func (c *cache) put(q *query, msg []byte) {
	if c.maxBytes == 0 {
		return
	}
	ttl, ok := cacheTTL(msg)
	if ttl = min(ttl, c.maxAge); !ok || ttl <= 0 {
		return
	}
	now := time.Now()
	e := &cacheEntry{keyOf(q), slices.Clone(msg), now, now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.entries[e.key]; old != nil {
		c.remove(old)
	}
	c.entries[e.key] = c.lru.PushFront(e)
	c.bytes += len(e.msg) + entryOverhead
	for c.bytes > c.maxBytes {
		c.remove(c.lru.Back())
	}
}

func (c *cache) remove(el *list.Element) {
	e := c.lru.Remove(el).(*cacheEntry)
	delete(c.entries, e.key)
	c.bytes -= len(e.msg) + entryOverhead
}

// cacheTTL returns the lowest TTL of the answer. For negative answers it is
// limited by the SOA minimum (RFC 2308).
func cacheTTL(msg []byte) (time.Duration, bool) {
	rc := rcodeOf(msg)
	if (rc != rcodeSuccess && rc != rcodeNXDomain) || binary.BigEndian.Uint16(msg[2:])&flagTC != 0 {
		return 0, false
	}
	lowest, found := ^uint32(0), false
	err := eachTTL(msg, func(ttl []byte, typ uint16, data []byte) {
		found = true
		lowest = min(lowest, binary.BigEndian.Uint32(ttl))
		if typ == typeSOA && len(data) >= 4 {
			lowest = min(lowest, binary.BigEndian.Uint32(data[len(data)-4:]))
		}
	})
	return time.Duration(lowest) * time.Second, err == nil && found
}

func (c *cache) stats() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.maxBytes == 0 {
		return "Cache is off (cache_size: 0). AdGuard Home has its own cache.\n"
	}
	rate := 0.0
	if n := c.hits + c.misses; n > 0 {
		rate = 100 * float64(c.hits) / float64(n)
	}
	return fmt.Sprintf("entries: %d\nsize:    %d / %d bytes\nhits:    %d (%.1f%%)\nmisses:  %d\n",
		len(c.entries), c.bytes, c.maxBytes, c.hits, rate, c.misses)
}

func (c *cache) keys() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sb strings.Builder
	now := time.Now()
	for el := c.lru.Front(); el != nil; el = el.Next() {
		e := el.Value.(*cacheEntry)
		if left := e.expires.Sub(now); left > 0 {
			client := "-"
			if e.key.clientIP.IsValid() {
				client = e.key.clientIP.String()
			}
			fmt.Fprintf(&sb, "%-39s %-6s %5ds  %s\n", client, typeName(e.key.qtype), int(left.Seconds()), e.key.name)
		}
	}
	return sb.String()
}

func typeName(t uint16) string {
	names := map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
		28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS"}
	if n := names[t]; n != "" {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}
