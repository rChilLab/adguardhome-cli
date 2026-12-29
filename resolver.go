package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	fallbackTimeout = 3 * time.Second
	switchThreshold = 2 // number of consecutive checks needed to switch
	recheckDelay    = 500 * time.Millisecond
)

// resolver chooses between AGH and the fallback for every query.
type resolver struct {
	cfg      *config
	agh      *doh
	fallback *doh
	log      *slog.Logger
	cache    *cache
	clients  clients

	down   atomic.Bool  // AGH is considered down
	lastOK atomic.Int64 // last usable AGH answer, UnixNano
	kick   chan struct{}
}

func newResolver(c *config, agh, fallback *doh, log *slog.Logger) *resolver {
	return &resolver{cfg: c, agh: agh, fallback: fallback, log: log, cache: newCache(c.cacheSize, c.cacheMaxAge), kick: make(chan struct{}, 1)}
}

// resolve answers q. It always returns a response.
func (r *resolver) resolve(ctx context.Context, q *query) []byte {
	if isPrivateReverse(q.name) {
		return q.reply(rcodeNXDomain)
	}
	r.clients.note(q)
	if resp := r.cache.get(q); resp != nil {
		return resp
	}
	if !r.down.Load() {
		resp, err := r.askAGH(ctx, q)
		if err == nil {
			if rcodeOf(resp) != rcodeServFail {
				r.lastOK.Store(time.Now().UnixNano())
			}
			r.cache.put(q, resp)
			return resp
		}
		if errors.Is(err, errNoAnswer) {
			// Clients blocked by AGH must not get out through the fallback.
			return q.reply(rcodeRefused)
		}
		r.log.Debug("AdGuard Home query failed", "err", err)
		r.requestCheck()
		var status statusError
		if errors.As(err, &status) && !r.down.Load() {
			// AGH is alive. The health check decides whether this is an outage.
			return q.reply(rcodeServFail)
		}
	}
	resp, err := r.askFallback(ctx, q)
	if err != nil {
		r.log.Debug("fallback query failed", "err", err)
		return q.reply(rcodeServFail)
	}
	return resp
}

func (r *resolver) askAGH(ctx context.Context, q *query) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.aghTimeout)
	defer cancel()

	hdr := http.Header{}
	// Queries from the gateway itself come from loopback. Without the header,
	// AGH sees the real IP of the gateway.
	if ip := q.clientIP; r.cfg.reportClient && ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() {
		hdr.Set("X-Real-IP", ip.String())
	}
	suffix := ""
	if r.cfg.clientIDFromMAC {
		mac := q.clientMAC
		if mac == nil {
			mac = lookupMAC(q.clientIP)
		}
		if mac != nil {
			suffix = "/" + clientID(mac.String())
		}
	}
	return r.agh.exchange(ctx, q, suffix, hdr)
}

func (r *resolver) askFallback(ctx context.Context, q *query) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fallbackTimeout)
	defer cancel()
	return r.fallback.exchange(ctx, q, "", nil)
}

// clientID turns a MAC into a valid ClientID (host name label).
func clientID(mac string) string { return strings.ReplaceAll(mac, ":", "-") }

func (r *resolver) requestCheck() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// watch keeps checking AGH and switches over until ctx ends.
func (r *resolver) watch(ctx context.Context) {
	streak := 0 // consecutive checks that contradict the current state
	wait := time.Duration(0)
	for {
		kicked := false
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.kick:
			timer.Stop()
			kicked = true
		case <-timer.C:
		}
		wait = r.cfg.healthInterval

		down := r.down.Load()
		// No check is needed while real queries succeed. This keeps the AGH query
		// log clean.
		if !kicked && !down && streak == 0 &&
			time.Since(time.Unix(0, r.lastOK.Load())) < r.cfg.healthInterval {
			continue
		}

		err := r.check(ctx)
		if ctx.Err() != nil {
			return
		}
		if (err != nil) == down {
			streak = 0
			continue
		}
		streak++
		if streak < switchThreshold {
			wait = recheckDelay
			continue
		}
		streak = 0
		r.down.Store(!down)
		if down {
			r.log.Info("AdGuard Home is back, fallback ended")
		} else {
			r.agh.client.CloseIdleConnections()
			r.log.Warn("AdGuard Home is down, using fallback Quad9", "err", err)
		}
	}
}

var errAGHServFail = errors.New("AdGuard Home answers SERVFAIL while the fallback works")

// check returns nil if AGH should be used.
func (r *resolver) check(ctx context.Context) error {
	q, err := newQuery(r.cfg.healthDomain, typeA)
	if err != nil {
		return err
	}
	resp, err := r.askAGH(ctx, q)
	if errors.Is(err, errNoAnswer) {
		return nil
	}
	if err != nil || rcodeOf(resp) != rcodeServFail {
		return err
	}
	// SERVFAIL usually means that AGH cannot reach its upstreams. If the whole
	// internet is down, the fallback does not help either. Stay with AGH then, so
	// that internal DNS rewrites keep working.
	if resp, err = r.askFallback(ctx, q); err != nil || rcodeOf(resp) == rcodeServFail {
		return nil
	}
	return errAGHServFail
}
