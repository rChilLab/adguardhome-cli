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

// resolver chooses between the ways to AGH and the fallback for every query.
type resolver struct {
	cfg      *config
	agh      []*doh // in the order of preference
	fallback *doh
	log      *slog.Logger
	cache    *cache
	clients  clients
	names    unifiNames

	level  atomic.Int32 // index in agh that is in use, len(agh) = fallback
	lastOK atomic.Int64 // last usable answer from agh[0], UnixNano
	kick   chan struct{}
}

func newResolver(c *config, agh []*doh, fallback *doh, log *slog.Logger) *resolver {
	return &resolver{cfg: c, agh: agh, fallback: fallback, log: log, cache: newCache(c.cacheSize, c.cacheMaxAge), kick: make(chan struct{}, 1)}
}

// down reports whether AGH is considered down in every way.
func (r *resolver) down() bool { return int(r.level.Load()) >= len(r.agh) }

// resolve answers q. It always returns a response.
func (r *resolver) resolve(ctx context.Context, q *query) []byte {
	if isPrivateReverse(q.name) {
		return r.reverse(q)
	}
	r.clients.note(q)
	if resp := r.cache.get(q); resp != nil {
		return resp
	}
	alive := false
	for i := int(r.level.Load()); i < len(r.agh); i++ {
		resp, err := r.askAGH(ctx, i, q)
		if err == nil {
			if i == 0 && rcodeOf(resp) != rcodeServFail {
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
		alive = alive || errors.As(err, &status)
	}
	if alive && !r.down() {
		// AGH is alive. The health check decides whether this is an outage.
		return q.reply(rcodeServFail)
	}
	resp, err := r.askFallback(ctx, q)
	if err != nil {
		r.log.Debug("fallback query failed", "err", err)
		return q.reply(rcodeServFail)
	}
	return resp
}

func (r *resolver) askAGH(ctx context.Context, i int, q *query) ([]byte, error) {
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
	return r.agh[i].exchange(ctx, q, suffix, hdr)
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
	streak := 0 // consecutive checks that ask for a switch to next
	next := int32(0)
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

		level := r.level.Load()
		// No check is needed while real queries succeed. This keeps the AGH query
		// log clean.
		if !kicked && level == 0 && streak == 0 &&
			time.Since(time.Unix(0, r.lastOK.Load())) < r.cfg.healthInterval {
			continue
		}

		best, err := r.best(ctx)
		if ctx.Err() != nil {
			return
		}
		if best == level {
			streak = 0
			continue
		}
		if best != next {
			next, streak = best, 0
		}
		streak++
		if streak < switchThreshold {
			wait = recheckDelay
			continue
		}
		streak = 0
		r.level.Store(best)
		for _, d := range r.agh[:best] {
			d.client.CloseIdleConnections()
		}
		switch {
		case best == 0:
			r.log.Info("AdGuard Home is back, fallback ended")
		case int(best) < len(r.agh):
			r.log.Warn("agh_url is down, using agh_backup_url", "err", err)
		default:
			r.log.Warn("AdGuard Home is down, using fallback Quad9", "err", err)
		}
	}
}

// best returns the level that should be used, and why the ones before it are not.
func (r *resolver) best(ctx context.Context) (int32, error) {
	var errs []error
	for i := range r.agh {
		err := r.check(ctx, i)
		if err == nil {
			return int32(i), errors.Join(errs...)
		}
		errs = append(errs, err)
	}
	return int32(len(r.agh)), errors.Join(errs...)
}

var errAGHServFail = errors.New("AdGuard Home answers SERVFAIL while the fallback works")

// check returns nil if agh[i] should be used.
func (r *resolver) check(ctx context.Context, i int) error {
	q, err := newQuery(r.cfg.healthDomain, typeA)
	if err != nil {
		return err
	}
	resp, err := r.askAGH(ctx, i, q)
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
