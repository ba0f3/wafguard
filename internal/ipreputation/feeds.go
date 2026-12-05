// Package ipreputation matches client IPs against periodically refreshed feeds.
package ipreputation

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync/atomic"
	"time"

	"github.com/ba0f3/haproxy-waf-spoe/internal/logging"
)

type Mode string

const (
	Off     Mode = "off"
	Observe Mode = "observe"
	Block   Mode = "block"

	defaultSourceBase = "https://raw.githubusercontent.com/josephrocca/is-vpn/main/"
	refreshInterval   = 12 * time.Hour
	retryInterval     = time.Minute
)

type Config struct {
	Mode    Mode     `json:"mode"`
	Sources []string `json:"sources,omitempty"`
}

type List struct {
	mode    Mode
	sources []string
	current atomic.Pointer[snapshot]
}

// New returns nil when IP reputation is disabled.
func New(cfg Config) (*List, error) {
	switch cfg.Mode {
	case "":
		cfg.Mode = Observe
	case Off:
		return nil, nil
	case Observe, Block:
	default:
		return nil, fmt.Errorf("ip_reputation.mode must be off, observe or block")
	}
	sources := slices.Clone(cfg.Sources)
	if len(sources) == 0 {
		sources = []string{
			defaultSourceBase + "vpn-or-datacenter-ipv4-ranges.txt",
			defaultSourceBase + "vpn-or-datacenter-ipv6-ranges.txt",
		}
	}
	for i, source := range sources {
		u, err := url.Parse(source)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("ip_reputation.sources[%d] must be an HTTPS URL without credentials or a fragment", i)
		}
	}
	return &List{mode: cfg.Mode, sources: sources}, nil
}

// Match returns the configured mode for a listed IP and Off for a miss or an unloaded list.
func (l *List) Match(ip netip.Addr) Mode {
	if current := l.current.Load(); current != nil && current.contains(ip) {
		return l.mode
	}
	return Off
}

func (l *List) Run(ctx context.Context) {
	client := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return fmt.Errorf("invalid feed redirect")
			}
			return nil
		},
	}
	for ctx.Err() == nil {
		delay := refreshInterval
		err := l.refresh(ctx, client)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			logging.Infof("ip reputation refresh failed mode=%s loaded=%t err=%v", l.mode, l.current.Load() != nil, err)
			delay = retryInterval
		} else {
			current := l.current.Load()
			logging.Infof("ip reputation refreshed mode=%s ipv4_ranges=%d ipv6_ranges=%d",
				l.mode, len(current.v4.ranges), len(current.v6.ranges))
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (l *List) refresh(ctx context.Context, client *http.Client) error {
	next := new(snapshot)
	for i, source := range l.sources {
		if err := next.fetch(ctx, client, source); err != nil {
			return fmt.Errorf("source %d: %w", i+1, err)
		}
	}
	next.build()
	if err := ctx.Err(); err != nil {
		return err
	}
	l.current.Store(next)
	return nil
}

func (s *snapshot) fetch(ctx context.Context, client *http.Client, source string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		// The transport error's URL may contain private feed query parameters.
		if requestErr, ok := err.(*url.Error); ok {
			return requestErr.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return s.read(resp.Body)
}
