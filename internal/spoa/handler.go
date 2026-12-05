package spoa

import (
	"context"
	"net/netip"
	"time"

	"github.com/ba0f3/haproxy-waf-spoe/internal/event"
	"github.com/ba0f3/haproxy-waf-spoe/internal/ipreputation"
	"github.com/ba0f3/haproxy-waf-spoe/internal/logging"
	"github.com/dropmorepackets/haproxy-go/pkg/encoding"
)

// Backend implements admission checks and behavioral observation.
type Backend interface {
	Check(ctx context.Context, req event.Request) (event.Decision, error)
	Observe(ctx context.Context, ev event.Event) error
}

type Telemetry interface {
	RecordOperation(kind, result string, d time.Duration)
	RecordEvent(kind, result string)
	RecordDrop(reason string)
	IncInflight()
	DecInflight()
}

type noopTelemetry struct{}

func (noopTelemetry) RecordOperation(_, _ string, _ time.Duration) {}
func (noopTelemetry) RecordEvent(_, _ string)                      {}
func (noopTelemetry) RecordDrop(_ string)                          {}
func (noopTelemetry) IncInflight()                                 {}
func (noopTelemetry) DecInflight()                                 {}

// Handler serves behavioral SPOE messages.
type Handler struct {
	Backend     Backend
	Limits      event.Limits
	Timeout     time.Duration
	MaxInflight int
	Telemetry   Telemetry

	MatchIPReputation func(netip.Addr) ipreputation.Mode

	sem chan struct{}
}

func NewHandler(backend Backend, limits event.Limits) *Handler {
	if limits.MaxPathLen == 0 {
		limits.MaxPathLen = 1024
	}
	if limits.MaxRuleIDs == 0 {
		limits.MaxRuleIDs = 64
	}
	if limits.MaxCategoryLen == 0 {
		limits.MaxCategoryLen = 64
	}
	h := &Handler{
		Backend:     backend,
		Limits:      limits,
		Timeout:     450 * time.Millisecond,
		MaxInflight: 256,
		Telemetry:   noopTelemetry{},
	}
	h.sem = make(chan struct{}, h.MaxInflight)
	return h
}

func (h *Handler) WithMaxInflight(n int) *Handler {
	if n > 0 {
		h.MaxInflight = n
		h.sem = make(chan struct{}, n)
	}
	return h
}

func (h *Handler) HandleSPOE(ctx context.Context, w *encoding.ActionWriter, m *encoding.Message) {
	start := time.Now()
	name := string(m.NameBytes())
	operation := "unknown"
	if _, known := event.PhaseForKind(event.Kind(name)); known {
		operation = name
	}
	var ev event.Event
	var decision event.Decision
	why := "-"
	result := "ok"
	defer func() {
		d := time.Since(start)
		h.Telemetry.RecordOperation(operation, result, d)
		action := string(decision.Action)
		if action == "" {
			action = "-"
		}
		args := []any{name, ev.Request.Application, ev.Request.RequestID, ev.Request.ClientIP, action, why, result, d.Milliseconds()}
		const format = "spoe kind=%s app=%s request_id=%s client_ip=%s action=%s reason=%s result=%s duration_ms=%d"
		logging.Debugf(format, args...)
		if result != "ok" {
			logging.Infof(format, args...)
		}
	}()

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-ctx.Done():
		result = "canceled"
		return
	default:
		result = "overload"
		h.Telemetry.RecordDrop("inflight")
		_ = writeAdmissionACK(w, event.Decision{Action: event.ActionUnknown, Degraded: true})
		return
	}

	h.Telemetry.IncInflight()
	defer h.Telemetry.DecInflight()

	var reason event.InvalidReason
	ev, reason, err := decodeMessage(name, m, h.Limits)
	if err != nil {
		result = "invalid"
		why = "invalid:" + string(reason)
		h.Telemetry.RecordDrop(string(reason))
		return
	}

	opCtx := ctx
	if h.Timeout > 0 {
		var cancel context.CancelFunc
		opCtx, cancel = context.WithTimeout(ctx, h.Timeout)
		defer cancel()
	}

	switch ev.Kind {
	case event.KindCheckBan:
		d, err := h.Backend.Check(opCtx, ev.Request)
		if err != nil {
			result = "degraded"
			why = "redis_error: " + err.Error()
			d = event.UnknownDecision(true)
		}
		if h.MatchIPReputation != nil && d.Action == event.ActionAllow && !d.Whitelisted {
			switch mode := h.MatchIPReputation(ev.Request.ClientIP); mode {
			case ipreputation.Observe, ipreputation.Block:
				d.Explanation = "vpn_datacenter"
				if mode == ipreputation.Block {
					d.Action = event.ActionBan
				}
				h.Telemetry.RecordEvent("vpn_datacenter", string(mode))
			}
		}
		decision = d
		if d.Explanation != "" {
			why = d.Explanation
		}
		if err := writeAdmissionACK(w, d); err != nil {
			result = "write_error"
			return
		}
		h.Telemetry.RecordEvent(string(ev.Kind), string(d.Action))
	case event.KindWafVerdict, event.KindObserveResponse:
		if ev.Admission == nil {
			// A delayed observation needs the real admission token minted at
			// check-ban time. Synthesizing one would let a stale event look fresh.
			result = "missing_admission"
			h.Telemetry.RecordDrop("missing_admission")
			return
		}
		if err := h.Backend.Observe(opCtx, ev); err != nil {
			result = "observe_error"
			why = err.Error()
			_ = writeObserveACK(w, true)
			return
		}
		_ = writeObserveACK(w, false)
		h.Telemetry.RecordEvent(string(ev.Kind), "ok")
	default:
		result = "unknown_kind"
	}
}
