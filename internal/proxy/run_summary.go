package proxy

import (
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	defaultSlowCheckAfter = 3 * time.Second
	maxRunSummaryItems    = 256
)

// RunEvent captures the outcome of a single evaluated tarball request for
// end-of-run developer summaries (such as `capgate run`).
type RunEvent struct {
	Package           string              `json:"package"`
	Version           string              `json:"version"`
	SHA512            string              `json:"sha512,omitempty"`
	Decision          model.DecisionKind  `json:"decision"`
	Reason            string              `json:"reason,omitempty"`
	PrevVersion       string              `json:"prev_version,omitempty"`
	BaselineSource    string              `json:"baseline_source,omitempty"`
	OSVStatus         model.OSVStatus     `json:"osv_status,omitempty"`
	BaselineOSVStatus model.OSVStatus     `json:"baseline_osv_status,omitempty"`
	MalwareAdvisories []string            `json:"malware_advisories,omitempty"`
	MalwareOmitted    int                 `json:"malware_advisories_omitted,omitempty"`
	MalwareOnRecord   []string            `json:"malware_advisories_on_record,omitempty"`
	OnRecordOmitted   int                 `json:"malware_advisories_on_record_omitted,omitempty"`
	AddedCaps         []string            `json:"added_caps,omitempty"`
	ChangedBinaries   []string            `json:"changed_binaries,omitempty"`
	FlowFindings      []model.FlowFinding `json:"flow_findings,omitempty"`
	ForensicLines     []string            `json:"forensic_lines,omitempty"`
	CacheHit          bool                `json:"cache_hit"`
	LatencyMs         float64             `json:"latency_ms"`
}

// RunRefusal records a non-policy tarball refusal (such as HTTP 502/503 budget,
// integrity, or upstream failures) observed during a wrapped run.
type RunRefusal struct {
	Package    string `json:"package"`
	Version    string `json:"version"`
	StatusCode int    `json:"status_code"`
	Message    string `json:"message"`
}

// RunSummary aggregates per-run metrics and notable decisions observed by a
// Server configured with TrackRunSummary=true.
type RunSummary struct {
	Metrics          MetricsSnapshot `json:"metrics"`
	TarballDecisions int             `json:"tarball_decisions"`
	OSVAnswered      int             `json:"osv_answered"`
	OSVUnavailable   int             `json:"osv_unavailable"`
	OSVDisabled      int             `json:"osv_disabled"`
	Quarantined      []RunEvent      `json:"quarantined,omitempty"`
	Warned           []RunEvent      `json:"warned,omitempty"`
	Refusals         []RunRefusal    `json:"refusals,omitempty"`
}

type runSummaryTracker struct {
	mu               sync.Mutex
	tarballDecisions int
	osvAnswered      int
	osvUnavailable   int
	osvDisabled      int
	quarantined      []RunEvent
	quarantinedIdx   map[string]int
	warned           []RunEvent
	warnedIdx        map[string]int
	refusals         []RunRefusal
	refusalsIdx      map[string]int
}

func newRunSummaryTracker() *runSummaryTracker {
	return &runSummaryTracker{
		quarantinedIdx: make(map[string]int),
		warnedIdx:      make(map[string]int),
		refusalsIdx:    make(map[string]int),
	}
}

func (s *Server) recordRunEvent(res tarballEvalResult) {
	if s.runTracker == nil {
		return
	}
	d := res.decision
	ev := RunEvent{
		Package:           d.Delta.Package,
		Version:           d.Delta.NewVersion,
		SHA512:            d.Delta.NewSHA512,
		Decision:          d.Decision,
		Reason:            d.Reason,
		PrevVersion:       d.Delta.PrevVersion,
		BaselineSource:    res.baselineSource,
		OSVStatus:         d.Delta.OSVStatus,
		BaselineOSVStatus: res.baselineOSV,
		MalwareAdvisories: append([]string(nil), d.Delta.MalwareAdvisories...),
		MalwareOmitted:    d.Delta.MalwareOmitted,
		MalwareOnRecord:   append([]string(nil), d.Delta.MalwareOnRecord...),
		OnRecordOmitted:   d.Delta.OnRecordOmitted,
		AddedCaps:         d.Delta.Added.List(),
		ChangedBinaries:   append([]string(nil), d.Delta.ChangedBinaries...),
		FlowFindings:      append([]model.FlowFinding(nil), d.Delta.FlowFindings...),
		ForensicLines:     append([]string(nil), d.ForensicLines...),
		CacheHit:          res.cacheHit,
		LatencyMs:         d.Delta.LatencyMs,
	}
	key := ev.Package + "@" + ev.Version

	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tarballDecisions++
	switch ev.OSVStatus {
	case model.OSVAnswered:
		t.osvAnswered++
	case model.OSVUnavailable:
		t.osvUnavailable++
	case model.OSVDisabled:
		t.osvDisabled++
	}
	switch ev.Decision {
	case model.DecisionQuarantine:
		if idx, ok := t.quarantinedIdx[key]; ok {
			t.quarantined[idx] = ev
		} else if len(t.quarantined) < maxRunSummaryItems {
			t.quarantinedIdx[key] = len(t.quarantined)
			t.quarantined = append(t.quarantined, ev)
		}
	case model.DecisionAllowWarn:
		if idx, ok := t.warnedIdx[key]; ok {
			t.warned[idx] = ev
		} else if len(t.warned) < maxRunSummaryItems {
			t.warnedIdx[key] = len(t.warned)
			t.warned = append(t.warned, ev)
		}
	}
}

func (s *Server) recordRunRefusal(pkg, version string, err error) {
	if s.runTracker == nil || err == nil {
		return
	}
	code := http.StatusBadGateway
	msg := err.Error()
	var se *httpStatusError
	if errors.As(err, &se) {
		code = se.code
		msg = se.msg
	}
	ref := RunRefusal{
		Package:    pkg,
		Version:    version,
		StatusCode: code,
		Message:    msg,
	}
	key := pkg + "@" + version

	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if idx, ok := t.refusalsIdx[key]; ok {
		t.refusals[idx] = ref
	} else if len(t.refusals) < maxRunSummaryItems {
		t.refusalsIdx[key] = len(t.refusals)
		t.refusals = append(t.refusals, ref)
	}
}

// RunSummary returns a snapshot of server metrics and tracked per-run tarball
// outcomes. When Config.TrackRunSummary is false, only Metrics is populated.
func (s *Server) RunSummary() RunSummary {
	out := RunSummary{
		Metrics: s.Metrics(),
	}
	if s.runTracker == nil {
		return out
	}
	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	out.TarballDecisions = t.tarballDecisions
	out.OSVAnswered = t.osvAnswered
	out.OSVUnavailable = t.osvUnavailable
	out.OSVDisabled = t.osvDisabled
	if len(t.quarantined) > 0 {
		out.Quarantined = append([]RunEvent(nil), t.quarantined...)
	}
	if len(t.warned) > 0 {
		out.Warned = append([]RunEvent(nil), t.warned...)
	}
	if len(t.refusals) > 0 {
		out.Refusals = append([]RunRefusal(nil), t.refusals...)
	}
	return out
}

// startSlowCheckTimer schedules a single OnSlowCheck callback if the active
// package inspection takes longer than SlowCheckAfter. Callers update the
// stage label as work transitions (e.g. "checking release history") and always
// defer stop().
func (s *Server) startSlowCheckTimer(pkg, ver, initialStage string) (setStage func(string), stop func()) {
	if s.cfg.OnSlowCheck == nil {
		return func(string) {}, func() {}
	}
	delay := s.cfg.SlowCheckAfter
	if delay <= 0 {
		delay = defaultSlowCheckAfter
	}
	var stage atomic.Value
	stage.Store(initialStage)
	cb := s.cfg.OnSlowCheck
	timer := time.AfterFunc(delay, func() {
		cur, _ := stage.Load().(string)
		if cur == "" {
			cur = initialStage
		}
		cb(pkg, ver, cur)
	})
	return func(next string) {
			if next != "" {
				stage.Store(next)
			}
		}, func() {
			timer.Stop()
		}
}
