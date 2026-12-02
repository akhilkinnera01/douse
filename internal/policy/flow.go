package policy

import (
	"fmt"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/flowdiff"
	"github.com/akhilkinnera01/capgate/internal/model"
)

// maxFlowReasons caps how many flow findings a decision reason names; the
// rest are counted, and all of them stay on the delta.
const maxFlowReasons = 3

// WithFlowDiff returns a copy of the engine that applies the given flow
// diff mode, for callers such as the CLI whose flag overrides the policy.
func (e *Engine) WithFlowDiff(m flowdiff.Mode) *Engine {
	opts := e.opts
	opts.FlowDiff = m
	return &Engine{opts: opts}
}

// FlowDiffMode returns the configured flow diff mode; an unset mode defaults
// to flowdiff.ModeShadow.
func (e *Engine) FlowDiffMode() flowdiff.Mode {
	if e == nil {
		return flowdiff.ModeShadow
	}
	return e.flowMode()
}

// flowMode returns the configured mode; an unset mode is the default,
// shadow.
func (e *Engine) flowMode() flowdiff.Mode {
	if e.opts.FlowDiff == "" {
		return flowdiff.ModeShadow
	}
	return e.opts.FlowDiff
}

// EnrichFlow diffs the flow summaries of prev and next into delta unless
// flow_diff is off or delta.FlowBaseline is already populated.
func (e *Engine) EnrichFlow(delta *model.DeltaReport, next model.Fingerprint, prev *model.Fingerprint) {
	e.enrichFlow(delta, next, prev)
}

// enrichFlow diffs the flow summaries of prev and next into the delta,
// unless the mode is off or a caller already did. It runs inside the policy
// engine. Continuity checks that evaluate policy also apply the configured mode.
func (e *Engine) enrichFlow(delta *model.DeltaReport, next model.Fingerprint, prev *model.Fingerprint) {
	if e.flowMode() == flowdiff.ModeOff || delta.FlowBaseline != "" {
		return
	}
	var prevFlow *model.FlowSummary
	ctx := flowdiff.Context{NextVersion: next.Version, AllowedHosts: e.opts.AllowedEgressHosts}
	if prev != nil {
		prevFlow, ctx.PrevVersion = prev.Flow, prev.Version
	}
	delta.FlowFindings, delta.FlowBaseline = flowdiff.Diff(prevFlow, next.Flow, ctx)
}

// flowQuarantineFindings returns the findings that are quarantine reasons
// under the mode: Tier 1 under enforce, nothing otherwise.
func (e *Engine) flowQuarantineFindings(delta model.DeltaReport) []model.FlowFinding {
	if e.flowMode() != flowdiff.ModeEnforce {
		return nil
	}
	return flowAtTier(delta.FlowFindings, 1, 1)
}

// flowWarnFindings returns the findings that hold a decision at ALLOW_WARN
// at least: Tier 1 and 2 under warn, Tier 2 under enforce (where Tier 1
// already quarantines). Tier 3 never counts.
func (e *Engine) flowWarnFindings(delta model.DeltaReport) []model.FlowFinding {
	switch e.flowMode() {
	case flowdiff.ModeWarn:
		return flowAtTier(delta.FlowFindings, 1, 2)
	case flowdiff.ModeEnforce:
		return flowAtTier(delta.FlowFindings, 2, 2)
	}
	return nil
}

func flowAtTier(fs []model.FlowFinding, lo, hi int) []model.FlowFinding {
	var out []model.FlowFinding
	for _, f := range fs {
		if f.Tier >= lo && f.Tier <= hi {
			out = append(out, f)
		}
	}
	return out
}

// flowReason renders findings as one decision reason, or "" for none.
func flowReason(fs []model.FlowFinding) string {
	if len(fs) == 0 {
		return ""
	}
	lines := flowdiff.Reasons(fs, 3)
	more := ""
	if len(lines) > maxFlowReasons {
		more = fmt.Sprintf(" (+%d more flow findings)", len(lines)-maxFlowReasons)
		lines = lines[:maxFlowReasons]
	}
	return "flowdiff: " + strings.Join(lines, "; ") + more
}

// flowWarnReason combines the flow reason with the warn reason the decision
// would otherwise carry, flow first. When nothing else would have warned,
// the flow findings are the whole reason.
func flowWarnReason(fs []model.FlowFinding, delta model.DeltaReport, base string) string {
	if delta.Added == 0 && !delta.FileCouplingAdded {
		return flowReason(fs) + "; allowed with warning"
	}
	return flowReason(fs) + "; " + base
}

// withFlowEvidence puts the evidence lines of findings that shape the
// decision first, so a flow-driven decision never leads with unrelated
// evidence, and keeps the usual cap on lines.
func withFlowEvidence(fs []model.FlowFinding, lines []string) []string {
	if len(fs) == 0 {
		return lines
	}
	out := make([]string, 0, maxForensicEvidenceLines+1)
	for _, ev := range flowdiff.Evidence(fs) {
		if len(out) >= maxForensicEvidenceLines {
			break
		}
		out = append(out, formatEvidenceLine(ev))
	}
	for _, l := range lines {
		if len(out) >= maxForensicEvidenceLines {
			break
		}
		out = append(out, l)
	}
	return out
}
