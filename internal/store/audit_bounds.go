package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"unicode/utf8"

	"github.com/akhilkinnera01/douse/internal/model"
	"github.com/akhilkinnera01/douse/internal/osv"
)

// The store bounds what it writes, because a package can make the policy
// engine produce a reason of megabytes (one entry per file it ships) and
// every reader of audit.jsonl, the webhook sink's queue and every rewrite of
// decisions.json would otherwise carry it.
const (
	// MaxAuditLineBytes is the most bytes one line of audit.jsonl takes,
	// its newline included. AppendAudit cuts an event's text and lists
	// until its line fits.
	MaxAuditLineBytes = 64 << 10
	// MaxReasonBytes is the longest reason that an audit event or a decision
	// record keeps. A longer reason is cut, and the cut ends in a marker that
	// gives the length and SHA-256 of the full reason, so a reader who has
	// the full text, such as the proxy's 403 response, can match it.
	MaxReasonBytes = 4 << 10
)

// auditBounds is how much of an audit event's text and lists AppendAudit
// keeps.
type auditBounds struct {
	reason      int // bytes of the reason
	field       int // bytes of any other text field
	listEntries int // entries of a list of names or findings
	listEntry   int // bytes of each entry of such a list
	// advisories re-checks the OSV advisory lists the way osv.Advisories
	// builds them: at most osv.MaxListedIDs valid IDs, and a count of the
	// rest. They are not cut like the other lists, because a restart
	// rebuilds malware marks from them.
	advisories bool
}

var (
	// auditBoundsFirst is what an event normally keeps. The events of
	// ordinary packages never come near it.
	auditBoundsFirst = auditBounds{reason: MaxReasonBytes, field: 1 << 10, listEntries: 100, listEntry: 512}
	// auditBoundsFinal is for an event whose line is still too long. It
	// keeps any event's line under MaxAuditLineBytes even when every byte
	// of its text needs a six-byte JSON escape: 1 KiB of reason, 256 bytes
	// of each of the ten other text fields and 4 entries of 128 bytes in
	// each of the seven lists come to under 44 KiB escaped, and with the
	// three advisory lists of valid IDs the line stays under 52 KiB
	// (TestAppendAuditKeepsEveryEventWithinTheLineLimit).
	auditBoundsFinal = auditBounds{reason: 1 << 10, field: 256, listEntries: 4, listEntry: 128, advisories: true}
)

// boundText returns s if it is at most limit bytes long, and otherwise a
// prefix of s cut at a UTF-8 boundary followed by truncationMarker for the
// whole of s, the two together at most limit bytes long. A limit too small to
// hold the marker yields the marker alone. It reports whether it cut s.
func boundText(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	marker := truncationMarker(s)
	keep := max(limit-len(marker), 0)
	for keep > 0 && !utf8.RuneStart(s[keep]) {
		keep--
	}
	return s[:keep] + marker, true
}

func truncationMarker(full string) string {
	sum := sha256.Sum256([]byte(full))
	return fmt.Sprintf(" [truncated: %d bytes, sha256 %s]", len(full), hex.EncodeToString(sum[:]))
}

var truncatedTextPattern = regexp.MustCompile(` \[truncated: [0-9]+ bytes, sha256 [0-9a-f]{64}\]$`)

// isTruncatedText reports whether s ends in the marker that boundText adds.
func isTruncatedText(s string) bool {
	return truncatedTextPattern.MatchString(s)
}

// boundList keeps at most maxEntries entries of list, each cut to entryBytes,
// and counts the entries it drops in a final "+N more" entry, the way
// DeltaReport.FlowAuditStrings counts flow lines. It returns list itself
// when nothing needs cutting, and reports whether it cut anything.
func boundList(list []string, maxEntries, entryBytes int) ([]string, bool) {
	cut := len(list) > maxEntries
	for i := 0; !cut && i < len(list); i++ {
		cut = len(list[i]) > entryBytes
	}
	if !cut {
		return list, false
	}
	kept := min(len(list), maxEntries)
	out := make([]string, 0, kept+1)
	for _, entry := range list[:kept] {
		entry, _ = boundText(entry, entryBytes)
		out = append(out, entry)
	}
	if dropped := len(list) - kept; dropped > 0 {
		out = append(out, fmt.Sprintf("+%d more", dropped))
	}
	return out, true
}

// boundAdvisoryIDs keeps the IDs that osv.Advisories would list, at most
// osv.MaxListedIDs valid ones, and adds the rest to omitted, so an advisory
// is never lost from the count that marks a version as malware.
func boundAdvisoryIDs(ids []string, omitted int) ([]string, int, bool) {
	cut := len(ids) > osv.MaxListedIDs
	for i := 0; !cut && i < len(ids); i++ {
		cut = !osv.ValidID(ids[i])
	}
	if !cut {
		return ids, omitted, false
	}
	out := make([]string, 0, min(len(ids), osv.MaxListedIDs))
	for _, id := range ids {
		if osv.ValidID(id) && len(out) < osv.MaxListedIDs {
			out = append(out, id)
		} else {
			omitted++
		}
	}
	return out, omitted, true
}

// boundAuditEvent returns ev with its text and lists cut to b, Truncated set
// if anything was cut. The chain fields are left as they are.
func boundAuditEvent(ev model.AuditEvent, b auditBounds) model.AuditEvent {
	cut := false
	text := func(s *string, limit int) {
		var c bool
		*s, c = boundText(*s, limit)
		cut = cut || c
	}
	field := func(s *string) { text(s, b.field) }
	list := func(l *[]string) {
		var c bool
		*l, c = boundList(*l, b.listEntries, b.listEntry)
		cut = cut || c
	}

	text(&ev.Reason, b.reason)
	field(&ev.Package)
	field(&ev.PrevVersion)
	field(&ev.BaselineSHA512)
	field(&ev.BaselineSource)
	field(&ev.NewVersion)
	field(&ev.SHA512)
	field(&ev.FlowBaseline)
	decision, osvStatus, baselineOSV := string(ev.Decision), string(ev.OSVStatus), string(ev.BaselineOSVStatus)
	field(&decision)
	field(&osvStatus)
	field(&baselineOSV)
	ev.Decision, ev.OSVStatus, ev.BaselineOSVStatus = model.DecisionKind(decision), model.OSVStatus(osvStatus), model.OSVStatus(baselineOSV)

	list(&ev.AddedRegistryDependencies)
	list(&ev.YoungDependencies)
	list(&ev.UnimportedDependencies)
	list(&ev.UnverifiedDependencies)
	list(&ev.AddedCaps)
	list(&ev.FlowFindings)
	list(&ev.Evidence)

	if b.advisories {
		var c1, c2, c3 bool
		ev.MalwareAdvisories, ev.MalwareOmitted, c1 = boundAdvisoryIDs(ev.MalwareAdvisories, ev.MalwareOmitted)
		ev.MalwareOnRecord, ev.OnRecordOmitted, c2 = boundAdvisoryIDs(ev.MalwareOnRecord, ev.OnRecordOmitted)
		ev.NewVersionCVEs, ev.NewCVEsOmitted, c3 = boundAdvisoryIDs(ev.NewVersionCVEs, ev.NewCVEsOmitted)
		cut = cut || c1 || c2 || c3
	}
	if cut {
		ev.Truncated = true
	}
	return ev
}

// boundDecisionReason cuts the reason of a decision record to MaxReasonBytes.
func boundDecisionReason(rec *model.DecisionRecord) {
	rec.Reason, _ = boundText(rec.Reason, MaxReasonBytes)
}
