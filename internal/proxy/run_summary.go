package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akhilkinnera01/douse/internal/model"
)

const (
	defaultSlowCheckAfter = 3 * time.Second
	maxRunSummaryItems    = 256
	maxTrackedRunHashes   = 4096
	maxRunRefusalMsgBytes = 512
	maxRunShortFieldBytes = 256
	maxRunForensicLines   = 16
	maxRunFlowFindings    = 16
	maxRunChangedBinaries = 32
)

// RunEvent captures the outcome of a single evaluated tarball request for
// end-of-run developer summaries (such as `douse run`).
type RunEvent struct {
	Registry          string              `json:"registry,omitempty"`
	Package           string              `json:"package"`
	Version           string              `json:"version"`
	Integrity         string              `json:"integrity,omitempty"`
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

// RunRefusal records an unresolved non-policy inspection refusal (such as HTTP
// 502/503 budget, integrity, delivery, or upstream failures) observed during a
// wrapped run.
type RunRefusal struct {
	Registry    string `json:"registry,omitempty"`
	Package     string `json:"package"`
	Version     string `json:"version,omitempty"`
	TarballFile string `json:"tarball_file,omitempty"`
	Integrity   string `json:"integrity,omitempty"`
	SHA512      string `json:"sha512,omitempty"`
	StatusCode  int    `json:"status_code"`
	Message     string `json:"message"`
}

// RunSummary aggregates per-run metrics and final per-artifact outcomes
// observed by a Server configured with TrackRunSummary=true.
type RunSummary struct {
	Metrics               MetricsSnapshot `json:"metrics"`
	TarballDecisions      int             `json:"tarball_decisions"`
	OSVAnswered           int             `json:"osv_answered"`
	OSVUnavailable        int             `json:"osv_unavailable"`
	OSVDisabled           int             `json:"osv_disabled"`
	Quarantined           []RunEvent      `json:"quarantined,omitempty"`
	QuarantinedOmitted    int             `json:"quarantined_omitted,omitempty"`
	Warned                []RunEvent      `json:"warned,omitempty"`
	WarnedOmitted         int             `json:"warned_omitted,omitempty"`
	Refusals              []RunRefusal    `json:"refusals,omitempty"`
	RefusalsOmitted       int             `json:"refusals_omitted,omitempty"`
	UnresolvedQuarantines int             `json:"unresolved_quarantines,omitempty"`
	UnresolvedRefusals    int             `json:"unresolved_refusals,omitempty"`
	RecoveredRefusals     int             `json:"recovered_refusals,omitempty"`
}

type artifactIdentity struct {
	registry    string
	pkg         string
	version     string
	tarballFile string
	integrity   string
	shasum      string
	sha512      string
}

func (id artifactIdentity) canonicalSHA512() string {
	if s := strings.ToLower(strings.TrimSpace(id.sha512)); s != "" {
		return s
	}
	return parseSHA512FromSRI(id.integrity)
}

func (id artifactIdentity) digestToken() string {
	if s := id.canonicalSHA512(); s != "" {
		return "sha512:" + s
	}
	if sri := strings.TrimSpace(id.integrity); sri != "" {
		return "sri:" + sri
	}
	if sh := strings.ToLower(strings.TrimSpace(id.shasum)); sh != "" {
		return "shasum:" + sh
	}
	return ""
}

func hashArtifactTuple(registry, kind, pkg, version, file, digest string) [32]byte {
	raw, _ := json.Marshal([6]string{registry, kind, pkg, version, file, digest})
	return sha256.Sum256(raw)
}

func (id artifactIdentity) primaryKey() [32]byte {
	if id.version != "" {
		return hashArtifactTuple(id.registry, "tarball", id.pkg, id.version, "", id.digestToken())
	}
	if id.tarballFile != "" {
		return hashArtifactTuple(id.registry, "tarball_unresolved", id.pkg, "", id.tarballFile, "")
	}
	return hashArtifactTuple(id.registry, "packument", id.pkg, "", "", "")
}

// clearableKeys returns the exact digest-bound artifact key plus any narrower
// pre-metadata / shasum-only fallback keys that the verified delivery of id
// legitimately supersedes. It never matches a different registry or a different
// cryptographic digest of the same package@version.
func (id artifactIdentity) clearableKeys() [][32]byte {
	keys := make([][32]byte, 0, 3)
	primary := id.primaryKey()
	keys = append(keys, primary)
	if id.version != "" && id.tarballFile != "" {
		// Pre-metadata failure for the same (registry, pkg, tarballFile) before
		// any version/digest was known.
		keys = append(keys, hashArtifactTuple(id.registry, "tarball_unresolved", id.pkg, "", id.tarballFile, ""))
	}
	if id.version != "" && strings.TrimSpace(id.integrity) == "" {
		if sh := strings.ToLower(strings.TrimSpace(id.shasum)); sh != "" {
			// Legacy shasum-only packument: refusal knew shasum:<sha1>, while
			// verified delivery also computed sha512:<hex>.
			shKey := hashArtifactTuple(id.registry, "tarball", id.pkg, id.version, "", "shasum:"+sh)
			if shKey != primary {
				keys = append(keys, shKey)
			}
		} else {
			// Fail-open packument with neither integrity nor shasum: refusal had
			// empty digestToken before bytes were fetched.
			emptyKey := hashArtifactTuple(id.registry, "tarball", id.pkg, id.version, "", "")
			if emptyKey != primary {
				keys = append(keys, emptyKey)
			}
		}
	}
	return keys
}

type trackedRunEvent struct {
	ev  RunEvent
	seq uint64
}

type trackedRunRefusal struct {
	ref RunRefusal
	seq uint64
}

type runSummaryTracker struct {
	nextSeq atomic.Uint64

	mu                  sync.Mutex
	tarballDecisions    int
	osvAnswered         int
	osvUnavailable      int
	osvDisabled         int
	quarantined         map[[32]byte]trackedRunEvent
	quarantinedOrder    [][32]byte
	overflowQuarantined map[[32]byte]uint64
	quarantinedOverflow int
	warned              map[[32]byte]trackedRunEvent
	warnedOrder         [][32]byte
	overflowWarned      map[[32]byte]struct{}
	warnedOverflow      int
	refusals            map[[32]byte]trackedRunRefusal
	refusalOrder        [][32]byte
	overflowRefusals    map[[32]byte]uint64
	refusalOverflow     int
	recoveredRefusals   int
	seqByKey            map[[32]byte]uint64
	seqRing             [][32]byte
	seqRingCursor       int
}

func newRunSummaryTracker() *runSummaryTracker {
	return &runSummaryTracker{
		quarantined:         make(map[[32]byte]trackedRunEvent),
		overflowQuarantined: make(map[[32]byte]uint64),
		warned:              make(map[[32]byte]trackedRunEvent),
		overflowWarned:      make(map[[32]byte]struct{}),
		refusals:            make(map[[32]byte]trackedRunRefusal),
		overflowRefusals:    make(map[[32]byte]uint64),
		seqByKey:            make(map[[32]byte]uint64),
	}
}

func (s *Server) nextRunAttemptSeq() uint64 {
	if s.runTracker == nil {
		return 0
	}
	return s.runTracker.nextSeq.Add(1)
}

func inferVersionFromTarballFile(pkg, file string) string {
	if pkg == "" || !strings.HasSuffix(file, ".tgz") {
		return ""
	}
	name := pkg
	if _, unscoped, ok := strings.Cut(pkg, "/"); ok {
		name = unscoped
	}
	prefix := name + "-"
	if !strings.HasPrefix(file, prefix) {
		return ""
	}
	ver := strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tgz")
	if ver == "" || strings.ContainsAny(ver, "/\\") {
		return ""
	}
	return ver
}

func removeOrderHash(order [][32]byte, key [32]byte) [][32]byte {
	for i, k := range order {
		if k == key {
			return append(order[:i], order[i+1:]...)
		}
	}
	return order
}

func truncateRunString(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "..."
}

func boundStringSlice(in []string, maxItems, maxItemBytes int) []string {
	if len(in) == 0 {
		return nil
	}
	n := min(len(in), maxItems)
	out := make([]string, n)
	for i := range n {
		out[i] = truncateRunString(in[i], maxItemBytes)
	}
	return out
}

func boundFlowFindings(in []model.FlowFinding, maxItems int) []model.FlowFinding {
	if len(in) == 0 {
		return nil
	}
	n := min(len(in), maxItems)
	out := make([]model.FlowFinding, n)
	copy(out, in[:n])
	return out
}

func (t *runSummaryTracker) recordLatestSeqLocked(key [32]byte, seq uint64) bool {
	if seq == 0 {
		return true
	}
	if prev, ok := t.seqByKey[key]; ok {
		if seq < prev {
			return false
		}
		t.seqByKey[key] = seq
		return true
	}
	if len(t.seqByKey) >= maxTrackedRunHashes {
		if len(t.seqRing) > 0 {
			evict := t.seqRing[t.seqRingCursor]
			delete(t.seqByKey, evict)
			t.seqRing[t.seqRingCursor] = key
			t.seqRingCursor = (t.seqRingCursor + 1) % len(t.seqRing)
		}
	} else {
		t.seqRing = append(t.seqRing, key)
	}
	t.seqByKey[key] = seq
	return true
}

func (t *runSummaryTracker) clearRefusalKeysLocked(seq uint64, countRecovery bool, keys ...[32]byte) {
	for _, key := range keys {
		if cur, ok := t.refusals[key]; ok {
			if seq != 0 && seq < cur.seq {
				continue
			}
			delete(t.refusals, key)
			t.refusalOrder = removeOrderHash(t.refusalOrder, key)
			t.recordLatestSeqLocked(key, seq)
			if countRecovery {
				t.recoveredRefusals++
			}
		} else if curSeq, ok := t.overflowRefusals[key]; ok {
			if seq != 0 && seq < curSeq {
				continue
			}
			delete(t.overflowRefusals, key)
			t.recordLatestSeqLocked(key, seq)
			if countRecovery {
				t.recoveredRefusals++
			}
		}
	}
}

func (t *runSummaryTracker) clearQuarantineKeyLocked(key [32]byte, seq uint64) {
	if cur, ok := t.quarantined[key]; ok {
		if seq != 0 && seq < cur.seq {
			return
		}
		delete(t.quarantined, key)
		t.quarantinedOrder = removeOrderHash(t.quarantinedOrder, key)
		return
	}
	if curSeq, ok := t.overflowQuarantined[key]; ok {
		if seq != 0 && seq < curSeq {
			return
		}
		delete(t.overflowQuarantined, key)
	}
}

func (t *runSummaryTracker) clearWarnedKeyLocked(key [32]byte, seq uint64) {
	if cur, ok := t.warned[key]; ok {
		if seq != 0 && seq < cur.seq {
			return
		}
		delete(t.warned, key)
		t.warnedOrder = removeOrderHash(t.warnedOrder, key)
		return
	}
	delete(t.overflowWarned, key)
}

func (s *Server) recordRunEvent(res tarballEvalResult, vm versionMeta, tarballFile string, delivered bool, seq uint64) {
	if s.runTracker == nil {
		return
	}
	d := res.decision
	id := artifactIdentity{
		registry:    s.upstreamOrigin,
		pkg:         d.Delta.Package,
		version:     d.Delta.NewVersion,
		tarballFile: tarballFile,
		integrity:   vm.integrity,
		shasum:      vm.shasum,
		sha512:      d.Delta.NewSHA512,
	}
	if id.sha512 == "" {
		id.sha512 = res.tarballSHA512
	}
	ev := RunEvent{
		Registry:          truncateRunString(id.registry, maxRunShortFieldBytes),
		Package:           truncateRunString(id.pkg, maxRunShortFieldBytes),
		Version:           truncateRunString(id.version, maxRunShortFieldBytes),
		Integrity:         truncateRunString(id.integrity, maxRunShortFieldBytes),
		SHA512:            truncateRunString(id.canonicalSHA512(), maxRunShortFieldBytes),
		Decision:          d.Decision,
		Reason:            truncateRunString(d.Reason, maxRunRefusalMsgBytes),
		PrevVersion:       truncateRunString(d.Delta.PrevVersion, maxRunShortFieldBytes),
		BaselineSource:    truncateRunString(res.baselineSource, maxRunShortFieldBytes),
		OSVStatus:         d.Delta.OSVStatus,
		BaselineOSVStatus: res.baselineOSV,
		MalwareAdvisories: boundStringSlice(d.Delta.MalwareAdvisories, maxRunChangedBinaries, maxRunShortFieldBytes),
		MalwareOmitted:    d.Delta.MalwareOmitted,
		MalwareOnRecord:   boundStringSlice(d.Delta.MalwareOnRecord, maxRunChangedBinaries, maxRunShortFieldBytes),
		OnRecordOmitted:   d.Delta.OnRecordOmitted,
		AddedCaps:         boundStringSlice(d.Delta.Added.List(), maxRunChangedBinaries, maxRunShortFieldBytes),
		ChangedBinaries:   boundStringSlice(d.Delta.ChangedBinaries, maxRunChangedBinaries, maxRunShortFieldBytes),
		FlowFindings:      boundFlowFindings(d.Delta.FlowFindings, maxRunFlowFindings),
		ForensicLines:     boundStringSlice(d.ForensicLines, maxRunForensicLines, maxRunRefusalMsgBytes),
		CacheHit:          res.cacheHit,
		LatencyMs:         d.Delta.LatencyMs,
	}
	key := id.primaryKey()
	clearKeys := id.clearableKeys()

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
	// HEAD requests that did not quarantine do not deliver tarball bytes, so
	// they must not advance the delivery sequence to suppress a concurrent GET
	// refusal.
	finalizesDelivery := delivered || ev.Decision == model.DecisionQuarantine
	if finalizesDelivery && !t.recordLatestSeqLocked(key, seq) {
		return
	}

	switch ev.Decision {
	case model.DecisionQuarantine:
		// Inspection completed with a definitive policy quarantine, so any
		// earlier transient transport/outage refusal for this artifact is superseded.
		t.clearRefusalKeysLocked(seq, false, clearKeys...)
		if _, exists := t.quarantined[key]; exists {
			t.quarantined[key] = trackedRunEvent{ev: ev, seq: seq}
		} else if len(t.quarantined) < maxRunSummaryItems {
			delete(t.overflowQuarantined, key)
			t.quarantined[key] = trackedRunEvent{ev: ev, seq: seq}
			t.quarantinedOrder = append(t.quarantinedOrder, key)
		} else if _, exists := t.overflowQuarantined[key]; exists {
			t.overflowQuarantined[key] = seq
		} else if len(t.overflowQuarantined) < maxTrackedRunHashes {
			t.overflowQuarantined[key] = seq
		} else {
			t.quarantinedOverflow++
		}
		t.clearWarnedKeyLocked(key, seq)
	case model.DecisionAllowWarn:
		if delivered {
			t.clearRefusalKeysLocked(seq, true, clearKeys...)
			t.clearQuarantineKeyLocked(key, seq)
		}
		if _, exists := t.warned[key]; exists {
			t.warned[key] = trackedRunEvent{ev: ev, seq: seq}
		} else if len(t.warned) < maxRunSummaryItems {
			delete(t.overflowWarned, key)
			t.warned[key] = trackedRunEvent{ev: ev, seq: seq}
			t.warnedOrder = append(t.warnedOrder, key)
		} else if len(t.overflowWarned) < maxTrackedRunHashes {
			t.overflowWarned[key] = struct{}{}
		} else {
			t.warnedOverflow++
		}
	default:
		if delivered {
			t.clearRefusalKeysLocked(seq, true, clearKeys...)
			t.clearQuarantineKeyLocked(key, seq)
			t.clearWarnedKeyLocked(key, seq)
		}
	}
}

func (s *Server) recordRunRefusal(id artifactIdentity, err error, seq uint64) {
	if s.runTracker == nil || err == nil {
		return
	}
	if id.registry == "" {
		id.registry = s.upstreamOrigin
	}
	code := http.StatusBadGateway
	msg := err.Error()
	var se *httpStatusError
	if errors.As(err, &se) {
		code = se.code
		msg = se.msg
	}
	displayVersion := id.version
	if displayVersion == "" && id.tarballFile != "" {
		displayVersion = inferVersionFromTarballFile(id.pkg, id.tarballFile)
	}
	ref := RunRefusal{
		Registry:    truncateRunString(id.registry, maxRunShortFieldBytes),
		Package:     truncateRunString(id.pkg, maxRunShortFieldBytes),
		Version:     truncateRunString(displayVersion, maxRunShortFieldBytes),
		TarballFile: truncateRunString(id.tarballFile, maxRunShortFieldBytes),
		Integrity:   truncateRunString(id.integrity, maxRunShortFieldBytes),
		SHA512:      truncateRunString(id.canonicalSHA512(), maxRunShortFieldBytes),
		StatusCode:  code,
		Message:     truncateRunString(msg, maxRunRefusalMsgBytes),
	}
	key := id.primaryKey()

	t := s.runTracker
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.recordLatestSeqLocked(key, seq) {
		return
	}
	if _, exists := t.refusals[key]; exists {
		t.refusals[key] = trackedRunRefusal{ref: ref, seq: seq}
		return
	}
	if len(t.refusals) < maxRunSummaryItems {
		delete(t.overflowRefusals, key)
		t.refusals[key] = trackedRunRefusal{ref: ref, seq: seq}
		t.refusalOrder = append(t.refusalOrder, key)
		return
	}
	if _, exists := t.overflowRefusals[key]; exists {
		t.overflowRefusals[key] = seq
		return
	}
	if len(t.overflowRefusals) < maxTrackedRunHashes {
		t.overflowRefusals[key] = seq
		return
	}
	t.refusalOverflow++
}

func (s *Server) recordPackumentRefusal(pkg string, err error, seq uint64) {
	if s.runTracker == nil || err == nil || pkg == "" {
		return
	}
	var se *httpStatusError
	if errors.As(err, &se) && se.code < http.StatusInternalServerError {
		// Ignore 4xx packument probes (e.g. 404 for nonexistent packages); npm
		// handles missing packages itself, while 5xx/transport failures indicate
		// that Douse could not inspect metadata.
		return
	}
	s.recordRunRefusal(artifactIdentity{
		registry: s.upstreamOrigin,
		pkg:      pkg,
	}, err, seq)
}

func (s *Server) clearPackumentRefusal(pkg string, seq uint64) {
	if s.runTracker == nil || pkg == "" {
		return
	}
	key := artifactIdentity{
		registry: s.upstreamOrigin,
		pkg:      pkg,
	}.primaryKey()
	t := s.runTracker
	t.mu.Lock()
	if t.recordLatestSeqLocked(key, seq) {
		t.clearRefusalKeysLocked(seq, true, key)
	}
	t.mu.Unlock()
}

// RunSummary returns a snapshot of server metrics and tracked final per-artifact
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
	out.RecoveredRefusals = t.recoveredRefusals

	totalQuar := len(t.quarantined) + len(t.overflowQuarantined) + t.quarantinedOverflow
	out.UnresolvedQuarantines = totalQuar
	if len(t.quarantinedOrder) > 0 {
		limit := min(len(t.quarantinedOrder), maxRunSummaryItems)
		out.Quarantined = make([]RunEvent, 0, limit)
		for _, k := range t.quarantinedOrder[:limit] {
			if entry, ok := t.quarantined[k]; ok {
				out.Quarantined = append(out.Quarantined, entry.ev)
			}
		}
	}
	if totalQuar > len(out.Quarantined) {
		out.QuarantinedOmitted = totalQuar - len(out.Quarantined)
	}

	totalWarn := len(t.warned) + len(t.overflowWarned) + t.warnedOverflow
	if len(t.warnedOrder) > 0 {
		limit := min(len(t.warnedOrder), maxRunSummaryItems)
		out.Warned = make([]RunEvent, 0, limit)
		for _, k := range t.warnedOrder[:limit] {
			if entry, ok := t.warned[k]; ok {
				out.Warned = append(out.Warned, entry.ev)
			}
		}
	}
	if totalWarn > len(out.Warned) {
		out.WarnedOmitted = totalWarn - len(out.Warned)
	}

	totalRef := len(t.refusals) + len(t.overflowRefusals) + t.refusalOverflow
	out.UnresolvedRefusals = totalRef
	if len(t.refusalOrder) > 0 {
		limit := min(len(t.refusalOrder), maxRunSummaryItems)
		out.Refusals = make([]RunRefusal, 0, limit)
		for _, k := range t.refusalOrder[:limit] {
			if entry, ok := t.refusals[k]; ok {
				out.Refusals = append(out.Refusals, entry.ref)
			}
		}
	}
	if totalRef > len(out.Refusals) {
		out.RefusalsOmitted = totalRef - len(out.Refusals)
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
