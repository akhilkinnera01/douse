package flowdiff

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// Rules reported by Diff.
const (
	RuleNewConstDestination   = "NEW_CONST_DESTINATION"
	RuleNewConstRecipient     = "NEW_CONST_RECIPIENT"
	RuleNewRemoteCodeSource   = "NEW_REMOTE_CODE_SOURCE"
	RuleNewWalletAddresses    = "NEW_WALLET_ADDRESSES"
	RuleFlowSummaryOverflow   = "FLOW_SUMMARY_OVERFLOW"
	RuleFlowSummaryIncomplete = "FLOW_SUMMARY_INCOMPLETE"
	RuleNewRecipientLiteral   = "NEW_RECIPIENT_LITERAL"
	RuleNewInventoryLiteral   = "NEW_INVENTORY_LITERAL"
	RuleNewGlobalHook         = "NEW_GLOBAL_HOOK"
)

// Baseline statuses returned by Diff.
const (
	BaselineOK          = "ok"          // both summaries compared
	BaselineNone        = "none"        // no predecessor summary: no findings
	BaselineUnavailable = "unavailable" // missing next, or a different Version
	BaselinePartial     = "partial"     // a summary stopped early
)

const (
	// walletBurstMin and walletBurstPrevMax define the burst rule: at least
	// this many new checksum-valid addresses in a release whose predecessor
	// had fewer than walletBurstPrevMax addresses of any kind.
	walletBurstMin     = 10
	walletBurstPrevMax = 3
)

// Context carries what Diff needs besides the two summaries.
type Context struct {
	PrevVersion, NextVersion string
	// AllowedHosts is the policy's allowed egress host list: an exact host,
	// or ".suffix" for a domain and its subdomains. A new sink destination
	// on an allowed host is reported at Tier 3.
	AllowedHosts []string
}

func (c Context) prevName() string {
	if c.PrevVersion != "" {
		return c.PrevVersion
	}
	return "the previous version"
}

// baseline indexes a predecessor summary.
type baseline struct {
	sinkKeys   map[string]bool // full sink keys
	sinkIDs    map[string]bool // identities at any sink class
	orgDomains map[string]bool // registrable domains of plain hosts at net, exec and code sinks
	mailKnown  map[string]bool // emails at mail sinks or under recipient keys
	recipients map[string]bool
	inventory  map[string]bool // named inventory keys
	invHashes  map[uint64]bool // hashes of every stored inventory identity, named or not
	wallets    map[uint64]bool
	walletN    int

	sinkMax, recipientMax, inventoryMax string // last kept key of a truncated list, else ""
	invHashMax                          uint64 // last stored hash when the inventory hashes overflowed
	invTruncated                        bool
}

func newBaseline(s *model.FlowSummary) *baseline {
	b := &baseline{
		sinkKeys: map[string]bool{}, sinkIDs: map[string]bool{}, orgDomains: map[string]bool{},
		mailKnown: map[string]bool{}, recipients: map[string]bool{}, inventory: map[string]bool{},
		invHashes: map[uint64]bool{}, wallets: map[uint64]bool{},
	}
	for _, f := range s.Sinks {
		b.sinkKeys[f.Key] = true
		cls, id := splitKey(f.Key)
		b.sinkIDs[id] = true
		switch cls {
		case classMail:
			b.mailKnown[id] = true
		case classNet, classExec, classCode:
			if host, path := splitIdentity(id); path == "" && !sharedInfra(host) {
				b.orgDomains[regDomain(host)] = true
			}
		}
	}
	for _, f := range s.Recipients {
		b.recipients[f.Key] = true
		_, id := splitKey(f.Key)
		b.mailKnown[id] = true
	}
	for _, f := range s.Inventory {
		b.inventory[f.Key] = true
		b.invHashes[inventoryHash(f.Key)] = true
	}
	hashes := unpackHashes(s.InventoryHashes)
	for _, h := range hashes {
		b.invHashes[h] = true
	}
	if len(hashes) > 0 {
		// The named list overflowed: it holds every key up to its last one,
		// and the hashes hold the rest.
		b.inventoryMax = lastKey(s.Inventory)
	}
	if s.InventoryTruncated && len(hashes) > 0 {
		b.invTruncated, b.invHashMax = true, hashes[len(hashes)-1]
	}
	if w := s.Wallets; w != nil {
		for _, h := range unpackHashes(w.Exact) {
			b.wallets[h] = true
		}
		for _, h := range unpackHashes(w.Other) {
			b.wallets[h] = true
		}
		b.walletN = len(b.wallets)
	}
	if s.Truncated {
		b.sinkMax, b.recipientMax = lastKey(s.Sinks), lastKey(s.Recipients)
	}
	return b
}

// inventoryState says whether a predecessor had an inventory key.
type inventoryState int

const (
	invKnown   inventoryState = iota // the predecessor had it
	invNew                           // the predecessor did not have it
	invDropped                       // the predecessor may have dropped it
)

// inventoryKey looks an inventory key up in the predecessor. A key that
// sorts within the named list is new unless named; past it, the hashes
// decide, unless they overflowed below the key's hash.
func (b *baseline) inventoryKey(key string) inventoryState {
	return b.inventoryHash(inventoryHash(key), key != "" && b.inventoryMax != "" && key < b.inventoryMax)
}

// inventoryHash is inventoryKey for an identity known only by its hash.
// withinNamed is true when its key is known to sort within the named list.
func (b *baseline) inventoryHash(h uint64, withinNamed bool) inventoryState {
	switch {
	case b.invHashes[h]:
		return invKnown
	case !withinNamed && b.invTruncated && h > b.invHashMax:
		return invDropped
	}
	return invNew
}

func lastKey(fs []model.FlowFact) string {
	if len(fs) == 0 {
		return ""
	}
	return fs[len(fs)-1].Key
}

// beyond reports whether key sorts after the last key a truncated
// predecessor kept, so the predecessor may have had it and dropped it.
func beyond(key, max string, truncated bool) bool {
	return truncated && key > max
}

func splitKey(k string) (string, string) {
	cls, id, _ := strings.Cut(k, "|")
	return cls, id
}

// splitIdentity splits a host identity into its host and tenant path.
func splitIdentity(id string) (string, string) {
	host, path, _ := strings.Cut(id, "/")
	return host, path
}

// Diff compares the summary of a release with that of its trusted
// predecessor and returns findings ordered by tier, rule and key, and the
// baseline status. It fails open: without a comparable predecessor it
// returns no findings.
func Diff(prev, next *model.FlowSummary, c Context) ([]model.FlowFinding, string) {
	switch {
	case next == nil:
		return nil, BaselineUnavailable
	case prev == nil:
		return nil, BaselineNone
	case prev.Version != Version || next.Version != Version:
		return nil, BaselineUnavailable
	case prev.Partial:
		// A partial predecessor under-reports, so everything would look new.
		return nil, BaselinePartial
	}
	status := BaselineOK
	if next.Partial {
		status = BaselinePartial
	}
	d := &differ{prev: prev, next: next, c: c, base: newBaseline(prev), reported: map[string]bool{}}
	d.sinks()
	d.recipients()
	d.wallets()
	d.inventory()
	d.hooks()
	if next.Truncated && !prev.Truncated {
		d.add(model.FlowFinding{
			Tier: 1, Rule: RuleFlowSummaryOverflow, Key: "summary|sinks",
			Reason: fmt.Sprintf("more sink destinations or recipients than a summary keeps; %s had fewer, so new ones may be hidden", c.prevName()),
		})
	}
	if next.Partial && !prev.Partial {
		d.add(model.FlowFinding{
			Tier: 1, Rule: RuleFlowSummaryIncomplete, Key: "summary|partial",
			Reason: fmt.Sprintf("destination summary stopped early before scanning the entire release; %s completed in full, so new destinations may be hidden", c.prevName()),
		})
	}
	slices.SortFunc(d.out, func(a, b model.FlowFinding) int {
		if a.Tier != b.Tier {
			return a.Tier - b.Tier
		}
		if a.Rule != b.Rule {
			return strings.Compare(a.Rule, b.Rule)
		}
		return strings.Compare(a.Key, b.Key)
	})
	return d.out, status
}

type differ struct {
	prev, next *model.FlowSummary
	c          Context
	base       *baseline
	out        []model.FlowFinding
	reported   map[string]bool // identities already reported by a sink or recipient rule
}

func (d *differ) add(f model.FlowFinding) { d.out = append(d.out, f) }

// site builds a finding located at a fact of the next summary.
func (d *differ) site(f model.FlowFact, tier int, rule, reason string) model.FlowFinding {
	if f.Files > 1 {
		reason += fmt.Sprintf(" (+%d more files)", f.Files-1)
	}
	return model.FlowFinding{
		Tier: tier, Rule: rule, Key: f.Key, File: d.next.FilePath(f.File), Line: f.Line, Files: f.Files, Snippet: f.Snippet, Reason: reason,
	}
}

func (d *differ) sinks() {
	for _, f := range d.next.Sinks {
		if d.base.sinkKeys[f.Key] || beyond(f.Key, d.base.sinkMax, d.prev.Truncated) {
			continue
		}
		cls, id := splitKey(f.Key)
		d.reported[id] = true
		at := fmt.Sprintf("at %s (%s)", f.Sink, provName(f.Prov))
		if f.Slot != "" {
			at = fmt.Sprintf("(key %s) %s", f.Slot, at)
		}
		switch cls {
		case classValue:
			d.add(d.site(f, 1, RuleNewConstRecipient, fmt.Sprintf("new hardcoded recipient %q %s", id, at)))
		case classMail:
			tier, note := 1, ""
			if d.base.mailKnown[id] {
				tier, note = 3, fmt.Sprintf("; %s already named this address as a recipient", d.c.prevName())
			}
			d.add(d.site(f, tier, RuleNewConstRecipient, fmt.Sprintf("new hardcoded recipient %q %s%s", id, at, note)))
		case classCode:
			tier, note := 1, ""
			if d.allowed(id) {
				tier, note = 3, "; host is in allowed_egress_hosts"
			}
			d.add(d.site(f, tier, RuleNewRemoteCodeSource, fmt.Sprintf("new constant remote code source %q %s%s", id, at, note)))
		case classNet, classExec:
			tier, note := 1, fmt.Sprintf("; not used at any sink in %s", d.c.prevName())
			host, path := splitIdentity(id)
			switch {
			case d.base.sinkIDs[id]:
				tier, note = 3, fmt.Sprintf("; %s used it at another sink", d.c.prevName())
			case d.allowed(id):
				tier, note = 3, "; host is in allowed_egress_hosts"
			case path == "" && !sharedInfra(host) && d.base.orgDomains[regDomain(host)]:
				tier, note = 3, fmt.Sprintf("; %s sent to %s at a sink", d.c.prevName(), regDomain(host))
			}
			d.add(d.site(f, tier, RuleNewConstDestination, fmt.Sprintf("new constant destination %q %s%s", id, at, note)))
		}
	}
}

// allowed reports whether a host identity is covered by the allowed egress
// hosts. A tenant identity on shared infrastructure (a webhook, a bucket)
// needs an entry naming that exact identity, because allowing a shared host
// must not allow every tenant on it.
func (d *differ) allowed(id string) bool {
	host, path := splitIdentity(id)
	for _, a := range d.c.AllowedHosts {
		a = strings.ToLower(strings.TrimSpace(a))
		switch {
		case a == "":
		case path != "":
			if a == id {
				return true
			}
		case a == host:
			return true
		case strings.HasPrefix(a, ".") && (host == a[1:] || strings.HasSuffix(host, a)):
			return true
		}
	}
	return false
}

func (d *differ) recipients() {
	mailNext := map[string]bool{}
	for _, f := range d.next.Sinks {
		if cls, id := splitKey(f.Key); cls == classMail {
			mailNext[id] = true
		}
	}
	for _, f := range d.next.Recipients {
		if d.base.recipients[f.Key] || beyond(f.Key, d.base.recipientMax, d.prev.Truncated) {
			continue
		}
		_, id := splitKey(f.Key)
		if mailNext[id] || d.base.mailKnown[id] {
			continue // a sink rule covers it, or it is a known recipient
		}
		d.reported[id] = true
		slot := ""
		if f.Slot != "" {
			slot = fmt.Sprintf(" (key %s)", f.Slot)
		}
		tier, note := 2, " that reaches no recognized send"
		if d.base.inventory["email|"+id] {
			tier, note = 3, fmt.Sprintf("; %s already contained the address", d.c.prevName())
		}
		d.add(d.site(f, tier, RuleNewRecipientLiteral, fmt.Sprintf("new recipient literal %q%s%s", id, slot, note)))
	}
}

func (d *differ) wallets() {
	w := d.next.Wallets
	if w == nil || (d.prev.Wallets != nil && d.prev.Wallets.Truncated) {
		return
	}
	// Addresses already reported at a value sink are not counted again.
	known := maps.Clone(d.base.wallets)
	for id := range d.reported {
		if l, ok := classifyAddress(id); ok {
			known[walletHash(l.class.String(), l.value)] = true
		}
	}
	newExact, newAll := 0, 0
	for _, h := range unpackHashes(w.Exact) {
		if !known[h] {
			newExact++
			newAll++
		}
	}
	for _, h := range unpackHashes(w.Other) {
		if !known[h] {
			newAll++
		}
	}
	if newAll == 0 {
		return
	}
	// The first sampled address that is new locates the finding.
	var at model.FlowFact
	for _, s := range w.Sample {
		cls, v := splitKey(s.Key)
		if !known[walletHash(cls, v)] {
			at = s
			break
		}
	}
	f := model.FlowFinding{File: d.next.FilePath(at.File), Line: at.Line, Files: at.Files}
	if newExact >= walletBurstMin && d.base.walletN < walletBurstPrevMax {
		f.Tier, f.Rule, f.Key = 1, RuleNewWalletAddresses, fmt.Sprintf("wallets|%d new", newExact)
		f.Reason = fmt.Sprintf("%d new checksum-valid wallet addresses; %s had %d", newExact, d.c.prevName(), d.base.walletN)
	} else {
		f.Tier, f.Rule, f.Key = 3, RuleNewInventoryLiteral, fmt.Sprintf("wallets|%d new", newAll)
		f.Reason = fmt.Sprintf("%d new wallet address literals", newAll)
	}
	d.add(f)
}

// inventory reports host and email literals the predecessor did not have.
// A summary built in this process knows every kept identity by name, with
// its first site; a reloaded one names only its sample, without sites, so
// new hashed identities are counted in one finding.
func (d *differ) inventory() {
	sites := d.next.InventorySites
	fresh := sites != nil
	if !fresh {
		for _, f := range d.next.Inventory {
			sites = append(sites, model.FlowSite{Key: f.Key})
		}
	}
	for _, x := range sites {
		if d.base.inventoryKey(x.Key) != invNew {
			continue
		}
		kind, id := splitKey(x.Key)
		if d.reported[id] || d.base.sinkIDs[id] {
			continue
		}
		reason := fmt.Sprintf("new %s literal %q outside any recognized sink", kind, id)
		if x.Files > 1 {
			reason += fmt.Sprintf(" (+%d more files)", x.Files-1)
		}
		d.add(model.FlowFinding{
			Tier: 3, Rule: RuleNewInventoryLiteral, Key: x.Key, File: x.File, Line: x.Line, Files: x.Files, Reason: reason,
		})
	}
	if fresh {
		return
	}
	// Identities already reported or used at a sink are not counted.
	skip := map[uint64]bool{}
	for _, m := range []map[string]bool{d.reported, d.base.sinkIDs} {
		for id := range m {
			skip[inventoryHash("host|"+id)] = true
			skip[inventoryHash("email|"+id)] = true
		}
	}
	n := 0
	for _, h := range unpackHashes(d.next.InventoryHashes) {
		if !skip[h] && d.base.inventoryHash(h, false) == invNew {
			n++
		}
	}
	if n > 0 {
		d.add(model.FlowFinding{
			Tier: 3, Rule: RuleNewInventoryLiteral, Key: fmt.Sprintf("inventory|%d new", n),
			Reason: fmt.Sprintf("%d new host or email literals outside any recognized sink, stored by hash only", n),
		})
	}
}

// hookTier is the tier of every NEW_GLOBAL_HOOK finding. The rule is capped
// at Tier 3, which never changes a decision, until it has been calibrated
// on real releases: the phase 2 spike found both false positives (self
// aliases, guarded polyfills) and misses (Reflect.set, root aliases) in
// it. Raise it only with calibration data behind the new tier.
const hookTier = 3

// hooks reports global APIs the release replaces and its predecessor did
// not, guarded or not. Guarded polyfills are never reported themselves.
func (d *differ) hooks() {
	prev := map[string]bool{}
	for _, f := range d.prev.Hooks {
		prev[strings.TrimSuffix(f.Key, "?")] = true
	}
	ceiling := lastKey(d.prev.Hooks)
	for _, f := range d.next.Hooks {
		if strings.HasSuffix(f.Key, "?") || prev[f.Key] || beyond(f.Key, ceiling, d.prev.HooksTruncated) {
			continue
		}
		_, target := splitKey(f.Key)
		d.add(d.site(f, hookTier, RuleNewGlobalHook, fmt.Sprintf("new hook on %s via %s", target, f.Slot)))
	}
}
