package model

import "fmt"

// FlowFact is one constant destination, recipient or inventory literal in a
// flow summary. Keys carry the class and the identity the literal is compared
// by, such as "net|collector.example" or "rcpt|ops@vendor.example". JSON
// names are short because a summary is stored with every fingerprint.
type FlowFact struct {
	Key string `json:"k"`
	// Sink names the call the literal reached, such as "net:fetch".
	Sink string `json:"sk,omitempty"`
	// Prov is the provenance bitmask of the literal at that call, as defined
	// by package flowdiff (constant, template, fallback, decoded).
	Prov uint16 `json:"p,omitempty"`
	// Slot is the option key the literal sat under, such as "Bcc".
	Slot string `json:"o,omitempty"`
	// File and Line locate the first site in sorted file order. File is a
	// 1-based index into the summary's Files table, so a path shared by many
	// facts is stored once; 0 means no site was kept. Files counts the
	// distinct files the key appears in.
	File    int    `json:"f,omitempty"`
	Line    int    `json:"l,omitempty"`
	Files   int    `json:"n,omitempty"`
	Snippet string `json:"s,omitempty"`
}

// WalletInventory records which wallet addresses a version contains without
// storing them: each address is kept as an 8-byte FNV-64a hash in sorted,
// packed form, so a diff can count new addresses cheaply.
type WalletInventory struct {
	// Exact holds checksum-validated addresses outside test and fixture
	// paths, the only ones a burst rule may count.
	Exact []byte `json:"x,omitempty"`
	// Other holds the rest: addresses without a checksum and addresses in
	// test or fixture paths.
	Other []byte `json:"o,omitempty"`
	// Sample keeps a few sites for evidence.
	Sample    []FlowFact `json:"s,omitempty"`
	Truncated bool       `json:"t,omitempty"`
}

// FlowSite is an inventory identity with the path and line of its first site
// in sorted file order, and the number of distinct files it appears in. It
// is held in memory only.
type FlowSite struct {
	Key   string
	File  string
	Line  int
	Files int
}

// FlowSummary is the per-version input to flow diffing. Every list is sorted
// by key and capped; a capped list sets its truncation flag so a diff can
// tell a removed literal from one that did not fit.
type FlowSummary struct {
	// Version is the extraction format version; summaries of different
	// versions are not compared.
	Version int `json:"v"`
	// Files is the sorted table of paths that facts refer to by index.
	Files []string `json:"fs,omitempty"`
	// Sinks are constant destinations, recipients and code sources found at
	// known calls.
	Sinks []FlowFact `json:"sd,omitempty"`
	// Recipients are email literals under recipient keys, wherever they sit.
	Recipients []FlowFact `json:"rc,omitempty"`
	// Inventory lists hosts and emails anywhere in the package by name: the
	// lowest keys, up to a cap. Its facts carry only their key, with no
	// site, to keep summaries small.
	Inventory []FlowFact `json:"in,omitempty"`
	// InventoryHashes holds the inventory identities past the named list,
	// each as an 8-byte FNV-64a hash of its key in sorted, packed form, so
	// a diff knows the whole inventory of a large package without storing
	// every literal. InventoryTruncated is set when the hashes overflowed
	// too: an identity whose hash sorts after the last one stored may have
	// been dropped.
	InventoryHashes []byte           `json:"ih,omitempty"`
	Wallets         *WalletInventory `json:"w,omitempty"`
	// SinkProv maps a sink name to the union of provenance bits seen at its
	// destination slot, including dynamic kinds that produce no fact.
	SinkProv           map[string]uint16 `json:"sp,omitempty"`
	Truncated          bool              `json:"t,omitempty"`
	InventoryTruncated bool              `json:"it,omitempty"`
	// InventorySites lists every inventory identity the summary kept, named
	// or hashed, sorted by key, with its first site. Only a summary built in
	// this process has it; it is not stored, so a diff against a reloaded
	// summary locates no inventory finding and counts new hashed identities
	// without naming them.
	InventorySites []FlowSite `json:"-"`
	// Hooks are global APIs the version replaces, keyed "hook|global.fetch"
	// ("?" suffix: a guarded polyfill), with the first site and the way it
	// was written (assign, Object.defineProperty, ...) in Slot.
	Hooks          []FlowFact `json:"hk,omitempty"`
	HooksTruncated bool       `json:"ht,omitempty"`
	// Partial is set when extraction stopped early, for example at its time
	// budget; the summary then under-reports.
	Partial bool `json:"pa,omitempty"`
}

// FilePath returns the path a fact's File index refers to, or "" when the
// fact kept no site or the index is out of range.
func (s *FlowSummary) FilePath(ref int) string {
	if s == nil || ref < 1 || ref > len(s.Files) {
		return ""
	}
	return s.Files[ref-1]
}

// FlowFinding is one difference between two flow summaries. Tier 1 findings
// are meant to block, tier 2 to warn and tier 3 to inform.
type FlowFinding struct {
	Tier    int    `json:"tier"`
	Rule    string `json:"rule"`
	Key     string `json:"key"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Files   int    `json:"files,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	Reason  string `json:"reason"`
}

// maxFlowAuditLines caps the flow lines one audit event carries.
const maxFlowAuditLines = 32

// FlowAuditStrings renders the delta's flow findings as one short line each,
// "T1 NEW_CONST_DESTINATION net|host file:line", for the audit log. Past
// maxFlowAuditLines the rest are counted in a final line. It returns nil
// when there are no findings, so audit events without them are unchanged.
func (d DeltaReport) FlowAuditStrings() []string {
	if len(d.FlowFindings) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(d.FlowFindings), maxFlowAuditLines+1))
	for i, f := range d.FlowFindings {
		if i == maxFlowAuditLines {
			out = append(out, fmt.Sprintf("+%d more", len(d.FlowFindings)-i))
			break
		}
		line := fmt.Sprintf("T%d %s %s", f.Tier, f.Rule, f.Key)
		if f.File != "" {
			line += fmt.Sprintf(" %s:%d", f.File, f.Line)
		}
		out = append(out, line)
	}
	return out
}
