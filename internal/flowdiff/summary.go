package flowdiff

import (
	"encoding/binary"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

const maxPooledBracketCap = 1 << 18 // 256K tokens (~1 MiB int32)

type bracketScratch struct {
	pairs []int32
	stack []int32
}

var bracketScratchPool = sync.Pool{
	New: func() any { return &bracketScratch{} },
}

// Caps on what one summary may hold. They bound both the stored size and the
// memory an adversarial package can make Summarize use.
const (
	maxSinkFacts      = 256
	maxRecipientFacts = 64
	maxInventoryFacts = 256
	maxWalletHashes   = 4096
	maxWalletSample   = 8
)

// maxInventoryHashes bounds the inventory identities tracked in all, named
// or hashed. The largest real package measured (viem) has about 1,600.
const maxInventoryHashes = 4096

// Frontend hands Summarize the analyzer's own file filter, token stream and
// static decoder, so that flowdiff sees exactly what the capability analyzer
// sees without importing it. Nil fields fall back to a script extension
// check, lexer.ExtractTokens and no decoding.
type Frontend struct {
	Analyzable func(name string, src []byte) bool
	Tokens     func(name string, src []byte) []lexer.Token
	// Decode decodes a static encoded literal; encoding is "atob" or the
	// encoding argument of Buffer.from ("base64", "hex" and so on).
	Decode func(raw, encoding string) (string, bool)
}

func (fe Frontend) withDefaults() Frontend {
	if fe.Analyzable == nil {
		fe.Analyzable = scriptExt
	}
	if fe.Tokens == nil {
		fe.Tokens = lexer.ExtractTokens
	}
	return fe
}

func scriptExt(name string, _ []byte) bool {
	n := strings.ToLower(name)
	if strings.HasSuffix(n, ".d.ts") || strings.HasSuffix(n, ".d.mts") || strings.HasSuffix(n, ".d.cts") {
		return false
	}
	switch path.Ext(n) {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx":
		return true
	}
	return false
}

// Limits bounds the work a summary may do. Past the budget, the walk stops and
// the summary is marked Partial.
//
// BaseSteps and StepsPerToken set a deterministic step budget of
// BaseSteps + StepsPerToken * tokens across all files added so far, so Partial
// depends only on the package input and never on wall-clock load.
// Floor and WalkToLex retain an optional wall-clock time valve (max(Floor,
// WalkToLex * lexTime)) when explicitly configured; DefaultLimits sets only the
// deterministic step budget and reads no clock. A zero Limits disables both
// valves.
type Limits struct {
	BaseSteps     int64
	StepsPerToken int64
	Floor         time.Duration
	WalkToLex     float64
}

// DefaultLimits returns the deterministic step valve the fingerprint pipeline
// uses: 65,536 base steps plus 32 steps per token. Because no wall-clock fields
// are set, summary completeness is independent of CPU load and never calls the
// system clock.
func DefaultLimits() Limits { return Limits{BaseSteps: 1 << 16, StepsPerToken: 32} }

// valveEvery is how many loop iterations pass between clock reads when a
// wall-clock valve is explicitly configured.
const valveEvery = 4096

// Summarize builds the flow summary of a package from its files, keyed by
// path. Files are visited in sorted order and each key keeps its first site,
// so the result depends only on the input (unless a wall-clock valve trips).
func Summarize(files map[string][]byte, fe Frontend, lim Limits) *model.FlowSummary {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)

	s := NewSummarizer(fe, lim)
	for _, name := range names {
		if s.b.partial {
			break
		}
		src := files[name]
		if !s.b.fe.Analyzable(name, src) {
			continue
		}
		var lexTime time.Duration
		var t0 time.Time
		if s.b.hasClock {
			t0 = time.Now()
		}
		toks := s.b.fe.Tokens(name, src)
		if s.b.hasClock {
			lexTime = time.Since(t0)
		}
		s.Add(name, src, toks, lexTime)
	}
	return s.Finish()
}

// Summarizer builds a flow summary from files fed one at a time, for a
// caller that lexes every file anyway: the capability analyzer hands over
// its own token stream, so each file is lexed once. Fed the same files and
// tokens in the same order, it gives what Summarize gives.
type Summarizer struct {
	b *builder
}

// NewSummarizer returns a Summarizer with the given frontend and valve.
func NewSummarizer(fe Frontend, lim Limits) *Summarizer {
	return &Summarizer{b: newBuilder(fe.withDefaults(), lim)}
}

// Add scans one file. Files must come in sorted path order and only if the
// frontend's Analyzable accepts them; toks are the frontend's tokens for
// src, and lexTime is what producing them took (used only when a wall-clock
// valve is explicitly configured in Limits).
func (s *Summarizer) Add(name string, src []byte, toks []lexer.Token, lexTime time.Duration) {
	s.AddWithPairs(name, src, toks, nil, lexTime)
}

// AddWithPairs is Add when the caller has already computed the matching
// bracket index table (`pairs[open] == close`, `-1` otherwise) for toks.
// Passing nil falls back to pooled computeBracketPairs internally.
func (s *Summarizer) AddWithPairs(name string, src []byte, toks []lexer.Token, pairs []int32, lexTime time.Duration) {
	b := s.b
	if b.partial {
		return
	}
	if b.hasSteps {
		b.stepBudget += b.lim.StepsPerToken * int64(len(toks))
	}
	if b.hasClock {
		b.lexTime += lexTime
		if b.overClock() {
			b.partial = true
			return
		}
		b.scanStart, b.scanning = time.Now(), true
	}
	if len(pairs) != len(toks) {
		if b.scratch == nil {
			b.scratch = bracketScratchPool.Get().(*bracketScratch)
		}
		b.scratch.pairs, b.scratch.stack = computeBracketPairs(toks, b.scratch.pairs, b.scratch.stack)
		pairs = b.scratch.pairs
	}
	b.curFile = file{name: name, src: src, toks: toks, pairs: pairs, fixture: fixturePath(name)}
	b.scanFile(&b.curFile)
	b.curFile = file{}
	if b.hasClock {
		b.walk += time.Since(b.scanStart)
		b.scanning = false
	}
}

// Finish returns the summary of the files added so far.
func (s *Summarizer) Finish() *model.FlowSummary {
	out := s.b.finish()
	if sc := s.b.scratch; sc != nil {
		s.b.scratch = nil
		if cap(sc.pairs) > maxPooledBracketCap {
			sc.pairs = nil
		}
		if cap(sc.stack) > maxPooledBracketCap {
			sc.stack = nil
		}
		bracketScratchPool.Put(sc)
	}
	return out
}

type invSeenKey struct {
	val     string
	hostKey bool
}

// file is one script being summarized.
type file struct {
	name          string
	src           []byte
	toks          []lexer.Token
	pairs         []int32
	fixture       bool // under a test, example or fixture path
	invSeenInline [8]invSeenKey
	invSeenLen    int
	invSeen       map[invSeenKey]struct{}
}

type builder struct {
	fe         Frontend
	lim        Limits
	hasSteps   bool
	hasClock   bool
	steps      int64
	stepBudget int64
	lexTime    time.Duration
	walk       time.Duration // spent scanning files already added
	scanStart  time.Time     // start of the scan in progress
	scanning   bool
	partial    bool
	scratch    *bracketScratch
	curFile    file

	sinks      factSet
	recipients factSet
	sinkProv   map[string]uint16
	inventory  inventorySet
	wallets    walletSet
	hooks      factSet
}

func newBuilder(fe Frontend, lim Limits) *builder {
	return &builder{
		fe:         fe,
		lim:        lim,
		hasSteps:   lim.BaseSteps > 0 || lim.StepsPerToken > 0,
		hasClock:   lim.Floor > 0 || lim.WalkToLex > 0,
		stepBudget: lim.BaseSteps,
		sinks:      newFactSet(maxSinkFacts),
		recipients: newFactSet(maxRecipientFacts),
		inventory:  newInventorySet(),
		hooks:      newFactSet(maxHookFacts),
	}
}

// overClock reports whether the walk has used up an explicitly configured
// wall-clock time budget.
func (b *builder) overClock() bool {
	if !b.hasClock {
		return false
	}
	budget := time.Duration(b.lim.WalkToLex * float64(b.lexTime))
	if budget < b.lim.Floor {
		budget = b.lim.Floor
	}
	walk := b.walk
	if b.scanning {
		walk += time.Since(b.scanStart)
	}
	return walk > budget
}

// tick is called once per loop iteration and checks the deterministic step
// budget (and any optional wall-clock valve every valveEvery steps). It
// returns false once the walk must stop.
func (b *builder) tick() bool {
	if b.partial {
		return false
	}
	b.steps++
	if b.hasSteps && b.steps > b.stepBudget {
		b.partial = true
		return false
	}
	if b.hasClock && b.steps&(valveEvery-1) == 0 && b.overClock() {
		b.partial = true
		return false
	}
	return true
}

// spend charges n inner-scan token steps against the deterministic budget.
// It returns false once the walk must stop.
func (b *builder) spend(n int) bool {
	if b.partial {
		return false
	}
	if n <= 0 {
		return true
	}
	b.steps += int64(n)
	if b.hasSteps && b.steps > b.stepBudget {
		b.partial = true
		return false
	}
	if b.hasClock && b.overClock() {
		b.partial = true
		return false
	}
	return true
}

func (b *builder) scanFile(f *file) {
	x, hasHookCandidate, hasShadowOrFetch := initExtractorAndScan(b, f)
	b.scanSinksAndInventory(f, &x)
	if hasHookCandidate {
		b.scanHooksDetected(f, hasShadowOrFetch)
	}
}

func (b *builder) finish() *model.FlowSummary {
	s := &model.FlowSummary{Version: Version, Partial: b.partial}
	sinks, st := b.sinks.facts()
	recipients, rt := b.recipients.facts()
	inventory, invHashes, invSites, it := b.inventory.finish()
	hooks, ht := b.hooks.facts()
	files := newFileTable(sinks, recipients, inventory, b.wallets.sample, hooks)
	s.Files = files.paths
	s.Sinks = files.resolve(sinks)
	s.Recipients = files.resolve(recipients)
	s.Inventory = files.resolve(inventory)
	s.InventoryHashes = invHashes
	s.InventorySites = invSites
	s.Truncated = st || rt
	s.InventoryTruncated = it
	s.Hooks = files.resolve(hooks)
	s.HooksTruncated = ht
	if len(b.sinkProv) > 0 {
		s.SinkProv = b.sinkProv
	}
	s.Wallets = b.wallets.inventory(files)
	return s
}

// sited is a fact with the path of its first site, before the summary's file
// table exists.
type sited struct {
	fact model.FlowFact
	file string
}

// fileTable assigns every path that a fact refers to a 1-based index, in
// sorted path order, so the table depends only on the facts.
type fileTable struct {
	paths []string
	index map[string]int
}

func newFileTable(sets ...[]sited) fileTable {
	var t fileTable
	for _, set := range sets {
		for _, x := range set {
			if x.file != "" {
				if t.index == nil {
					t.index = make(map[string]int, 8)
				}
				if t.index[x.file] == 0 {
					t.index[x.file] = -1
					t.paths = append(t.paths, x.file)
				}
			}
		}
	}
	if len(t.paths) == 0 {
		return t
	}
	slices.Sort(t.paths)
	for i, p := range t.paths {
		t.index[p] = i + 1
	}
	return t
}

// resolve returns the facts with their File index set.
func (t fileTable) resolve(set []sited) []model.FlowFact {
	if len(set) == 0 {
		return nil
	}
	out := make([]model.FlowFact, len(set))
	for i, x := range set {
		out[i] = x.fact
		out[i].File = t.index[x.file]
	}
	return out
}

// isStringish reports tokens whose value is literal text: strings and the
// literal parts of template literals.
func isStringish(t lexer.Token) bool {
	switch t.Kind {
	case lexer.TokenString, lexer.TokenTemplate, lexer.TokenTemplateHead, lexer.TokenTemplateMiddle, lexer.TokenTemplateTail:
		return true
	}
	return false
}

// isHostKey reports whether s is an object key whose string value is a host
// even without a scheme.
func isHostKey(s string) bool {
	switch len(s) {
	case 4:
		return strings.EqualFold(s, "host")
	case 6:
		return strings.EqualFold(s, "server")
	case 8:
		return strings.EqualFold(s, "hostname")
	}
	return false
}

// atHostKey reports whether the string at toks[i] is the value of a host key.
func atHostKey(toks []lexer.Token, i int) bool {
	return i >= 2 && isPunct(toks[i-1], ":") && isHostKey(toks[i-2].Value)
}

// standardsDomains name specifications rather than services: XML namespaces,
// JSON Schema ids and RFC links appear in many libraries and change with
// vendored code, not with behavior. They are left out of the inventory only;
// a sink slot still records them.
var standardsDomains = map[string]bool{
	"w3.org": true, "json-schema.org": true, "xmlsoap.org": true, "openxmlformats.org": true,
	"purl.org": true, "xmlns.com": true, "ietf.org": true, "rfc-editor.org": true, "iana.org": true,
	"schemas.microsoft.com": true, "ns.adobe.com": true,
}

func standardsHost(host string) bool {
	return standardsDomains[regDomain(host)] || standardsDomains[host]
}

// scanInventoryToken records host, email and wallet literals at toks[i].
func (b *builder) scanInventoryToken(f *file, toks []lexer.Token, i int, t lexer.Token) {
	var litBuf [4]literal
	var lits []literal
	switch {
	case isStringish(t):
		hk := atHostKey(toks, i)
		key := invSeenKey{val: t.Value, hostKey: hk}
		if f.invSeen != nil {
			if _, seen := f.invSeen[key]; seen {
				return
			}
		} else {
			for k := 0; k < f.invSeenLen; k++ {
				if f.invSeenInline[k] == key {
					return
				}
			}
		}
		lits = classifyInto(t.Value, hk, litBuf[:0])
		if len(lits) > 0 {
			if f.invSeen == nil && f.invSeenLen < len(f.invSeenInline) {
				f.invSeenInline[f.invSeenLen] = key
				f.invSeenLen++
			} else if len(f.invSeen) < 512 {
				if f.invSeen == nil {
					f.invSeen = make(map[invSeenKey]struct{}, 16)
					for k := 0; k < f.invSeenLen; k++ {
						f.invSeen[f.invSeenInline[k]] = struct{}{}
					}
				}
				f.invSeen[key] = struct{}{}
			}
		}
	case t.Kind == lexer.TokenIdent && (t.Value == "atob" || t.Value == "Buffer"):
		if d, _, ok := staticDecode(toks, i, b.fe.Decode); ok {
			lits = classifyInto(d, false, litBuf[:0])
		}
	default:
		return
	}
	for _, l := range lits {
		b.addInventory(f, t.Line, l)
	}
}

func (b *builder) addInventory(f *file, line int, l literal) {
	var key string
	switch l.class {
	case classURL, classHost, classIP:
		if standardsHost(l.value) {
			return
		}
		key = "host|" + identity(l)
	case classEmail:
		key = "email|" + l.value
	default:
		b.wallets.add(f, line, l)
		return
	}
	b.inventory.add(key, f.name, line)
}

// inventorySet tracks inventory identities: the lowest maxInventoryFacts
// keys by name, and every identity, up to maxInventoryHashes of them, by
// hash, each with its first site. Pruning keeps the lowest hashes, so what
// is dropped does not depend on file order and a diff can tell a dropped
// identity from a new one.
type inventorySet struct {
	named     factSet
	byHash    map[uint64]*inventoryAcc
	ceiling   uint64 // when truncated, hashes at or above it were dropped
	truncated bool
}

type inventoryAcc struct {
	site     model.FlowSite
	lastFile string
}

func newInventorySet() inventorySet {
	return inventorySet{named: newFactSet(maxInventoryFacts)}
}

const (
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// inventoryHash is the hash an inventory identity is stored as (FNV-1a 64-bit).
func inventoryHash(key string) uint64 {
	var h uint64 = fnvOffset64
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= fnvPrime64
	}
	return h
}

// add records a site for key. The first site wins; later files only raise
// the file count.
func (s *inventorySet) add(key, file string, line int) {
	s.named.add(key, file, func() model.FlowFact { return model.FlowFact{Key: strings.Clone(key), Line: line} })
	h := inventoryHash(key)
	if s.truncated && h >= s.ceiling {
		return
	}
	if a := s.byHash[h]; a != nil {
		if a.lastFile != file {
			a.lastFile = file
			a.site.Files++
		}
		return
	}
	if s.byHash == nil {
		s.byHash = make(map[uint64]*inventoryAcc, 8)
	}
	s.byHash[h] = &inventoryAcc{site: model.FlowSite{Key: strings.Clone(key), File: file, Line: line, Files: 1}, lastFile: file}
	if len(s.byHash) > 2*maxInventoryHashes {
		s.prune()
	}
}

func (s *inventorySet) prune() {
	hs := slices.Sorted(maps.Keys(s.byHash))
	for _, h := range hs[maxInventoryHashes:] {
		delete(s.byHash, h)
	}
	s.ceiling = hs[maxInventoryHashes]
	s.truncated = true
}

// finish returns the named facts, the packed hashes of the kept identities
// that are not named, every kept identity with its site sorted by key, and
// whether identities were dropped. Inventory facts back Tier 3 findings at
// most and are the bulk of a summary, so the stored ones keep their
// identity only: no site and no file count. Sites stay in memory, for a
// diff against this summary.
func (s *inventorySet) finish() ([]sited, []byte, []model.FlowSite, bool) {
	if len(s.byHash) > maxInventoryHashes {
		s.prune()
	}
	named, _ := s.named.facts()
	if len(named) == 0 && len(s.byHash) == 0 {
		return nil, nil, nil, s.truncated
	}
	var isNamed map[string]bool
	if len(named) > 0 {
		isNamed = make(map[string]bool, len(named))
	}
	sites := make([]model.FlowSite, 0, len(s.byHash))
	for i, x := range named {
		isNamed[x.fact.Key] = true
		if s.byHash[inventoryHash(x.fact.Key)] == nil {
			// Named, but its hash was pruned: its site comes from the list.
			sites = append(sites, model.FlowSite{Key: x.fact.Key, File: x.file, Line: x.fact.Line, Files: x.fact.Files})
		}
		named[i] = sited{fact: model.FlowFact{Key: x.fact.Key}}
	}
	var rest map[uint64]bool
	for h, a := range s.byHash {
		if !isNamed[a.site.Key] {
			if rest == nil {
				rest = make(map[uint64]bool)
			}
			rest[h] = true
		}
		sites = append(sites, a.site)
	}
	slices.SortFunc(sites, func(a, b model.FlowSite) int { return strings.Compare(a.Key, b.Key) })
	return named, packHashes(rest), sites, s.truncated
}

// staticDecode recognizes atob("...") and Buffer.from("...", "enc") starting
// at the callee identifier toks[i], and decodes the literal through the
// frontend's decoder. It returns the decoded text and the index of the
// token just past the call.
func staticDecode(toks []lexer.Token, i int, decode func(raw, enc string) (string, bool)) (string, int, bool) {
	if decode == nil || i+3 >= len(toks) {
		return "", 0, false
	}
	// A property named atob or Buffer (x.atob) is not the global.
	if i > 0 && isMemberDot(toks[i-1]) {
		return "", 0, false
	}
	switch toks[i].Value {
	case "atob":
		if isPunct(toks[i+1], "(") && toks[i+2].IsStringLiteral() && isPunct(toks[i+3], ")") {
			d, ok := decode(toks[i+2].Value, "atob")
			return d, i + 4, ok
		}
	case "Buffer":
		if i+7 < len(toks) && isPunct(toks[i+1], ".") && toks[i+2].Value == "from" && isPunct(toks[i+3], "(") &&
			toks[i+4].IsStringLiteral() && isPunct(toks[i+5], ",") && toks[i+6].IsStringLiteral() && isPunct(toks[i+7], ")") {
			d, ok := decode(toks[i+4].Value, strings.ToLower(toks[i+6].Value))
			return d, i + 8, ok
		}
	}
	return "", 0, false
}

// fixtureDirs are path segments whose files are tests, examples or data, not
// shipped behavior. Wallet addresses there never count toward a burst: crypto
// SDKs ship tables of real addresses as fixtures.
var fixtureDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "spec": true, "specs": true, "fixture": true,
	"fixtures": true, "__fixtures__": true, "example": true, "examples": true, "demo": true,
	"demos": true, "mock": true, "mocks": true, "__mocks__": true, "testdata": true,
}

func fixturePath(name string) bool {
	start := 0
	for {
		slash := strings.IndexByte(name[start:], '/')
		if slash < 0 {
			break
		}
		seg := name[start : start+slash]
		if len(seg) >= 4 && len(seg) <= 12 && fixtureDirs[strings.ToLower(seg)] {
			return true
		}
		start += slash + 1
	}
	base := name[start:]
	if len(base) < 7 {
		return false
	}
	lowerBase := strings.ToLower(base)
	return strings.Contains(lowerBase, ".test.") || strings.Contains(lowerBase, ".spec.")
}

// factSet collects facts by key and keeps the cap lowest keys. Pruning to the
// lowest keys, rather than the first seen, makes truncation independent of
// file order and lets Diff ignore keys above a truncated predecessor's last
// key, which the predecessor may have dropped.
type factSet struct {
	cap       int
	m         map[string]*factAcc
	ceiling   string // when set, keys at or above it were dropped
	truncated bool
}

type factAcc struct {
	fact     model.FlowFact
	file     string // the first site's path
	lastFile string
}

func newFactSet(cap int) factSet {
	return factSet{cap: cap}
}

// add records a site for key. The first site wins, and mk builds its fact
// only then; later files only raise the file count.
func (s *factSet) add(key, file string, mk func() model.FlowFact) {
	if s.truncated && key >= s.ceiling {
		return
	}
	if a := s.m[key]; a != nil {
		if a.lastFile != file {
			a.lastFile = file
			a.fact.Files++
		}
		return
	}
	fact := mk()
	fact.Key = strings.Clone(fact.Key)
	fact.Slot = strings.Clone(fact.Slot)
	fact.Snippet = strings.Clone(fact.Snippet)
	fact.Files = 1
	if s.m == nil {
		s.m = make(map[string]*factAcc, 8)
	}
	s.m[fact.Key] = &factAcc{fact: fact, file: file, lastFile: file}
	if len(s.m) > 2*s.cap {
		s.prune()
	}
}

func (s *factSet) prune() {
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys[s.cap:] {
		delete(s.m, k)
	}
	s.ceiling = keys[s.cap]
	s.truncated = true
}

// facts returns the kept facts sorted by key and whether any were dropped.
func (s *factSet) facts() ([]sited, bool) {
	if len(s.m) > s.cap {
		s.prune()
	}
	if len(s.m) == 0 {
		return nil, s.truncated
	}
	out := make([]sited, 0, len(s.m))
	for _, a := range s.m {
		out = append(out, sited{fact: a.fact, file: a.file})
	}
	slices.SortFunc(out, func(a, b sited) int { return strings.Compare(a.fact.Key, b.fact.Key) })
	return out, s.truncated
}

// walletSet keeps hashes of wallet addresses, split by whether a burst rule
// may count them, plus the first few sites for evidence.
type walletSet struct {
	exact, other map[uint64]bool
	sample       []sited
	truncated    bool
}

func walletHash(class, value string) uint64 {
	var h uint64 = fnvOffset64
	for i := 0; i < len(class); i++ {
		h ^= uint64(class[i])
		h *= fnvPrime64
	}
	h ^= uint64('|')
	h *= fnvPrime64
	for i := 0; i < len(value); i++ {
		h ^= uint64(value[i])
		h *= fnvPrime64
	}
	return h
}

func (w *walletSet) add(f *file, line int, l literal) {
	if w.exact == nil {
		w.exact, w.other = make(map[uint64]bool), make(map[uint64]bool)
	}
	set := w.other
	if l.exact && !f.fixture {
		set = w.exact
	}
	h := walletHash(l.class.String(), l.value)
	if set[h] {
		return
	}
	if len(set) >= maxWalletHashes {
		w.truncated = true
		return
	}
	set[h] = true
	if len(w.sample) < maxWalletSample {
		w.sample = append(w.sample, sited{fact: model.FlowFact{Key: l.class.String() + "|" + l.value, Line: line, Files: 1}, file: f.name})
	}
}

func (w *walletSet) inventory(files fileTable) *model.WalletInventory {
	if len(w.exact) == 0 && len(w.other) == 0 {
		return nil
	}
	return &model.WalletInventory{
		Exact:     packHashes(w.exact),
		Other:     packHashes(w.other),
		Sample:    files.resolve(w.sample),
		Truncated: w.truncated,
	}
}

// packHashes encodes a hash set as sorted big-endian 8-byte values.
func packHashes(set map[uint64]bool) []byte {
	if len(set) == 0 {
		return nil
	}
	hs := make([]uint64, 0, len(set))
	for h := range set {
		hs = append(hs, h)
	}
	slices.Sort(hs)
	out := make([]byte, 8*len(hs))
	for i, h := range hs {
		binary.BigEndian.PutUint64(out[8*i:], h)
	}
	return out
}

// unpackHashes is the inverse of packHashes. A trailing partial value, which
// only a corrupted summary can have, is ignored.
func unpackHashes(b []byte) []uint64 {
	out := make([]uint64, 0, len(b)/8)
	for i := 0; i+8 <= len(b); i += 8 {
		out = append(out, binary.BigEndian.Uint64(b[i:]))
	}
	return out
}
