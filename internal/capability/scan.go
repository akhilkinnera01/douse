package capability

import (
	"math/bits"
	"slices"

	"github.com/akhilkinnera01/capgate/internal/lexer"
)

// fileScan holds the tokens of the file being analyzed and counts the steps
// of the scans that can run past the token they start from, such as matching
// a brace or splitting a call's arguments, and of the text those scans hash
// or sort. Everything else looks at a window of a few tokens around each
// token, so the steps measure how far analysis grows past linear in the
// file's tokens. A scan starting past the limit finds nothing, and
// analyzeSourceDetailed then refuses the file.
type fileScan struct {
	tokens []lexer.Token
	steps  int64
	limit  int64 // 0 is unlimited
}

// newFileScan returns a scan of tokens, limited to analysisWorkBase steps
// and analysisWorkPerToken steps per token if bounded.
func newFileScan(tokens []lexer.Token, bounded bool) *fileScan {
	s := &fileScan{tokens: tokens}
	if bounded {
		s.limit = analysisWorkBase + analysisWorkPerToken*int64(len(tokens))
	}
	return s
}

// spend counts n steps.
func (s *fileScan) spend(n int) {
	s.steps += int64(n)
}

// spendText counts the steps of hashing n bytes of the tokens' text, one for
// each 64 bytes: a string can be as long as its file, and a scan that comes
// back to it again and again would otherwise count it as one step.
func (s *fileScan) spendText(n int) {
	s.steps += int64(n >> 6)
}

// sortText sorts strs, counting the steps of comparing their text, each
// about log2(len(strs)) times.
func (s *fileScan) sortText(strs []string) {
	n := 0
	for _, v := range strs {
		n += len(v)
	}
	s.steps += int64(n) * int64(bits.Len(uint(len(strs)))) >> 6
	slices.Sort(strs)
}

// over reports whether the scans have taken more steps than the limit.
func (s *fileScan) over() bool {
	return s.limit > 0 && s.steps > s.limit
}

// span is the tokens of an object literal from its "{" to its "}", both
// included.
type span struct {
	open, close int
}
