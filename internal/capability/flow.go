package capability

import (
	"github.com/akhilkinnera01/capgate/internal/flowdiff"
	"github.com/akhilkinnera01/capgate/internal/lexer"
	"github.com/akhilkinnera01/capgate/internal/model"
)

// flowFrontend gives flowdiff the analyzer's own file filter, static decoder
// and constant-propagated token stream, so a flow summary sees the same code
// the capability rules see.
var flowFrontend = flowdiff.Frontend{
	Analyzable: isAnalyzableScript,
	Decode:     decodeStaticEncodedLiteral,
	Tokens: func(name string, src []byte) []lexer.Token {
		return propagateConstStrings(lexer.ExtractTokens(name, src))
	},
}

// summarizeFlow builds the flow summary stored with a fingerprint. The
// summary has its own format version, so adding it does not change
// AnalyzerVersion. If the walk exceeds its time valve the summary is marked
// Partial and a diff against it fails open.
func summarizeFlow(files map[string][]byte) *model.FlowSummary {
	return flowdiff.Summarize(files, flowFrontend, flowdiff.DefaultLimits())
}
