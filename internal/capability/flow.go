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
	Tokens:     analysisTokens,
}

// analysisTokens is the token stream the capability rules and the flow
// summary read: the lexer's tokens with constant strings propagated.
func analysisTokens(name string, src []byte) []lexer.Token {
	return propagateConstStrings(lexer.ExtractTokens(name, src))
}

// newFlowSummarizer starts the flow summary stored with a fingerprint. The
// fingerprint loop feeds it each analyzable file with the tokens it already
// has, so files are lexed once. The summary has its own format version, so
// adding it does not change AnalyzerVersion. If the walk exceeds its time
// valve the summary is marked Partial and a diff against it fails open.
func newFlowSummarizer() *flowdiff.Summarizer {
	return flowdiff.NewSummarizer(flowFrontend, flowdiff.DefaultLimits())
}

// summarizeFlow builds the same summary from the files alone, lexing them
// itself.
func summarizeFlow(files map[string][]byte) *model.FlowSummary {
	return flowdiff.Summarize(files, flowFrontend, flowdiff.DefaultLimits())
}
