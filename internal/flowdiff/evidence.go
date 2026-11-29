package flowdiff

import (
	"fmt"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// Reasons renders the findings at or below maxTier as one line each, for
// policy reasons and audit lines.
func Reasons(f []model.FlowFinding, maxTier int) []string {
	var out []string
	for _, x := range f {
		if x.Tier > maxTier {
			continue
		}
		out = append(out, fmt.Sprintf("%s (tier %d): %s", x.Rule, x.Tier, x.Reason))
	}
	return out
}

// Evidence converts findings to the evidence lines policy already renders,
// so a quarantine names the file, line and snippet that triggered it.
func Evidence(f []model.FlowFinding) []model.Evidence {
	out := make([]model.Evidence, 0, len(f))
	for _, x := range f {
		c := capabilityOf(x.Key)
		out = append(out, model.Evidence{
			Capability: c,
			CapName:    c.String(),
			File:       x.File,
			Line:       x.Line,
			Snippet:    x.Snippet,
			Reason:     x.Rule + ": " + x.Reason,
		})
	}
	return out
}

// capabilityOf maps a finding key to the capability whose use it concerns.
func capabilityOf(key string) model.Capability {
	switch cls, _ := splitKey(key); cls {
	case classExec, classCode:
		return model.CapCodeExec
	case "wallets", "summary":
		return 0
	}
	return model.CapNetEgress
}
