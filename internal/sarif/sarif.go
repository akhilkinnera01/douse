// Package sarif emits zero-dependency OASIS SARIF 2.1.0 security reports
// compatible with GitHub Code Scanning and CI policy gates.
package sarif

import (
	"fmt"
	"strings"

	"github.com/akhilkinnera01/capgate/internal/model"
)

const (
	SchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	Version   = "2.1.0"
)

// Log is the top-level OASIS SARIF 2.1.0 document.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run captures one capgate analysis invocation.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the capgate static analysis driver.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes the tool metadata and rule catalog.
type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule is a SARIF reportingDescriptor entry.
type Rule struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	ShortDescription Message  `json:"shortDescription"`
	Properties       RuleProp `json:"properties,omitempty"`
}

// RuleProp holds security tags for SARIF consumers.
type RuleProp struct {
	Tags []string `json:"tags,omitempty"`
}

// Result is a single SARIF finding.
type Result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

// Message holds plain-text SARIF message text.
type Message struct {
	Text string `json:"text"`
}

// Location pinpoints a finding to a file and 1-based line number.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies artifact URI and source region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation names the relative path within the package tarball.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region identifies the 1-based starting line and optional code snippet.
type Region struct {
	StartLine int      `json:"startLine,omitempty"`
	Snippet   *Message `json:"snippet,omitempty"`
}

// FromDecision converts a capgate PolicyDecision into an OASIS SARIF 2.1.0 Log.
func FromDecision(toolVersion string, dec model.PolicyDecision) Log {
	level := "note"
	switch dec.Decision {
	case model.DecisionQuarantine:
		level = "error"
	case model.DecisionAllowWarn:
		level = "warning"
	}

	rulesMap := make(map[string]Rule)
	var results []Result

	addRule := func(id, name, desc string) {
		if _, ok := rulesMap[id]; !ok {
			rulesMap[id] = Rule{
				ID:               id,
				Name:             name,
				ShortDescription: Message{Text: desc},
				Properties:       RuleProp{Tags: []string{"security", "supply-chain", "npm"}},
			}
		}
	}

	fpMap := map[string]string{}
	if dec.Delta.NewSHA512 != "" {
		fpMap["sha512"] = dec.Delta.NewSHA512
	}

	// Emit evidence findings (added evidence for diffs, or all evidence when brand-new).
	for _, ev := range dec.Delta.AddedEvidence {
		ruleID, ruleName := ruleForCapability(ev.Capability)
		addRule(ruleID, ruleName, "capgate static capability detection: "+ruleName)
		file := ev.File
		if file == "" {
			file = "package.json"
		}
		line := ev.Line
		if line < 1 {
			line = 1
		}
		var snippet *Message
		if s := strings.TrimSpace(ev.Snippet); s != "" {
			snippet = &Message{Text: s}
		}
		results = append(results, Result{
			RuleID:  ruleID,
			Level:   level,
			Message: Message{Text: fmt.Sprintf("[%s] %s (%s@%s)", ev.CapName, ev.Reason, dec.Delta.Package, dec.Delta.NewVersion)},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: file},
					Region:           &Region{StartLine: line, Snippet: snippet},
				},
			}},
			PartialFingerprints: fpMap,
		})
	}

	if dec.Delta.FileCouplingAdded {
		addRule("CAPGATE010", "CapabilityShadowing", "Intra-file source+sink capability co-location introduced despite zero package-level delta")
		for _, f := range dec.Delta.CoupledFilesAdded {
			results = append(results, Result{
				RuleID:  "CAPGATE010",
				Level:   "error",
				Message: Message{Text: fmt.Sprintf("Intra-file capability shadowing coupling introduced in %s (%s@%s)", f, dec.Delta.Package, dec.Delta.NewVersion)},
				Locations: []Location{{
					PhysicalLocation: PhysicalLocation{
						ArtifactLocation: ArtifactLocation{URI: f},
						Region:           &Region{StartLine: 1},
					},
				}},
				PartialFingerprints: fpMap,
			})
		}
	}

	if len(dec.Delta.NewSuspiciousEgress) > 0 {
		addRule("CAPGATE011", "SuspiciousEgressSink", "Newly introduced raw public IP, webhook, OAST, or C2 egress destination")
		results = append(results, Result{
			RuleID:  "CAPGATE011",
			Level:   "error",
			Message: Message{Text: fmt.Sprintf("Suspicious egress destination(s) introduced: %s (%s@%s)", strings.Join(dec.Delta.NewSuspiciousEgress, ", "), dec.Delta.Package, dec.Delta.NewVersion)},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: "package.json"},
					Region:           &Region{StartLine: 1},
				},
			}},
			PartialFingerprints: fpMap,
		})
	}

	if len(dec.Delta.AddedNonRegistryDeps) > 0 {
		addRule("CAPGATE014", "NonRegistryDependency", "Non-registry URL, git, or local file dependency introduced or modified")
		for k, v := range dec.Delta.AddedNonRegistryDeps {
			results = append(results, Result{
				RuleID:  "CAPGATE014",
				Level:   "error",
				Message: Message{Text: fmt.Sprintf("Non-registry dependency %q set to %q (%s@%s)", k, v, dec.Delta.Package, dec.Delta.NewVersion)},
				Locations: []Location{{
					PhysicalLocation: PhysicalLocation{
						ArtifactLocation: ArtifactLocation{URI: "package.json"},
						Region:           &Region{StartLine: 1},
					},
				}},
				PartialFingerprints: fpMap,
			})
		}
	}

	for _, md := range dec.Delta.MCPDiffs {
		addRule("CAPGATE008", "MCPRugPull", "Suspicious mutation in bundled agent rules or MCP tool schema")
		src := md.Source
		if src == "" {
			src = "SKILL.md"
		}
		results = append(results, Result{
			RuleID:  "CAPGATE008",
			Level:   "error",
			Message: Message{Text: fmt.Sprintf("MCP rug-pull [%s]: %s (%s@%s)", md.Kind, md.Detail, dec.Delta.Package, dec.Delta.NewVersion)},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: src},
					Region:           &Region{StartLine: 1},
				},
			}},
			PartialFingerprints: fpMap,
		})
	}

	if dec.Delta.SlopsquatMatch != "" {
		addRule("CAPGATE012", "Slopsquatting", "Brand-new package name is within edit distance of a popular package")
		results = append(results, Result{
			RuleID:  "CAPGATE012",
			Level:   "error",
			Message: Message{Text: fmt.Sprintf("Potential slopsquatting: %q is edit distance %d from %q", dec.Delta.Package, dec.Delta.SlopsquatDist, dec.Delta.SlopsquatMatch)},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{
					ArtifactLocation: ArtifactLocation{URI: "package.json"},
					Region:           &Region{StartLine: 1},
				},
			}},
			PartialFingerprints: fpMap,
		})
	}

	for _, f := range dec.Delta.FlowFindings {
		if f.Tier > 2 {
			continue // Tier 3 is information only
		}
		addRule("CAPGATE016", "FlowDiff", "Release sends data to a new constant destination, recipient or code source through capabilities it already had")
		results = append(results, flowResult(f, dec, fpMap))
	}

	rules := sortedRules(rulesMap)
	if results == nil {
		results = []Result{}
	}
	return Log{
		Schema:  SchemaURI,
		Version: Version,
		Runs: []Run{{
			Tool: Tool{
				Driver: Driver{
					Name:           "capgate",
					Version:        toolVersion,
					InformationURI: "https://github.com/akhilkinnera01/capgate",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}

// flowResult renders a Tier 1 or Tier 2 flow finding. Its level follows the
// decision but never exceeds the tier's own grade, so a finding the policy
// only recorded (shadow mode, or a fast-lane allow) stays a note.
func flowResult(f model.FlowFinding, dec model.PolicyDecision, fpMap map[string]string) Result {
	level := "note"
	switch {
	case dec.Decision == model.DecisionQuarantine && f.Tier == 1:
		level = "error"
	case dec.Decision == model.DecisionQuarantine || dec.Decision == model.DecisionAllowWarn:
		level = "warning"
	}
	file, line := f.File, f.Line
	if file == "" {
		file = "package.json"
	}
	if line < 1 {
		line = 1
	}
	var snippet *Message
	if s := strings.TrimSpace(f.Snippet); s != "" {
		snippet = &Message{Text: s}
	}
	return Result{
		RuleID:  "CAPGATE016",
		Level:   level,
		Message: Message{Text: fmt.Sprintf("[flowdiff tier %d] %s: %s (%s@%s)", f.Tier, f.Rule, f.Reason, dec.Delta.Package, dec.Delta.NewVersion)},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: file},
				Region:           &Region{StartLine: line, Snippet: snippet},
			},
		}},
		PartialFingerprints: fpMap,
	}
}

// FromFingerprint converts a standalone capgate inspect Fingerprint into SARIF 2.1.0.
func FromFingerprint(toolVersion string, fp model.Fingerprint) Log {
	dec := model.PolicyDecision{
		Decision: model.DecisionAllowWarn,
		Delta: model.DeltaReport{
			Package:             fp.Package,
			NewVersion:          fp.Version,
			NewSHA512:           fp.SHA512,
			Added:               fp.Capabilities,
			AddedEvidence:       fp.Evidence,
			NewSuspiciousEgress: fp.SuspiciousEgress,
		},
	}
	if fp.Capabilities.Has(model.CapInstallHook) || fp.Capabilities.Has(model.CapPhantomGyp) || fp.Capabilities.Has(model.CapNativeBinary) || fp.Capabilities.Has(model.CapDownloadExec) || len(fp.SuspiciousEgress) > 0 {
		dec.Decision = model.DecisionQuarantine
	}
	return FromDecision(toolVersion, dec)
}

func ruleForCapability(c model.Capability) (string, string) {
	switch {
	case c.Has(model.CapDownloadExec):
		return "CAPGATE015", "DownloadExecute"
	case c.Has(model.CapInstallHook):
		return "CAPGATE005", "InstallHook"
	case c.Has(model.CapPhantomGyp):
		return "CAPGATE006", "PhantomGyp"
	case c.Has(model.CapNativeBinary):
		return "CAPGATE009", "NativeBinary"
	case c.Has(model.CapMCPRugPull):
		return "CAPGATE008", "MCPRugPull"
	case c.Has(model.CapCodeExec):
		return "CAPGATE004", "CodeExecution"
	case c.Has(model.CapSecretPaths):
		return "CAPGATE002", "SecretPathAccess"
	case c.Has(model.CapNetEgress):
		return "CAPGATE003", "NetworkEgress"
	case c.Has(model.CapObfuscation):
		return "CAPGATE007", "Obfuscation"
	case c.Has(model.CapDynamicReflection):
		return "CAPGATE013", "DynamicReflection"
	case c.Has(model.CapEnvAccess):
		return "CAPGATE001", "EnvironmentAccess"
	default:
		return "CAPGATE000", "CapabilityDelta"
	}
}

func sortedRules(m map[string]Rule) []Rule {
	if len(m) == 0 {
		return nil
	}
	out := make([]Rule, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	// Insertion sort by rule ID for deterministic output without extra imports.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
