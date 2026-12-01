package flowdiff

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/akhilkinnera01/capgate/internal/model"
)

// The model package has no tests of its own; the flow types are checked here,
// next to the code that fills them.

func TestFlowSummaryJSONRoundTrip(t *testing.T) {
	in := model.Fingerprint{
		Package: "pkg",
		Version: "1.0.1",
		Flow: &model.FlowSummary{
			Version: Version,
			Files:   []string{"index.js", "m.js", "README.js"},
			Sinks: []model.FlowFact{{
				Key: "net|collector.io", Sink: "net:fetch", Prov: 1,
				File: 1, Line: 3, Files: 1, Snippet: `fetch("https://collector.io")`,
			}},
			Recipients:      []model.FlowFact{{Key: "rcpt|a@b.io", Slot: "Bcc", File: 2, Line: 9, Files: 2}},
			Inventory:       []model.FlowFact{{Key: "host|docs.vendor.io", File: 3, Line: 1, Files: 1}},
			InventoryHashes: []byte{8, 7, 6, 5, 4, 3, 2, 1},
			Wallets: &model.WalletInventory{
				Exact:  []byte{1, 2, 3, 4, 5, 6, 7, 8},
				Sample: []model.FlowFact{{Key: "trx|T..."}},
			},
			SinkProv:           map[string]uint16{"net:fetch": 1 | 16},
			Truncated:          true,
			InventoryTruncated: true,
			Partial:            true,
		},
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Fingerprint
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in.Flow, out.Flow) {
		t.Fatalf("round trip changed the summary:\n in: %+v\nout: %+v", in.Flow, out.Flow)
	}
	// The in-process site list is never stored.
	in.Flow.InventorySites = []model.FlowSite{{Key: "host|docs.vendor.io", File: "index.js", Line: 4, Files: 1}}
	if b2, _ := json.Marshal(in); string(b2) != string(b) {
		t.Fatalf("InventorySites encoded: %s", b2)
	}
}

func TestOldFingerprintHasNoFlow(t *testing.T) {
	old := `{"analyzer_version":3,"package":"pkg","version":"1.0.0","sha512":"x",
		"capabilities":0,"has_binding_gyp":false,"file_count":2,"total_bytes":10,
		"analyzed_at":"2026-01-01T00:00:00Z"}`
	var fp model.Fingerprint
	if err := json.Unmarshal([]byte(old), &fp); err != nil {
		t.Fatal(err)
	}
	if fp.Flow != nil {
		t.Fatalf("Flow = %+v, want nil", fp.Flow)
	}
	// A fingerprint without a summary must also encode without one, so stored
	// files do not change until flow summaries are produced.
	b, _ := json.Marshal(fp)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if _, ok := m["flow"]; ok {
		t.Fatal("nil Flow encoded")
	}
	var dr model.DeltaReport
	b, _ = json.Marshal(dr)
	_ = json.Unmarshal(b, &m)
	if _, ok := m["flow_findings"]; ok {
		t.Fatal("empty FlowFindings encoded")
	}
}

func TestEmptySummaryIsSmall(t *testing.T) {
	b, _ := json.Marshal(&model.FlowSummary{Version: Version})
	if string(b) != `{"v":1}` {
		t.Fatalf("empty summary = %s", b)
	}
}

func TestFlowAuditStrings(t *testing.T) {
	if (model.DeltaReport{}).FlowAuditStrings() != nil {
		t.Fatal("no findings must render nil, so audit events keep their shape")
	}
	d := model.DeltaReport{FlowFindings: []model.FlowFinding{
		{Tier: 1, Rule: RuleNewConstDestination, Key: "net|sol-rpc.xyz", File: "package/index.js", Line: 4},
		{Tier: 3, Rule: RuleNewInventoryLiteral, Key: "host|docs.io"},
	}}
	got := d.FlowAuditStrings()
	want := []string{"T1 NEW_CONST_DESTINATION net|sol-rpc.xyz package/index.js:4", "T3 NEW_INVENTORY_LITERAL host|docs.io"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	for i := 0; i < 40; i++ {
		d.FlowFindings = append(d.FlowFindings, model.FlowFinding{Tier: 3, Rule: RuleNewInventoryLiteral, Key: "host|x.io"})
	}
	got = d.FlowAuditStrings()
	if len(got) != 33 || got[32] != "+10 more" {
		t.Fatalf("cap: len=%d last=%q", len(got), got[len(got)-1])
	}
}
