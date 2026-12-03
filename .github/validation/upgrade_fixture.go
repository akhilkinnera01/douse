// Compile this fixture inside the target module so verification exercises its store API.
package main

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/akhilkinnera01/capgate/internal/model"
	"github.com/akhilkinnera01/capgate/internal/store"
)

func main() {
	dir, err := store.DefaultDir()
	if err != nil {
		log.Fatal(err)
	}
	st, err := store.New(dir)
	if err != nil {
		log.Fatal(err)
	}
	digest := strings.Repeat("ab", 64)
	if os.Args[1] == "seed" {
		check(st.PutApproval(model.ApprovalRecord{Package: "migration-approved", Version: "1.0.0", SHA512: digest, ApprovedBy: "upgrade-test", Reason: "fixture", ApprovedAt: time.Now().UTC()}))
		check(st.PutDecisionAfterOSVAnswer(model.DecisionRecord{Package: "migration-blocked", Version: "1.0.0", SHA512: digest, State: model.TrustQuarantined, MalwareAdvisories: []string{"MAL-2025-1"}}))
		check(st.AppendAudit(model.AuditEvent{Package: "migration-approved", NewVersion: "1.0.0", SHA512: digest, Timestamp: time.Now().UTC()}))
	}
	approval, err := st.GetApproval("migration-approved", "1.0.0")
	check(err)
	if approval == nil || approval.SHA512 != digest || approval.ApprovedBy != "upgrade-test" {
		log.Fatal("approval did not survive")
	}
	rec, err := st.GetDecision("migration-blocked", "1.0.0")
	check(err)
	if rec == nil || rec.State != model.TrustQuarantined || len(rec.MalwareAdvisories) != 1 || rec.MalwareAdvisories[0] != "MAL-2025-1" {
		log.Fatal("malware mark did not survive")
	}
	result, err := st.VerifyAuditChain()
	check(err)
	if !result.Valid || result.ChainedEvents != 1 || result.HeadHash == "" {
		log.Fatalf("bad audit chain: %+v", result)
	}
	fmt.Println(result.HeadHash)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
