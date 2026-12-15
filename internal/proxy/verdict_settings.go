package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/akhilkinnera01/douse/internal/policy"
)

// verdictDigestRevision changes whenever verdictSettingsDigest hashes
// something new.
const verdictDigestRevision = 1

// verdictSettingsDigest identifies the settings that shape a verdict: the
// policy (policy.Engine.Digest, which leaves the blocklist out) and the two
// proxy settings that change what the engine is told about a release. The
// fail mode decides, among other things, whether a predecessor whose
// manifest names another package may serve as the baseline; allowing missing
// publish times decides whether an undated release can count as aged.
//
// The OSV fail mode is not part of it, since whether OSV answered is
// recorded with each verdict (model.DecisionRecord.OSVStatus), and neither
// are the archive limits, which bound a cold fetch while a warm hit judges
// the cached fingerprint whatever they are. The digest is stored on every
// verdict on a requested version (model.DecisionRecord.PolicyDigest).
func verdictSettingsDigest(engine *policy.Engine, failMode FailMode, allowMissingPublishTimestamps bool) string {
	raw := fmt.Sprintf("douse-verdict-settings/%d\x00%s\x00fail_mode=%s\x00allow_missing_publish_timestamps=%t",
		verdictDigestRevision, engine.Digest(), failMode, allowMissingPublishTimestamps)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// PolicyDigest returns the digest of this server's verdict settings, as
// recorded on the verdicts it writes.
func (s *Server) PolicyDigest() string {
	if s == nil {
		return ""
	}
	return s.verdictDigest
}
