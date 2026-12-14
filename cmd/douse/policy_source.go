package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"

	"github.com/akhilkinnera01/douse/internal/policy"
)

// readPolicySource reads the policy file at path, and records where it was
// read and the SHA-256 of the bytes that douse parses.
func readPolicySource(path string) ([]byte, policy.Source, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, policy.Source{}, fmt.Errorf("policy: read %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return data, policy.Source{Path: path, SHA256: hex.EncodeToString(sum[:])}, nil
}

// describePolicySource names the policy file a check enforces, as douse
// start, douse run and douse lockdiff print it.
func describePolicySource(src policy.Source) string {
	return fmt.Sprintf("Policy: %s, sha256 %s", src, src.SHA256)
}
