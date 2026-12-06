package store

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"sync"
)

const streamHashBufSize = 32 << 10

var streamHashBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamHashBufSize)
		return &b
	},
}

// ErrIntegrityMismatch indicates tarball bytes did not match the expected digest.
var ErrIntegrityMismatch = errors.New("store: integrity verification failed")

// SHA512Hex returns the lowercase hexadecimal SHA-512 digest of data.
func SHA512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// SHA1Hex returns the lowercase hexadecimal SHA-1 digest of data.
func SHA1Hex(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// VerifySHA512Hex verifies data against a 128-character hexadecimal SHA-512 digest.
func VerifySHA512Hex(data []byte, expectedHex string) error {
	norm, err := normalizeSHA512Hex(expectedHex)
	if err != nil {
		return err
	}
	actual := SHA512Hex(data)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
		return fmt.Errorf("%w: sha512 mismatch: got %s, want %s", ErrIntegrityMismatch, actual, norm)
	}
	return nil
}

// VerifySHA1Hex verifies data against a 40-character hexadecimal SHA-1 digest (npm shasum).
func VerifySHA1Hex(data []byte, expectedHex string) error {
	norm := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(norm) != sha1.Size*2 || !isLowerHex(norm) {
		return fmt.Errorf("%w: invalid sha1 hex %q", ErrIntegrityMismatch, expectedHex)
	}
	actual := SHA1Hex(data)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
		return fmt.Errorf("%w: sha1 mismatch: got %s, want %s", ErrIntegrityMismatch, actual, norm)
	}
	return nil
}

type sriCandidate struct {
	algo   string
	weight int
	digest []byte
}

func selectBestSRI(integrity string) (*sriCandidate, error) {
	tokens := strings.Fields(strings.TrimSpace(integrity))
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%w: empty SRI integrity string", ErrIntegrityMismatch)
	}

	var best *sriCandidate
	for _, tok := range tokens {
		algo, b64, ok := strings.Cut(tok, "-")
		if !ok || algo == "" || b64 == "" {
			continue
		}
		algo = strings.ToLower(algo)
		weight := algoWeight(algo)
		if weight == 0 {
			continue
		}
		raw, err := decodeBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid %s base64 digest: %v", ErrIntegrityMismatch, algo, err)
		}
		if best == nil || weight > best.weight {
			best = &sriCandidate{algo: algo, weight: weight, digest: raw}
		}
	}

	if best == nil {
		return nil, fmt.Errorf("%w: no supported SRI digest in %q", ErrIntegrityMismatch, integrity)
	}
	return best, nil
}

// CanonicalSRIToken returns the strongest supported SRI digest in canonical
// "<algo>:<lowercase-hex>" form matching selectBestSRI, or "" if integrity
// contains no valid supported SRI token.
func CanonicalSRIToken(integrity string) string {
	best, err := selectBestSRI(integrity)
	if err != nil || best == nil {
		return ""
	}
	return best.algo + ":" + hex.EncodeToString(best.digest)
}

// VerifySRI verifies data against an npm Subresource Integrity (SRI) string such
// as "sha512-<base64>" (or space-separated SRI tokens), returning the lowercase
// SHA-512 hex digest of data on success.
func VerifySRI(data []byte, integrity string) (string, error) {
	best, err := selectBestSRI(integrity)
	if err != nil {
		return "", err
	}

	var actual []byte
	switch best.algo {
	case "sha512":
		sum := sha512.Sum512(data)
		actual = sum[:]
	case "sha384":
		sum := sha512.Sum384(data)
		actual = sum[:]
	case "sha256":
		sum := sha256.Sum256(data)
		actual = sum[:]
	case "sha1":
		sum := sha1.Sum(data)
		actual = sum[:]
	}

	if len(best.digest) != len(actual) || subtle.ConstantTimeCompare(actual, best.digest) != 1 {
		return "", fmt.Errorf("%w: %s SRI digest mismatch", ErrIntegrityMismatch, best.algo)
	}

	return SHA512Hex(data), nil
}

// SHA512HexReader streams r using a bounded 32 KiB buffer and returns its
// lowercase hexadecimal SHA-512 digest and byte count.
func SHA512HexReader(r io.Reader) (string, int64, error) {
	h := sha512.New()
	bufPtr := streamHashBufPool.Get().(*[]byte)
	n, err := io.CopyBuffer(h, r, *bufPtr)
	streamHashBufPool.Put(bufPtr)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// VerifySHA1HexReader streams r in a single pass, verifies it against a
// 40-character hexadecimal SHA-1 digest, and returns its SHA-512 hex digest and
// byte count.
func VerifySHA1HexReader(r io.Reader, expectedHex string) (string, int64, error) {
	norm := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(norm) != sha1.Size*2 || !isLowerHex(norm) {
		return "", 0, fmt.Errorf("%w: invalid sha1 hex %q", ErrIntegrityMismatch, expectedHex)
	}
	h1 := sha1.New()
	h512 := sha512.New()
	bufPtr := streamHashBufPool.Get().(*[]byte)
	n, err := io.CopyBuffer(io.MultiWriter(h1, h512), r, *bufPtr)
	streamHashBufPool.Put(bufPtr)
	if err != nil {
		return "", n, err
	}
	actual := hex.EncodeToString(h1.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
		return "", n, fmt.Errorf("%w: sha1 mismatch: got %s, want %s", ErrIntegrityMismatch, actual, norm)
	}
	return hex.EncodeToString(h512.Sum(nil)), n, nil
}

// VerifySRIReader streams r in a single pass using a bounded 32 KiB buffer,
// verifies it against integrity, and returns its SHA-512 hex digest and byte
// count.
func VerifySRIReader(r io.Reader, integrity string) (string, int64, error) {
	best, err := selectBestSRI(integrity)
	if err != nil {
		return "", 0, err
	}
	h512 := sha512.New()
	var target hash.Hash
	var dst io.Writer
	switch best.algo {
	case "sha512":
		target = h512
		dst = h512
	case "sha384":
		target = sha512.New384()
		dst = io.MultiWriter(target, h512)
	case "sha256":
		target = sha256.New()
		dst = io.MultiWriter(target, h512)
	case "sha1":
		target = sha1.New()
		dst = io.MultiWriter(target, h512)
	}
	bufPtr := streamHashBufPool.Get().(*[]byte)
	n, err := io.CopyBuffer(dst, r, *bufPtr)
	streamHashBufPool.Put(bufPtr)
	if err != nil {
		return "", n, err
	}
	actual := target.Sum(nil)
	if len(best.digest) != len(actual) || subtle.ConstantTimeCompare(actual, best.digest) != 1 {
		return "", n, fmt.Errorf("%w: %s SRI digest mismatch", ErrIntegrityMismatch, best.algo)
	}
	return hex.EncodeToString(h512.Sum(nil)), n, nil
}

func algoWeight(algo string) int {
	switch algo {
	case "sha512":
		return 4
	case "sha384":
		return 3
	case "sha256":
		return 2
	case "sha1":
		return 1
	default:
		return 0
	}
}

func decodeBase64(s string) ([]byte, error) {
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func normalizeSHA512Hex(h string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(h))
	if len(norm) != sha512.Size*2 || !isLowerHex(norm) {
		return "", fmt.Errorf("store: invalid sha512 hex digest %q", h)
	}
	return norm, nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
