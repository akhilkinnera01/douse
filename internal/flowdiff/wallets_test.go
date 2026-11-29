package flowdiff

import (
	"crypto/sha256"
	"strings"
	"testing"
)

// base58CheckEncode builds a valid version+payload+checksum address so tests
// can produce Tron, Bitcoin and XRP addresses without embedding real ones.
func base58CheckEncode(version byte, payload []byte, alphabet string) string {
	b := append([]byte{version}, payload...)
	first := sha256.Sum256(b)
	sum := sha256.Sum256(first[:])
	b = append(b, sum[:4]...)
	return base58Encode(b, alphabet)
}

func base58Encode(b []byte, alphabet string) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	var digits []byte // little-endian base 58
	for _, v := range b {
		carry := int(v)
		for i := range digits {
			carry += int(digits[i]) << 8
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var sb strings.Builder
	for i := 0; i < zeros; i++ {
		sb.WriteByte(alphabet[0])
	}
	for i := len(digits) - 1; i >= 0; i-- {
		sb.WriteByte(alphabet[digits[i]])
	}
	return sb.String()
}

// eip55 returns the checksummed form of a 40-digit hex address.
func eip55(hex string) string {
	lower := strings.ToLower(hex)
	h := keccak256([]byte(lower))
	out := []byte(lower)
	for i, c := range out {
		nib := h[i/2] >> 4
		if i%2 == 1 {
			nib = h[i/2] & 0x0f
		}
		if c >= 'a' && nib >= 8 {
			out[i] = c - 32
		}
	}
	return "0x" + string(out)
}

func payload(seed byte) []byte {
	p := make([]byte, 20)
	for i := range p {
		p[i] = seed*31 + byte(i)*17 + 5
	}
	return p
}

func TestClassifyAddress(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		class class
		exact bool
	}{
		// EIP-55 vectors from the EIP itself.
		{"eth checksummed", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", classETH, true},
		{"eth checksummed 2", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359", classETH, true},
		{"eth checksummed 3", "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB", classETH, true},
		{"eth lower case has no checksum", "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", classETH, false},
		{"eth bad checksum", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", classNone, false},
		{"eth zero address", "0x0000000000000000000000000000000000000000", classNone, false},
		{"eth burn address", "0x000000000000000000000000000000000000dEaD", classNone, false},
		{"eth placeholder digits", "0x1212121212121212121212121212121212121212", classNone, false},
		{"eth too long", "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed00", classNone, false},
		{"eth non hex", "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaeg", classNone, false},
		{"commit sha is not an address", "3f2c9a17b4e5d6c8f9a1b2c3d4e5f6a7b8c9d1e2", classNone, false},

		{"btc p2pkh genesis", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", classBTC, true},
		{"btc p2sh", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", classBTC, true},
		{"btc p2pkh bad checksum", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb", classNone, false},
		// BIP-173 and BIP-350 vectors.
		{"btc bech32 p2wpkh", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", classBTC, true},
		{"btc bech32 upper case", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", classBTC, true},
		{"btc bech32 p2wsh", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", classBTC, true},
		{"btc bech32m taproot", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", classBTC, true},
		{"btc bech32 bad checksum", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", classNone, false},
		{"btc bech32 mixed case", "bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", classNone, false},
		{"btc v0 with bech32m constant", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", classNone, false},
		{"btc random bech32 chars", "bc1q" + strings.Repeat("qpzry9x8gf", 3) + "2tvdw0s3", classNone, false},

		{"trx usdt contract", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", classTRX, true},
		{"trx generated", base58CheckEncode(0x41, payload(1), bitcoinAlphabet), classTRX, true},
		{"trx bad checksum", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", classNone, false},

		{"xrp genesis account", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", classXRP, true},
		{"xrp generated", base58CheckEncode(0x00, payload(2), rippleAlphabet), classXRP, true},
		{"xrp bad checksum", "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi", classNone, false},

		{"sol token program", "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", classSOL, false},
		{"sol usdc mint", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", classSOL, false},
		{"sol system program has no letters", "11111111111111111111111111111111", classNone, false},

		// Identifier-shaped strings from the design review's false-positive
		// probes (section 3.1, item 2, and probe F14).
		{"camel 1", "fromCertificateWithSha256Thumbprint", classNone, false},
		{"camel 2", "createCertificateWithSha384Thumbprint", classNone, false},
		{"camel 3", "getSecretFromVaultWithSha256Digest9", classNone, false},
		{"camel 4", "verifyMessageDigestWithSha256Signature", classNone, false},
		{"camel 5", "decodeTransactionMessageV2Payload", classNone, false},
		{"camel 6", "encodeTransactionMessageV2Payload", classNone, false},
		{"camel 7", "computeMerkleRootForTxBatch256Proof", classNone, false},
		{"camel 8", "setTransportStreamWithHttp2Session", classNone, false},
		{"camel 9", "registerMessageHandlerForWeb3Events", classNone, false},
		{"camel 10", "parseResponseHeadersFromHttp2Stream", classNone, false},
		{"camel 11", "createWebSocketStreamFromHttp2Frame", classNone, false},
		{"camel 12", "assertSignatureMatchesSecp256k1Key", classNone, false},
		{"pure letters", "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQR", classNone, false},
		{"obfuscator name", "_0x1a2b3c", classNone, false},
		{"base64 blob", "cGhhbkBnaWZ0c2hvcC5jbHVi", classNone, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, ok := classifyAddress(tt.in)
			if !ok {
				if tt.class != classNone {
					t.Fatalf("classifyAddress(%q) rejected, want %s", tt.in, tt.class)
				}
				return
			}
			if l.class != tt.class || l.exact != tt.exact {
				t.Fatalf("classifyAddress(%q) = %s exact=%v, want %s exact=%v", tt.in, l.class, l.exact, tt.class, tt.exact)
			}
		})
	}
}

func TestEthAddressValueIsLowerCase(t *testing.T) {
	l, ok := classifyAddress("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
	if !ok || l.value != "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed" {
		t.Fatalf("got %+v", l)
	}
}

func TestEIP55HelperRoundTrip(t *testing.T) {
	// The test helper must agree with the EIP's own vectors before other tests
	// rely on it to build checksummed addresses.
	if got := eip55("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"); got != "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" {
		t.Fatalf("eip55 helper = %s", got)
	}
}

// Random base58 strings of Solana key length must not all be accepted: only
// those that decode to exactly 32 bytes, which bounds how many fixtures or
// obfuscator strings can pass as keys.
func TestSolanaRequiresThirtyTwoBytes(t *testing.T) {
	for _, s := range []string{
		strings.Repeat("z", 44), // decodes past 32 bytes
		"2" + strings.Repeat("z", 31),
	} {
		if l, ok := classifyAddress(s); ok && l.class == classSOL {
			t.Errorf("%q accepted as sol", s)
		}
	}
}
