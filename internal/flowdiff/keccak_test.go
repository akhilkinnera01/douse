package flowdiff

import (
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

func TestKeccak256Vectors(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
	}
	for _, tt := range tests {
		got := keccak256([]byte(tt.in))
		if hex.EncodeToString(got[:]) != tt.want {
			t.Errorf("keccak256(%q) = %x, want %s", tt.in, got, tt.want)
		}
	}
}

// With SHA-3 padding the sponge must match the standard library, which checks
// the permutation and the multi-block path that the short vectors miss.
func TestKeccakSpongeMatchesSHA3(t *testing.T) {
	data := make([]byte, 300)
	for i := range data {
		data[i] = byte(i*7 + 1)
	}
	for n := 0; n <= len(data); n++ {
		if got, want := keccakSum256(data[:n], 0x06), sha3.Sum256(data[:n]); got != want {
			t.Fatalf("length %d: sponge %x, sha3 %x", n, got, want)
		}
	}
}
