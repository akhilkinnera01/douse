package store

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"io"
	"testing"
)

func TestStreamingIntegrityReadersMatchSliceHelpers(t *testing.T) {
	// 128 KiB payload exercises multiple 32 KiB streaming chunks.
	payload := bytes.Repeat([]byte("capgate-streaming-integrity-check-0123456789abcdef\n"), 2600)
	wantSHA512 := SHA512Hex(payload)
	wantSHA1 := SHA1Hex(payload)

	gotSHA512, n, err := SHA512HexReader(bytes.NewReader(payload))
	if err != nil || gotSHA512 != wantSHA512 || n != int64(len(payload)) {
		t.Fatalf("SHA512HexReader = (%q, %d, %v), want (%q, %d, nil)", gotSHA512, n, err, wantSHA512, len(payload))
	}

	gotFromSHA1, n, err := VerifySHA1HexReader(bytes.NewReader(payload), wantSHA1)
	if err != nil || gotFromSHA1 != wantSHA512 || n != int64(len(payload)) {
		t.Fatalf("VerifySHA1HexReader = (%q, %d, %v), want (%q, %d, nil)", gotFromSHA1, n, err, wantSHA512, len(payload))
	}
	if _, _, err := VerifySHA1HexReader(bytes.NewReader(payload), "0000000000000000000000000000000000000000"); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("VerifySHA1HexReader mismatch err = %v, want ErrIntegrityMismatch", err)
	}

	sum512 := sha512.Sum512(payload)
	sum384 := sha512.Sum384(payload)
	sum256 := sha256.Sum256(payload)
	sriCases := []struct {
		name string
		sri  string
	}{
		{"sha512", "sha512-" + base64.StdEncoding.EncodeToString(sum512[:])},
		{"sha384", "sha384-" + base64.StdEncoding.EncodeToString(sum384[:])},
		{"sha256", "sha256-" + base64.StdEncoding.EncodeToString(sum256[:])},
		{"multi-token", "sha256-AAAA sha512-" + base64.StdEncoding.EncodeToString(sum512[:])},
	}
	for _, tc := range sriCases {
		t.Run(tc.name, func(t *testing.T) {
			sliceSHA, err := VerifySRI(payload, tc.sri)
			if err != nil {
				t.Fatalf("VerifySRI: %v", err)
			}
			streamSHA, n, err := VerifySRIReader(bytes.NewReader(payload), tc.sri)
			if err != nil || streamSHA != sliceSHA || n != int64(len(payload)) {
				t.Fatalf("VerifySRIReader = (%q, %d, %v), want (%q, %d, nil)", streamSHA, n, err, sliceSHA, len(payload))
			}
		})
	}

	if _, _, err := VerifySRIReader(bytes.NewReader(payload), "sha512-"+base64.StdEncoding.EncodeToString(make([]byte, 64))); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("VerifySRIReader mismatch err = %v, want ErrIntegrityMismatch", err)
	}
}

func TestPutTarballFromReaderAndOpenTarball(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("tgz-stream-data-"), 8192)
	sha := SHA512Hex(payload)

	// Integrity mismatch must fail without committing.
	wrongSHA := SHA512Hex([]byte("different"))
	if _, _, err := st.PutTarballFromReader(wrongSHA, bytes.NewReader(payload)); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("PutTarballFromReader mismatch err = %v, want ErrIntegrityMismatch", err)
	}
	if has, err := st.HasTarball(wrongSHA); err != nil || has {
		t.Fatalf("mismatched tarball should not exist in CAS: has=%v err=%v", has, err)
	}

	// Valid stream commit and idempotent re-commit.
	p1, n1, err := st.PutTarballFromReader(sha, bytes.NewReader(payload))
	if err != nil || p1 == "" || n1 != int64(len(payload)) {
		t.Fatalf("PutTarballFromReader = (%q, %d, %v)", p1, n1, err)
	}
	p2, n2, err := st.PutTarballFromReader(sha, bytes.NewReader(payload))
	if err != nil || p2 != p1 || n2 != int64(len(payload)) {
		t.Fatalf("idempotent PutTarballFromReader = (%q, %d, %v)", p2, n2, err)
	}

	// OpenTarball streams back exact bytes.
	f, size, err := st.OpenTarball(sha)
	if err != nil {
		t.Fatalf("OpenTarball: %v", err)
	}
	defer f.Close()
	if size != int64(len(payload)) {
		t.Fatalf("OpenTarball size = %d, want %d", size, len(payload))
	}
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("OpenTarball bytes mismatch: got %d bytes", len(got))
	}
}
