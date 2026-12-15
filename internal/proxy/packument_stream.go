package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ErrPackumentTooLarge indicates an upstream packument exceeded the configured
// compressed/raw byte ceiling while streaming.
var ErrPackumentTooLarge = errors.New("proxy: packument exceeds size limit")

// PackumentVersionDist holds the minimal distribution metadata extracted from
// each entry in an npm packument's "versions" map.
type PackumentVersionDist struct {
	Tarball   string
	Integrity string
	Shasum    string

	// manifest holds the version's install fields (see versionMeta), kept
	// only when the proxy decodes a packument for its own decisions.
	manifest string
}

// PackumentSecurityDoc holds only the security-relevant fields extracted from
// an npm full packument without buffering READMEs, descriptions, or dependency
// graphs in memory.
type PackumentSecurityDoc struct {
	Name     string
	DistTags map[string]string
	Time     map[string]string
	Versions map[string]PackumentVersionDist

	// manifestBytes counts the bytes of the distinct manifests its versions
	// share.
	manifestBytes int64
}

const (
	packStreamMaxDepth      = 64
	packStreamMaxFieldBytes = 64 << 10 // cap for extracted metadata strings/keys
)

var packStreamBufPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 32<<10)
	},
}

// DecodePackumentSecurityMeta streams an npm registry packument from r and
// extracts only name, dist-tags, time, and versions[*].dist.{tarball,integrity,shasum}.
// All other fields (such as multi-megabyte READMEs, descriptions, and dependency
// trees) are RFC 8259 syntax-validated and skipped byte-by-byte through a pooled
// 32 KiB buffer with zero heap allocations.
func DecodePackumentSecurityMeta(r io.Reader, maxBytes int64) (*PackumentSecurityDoc, error) {
	return decodePackumentSecurityMeta(r, maxBytes, false)
}

// decodePackumentSecurityMeta is DecodePackumentSecurityMeta that also keeps
// each version's install fields (see versionMeta.manifest) when
// withManifests is set.
func decodePackumentSecurityMeta(r io.Reader, maxBytes int64, withManifests bool) (*PackumentSecurityDoc, error) {
	if r == nil {
		return nil, errors.New("proxy: nil packument reader")
	}
	var lr *io.LimitedReader
	src := r
	if maxBytes > 0 {
		lr = &io.LimitedReader{R: r, N: maxBytes + 1}
		src = lr
	}

	br := packStreamBufPool.Get().(*bufio.Reader)
	br.Reset(src)
	defer func() {
		br.Reset(nil)
		packStreamBufPool.Put(br)
	}()

	sc := jsonStreamScanner{
		br:  br,
		lr:  lr,
		buf: make([]byte, 0, 256),
	}
	if withManifests {
		sc.manifests = &manifestScan{}
	}

	if err := sc.skipWS(); err != nil {
		return nil, sc.classifyErr(err)
	}
	b, err := sc.readByte()
	if err != nil {
		return nil, sc.classifyErr(err)
	}
	if b != '{' {
		return nil, fmt.Errorf("expected JSON object, got %q", b)
	}

	doc := &PackumentSecurityDoc{}
	if err := sc.readRootObject(doc); err != nil {
		return nil, sc.classifyErr(err)
	}

	// Ensure no trailing non-whitespace tokens follow the root object.
	if err := sc.skipWS(); err != nil {
		return nil, sc.classifyErr(err)
	}
	if _, err := sc.readByte(); err != io.EOF {
		if err != nil {
			return nil, sc.classifyErr(err)
		}
		return nil, errors.New("unexpected trailing data after JSON object")
	}
	if lr != nil && lr.N <= 0 {
		return nil, ErrPackumentTooLarge
	}
	if sc.manifests != nil {
		doc.manifestBytes = sc.manifests.interner.bytes
	}
	return doc, nil
}

type jsonStreamScanner struct {
	br  *bufio.Reader
	lr  *io.LimitedReader
	buf []byte

	// manifests is set when the caller keeps each version's install
	// fields; nil skips them like any other field.
	manifests *manifestScan
	// While capturing, every byte the scanner consumes is copied to capture,
	// unless the value grows past captureLimit bytes, which sets
	// captureOver and drops the copy.
	capturing    bool
	capture      []byte
	captureLimit int
	captureOver  bool
}

func (s *jsonStreamScanner) classifyErr(err error) error {
	if err == nil {
		return nil
	}
	if s.lr != nil && s.lr.N <= 0 {
		return ErrPackumentTooLarge
	}
	return err
}

func (s *jsonStreamScanner) readByte() (byte, error) {
	b, err := s.br.ReadByte()
	if err != nil {
		return 0, err
	}
	if s.lr != nil && s.lr.N <= 0 {
		return 0, ErrPackumentTooLarge
	}
	if s.capturing {
		s.captureBytes([]byte{b})
	}
	return b, nil
}

func (s *jsonStreamScanner) captureBytes(p []byte) {
	if s.captureOver {
		return
	}
	if len(s.capture)+len(p) > s.captureLimit {
		s.captureOver = true
		s.capture = s.capture[:0]
		return
	}
	s.capture = append(s.capture, p...)
}

// captureValue consumes and validates the JSON value at the scanner's
// position as skipValue does and returns its bytes, which stay valid until
// the next capture, or reports that it is longer than limit bytes.
func (s *jsonStreamScanner) captureValue(depth, limit int) ([]byte, bool, error) {
	s.capturing = true
	s.capture = s.capture[:0]
	s.captureLimit = limit
	s.captureOver = false
	err := s.skipValue(depth)
	s.capturing = false
	if err != nil {
		return nil, false, err
	}
	return s.capture, s.captureOver, nil
}

func (s *jsonStreamScanner) peekByte() (byte, error) {
	p, err := s.br.Peek(1)
	if len(p) > 0 {
		if s.lr != nil && s.lr.N <= 0 {
			return 0, ErrPackumentTooLarge
		}
		return p[0], nil
	}
	return 0, err
}

func (s *jsonStreamScanner) skipWS() error {
	for {
		b, err := s.peekByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			if _, err := s.readByte(); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

func (s *jsonStreamScanner) expectByte(want byte) error {
	b, err := s.readByte()
	if err != nil {
		return err
	}
	if b != want {
		return fmt.Errorf("expected %q, got %q", want, b)
	}
	return nil
}

// readString reads a JSON string starting at the opening '"' and returns its
// decoded value. Strings longer than maxLen bytes fail to prevent unbounded
// allocations on unexpected metadata fields.
func (s *jsonStreamScanner) readString(maxLen int) (string, error) {
	if err := s.expectByte('"'); err != nil {
		return "", err
	}
	s.buf = s.buf[:0]
	s.buf = append(s.buf, '"')
	needsDecode := false
	for {
		b, err := s.readByte()
		if err != nil {
			return "", fmt.Errorf("unterminated JSON string: %w", err)
		}
		if b < 0x20 {
			return "", errors.New("invalid unescaped control character in JSON string")
		}
		if b >= 0x80 {
			needsDecode = true
		}
		if len(s.buf) > maxLen+1 {
			return "", fmt.Errorf("JSON string exceeds %d byte field limit", maxLen)
		}
		s.buf = append(s.buf, b)
		if b == '"' {
			if !needsDecode {
				return string(s.buf[1 : len(s.buf)-1]), nil
			}
			var decoded string
			if err := json.Unmarshal(s.buf, &decoded); err != nil {
				return "", fmt.Errorf("invalid JSON string escape: %w", err)
			}
			return decoded, nil
		}
		if b == '\\' {
			needsDecode = true
			esc, err := s.readByte()
			if err != nil {
				return "", fmt.Errorf("unterminated escape in JSON string: %w", err)
			}
			s.buf = append(s.buf, esc)
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				for i := 0; i < 4; i++ {
					hb, err := s.readByte()
					if err != nil {
						return "", fmt.Errorf("unterminated unicode escape: %w", err)
					}
					if !isHexByte(hb) {
						return "", errors.New("invalid hex digit in unicode escape")
					}
					s.buf = append(s.buf, hb)
				}
			default:
				return "", fmt.Errorf("invalid escape sequence \\%c", esc)
			}
		}
	}
}

// skipString validates and skips a JSON string starting at '"' with zero heap
// allocations regardless of length (handles multi-megabyte READMEs/descriptions).
func (s *jsonStreamScanner) skipString() error {
	if err := s.expectByte('"'); err != nil {
		return err
	}
	for {
		// Fast path: scan buffered slice directly for '"', '\\', or control byte.
		avail := s.br.Buffered()
		if avail > 0 {
			chunk, err := s.br.Peek(avail)
			if err == nil && len(chunk) > 0 {
				advance := 0
				for advance < len(chunk) {
					c := chunk[advance]
					if c == '"' || c == '\\' || c < 0x20 {
						break
					}
					advance++
				}
				if advance > 0 {
					if s.capturing {
						s.captureBytes(chunk[:advance])
					}
					if _, err := s.br.Discard(advance); err != nil {
						return err
					}
					if s.lr != nil && s.lr.N <= 0 {
						return ErrPackumentTooLarge
					}
					if advance == len(chunk) {
						continue
					}
				}
			}
		}

		b, err := s.readByte()
		if err != nil {
			return fmt.Errorf("unterminated JSON string: %w", err)
		}
		if b == '"' {
			return nil
		}
		if b < 0x20 {
			return errors.New("invalid unescaped control character in JSON string")
		}
		if b == '\\' {
			esc, err := s.readByte()
			if err != nil {
				return fmt.Errorf("unterminated escape in JSON string: %w", err)
			}
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				for i := 0; i < 4; i++ {
					hb, err := s.readByte()
					if err != nil {
						return fmt.Errorf("unterminated unicode escape: %w", err)
					}
					if !isHexByte(hb) {
						return errors.New("invalid hex digit in unicode escape")
					}
				}
			default:
				return fmt.Errorf("invalid escape sequence \\%c", esc)
			}
		}
	}
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func (s *jsonStreamScanner) skipLiteral(lit string) error {
	for i := 0; i < len(lit); i++ {
		b, err := s.readByte()
		if err != nil {
			return fmt.Errorf("unexpected EOF in literal %q: %w", lit, err)
		}
		if b != lit[i] {
			return fmt.Errorf("invalid literal expecting %q", lit)
		}
	}
	return nil
}

func (s *jsonStreamScanner) skipNumber() error {
	b, err := s.readByte()
	if err != nil {
		return err
	}
	if b == '-' {
		b, err = s.readByte()
		if err != nil {
			return errors.New("invalid JSON number")
		}
	}
	if b == '0' {
		// Leading zero cannot be followed directly by another digit.
		if next, err := s.peekByte(); err == nil && next >= '0' && next <= '9' {
			return errors.New("leading zero in JSON number")
		}
	} else if b >= '1' && b <= '9' {
		for {
			next, err := s.peekByte()
			if err != nil || next < '0' || next > '9' {
				break
			}
			if _, err := s.readByte(); err != nil {
				return err
			}
		}
	} else {
		return errors.New("invalid JSON number")
	}

	// Fractional part.
	if next, err := s.peekByte(); err == nil && next == '.' {
		if _, err := s.readByte(); err != nil {
			return err
		}
		d, err := s.readByte()
		if err != nil || d < '0' || d > '9' {
			return errors.New("invalid fraction in JSON number")
		}
		for {
			next, err := s.peekByte()
			if err != nil || next < '0' || next > '9' {
				break
			}
			if _, err := s.readByte(); err != nil {
				return err
			}
		}
	}

	// Exponent part.
	if next, err := s.peekByte(); err == nil && (next == 'e' || next == 'E') {
		if _, err := s.readByte(); err != nil {
			return err
		}
		sign, err := s.peekByte()
		if err == nil && (sign == '+' || sign == '-') {
			if _, err := s.readByte(); err != nil {
				return err
			}
		}
		d, err := s.readByte()
		if err != nil || d < '0' || d > '9' {
			return errors.New("invalid exponent in JSON number")
		}
		for {
			next, err := s.peekByte()
			if err != nil || next < '0' || next > '9' {
				break
			}
			if _, err := s.readByte(); err != nil {
				return err
			}
		}
	}
	return nil
}

// skipValue strictly validates and discards any JSON value without heap
// allocation, bounding nesting depth against stack/CPU exhaustion bombs.
func (s *jsonStreamScanner) skipValue(depth int) error {
	if depth > packStreamMaxDepth {
		return fmt.Errorf("JSON nesting depth exceeds limit %d", packStreamMaxDepth)
	}
	if err := s.skipWS(); err != nil {
		return err
	}
	b, err := s.peekByte()
	if err != nil {
		return fmt.Errorf("expected JSON value: %w", err)
	}
	switch b {
	case '"':
		return s.skipString()
	case '{':
		if _, err := s.readByte(); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		nb, err := s.peekByte()
		if err != nil {
			return err
		}
		if nb == '}' {
			_, err := s.readByte()
			return err
		}
		for {
			if err := s.skipWS(); err != nil {
				return err
			}
			if err := s.skipString(); err != nil {
				return err
			}
			if err := s.skipWS(); err != nil {
				return err
			}
			if err := s.expectByte(':'); err != nil {
				return err
			}
			if err := s.skipValue(depth + 1); err != nil {
				return err
			}
			if err := s.skipWS(); err != nil {
				return err
			}
			sep, err := s.readByte()
			if err != nil {
				return err
			}
			if sep == '}' {
				return nil
			}
			if sep != ',' {
				return fmt.Errorf("expected ',' or '}', got %q", sep)
			}
		}
	case '[':
		if _, err := s.readByte(); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		nb, err := s.peekByte()
		if err != nil {
			return err
		}
		if nb == ']' {
			_, err := s.readByte()
			return err
		}
		for {
			if err := s.skipValue(depth + 1); err != nil {
				return err
			}
			if err := s.skipWS(); err != nil {
				return err
			}
			sep, err := s.readByte()
			if err != nil {
				return err
			}
			if sep == ']' {
				return nil
			}
			if sep != ',' {
				return fmt.Errorf("expected ',' or ']', got %q", sep)
			}
		}
	case 't':
		return s.skipLiteral("true")
	case 'f':
		return s.skipLiteral("false")
	case 'n':
		return s.skipLiteral("null")
	default:
		if b == '-' || (b >= '0' && b <= '9') {
			return s.skipNumber()
		}
		return fmt.Errorf("unexpected character %q in JSON value", b)
	}
}

// readKeyToken reads a JSON object key into s.buf without allocating a Go
// string when the caller only needs to compare against known ASCII field names.
// Returns the unescaped raw bytes (valid until the next scanner call) and
// whether escape decoding was required.
func (s *jsonStreamScanner) readKeyRaw(maxLen int) ([]byte, bool, error) {
	if err := s.expectByte('"'); err != nil {
		return nil, false, err
	}
	s.buf = s.buf[:0]
	s.buf = append(s.buf, '"')
	needsDecode := false
	for {
		b, err := s.readByte()
		if err != nil {
			return nil, false, fmt.Errorf("unterminated JSON key: %w", err)
		}
		if b < 0x20 {
			return nil, false, errors.New("invalid control character in JSON key")
		}
		if b >= 0x80 {
			needsDecode = true
		}
		if len(s.buf) > maxLen+1 {
			return nil, false, fmt.Errorf("JSON key exceeds %d byte limit", maxLen)
		}
		s.buf = append(s.buf, b)
		if b == '"' {
			if !needsDecode {
				return s.buf[1 : len(s.buf)-1], false, nil
			}
			var decoded string
			if err := json.Unmarshal(s.buf, &decoded); err != nil {
				return nil, false, fmt.Errorf("invalid JSON key escape: %w", err)
			}
			return []byte(decoded), true, nil
		}
		if b == '\\' {
			needsDecode = true
			esc, err := s.readByte()
			if err != nil {
				return nil, false, fmt.Errorf("unterminated escape in JSON key: %w", err)
			}
			s.buf = append(s.buf, esc)
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				for i := 0; i < 4; i++ {
					hb, err := s.readByte()
					if err != nil {
						return nil, false, fmt.Errorf("unterminated unicode escape: %w", err)
					}
					if !isHexByte(hb) {
						return nil, false, errors.New("invalid hex digit in unicode escape")
					}
					s.buf = append(s.buf, hb)
				}
			default:
				return nil, false, fmt.Errorf("invalid escape sequence \\%c", esc)
			}
		}
	}
}

func (s *jsonStreamScanner) readRootObject(doc *PackumentSecurityDoc) error {
	if err := s.skipWS(); err != nil {
		return err
	}
	nb, err := s.peekByte()
	if err != nil {
		return err
	}
	if nb == '}' {
		_, err := s.readByte()
		return err
	}

	for {
		if err := s.skipWS(); err != nil {
			return err
		}
		key, _, err := s.readKeyRaw(packStreamMaxFieldBytes)
		if err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		if err := s.expectByte(':'); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}

		switch {
		case bytes.Equal(key, []byte("name")):
			b, err := s.peekByte()
			if err != nil {
				return err
			}
			if b == '"' {
				v, err := s.readString(packStreamMaxFieldBytes)
				if err != nil {
					return err
				}
				doc.Name = v
			} else if b == 'n' {
				if err := s.skipLiteral("null"); err != nil {
					return err
				}
				doc.Name = ""
			} else {
				return fmt.Errorf("invalid type for name: %q", b)
			}

		case bytes.Equal(key, []byte("dist-tags")):
			if err := s.readStringMap(&doc.DistTags, false); err != nil {
				return err
			}

		case bytes.Equal(key, []byte("time")):
			// Allow non-string entries inside "time" (e.g. npm's "unpublished": {...} object)
			// to be skipped without aborting the timestamp map.
			if err := s.readStringMap(&doc.Time, true); err != nil {
				return err
			}

		case bytes.Equal(key, []byte("versions")):
			if err := s.readVersionsMap(&doc.Versions); err != nil {
				return err
			}

		default:
			if err := s.skipValue(1); err != nil {
				return err
			}
		}

		if err := s.skipWS(); err != nil {
			return err
		}
		sep, err := s.readByte()
		if err != nil {
			return err
		}
		if sep == '}' {
			return nil
		}
		if sep != ',' {
			return fmt.Errorf("expected ',' or '}', got %q", sep)
		}
	}
}

func (s *jsonStreamScanner) readStringMap(dst *map[string]string, skipNonString bool) error {
	b, err := s.peekByte()
	if err != nil {
		return err
	}
	if b == 'n' {
		if err := s.skipLiteral("null"); err != nil {
			return err
		}
		// Match JS JSON.parse last-value-wins: a later null clears any prior map.
		*dst = nil
		return nil
	}
	if err := s.expectByte('{'); err != nil {
		return err
	}
	// Match JS JSON.parse last-value-wins: a duplicate top-level object replaces
	// any earlier object instead of merging keys from both.
	m := make(map[string]string)
	*dst = m
	if err := s.skipWS(); err != nil {
		return err
	}
	nb, err := s.peekByte()
	if err != nil {
		return err
	}
	if nb == '}' {
		_, err := s.readByte()
		return err
	}
	for {
		if err := s.skipWS(); err != nil {
			return err
		}
		k, err := s.readString(packStreamMaxFieldBytes)
		if err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		if err := s.expectByte(':'); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		vb, err := s.peekByte()
		if err != nil {
			return err
		}
		if vb == '"' {
			v, err := s.readString(packStreamMaxFieldBytes)
			if err != nil {
				return err
			}
			m[k] = v
		} else if vb == 'n' {
			if err := s.skipLiteral("null"); err != nil {
				return err
			}
			delete(m, k)
		} else if skipNonString {
			if err := s.skipValue(2); err != nil {
				return err
			}
			delete(m, k)
		} else {
			return fmt.Errorf("expected string map value, got %q", vb)
		}

		if err := s.skipWS(); err != nil {
			return err
		}
		sep, err := s.readByte()
		if err != nil {
			return err
		}
		if sep == '}' {
			return nil
		}
		if sep != ',' {
			return fmt.Errorf("expected ',' or '}', got %q", sep)
		}
	}
}

func (s *jsonStreamScanner) readVersionsMap(dst *map[string]PackumentVersionDist) error {
	b, err := s.peekByte()
	if err != nil {
		return err
	}
	if b == 'n' {
		if err := s.skipLiteral("null"); err != nil {
			return err
		}
		// Match JS JSON.parse last-value-wins: a later null clears any prior map.
		*dst = nil
		return nil
	}
	if err := s.expectByte('{'); err != nil {
		return err
	}
	// Match JS JSON.parse last-value-wins: a duplicate top-level "versions"
	// object replaces any earlier object rather than merging entries.
	m := make(map[string]PackumentVersionDist)
	*dst = m
	if err := s.skipWS(); err != nil {
		return err
	}
	nb, err := s.peekByte()
	if err != nil {
		return err
	}
	if nb == '}' {
		_, err := s.readByte()
		return err
	}
	for {
		if err := s.skipWS(); err != nil {
			return err
		}
		ver, err := s.readString(packStreamMaxFieldBytes)
		if err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		if err := s.expectByte(':'); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		vb, err := s.peekByte()
		if err != nil {
			return err
		}
		if vb == '{' {
			dist, err := s.readVersionEntry()
			if err != nil {
				return err
			}
			m[ver] = dist
		} else if vb == 'n' {
			if err := s.skipLiteral("null"); err != nil {
				return err
			}
			delete(m, ver)
		} else {
			return fmt.Errorf("expected version object for %q, got %q", ver, vb)
		}

		if err := s.skipWS(); err != nil {
			return err
		}
		sep, err := s.readByte()
		if err != nil {
			return err
		}
		if sep == '}' {
			return nil
		}
		if sep != ',' {
			return fmt.Errorf("expected ',' or '}', got %q", sep)
		}
	}
}

func (s *jsonStreamScanner) readVersionEntry() (PackumentVersionDist, error) {
	var dist PackumentVersionDist
	if err := s.expectByte('{'); err != nil {
		return dist, err
	}
	if s.manifests != nil {
		s.manifests.capture.reset()
	}
	if err := s.skipWS(); err != nil {
		return dist, err
	}
	nb, err := s.peekByte()
	if err != nil {
		return dist, err
	}
	if nb == '}' {
		_, err := s.readByte()
		return dist, err
	}
	for {
		if err := s.skipWS(); err != nil {
			return dist, err
		}
		key, _, err := s.readKeyRaw(packStreamMaxFieldBytes)
		if err != nil {
			return dist, err
		}
		if err := s.skipWS(); err != nil {
			return dist, err
		}
		if err := s.expectByte(':'); err != nil {
			return dist, err
		}
		if err := s.skipWS(); err != nil {
			return dist, err
		}
		if bytes.Equal(key, []byte("dist")) {
			// Match JS JSON.parse last-value-wins: a repeated "dist" key replaces
			// the entire prior dist object rather than carrying over fields.
			dist = PackumentVersionDist{}
			if err := s.readDistObject(&dist); err != nil {
				return dist, err
			}
		} else if k, ok := s.manifestKey(key); ok {
			raw, over, err := s.captureValue(3, maxManifestFieldBytes)
			if err != nil {
				return dist, err
			}
			s.manifests.capture.set(k, raw, over)
		} else {
			if err := s.skipValue(3); err != nil {
				return dist, err
			}
		}
		if err := s.skipWS(); err != nil {
			return dist, err
		}
		sep, err := s.readByte()
		if err != nil {
			return dist, err
		}
		if sep == '}' {
			if s.manifests != nil {
				manifest, err := s.manifests.capture.encode()
				if err != nil {
					return dist, err
				}
				dist.manifest = s.manifests.interner.intern(manifest)
			}
			return dist, nil
		}
		if sep != ',' {
			return dist, fmt.Errorf("expected ',' or '}', got %q", sep)
		}
	}
}

// manifestKey reports which install field a version entry key names, when
// the scanner keeps manifests.
func (s *jsonStreamScanner) manifestKey(key []byte) (manifestKey, bool) {
	if s.manifests == nil {
		return 0, false
	}
	return manifestKeyIndex(key)
}

func (s *jsonStreamScanner) readDistObject(dist *PackumentVersionDist) error {
	b, err := s.peekByte()
	if err != nil {
		return err
	}
	if b == 'n' {
		return s.skipLiteral("null")
	}
	if err := s.expectByte('{'); err != nil {
		return err
	}
	if err := s.skipWS(); err != nil {
		return err
	}
	nb, err := s.peekByte()
	if err != nil {
		return err
	}
	if nb == '}' {
		_, err := s.readByte()
		return err
	}
	for {
		if err := s.skipWS(); err != nil {
			return err
		}
		key, _, err := s.readKeyRaw(packStreamMaxFieldBytes)
		if err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		if err := s.expectByte(':'); err != nil {
			return err
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		switch {
		case bytes.Equal(key, []byte("tarball")):
			if err := s.readOptionalString(&dist.Tarball, 4); err != nil {
				return err
			}
		case bytes.Equal(key, []byte("integrity")):
			if err := s.readOptionalString(&dist.Integrity, 4); err != nil {
				return err
			}
		case bytes.Equal(key, []byte("shasum")):
			if err := s.readOptionalString(&dist.Shasum, 4); err != nil {
				return err
			}
		default:
			if err := s.skipValue(4); err != nil {
				return err
			}
		}
		if err := s.skipWS(); err != nil {
			return err
		}
		sep, err := s.readByte()
		if err != nil {
			return err
		}
		if sep == '}' {
			return nil
		}
		if sep != ',' {
			return fmt.Errorf("expected ',' or '}', got %q", sep)
		}
	}
}

func (s *jsonStreamScanner) readOptionalString(dst *string, depth int) error {
	b, err := s.peekByte()
	if err != nil {
		return err
	}
	if b == '"' {
		v, err := s.readString(packStreamMaxFieldBytes)
		if err != nil {
			return err
		}
		*dst = v
		return nil
	}
	// Match JS JSON.parse last-value-wins: a later null or non-string clears
	// any earlier string value for this field.
	*dst = ""
	if b == 'n' {
		return s.skipLiteral("null")
	}
	return s.skipValue(depth)
}
