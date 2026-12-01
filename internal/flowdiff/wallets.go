package flowdiff

import (
	"crypto/sha256"
	"strings"
)

// classifyAddress recognizes a whole string as a crypto address. Every class
// that has a checksum is verified against it, because the burst rule in Diff
// must not fire on obfuscator string tables, camelCase identifiers or random
// fixtures that merely look like addresses. Solana keys have no checksum and
// stay the one fuzzy class.
func classifyAddress(s string) (literal, bool) {
	if len(s) == 42 && s[0] == '0' && s[1] == 'x' {
		return ethAddress(s)
	}
	if len(s) >= 14 && len(s) <= 90 && (s[0] == 'b' || s[0] == 'B') && (s[1] == 'c' || s[1] == 'C') && s[2] == '1' {
		if l, ok := bech32Address(s); ok {
			return l, true
		}
	}
	if len(s) >= 25 && len(s) <= 35 && s[0] == 'r' {
		if l, ok := xrpAddress(s); ok {
			return l, true
		}
	}
	return base58Address(s)
}

// ethAddress accepts 0x plus 40 hex digits. A mixed-case address carries an
// EIP-55 checksum, which must verify; a single-case one carries none and is
// kept as unverified. Addresses with very few distinct digits (the zero
// address, precompiles, the dEaD burn address, 0x1234... placeholders) are
// not wallets anyone sends value to.
func ethAddress(s string) (literal, bool) {
	hex := s[2:]
	var upper, lower bool
	var seen [16]bool
	distinct := 0
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v, lower = c-'a'+10, true
		case c >= 'A' && c <= 'F':
			v, upper = c-'A'+10, true
		default:
			return literal{}, false
		}
		if !seen[v] {
			seen[v] = true
			distinct++
		}
	}
	if distinct < 6 {
		return literal{}, false
	}
	exact := false
	if upper && lower {
		if !eip55Valid(hex) {
			return literal{}, false
		}
		exact = true
	}
	return literal{class: classETH, value: "0x" + strings.ToLower(hex), exact: exact}, true
}

// eip55Valid checks the EIP-55 mixed-case checksum: a letter is upper case
// exactly when the matching nibble of keccak256(lower-case hex) is 8 or more.
func eip55Valid(hex string) bool {
	h := keccak256([]byte(strings.ToLower(hex)))
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if c >= '0' && c <= '9' {
			continue
		}
		nib := h[i/2] >> 4
		if i%2 == 1 {
			nib = h[i/2] & 0x0f
		}
		if (nib >= 8) != (c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

const (
	bitcoinAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	rippleAlphabet  = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
)

var bitcoinDigits = base58Table(bitcoinAlphabet)
var rippleDigits = base58Table(rippleAlphabet)

func base58Table(alphabet string) [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(alphabet); i++ {
		t[alphabet[i]] = int8(i)
	}
	return t
}

// base58Decode decodes s with the given digit table. Callers bound len(s),
// which keeps the quadratic loop trivial.
func base58Decode(s string, digits *[256]int8, zero byte) ([]byte, bool) {
	zeros := 0
	for zeros < len(s) && s[zeros] == zero {
		zeros++
	}
	buf := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		d := digits[s[i]]
		if d < 0 {
			return nil, false
		}
		carry := int(d)
		for j := len(buf) - 1; j >= 0; j-- {
			carry += int(buf[j]) * 58
			buf[j] = byte(carry)
			carry >>= 8
		}
		for carry > 0 {
			buf = append([]byte{byte(carry)}, buf...)
			carry >>= 8
		}
	}
	// Leading zero digits encode leading zero bytes; the loop above produced
	// none for them, so drop any it left and prepend the right count.
	i := 0
	for i < len(buf) && buf[i] == 0 {
		i++
	}
	out := make([]byte, zeros, zeros+len(buf)-i)
	return append(out, buf[i:]...), true
}

// checkVersioned reports whether b is version byte, 20-byte payload and a
// 4-byte double SHA-256 checksum, the layout Bitcoin, Tron and XRP share.
func checkVersioned(b []byte, versions ...byte) bool {
	if len(b) != 25 {
		return false
	}
	ok := false
	for _, v := range versions {
		ok = ok || b[0] == v
	}
	if !ok {
		return false
	}
	first := sha256.Sum256(b[:21])
	sum := sha256.Sum256(first[:])
	return sum[0] == b[21] && sum[1] == b[22] && sum[2] == b[23] && sum[3] == b[24]
}

func xrpAddress(s string) (literal, bool) {
	b, ok := base58Decode(s, &rippleDigits, rippleAlphabet[0])
	if !ok || !checkVersioned(b, 0x00) {
		return literal{}, false
	}
	return literal{class: classXRP, value: s, exact: true}, true
}

// base58Address covers the Bitcoin-alphabet formats: base58check Bitcoin
// (P2PKH "1", P2SH "3") and Tron ("T"), and Solana keys, which are plain
// base58 of exactly 32 bytes.
func base58Address(s string) (literal, bool) {
	if len(s) < 25 || len(s) > 44 {
		return literal{}, false
	}
	if s[0] != '1' && s[0] != '3' && s[0] != 'T' && (len(s) < 32 || identifierLike(s)) {
		return literal{}, false
	}
	b, ok := base58Decode(s, &bitcoinDigits, bitcoinAlphabet[0])
	if !ok {
		return literal{}, false
	}
	switch {
	case (s[0] == '1' || s[0] == '3') && checkVersioned(b, 0x00, 0x05):
		return literal{class: classBTC, value: s, exact: true}, true
	case s[0] == 'T' && checkVersioned(b, 0x41):
		return literal{class: classTRX, value: s, exact: true}, true
	case len(s) >= 32 && len(b) == 32 && !identifierLike(s):
		return literal{class: classSOL, value: s}, true
	}
	return literal{}, false
}

// identifierLike rejects base58-clean strings that read as code: anything
// without both cases, camelCase names whose digits form a single run
// ("fromCertificateWithSha256Thumbprint", "decodeV2Payload"), and strings with
// a long lower-case word. A random 44-character key has about seven digits
// spread over several runs and rarely a lower-case run of ten, so this drops
// roughly one real key in a hundred, which the fuzzy class can afford.
func identifierLike(s string) bool {
	var upper, lower bool
	digitRuns, lowerRun, maxLowerRun := 0, 0, 0
	prevDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		switch {
		case isDigit:
			if !prevDigit {
				digitRuns++
			}
			lowerRun = 0
		case c >= 'a' && c <= 'z':
			lower = true
			lowerRun++
			if lowerRun > maxLowerRun {
				maxLowerRun = lowerRun
			}
		default:
			upper = true
			lowerRun = 0
		}
		prevDigit = isDigit
	}
	return !upper || !lower || digitRuns < 2 || maxLowerRun >= 10
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

const (
	bech32Const  = 1
	bech32mConst = 0x2bc830a3
)

// bech32Address verifies a mainnet segwit address (BIP-173, BIP-350):
// checksum, witness version, the constant that version requires, and the
// program length.
func bech32Address(s string) (literal, bool) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return literal{}, false
	}
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep != 2 || len(s)-sep-1 < 7 {
		return literal{}, false
	}
	data := make([]byte, 0, len(s)-sep-1)
	for i := sep + 1; i < len(s); i++ {
		d := strings.IndexByte(bech32Charset, s[i])
		if d < 0 {
			return literal{}, false
		}
		data = append(data, byte(d))
	}
	version := data[0]
	want := uint32(bech32Const)
	if version > 0 {
		want = bech32mConst
	}
	if version > 16 || bech32Polymod(append(hrpExpand(s[:sep]), data...)) != want {
		return literal{}, false
	}
	prog, ok := convertBits(data[1:len(data)-6], 5, 8)
	if !ok || len(prog) < 2 || len(prog) > 40 || (version == 0 && len(prog) != 20 && len(prog) != 32) {
		return literal{}, false
	}
	return literal{class: classBTC, value: s, exact: true}, true
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, 2*len(hrp)+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// convertBits regroups 5-bit words into bytes without padding, rejecting
// non-zero leftover bits as BIP-173 requires.
func convertBits(data []byte, from, to uint) ([]byte, bool) {
	var acc, nbits uint
	out := make([]byte, 0, len(data)*int(from)/int(to))
	for _, v := range data {
		acc = acc<<from | uint(v)
		nbits += from
		for nbits >= to {
			nbits -= to
			out = append(out, byte(acc>>nbits)&(1<<to-1))
		}
	}
	if nbits >= from || (acc<<(to-nbits))&(1<<to-1) != 0 {
		return nil, false
	}
	return out, true
}
