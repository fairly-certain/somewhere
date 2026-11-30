package kernel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Digest is the one digest form: "sha256:" and the lowercase hex SHA-256 of a value's
// RFC 8785 canonical JSON. Payload digests, schema digests, policy and prompt
// Generations and fold identities are all Digests.
type Digest string

const digestPrefix = "sha256:"

// DigestOf returns the Digest of v: v is encoded with encoding/json, canonicalised by
// RFC 8785 and hashed. A json.RawMessage or []byte of JSON text is canonicalised as is.
func DigestOf(v any) (Digest, error) {
	var text []byte
	switch value := v.(type) {
	case json.RawMessage:
		text = value
	case []byte:
		text = value
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		text = encoded
	}
	canonical, err := Canonicalize(text)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return Digest(digestPrefix + hex.EncodeToString(sum[:])), nil
}

// Valid reports whether d has the contract's Digest form.
func (d Digest) Valid() bool {
	hexPart, ok := strings.CutPrefix(string(d), digestPrefix)
	if !ok || len(hexPart) != 64 {
		return false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Canonicalize returns the RFC 8785 (JSON Canonicalization Scheme) form of one JSON
// text: object members sorted by their UTF-16 code units, no insignificant whitespace,
// strings with the minimal escapes and numbers in ECMAScript's shortest round-trip form.
// Duplicate member names, invalid UTF-8, non-finite numbers and trailing data are refused.
//
// It writes the form in one pass over text, as canonicalLength counts it: each token is
// appended as it is read, and an object whose members are out of order is reordered in
// place once its last member is written, so a canonical input is copied with no sort.
func Canonicalize(text []byte) ([]byte, error) {
	if !utf8.Valid(text) {
		return nil, errors.New("jcs: input is not valid UTF-8")
	}
	w := canonicalWriter{lengthScanner: lengthScanner{text: text}, out: make([]byte, 0, len(text))}
	w.space()
	if err := w.value(0); err != nil {
		return nil, err
	}
	w.space()
	if w.i != len(w.text) {
		return nil, errors.New("jcs: data after the JSON value")
	}
	return w.out, nil
}

// canonicalWriter appends the canonical form of the JSON text it reads to out. members is
// a stack of the open objects' member spans; scratch holds an object's members while it
// is reordered.
type canonicalWriter struct {
	lengthScanner
	out     []byte
	members []memberSpan
	scratch []byte
}

// memberSpan is one written member in out: its name, quotes included, is out[from:name]
// and its value runs from name+1, after the colon, to to.
type memberSpan struct{ from, name, to int }

func (w *canonicalWriter) value(depth int) error {
	if depth > maxDepth {
		return w.fail("nesting too deep")
	}
	if w.i >= len(w.text) {
		return w.fail("unexpected end")
	}
	switch c := w.text[w.i]; {
	case c == '{':
		return w.object(depth)
	case c == '[':
		return w.array(depth)
	case c == '"':
		return w.str()
	case c == 't':
		return w.word("true")
	case c == 'f':
		return w.word("false")
	case c == 'n':
		return w.word("null")
	case c == '-' || '0' <= c && c <= '9':
		return w.number()
	}
	return w.fail("unexpected character")
}

func (w *canonicalWriter) word(word string) error {
	if _, err := w.literal(word); err != nil {
		return err
	}
	w.out = append(w.out, word...)
	return nil
}

// number writes a number in ECMAScript's form. An integer of at most 15 digits is exact
// as a float64 and is its own shortest form, except that -0 is 0.
func (w *canonicalWriter) number() error {
	text, integer, err := w.scanNumber()
	if err != nil {
		return err
	}
	digits := len(text)
	if text[0] == '-' {
		digits--
	}
	if integer && digits <= 15 {
		if string(text) == "-0" {
			text = text[1:]
		}
		w.out = append(w.out, text...)
		return nil
	}
	number, err := strconv.ParseFloat(string(text), 64)
	if err != nil {
		return fmt.Errorf("jcs: number %s: %w", text, err)
	}
	w.out, err = appendNumber(w.out, number)
	return err
}

// str writes a string with the minimal escapes: runs of bytes that need none are copied
// as they are, and each escape is decoded and written again by appendCanonicalRune.
func (w *canonicalWriter) str() error {
	w.i++
	w.out = append(w.out, '"')
	for {
		run := w.i
		for w.i < len(w.text) {
			if c := w.text[w.i]; c == '"' || c == '\\' || c < 0x20 {
				break
			}
			w.i++
		}
		w.out = append(w.out, w.text[run:w.i]...)
		if w.i >= len(w.text) {
			return w.fail("unterminated string")
		}
		switch c := w.text[w.i]; {
		case c == '"':
			w.i++
			w.out = append(w.out, '"')
			return nil
		case c < 0x20:
			return w.fail("control character in a string")
		}
		r, err := w.escape()
		if err != nil {
			return err
		}
		w.out = appendCanonicalRune(w.out, r)
	}
}

func (w *canonicalWriter) array(depth int) error {
	w.i++
	w.out = append(w.out, '[')
	w.space()
	if w.i < len(w.text) && w.text[w.i] == ']' {
		w.i++
		w.out = append(w.out, ']')
		return nil
	}
	for {
		w.space()
		if err := w.value(depth + 1); err != nil {
			return err
		}
		w.space()
		if w.i >= len(w.text) {
			return w.fail("unterminated array")
		}
		switch w.text[w.i] {
		case ',':
			w.i++
			w.out = append(w.out, ',')
		case ']':
			w.i++
			w.out = append(w.out, ']')
			return nil
		default:
			return w.fail("expected a comma or the end of the array")
		}
	}
}

func (w *canonicalWriter) object(depth int) error {
	w.i++
	start := len(w.out)
	w.out = append(w.out, '{')
	base := len(w.members)
	defer func() { w.members = w.members[:base] }()
	w.space()
	if w.i < len(w.text) && w.text[w.i] == '}' {
		w.i++
		w.out = append(w.out, '}')
		return nil
	}
	for {
		w.space()
		if w.i >= len(w.text) || w.text[w.i] != '"' {
			return w.fail("expected a member name")
		}
		if len(w.members) > base {
			w.out = append(w.out, ',')
		}
		from := len(w.out)
		if err := w.str(); err != nil {
			return err
		}
		name := len(w.out)
		w.space()
		if w.i >= len(w.text) || w.text[w.i] != ':' {
			return w.fail("expected a colon")
		}
		w.i++
		w.out = append(w.out, ':')
		w.space()
		if err := w.value(depth + 1); err != nil {
			return err
		}
		w.members = append(w.members, memberSpan{from: from, name: name, to: len(w.out)})
		w.space()
		if w.i >= len(w.text) {
			return w.fail("unterminated object")
		}
		switch w.text[w.i] {
		case ',':
			w.i++
		case '}':
			w.i++
			if err := w.order(start+1, w.members[base:]); err != nil {
				return err
			}
			w.out = append(w.out, '}')
			return nil
		default:
			return w.fail("expected a comma or the end of the object")
		}
	}
}

// order sorts the members written from start by their names' UTF-16 code units, refusing
// a duplicate name. Members already in order, the canonical case, are left where they are.
func (w *canonicalWriter) order(start int, members []memberSpan) error {
	name := func(m memberSpan) []byte { return w.out[m.from+1 : m.name-1] }
	sorted := true
	for i := 1; i < len(members) && sorted; i++ {
		sorted = compareCanonicalNames(name(members[i-1]), name(members[i])) < 0
	}
	if sorted {
		return nil
	}
	slices.SortFunc(members, func(a, b memberSpan) int { return compareCanonicalNames(name(a), name(b)) })
	for i := 1; i < len(members); i++ {
		if bytes.Equal(name(members[i-1]), name(members[i])) {
			var decoded string
			_ = json.Unmarshal(w.out[members[i].from:members[i].name], &decoded)
			return fmt.Errorf("jcs: duplicate member %q", decoded)
		}
	}
	w.scratch = append(w.scratch[:0], w.out[start:]...)
	w.out = w.out[:start]
	for i, m := range members {
		if i > 0 {
			w.out = append(w.out, ',')
		}
		w.out = append(w.out, w.scratch[m.from-start:m.to-start]...)
	}
	return nil
}

// compareCanonicalNames orders two member names, each as its canonical string writes it
// without the quotes, by their decoded values' UTF-16 code units. The canonical form of a
// string is unique, so equal bytes are equal names.
func compareCanonicalNames(a, b []byte) int {
	for len(a) > 0 && len(b) > 0 {
		ra, na := canonicalRune(a)
		rb, nb := canonicalRune(b)
		a, b = a[na:], b[nb:]
		if ra == rb {
			continue
		}
		ua, ub := utf16Units(ra), utf16Units(rb)
		if ua[0] != ub[0] {
			return int(ua[0]) - int(ub[0])
		}
		return int(ua[1]) - int(ub[1])
	}
	return len(a) - len(b)
}

// canonicalRune decodes the first character of a canonical string's contents and its width.
func canonicalRune(s []byte) (rune, int) {
	switch {
	case s[0] < utf8.RuneSelf && s[0] != '\\':
		return rune(s[0]), 1
	case s[0] != '\\':
		return utf8.DecodeRune(s)
	}
	switch s[1] {
	case 'b':
		return '\b', 2
	case 'f':
		return '\f', 2
	case 'n':
		return '\n', 2
	case 'r':
		return '\r', 2
	case 't':
		return '\t', 2
	case 'u':
		return hex4(s), 6
	}
	return rune(s[1]), 2
}

// utf16Units is r's UTF-16 code units: its surrogate pair, or itself and zero.
func utf16Units(r rune) [2]rune {
	if r >= 0x10000 {
		high, low := utf16.EncodeRune(r)
		return [2]rune{high, low}
	}
	return [2]rune{r, 0}
}

// appendCanonicalRune writes r with the escapes RFC 8785 requires and no others: the quote,
// the reverse solidus and the C0 controls, in the two-character forms where JSON has them.
func appendCanonicalRune(out []byte, r rune) []byte {
	const hexDigits = "0123456789abcdef"
	switch r {
	case '"':
		return append(out, '\\', '"')
	case '\\':
		return append(out, '\\', '\\')
	case '\b':
		return append(out, '\\', 'b')
	case '\f':
		return append(out, '\\', 'f')
	case '\n':
		return append(out, '\\', 'n')
	case '\r':
		return append(out, '\\', 'r')
	case '\t':
		return append(out, '\\', 't')
	}
	if r < 0x20 {
		return append(out, '\\', 'u', '0', '0', hexDigits[r>>4], hexDigits[r&0xf])
	}
	return utf8.AppendRune(out, r)
}

// canonicalLength is len(Canonicalize(text)) without building the canonical form. Sorting
// the members changes no length, so one pass over text sums each token's canonical length:
// a string as appendCanonicalRune writes its decoded value, a number as FormatNumber
// writes it. It refuses what Canonicalize refuses: invalid UTF-8 or JSON, a duplicate
// member name, a number with no finite value, and trailing data.
func canonicalLength(text []byte) (int, error) {
	if !utf8.Valid(text) {
		return 0, errors.New("jcs: input is not valid UTF-8")
	}
	s := lengthScanner{text: text}
	s.space()
	n, err := s.value(0)
	if err != nil {
		return 0, err
	}
	s.space()
	if s.i != len(s.text) {
		return 0, errors.New("jcs: data after the JSON value")
	}
	return n, nil
}

// lengthScanner reads one JSON text from i.
type lengthScanner struct {
	text []byte
	i    int
}

// maxDepth is encoding/json's nesting limit, which Canonicalize's decoder applies.
const maxDepth = 10000

func (s *lengthScanner) fail(what string) error {
	return fmt.Errorf("jcs: %s at offset %d", what, s.i)
}

func (s *lengthScanner) space() {
	for s.i < len(s.text) {
		switch s.text[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *lengthScanner) value(depth int) (int, error) {
	if depth > maxDepth {
		return 0, s.fail("nesting too deep")
	}
	if s.i >= len(s.text) {
		return 0, s.fail("unexpected end")
	}
	switch c := s.text[s.i]; {
	case c == '{':
		return s.object(depth)
	case c == '[':
		return s.array(depth)
	case c == '"':
		n, _, err := s.str(false)
		return n, err
	case c == 't':
		return s.literal("true")
	case c == 'f':
		return s.literal("false")
	case c == 'n':
		return s.literal("null")
	case c == '-' || '0' <= c && c <= '9':
		return s.number()
	}
	return 0, s.fail("unexpected character")
}

func (s *lengthScanner) literal(word string) (int, error) {
	if !bytes.HasPrefix(s.text[s.i:], []byte(word)) {
		return 0, s.fail("invalid literal")
	}
	s.i += len(word)
	return len(word), nil
}

func (s *lengthScanner) digits() int {
	start := s.i
	for s.i < len(s.text) && '0' <= s.text[s.i] && s.text[s.i] <= '9' {
		s.i++
	}
	return s.i - start
}

func (s *lengthScanner) number() (int, error) {
	text, _, err := s.scanNumber()
	if err != nil {
		return 0, err
	}
	number, err := strconv.ParseFloat(string(text), 64)
	if err != nil {
		return 0, fmt.Errorf("jcs: number %s: %w", text, err)
	}
	var buf [32]byte
	formatted, err := appendNumber(buf[:0], number)
	return len(formatted), err
}

// scanNumber reads a number's text by JSON's grammar, and whether it is an integer: no
// fraction and no exponent.
func (s *lengthScanner) scanNumber() ([]byte, bool, error) {
	start := s.i
	if s.text[s.i] == '-' {
		s.i++
	}
	switch {
	case s.i < len(s.text) && s.text[s.i] == '0':
		s.i++
	case s.digits() == 0:
		return nil, false, s.fail("invalid number")
	}
	integer := true
	if s.i < len(s.text) && s.text[s.i] == '.' {
		s.i++
		integer = false
		if s.digits() == 0 {
			return nil, false, s.fail("invalid number")
		}
	}
	if s.i < len(s.text) && (s.text[s.i] == 'e' || s.text[s.i] == 'E') {
		s.i++
		integer = false
		if s.i < len(s.text) && (s.text[s.i] == '+' || s.text[s.i] == '-') {
			s.i++
		}
		if s.digits() == 0 {
			return nil, false, s.fail("invalid number")
		}
	}
	return s.text[start:s.i], integer, nil
}

// str reads a string: its canonical length, and its decoded value when name is set.
func (s *lengthScanner) str(name bool) (int, string, error) {
	s.i++
	n := 2
	var value []byte
	for {
		if s.i >= len(s.text) {
			return 0, "", s.fail("unterminated string")
		}
		switch c := s.text[s.i]; {
		case c == '"':
			s.i++
			return n, string(value), nil
		case c < 0x20:
			return 0, "", s.fail("control character in a string")
		case c == '\\':
			r, err := s.escape()
			if err != nil {
				return 0, "", err
			}
			n += canonicalRuneLength(r)
			if name {
				value = utf8.AppendRune(value, r)
			}
		default:
			n++
			if name {
				value = append(value, c)
			}
			s.i++
		}
	}
}

// escape reads one escape as encoding/json decodes it: a surrogate pair is one rune, and
// a lone surrogate is U+FFFD.
func (s *lengthScanner) escape() (rune, error) {
	if s.i+1 >= len(s.text) {
		return 0, s.fail("unterminated escape")
	}
	c := s.text[s.i+1]
	if c != 'u' {
		s.i += 2
		switch c {
		case '"', '\\', '/':
			return rune(c), nil
		case 'b':
			return '\b', nil
		case 'f':
			return '\f', nil
		case 'n':
			return '\n', nil
		case 'r':
			return '\r', nil
		case 't':
			return '\t', nil
		}
		s.i -= 2
		return 0, s.fail("invalid escape")
	}
	r := hex4(s.text[s.i:])
	if r < 0 {
		return 0, s.fail("invalid unicode escape")
	}
	s.i += 6
	if utf16.IsSurrogate(r) {
		if pair := utf16.DecodeRune(r, hex4(s.text[s.i:])); pair != unicode.ReplacementChar {
			s.i += 6
			return pair, nil
		}
		return unicode.ReplacementChar, nil
	}
	return r, nil
}

// hex4 is the rune of a \uXXXX escape at the start of text, or -1.
func hex4(text []byte) rune {
	if len(text) < 6 || text[0] != '\\' || text[1] != 'u' {
		return -1
	}
	var r rune
	for _, c := range text[2:6] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			c = c - 'A' + 10
		default:
			return -1
		}
		r = r*16 + rune(c)
	}
	return r
}

// canonicalRuneLength is how many bytes appendCanonicalRune writes for r.
func canonicalRuneLength(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20:
		return 6
	}
	return utf8.RuneLen(r)
}

func (s *lengthScanner) object(depth int) (int, error) {
	s.i++
	n := 2
	var names []string
	var seen map[string]bool
	s.space()
	if s.i < len(s.text) && s.text[s.i] == '}' {
		s.i++
		return n, nil
	}
	for {
		s.space()
		if s.i >= len(s.text) || s.text[s.i] != '"' {
			return 0, s.fail("expected a member name")
		}
		length, name, err := s.str(true)
		if err != nil {
			return 0, err
		}
		// A few members are compared in a slice; a large object is indexed.
		if seen == nil && len(names) >= 16 {
			seen = make(map[string]bool, 2*len(names))
			for _, n := range names {
				seen[n] = true
			}
		}
		if seen[name] || seen == nil && slices.Contains(names, name) {
			return 0, fmt.Errorf("jcs: duplicate member %q", name)
		}
		if seen != nil {
			seen[name] = true
		} else {
			names = append(names, name)
		}
		s.space()
		if s.i >= len(s.text) || s.text[s.i] != ':' {
			return 0, s.fail("expected a colon")
		}
		s.i++
		s.space()
		v, err := s.value(depth + 1)
		if err != nil {
			return 0, err
		}
		n += length + 1 + v
		s.space()
		if s.i >= len(s.text) {
			return 0, s.fail("unterminated object")
		}
		switch s.text[s.i] {
		case ',':
			n++
			s.i++
		case '}':
			s.i++
			return n, nil
		default:
			return 0, s.fail("expected a comma or the end of the object")
		}
	}
}

func (s *lengthScanner) array(depth int) (int, error) {
	s.i++
	n := 2
	s.space()
	if s.i < len(s.text) && s.text[s.i] == ']' {
		s.i++
		return n, nil
	}
	for {
		s.space()
		v, err := s.value(depth + 1)
		if err != nil {
			return 0, err
		}
		n += v
		s.space()
		if s.i >= len(s.text) {
			return 0, s.fail("unterminated array")
		}
		switch s.text[s.i] {
		case ',':
			n++
			s.i++
		case ']':
			s.i++
			return n, nil
		default:
			return 0, s.fail("expected a comma or the end of the array")
		}
	}
}

// appendNumber appends f in FormatNumber's form to out.
func appendNumber(out []byte, f float64) ([]byte, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return out, fmt.Errorf("jcs: %v has no JSON form", f)
	}
	if f == 0 {
		return append(out, '0'), nil
	}
	if f < 0 {
		out, f = append(out, '-'), -f
	}
	// The shortest digits that round-trip, as d.ddde±x.
	var buf [32]byte
	scientific := strconv.AppendFloat(buf[:0], f, 'e', -1, 64)
	e := bytes.IndexByte(scientific, 'e')
	var digitBuf [24]byte
	digits := append(digitBuf[:0], scientific[0])
	if e > 1 {
		digits = append(digits, scientific[2:e]...)
	}
	exponent := 0
	for _, c := range scientific[e+2:] {
		exponent = exponent*10 + int(c-'0')
	}
	if scientific[e+1] == '-' {
		exponent = -exponent
	}
	k, n := len(digits), exponent+1
	switch {
	case k <= n && n <= 21:
		out = append(out, digits...)
		for range n - k {
			out = append(out, '0')
		}
	case 0 < n && n <= 21:
		out = append(append(append(out, digits[:n]...), '.'), digits[n:]...)
	case -6 < n && n <= 0:
		out = append(out, '0', '.')
		for range -n {
			out = append(out, '0')
		}
		out = append(out, digits...)
	default:
		x := n - 1
		sign := byte('+')
		if x < 0 {
			sign, x = '-', -x
		}
		out = append(out, digits[0])
		if k > 1 {
			out = append(append(out, '.'), digits[1:]...)
		}
		out = strconv.AppendInt(append(out, 'e', sign), int64(x), 10)
	}
	return out, nil
}
