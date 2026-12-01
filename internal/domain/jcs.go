package domain

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

var (
	ErrEmptyJCSInput  = errors.New("jcs input payload must be non-empty within 1 MiB")
	ErrJCSDepthLimit  = errors.New("jcs nesting depth exceeded maximum fuel ceiling")
	ErrInvalidJCSJSON = errors.New("invalid or non-finite JSON token in jcs input")
	ErrInvalidIDInput = errors.New("identifier input for hash or uuid derivation is empty")
)

type jcsKind int

const (
	jcsNull jcsKind = iota
	jcsBool
	jcsInt
	jcsFloat
	jcsString
	jcsArray
	jcsObject
)

type jcsMember struct {
	key string
	val jcsNode
}

type jcsNode struct {
	kind     jcsKind
	boolVal  bool
	intVal   int64
	floatVal float64
	strVal   string
	items    []jcsNode
	members  []jcsMember
}

func composeAcuteOrGrave(base rune, mark rune) (rune, bool) {
	if mark == 0x0301 {
		pairs := map[rune]rune{
			'a': 'á', 'e': 'é', 'i': 'í', 'o': 'ó', 'u': 'ú',
			'A': 'Á', 'E': 'É', 'I': 'Í', 'O': 'Ó', 'U': 'Ú',
		}
		res, ok := pairs[base]
		return res, ok
	}
	if mark == 0x0300 {
		pairs := map[rune]rune{'a': 'à', 'e': 'è', 'u': 'ù', 'A': 'À', 'E': 'È', 'U': 'Ù'}
		res, ok := pairs[base]
		return res, ok
	}
	return 0, false
}

func composeOtherMark(base rune, mark rune) (rune, bool) {
	key := (uint64(base) << 32) | uint64(mark)
	pairs := map[uint64]rune{
		(uint64('a') << 32) | 0x0302: 'â',
		(uint64('e') << 32) | 0x0302: 'ê',
		(uint64('i') << 32) | 0x0302: 'î',
		(uint64('o') << 32) | 0x0302: 'ô',
		(uint64('u') << 32) | 0x0302: 'û',
		(uint64('n') << 32) | 0x0303: 'ñ',
		(uint64('N') << 32) | 0x0303: 'Ñ',
		(uint64('a') << 32) | 0x0303: 'ã',
		(uint64('o') << 32) | 0x0303: 'õ',
		(uint64('a') << 32) | 0x0308: 'ä',
		(uint64('e') << 32) | 0x0308: 'ë',
		(uint64('i') << 32) | 0x0308: 'ï',
		(uint64('o') << 32) | 0x0308: 'ö',
		(uint64('u') << 32) | 0x0308: 'ü',
		(uint64('c') << 32) | 0x0327: 'ç',
		(uint64('C') << 32) | 0x0327: 'Ç',
	}
	res, ok := pairs[key]
	return res, ok
}

func composeCombiningMark(base rune, mark rune) (rune, bool) {
	if res, ok := composeAcuteOrGrave(base, mark); ok {
		return res, true
	}
	return composeOtherMark(base, mark)
}

func NormalizeNFCText(raw string) string {
	if len(raw) == 0 || len(raw) > 1_048_576 {
		return raw
	}
	runes := []rune(raw)
	out := make([]rune, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if len(out) > 0 {
			if composed, ok := composeCombiningMark(out[len(out)-1], r); ok {
				out[len(out)-1] = composed
				continue
			}
		}
		out = append(out, r)
	}
	return string(out)
}

func compareUTF16Keys(left string, right string) bool {
	u1 := utf16.Encode([]rune(left))
	u2 := utf16.Encode([]rune(right))
	minLen := len(u1)
	if len(u2) < minLen {
		minLen = len(u2)
	}
	for i := 0; i < minLen; i++ {
		if u1[i] != u2[i] {
			return u1[i] < u2[i]
		}
	}
	return len(u1) < len(u2)
}

func writeJCSString(buf *bytes.Buffer, raw string) {
	nfc := NormalizeNFCText(raw)
	buf.WriteByte('"')
	for _, ch := range nfc {
		switch ch {
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		default:
			if ch < 0x20 {
				buf.WriteString(fmt.Sprintf(`\u%04x`, ch))
			} else {
				buf.WriteRune(ch)
			}
		}
	}
	buf.WriteByte('"')
}

func parseJCSNumber(num json.Number) (jcsNode, error) {
	numStr := num.String()
	if !strings.ContainsAny(numStr, ".eE") {
		iv, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			return jcsNode{}, fmt.Errorf("parse integer %s: %w", numStr, ErrInvalidJCSJSON)
		}
		return jcsNode{kind: jcsInt, intVal: iv}, nil
	}
	fv, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
		return jcsNode{}, ErrInvalidJCSJSON
	}
	return jcsNode{kind: jcsFloat, floatVal: fv}, nil
}

func parseJCSArray(dec *json.Decoder, remainingDepth int) (jcsNode, error) {
	items := make([]jcsNode, 0, 8)
	for i := 0; i < 65536 && dec.More(); i++ {
		elem, err := parseJCSNode(dec, remainingDepth-1)
		if err != nil {
			return jcsNode{}, fmt.Errorf("array element: %w", err)
		}
		items = append(items, elem)
	}
	endTok, err := dec.Token()
	if err != nil {
		return jcsNode{}, fmt.Errorf("array close token: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return jcsNode{}, ErrInvalidJCSJSON
	}
	return jcsNode{kind: jcsArray, items: items}, nil
}

func parseJCSObject(dec *json.Decoder, remainingDepth int) (jcsNode, error) {
	byKey := make(map[string]jcsNode)
	for i := 0; i < 65536 && dec.More(); i++ {
		keyTok, err := dec.Token()
		if err != nil {
			return jcsNode{}, fmt.Errorf("object key token: %w", err)
		}
		keyStr, ok := keyTok.(string)
		if !ok {
			return jcsNode{}, ErrInvalidJCSJSON
		}
		valNode, err := parseJCSNode(dec, remainingDepth-1)
		if err != nil {
			return jcsNode{}, fmt.Errorf("object value: %w", err)
		}
		byKey[NormalizeNFCText(keyStr)] = valNode
	}
	endTok, err := dec.Token()
	if err != nil {
		return jcsNode{}, fmt.Errorf("object close token: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return jcsNode{}, ErrInvalidJCSJSON
	}
	members := make([]jcsMember, 0, len(byKey))
	for k, v := range byKey {
		members = append(members, jcsMember{key: k, val: v})
	}
	sort.Slice(members, func(i int, j int) bool {
		return compareUTF16Keys(members[i].key, members[j].key)
	})
	return jcsNode{kind: jcsObject, members: members}, nil
}

func parseJCSNode(dec *json.Decoder, remainingDepth int) (jcsNode, error) {
	if remainingDepth <= 0 {
		return jcsNode{}, ErrJCSDepthLimit
	}
	tok, err := dec.Token()
	if err != nil {
		return jcsNode{}, fmt.Errorf("read json token: %w", err)
	}
	if tok == nil {
		return jcsNode{kind: jcsNull}, nil
	}
	switch v := tok.(type) {
	case bool:
		return jcsNode{kind: jcsBool, boolVal: v}, nil
	case json.Number:
		return parseJCSNumber(v)
	case string:
		return jcsNode{kind: jcsString, strVal: NormalizeNFCText(v)}, nil
	case json.Delim:
		if v == '[' {
			return parseJCSArray(dec, remainingDepth)
		}
		if v == '{' {
			return parseJCSObject(dec, remainingDepth)
		}
		return jcsNode{}, ErrInvalidJCSJSON
	default:
		return jcsNode{}, ErrInvalidJCSJSON
	}
}

func encodeJCSArray(buf *bytes.Buffer, items []jcsNode, remainingDepth int) error {
	buf.WriteByte('[')
	for i := 0; i < len(items); i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := encodeJCSNode(buf, items[i], remainingDepth-1); err != nil {
			return fmt.Errorf("encode array item: %w", err)
		}
	}
	buf.WriteByte(']')
	return nil
}

func encodeJCSObject(buf *bytes.Buffer, members []jcsMember, remainingDepth int) error {
	buf.WriteByte('{')
	for i := 0; i < len(members); i++ {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeJCSString(buf, members[i].key)
		buf.WriteByte(':')
		if err := encodeJCSNode(buf, members[i].val, remainingDepth-1); err != nil {
			return fmt.Errorf("encode object member: %w", err)
		}
	}
	buf.WriteByte('}')
	return nil
}

func encodeJCSNode(buf *bytes.Buffer, node jcsNode, remainingDepth int) error {
	if remainingDepth <= 0 {
		return ErrJCSDepthLimit
	}
	switch node.kind {
	case jcsNull:
		buf.WriteString("null")
	case jcsBool:
		if node.boolVal {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case jcsInt:
		buf.WriteString(strconv.FormatInt(node.intVal, 10))
	case jcsFloat:
		if node.floatVal == 0 {
			buf.WriteByte('0')
		} else {
			buf.WriteString(strconv.FormatFloat(node.floatVal, 'g', -1, 64))
		}
	case jcsString:
		writeJCSString(buf, node.strVal)
	case jcsArray:
		return encodeJCSArray(buf, node.items, remainingDepth)
	case jcsObject:
		return encodeJCSObject(buf, node.members, remainingDepth)
	}
	return nil
}

func CanonicalizeJCS(rawJSON string) (string, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if len(trimmed) < 1 || len(trimmed) > 1_048_576 {
		return "", ErrEmptyJCSInput
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	root, err := parseJCSNode(dec, 64)
	if err != nil {
		return "", fmt.Errorf("parse jcs: %w", err)
	}
	trailingTok, trailingErr := dec.Token()
	if trailingTok != nil || !errors.Is(trailingErr, io.EOF) {
		return "", ErrInvalidJCSJSON
	}
	var buf bytes.Buffer
	if err := encodeJCSNode(&buf, root, 64); err != nil {
		return "", fmt.Errorf("encode jcs: %w", err)
	}
	return buf.String(), nil
}

func Sha256WireDigest(rawText string) (string, error) {
	if len(rawText) < 1 || len(rawText) > 1_048_576 {
		return "", ErrInvalidIDInput
	}
	sum := sha256.Sum256([]byte(rawText))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func DeriveCoreUUIDv5(eventSource string, eventDiscriminator string, contentHash string) (string, error) {
	if len(strings.TrimSpace(eventSource)) == 0 ||
		len(strings.TrimSpace(eventDiscriminator)) == 0 ||
		len(contentHash) != 71 ||
		!strings.HasPrefix(contentHash, "sha256:") {
		return "", ErrInvalidIDInput
	}
	nsBytes := [16]byte{
		0x6b, 0xa7, 0xb8, 0x10,
		0x9d, 0xad, 0x11, 0xd1,
		0x80, 0xb4, 0x00, 0xc0,
		0x4f, 0xd4, 0x30, 0xc8,
	}
	composite := []byte("alloy:" + eventSource + ":" + eventDiscriminator + ":" + contentHash)
	material := make([]byte, 0, 16+len(composite))
	material = append(material, nsBytes[:]...)
	material = append(material, composite...)
	digest := sha1.Sum(material)
	var u [16]byte
	copy(u[:], digest[:16])
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%08x-%04x-%04x-%04x-%012x",
		u[0:4],
		u[4:6],
		u[6:8],
		u[8:10],
		u[10:16],
	), nil
}
