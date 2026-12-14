package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrWireFrameBounds   = errors.New("raw wire frame or timestamp outside permitted bounds")
	ErrFieldCoercion     = errors.New("tier1 airlock field coercion failed")
	ErrUnmodeledEnum     = errors.New("unmodeled enum token encountered in tier1 airlock")
	ErrHealthBatchBounds = errors.New("stream disposition slice exceeds telemetry ceiling")
)

type RawWireFrame struct {
	EventSource        string `json:"event_source"`
	EventDiscriminator string `json:"event_discriminator"`
	RawPayload         string `json:"raw_payload"`
	WireSha256         string `json:"wire_sha256"`
	IngestedAt         string `json:"ingested_at"`
}

func (f RawWireFrame) Validate() error {
	if len(strings.TrimSpace(f.EventSource)) == 0 || len(strings.TrimSpace(f.EventDiscriminator)) == 0 {
		return ErrWireFrameBounds
	}
	if len(f.RawPayload) == 0 || len(f.RawPayload) > 1_048_576 || len(strings.TrimSpace(f.IngestedAt)) < 20 {
		return ErrWireFrameBounds
	}
	expected, err := Sha256WireDigest(f.RawPayload)
	if err != nil || f.WireSha256 != expected {
		return ErrWireFrameBounds
	}
	return nil
}

func FrameRawWire(eventSource string, eventDiscriminator string, rawPayload string, ingestedAt string) (RawWireFrame, error) {
	if len(strings.TrimSpace(eventSource)) == 0 || len(strings.TrimSpace(eventDiscriminator)) == 0 ||
		len(rawPayload) == 0 || len(rawPayload) > 1_048_576 || len(strings.TrimSpace(ingestedAt)) < 20 {
		return RawWireFrame{}, ErrWireFrameBounds
	}
	digest, err := Sha256WireDigest(rawPayload)
	if err != nil {
		return RawWireFrame{}, fmt.Errorf("wire digest: %w", err)
	}
	return RawWireFrame{
		EventSource:        eventSource,
		EventDiscriminator: eventDiscriminator,
		RawPayload:         rawPayload,
		WireSha256:         digest,
		IngestedAt:         ingestedAt,
	}, nil
}

type AppliedCoercion struct {
	FieldName    string `json:"field_name"`
	CoercionKind string `json:"coercion_kind"`
}

func (a AppliedCoercion) Validate() error {
	if len(a.FieldName) == 0 || len(a.CoercionKind) == 0 {
		return ErrWireFrameBounds
	}
	return nil
}

type ArchivedExtraField struct {
	WireKey      string `json:"wire_key"`
	JCSValue     string `json:"jcs_value"`
	InferredKind string `json:"inferred_kind"`
}

func (a ArchivedExtraField) Validate() error {
	if len(a.WireKey) == 0 || len(a.JCSValue) == 0 || len(a.InferredKind) == 0 {
		return ErrWireFrameBounds
	}
	return nil
}

type NormalizationTrace struct {
	CoercionsApplied    []AppliedCoercion    `json:"coercions_applied"`
	ArchivedExtraFields []ArchivedExtraField `json:"archived_extra_fields"`
	IngressDurationNs   int64                `json:"ingress_duration_ns"`
}

func (t NormalizationTrace) Validate() error {
	if t.IngressDurationNs < 0 || len(t.CoercionsApplied) > 256 || len(t.ArchivedExtraFields) > 256 {
		return ErrWireFrameBounds
	}
	return nil
}

type FieldDiagnostic struct {
	FieldName   string `json:"field_name"`
	FailureCode string `json:"failure_code"`
	RawPreview  string `json:"raw_preview"`
	Detail      string `json:"detail"`
}

func (d FieldDiagnostic) Validate() error {
	if len(d.FieldName) == 0 || len(d.FailureCode) == 0 {
		return ErrWireFrameBounds
	}
	return nil
}

type StreamDisposition struct {
	Lane             string             `json:"lane"`
	CoreEvent        *CoreEvent         `json:"core_event,omitempty"`
	Frame            *RawWireFrame      `json:"frame,omitempty"`
	WireSha256       string             `json:"wire_sha256,omitempty"`
	IngestedAt       string             `json:"ingested_at,omitempty"`
	SchemaVersion    string             `json:"schema_version,omitempty"`
	QuarantinedAt    string             `json:"quarantined_at,omitempty"`
	FailureCode      string             `json:"failure_code,omitempty"`
	ErrorFingerprint string             `json:"error_fingerprint,omitempty"`
	Diagnostics      []FieldDiagnostic  `json:"diagnostics,omitempty"`
	Trace            NormalizationTrace `json:"trace"`
}

func (d StreamDisposition) Validate() error {
	switch d.Lane {
	case "validated":
		if d.CoreEvent == nil {
			return ErrWireFrameBounds
		}
		return d.CoreEvent.Validate()
	case "qa_quarantine", "malformed_quarantine":
		if d.Frame == nil || len(d.ErrorFingerprint) != 71 {
			return ErrWireFrameBounds
		}
		return d.Frame.Validate()
	default:
		return ErrWireFrameBounds
	}
}

type StreamHealthSnapshot struct {
	EventSource              string `json:"event_source"`
	EventDiscriminator       string `json:"event_discriminator"`
	FramesProcessed          int64  `json:"frames_processed"`
	ValidatedCount           int64  `json:"validated_count"`
	QaQuarantineCount        int64  `json:"qa_quarantine_count"`
	MalformedQuarantineCount int64  `json:"malformed_quarantine_count"`
	ValidatedBps             int64  `json:"validated_bps"`
	QaQuarantineBps          int64  `json:"qa_quarantine_bps"`
	MalformedQuarantineBps   int64  `json:"malformed_quarantine_bps"`
	CoercedFieldCount        int64  `json:"coerced_field_count"`
	ArchivedExtraFieldCount  int64  `json:"archived_extra_field_count"`
}

func (s StreamHealthSnapshot) Validate() error {
	if len(s.EventSource) == 0 || len(s.EventDiscriminator) == 0 || s.FramesProcessed < 0 {
		return ErrHealthBatchBounds
	}
	return nil
}

func FoldLexicalToken(raw string) string {
	if len(raw) == 0 || len(raw) > 65536 {
		return ""
	}
	nfc := strings.ToLower(strings.TrimSpace(NormalizeNFCText(raw)))
	var buf strings.Builder
	for _, r := range nfc {
		switch r {
		case ' ', '_', '-', '/', '.':
			continue
		default:
			buf.WriteRune(r)
		}
	}
	return buf.String()
}

func IsQaSentinelToken(raw string, sentinels []string) bool {
	if len(raw) == 0 || len(raw) > 65536 || len(sentinels) == 0 || len(sentinels) > 64 {
		return false
	}
	trimmed := strings.ToLower(strings.TrimSpace(NormalizeNFCText(raw)))
	folded := FoldLexicalToken(trimmed)
	if trimmed == "" || folded == "" {
		return false
	}
	sentinelSet := make(map[string]bool, len(sentinels))
	hasQaPrefix := false
	for _, tok := range sentinels {
		if tf := FoldLexicalToken(tok); tf != "" {
			sentinelSet[tf] = true
			if strings.HasPrefix(tf, "qa") {
				hasQaPrefix = true
			}
		}
	}
	if len(sentinelSet) == 0 {
		return false
	}
	if sentinelSet[folded] {
		return true
	}
	segs := splitFoldSegments(trimmed)
	return len(segs) >= 2 && (sentinelSet[segs[0]] || (segs[0] == "qa" && hasQaPrefix))
}

func ComputeErrorFingerprint(
	eventSource string,
	eventDiscriminator string,
	schemaVersion string,
	failureCode string,
	fieldNames []string,
) (string, error) {
	if len(eventSource) == 0 || len(eventDiscriminator) == 0 || len(schemaVersion) == 0 ||
		len(failureCode) == 0 || len(fieldNames) > 128 {
		return "", ErrWireFrameBounds
	}
	seen := make(map[string]bool, len(fieldNames))
	unique := make([]string, 0, len(fieldNames))
	for _, f := range fieldNames {
		if !seen[f] {
			seen[f] = true
			unique = append(unique, f)
		}
	}
	sort.Strings(unique)
	material := "alloy-err:" + eventSource + ":" + eventDiscriminator + ":" +
		schemaVersion + ":" + failureCode + ":" + strings.Join(unique, ",")
	return Sha256WireDigest(material)
}

type rawTokenInfo struct {
	kind    string
	strVal  string
	intVal  int64
	boolVal bool
	valid   bool
}

func decodeRawTokenInfo(raw json.RawMessage) rawTokenInfo {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return rawTokenInfo{kind: "null", valid: true}
	}
	if trimmed == "true" {
		return rawTokenInfo{kind: "bool", boolVal: true, valid: true}
	}
	if trimmed == "false" {
		return rawTokenInfo{kind: "bool", boolVal: false, valid: true}
	}
	if strings.HasPrefix(trimmed, `"`) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		var s string
		if err := dec.Decode(&s); err != nil {
			return rawTokenInfo{kind: "string", valid: false}
		}
		return rawTokenInfo{kind: "string", strVal: s, valid: true}
	}
	if strings.HasPrefix(trimmed, "[") {
		return rawTokenInfo{kind: "array", valid: true}
	}
	if strings.HasPrefix(trimmed, "{") {
		return rawTokenInfo{kind: "object", valid: true}
	}
	if !strings.ContainsAny(trimmed, ".eE") {
		if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			return rawTokenInfo{kind: "int", intVal: iv, valid: true}
		}
	}
	return rawTokenInfo{kind: "float", valid: true}
}

func parseTimestampString(trimmed string) (string, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"01/02/2006 15:04:05",
		"01/02/2006",
		"2006/01/02 15:04:05",
		"2006/01/02",
		"20060102T150405Z",
		"20060102",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z"), nil
		}
	}
	return "", ErrFieldCoercion
}

func encodeRawJSONString(s string) string {
	var buf bytes.Buffer
	writeJCSString(&buf, s)
	return buf.String()
}

func coerceTimestampField(tok rawTokenInfo) (string, string, error) {
	if tok.kind == "int" {
		if tok.intVal < 0 || tok.intVal > 32_503_680_000_000 {
			return "", "", ErrFieldCoercion
		}
		sec := tok.intVal
		var ms int64
		if tok.intVal >= 100_000_000_000 {
			sec = tok.intVal / 1000
			ms = tok.intVal % 1000
		}
		ts := time.Unix(sec, ms*int64(time.Millisecond)).UTC()
		return encodeRawJSONString(ts.Format("2006-01-02T15:04:05.000Z")), "timestamp_normalized", nil
	}
	if tok.kind == "string" {
		trimmed := strings.TrimSpace(NormalizeNFCText(tok.strVal))
		formatted, err := parseTimestampString(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("timestamp: %w", err)
		}
		cKind := "timestamp_normalized"
		if formatted == trimmed {
			cKind = ""
		}
		return encodeRawJSONString(formatted), cKind, nil
	}
	return "", "", ErrFieldCoercion
}

func isDigitsOnly(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func pow10Int(scale int) int64 {
	var p int64 = 1
	for i := 0; i < scale; i++ {
		p *= 10
	}
	return p
}

func parseDecimalCurrencyParts(cleaned string, scale int) (int64, error) {
	idx := strings.IndexByte(cleaned, '.')
	wholeStr := cleaned
	fracStr := ""
	if idx >= 0 {
		wholeStr = cleaned[:idx]
		fracStr = cleaned[idx+1:]
	}
	wholeOK := isDigitsOnly(wholeStr) || (wholeStr == "" && fracStr != "")
	fracOK := fracStr == "" || isDigitsOnly(fracStr)
	if !wholeOK || !fracOK || len(fracStr) > scale {
		return 0, ErrFieldCoercion
	}
	var wholeVal int64
	if wholeStr != "" {
		v, err := strconv.ParseInt(wholeStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("whole currency: %w", err)
		}
		wholeVal = v
	}
	var fracVal int64
	if scale > 0 && fracStr != "" {
		padded := fracStr + strings.Repeat("0", scale-len(fracStr))
		v, err := strconv.ParseInt(padded, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("frac currency: %w", err)
		}
		fracVal = v
	}
	return wholeVal*pow10Int(scale) + fracVal, nil
}

func stripCurrencySymbolPrefix(body string) (string, bool) {
	runes := []rune(body)
	if len(runes) == 0 {
		return "", false
	}
	switch runes[0] {
	case '$', '€', '£', '¥':
		return strings.TrimSpace(string(runes[1:])), true
	default:
		return body, false
	}
}

func parseCurrencyString(raw string, scale int) (int64, error) {
	trimmed := strings.TrimSpace(NormalizeNFCText(raw))
	if trimmed == "" {
		return 0, ErrFieldCoercion
	}
	var sign int64 = 1
	body := trimmed
	if strings.HasPrefix(trimmed, "-") {
		sign = -1
		body = strings.TrimSpace(trimmed[1:])
	} else if strings.HasPrefix(trimmed, "+") {
		body = strings.TrimSpace(trimmed[1:])
	}
	unprefixed, hasSym := stripCurrencySymbolPrefix(body)
	cleaned := strings.ReplaceAll(strings.ReplaceAll(unprefixed, ",", ""), "_", "")
	if cleaned == "" {
		return 0, ErrFieldCoercion
	}
	if strings.ContainsRune(cleaned, '.') || hasSym {
		mag, err := parseDecimalCurrencyParts(cleaned, scale)
		if err != nil {
			return 0, fmt.Errorf("decimal currency: %w", err)
		}
		return sign * mag, nil
	}
	if !isDigitsOnly(cleaned) {
		return 0, ErrFieldCoercion
	}
	iv, err := strconv.ParseInt(cleaned, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("minor currency: %w", err)
	}
	return sign * iv, nil
}

func checkIntBounds(val int64, spec FieldCoercionSpec) (int64, error) {
	if spec.MinInt != nil && val < *spec.MinInt {
		return 0, ErrFieldCoercion
	}
	if spec.MaxInt != nil && val > *spec.MaxInt {
		return 0, ErrFieldCoercion
	}
	return val, nil
}

func coerceMinorUnitsToken(tok rawTokenInfo, spec FieldCoercionSpec) (string, string, error) {
	if tok.kind == "int" {
		v, err := checkIntBounds(tok.intVal, spec)
		return strconv.FormatInt(v, 10), "", err
	}
	if tok.kind == "string" {
		parsed, err := parseCurrencyString(tok.strVal, spec.CurrencyScale)
		if err != nil {
			return "", "", fmt.Errorf("currency: %w", err)
		}
		v, bErr := checkIntBounds(parsed, spec)
		return strconv.FormatInt(v, 10), "currency_string_parsed", bErr
	}
	return "", "", ErrFieldCoercion
}

func coerceIntegerToken(tok rawTokenInfo, spec FieldCoercionSpec) (string, string, error) {
	if tok.kind == "int" {
		v, err := checkIntBounds(tok.intVal, spec)
		return strconv.FormatInt(v, 10), "", err
	}
	if tok.kind == "string" {
		iv, err := strconv.ParseInt(strings.TrimSpace(NormalizeNFCText(tok.strVal)), 10, 64)
		if err != nil {
			return "", "", fmt.Errorf("int string: %w", ErrFieldCoercion)
		}
		v, bErr := checkIntBounds(iv, spec)
		return strconv.FormatInt(v, 10), "integer_string_parsed", bErr
	}
	return "", "", ErrFieldCoercion
}

func coerceBooleanToken(tok rawTokenInfo) (string, string, error) {
	if tok.kind == "bool" {
		if tok.boolVal {
			return "true", "", nil
		}
		return "false", "", nil
	}
	if tok.kind == "int" {
		if tok.intVal == 1 {
			return "true", "boolean_coerced", nil
		}
		if tok.intVal == 0 {
			return "false", "boolean_coerced", nil
		}
		return "", "", ErrFieldCoercion
	}
	if tok.kind == "string" {
		switch FoldLexicalToken(tok.strVal) {
		case "true", "1", "yes", "y":
			return "true", "boolean_coerced", nil
		case "false", "0", "no", "n":
			return "false", "boolean_coerced", nil
		}
	}
	return "", "", ErrFieldCoercion
}

func coerceCurrencyCodeToken(tok rawTokenInfo) (string, string, error) {
	if tok.kind != "string" {
		return "", "", ErrFieldCoercion
	}
	up := strings.ToUpper(strings.TrimSpace(NormalizeNFCText(tok.strVal)))
	if !isUpperASCII3(up) {
		return "", "", ErrFieldCoercion
	}
	cKind := ""
	if up != tok.strVal {
		cKind = "lexical_enum_folded"
	}
	return encodeRawJSONString(up), cKind, nil
}

func coerceEnumToken(tok rawTokenInfo, spec FieldCoercionSpec) (string, string, error) {
	if tok.kind != "string" {
		return "", "", ErrFieldCoercion
	}
	nfc := strings.TrimSpace(NormalizeNFCText(tok.strVal))
	for _, m := range spec.EnumMembers {
		if m == nfc {
			return encodeRawJSONString(nfc), "", nil
		}
	}
	folded := FoldLexicalToken(nfc)
	for _, a := range spec.EnumAliases {
		if FoldLexicalToken(a.AliasFolded) == folded {
			return encodeRawJSONString(a.CanonicalValue), "lexical_enum_folded", nil
		}
	}
	for _, m := range spec.EnumMembers {
		if FoldLexicalToken(m) == folded {
			return encodeRawJSONString(m), "lexical_enum_folded", nil
		}
	}
	return "", "", ErrUnmodeledEnum
}

func dispatchFieldCoercer(tok rawTokenInfo, spec FieldCoercionSpec) (string, string, error) {
	switch spec.Kind {
	case "utc_timestamp":
		return coerceTimestampField(tok)
	case "minor_units":
		return coerceMinorUnitsToken(tok, spec)
	case "integer":
		return coerceIntegerToken(tok, spec)
	case "boolean":
		return coerceBooleanToken(tok)
	case "currency_code":
		return coerceCurrencyCodeToken(tok)
	case "enum":
		return coerceEnumToken(tok, spec)
	default:
		if tok.kind != "string" {
			return "", "", ErrFieldCoercion
		}
		nfc := NormalizeNFCText(tok.strVal)
		cKind := ""
		if nfc != tok.strVal {
			cKind = "unicode_nfc_normalized"
		}
		return encodeRawJSONString(nfc), cKind, nil
	}
}

func resolveWireFieldValue(obj map[string]json.RawMessage, spec FieldCoercionSpec) (json.RawMessage, bool, bool, []string) {
	consumed := make([]string, 0, 2)
	if raw, ok := obj[spec.FieldName]; ok {
		consumed = append(consumed, spec.FieldName)
		for _, alias := range spec.WireAliases {
			if _, aOK := obj[alias]; aOK {
				consumed = append(consumed, alias)
			}
		}
		return raw, true, false, consumed
	}
	for _, alias := range spec.WireAliases {
		if raw, ok := obj[alias]; ok {
			consumed = append(consumed, alias)
			return raw, true, true, consumed
		}
	}
	return nil, false, false, consumed
}

func archiveExtraWireKeys(obj map[string]json.RawMessage, declared map[string]bool) ([]ArchivedExtraField, *FieldDiagnostic) {
	keys := make([]string, 0)
	for k := range obj {
		if !declared[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > 256 {
		keys = keys[:256]
	}
	extras := make([]ArchivedExtraField, 0, len(keys))
	for _, k := range keys {
		normKey := normalizeExtraWireKey(k)
		raw := obj[k]
		info := decodeRawTokenInfo(raw)
		jcsVal, err := CanonicalizeJCS(string(raw))
		if err != nil {
			diag := newDiag("__extra__", "malformed_json_frame", truncateRunes(normKey, 80), err.Error())
			return extras, &diag
		}
		extras = append(extras, ArchivedExtraField{WireKey: normKey, JCSValue: jcsVal, InferredKind: info.kind})
	}
	return extras, nil
}

func checkConservationInMap(rule ConservationRuleSpec, intFields map[string]int64) *FieldDiagnostic {
	totalVal, ok := intFields[rule.TotalField]
	if !ok {
		return nil
	}
	var sum int64
	for _, comp := range rule.ComponentFields {
		v, cOK := intFields[comp]
		if !cOK {
			return nil
		}
		sum += v
	}
	if sum == totalVal {
		return nil
	}
	diag := newDiag(
		rule.TotalField,
		"conservation_rule_breach",
		strconv.FormatInt(totalVal, 10),
		fmt.Sprintf("Expected component sum %d == %s (%d).", sum, rule.TotalField, totalVal),
	)
	return &diag
}

func selectPrimaryFailureCode(diags []FieldDiagnostic, hasQa bool) string {
	if hasQa {
		return "qa_sentinel_detected"
	}
	allEnum := true
	hasMissing := false
	hasMalformed := false
	for _, d := range diags {
		if d.FailureCode == "malformed_json_frame" {
			hasMalformed = true
		}
		if d.FailureCode != "unmodeled_enum_token" {
			allEnum = false
		}
		if d.FailureCode == "missing_required_field" {
			hasMissing = true
		}
	}
	if hasMalformed {
		return "malformed_json_frame"
	}
	if allEnum {
		return "unmodeled_enum_token"
	}
	if len(diags) == 1 && diags[0].FailureCode == "conservation_rule_breach" {
		return "conservation_rule_breach"
	}
	if hasMissing {
		return "missing_required_field"
	}
	return diags[0].FailureCode
}

type fieldStepState struct {
	normPairs   map[string]string
	intValues   map[string]int64
	corrKeys    []CorrelationKey
	coercions   []AppliedCoercion
	diagnostics []FieldDiagnostic
	hasQa       bool
}

func extractCorrelationString(jcsTok string) (string, bool) {
	trimmed := strings.TrimSpace(jcsTok)
	if trimmed == "" || trimmed == "null" {
		return "", false
	}
	if unquoted, ok := decodeJSONStringToken(trimmed); ok {
		return unquoted, strings.TrimSpace(unquoted) != ""
	}
	return trimmed, true
}

func recordValidatedSpecValue(spec FieldCoercionSpec, jcsTok string, cKind string, state *fieldStepState) {
	if cKind != "" {
		state.coercions = append(state.coercions, AppliedCoercion{FieldName: spec.FieldName, CoercionKind: cKind})
	}
	state.normPairs[spec.FieldName] = jcsTok
	if iv, iErr := strconv.ParseInt(jcsTok, 10, 64); iErr == nil {
		state.intValues[spec.FieldName] = iv
	}
	if spec.CorrelationNamespace != nil {
		if corrVal, ok := extractCorrelationString(jcsTok); ok {
			state.corrKeys = append(state.corrKeys, CorrelationKey{
				Namespace: *spec.CorrelationNamespace,
				Value:     corrVal,
			})
		}
	}
}

func buildCoercionFailureDiag(spec FieldCoercionSpec, rawMsg json.RawMessage, tok rawTokenInfo, err error) FieldDiagnostic {
	fCode := "uncoercible_field_value"
	preview := strings.TrimSpace(string(rawMsg))
	if tok.kind == "string" {
		preview = strings.TrimSpace(tok.strVal)
	}
	if errors.Is(err, ErrUnmodeledEnum) {
		fCode = "unmodeled_enum_token"
	}
	return newDiag(spec.FieldName, fCode, truncateRunes(preview, 80), err.Error())
}

func handleMissingOrNullSpec(spec FieldCoercionSpec, state *fieldStepState) {
	if spec.Required {
		state.diagnostics = append(
			state.diagnostics,
			newDiag(spec.FieldName, "missing_required_field", "<missing>", "Required field is missing or null."),
		)
		return
	}
	if spec.DefaultJCS != nil {
		recordValidatedSpecValue(spec, *spec.DefaultJCS, "", state)
	}
}

func evaluateSingleSpec(
	obj map[string]json.RawMessage,
	spec FieldCoercionSpec,
	sentinels []string,
	state *fieldStepState,
) []string {
	rawMsg, found, usedAlias, consumed := resolveWireFieldValue(obj, spec)
	if !found || strings.TrimSpace(string(rawMsg)) == "null" {
		handleMissingOrNullSpec(spec, state)
		return consumed
	}
	if usedAlias {
		state.coercions = append(state.coercions, AppliedCoercion{
			FieldName:    spec.FieldName,
			CoercionKind: "wire_key_aliased",
		})
	}
	tok := decodeRawTokenInfo(rawMsg)
	if !tok.valid {
		state.diagnostics = append(
			state.diagnostics,
			newDiag(spec.FieldName, "uncoercible_field_value", "<invalid>", "Invalid wire token."),
		)
		return consumed
	}
	if spec.CheckQaSentinel && tok.kind == "string" && IsQaSentinelToken(tok.strVal, sentinels) {
		state.hasQa = true
		state.diagnostics = append(
			state.diagnostics,
			newDiag(spec.FieldName, "qa_sentinel_detected", truncateRunes(strings.TrimSpace(tok.strVal), 80), "QA sentinel literal isolated."),
		)
		return consumed
	}
	jcsTok, cKind, err := dispatchFieldCoercer(tok, spec)
	if err != nil {
		state.diagnostics = append(state.diagnostics, buildCoercionFailureDiag(spec, rawMsg, tok, err))
		return consumed
	}
	recordValidatedSpecValue(spec, jcsTok, cKind, state)
	return consumed
}

func buildQuarantineDisposition(
	frame RawWireFrame,
	contract DatasetContract,
	validatedAt string,
	trace NormalizationTrace,
	diags []FieldDiagnostic,
	hasQa bool,
) (StreamDisposition, error) {
	primary := selectPrimaryFailureCode(diags, hasQa)
	fNames := make([]string, 0, len(diags))
	for _, d := range diags {
		fNames = append(fNames, d.FieldName)
	}
	fp, err := ComputeErrorFingerprint(
		frame.EventSource,
		frame.EventDiscriminator,
		contract.SchemaVersion,
		primary,
		fNames,
	)
	if err != nil {
		return StreamDisposition{}, fmt.Errorf("fingerprint: %w", err)
	}
	fCopy := frame
	if hasQa {
		return StreamDisposition{
			Lane:             "qa_quarantine",
			Frame:            &fCopy,
			SchemaVersion:    contract.SchemaVersion,
			QuarantinedAt:    validatedAt,
			ErrorFingerprint: fp,
			Diagnostics:      diags,
			Trace:            trace,
		}, nil
	}
	return StreamDisposition{
		Lane:             "malformed_quarantine",
		Frame:            &fCopy,
		SchemaVersion:    contract.SchemaVersion,
		QuarantinedAt:    validatedAt,
		FailureCode:      primary,
		ErrorFingerprint: fp,
		Diagnostics:      diags,
		Trace:            trace,
	}, nil
}

func decodeWireObject(frame RawWireFrame) (map[string]json.RawMessage, *FieldDiagnostic) {
	trimmed := strings.TrimSpace(frame.RawPayload)
	preview := truncateRunes(trimmed, 80)
	if !strings.HasPrefix(trimmed, "{") {
		decCheck := json.NewDecoder(strings.NewReader(trimmed))
		decCheck.DisallowUnknownFields()
		var dummy json.RawMessage
		if err := decCheck.Decode(&dummy); err != nil {
			d := newDiag("__wire__", "malformed_json_frame", preview, err.Error())
			return nil, &d
		}
		d := newDiag("__root__", "non_object_json_root", preview, "Wire JSON root must be an object.")
		return nil, &d
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	obj := make(map[string]json.RawMessage)
	if err := dec.Decode(&obj); err != nil {
		d := newDiag("__wire__", "malformed_json_frame", preview, err.Error())
		return nil, &d
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		d := newDiag("__wire__", "malformed_json_frame", preview, "Trailing JSON token.")
		return nil, &d
	}
	return obj, nil
}

func assembleJCSFromPairs(pairs map[string]string) (string, error) {
	var rawBuf strings.Builder
	rawBuf.WriteByte('{')
	first := true
	for k, v := range pairs {
		if !first {
			rawBuf.WriteByte(',')
		}
		first = false
		rawBuf.WriteString(encodeRawJSONString(k))
		rawBuf.WriteByte(':')
		rawBuf.WriteString(v)
	}
	rawBuf.WriteByte('}')
	return CanonicalizeJCS(rawBuf.String())
}

func sealValidatedDisposition(
	frame RawWireFrame,
	contract DatasetContract,
	validatedAt string,
	state *fieldStepState,
	trace NormalizationTrace,
) (StreamDisposition, error) {
	payloadJCS, err := assembleJCSFromPairs(state.normPairs)
	if err != nil {
		return StreamDisposition{}, fmt.Errorf("jcs payload: %w", err)
	}
	cHash, err := Sha256WireDigest(payloadJCS)
	if err != nil {
		return StreamDisposition{}, fmt.Errorf("content hash: %w", err)
	}
	cUUID, err := DeriveCoreUUIDv5(contract.EventSource, contract.EventDiscriminator, cHash)
	if err != nil {
		return StreamDisposition{}, fmt.Errorf("core uuid: %w", err)
	}
	srcTs, ok := decodeJSONStringToken(state.normPairs[contract.SourceTimestampField])
	if !ok || srcTs == "" {
		srcTs = validatedAt
	}
	coreEv := CoreEvent{
		CoreUUID:           cUUID,
		ContentHash:        cHash,
		SchemaVersion:      contract.SchemaVersion,
		CoreValidatedAt:    validatedAt,
		SourceEventAt:      srcTs,
		EventDiscriminator: contract.EventDiscriminator,
		EventSource:        contract.EventSource,
		CorrelationKeys:    SortCorrelationKeys(state.corrKeys),
		Payload:            payloadJCS,
	}
	return StreamDisposition{
		Lane:       "validated",
		CoreEvent:  &coreEv,
		WireSha256: frame.WireSha256,
		IngestedAt: frame.IngestedAt,
		Trace:      trace,
	}, nil
}

func runAllContractSpecs(
	obj map[string]json.RawMessage,
	contract DatasetContract,
) (*fieldStepState, map[string]bool) {
	state := &fieldStepState{
		normPairs: make(map[string]string, len(contract.Fields)),
		intValues: make(map[string]int64),
		corrKeys:  make([]CorrelationKey, 0),
		coercions: make([]AppliedCoercion, 0),
	}
	declared := make(map[string]bool)
	for _, spec := range contract.Fields {
		declared[spec.FieldName] = true
		for _, a := range spec.WireAliases {
			declared[a] = true
		}
		for _, c := range evaluateSingleSpec(obj, spec, contract.QaSentinelTokens, state) {
			declared[c] = true
		}
	}
	if len(state.diagnostics) == 0 && contract.ConservationRule != nil {
		if cDiag := checkConservationInMap(*contract.ConservationRule, state.intValues); cDiag != nil {
			state.diagnostics = append(state.diagnostics, *cDiag)
		}
	}
	return state, declared
}

func IngestWireFrame(frame RawWireFrame, contract DatasetContract, validatedAt string) (StreamDisposition, error) {
	start := time.Now()
	if err := frame.Validate(); err != nil {
		return StreamDisposition{}, fmt.Errorf("validate frame: %w", err)
	}
	if err := contract.Validate(); err != nil {
		return StreamDisposition{}, fmt.Errorf("validate contract: %w", err)
	}
	if len(strings.TrimSpace(validatedAt)) < 20 {
		return StreamDisposition{}, ErrWireFrameBounds
	}

	obj, rootDiag := decodeWireObject(frame)
	if rootDiag != nil {
		trace := NormalizationTrace{
			CoercionsApplied:    []AppliedCoercion{},
			ArchivedExtraFields: []ArchivedExtraField{},
			IngressDurationNs:   time.Since(start).Nanoseconds(),
		}
		return buildQuarantineDisposition(frame, contract, validatedAt, trace, []FieldDiagnostic{*rootDiag}, false)
	}

	state, declared := runAllContractSpecs(obj, contract)
	extras, extraDiag := archiveExtraWireKeys(obj, declared)
	if extraDiag != nil {
		state.diagnostics = append(state.diagnostics, *extraDiag)
	}
	if len(state.diagnostics) == 0 {
		state.diagnostics = append(state.diagnostics, checkTier2StringSpecs(contract.Fields, state.normPairs)...)
	}
	trace := NormalizationTrace{
		CoercionsApplied:    state.coercions,
		ArchivedExtraFields: extras,
		IngressDurationNs:   time.Since(start).Nanoseconds(),
	}
	if len(state.diagnostics) > 0 {
		return buildQuarantineDisposition(frame, contract, validatedAt, trace, state.diagnostics, state.hasQa)
	}
	return sealValidatedDisposition(frame, contract, validatedAt, state, trace)
}

func EvaluateStreamHealth(
	eventSource string,
	eventDiscriminator string,
	dispositions []StreamDisposition,
) (StreamHealthSnapshot, error) {
	if len(strings.TrimSpace(eventSource)) == 0 || len(strings.TrimSpace(eventDiscriminator)) == 0 ||
		len(dispositions) > 50_000 {
		return StreamHealthSnapshot{}, ErrHealthBatchBounds
	}
	var valN, qaN, malN, coercedN, extraN int64
	for _, d := range dispositions {
		coercedN += int64(len(d.Trace.CoercionsApplied))
		extraN += int64(len(d.Trace.ArchivedExtraFields))
		switch d.Lane {
		case "validated":
			valN++
		case "qa_quarantine":
			qaN++
		default:
			malN++
		}
	}
	total := valN + qaN + malN
	var valBps, qaBps, malBps int64
	if total > 0 {
		valBps = (valN * 10_000) / total
		qaBps = (qaN * 10_000) / total
		malBps = (malN * 10_000) / total
	}
	return StreamHealthSnapshot{
		EventSource:              eventSource,
		EventDiscriminator:       eventDiscriminator,
		FramesProcessed:          total,
		ValidatedCount:           valN,
		QaQuarantineCount:        qaN,
		MalformedQuarantineCount: malN,
		ValidatedBps:             valBps,
		QaQuarantineBps:          qaBps,
		MalformedQuarantineBps:   malBps,
		CoercedFieldCount:        coercedN,
		ArchivedExtraFieldCount:  extraN,
	}, nil
}
