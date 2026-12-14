package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	ErrContractBounds    = errors.New("dataset contract payload or field outside permitted bounds")
	ErrEnvelopeIntegrity = errors.New("core event envelope failed hash or uuid integrity check")
)

type CorrelationKey struct {
	Namespace string `json:"namespace"`
	Value     string `json:"value"`
}

func (k CorrelationKey) Validate() error {
	if len(strings.TrimSpace(k.Namespace)) == 0 || len(k.Namespace) > 256 {
		return ErrContractBounds
	}
	if len(strings.TrimSpace(k.Value)) == 0 || len(k.Value) > 512 {
		return ErrContractBounds
	}
	return nil
}

func SortCorrelationKeys(keys []CorrelationKey) []CorrelationKey {
	if len(keys) == 0 || len(keys) > 64 {
		return []CorrelationKey{}
	}
	seen := make(map[string]CorrelationKey, len(keys))
	orderKeys := make([]string, 0, len(keys))
	for _, k := range keys {
		ns := NormalizeNFCText(strings.TrimSpace(k.Namespace))
		val := NormalizeNFCText(strings.TrimSpace(k.Value))
		if ns == "" || val == "" {
			continue
		}
		comp := ns + "\x00" + val
		if _, exists := seen[comp]; !exists {
			seen[comp] = CorrelationKey{Namespace: ns, Value: val}
			orderKeys = append(orderKeys, comp)
		}
	}
	sort.Strings(orderKeys)
	out := make([]CorrelationKey, 0, len(orderKeys))
	for _, ck := range orderKeys {
		out = append(out, seen[ck])
	}
	return out
}

type EnumAliasEntry struct {
	AliasFolded    string `json:"alias_folded"`
	CanonicalValue string `json:"canonical_value"`
}

func (e EnumAliasEntry) Validate() error {
	if len(strings.TrimSpace(e.AliasFolded)) == 0 || len(e.AliasFolded) > 512 {
		return ErrContractBounds
	}
	if len(strings.TrimSpace(e.CanonicalValue)) == 0 || len(e.CanonicalValue) > 256 {
		return ErrContractBounds
	}
	return nil
}

type FieldCoercionSpec struct {
	FieldName            string           `json:"field_name"`
	WireAliases          []string         `json:"wire_aliases"`
	Kind                 string           `json:"kind"`
	Required             bool             `json:"required"`
	DefaultJCS           *string          `json:"default_jcs"`
	CurrencyScale        int              `json:"currency_scale"`
	EnumMembers          []string         `json:"enum_members"`
	EnumAliases          []EnumAliasEntry `json:"enum_aliases"`
	CorrelationNamespace *string          `json:"correlation_namespace"`
	CheckQaSentinel      bool             `json:"check_qa_sentinel"`
	MinInt               *int64           `json:"min_int"`
	MaxInt               *int64           `json:"max_int"`
	MinLength            *int             `json:"min_length"`
	MaxLength            *int             `json:"max_length"`
	Pattern              *string          `json:"pattern"`
}

func isSupportedFieldKind(kind string) bool {
	switch kind {
	case "string", "integer", "minor_units", "currency_code", "boolean", "utc_timestamp", "enum":
		return true
	default:
		return false
	}
}

func (f FieldCoercionSpec) validateStringSpecBounds() error {
	if (f.MinLength != nil && *f.MinLength < 0) || (f.MaxLength != nil && *f.MaxLength < 0) {
		return ErrContractBounds
	}
	if f.MinLength != nil && f.MaxLength != nil && *f.MinLength > *f.MaxLength {
		return ErrContractBounds
	}
	if f.Pattern != nil && len(*f.Pattern) > 512 {
		return ErrContractBounds
	}
	return nil
}

func (f FieldCoercionSpec) Validate() error {
	if len(strings.TrimSpace(f.FieldName)) == 0 || len(f.FieldName) > 256 {
		return ErrContractBounds
	}
	if !isSupportedFieldKind(f.Kind) || f.CurrencyScale < 0 || f.CurrencyScale > 6 {
		return ErrContractBounds
	}
	if len(f.WireAliases) > 16 || len(f.EnumMembers) > 128 || len(f.EnumAliases) > 256 {
		return ErrContractBounds
	}
	if err := f.validateStringSpecBounds(); err != nil {
		return err
	}
	for _, alias := range f.EnumAliases {
		if err := alias.Validate(); err != nil {
			return fmt.Errorf("enum alias: %w", err)
		}
	}
	return nil
}

func translatePythonRegexForRE2(pat string) string {
	var buf strings.Builder
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\\' && i+1 < len(pat) {
			next := pat[i+1]
			if next == 'Z' {
				buf.WriteString(`\z`)
			} else {
				buf.WriteByte('\\')
				buf.WriteByte(next)
			}
			i++
			continue
		}
		buf.WriteByte(pat[i])
	}
	return buf.String()
}

func (f FieldCoercionSpec) checkStringConstraints(val string) error {
	runeLen := utf8.RuneCountInString(val)
	if f.MinLength != nil && runeLen < *f.MinLength {
		return ErrFieldCoercion
	}
	if f.MaxLength != nil && runeLen > *f.MaxLength {
		return ErrFieldCoercion
	}
	if f.Pattern != nil && *f.Pattern != "" {
		matched, err := regexp.MatchString(translatePythonRegexForRE2(*f.Pattern), val)
		if err != nil || !matched {
			return ErrFieldCoercion
		}
	}
	return nil
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func newDiag(fieldName string, failureCode string, preview string, detail string) FieldDiagnostic {
	return FieldDiagnostic{
		FieldName:   fieldName,
		FailureCode: failureCode,
		RawPreview:  preview,
		Detail:      detail,
	}
}

func splitFoldSegments(trimmed string) []string {
	out := make([]string, 0, 4)
	var cur strings.Builder
	for _, r := range trimmed {
		switch r {
		case ' ', '_', '-', '/', '.':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isUpperASCII3(s string) bool {
	return len(s) == 3 &&
		s[0] >= 'A' && s[0] <= 'Z' &&
		s[1] >= 'A' && s[1] <= 'Z' &&
		s[2] >= 'A' && s[2] <= 'Z'
}

func normalizeExtraWireKey(rawKey string) string {
	clipped := truncateRunes(rawKey, 512)
	trimmed := strings.TrimSpace(NormalizeNFCText(clipped))
	if trimmed == "" {
		return "_"
	}
	return truncateRunes(trimmed, 128)
}

func decodeJSONStringToken(jcsTok string) (string, bool) {
	trimmed := strings.TrimSpace(jcsTok)
	if trimmed == "" || trimmed == "null" || !strings.HasPrefix(trimmed, `"`) {
		return "", false
	}
	var out string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return "", false
	}
	return out, true
}

func checkTier2StringSpecs(fields []FieldCoercionSpec, normPairs map[string]string) []FieldDiagnostic {
	diags := make([]FieldDiagnostic, 0)
	for _, spec := range fields {
		if spec.Kind != "string" {
			continue
		}
		jcsTok, exists := normPairs[spec.FieldName]
		if !exists {
			continue
		}
		strVal, isStr := decodeJSONStringToken(jcsTok)
		if !isStr {
			continue
		}
		if err := spec.checkStringConstraints(strVal); err != nil {
			preview := strings.TrimSpace(strVal)
			if preview == "" {
				preview = "<rejected>"
			}
			diags = append(diags, newDiag(
				spec.FieldName,
				"tier2_schema_rejection",
				truncateRunes(preview, 80),
				err.Error(),
			))
		}
	}
	return diags
}

type ConservationRuleSpec struct {
	TotalField      string   `json:"total_field"`
	ComponentFields []string `json:"component_fields"`
}

func (r ConservationRuleSpec) Validate() error {
	if len(strings.TrimSpace(r.TotalField)) == 0 || len(r.ComponentFields) == 0 || len(r.ComponentFields) > 16 {
		return ErrContractBounds
	}
	return nil
}

type DatasetContract struct {
	EventSource          string                `json:"event_source"`
	EventDiscriminator   string                `json:"event_discriminator"`
	SchemaVersion        string                `json:"schema_version"`
	SourceTimestampField string                `json:"source_timestamp_field"`
	Fields               []FieldCoercionSpec   `json:"fields"`
	QaSentinelTokens     []string              `json:"qa_sentinel_tokens"`
	ConservationRule     *ConservationRuleSpec `json:"conservation_rule"`
}

func isValidSchemaVer(ver string) bool {
	parts := strings.Split(ver, "-")
	if len(parts) != 3 {
		return false
	}
	for idx, p := range parts {
		if len(p) == 0 || (idx == 0 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func (c DatasetContract) Validate() error {
	if len(strings.TrimSpace(c.EventSource)) == 0 || len(strings.TrimSpace(c.EventDiscriminator)) == 0 {
		return ErrContractBounds
	}
	if !isValidSchemaVer(c.SchemaVersion) || len(c.Fields) == 0 || len(c.Fields) > 128 {
		return ErrContractBounds
	}
	for _, fld := range c.Fields {
		if err := fld.Validate(); err != nil {
			return fmt.Errorf("field %s: %w", fld.FieldName, err)
		}
	}
	if c.ConservationRule != nil {
		if err := c.ConservationRule.Validate(); err != nil {
			return fmt.Errorf("conservation rule: %w", err)
		}
	}
	return nil
}

type DatasetContractBundle struct {
	BundleVersion string            `json:"bundle_version"`
	Contracts     []DatasetContract `json:"contracts"`
}

func (b DatasetContractBundle) Validate() error {
	if !isValidSchemaVer(b.BundleVersion) || len(b.Contracts) > 256 {
		return ErrContractBounds
	}
	seen := make(map[string]bool, len(b.Contracts))
	for _, c := range b.Contracts {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("contract %s/%s: %w", c.EventSource, c.EventDiscriminator, err)
		}
		route := c.EventSource + "\x00" + c.EventDiscriminator
		if seen[route] {
			return ErrContractBounds
		}
		seen[route] = true
	}
	return nil
}

type CoreEvent struct {
	CoreUUID           string           `json:"core_uuid"`
	ContentHash        string           `json:"content_hash"`
	SchemaVersion      string           `json:"schema_version"`
	CoreValidatedAt    string           `json:"core_validated_at"`
	SourceEventAt      string           `json:"source_event_at"`
	EventDiscriminator string           `json:"event_discriminator"`
	EventSource        string           `json:"event_source"`
	CorrelationKeys    []CorrelationKey `json:"correlation_keys"`
	Payload            string           `json:"payload"`
}

func (e CoreEvent) Validate() error {
	if !isValidSchemaVer(e.SchemaVersion) || len(e.Payload) < 2 || len(e.Payload) > 1_048_576 {
		return ErrEnvelopeIntegrity
	}
	if len(strings.TrimSpace(e.CoreValidatedAt)) < 20 || len(strings.TrimSpace(e.SourceEventAt)) < 20 {
		return ErrEnvelopeIntegrity
	}
	expectedHash, err := Sha256WireDigest(e.Payload)
	if err != nil || e.ContentHash != expectedHash {
		return ErrEnvelopeIntegrity
	}
	expectedUUID, err := DeriveCoreUUIDv5(e.EventSource, e.EventDiscriminator, e.ContentHash)
	if err != nil || e.CoreUUID != expectedUUID {
		return ErrEnvelopeIntegrity
	}
	for _, k := range e.CorrelationKeys {
		if err := k.Validate(); err != nil {
			return fmt.Errorf("correlation key: %w", err)
		}
	}
	return nil
}

func ParseContractBundleJSON(rawJSON string) (DatasetContractBundle, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if len(trimmed) < 2 || len(trimmed) > 1_048_576 {
		return DatasetContractBundle{}, ErrContractBounds
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var bundle DatasetContractBundle
	if err := dec.Decode(&bundle); err != nil {
		return DatasetContractBundle{}, fmt.Errorf("decode contract bundle: %w", err)
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return DatasetContractBundle{}, fmt.Errorf("trailing token: %w", ErrContractBounds)
	}
	if err := bundle.Validate(); err != nil {
		return DatasetContractBundle{}, fmt.Errorf("validate bundle: %w", err)
	}
	return bundle, nil
}
