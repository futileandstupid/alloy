package fusion

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/futileandstupid/alloy/internal/domain"
)

var (
	ErrFusionSpecBounds = errors.New("lifecycle fusion specification or event slice out of bounds")
	ErrMinorUnitBounds  = errors.New("minor unit conservation input out of permitted bounds")
)

type LifecycleFusionSpec struct {
	LifecycleName           string   `json:"lifecycle_name"`
	RequiredDiscriminators  []string `json:"required_discriminators"`
	AnchorDiscriminator     string   `json:"anchor_discriminator"`
	AnchorAmountField       string   `json:"anchor_amount_field"`
	TerminalDiscriminator   string   `json:"terminal_discriminator"`
	TerminalAmountField     string   `json:"terminal_amount_field"`
	AdjustmentDiscriminator *string  `json:"adjustment_discriminator"`
	AdjustmentAmountField   *string  `json:"adjustment_amount_field"`
}

func (s LifecycleFusionSpec) Validate() error {
	if len(strings.TrimSpace(s.LifecycleName)) == 0 || len(s.RequiredDiscriminators) == 0 || len(s.RequiredDiscriminators) > 32 {
		return ErrFusionSpecBounds
	}
	if len(strings.TrimSpace(s.AnchorDiscriminator)) == 0 || len(strings.TrimSpace(s.AnchorAmountField)) == 0 {
		return ErrFusionSpecBounds
	}
	if len(strings.TrimSpace(s.TerminalDiscriminator)) == 0 || len(strings.TrimSpace(s.TerminalAmountField)) == 0 {
		return ErrFusionSpecBounds
	}
	return nil
}

type FusedLifecycleRecord struct {
	ComponentID           string                  `json:"component_id"`
	LifecycleName         string                  `json:"lifecycle_name"`
	Verdict               string                  `json:"verdict"`
	CorrelationKeys       []domain.CorrelationKey `json:"correlation_keys"`
	Events                []domain.CoreEvent      `json:"events"`
	PresentDiscriminators []string                `json:"present_discriminators"`
	MissingDiscriminators []string                `json:"missing_discriminators"`
	ExpectedMinor         int64                   `json:"expected_minor"`
	ActualMinor           int64                   `json:"actual_minor"`
	DeltaMinor            int64                   `json:"delta_minor"`
}

func (r FusedLifecycleRecord) Validate() error {
	if len(r.ComponentID) != 71 || len(r.Events) == 0 || len(r.Events) > 1024 {
		return ErrFusionSpecBounds
	}
	switch r.Verdict {
	case "reconciled", "conservation_mismatch", "incomplete_lifecycle":
		return nil
	default:
		return ErrFusionSpecBounds
	}
}

// @ensures result == (actualMinor + adjustmentMinor) - expectedMinor
func CheckConservationDelta(expectedMinor int64, actualMinor int64, adjustmentMinor int64) (int64, error) {
	if expectedMinor < -1_000_000_000_000_000 || expectedMinor > 1_000_000_000_000_000 ||
		actualMinor < -1_000_000_000_000_000 || actualMinor > 1_000_000_000_000_000 ||
		adjustmentMinor < -1_000_000_000_000_000 || adjustmentMinor > 1_000_000_000_000_000 {
		return 0, ErrMinorUnitBounds
	}
	return (actualMinor + adjustmentMinor) - expectedMinor, nil
}

// @ensures result >= principalMinor and result == principalMinor + interestMinor + feeMinor
func SumDecomposedMinorUnits(principalMinor int64, interestMinor int64, feeMinor int64) (int64, error) {
	if principalMinor < 0 || principalMinor > 1_000_000_000_000_000 ||
		interestMinor < 0 || interestMinor > 1_000_000_000_000_000 ||
		feeMinor < 0 || feeMinor > 1_000_000_000_000_000 {
		return 0, ErrMinorUnitBounds
	}
	return principalMinor + interestMinor + feeMinor, nil
}

func findKeyRoot(parents map[string]string, node string) string {
	curr := node
	maxSteps := len(parents) + 4
	for i := 0; i < maxSteps && parents[curr] != curr; i++ {
		parents[curr] = parents[parents[curr]]
		curr = parents[curr]
	}
	return curr
}

func unionKeyPair(parents map[string]string, left string, right string) {
	rootL := findKeyRoot(parents, left)
	rootR := findKeyRoot(parents, right)
	if rootL == rootR {
		return
	}
	if rootL < rootR {
		parents[rootR] = rootL
		return
	}
	parents[rootL] = rootR
}

func encodeKeyToken(k domain.CorrelationKey) string {
	return k.Namespace + "\x00" + k.Value
}

func deduplicateEvents(events []domain.CoreEvent) []domain.CoreEvent {
	byUUID := make(map[string]domain.CoreEvent, len(events))
	for _, ev := range events {
		byUUID[ev.CoreUUID] = ev
	}
	ordered := make([]domain.CoreEvent, 0, len(byUUID))
	for _, ev := range byUUID {
		ordered = append(ordered, ev)
	}
	sort.Slice(ordered, func(i int, j int) bool {
		if ordered[i].SourceEventAt != ordered[j].SourceEventAt {
			return ordered[i].SourceEventAt < ordered[j].SourceEventAt
		}
		return ordered[i].CoreUUID < ordered[j].CoreUUID
	})
	return ordered
}

type eventComponent struct {
	keys   []domain.CorrelationKey
	events []domain.CoreEvent
}

func addKeysToRootBucket(
	buckets map[string]map[string]domain.CorrelationKey,
	root string,
	keys []domain.CorrelationKey,
) {
	bucket, exists := buckets[root]
	if !exists {
		bucket = make(map[string]domain.CorrelationKey, len(keys))
		buckets[root] = bucket
	}
	for _, k := range keys {
		bucket[encodeKeyToken(k)] = k
	}
}

func collectBucketKeys(bucket map[string]domain.CorrelationKey) []domain.CorrelationKey {
	unique := make([]domain.CorrelationKey, 0, len(bucket))
	for _, k := range bucket {
		unique = append(unique, k)
	}
	return domain.SortCorrelationKeys(unique)
}

func groupConnectedEvents(events []domain.CoreEvent) []eventComponent {
	parents := make(map[string]string)
	for _, ev := range events {
		for idx, k := range ev.CorrelationKeys {
			tok := encodeKeyToken(k)
			if _, ok := parents[tok]; !ok {
				parents[tok] = tok
			}
			if idx > 0 {
				unionKeyPair(parents, encodeKeyToken(ev.CorrelationKeys[0]), tok)
			}
		}
	}

	groupedEvs := make(map[string][]domain.CoreEvent)
	groupedKeys := make(map[string]map[string]domain.CorrelationKey)
	var singletons []eventComponent

	for _, ev := range events {
		if len(ev.CorrelationKeys) == 0 {
			singletons = append(singletons, eventComponent{
				keys:   []domain.CorrelationKey{},
				events: []domain.CoreEvent{ev},
			})
			continue
		}
		root := findKeyRoot(parents, encodeKeyToken(ev.CorrelationKeys[0]))
		groupedEvs[root] = append(groupedEvs[root], ev)
		addKeysToRootBucket(groupedKeys, root, ev.CorrelationKeys)
	}

	roots := make([]string, 0, len(groupedEvs))
	for r := range groupedEvs {
		roots = append(roots, r)
	}
	sort.Strings(roots)

	out := make([]eventComponent, 0, len(roots)+len(singletons))
	for _, r := range roots {
		evs := groupedEvs[r]
		sort.Slice(evs, func(i int, j int) bool {
			if evs[i].SourceEventAt != evs[j].SourceEventAt {
				return evs[i].SourceEventAt < evs[j].SourceEventAt
			}
			return evs[i].CoreUUID < evs[j].CoreUUID
		})
		out = append(out, eventComponent{
			keys:   collectBucketKeys(groupedKeys[r]),
			events: evs,
		})
	}
	out = append(out, singletons...)
	return out
}

func extractPayloadIntField(payloadJSON string, fieldName string) (int64, bool) {
	dec := json.NewDecoder(strings.NewReader(payloadJSON))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	rawMap := make(map[string]json.RawMessage)
	if err := dec.Decode(&rawMap); err != nil {
		return 0, false
	}
	rawVal, ok := rawMap[fieldName]
	if !ok {
		return 0, false
	}
	trimmed := strings.TrimSpace(string(rawVal))
	if trimmed == "true" || trimmed == "false" || strings.HasPrefix(trimmed, `"`) {
		return 0, false
	}
	parsed, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func sumStageAmount(events []domain.CoreEvent, discriminator string, fieldName string) int64 {
	var total int64
	for _, ev := range events {
		if ev.EventDiscriminator != discriminator {
			continue
		}
		if v, ok := extractPayloadIntField(ev.Payload, fieldName); ok {
			total += v
		}
	}
	return total
}

func computeComponentID(lifecycleName string, keys []domain.CorrelationKey, events []domain.CoreEvent) (string, error) {
	if len(keys) > 0 {
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k.Namespace+"="+k.Value)
		}
		return domain.Sha256WireDigest("alloy-comp:" + lifecycleName + ":" + strings.Join(parts, "|"))
	}
	return domain.Sha256WireDigest("alloy-singleton:" + lifecycleName + ":" + events[0].CoreUUID)
}

func ParseFusionSpecJSON(rawJSON string) (LifecycleFusionSpec, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if len(trimmed) < 2 || len(trimmed) > 65536 {
		return LifecycleFusionSpec{}, ErrFusionSpecBounds
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var spec LifecycleFusionSpec
	if err := dec.Decode(&spec); err != nil {
		return LifecycleFusionSpec{}, fmt.Errorf("decode fusion spec: %w", err)
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return LifecycleFusionSpec{}, ErrFusionSpecBounds
	}
	if err := spec.Validate(); err != nil {
		return LifecycleFusionSpec{}, fmt.Errorf("validate fusion spec: %w", err)
	}
	return spec, nil
}

func collectPresentAndMissing(events []domain.CoreEvent, required []string) ([]string, []string) {
	presentMap := make(map[string]bool, len(events))
	for _, ev := range events {
		presentMap[ev.EventDiscriminator] = true
	}
	present := make([]string, 0, len(presentMap))
	for d := range presentMap {
		present = append(present, d)
	}
	sort.Strings(present)
	missing := make([]string, 0)
	for _, req := range required {
		if !presentMap[req] {
			missing = append(missing, req)
		}
	}
	return present, missing
}

func selectVerdict(missingCount int, delta int64) string {
	if missingCount > 0 {
		return "incomplete_lifecycle"
	}
	if delta != 0 {
		return "conservation_mismatch"
	}
	return "reconciled"
}

func evaluateComponent(comp eventComponent, spec LifecycleFusionSpec) (FusedLifecycleRecord, error) {
	present, missing := collectPresentAndMissing(comp.events, spec.RequiredDiscriminators)
	expected := sumStageAmount(comp.events, spec.AnchorDiscriminator, spec.AnchorAmountField)
	actual := sumStageAmount(comp.events, spec.TerminalDiscriminator, spec.TerminalAmountField)
	var adj int64
	if spec.AdjustmentDiscriminator != nil && spec.AdjustmentAmountField != nil {
		adj = sumStageAmount(comp.events, *spec.AdjustmentDiscriminator, *spec.AdjustmentAmountField)
	}
	delta, err := CheckConservationDelta(expected, actual, adj)
	if err != nil {
		return FusedLifecycleRecord{}, fmt.Errorf("conservation delta: %w", err)
	}
	compID, err := computeComponentID(spec.LifecycleName, comp.keys, comp.events)
	if err != nil {
		return FusedLifecycleRecord{}, fmt.Errorf("component id: %w", err)
	}
	return FusedLifecycleRecord{
		ComponentID:           compID,
		LifecycleName:         spec.LifecycleName,
		Verdict:               selectVerdict(len(missing), delta),
		CorrelationKeys:       comp.keys,
		Events:                comp.events,
		PresentDiscriminators: present,
		MissingDiscriminators: missing,
		ExpectedMinor:         expected,
		ActualMinor:           actual + adj,
		DeltaMinor:            delta,
	}, nil
}

func FuseLifecycleEvents(events []domain.CoreEvent, spec LifecycleFusionSpec) ([]FusedLifecycleRecord, error) {
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid spec: %w", err)
	}
	if len(events) > 10_000 {
		return nil, ErrFusionSpecBounds
	}
	if len(events) == 0 {
		return []FusedLifecycleRecord{}, nil
	}
	for _, ev := range events {
		if err := ev.Validate(); err != nil {
			return nil, fmt.Errorf("invalid core event %s: %w", ev.CoreUUID, err)
		}
	}

	components := groupConnectedEvents(deduplicateEvents(events))
	records := make([]FusedLifecycleRecord, 0, len(components))
	for _, comp := range components {
		rec, err := evaluateComponent(comp, spec)
		if err != nil {
			return nil, fmt.Errorf("evaluate component: %w", err)
		}
		records = append(records, rec)
	}
	sort.Slice(records, func(i int, j int) bool {
		return records[i].ComponentID < records[j].ComponentID
	})
	return records, nil
}
