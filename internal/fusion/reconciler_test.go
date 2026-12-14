package fusion_test

import (
	"fmt"
	"testing"

	"github.com/futileandstupid/alloy/internal/domain"
	"github.com/futileandstupid/alloy/internal/fusion"
)

func buildTestCoreEvent(
	source string,
	disc string,
	keys []domain.CorrelationKey,
	payload string,
) (domain.CoreEvent, error) {
	jcs, err := domain.CanonicalizeJCS(payload)
	if err != nil {
		return domain.CoreEvent{}, err
	}
	digest, err := domain.Sha256WireDigest(jcs)
	if err != nil {
		return domain.CoreEvent{}, err
	}
	uuid, err := domain.DeriveCoreUUIDv5(source, disc, digest)
	if err != nil {
		return domain.CoreEvent{}, err
	}
	return domain.CoreEvent{
		CoreUUID:           uuid,
		ContentHash:        digest,
		SchemaVersion:      "1-0-0",
		CoreValidatedAt:    "2026-04-15T12:05:00.000Z",
		SourceEventAt:      "2026-04-15T12:00:00.000Z",
		EventDiscriminator: disc,
		EventSource:        source,
		CorrelationKeys:    domain.SortCorrelationKeys(keys),
		Payload:            jcs,
	}, nil
}

func TestTransitiveUnionFindAndConservationVerdicts(t *testing.T) {
	evSched, err := buildTestCoreEvent(
		"scheduler",
		"loan.scheduled",
		[]domain.CorrelationKey{
			{Namespace: "loan_id", Value: "LN-77"},
			{Namespace: "sched_id", Value: "SCH-1"},
		},
		`{"scheduled_minor":125050}`,
	)
	if err != nil {
		t.Fatalf("sched event error: %v", err)
	}
	evClear, err := buildTestCoreEvent(
		"clearing",
		"loan.cleared",
		[]domain.CorrelationKey{
			{Namespace: "sched_id", Value: "SCH-1"},
			{Namespace: "ach_trace", Value: "ACH-99"},
		},
		`{"cleared_minor":125050}`,
	)
	if err != nil {
		t.Fatalf("clear event error: %v", err)
	}
	evSettle, err := buildTestCoreEvent(
		"ledger",
		"loan.settled",
		[]domain.CorrelationKey{
			{Namespace: "ach_trace", Value: "ACH-99"},
		},
		`{"settled_total_minor":125050}`,
	)
	if err != nil {
		t.Fatalf("settle event error: %v", err)
	}

	spec := fusion.LifecycleFusionSpec{
		LifecycleName:          "auto_loan_payment",
		RequiredDiscriminators: []string{"loan.scheduled", "loan.cleared", "loan.settled"},
		AnchorDiscriminator:    "loan.scheduled",
		AnchorAmountField:      "scheduled_minor",
		TerminalDiscriminator:  "loan.settled",
		TerminalAmountField:    "settled_total_minor",
	}

	records, err := fusion.FuseLifecycleEvents([]domain.CoreEvent{evSettle, evSched, evClear}, spec)
	if err != nil {
		t.Fatalf("fuse error: %v", err)
	}
	if len(records) != 1 || records[0].Verdict != "reconciled" {
		t.Fatalf("expected single reconciled component, got %+v", records)
	}
	if records[0].DeltaMinor != 0 || len(records[0].CorrelationKeys) != 3 {
		t.Fatalf("expected zero delta and 3 stitched keys, got %+v", records[0])
	}
}

func TestConservationHelpersBounds(t *testing.T) {
	total, err := fusion.SumDecomposedMinorUnits(100000, 22550, 2500)
	if err != nil || total != 125050 {
		t.Fatalf("expected 125050, got %d (%v)", total, err)
	}
	delta, err := fusion.CheckConservationDelta(125050, 125000, 50)
	if err != nil || delta != 0 {
		t.Fatalf("expected zero delta after adjustment, got %d (%v)", delta, err)
	}
}

func TestManyEventComponentCorrelationKeyDeduplication(t *testing.T) {
	events := make([]domain.CoreEvent, 0, 33)
	sharedKeys := []domain.CorrelationKey{
		{Namespace: "loan_id", Value: "LN-SHARED"},
		{Namespace: "sched_id", Value: "SCH-SHARED"},
	}
	for i := 0; i < 33; i++ {
		ev, err := buildTestCoreEvent(
			"scheduler",
			"loan.scheduled",
			sharedKeys,
			fmt.Sprintf(`{"scheduled_minor":%d,"seq":%d}`, 100+i, i),
		)
		if err != nil {
			t.Fatalf("build event %d: %v", i, err)
		}
		events = append(events, ev)
	}
	spec := fusion.LifecycleFusionSpec{
		LifecycleName:          "auto_loan_payment",
		RequiredDiscriminators: []string{"loan.scheduled"},
		AnchorDiscriminator:    "loan.scheduled",
		AnchorAmountField:      "scheduled_minor",
		TerminalDiscriminator:  "loan.scheduled",
		TerminalAmountField:    "scheduled_minor",
	}
	records, err := fusion.FuseLifecycleEvents(events, spec)
	if err != nil {
		t.Fatalf("fuse 33 events failed: %v", err)
	}
	if len(records) != 1 || len(records[0].CorrelationKeys) != 2 {
		t.Fatalf("expected 1 component with 2 deduplicated keys, got %+v", records)
	}
}
