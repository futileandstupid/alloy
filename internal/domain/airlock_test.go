package domain_test

import (
	"strings"
	"testing"

	"github.com/futileandstupid/alloy/internal/domain"
)

func sampleContract() domain.DatasetContract {
	ns := "payment_id"
	minZero := int64(0)
	maxMinor := int64(1_000_000_000)
	return domain.DatasetContract{
		EventSource:          "loan_servicer",
		EventDiscriminator:   "payment.scheduled",
		SchemaVersion:        "1-0-0",
		SourceTimestampField: "source_event_at",
		QaSentinelTokens:     []string{"test", "qasmoke"},
		Fields: []domain.FieldCoercionSpec{
			{
				FieldName:            "payment_id",
				Kind:                 "string",
				Required:             true,
				WireAliases:          []string{"pmt_id"},
				CorrelationNamespace: &ns,
				CheckQaSentinel:      true,
			},
			{
				FieldName:       "direction",
				Kind:            "enum",
				Required:        true,
				EnumMembers:     []string{"DEBIT", "CREDIT"},
				EnumAliases:     []domain.EnumAliasEntry{{AliasFolded: "debitpayment", CanonicalValue: "DEBIT"}},
				CheckQaSentinel: true,
			},
			{
				FieldName:     "amount_minor",
				Kind:          "minor_units",
				Required:      true,
				WireAliases:   []string{"amt"},
				CurrencyScale: 2,
				MinInt:        &minZero,
				MaxInt:        &maxMinor,
			},
			{
				FieldName: "autopay",
				Kind:      "boolean",
				Required:  true,
			},
			{
				FieldName:   "source_event_at",
				Kind:        "utc_timestamp",
				Required:    true,
				WireAliases: []string{"scheduled_at"},
			},
		},
	}
}

func TestCanonicalizeJCSAndNFCNormalization(t *testing.T) {
	raw := `{"z_merchant": "AT&T Cafe` + "\u0301" + `", "a_amount": 1250}`
	canon, err := domain.CanonicalizeJCS(raw)
	if err != nil {
		t.Fatalf("unexpected jcs error: %v", err)
	}
	expected := `{"a_amount":1250,"z_merchant":"AT&T Café"}`
	if canon != expected {
		t.Fatalf("expected %s, got %s", expected, canon)
	}
}

func TestTier1CoercionAndExtraFieldArchiving(t *testing.T) {
	contract := sampleContract()
	raw := `{"pmt_id":"PMT-100","direction":"Debit Payment","amt":"$1,250.50","autopay":1,"scheduled_at":"04/15/2026","legacy_note":"v1"}`
	frame, err := domain.FrameRawWire("loan_servicer", "payment.scheduled", raw, "2026-04-15T12:00:00.000Z")
	if err != nil {
		t.Fatalf("frame error: %v", err)
	}
	disp, err := domain.IngestWireFrame(frame, contract, "2026-04-15T12:00:01.000Z")
	if err != nil {
		t.Fatalf("ingest error: %v", err)
	}
	if disp.Lane != "validated" || disp.CoreEvent == nil {
		t.Fatalf("expected validated lane, got %s", disp.Lane)
	}
	if !strings.Contains(disp.CoreEvent.Payload, `"amount_minor":125050`) {
		t.Fatalf("unexpected minor units in payload: %s", disp.CoreEvent.Payload)
	}
	if len(disp.Trace.ArchivedExtraFields) != 1 || disp.Trace.ArchivedExtraFields[0].WireKey != "legacy_note" {
		t.Fatalf("expected archived legacy_note, got %+v", disp.Trace.ArchivedExtraFields)
	}
}

func TestQaSentinelAndMalformedQuarantineRouting(t *testing.T) {
	contract := sampleContract()
	qaRaw := `{"payment_id":"TEST_999","direction":"DEBIT","amount_minor":500,"autopay":true,"source_event_at":"2026-04-15T00:00:00.000Z"}`
	qaFrame, err := domain.FrameRawWire("loan_servicer", "payment.scheduled", qaRaw, "2026-04-15T12:00:00.000Z")
	if err != nil {
		t.Fatalf("frame error: %v", err)
	}
	qaDisp, err := domain.IngestWireFrame(qaFrame, contract, "2026-04-15T12:00:01.000Z")
	if err != nil || qaDisp.Lane != "qa_quarantine" {
		t.Fatalf("expected qa_quarantine, got %s (%v)", qaDisp.Lane, err)
	}

	badRaw := `{"payment_id":"PMT-2","direction":"WIRE_REVERSAL","amount_minor":500,"autopay":true,"source_event_at":"2026-04-15T00:00:00.000Z"}`
	badFrame, err := domain.FrameRawWire("loan_servicer", "payment.scheduled", badRaw, "2026-04-15T12:00:00.000Z")
	if err != nil {
		t.Fatalf("frame error: %v", err)
	}
	badDisp, err := domain.IngestWireFrame(badFrame, contract, "2026-04-15T12:00:01.000Z")
	if err != nil || badDisp.Lane != "malformed_quarantine" || badDisp.FailureCode != "unmodeled_enum_token" {
		t.Fatalf("expected unmodeled_enum_token quarantine, got %+v (%v)", badDisp, err)
	}
}
