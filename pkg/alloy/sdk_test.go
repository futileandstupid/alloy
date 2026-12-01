package alloy_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/futileandstupid/alloy/pkg/alloy"
)

var errExternalModelInvalid = errors.New("external payment model invalid")

type externalBookedRecord struct {
	PaymentID   string `json:"payment_id"`
	Merchant    string `json:"merchant"`
	AmountMinor int64  `json:"amount_minor"`
	BookedAt    string `json:"booked_at"`
}

func (m externalBookedRecord) EventSource() string        { return "partner_portal" }
func (m externalBookedRecord) EventDiscriminator() string { return "payment.booked" }
func (m externalBookedRecord) SchemaVersion() string      { return "1-0-0" }
func (m externalBookedRecord) SourceEventAt() string      { return m.BookedAt }

func (m externalBookedRecord) CorrelationKeys() []alloy.CorrelationKey {
	return []alloy.CorrelationKey{{Namespace: "payment_id", Value: m.PaymentID}}
}

func (m externalBookedRecord) Validate() error {
	if strings.TrimSpace(m.PaymentID) == "" || m.AmountMinor < 0 || len(m.BookedAt) < 20 {
		return errExternalModelInvalid
	}
	return nil
}

func TestGoEngineContractDecodeAndGenericRoundtrip(t *testing.T) {
	unknownBundle := `{"bundle_version":"1-0-0","contracts":[],"rogue_key":true}`
	if _, err := alloy.NewEngineFromJSON(unknownBundle); err == nil {
		t.Fatalf("expected DisallowUnknownFields rejection for rogue_key")
	}

	srcModel := externalBookedRecord{
		PaymentID:   "PMT-77",
		Merchant:    "AT&T Cafe\u0301",
		AmountMinor: 4599,
		BookedAt:    "2026-04-15T10:30:00.000Z",
	}
	coreEv, err := alloy.ToCoreEvent(srcModel, "2026-04-15T10:30:05.000Z")
	if err != nil {
		t.Fatalf("ToCoreEvent failed: %v", err)
	}
	if !strings.Contains(coreEv.Payload, `"merchant":"AT&T Café"`) {
		t.Fatalf("expected raw UTF-8 NFC & unescaped '&' in JCS payload, got %s", coreEv.Payload)
	}

	hydrated, err := alloy.FromCoreEvent[externalBookedRecord](coreEv)
	if err != nil {
		t.Fatalf("FromCoreEvent failed: %v", err)
	}
	if hydrated.Merchant != "AT&T Café" || hydrated.AmountMinor != 4599 {
		t.Fatalf("roundtrip mismatch: %+v", hydrated)
	}

	tampered := coreEv
	tampered.Payload = `{"amount_minor":999999,"booked_at":"2026-04-15T10:30:00.000Z","merchant":"AT&T Café","payment_id":"PMT-77"}`
	if _, err := alloy.FromCoreEvent[externalBookedRecord](tampered); err == nil {
		t.Fatalf("expected content_hash tamper rejection")
	}
}

func TestEngineUnknownRouteQuarantineAndHealth(t *testing.T) {
	bundleJSON := `{
		"bundle_version":"1-0-0",
		"contracts":[{
			"event_source":"partner_portal",
			"event_discriminator":"payment.booked",
			"schema_version":"1-0-0",
			"source_timestamp_field":"source_event_at",
			"qa_sentinel_tokens":["test"],
			"fields":[
				{"field_name":"payment_id","kind":"string","required":true},
				{"field_name":"source_event_at","kind":"utc_timestamp","required":true}
			]
		}]
	}`
	eng, err := alloy.NewEngineFromJSON(bundleJSON)
	if err != nil {
		t.Fatalf("NewEngineFromJSON failed: %v", err)
	}
	unmodeledFrame, err := alloy.FrameWire(
		"rogue_system",
		"mystery.event",
		`{"foo":"bar"}`,
		"2026-04-15T10:30:00.000Z",
	)
	if err != nil {
		t.Fatalf("FrameWire failed: %v", err)
	}
	disp, err := eng.IngestFrame(unmodeledFrame, "2026-04-15T10:30:01.000Z")
	if err != nil || disp.Lane != "malformed_quarantine" || disp.FailureCode != "unknown_stream_contract" {
		t.Fatalf("expected unknown_stream_contract quarantine, got %+v (%v)", disp, err)
	}
	snap, err := alloy.EvaluateHealth("rogue_system", "mystery.event", []alloy.StreamDisposition{disp})
	if err != nil || snap.MalformedQuarantineBps != 10_000 {
		t.Fatalf("expected 10000 malformed bps, got %+v (%v)", snap, err)
	}
}
