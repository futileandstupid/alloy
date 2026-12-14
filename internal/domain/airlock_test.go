package domain_test

import (
	"fmt"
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

func TestFullUAX15NFCAndRFC8785Floats(t *testing.T) {
	nfcPairs := [][2]string{
		{"O\u0308sterreich", "Österreich"},
		{"Mario Rossi\u0300", "Mario Rossì"},
		{"A\u030angstro\u0308m", "Ångström"},
		{"\u212bngstrom", "Ångstrom"},
		{"\u1100\u1161\u11a8", "각"},
	}
	for _, pair := range nfcPairs {
		if got := domain.NormalizeNFCText(pair[0]); got != pair[1] {
			t.Fatalf("NormalizeNFCText(%q) = %q, want %q", pair[0], got, pair[1])
		}
	}

	floatPairs := [][2]string{
		{"1000000.0", "1000000"},
		{"0.00001", "0.00001"},
		{"1e-5", "0.00001"},
		{"1e-7", "1e-7"},
		{"1e20", "100000000000000000000"},
		{"1e21", "1e+21"},
	}
	for _, pair := range floatPairs {
		got, err := domain.CanonicalizeJCS(pair[0])
		if err != nil || got != pair[1] {
			t.Fatalf("CanonicalizeJCS(%s) = %q (%v), want %q", pair[0], got, err, pair[1])
		}
	}
}

func TestQaSentinelOptOutSeparatorsAndExtraBounds(t *testing.T) {
	if domain.IsQaSentinelToken("test_panel_cbc", []string{}) {
		t.Fatalf("expected empty sentinels to disable QA prefix matching")
	}
	if !domain.IsQaSentinelToken("test run 99", []string{"test", "qasmoke"}) {
		t.Fatalf("expected space-separated test prefix to match QA sentinels")
	}

	bundleJSON := `{
		"bundle_version":"1-0-0",
		"contracts":[{
			"event_source":"svc",
			"event_discriminator":"ev.checked",
			"schema_version":"1-0-0",
			"source_timestamp_field":"source_event_at",
			"qa_sentinel_tokens":[],
			"fields":[
				{"field_name":"code","wire_aliases":[],"kind":"string","required":true,"currency_scale":2,"enum_members":[],"enum_aliases":[],"check_qa_sentinel":true,"min_length":3,"max_length":10,"pattern":"^PMT-[0-9]+$"},
				{"field_name":"ccy","wire_aliases":[],"kind":"currency_code","required":true,"currency_scale":2,"enum_members":[],"enum_aliases":[],"check_qa_sentinel":false},
				{"field_name":"dir","wire_aliases":[],"kind":"enum","required":true,"currency_scale":2,"enum_members":["DEBIT"],"enum_aliases":[{"alias_folded":"Debit Payment","canonical_value":"DEBIT"}],"check_qa_sentinel":false},
				{"field_name":"source_event_at","wire_aliases":[],"kind":"utc_timestamp","required":true,"currency_scale":2,"enum_members":[],"enum_aliases":[],"check_qa_sentinel":false}
			]
		}]
	}`
	bundle, err := domain.ParseContractBundleJSON(bundleJSON)
	if err != nil {
		t.Fatalf("parse contract bundle failed: %v", err)
	}
	contract := bundle.Contracts[0]

	var extraBuilder strings.Builder
	extraBuilder.WriteString(`{"code":"PMT-9","ccy":"USD","dir":"Debit Payment","source_event_at":"2026-04-15 13:15:00Z","":"blank"`)
	for i := 0; i < 260; i++ {
		extraBuilder.WriteString(fmt.Sprintf(`,"extra_%03d":%d`, i, i))
	}
	extraBuilder.WriteByte('}')
	okFrame, err := domain.FrameRawWire("svc", "ev.checked", extraBuilder.String(), "2026-04-15T12:00:00.000Z")
	if err != nil {
		t.Fatalf("frame okFrame: %v", err)
	}
	okDisp, err := domain.IngestWireFrame(okFrame, contract, "2026-04-15T12:00:01.000Z")
	if err != nil || okDisp.Lane != "validated" || len(okDisp.Trace.ArchivedExtraFields) != 256 {
		t.Fatalf("expected validated with 256 extras, got lane=%s extras=%d err=%v", okDisp.Lane, len(okDisp.Trace.ArchivedExtraFields), err)
	}
	if okDisp.Trace.ArchivedExtraFields[0].WireKey != "_" {
		t.Fatalf("expected blank extra key normalized to '_', got %q", okDisp.Trace.ArchivedExtraFields[0].WireKey)
	}
}
