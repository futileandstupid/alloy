package alloy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/futileandstupid/alloy/internal/domain"
	"github.com/futileandstupid/alloy/internal/fusion"
)

var (
	ErrStreamMismatch = errors.New("core event stream route or major schema version mismatch")
	ErrSDKInputBounds = errors.New("sdk input argument failed validation bounds")
)

type (
	CorrelationKey        = domain.CorrelationKey
	CoreEvent             = domain.CoreEvent
	DatasetContract       = domain.DatasetContract
	DatasetContractBundle = domain.DatasetContractBundle
	RawWireFrame          = domain.RawWireFrame
	StreamDisposition     = domain.StreamDisposition
	StreamHealthSnapshot  = domain.StreamHealthSnapshot
	LifecycleFusionSpec   = fusion.LifecycleFusionSpec
	FusedLifecycleRecord  = fusion.FusedLifecycleRecord
)

type SourceModel interface {
	EventSource() string
	EventDiscriminator() string
	SchemaVersion() string
	SourceEventAt() string
	CorrelationKeys() []CorrelationKey
	Validate() error
}

type Engine struct {
	contracts map[string]DatasetContract
}

func NewEngine(bundle DatasetContractBundle) (*Engine, error) {
	if err := bundle.Validate(); err != nil {
		return nil, fmt.Errorf("validate contract bundle: %w", err)
	}
	index := make(map[string]DatasetContract, len(bundle.Contracts))
	for _, c := range bundle.Contracts {
		route := c.EventSource + "\x00" + c.EventDiscriminator
		index[route] = c
	}
	return &Engine{contracts: index}, nil
}

func NewEngineFromJSON(rawBundleJSON string) (*Engine, error) {
	if len(strings.TrimSpace(rawBundleJSON)) < 2 || len(rawBundleJSON) > 1_048_576 {
		return nil, ErrSDKInputBounds
	}
	bundle, err := domain.ParseContractBundleJSON(rawBundleJSON)
	if err != nil {
		return nil, fmt.Errorf("parse contract bundle: %w", err)
	}
	return NewEngine(bundle)
}

func (e *Engine) IngestFrame(frame RawWireFrame, validatedAt string) (StreamDisposition, error) {
	if err := frame.Validate(); err != nil {
		return StreamDisposition{}, fmt.Errorf("invalid frame: %w", err)
	}
	if len(strings.TrimSpace(validatedAt)) < 20 {
		return StreamDisposition{}, ErrSDKInputBounds
	}
	route := frame.EventSource + "\x00" + frame.EventDiscriminator
	contract, ok := e.contracts[route]
	if !ok {
		fp, err := domain.ComputeErrorFingerprint(
			frame.EventSource,
			frame.EventDiscriminator,
			"1-0-0",
			"unknown_stream_contract",
			[]string{"__route__"},
		)
		if err != nil {
			return StreamDisposition{}, fmt.Errorf("unknown route fingerprint: %w", err)
		}
		fCopy := frame
		return StreamDisposition{
			Lane:             "malformed_quarantine",
			Frame:            &fCopy,
			SchemaVersion:    "1-0-0",
			QuarantinedAt:    validatedAt,
			FailureCode:      "unknown_stream_contract",
			ErrorFingerprint: fp,
			Diagnostics: []domain.FieldDiagnostic{{
				FieldName:   "__route__",
				FailureCode: "unknown_stream_contract",
				RawPreview:  frame.EventSource + ":" + frame.EventDiscriminator,
				Detail:      "No DatasetContract registered for route.",
			}},
			Trace: domain.NormalizationTrace{
				CoercionsApplied:    []domain.AppliedCoercion{},
				ArchivedExtraFields: []domain.ArchivedExtraField{},
			},
		}, nil
	}
	return domain.IngestWireFrame(frame, contract, validatedAt)
}

func ToCoreEvent[T SourceModel](model T, validatedAt string) (CoreEvent, error) {
	if err := model.Validate(); err != nil {
		return CoreEvent{}, fmt.Errorf("validate source model: %w", err)
	}
	if len(strings.TrimSpace(validatedAt)) < 20 {
		return CoreEvent{}, ErrSDKInputBounds
	}
	var rawBuf bytes.Buffer
	enc := json.NewEncoder(&rawBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(model); err != nil {
		return CoreEvent{}, fmt.Errorf("marshal source model: %w", err)
	}
	jcsPayload, err := domain.CanonicalizeJCS(rawBuf.String())
	if err != nil {
		return CoreEvent{}, fmt.Errorf("jcs canonicalize: %w", err)
	}
	cHash, err := domain.Sha256WireDigest(jcsPayload)
	if err != nil {
		return CoreEvent{}, fmt.Errorf("sha256 digest: %w", err)
	}
	cUUID, err := domain.DeriveCoreUUIDv5(model.EventSource(), model.EventDiscriminator(), cHash)
	if err != nil {
		return CoreEvent{}, fmt.Errorf("uuidv5: %w", err)
	}
	ev := CoreEvent{
		CoreUUID:           cUUID,
		ContentHash:        cHash,
		SchemaVersion:      model.SchemaVersion(),
		CoreValidatedAt:    validatedAt,
		SourceEventAt:      model.SourceEventAt(),
		EventDiscriminator: model.EventDiscriminator(),
		EventSource:        model.EventSource(),
		CorrelationKeys:    domain.SortCorrelationKeys(model.CorrelationKeys()),
		Payload:            jcsPayload,
	}
	if err := ev.Validate(); err != nil {
		return CoreEvent{}, fmt.Errorf("validate sealed core event: %w", err)
	}
	return ev, nil
}

func majorModelToken(ver string) string {
	idx := strings.IndexByte(ver, '-')
	if idx <= 0 {
		return ver
	}
	return ver[:idx]
}

func FromCoreEvent[T SourceModel](event CoreEvent) (T, error) {
	var zero T
	if err := event.Validate(); err != nil {
		return zero, fmt.Errorf("validate core event: %w", err)
	}
	if event.EventSource != zero.EventSource() || event.EventDiscriminator != zero.EventDiscriminator() {
		return zero, ErrStreamMismatch
	}
	if majorModelToken(event.SchemaVersion) != majorModelToken(zero.SchemaVersion()) {
		return zero, ErrStreamMismatch
	}
	dec := json.NewDecoder(strings.NewReader(event.Payload))
	dec.DisallowUnknownFields()
	var hydrated T
	if err := dec.Decode(&hydrated); err != nil {
		return zero, fmt.Errorf("decode payload: %w", err)
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return zero, ErrStreamMismatch
	}
	if err := hydrated.Validate(); err != nil {
		return zero, fmt.Errorf("validate hydrated model: %w", err)
	}
	return hydrated, nil
}

func FrameWire(eventSource string, eventDiscriminator string, rawPayload string, ingestedAt string) (RawWireFrame, error) {
	if len(strings.TrimSpace(eventSource)) == 0 || len(strings.TrimSpace(eventDiscriminator)) == 0 ||
		len(rawPayload) == 0 || len(strings.TrimSpace(ingestedAt)) < 20 {
		return RawWireFrame{}, ErrSDKInputBounds
	}
	return domain.FrameRawWire(eventSource, eventDiscriminator, rawPayload, ingestedAt)
}

func CanonicalizeJCS(rawJSON string) (string, error) {
	if len(strings.TrimSpace(rawJSON)) == 0 || len(rawJSON) > 1_048_576 {
		return "", ErrSDKInputBounds
	}
	return domain.CanonicalizeJCS(rawJSON)
}

func EvaluateHealth(eventSource string, eventDiscriminator string, dispositions []StreamDisposition) (StreamHealthSnapshot, error) {
	if len(strings.TrimSpace(eventSource)) == 0 || len(strings.TrimSpace(eventDiscriminator)) == 0 || len(dispositions) > 50_000 {
		return StreamHealthSnapshot{}, ErrSDKInputBounds
	}
	return domain.EvaluateStreamHealth(eventSource, eventDiscriminator, dispositions)
}

func FuseLifecycles(events []CoreEvent, spec LifecycleFusionSpec) ([]FusedLifecycleRecord, error) {
	if len(events) > 10_000 {
		return nil, ErrSDKInputBounds
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("validate spec: %w", err)
	}
	return fusion.FuseLifecycleEvents(events, spec)
}

func ParseFusionSpec(rawJSON string) (LifecycleFusionSpec, error) {
	if len(strings.TrimSpace(rawJSON)) < 2 || len(rawJSON) > 65536 {
		return LifecycleFusionSpec{}, ErrSDKInputBounds
	}
	return fusion.ParseFusionSpecJSON(rawJSON)
}
