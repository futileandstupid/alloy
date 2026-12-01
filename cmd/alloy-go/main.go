package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/futileandstupid/alloy/pkg/alloy"
)

var ErrInvalidCLIRequest = errors.New("invalid alloy-go cli command or stdin batch request")

type BatchEvalRequest struct {
	Bundle      alloy.DatasetContractBundle `json:"bundle"`
	Frames      []alloy.RawWireFrame        `json:"frames"`
	ValidatedAt string                      `json:"validated_at"`
	FusionSpec  *alloy.LifecycleFusionSpec  `json:"fusion_spec,omitempty"`
}

func (r BatchEvalRequest) Validate() error {
	if len(strings.TrimSpace(r.ValidatedAt)) < 20 || len(r.Frames) > 10_000 {
		return ErrInvalidCLIRequest
	}
	if err := r.Bundle.Validate(); err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	for _, f := range r.Frames {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("frame: %w", err)
		}
	}
	if r.FusionSpec != nil {
		if err := r.FusionSpec.Validate(); err != nil {
			return fmt.Errorf("fusion spec: %w", err)
		}
	}
	return nil
}

type BatchEvalResponse struct {
	Dispositions []alloy.StreamDisposition    `json:"dispositions"`
	Health       []alloy.StreamHealthSnapshot `json:"health"`
	Fused        []alloy.FusedLifecycleRecord `json:"fused"`
}

func (r BatchEvalResponse) Validate() error {
	if len(r.Dispositions) > 10_000 {
		return ErrInvalidCLIRequest
	}
	return nil
}

func readBoundedStdin(stdin io.Reader) (string, error) {
	limited := io.LimitReader(stdin, 4_194_304)
	var buf bytes.Buffer
	nRead, err := buf.ReadFrom(limited)
	if err != nil || nRead < 0 {
		return "", fmt.Errorf("read bounded stdin: %w", err)
	}
	return buf.String(), nil
}

func decodeBatchEvalRequest(rawInput string) (BatchEvalRequest, error) {
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(rawInput)))
	dec.DisallowUnknownFields()
	var req BatchEvalRequest
	if err := dec.Decode(&req); err != nil {
		return BatchEvalRequest{}, fmt.Errorf("decode batch request: %w", err)
	}
	var trailing struct{}
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return BatchEvalRequest{}, ErrInvalidCLIRequest
	}
	if err := req.Validate(); err != nil {
		return BatchEvalRequest{}, fmt.Errorf("validate request: %w", err)
	}
	return req, nil
}

func executeBatchFrames(
	eng *alloy.Engine,
	req BatchEvalRequest,
) ([]alloy.StreamDisposition, []alloy.CoreEvent, map[string][]alloy.StreamDisposition, error) {
	dispositions := make([]alloy.StreamDisposition, 0, len(req.Frames))
	coreEvents := make([]alloy.CoreEvent, 0, len(req.Frames))
	byRoute := make(map[string][]alloy.StreamDisposition)

	for _, frame := range req.Frames {
		disp, err := eng.IngestFrame(frame, req.ValidatedAt)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("ingest frame: %w", err)
		}
		dispositions = append(dispositions, disp)
		if disp.Lane == "validated" && disp.CoreEvent != nil {
			coreEvents = append(coreEvents, *disp.CoreEvent)
		}
		rk := frame.EventSource + "\x00" + frame.EventDiscriminator
		byRoute[rk] = append(byRoute[rk], disp)
	}
	return dispositions, coreEvents, byRoute, nil
}

func collectRouteHealth(
	contracts []alloy.DatasetContract,
	byRoute map[string][]alloy.StreamDisposition,
) ([]alloy.StreamHealthSnapshot, error) {
	health := make([]alloy.StreamHealthSnapshot, 0, len(byRoute))
	for _, c := range contracts {
		rk := c.EventSource + "\x00" + c.EventDiscriminator
		items, ok := byRoute[rk]
		if !ok {
			continue
		}
		snap, err := alloy.EvaluateHealth(c.EventSource, c.EventDiscriminator, items)
		if err != nil {
			return nil, fmt.Errorf("evaluate health: %w", err)
		}
		health = append(health, snap)
	}
	return health, nil
}

func evaluateStdinBatch(rawInput string) (BatchEvalResponse, error) {
	req, err := decodeBatchEvalRequest(rawInput)
	if err != nil {
		return BatchEvalResponse{}, err
	}
	eng, err := alloy.NewEngine(req.Bundle)
	if err != nil {
		return BatchEvalResponse{}, fmt.Errorf("init engine: %w", err)
	}
	dispositions, coreEvents, byRoute, err := executeBatchFrames(eng, req)
	if err != nil {
		return BatchEvalResponse{}, err
	}
	health, err := collectRouteHealth(req.Bundle.Contracts, byRoute)
	if err != nil {
		return BatchEvalResponse{}, err
	}
	fused := make([]alloy.FusedLifecycleRecord, 0)
	if req.FusionSpec != nil {
		fRes, fErr := alloy.FuseLifecycles(coreEvents, *req.FusionSpec)
		if fErr != nil {
			return BatchEvalResponse{}, fmt.Errorf("fuse lifecycles: %w", fErr)
		}
		fused = fRes
	}
	return BatchEvalResponse{
		Dispositions: dispositions,
		Health:       health,
		Fused:        fused,
	}, nil
}

func writeJSONResponse(stdout io.Writer, resp BatchEvalResponse) error {
	var outBuf bytes.Buffer
	enc := json.NewEncoder(&outBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(resp); err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	n, err := stdout.Write(outBuf.Bytes())
	if err != nil || n < 0 {
		return fmt.Errorf("write stdout: %w", err)
	}
	return nil
}

func writeStderrError(stderr io.Writer, msg string) int {
	n, err := io.WriteString(stderr, msg+"\n")
	if err != nil || n < 0 {
		return 1
	}
	return 1
}

func runCLI(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		n, err := io.WriteString(stdout, "usage: alloy-go [eval-batch | jcs]\n")
		if err != nil || n < 0 {
			return 1
		}
		return 0
	}
	rawIn, err := readBoundedStdin(stdin)
	if err != nil {
		return writeStderrError(stderr, "alloy-go read error")
	}
	if args[0] == "jcs" {
		canon, cErr := alloy.CanonicalizeJCS(rawIn)
		if cErr != nil {
			return writeStderrError(stderr, "alloy-go jcs error")
		}
		n, wErr := io.WriteString(stdout, canon+"\n")
		if wErr != nil || n < 0 {
			return 1
		}
		return 0
	}
	if args[0] != "eval-batch" {
		return 2
	}
	resp, bErr := evaluateStdinBatch(rawIn)
	if bErr != nil {
		return writeStderrError(stderr, "alloy-go batch error")
	}
	if wErr := writeJSONResponse(stdout, resp); wErr != nil {
		return 1
	}
	return 0
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
