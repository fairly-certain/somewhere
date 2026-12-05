package cli

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// resultOutputKey is the Result member under which swd's kernel relocates verb output
// members whose names collide with the Result envelope's own (entry/result.rs).
const resultOutputKey = "_output"

// resultEnvelopeKey reports whether key is one the kernel's Result envelope reserves. A
// verb output member with such a name is carried under resultOutputKey, never beside the
// envelope's own member of that name.
func resultEnvelopeKey(key string) bool {
	switch key {
	case "state", "summary", "artifacts", "error", "last_entry", "sealed",
		"output_artifact", "diagnostic_artifact", resultOutputKey:
		return true
	}
	return false
}

// mergeSpilledOutput rebuilds the Result swd would have sent had the verb output fitted
// inline: the envelope members stay, the output members are flattened beside them, and an
// output member named like an envelope member goes under resultOutputKey, as the kernel
// writes it. The output_artifact pointer is dropped, since its document is inline now and
// a second hydration must read nothing.
func mergeSpilledOutput(envelope, output map[string]any) map[string]any {
	merged := make(map[string]any, len(envelope)+len(output))
	maps.Copy(merged, envelope)
	delete(merged, "output_artifact")
	var relocated map[string]any
	if existing, ok := merged[resultOutputKey].(map[string]any); ok {
		relocated = maps.Clone(existing)
	}
	for key, value := range output {
		if !resultEnvelopeKey(key) {
			merged[key] = value
			continue
		}
		if relocated == nil {
			relocated = make(map[string]any, 1)
		}
		relocated[key] = value
	}
	if len(relocated) > 0 {
		merged[resultOutputKey] = relocated
	}
	return merged
}

// resultCarriesNoOutput reports whether a Result holds only evidence pointers: the shape
// swd leaves when it retained the whole verb output as an evidence document and listed it
// in `artifacts` without an output_artifact pointer.
func resultCarriesNoOutput(fields map[string]any) bool {
	for key := range fields {
		if key != "artifacts" && key != "truncated" && key != "diagnostic_artifact" {
			return false
		}
	}
	return true
}

func isFlightRecorderObject(obj map[string]any) bool {
	if _, has := obj["flight_recorder"]; has {
		return true
	}
	if kind, ok := obj["kind"].(string); ok && strings.EqualFold(strings.TrimSpace(kind), "flight_recorder") {
		return true
	}
	return false
}

// hydrateOperation returns op with its Result rehydrated when swd spilled the verb output
// past the inline budget into evidence. It is the one implementation every reader of a
// settled Result shares:
//
//   - An `output_artifact` pointer names the output document exactly, and is always read.
//   - A Result that carries no output at all, or that lacks one of requireKeys, is read
//     from the newest object in `artifacts` that is neither the flight recorder nor the
//     diagnostic document.
//
// A Result that needs no hydration costs no read, and a hydrated one is returned
// unchanged by a second call. When the evidence cannot be read, op comes back untouched
// beside the error, so a caller that must not act on a pointer-only Result fails closed
// and one that only displays the Operation may ignore the error.
func (c daemonClient) hydrateOperation(ctx context.Context, op contract.Operation, requireKeys ...string) (contract.Operation, error) {
	if op.Result == nil {
		return op, nil
	}
	fields := *op.Result
	if ref, _ := fields["output_artifact"].(string); ref != "" {
		obj, err := c.readEvidenceObject(ctx, ref)
		if err != nil {
			return op, fmt.Errorf("read output of %s: %w", operationLabel(op), err)
		}
		merged := mergeSpilledOutput(fields, obj)
		op.Result = &merged
		return op, nil
	}
	rawArtifacts, _ := fields["artifacts"].([]any)
	if len(rawArtifacts) == 0 {
		return op, nil
	}
	missing := false
	for _, key := range requireKeys {
		if _, has := fields[key]; !has {
			missing = true
			break
		}
	}
	if !missing && (len(requireKeys) > 0 || !resultCarriesNoOutput(fields)) {
		return op, nil
	}
	diagnostic, _ := fields["diagnostic_artifact"].(string)
	var firstErr error
	for i := len(rawArtifacts) - 1; i >= 0; i-- {
		ref, _, _, found := extractArtifactPointer(rawArtifacts[i])
		if !found || ref == diagnostic {
			continue
		}
		obj, err := c.readEvidenceObject(ctx, ref)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(obj) == 0 || isFlightRecorderObject(obj) {
			continue
		}
		merged := mergeSpilledOutput(fields, obj)
		op.Result = &merged
		return op, nil
	}
	if firstErr != nil {
		return op, fmt.Errorf("read output of %s: %w", operationLabel(op), firstErr)
	}
	return op, nil
}

func operationLabel(op contract.Operation) string {
	switch {
	case op.Capability != "" && op.ID != "":
		return op.Capability + " " + op.ID
	case op.Capability != "":
		return op.Capability
	case op.ID != "":
		return op.ID
	}
	return "the Operation"
}

// settled is the client boundary's step for an Operation the daemon just answered: once
// it has ended, its spilled output is hydrated, so every reader of op.Result downstream
// of a submit or a follow sees the verb's members inline whatever their size. It never
// turns a settled Operation into an error: an unreadable evidence document leaves the
// pointer-only Result in place, and a reader that must have the output asks
// hydrateOperation again and gets the error. A client made with withRawResults is left
// the journal's own record.
//
// An output_artifact pointer is read for any ended Operation. The pointer-less form is
// read only for a succeeded one, where the artifacts are the verb's own evidence.
func (c daemonClient) settled(ctx context.Context, op contract.Operation) contract.Operation {
	if c.rawResults || op.Result == nil || !terminal(op.State) {
		return op
	}
	if ref, _ := (*op.Result)["output_artifact"].(string); ref == "" && op.State != contract.OperationStateSucceeded {
		return op
	}
	hydrated, err := c.hydrateOperation(ctx, op)
	if err != nil {
		return op
	}
	return hydrated
}

// withRawResults returns a client whose submits and follows leave a settled Result as the
// journal records it, pointers included: for the commands that render the Operation
// record itself rather than decode a verb's output.
func (c daemonClient) withRawResults() daemonClient {
	c.rawResults = true
	return c
}
