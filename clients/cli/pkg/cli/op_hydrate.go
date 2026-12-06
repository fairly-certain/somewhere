package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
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

// verbOutput is a settled Result as the verb wrote its output: the members flattened
// beside the envelope, with those the kernel relocated under resultOutputKey put back
// under their own names, where they shadow the envelope's. It is the view for a reader
// that decodes the verb's own document and never the envelope, so that an output member
// named `artifacts`, `state` or `error` reads the same whether swd sent the output
// inline or retained it as evidence. A reader of the envelope (the Operation's error,
// the kernel's evidence refs) reads the Result itself.
func verbOutput(result map[string]any) map[string]any {
	relocated, ok := result[resultOutputKey].(map[string]any)
	if !ok {
		return result
	}
	flat := make(map[string]any, len(result)+len(relocated))
	maps.Copy(flat, result)
	delete(flat, resultOutputKey)
	maps.Copy(flat, relocated)
	return flat
}

// withVerbOutput returns op with its Result replaced by verbOutput's view of it.
func withVerbOutput(op contract.Operation) contract.Operation {
	if op.Result == nil {
		return op
	}
	flat := verbOutput(*op.Result)
	op.Result = &flat
	return op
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

// isReceiptObject reports whether an evidence document is a provider receipt the kernel
// retained beside a Result, which is never a verb's output. It matches the exact document
// bounded_receipt_entry writes (pipeline_settle.rs): `provider`, `native`, `disposition`
// and `observation`, and nothing else, so a verb whose own output names a provider is
// still read.
func isReceiptObject(obj map[string]any) bool {
	if _, named := obj["provider"].(string); !named {
		return false
	}
	if _, has := obj["native"]; !has {
		return false
	}
	return hasOnlyKeys(obj, "provider", "native", "disposition", "observation")
}

// isTruncatedResultObject reports whether an evidence document is the kernel's diagnostic
// copy of a whole Result, which nests the output under `output` beside the envelope. It
// matches the exact document bounded_result_entry writes (pipeline_settle.rs): `state`,
// `summary`, `output`, `error` and `artifacts`, with at most a `kind` beside them.
func isTruncatedResultObject(obj map[string]any) bool {
	if _, nested := obj["output"].(map[string]any); !nested {
		return false
	}
	if _, listed := obj["artifacts"].([]any); !listed {
		return false
	}
	for _, key := range []string{"state", "summary", "error"} {
		if _, has := obj[key]; !has {
			return false
		}
	}
	if kind, has := obj["kind"]; has && kind != "truncated_result" {
		return false
	}
	return hasOnlyKeys(obj, "state", "summary", "output", "error", "artifacts", "kind")
}

func hasOnlyKeys(obj map[string]any, keys ...string) bool {
	for key := range obj {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

// hydrateOperation returns op with its Result rehydrated when swd retained the verb
// output as evidence instead of sending it inline. It is the one implementation every
// reader of a settled Result shares:
//
//   - An `output_artifact` pointer names the output document exactly, and is always read.
//   - Without a pointer, a Result that carries no output at all, or that lacks one of
//     requireKeys, is read from the document the kernel kept for it. That is the first
//     entry of `artifacts` (pipeline.rs inserts a kept read's whole document there), and
//     then the others newest first, as older daemons listed it. The flight recorder, the
//     diagnostic copy of the Result and a provider receipt are never the output, and with
//     requireKeys a document is the output only if it carries every member that is missing.
//
// Only the pointer says for certain which document is the output, so only the pointer is
// followed unasked (see settled); a reader calls this for the pointer-less form when it
// knows its verb answers that way.
//
// A Result that needs no hydration costs no read, and a hydrated one is returned
// unchanged by a second call. When the evidence cannot be read, op comes back untouched
// beside the error, so a caller that must not act on a pointer-only Result fails closed
// and one that only displays the Operation may ignore the error.
func (c daemonClient) hydrateOperation(ctx context.Context, op contract.Operation, requireKeys ...string) (contract.Operation, error) {
	op, pointed, err := c.hydrateOutputPointer(ctx, op)
	if pointed || err != nil || op.Result == nil {
		return op, err
	}
	fields := *op.Result
	rawArtifacts, _ := fields["artifacts"].([]any)
	if len(rawArtifacts) == 0 {
		return op, nil
	}
	var missing []string
	for _, key := range requireKeys {
		if _, has := fields[key]; !has {
			missing = append(missing, key)
		}
	}
	if len(missing) == 0 && (len(requireKeys) > 0 || !resultCarriesNoOutput(fields)) {
		return op, nil
	}
	diagnostic, _ := fields["diagnostic_artifact"].(string)
	order := make([]int, 0, len(rawArtifacts))
	order = append(order, 0)
	for i := len(rawArtifacts) - 1; i > 0; i-- {
		order = append(order, i)
	}
	var firstErr error
	for _, i := range order {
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
		if len(obj) == 0 || isFlightRecorderObject(obj) || isReceiptObject(obj) || isTruncatedResultObject(obj) {
			continue
		}
		if !hasEveryKey(obj, missing) {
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

// hydrateOutputPointer follows a Result's `output_artifact` pointer, the one form in
// which swd names the retained output document exactly. It reports whether the Result
// carried a pointer; with one, a read that fails returns op untouched beside the error.
func (c daemonClient) hydrateOutputPointer(ctx context.Context, op contract.Operation) (contract.Operation, bool, error) {
	if op.Result == nil {
		return op, false, nil
	}
	fields := *op.Result
	ref, _ := fields["output_artifact"].(string)
	if ref == "" {
		return op, false, nil
	}
	obj, err := c.readEvidenceObject(ctx, ref)
	if err != nil {
		return op, true, fmt.Errorf("read output of %s: %w", operationLabel(op), err)
	}
	if len(obj) == 0 {
		// swd retains an output only when it is large. An empty document is not one it
		// wrote as an output, so the pointer stays for the caller to see.
		return op, true, nil
	}
	merged := mergeSpilledOutput(fields, obj)
	op.Result = &merged
	return op, true, nil
}

func hasEveryKey(obj map[string]any, keys []string) bool {
	for _, key := range keys {
		if _, has := obj[key]; !has {
			return false
		}
	}
	return true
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
// it has ended, an output swd still left behind an `output_artifact` pointer (for payloads
// exceeding defaultHydrateMaxBytes, F33 derived_from lineage outputs, or older daemons) is
// hydrated via the evidence View, so every reader of op.Result downstream of a submit,
// lookup, or follow sees the verb's members inline whatever their size. When swd already
// hydrated the output inline via server-side `?hydrate_max_bytes=4194304` on
// POST /v1/intents, GET /v1/intents/{key}, or GET /v1/operations/{id}, output_artifact is
// absent and this fallback costs zero extra requests. It never turns a settled Operation
// into an error: an unreadable evidence document leaves the pointer-only Result in place,
// and a reader that must have the output asks hydrateOperation again and gets the error.
// A client made with withRawResults omits `?hydrate_max_bytes` and skips fallback
// hydration, leaving the journal's own record intact.
//
// It follows the pointer and nothing else. A Result without one lists evidence that may
// be the verb's kept document, a provider receipt or anything else the verb retained,
// and grafting the wrong one into the Result of a command that never asked would be
// worse than leaving it; hydrateOperation reads that form for the readers that ask.
func (c daemonClient) settled(ctx context.Context, op contract.Operation) contract.Operation {
	if c.rawResults || op.Result == nil || !terminal(op.State) {
		return op
	}
	hydrated, _, err := c.hydrateOutputPointer(ctx, op)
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
