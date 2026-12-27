package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// bundleHelloRunner is the runner used by the pre-flip clean-env bundle hello gate.
var bundleHelloRunner runner.Runner = runner.ExecRunner{}

// verifyInstallConformanceReport strictly verifies a conformance report (matching Rust
// daemon/extensions/src/class.rs::verify_conformance_report and sw-conform's report.rs)
// before install.json may record its digest. Rejects invalid JSON, trailing tokens,
// summary-only reports, empty check sections, failed/skipped/incomplete reports,
// conflicting multi-key status objects, mismatched counts, mismatched executable SHA-256,
// mismatched generation, or mismatched bundle ID.
func verifyInstallConformanceReport(reportBytes []byte, expectedBundle, expectedGen, expectedExeSHA string) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(reportBytes))
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", fmt.Errorf("conformance.json is not a valid JSON object: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "", fmt.Errorf("conformance.json contains trailing JSON data")
	}
	if raw == nil {
		return "", fmt.Errorf("conformance.json is null")
	}

	var report struct {
		Bundle           string `json:"bundle"`
		Generation       string `json:"generation"`
		ExecutableSHA256 string `json:"executable_sha256"`
		Passed           *bool  `json:"passed"`
		Counts           *struct {
			Passed      *int `json:"passed"`
			Failed      *int `json:"failed"`
			Skipped     *int `json:"skipped"`
			NotDeclared *int `json:"not_declared"`
		} `json:"counts"`
		Lines []struct {
			Line  string `json:"line"`
			Parts []struct {
				Part    string `json:"part"`
				Outcome string `json:"outcome"`
			} `json:"parts"`
		} `json:"lines"`
		Checks  json.RawMessage `json:"checks"`
		Results json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		return "", fmt.Errorf("conformance.json failed strict decode: %w", err)
	}

	wantExe := strings.ToLower(strings.TrimSpace(expectedExeSHA))
	if !isLowerHex64(wantExe) {
		return "", fmt.Errorf("expected executable sha256 %q is invalid", expectedExeSHA)
	}
	if strings.TrimSpace(report.ExecutableSHA256) != wantExe {
		return "", fmt.Errorf("conformance executable_sha256 %q does not match installed %q", report.ExecutableSHA256, wantExe)
	}
	if strings.TrimSpace(report.Generation) != strings.TrimSpace(expectedGen) {
		return "", fmt.Errorf("conformance generation %q does not match installed %q", report.Generation, expectedGen)
	}
	if _, hasBundle := raw["bundle"]; hasBundle && strings.TrimSpace(report.Bundle) != strings.TrimSpace(expectedBundle) {
		return "", fmt.Errorf("conformance bundle %q does not match installed %q", report.Bundle, expectedBundle)
	}
	if _, hasPassed := raw["passed"]; hasPassed {
		if report.Passed == nil || !*report.Passed {
			return "", fmt.Errorf("conformance report passed must be true")
		}
	}
	if report.Counts == nil || report.Counts.Passed == nil || report.Counts.Failed == nil || report.Counts.Skipped == nil {
		return "", fmt.Errorf("conformance report is incomplete: missing counts.passed, counts.failed, or counts.skipped")
	}
	if *report.Counts.Failed != 0 || *report.Counts.Skipped != 0 {
		return "", fmt.Errorf("conformance report has %d failed and %d skipped", *report.Counts.Failed, *report.Counts.Skipped)
	}
	if *report.Counts.Passed <= 0 {
		return "", fmt.Errorf("conformance report recorded 0 passed checks")
	}

	var hasConcreteSection bool
	var tallyPassed, tallyUndeclared int

	if _, hasLines := raw["lines"]; hasLines {
		if len(report.Lines) == 0 {
			return "", fmt.Errorf("conformance report lines array is empty")
		}
		hasConcreteSection = true
		for _, line := range report.Lines {
			if len(line.Parts) == 0 {
				return "", fmt.Errorf("conformance line %q has no parts", line.Line)
			}
			for _, part := range line.Parts {
				switch part.Outcome {
				case "pass":
					tallyPassed++
				case "fail":
					return "", fmt.Errorf("conformance check %s/%s failed", line.Line, part.Part)
				case "skip":
					return "", fmt.Errorf("conformance check %s/%s was skipped", line.Line, part.Part)
				case "not declared":
					tallyUndeclared++
				default:
					return "", fmt.Errorf("conformance check %s/%s has invalid outcome %q", line.Line, part.Part, part.Outcome)
				}
			}
		}
		if report.Counts.NotDeclared != nil && tallyUndeclared != *report.Counts.NotDeclared {
			return "", fmt.Errorf("conformance counts.not_declared=%d does not match lines (%d)", *report.Counts.NotDeclared, tallyUndeclared)
		}
	}

	for _, section := range []struct {
		name string
		data json.RawMessage
	}{
		{name: "checks", data: report.Checks},
		{name: "results", data: report.Results},
	} {
		if _, present := raw[section.name]; !present {
			continue
		}
		count, err := verifyChecksField(section.name, section.data)
		if err != nil {
			return "", err
		}
		hasConcreteSection = true
		tallyPassed += count
	}

	if !hasConcreteSection {
		return "", fmt.Errorf("conformance report must contain at least one non-empty lines, checks, or results section")
	}
	if tallyPassed == 0 {
		return "", fmt.Errorf("conformance report contains 0 concrete passed checks")
	}
	if tallyPassed != *report.Counts.Passed {
		return "", fmt.Errorf("conformance counts.passed=%d does not match concrete passing checks (%d)", *report.Counts.Passed, tallyPassed)
	}

	sum := sha256.Sum256(reportBytes)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func verifyChecksField(fieldName string, checksRaw json.RawMessage) (int, error) {
	trimmed := bytes.TrimSpace(checksRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("conformance %s field is empty", fieldName)
	}
	if trimmed[0] != '[' {
		return 0, fmt.Errorf("conformance %s field must be a JSON array", fieldName)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil || len(arr) == 0 {
		return 0, fmt.Errorf("conformance %s array must be non-empty", fieldName)
	}
	for i, item := range arr {
		if err := verifySingleCheckResult(fmt.Sprintf("%s[%d]", fieldName, i), item); err != nil {
			return 0, err
		}
	}
	return len(arr), nil
}

func verifySingleCheckResult(label string, item json.RawMessage) error {
	var b bool
	if json.Unmarshal(item, &b) == nil {
		if !b {
			return fmt.Errorf("conformance %s did not pass", label)
		}
		return nil
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(item, &rawObj); err != nil || rawObj == nil {
		return fmt.Errorf("conformance %s is invalid", label)
	}
	sawStatus := false
	for _, key := range []string{"passed", "ok"} {
		val, present := rawObj[key]
		if !present {
			continue
		}
		sawStatus = true
		var flag bool
		if err := json.Unmarshal(val, &flag); err != nil || !flag {
			return fmt.Errorf("conformance %s failed (%s must be true)", label, key)
		}
	}
	for _, key := range []string{"status", "outcome", "result"} {
		val, present := rawObj[key]
		if !present {
			continue
		}
		sawStatus = true
		var s string
		if err := json.Unmarshal(val, &s); err != nil || s != "pass" {
			return fmt.Errorf("conformance %s has non-passing %s %s", label, key, strings.TrimSpace(string(val)))
		}
	}
	if !sawStatus {
		return fmt.Errorf("conformance %s is missing pass status", label)
	}
	return nil
}
