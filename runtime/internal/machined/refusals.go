package machined

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// refusalDetailLimit bounds a refusal's retained text in bytes.
const refusalDetailLimit = 1024

// stepRefusal names the resume or suspension step that refused, keeping its
// cause for errors.Is.
type stepRefusal struct {
	step  string
	cause error
}

func (e stepRefusal) Error() string {
	if detail := refusalDetail(e.cause); detail != "" {
		return e.step + ": " + detail
	}
	return e.step
}
func (e stepRefusal) Unwrap() error { return e.cause }

// refusalDetail flattens an error into one bounded line without the generic
// ErrResume and ErrSuspension texts, which the error codes already say.
func refusalDetail(err error) string {
	return flattenRefusal(err, ErrResume, ErrSuspension)
}

// flattenRefusal joins an error's lines into one bounded line, leaving out the
// generic sentinel texts that the response's error code already says.
func flattenRefusal(err error, generic ...error) string {
	if err == nil {
		return ""
	}
	omitted := make([]string, 0, len(generic))
	for _, sentinel := range generic {
		omitted = append(omitted, sentinel.Error())
	}
	parts := []string{}
	for line := range strings.SplitSeq(err.Error(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !slices.Contains(omitted, line) {
			parts = append(parts, line)
		}
	}
	detail := strings.ToValidUTF8(strings.Join(parts, "; "), "?")
	if len(detail) <= refusalDetailLimit {
		return detail
	}
	cut := refusalDetailLimit - len("...")
	for cut > 0 && !utf8.RuneStart(detail[cut]) {
		cut--
	}
	return detail[:cut] + "..."
}

// runtimeStep is one step of a stepped runtime path. Each path declares its
// steps as one closed enum, so every refusal names a step from that set.
type runtimeStep interface {
	String() string
	runtimeStep()
}

// stepFailure keeps the first step that failed and its cause for errors.Is.
type stepFailure struct {
	step  runtimeStep
	cause error
}

func (e *stepFailure) Error() string { return e.step.String() + ": " + e.cause.Error() }
func (e *stepFailure) Unwrap() error { return e.cause }

// failedAt names the step for err. A step named further in keeps precedence,
// so a caller can wrap a whole phase without hiding a more precise step.
func failedAt(step runtimeStep, err error) error {
	if err == nil {
		return nil
	}
	var inner *stepFailure
	if errors.As(err, &inner) {
		return err
	}
	return &stepFailure{step: step, cause: err}
}

// failedStep returns the named step, if any, and the bounded detail of its
// cause without the generic texts that the error code already says.
func failedStep(err error, generic ...error) (string, string) {
	var failure *stepFailure
	if !errors.As(err, &failure) {
		return "", flattenRefusal(err, generic...)
	}
	return failure.step.String(), flattenRefusal(failure.cause, generic...)
}
