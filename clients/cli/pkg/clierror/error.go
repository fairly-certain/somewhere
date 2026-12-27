// Package clierror defines errors intended for command-line users.
package clierror

import (
	"errors"
	"fmt"
	"strings"
)

// Error carries a stable code, process exit code, optional operation ID, hint, and cause.
type Error struct {
	Code        string
	Message     string
	Operation   string
	Hint        string
	NextCommand string
	Suggestions []string
	Details     any
	Cause       error
	Status      int
	// Quiet marks an outcome the person chose, such as cancelling a picker:
	// the process still exits with Status, but nothing is printed.
	Quiet bool
}

// New constructs a user-facing error with exit status 1.
func New(code, message string) *Error {
	return &Error{Code: code, Message: message, Status: 1}
}

// WithOperation records the Forge Operation ID associated with this error.
func (e *Error) WithOperation(operation string) *Error {
	e.Operation = operation
	return e
}

// WithHint adds an actionable hint.
func (e *Error) WithHint(hint string) *Error {
	e.Hint = hint
	return e
}

// WithNextCommand records a concrete runnable command to resolve or advance this error.
func (e *Error) WithNextCommand(cmd string) *Error {
	e.NextCommand = cmd
	return e
}

// WithSuggestions adds concrete alternatives.
func (e *Error) WithSuggestions(suggestions ...string) *Error {
	e.Suggestions = append(e.Suggestions, suggestions...)
	return e
}

// WithDetails attaches structured refusal context for JSON/YAML callers.
func (e *Error) WithDetails(details any) *Error {
	e.Details = details
	return e
}

// WithCause records an underlying error.
func (e *Error) WithCause(cause error) *Error {
	e.Cause = cause
	return e
}

// WithQuiet marks the error as not worth printing; the exit status still applies.
func (e *Error) WithQuiet() *Error {
	e.Quiet = true
	return e
}

// WithExitCode sets the process exit status.
func (e *Error) WithExitCode(status int) *Error {
	if status > 0 {
		e.Status = status
	}
	return e
}

func (e *Error) Error() string {
	var b strings.Builder
	if e.Code != "" {
		fmt.Fprintf(&b, "%s: ", e.Code)
	}
	b.WriteString(e.Message)
	// A cause that says only the message again, as a daemon's refusal kept as the cause of
	// the error it became does, is not printed twice.
	if e.Cause != nil && e.Cause.Error() != e.Message {
		fmt.Fprintf(&b, ": %v", e.Cause)
	}
	if e.Operation != "" && !strings.Contains(b.String(), e.Operation) {
		fmt.Fprintf(&b, " (operation %s)", e.Operation)
	}
	if e.Hint != "" {
		fmt.Fprintf(&b, "\n\nHint: %s", e.Hint)
	}
	if len(e.Suggestions) > 0 {
		b.WriteString("\n\nTry:")
		for _, suggestion := range e.Suggestions {
			fmt.Fprintf(&b, "\n  %s", suggestion)
		}
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.Cause }

// Coded is the error as a daemon's journal records it (kernel.Coded): its code as the
// reason, its message with its cause where the cause says more, and its hint. An error
// without a code is not coded, so the kernel keeps its generic reason.
func (e *Error) Coded() (reason, message, hint string) {
	message = e.Message
	if e.Cause != nil && e.Cause.Error() != e.Message {
		message += ": " + e.Cause.Error()
	}
	return e.Code, message, e.Hint
}

// ExitCode extracts an intentional process status, defaulting to 1.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var target *Error
	if errors.As(err, &target) && target.Status > 0 {
		return target.Status
	}
	return 1
}

// IsQuiet reports whether err is a quiet clierror that should not be printed.
func IsQuiet(err error) bool {
	var target *Error
	return errors.As(err, &target) && target.Quiet
}

// OperationID extracts the Forge Operation ID recorded on err, if any.
func OperationID(err error) string {
	var target *Error
	if errors.As(err, &target) {
		return target.Operation
	}
	return ""
}
