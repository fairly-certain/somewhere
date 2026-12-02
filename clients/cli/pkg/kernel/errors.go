package kernel

import (
	"fmt"
	"time"
)

// ErrorCode is a contract ErrorCode value.
type ErrorCode string

// The contract's ErrorCode values.
const (
	CodeFailed          ErrorCode = "failed"
	CodeIntentConflict  ErrorCode = "intent-conflict"
	CodeStaleGeneration ErrorCode = "stale-generation"
	CodeLeaseHeld       ErrorCode = "lease-held"
	CodeBudgetExceeded  ErrorCode = "budget-exceeded"
	CodeDecisionDenied  ErrorCode = "decision-denied"
	CodeDecisionPending ErrorCode = "decision-pending"

	CodeAttemptSuperseded     ErrorCode = "attempt-superseded"
	CodeOutcomeUnknown        ErrorCode = "outcome-unknown"
	CodeRestartLimit          ErrorCode = "restart-limit"
	CodeUnknownCapability     ErrorCode = "unknown-capability"
	CodeCapabilityUnsupported ErrorCode = "capability-unsupported"
	CodeAuthorityUnavailable  ErrorCode = "authority-unavailable"
	CodeTimeout               ErrorCode = "timeout"
	CodeNoCompensation        ErrorCode = "no-compensation"
	CodeDelegationExpired     ErrorCode = "delegation-expired"
	CodeDuplicateIdentity     ErrorCode = "duplicate-identity"
	CodeWhenBusyRejected      ErrorCode = "when-busy-rejected"
)

// ActionKind is what a client does with an Action (fixtures decision 10).
type ActionKind string

// The action kinds. Copying text is the fallback when nothing else fits.
const (
	// ActionOperation opens Operation, or submits an Intent for Capability with Arguments.
	ActionOperation ActionKind = "operation"
	// ActionView opens View with Arguments.
	ActionView ActionKind = "view"
	// ActionSettings opens Account's settings.
	ActionSettings ActionKind = "settings"
	// ActionLogin logs in to Account.
	ActionLogin ActionKind = "login"
	// ActionInteraction answers Operation's interaction, the attempt in Arguments.
	ActionInteraction ActionKind = "interaction"
	// ActionCopy copies Args[0].
	ActionCopy ActionKind = "copy"
)

// Action is one thing a person can do about a refusal or a failure: the contract's
// ErrorAction, with the same members. As an evidence packet's next action (agents.md,
// "Evidence packets") it also names the target it acts on, why it is offered, the effect
// class of the Operation it would submit and what must hold first; offering it runs
// nothing.
type Action struct {
	Kind          ActionKind     `json:"kind"`
	Title         string         `json:"title"`
	Args          []string       `json:"args,omitempty"`
	Account       string         `json:"account,omitempty"`
	Capability    string         `json:"capability,omitempty"`
	Operation     string         `json:"operation,omitempty"`
	View          string         `json:"view,omitempty"`
	Arguments     map[string]any `json:"arguments,omitempty"`
	Target        string         `json:"target,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	Effect        EffectClass    `json:"effect,omitempty"`
	Prerequisites []string       `json:"prerequisites,omitempty"`
}

// Error is a typed kernel refusal. Exactly one detail member is set when the code has one.
// Hint says what to do next when the message alone does not, and Actions what a client
// can offer to do it.
type Error struct {
	Code         ErrorCode           `json:"code"`
	Reason       string              `json:"reason"`
	Message      string              `json:"message"`
	Hint         string              `json:"hint,omitempty"`
	Retryable    bool                `json:"retryable,omitempty"`
	RetryAfterMs int64               `json:"retry_after_ms,omitempty"`
	Actions      []Action            `json:"actions,omitempty"`
	Generation   *GenerationMismatch `json:"generation,omitempty"`
	Intent       *IntentConflict     `json:"intent,omitempty"`
	Undo         *UndoRefusal        `json:"undo,omitempty"`
	Identity     *IdentityClaim      `json:"identity,omitempty"`
	WhenBusy     *WhenBusyRefusal    `json:"when_busy,omitempty"`
	Module       *ModuleRefusal      `json:"module,omitempty"`
	Provider     *ProviderRefusal    `json:"provider,omitempty"`
}

// WithRetryable annotates e with retryability metadata from a refusal or wire error payload.
func (e *Error) WithRetryable(retryable bool, retryAfterMs int64) *Error {
	if e == nil {
		return nil
	}
	e.Retryable = retryable
	if retryAfterMs > 0 {
		e.RetryAfterMs = retryAfterMs
	}
	return e
}

// ProviderRefusal is the detail of a provider instance's refusal (compute.Refusal): the
// action it refused, the resource the action concerns and the constraint that rules it
// out, each where the provider names one.
type ProviderRefusal struct {
	Action     string `json:"action,omitempty"`
	Resource   string `json:"resource,omitempty"`
	Constraint string `json:"constraint,omitempty"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s (%s): %s", e.Code, e.Reason, e.Message)
}

// GenerationMismatch is the detail of stale-generation: the subject that no longer
// matches, what it belongs to, the pinned value and the current one.
type GenerationMismatch struct {
	Subject  Subject `json:"subject"`
	ID       string  `json:"id,omitempty"`
	Expected any     `json:"expected"`
	Current  any     `json:"current"`
}

// IntentConflict is the detail of intent-conflict: the same key with another payload.
type IntentConflict struct {
	Key               string `json:"key"`
	ExistingOperation string `json:"existing_operation"`
	ExistingDigest    Digest `json:"existing_digest"`
	ReceivedDigest    Digest `json:"received_digest"`
}

func refuse(code ErrorCode, reason, format string, args ...any) *Error {
	return &Error{Code: code, Reason: reason, Message: fmt.Sprintf(format, args...)}
}

// UndoRefusal is the detail of no-compensation: the Operation undo was asked of, its
// capability, and the effect that remains because nothing declared reverses it.
type UndoRefusal struct {
	Operation       string `json:"operation"`
	Capability      string `json:"capability"`
	RemainingEffect string `json:"remaining_effect"`
}

// IdentityClaim is the detail of duplicate-identity (fixtures decision 32): the daemon ID
// claimed, the authenticated Tailscale identity it is enrolled to, which keeps it, the one
// that presented the claim, and when the claim was quarantined. Quarantined is always true:
// a duplicate claim is held apart and never merged into the holder's record.
type IdentityClaim struct {
	Claimed     string    `json:"claimed"`
	HeldBy      string    `json:"held_by"`
	Presented   string    `json:"presented"`
	Quarantined bool      `json:"quarantined"`
	Since       time.Time `json:"since"`
}

// WhenBusyRefusal is the detail of when-busy-rejected: the running Operation, its
// capability, the when_busy that capability declares (reject when it declares none) and
// the Intent it refused, steer or queue.
type WhenBusyRefusal struct {
	Operation  string   `json:"operation"`
	Capability string   `json:"capability"`
	Declared   WhenBusy `json:"declared"`
	Refused    string   `json:"refused"`
}

// ModuleRefusal is the detail of a bundle, binding or module refusal (fixtures decision
// 42): the capability the refusal concerns, the bundle as id@version and its module state,
// the bundle that already holds a colliding ID, the instances an ambiguous binding could
// resolve to, and the Operations in flight that retain a bundle's recovery handler.
type ModuleRefusal struct {
	Capability string   `json:"capability,omitempty"`
	Bundle     string   `json:"bundle,omitempty"`
	State      string   `json:"state,omitempty"`
	HeldBy     string   `json:"held_by,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
	Operations []string `json:"operations,omitempty"`
}
