package kernel

// EffectClass decides what recovery may do with an Operation's effect.
type EffectClass string

// The effect classes.
const (
	RepeatableRead    EffectClass = "repeatable_read"
	IdempotentWrite   EffectClass = "idempotent_write"
	ReconcilableWrite EffectClass = "reconcilable_write"
	NonReplayable     EffectClass = "non_replayable"
)

// State is an Operation's state, read from its journal.
type State string

// The Operation states.
const (
	StateAccepted   State = "accepted"
	StateRunning    State = "running"
	StateWaiting    State = "waiting"
	StateCompleting State = "completing"
	StateSucceeded  State = "succeeded"
	StateFailed     State = "failed"
	StateCancelled  State = "cancelled"
	StateFaulted    State = "faulted"
)

// DefaultRestartLimit is every Operation's restart limit unless its capability lowers it.
const DefaultRestartLimit = 5
