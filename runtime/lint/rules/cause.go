//go:build ruleguard

package rules

import "github.com/quasilyte/go-ruleguard/dsl"

// droppedCause finds an `if err != nil` branch that returns a new error made without err,
// so the caller loses the cause (development-loop-plan.md, "Defect classes a static check
// can catch"). It matches only a return directly in the branch whose last result is
// errors.New of a constant or fmt.Errorf whose arguments do not mention err.
func droppedCause(m dsl.Matcher) {
	m.Match(
		`if $*_; err != nil { $*_; return $*_, errors.New($msg); $*_ }`,
		`if $*_; err != nil { $*_; return $*_, errors.New($msg); $*_ } else { $*_ }`,
	).
		Where(m["msg"].Const).
		Report(`cause: the branch drops err; wrap it with fmt.Errorf("...: %w", err)`).
		At(m["msg"])

	m.Match(
		`if $*_; err != nil { $*_; return $*_, fmt.Errorf($format, $*args); $*_ }`,
		`if $*_; err != nil { $*_; return $*_, fmt.Errorf($format, $*args); $*_ } else { $*_ }`,
	).
		Where(!m["args"].Contains(`err`)).
		Report(`cause: the branch drops err; wrap it with fmt.Errorf("...: %w", err)`).
		At(m["format"])
}
