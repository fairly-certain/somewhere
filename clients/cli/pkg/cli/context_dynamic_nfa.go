package cli

import (
	"io"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type dynParseMode uint8

const (
	dynOpt dynParseMode = iota
	dynOptPrevBool
	dynValOther
	dynValCtx
	dynValCfg
	dynValDir
	dynEnd
	dynModeCount
)

const (
	maxTrackedRepeatedFlags = 6
	maxMaskMachines         = 1 << maxTrackedRepeatedFlags
)

type dynFlagKey struct {
	long bool
	name string
}

type repeatedFlagSet struct {
	keys [maxTrackedRepeatedFlags]dynFlagKey
	len  int
}

func (r *repeatedFlagSet) indexOf(k dynFlagKey) int {
	for i := 0; i < r.len; i++ {
		if r.keys[i] == k {
			return i
		}
	}
	return -1
}

// latVal is one coordinate of the flat constant-propagation lattice:
// {latConst(val), latTop}. Unreached slots are tracked by modeSlot.reached.
type latVal struct {
	top bool
	val string
}

func joinLat(a, b latVal) latVal {
	if a.top || b.top || a.val != b.val {
		return latVal{top: true}
	}
	return a
}

type modeSlot struct {
	reached bool
	ctx     latVal
	cfg     latVal
	dir     latVal
}

func (s *modeSlot) merge(in modeSlot) {
	if !in.reached {
		return
	}
	if !s.reached {
		*s = in
		return
	}
	s.ctx = joinLat(s.ctx, in.ctx)
	s.cfg = joinLat(s.cfg, in.cfg)
	s.dir = joinLat(s.dir, in.dir)
}

type maskMachine struct {
	slots   [dynModeCount]modeSlot
	prevKey dynFlagKey
	alive   bool
}

type dynAnalysisResult struct {
	ctx, cfg, dir          string
	eofCtx, eofCfg, eofDir latVal
	eofReached             bool
	maxLiveSlots           int
}

// parseCandidateDynamicFlags runs an exact flat constant-propagation abstract
// domain ([7]modeSlot per arity-pinned machine) over flagsAndArgs for an
// unmounted dynamic registry command.
//
// Complexity & invariants:
//   - Pre-scan (context_dynamic_prescan.go): single-pass O(N) time when distinct
//     unknown flags U <= 768 (including arbitrary repetitions of <= 768 flags),
//     O(N * (U / 768)) partitioned stack passes when U > 768, and a lossless
//     terminal fallback on 60-bit hash exhaustion.
//   - NFA pass: O(N) state transitions over <= 64 arity-pinned masks x 7 modes
//     (<= 448 mode slots total across up to 6 repeated unknown flags).
//   - Space: O(1) fixed stack auxiliary space with 0 per-token heap allocations.
func parseCandidateDynamicFlags(args []string, ancestors []*cobra.Command, target *cobra.Command) (contextVal, configVal, dirVal string) {
	res := analyzeCandidateDynamicFlags(args, ancestors, target)
	return res.ctx, res.cfg, res.dir
}

func candidateDynamicMaxLiveSlots(args []string, ancestors []*cobra.Command, target *cobra.Command) int {
	return analyzeCandidateDynamicFlags(args, ancestors, target).maxLiveSlots
}

func analyzeCandidateDynamicFlags(args []string, ancestors []*cobra.Command, target *cobra.Command) dynAnalysisResult {
	known := pflag.NewFlagSet("known-dynamic", pflag.ContinueOnError)
	known.SetOutput(io.Discard)
	cloneCommandFlags(known, ancestors, target)
	cloneDynamicUniversalFlags(known)
	return analyzeCandidateDynamicFlagsWithKnown(args, known)
}

func analyzeCandidateDynamicFlagsWithKnown(args []string, known *pflag.FlagSet) dynAnalysisResult {
	repeated := collectRepeatedUnknownFlags(args, known)
	numMasks := 1 << repeated.len

	var machinesBuf, nextBuf, fallbackBuf [maxMaskMachines]maskMachine
	machines := machinesBuf[:numMasks]
	next := nextBuf[:numMasks]
	fallback := fallbackBuf[:numMasks]
	for m := 0; m < numMasks; m++ {
		machines[m].alive = true
		machines[m].slots[dynOpt] = modeSlot{reached: true}
	}

	var res dynAnalysisResult
	res.maxLiveSlots = countActiveSlots(machines)

	for _, tok := range args {
		clear(next)
		clear(fallback)
		anyNext := false
		for m := 0; m < numMasks; m++ {
			if !machines[m].alive {
				continue
			}
			var nextPrev dynFlagKey
			stepMaskMachine(machines[m], m, tok, known, &repeated, &next[m].slots, &fallback[m].slots, &nextPrev)
			next[m].prevKey = nextPrev
			if anyModeReached(&next[m].slots) {
				next[m].alive = true
				anyNext = true
			}
			if anyModeReached(&fallback[m].slots) {
				fallback[m].alive = true
			}
		}
		if anyNext {
			machines, next = next, machines
		} else {
			machines, fallback = fallback, machines
		}
		if live := countActiveSlots(machines); live > res.maxLiveSlots {
			res.maxLiveSlots = live
		}
		if ctx, cfg, dir, ok := joinMachines(machines, false); ok {
			applyUnanimousLat(ctx, cfg, dir, &res.ctx, &res.cfg, &res.dir)
		}
	}

	res.eofCtx, res.eofCfg, res.eofDir, res.eofReached = joinMachines(machines, true)
	if res.eofReached {
		applyUnanimousLat(res.eofCtx, res.eofCfg, res.eofDir, &res.ctx, &res.cfg, &res.dir)
	}
	return res
}

func applyUnanimousLat(ctx, cfg, dir latVal, ctxOut, cfgOut, dirOut *string) {
	if !ctx.top {
		*ctxOut = ctx.val
	}
	if !cfg.top {
		*cfgOut = cfg.val
	}
	if !dir.top {
		*dirOut = dir.val
	}
}

func pinnedArity(mask int, repeated *repeatedFlagSet, key dynFlagKey) (pinned bool, isValue bool) {
	bit := repeated.indexOf(key)
	if bit < 0 {
		return false, false
	}
	return true, ((mask >> bit) & 1) == 1
}

// isValidPflagBool matches strconv.ParseBool without allocating *strconv.NumError.
func isValidPflagBool(s string) bool {
	switch s {
	case "1", "t", "T", "true", "TRUE", "True",
		"0", "f", "F", "false", "FALSE", "False":
		return true
	default:
		return false
	}
}

func stepMaskMachine(
	m maskMachine,
	mask int,
	tok string,
	known *pflag.FlagSet,
	repeated *repeatedFlagSet,
	next, fallback *[dynModeCount]modeSlot,
	nextPrevKey *dynFlagKey,
) {
	if s := m.slots[dynEnd]; s.reached {
		next[dynEnd].merge(s)
	}
	if s := m.slots[dynValOther]; s.reached {
		next[dynOpt].merge(s)
	}
	if s := m.slots[dynValCfg]; s.reached {
		ns := s
		ns.cfg = latVal{val: strings.TrimSpace(tok)}
		next[dynOpt].merge(ns)
	}
	if s := m.slots[dynValDir]; s.reached {
		ns := s
		ns.dir = latVal{val: strings.TrimSpace(tok)}
		next[dynOpt].merge(ns)
	}
	if s := m.slots[dynValCtx]; s.reached {
		applySlotDiscoveryValue(s, "context", tok, next, fallback)
	}
	if s := m.slots[dynOpt]; s.reached {
		stepOptSlot(s, dynFlagKey{}, mask, tok, known, repeated, next, fallback, nextPrevKey)
	}
	if s := m.slots[dynOptPrevBool]; s.reached {
		stepOptSlot(s, m.prevKey, mask, tok, known, repeated, next, fallback, nextPrevKey)
	}
}

func dynValModeForFlag(name string) dynParseMode {
	switch name {
	case "context":
		return dynValCtx
	case "config":
		return dynValCfg
	case "dir":
		return dynValDir
	default:
		return dynValOther
	}
}

// isValidDiscoveryContextName matches config.ValidContextName (^[a-z][a-z0-9-]{0,62}$)
// without invoking regexp's sync.Pool so discovery stays allocation-free even under -race.
func isValidDiscoveryContextName(name string) bool {
	if len(name) == 0 || len(name) > 63 {
		return false
	}
	c0 := name[0]
	if c0 < 'a' || c0 > 'z' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func applySlotDiscoveryValue(s modeSlot, name, rawVal string, next, fallback *[dynModeCount]modeSlot) {
	v := strings.TrimSpace(rawVal)
	ns := s
	switch name {
	case "context":
		ns.ctx = latVal{val: v}
		if isValidDiscoveryContextName(v) {
			next[dynOpt].merge(ns)
		} else {
			fallback[dynOpt].merge(ns)
		}
	case "config":
		ns.cfg = latVal{val: v}
		next[dynOpt].merge(ns)
	case "dir":
		ns.dir = latVal{val: v}
		next[dynOpt].merge(ns)
	default:
		next[dynOpt].merge(ns)
	}
}

func stepKnownFlag(s modeSlot, f *pflag.Flag, eqVal string, hasEq bool, next, fallback *[dynModeCount]modeSlot) {
	switch {
	case hasEq:
		applySlotDiscoveryValue(s, f.Name, eqVal, next, fallback)
	case f.NoOptDefVal != "":
		applySlotDiscoveryValue(s, f.Name, f.NoOptDefVal, next, fallback)
	default:
		next[dynValModeForFlag(f.Name)].merge(s)
	}
}

func stepUnknownFlag(
	s modeSlot,
	forcedBoolKey dynFlagKey,
	mask int,
	key dynFlagKey,
	eqVal string,
	hasEq bool,
	repeated *repeatedFlagSet,
	next, fallback *[dynModeCount]modeSlot,
	nextPrevKey *dynFlagKey,
) {
	if pinned, isVal := pinnedArity(mask, repeated, key); pinned {
		if hasEq {
			if !isVal && !isValidPflagBool(eqVal) {
				fallback[dynOpt].merge(s)
				return
			}
			next[dynOpt].merge(s)
			return
		}
		if isVal {
			next[dynValOther].merge(s)
		} else {
			next[dynOpt].merge(s)
		}
		return
	}
	if hasEq {
		next[dynOpt].merge(s)
		return
	}
	*nextPrevKey = key
	next[dynOptPrevBool].merge(s)
	if forcedBoolKey != key {
		next[dynValOther].merge(s)
	}
}

func stepOptSlot(
	s modeSlot,
	forcedBoolKey dynFlagKey,
	mask int,
	tok string,
	known *pflag.FlagSet,
	repeated *repeatedFlagSet,
	next, fallback *[dynModeCount]modeSlot,
	nextPrevKey *dynFlagKey,
) {
	if tok == "--" {
		next[dynEnd].merge(s)
		return
	}
	if strings.HasPrefix(tok, "--") && len(tok) > 2 {
		raw := tok[2:]
		if isInvalidLongFlagBody(raw) {
			fallback[dynOpt].merge(s)
			return
		}
		name, eqVal, hasEq := strings.Cut(raw, "=")
		if f := known.Lookup(name); f != nil {
			stepKnownFlag(s, f, eqVal, hasEq, next, fallback)
			return
		}
		stepUnknownFlag(s, forcedBoolKey, mask, dynFlagKey{long: true, name: name}, eqVal, hasEq, repeated, next, fallback, nextPrevKey)
		return
	}
	if strings.HasPrefix(tok, "-") && len(tok) > 1 {
		shortBody, eqVal, hasEq := strings.Cut(tok[1:], "=")
		if len(shortBody) == 1 {
			if f := known.ShorthandLookup(shortBody); f != nil {
				stepKnownFlag(s, f, eqVal, hasEq, next, fallback)
				return
			}
			stepUnknownFlag(s, forcedBoolKey, mask, dynFlagKey{long: false, name: shortBody}, eqVal, hasEq, repeated, next, fallback, nextPrevKey)
			return
		}
		if len(shortBody) > 1 {
			stepOptShortCluster(s, mask, shortBody, eqVal, hasEq, known, repeated, next, fallback)
			return
		}
	}
	next[dynOpt].merge(s)
}

func stepOptShortCluster(
	s modeSlot,
	mask int,
	shortBody, eqVal string,
	hasEq bool,
	known *pflag.FlagSet,
	repeated *repeatedFlagSet,
	next, fallback *[dynModeCount]modeSlot,
) {
	if hasEq {
		reachedLast := true
		for j := 0; j < len(shortBody)-1; j++ {
			ch := shortBody[j : j+1]
			if f := known.ShorthandLookup(ch); f != nil {
				if f.NoOptDefVal == "" {
					reachedLast = false
					break
				}
				continue
			}
			pinned, isVal := pinnedArity(mask, repeated, dynFlagKey{long: false, name: ch})
			if !pinned {
				next[dynOpt].merge(s)
				return
			}
			if isVal {
				reachedLast = false
				break
			}
		}
		if reachedLast {
			lastCh := shortBody[len(shortBody)-1:]
			if known.ShorthandLookup(lastCh) == nil {
				if pinned, isVal := pinnedArity(mask, repeated, dynFlagKey{long: false, name: lastCh}); pinned && !isVal && !isValidPflagBool(eqVal) {
					fallback[dynOpt].merge(s)
					return
				}
			}
		}
		next[dynOpt].merge(s)
		return
	}

	canStayOpt := false
	canTakeVal := false
	valFlag := ""
	reachedLast := true
	for j := 0; j < len(shortBody)-1; j++ {
		ch := shortBody[j : j+1]
		if f := known.ShorthandLookup(ch); f != nil {
			if f.NoOptDefVal == "" {
				canStayOpt = true
				reachedLast = false
				break
			}
			continue
		}
		if pinned, isVal := pinnedArity(mask, repeated, dynFlagKey{long: false, name: ch}); pinned {
			if isVal {
				canStayOpt = true
				reachedLast = false
				break
			}
			continue
		}
		canStayOpt = true
	}
	if reachedLast {
		lastCh := shortBody[len(shortBody)-1:]
		if last := known.ShorthandLookup(lastCh); last != nil {
			if last.NoOptDefVal == "" {
				canTakeVal = true
				valFlag = last.Name
			} else {
				canStayOpt = true
			}
		} else if pinned, isVal := pinnedArity(mask, repeated, dynFlagKey{long: false, name: lastCh}); pinned {
			if isVal {
				canTakeVal = true
			} else {
				canStayOpt = true
			}
		} else {
			canStayOpt = true
			canTakeVal = true
		}
	}
	if canStayOpt {
		next[dynOpt].merge(s)
	}
	if canTakeVal {
		next[dynValModeForFlag(valFlag)].merge(s)
	}
}

func anyModeReached(slots *[dynModeCount]modeSlot) bool {
	for i := range slots {
		if slots[i].reached {
			return true
		}
	}
	return false
}

func countActiveSlots(machines []maskMachine) int {
	total := 0
	for i := range machines {
		if !machines[i].alive {
			continue
		}
		for m := range machines[i].slots {
			if machines[i].slots[m].reached {
				total++
			}
		}
	}
	return total
}

func joinMachines(machines []maskMachine, acceptingOnly bool) (ctx, cfg, dir latVal, ok bool) {
	var merged modeSlot
	for i := range machines {
		if !machines[i].alive {
			continue
		}
		for mode := dynParseMode(0); mode < dynModeCount; mode++ {
			if acceptingOnly && mode != dynOpt && mode != dynOptPrevBool && mode != dynEnd {
				continue
			}
			merged.merge(machines[i].slots[mode])
		}
	}
	return merged.ctx, merged.cfg, merged.dir, merged.reached
}
