package cli

import (
	"strings"

	"github.com/spf13/pflag"
)

const (
	prescanTableSize = 1024
	prescanMaxLoad   = 768 // 75% load cap before splitting a partition
	prescanSubDepth  = 128
	prescanMaxBits   = 60
	prescanSeed0     = uint64(0x9e3779b97f4a7c15)
)

type seenFlagEntry struct {
	key   dynFlagKey
	count uint8
}

type prescanPart struct {
	prefix uint64
	bits   uint8
}

type repeatedCandidate struct {
	key       dynFlagKey
	secondOcc int
}

type top6Candidates struct {
	items [maxTrackedRepeatedFlags]repeatedCandidate
	len   int
}

func (t *top6Candidates) insert(key dynFlagKey, secondOcc int) {
	for i := 0; i < t.len; i++ {
		if t.items[i].key == key {
			if secondOcc < t.items[i].secondOcc {
				t.items[i].secondOcc = secondOcc
				for j := i; j > 0 && t.items[j].secondOcc < t.items[j-1].secondOcc; j-- {
					t.items[j], t.items[j-1] = t.items[j-1], t.items[j]
				}
			}
			return
		}
	}
	if t.len == maxTrackedRepeatedFlags && secondOcc >= t.items[t.len-1].secondOcc {
		return
	}
	pos := t.len
	if pos == maxTrackedRepeatedFlags {
		pos--
	} else {
		t.len++
	}
	for pos > 0 && secondOcc < t.items[pos-1].secondOcc {
		t.items[pos] = t.items[pos-1]
		pos--
	}
	t.items[pos] = repeatedCandidate{key: key, secondOcc: secondOcc}
}

func hashDynFlagKeySeeded(k dynFlagKey, seed uint64) uint64 {
	h := uint64(14695981039346656037) ^ seed
	if k.long {
		h ^= 1
		h *= 1099511628211
	}
	for i := 0; i < len(k.name); i++ {
		h ^= uint64(k.name[i])
		h *= 1099511628211
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

func isInvalidLongFlagBody(raw string) bool {
	return len(raw) == 0 || raw[0] == '-' || raw[0] == '='
}

func inPrescanPartition(key dynFlagKey, part prescanPart) bool {
	if part.bits == 0 {
		return true
	}
	h := hashDynFlagKeySeeded(key, prescanSeed0)
	return (h & ((uint64(1) << part.bits) - 1)) == part.prefix
}

// collectRepeatedUnknownFlags selects up to maxTrackedRepeatedFlags repeated
// unknown flags ordered strictly by global second-occurrence index across args.
//
// Complexity & invariants:
//   - Single-pass O(N) time when distinct unknown flags U <= 768 (including
//     arbitrary repetitions of <= 768 flags, e.g. 32,768 copies of --label=true).
//   - O(N * (U / 768)) lazily split partitioned stack passes when U > 768, plus
//     a lossless terminal fallback on 60-bit hash or stack-worklist exhaustion.
//   - O(1) fixed stack auxiliary space with 0 per-token heap allocations.
func collectRepeatedUnknownFlags(args []string, known *pflag.FlagSet) repeatedFlagSet {
	out, _ := collectRepeatedUnknownFlagsWithLimitsStats(args, known, prescanMaxLoad, prescanMaxBits)
	return out
}

func collectRepeatedUnknownFlagsWithStats(args []string, known *pflag.FlagSet) (repeatedFlagSet, int) {
	return collectRepeatedUnknownFlagsWithLimitsStats(args, known, prescanMaxLoad, prescanMaxBits)
}

func collectRepeatedUnknownFlagsWithLimits(args []string, known *pflag.FlagSet, maxLoad int, maxBits uint8) repeatedFlagSet {
	out, _ := collectRepeatedUnknownFlagsWithLimitsStats(args, known, maxLoad, maxBits)
	return out
}

func collectRepeatedUnknownFlagsWithLimitsStats(args []string, known *pflag.FlagSet, maxLoad int, maxBits uint8) (repeatedFlagSet, int) {
	if maxLoad <= 0 {
		maxLoad = 1
	}
	if maxLoad > prescanTableSize {
		maxLoad = prescanTableSize
	}

	var table [prescanTableSize]seenFlagEntry
	var globalTop top6Candidates
	var subBuf [prescanSubDepth]prescanPart

	sub := append(subBuf[:0], prescanPart{prefix: 0, bits: 0})
	partitionsScanned := 0

	for len(sub) > 0 {
		part := sub[len(sub)-1]
		sub = sub[:len(sub)-1]
		partitionsScanned++

		partTop, overflow := scanPrescanPartition(args, known, &table, part, maxLoad)
		if !overflow {
			for i := 0; i < partTop.len; i++ {
				globalTop.insert(partTop.items[i].key, partTop.items[i].secondOcc)
			}
			continue
		}
		if part.bits < maxBits && len(sub)+2 <= cap(sub) {
			nextBits := part.bits + 1
			sub = append(sub,
				prescanPart{prefix: part.prefix | (uint64(1) << part.bits), bits: nextBits},
				prescanPart{prefix: part.prefix, bits: nextBits},
			)
			continue
		}
		scanTerminalPartitionLossless(args, known, part, &globalTop)
	}

	var out repeatedFlagSet
	out.len = globalTop.len
	for i := 0; i < globalTop.len; i++ {
		out.keys[i] = globalTop.items[i].key
	}
	return out, partitionsScanned
}

func recordInPartition(
	table *[prescanTableSize]seenFlagEntry,
	distinct *int,
	partTop *top6Candidates,
	part prescanPart,
	maxLoad int,
	key dynFlagKey,
	occIdx int,
) bool {
	h := hashDynFlagKeySeeded(key, prescanSeed0)
	if part.bits > 0 && (h&((uint64(1)<<part.bits)-1)) != part.prefix {
		return true
	}
	base := (h >> part.bits) & (prescanTableSize - 1)
	for p := uint64(0); p < prescanTableSize; p++ {
		idx := (base + p) & (prescanTableSize - 1)
		entry := &table[idx]
		if entry.count == 0 {
			if *distinct >= maxLoad {
				return false
			}
			entry.key = key
			entry.count = 1
			*distinct++
			return true
		}
		if entry.key == key {
			if entry.count == 1 {
				entry.count = 2
				partTop.insert(key, occIdx)
			}
			return true
		}
	}
	return false
}

func scanPrescanPartition(
	args []string,
	known *pflag.FlagSet,
	table *[prescanTableSize]seenFlagEntry,
	part prescanPart,
	maxLoad int,
) (top6Candidates, bool) {
	clear(table[:])
	var partTop top6Candidates
	distinct := 0
	occIdx := 0

	for _, tok := range args {
		if tok == "--" {
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			raw := tok[2:]
			if isInvalidLongFlagBody(raw) {
				continue
			}
			name, _, _ := strings.Cut(raw, "=")
			if known.Lookup(name) == nil {
				if !recordInPartition(table, &distinct, &partTop, part, maxLoad, dynFlagKey{long: true, name: name}, occIdx) {
					return top6Candidates{}, true
				}
				occIdx++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			shortBody, _, hasEq := strings.Cut(tok[1:], "=")
			if len(shortBody) == 1 {
				if known.ShorthandLookup(shortBody) == nil {
					if !recordInPartition(table, &distinct, &partTop, part, maxLoad, dynFlagKey{long: false, name: shortBody}, occIdx) {
						return top6Candidates{}, true
					}
					occIdx++
				}
				continue
			}
			if hasEq {
				continue
			}
			for j := 0; j < len(shortBody); j++ {
				ch := shortBody[j : j+1]
				f := known.ShorthandLookup(ch)
				if f != nil && f.NoOptDefVal == "" && j < len(shortBody)-1 {
					break
				}
				if f == nil {
					if !recordInPartition(table, &distinct, &partTop, part, maxLoad, dynFlagKey{long: false, name: ch}, occIdx) {
						return top6Candidates{}, true
					}
					occIdx++
				}
			}
		}
	}
	return partTop, false
}

// scanTerminalPartitionLossless guarantees zero dropped repeated flags with O(1)
// stack memory even if a partition cannot split further (maxBits or stack cap).
func scanTerminalPartitionLossless(args []string, known *pflag.FlagSet, part prescanPart, globalTop *top6Candidates) {
	occIdx := 0
	for _, tok := range args {
		if globalTop.len == maxTrackedRepeatedFlags && occIdx >= globalTop.items[globalTop.len-1].secondOcc {
			return
		}
		if tok == "--" {
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			raw := tok[2:]
			if isInvalidLongFlagBody(raw) {
				continue
			}
			name, _, _ := strings.Cut(raw, "=")
			if known.Lookup(name) == nil {
				key := dynFlagKey{long: true, name: name}
				if inPrescanPartition(key, part) && countEarlierUnknownOccurrences(args, known, key, occIdx) == 1 {
					globalTop.insert(key, occIdx)
				}
				occIdx++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			shortBody, _, hasEq := strings.Cut(tok[1:], "=")
			if len(shortBody) == 1 {
				if known.ShorthandLookup(shortBody) == nil {
					key := dynFlagKey{long: false, name: shortBody}
					if inPrescanPartition(key, part) && countEarlierUnknownOccurrences(args, known, key, occIdx) == 1 {
						globalTop.insert(key, occIdx)
					}
					occIdx++
				}
				continue
			}
			if hasEq {
				continue
			}
			for j := 0; j < len(shortBody); j++ {
				ch := shortBody[j : j+1]
				f := known.ShorthandLookup(ch)
				if f != nil && f.NoOptDefVal == "" && j < len(shortBody)-1 {
					break
				}
				if f == nil {
					key := dynFlagKey{long: false, name: ch}
					if inPrescanPartition(key, part) && countEarlierUnknownOccurrences(args, known, key, occIdx) == 1 {
						globalTop.insert(key, occIdx)
					}
					occIdx++
				}
			}
		}
	}
}

func countEarlierUnknownOccurrences(args []string, known *pflag.FlagSet, target dynFlagKey, limitOcc int) int {
	earlier := 0
	occIdx := 0
	for _, tok := range args {
		if occIdx >= limitOcc || earlier >= 2 {
			return earlier
		}
		if tok == "--" {
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			raw := tok[2:]
			if isInvalidLongFlagBody(raw) {
				continue
			}
			name, _, _ := strings.Cut(raw, "=")
			if known.Lookup(name) == nil {
				if target.long && name == target.name {
					earlier++
				}
				occIdx++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			shortBody, _, hasEq := strings.Cut(tok[1:], "=")
			if len(shortBody) == 1 {
				if known.ShorthandLookup(shortBody) == nil {
					if !target.long && shortBody == target.name {
						earlier++
					}
					occIdx++
				}
				continue
			}
			if hasEq {
				continue
			}
			for j := 0; j < len(shortBody); j++ {
				if occIdx >= limitOcc || earlier >= 2 {
					return earlier
				}
				ch := shortBody[j : j+1]
				f := known.ShorthandLookup(ch)
				if f != nil && f.NoOptDefVal == "" && j < len(shortBody)-1 {
					break
				}
				if f == nil {
					if !target.long && ch == target.name {
						earlier++
					}
					occIdx++
				}
			}
		}
	}
	return earlier
}
