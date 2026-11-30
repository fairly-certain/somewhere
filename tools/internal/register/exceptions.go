package register

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ExceptionsFile is the reviewed list of commits that changed a generated index in the same
// commit as an entry or another file, without the trailer, and whose index is what their
// entries generate. It sits beside the lint, in the checks lane, and is compiled in, so the
// list that judges a tree is the one in that tree's own code. A new entry needs the owner's
// approval (docs/contributing/gates.md, "The registers").
const ExceptionsFile = "tools/internal/register/exceptions.json"

// MaxExceptions is the reviewed ceiling. Epoch 0 starts with no exceptions.
const MaxExceptions = 0

// Verified is the one claim an entry may make, which the lint checks again on every run.
const Verified = "index equals generated"

//go:embed exceptions.json
var exceptionsJSON []byte

// Exception is one listed commit. The lint waives only the two rules of form for it, the
// trailer and the other files in the same commit; its index must still be what the entries
// in that commit generate.
type Exception struct {
	Commit   string `json:"commit"`
	Reason   string `json:"reason"`
	Verified string `json:"verified"`
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Exceptions is the reviewed list compiled into the lint.
func Exceptions() ([]Exception, error) { return ParseExceptions(exceptionsJSON) }

// ParseExceptions reads a list and refuses it whole when an entry names a commit by anything
// but its full 40-character SHA-1, has no reason, claims anything but Verified, repeats a
// commit or has an unknown field, or when the list holds more than MaxExceptions entries.
func ParseExceptions(data []byte) ([]Exception, error) {
	return parseExceptions(data, MaxExceptions)
}

func parseExceptions(data []byte, ceiling int) ([]Exception, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var list []Exception
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: %w", ExceptionsFile, err)
	}
	if len(list) > ceiling {
		return nil, fmt.Errorf("%s: %d entries, above the ceiling of %d; a new exception needs the owner's approval and a change to MaxExceptions", ExceptionsFile, len(list), ceiling)
	}
	seen := map[string]bool{}
	for i, e := range list {
		switch {
		case !fullSHA.MatchString(e.Commit):
			return nil, fmt.Errorf("%s: entry %d: commit %q is not a full 40-character lowercase SHA-1; a short one can become ambiguous", ExceptionsFile, i+1, e.Commit)
		case strings.TrimSpace(e.Reason) == "":
			return nil, fmt.Errorf("%s: entry %d (%.9s): no reason", ExceptionsFile, i+1, e.Commit)
		case e.Verified != Verified:
			return nil, fmt.Errorf("%s: entry %d (%.9s): verified is %q; the only claim is %q", ExceptionsFile, i+1, e.Commit, e.Verified, Verified)
		case seen[e.Commit]:
			return nil, fmt.Errorf("%s: entry %d: %s is listed twice", ExceptionsFile, i+1, e.Commit)
		}
		seen[e.Commit] = true
	}
	return list, nil
}

// staleExceptions names each listed commit that is not an ancestor of HEAD. Every tree that
// holds the list descends from the listed commits, so a stale entry is a mistyped SHA or a
// rewritten history: either way the entry must go, so it is a problem, not a warning.
func staleExceptions(r repo, list []Exception) []string {
	var out []string
	for _, e := range list {
		if _, err := r.git("merge-base", "--is-ancestor", e.Commit, "HEAD"); err != nil {
			out = append(out, fmt.Sprintf("%s: %s is not an ancestor of HEAD, so the exception is stale; remove it", ExceptionsFile, e.Commit))
		}
	}
	return out
}
