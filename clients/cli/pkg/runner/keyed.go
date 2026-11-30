package runner

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// KeyedReply is one canned answer for Keyed.
type KeyedReply struct {
	Result Result
	Err    error
}

// Keyed is a test runner that answers each command by the longest key its
// command line ("name arg1 arg2 …") starts with, so callers may run commands
// in any order or concurrently. A command no key matches fails, which makes a
// missing stub visible instead of a silent empty success. It is safe for
// concurrent use.
type Keyed struct {
	mu      sync.Mutex
	Replies map[string]KeyedReply
	calls   []Command
}

// Stdout is shorthand for a successful reply with the given output.
func Stdout(text string) KeyedReply { return KeyedReply{Result: Result{Stdout: []byte(text)}} }

// Run records the command and returns the reply for its longest matching key.
func (k *Keyed) Run(_ context.Context, command Command) (Result, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, command)
	line := strings.Join(append([]string{command.Name}, command.Args...), " ")
	best, found := "", false
	for key := range k.Replies {
		if strings.HasPrefix(line, key) && (!found || len(key) > len(best)) {
			best, found = key, true
		}
	}
	if !found {
		return Result{}, fmt.Errorf("runner.Keyed: no reply for %q", line)
	}
	reply := k.Replies[best]
	return reply.Result, reply.Err
}

// Replace records the command and succeeds.
func (k *Keyed) Replace(command Command) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, command)
	return nil
}

// Snapshot returns a copy of the recorded calls.
func (k *Keyed) Snapshot() []Command {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]Command(nil), k.calls...)
}

// Count reports how many recorded calls start with prefix.
func (k *Keyed) Count(prefix string) int {
	count := 0
	for _, call := range k.Snapshot() {
		if strings.HasPrefix(strings.Join(append([]string{call.Name}, call.Args...), " "), prefix) {
			count++
		}
	}
	return count
}
