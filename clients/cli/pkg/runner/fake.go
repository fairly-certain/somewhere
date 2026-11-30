package runner

import (
	"context"
	"sync"
)

// FakeResult is one queued fake runner response.
type FakeResult struct {
	Result Result
	Err    error
}

// Fake records calls and returns queued responses. It is safe for concurrent tests.
type Fake struct {
	mu        sync.Mutex
	Calls     []Command
	Responses []FakeResult
	Replaced  []Command
}

func (f *Fake) Run(_ context.Context, command Command) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, command)
	if len(f.Responses) == 0 {
		return Result{}, nil
	}
	response := f.Responses[0]
	f.Responses = f.Responses[1:]
	return response.Result, response.Err
}

func (f *Fake) Replace(command Command) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Replaced = append(f.Replaced, command)
	if len(f.Responses) == 0 {
		return nil
	}
	response := f.Responses[0]
	f.Responses = f.Responses[1:]
	return response.Err
}

// Snapshot returns copies of the recorded calls.
func (f *Fake) Snapshot() (calls, replaced []Command) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Command(nil), f.Calls...), append([]Command(nil), f.Replaced...)
}
