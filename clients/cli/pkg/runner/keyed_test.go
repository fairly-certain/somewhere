package runner

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestKeyedAnswersByLongestPrefixAndRejectsUnknownCommands(t *testing.T) {
	failure := errors.New("exit 1")
	keyed := &Keyed{Replies: map[string]KeyedReply{
		"git":                Stdout("generic"),
		"git status":         Stdout("status"),
		"git status --short": {Err: failure},
	}}
	for line, want := range map[string]string{"git log": "generic", "git status --porcelain": "status"} {
		fields := strings.Fields(line)
		result, err := keyed.Run(context.Background(), Command{Name: fields[0], Args: fields[1:]})
		if err != nil || string(result.Stdout) != want {
			t.Fatalf("%s: %q %v", line, result.Stdout, err)
		}
	}
	if _, err := keyed.Run(context.Background(), Command{Name: "git", Args: []string{"status", "--short"}}); !errors.Is(err, failure) {
		t.Fatalf("longest key error not returned: %v", err)
	}
	if _, err := keyed.Run(context.Background(), Command{Name: "incus", Args: []string{"list"}}); err == nil || !strings.Contains(err.Error(), `no reply for "incus list"`) {
		t.Fatalf("unknown command: %v", err)
	}
	if keyed.Count("git status") != 2 || len(keyed.Snapshot()) != 4 {
		t.Fatalf("calls=%v", keyed.Snapshot())
	}
}

func TestKeyedIsSafeForConcurrentUse(t *testing.T) {
	keyed := &Keyed{Replies: map[string]KeyedReply{"true": Stdout("")}}
	var wait sync.WaitGroup
	for range 32 {
		wait.Go(func() { _, _ = keyed.Run(context.Background(), Command{Name: "true"}) })
	}
	wait.Wait()
	if keyed.Count("true") != 32 {
		t.Fatalf("calls=%d", keyed.Count("true"))
	}
}
