package baserefresh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// staleWork refuses the build of one operation as the runtime does when the
// builder storage recipe that operation started under has changed.
type staleWork struct {
	timedWork
	w     *workspace
	stale string
}

func (s *staleWork) build(context.Context) error {
	if s.w.intent.ID == s.stale {
		return fmt.Errorf("builder storage: %w", &machined.RuntimeError{Status: 409, Code: "builder-storage-incomplete", Message: "builder storage is incomplete", Step: "request",
			Detail: "builder storage recipe sha256:" + strings.Repeat("a", 64) + " differs from this runtime's sha256:" + strings.Repeat("b", 64) + "; finish it with the runtime that started it"})
	}
	return nil
}
func (s *staleWork) result(context.Context) (Result, error) { return s.w.result(false), nil }

func TestRefreshResumesByDefaultAndStartsAnewOnlyWhenTheRuntimeSaysItCannotContinue(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	first, second := strings.Repeat("7", 32), strings.Repeat("8", 32)
	ids := []string{first, second}
	created := 0
	var output bytes.Buffer
	service := Service{directory: filepath.Join(directory, "workflow"), output: &output,
		create: func(context.Context, machined.BaseVerificationGate) (intent, error) {
			if created == len(ids) {
				return intent{}, errors.New("no further operation expected")
			}
			created++
			return fixtureIntent(t, directory, ids[created-1]), nil
		},
		work: func(w *workspace) applicationWork { return &staleWork{w: w, stale: first} },
	}

	// A new operation that the runtime refuses this way says to start anew.
	if _, err := service.Run(t.Context(), Options{}); err == nil || !strings.Contains(err.Error(), "cannot continue at build because the runtime's builder storage recipe or profile changed") || !strings.Contains(err.Error(), "--new-operation") || created != 1 {
		t.Fatal("refusal did not name the case", err, created)
	}
	// An explicit resume keeps the retained operation and stops with the case.
	if _, err := service.Run(t.Context(), Options{Resume: true}); err == nil || !strings.Contains(err.Error(), "cannot continue at build") || created != 1 {
		t.Fatal("explicit resume replaced the retained operation", err, created)
	}
	// The default resumes, sees the same refusal and starts one new operation.
	output.Reset()
	result, err := service.Run(t.Context(), Options{})
	if err != nil || created != 2 || result.OperationID != second {
		t.Fatal("default resume did not start anew after the refusal", result, err, created)
	}
	if !strings.Contains(output.String(), "Application base "+first+" cannot continue because the runtime's builder storage recipe or profile changed") || !strings.Contains(output.String(), "starting a new operation.") {
		t.Fatal("the switch to a new operation was not explained", output.String())
	}
}

func TestStaleRetainedWorkNamesEachCaseAndNothingElse(t *testing.T) {
	for _, item := range []struct {
		refusal *machined.RuntimeError
		want    string
	}{
		{&machined.RuntimeError{Code: "reusable-image-rejected", Detail: "Containerfile image sha256:1 runtime sha256:2"}, "the builder image it pins no longer matches the runtime's reusable image recipe"},
		{&machined.RuntimeError{Code: "builder-storage-incomplete", Detail: "builder storage recipe sha256:1 differs from this runtime's sha256:2"}, "builder storage recipe or profile changed"},
		{&machined.RuntimeError{Code: "public-build-conflict", Detail: "review: the plan pins companion sha256:1; this runtime verifies with sha256:2"}, "the companion its plan pins differs from the runtime's"},
		{&machined.RuntimeError{Code: "launch-memory-unavailable", Detail: "committed 84 GiB of 30.5 GiB"}, ""},
	} {
		reason, stale := staleRetainedWork(fmt.Errorf("wrapped: %w", item.refusal))
		if stale != (item.want != "") || !strings.Contains(reason, item.want) {
			t.Fatalf("%s: stale=%t reason=%q", item.refusal.Code, stale, reason)
		}
	}
	if _, stale := staleRetainedWork(errors.New("plain error")); stale {
		t.Fatal("a non-runtime error was taken as stale retained work")
	}
}
