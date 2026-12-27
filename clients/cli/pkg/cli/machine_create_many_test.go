package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

const paidOffer = "\n\nNeed more now? Pick one:\n  1. Pay per extra start, from $0.03 each.\n     boat billing extra-starts on"

// fakeStartTime makes the wait for a start limit pass at once and records each wait.
func fakeStartTime(t *testing.T) *[]time.Duration {
	t.Helper()
	var mu sync.Mutex
	now := time.Date(2026, 12, 25, 13, 53, 0, 0, time.UTC)
	slept := &[]time.Duration{}
	previous := startLimitTime
	startLimitTime = startLimitClock{
		now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			now = now.Add(d)
			*slept = append(*slept, d)
			return nil
		},
	}
	t.Cleanup(func() { startLimitTime = previous })
	return slept
}

func childFailed(message string) *contract.ErrorDetail {
	reason := "SW_CHILD_FAILED"
	return &contract.ErrorDetail{Code: contract.ErrorCodeFailed, Reason: &reason, Message: "its machine child ended failed: " + message}
}

// limitStarts refuses the first refusals creates with message.
func limitStarts(f *fakeForged, refusals int, message string) {
	f.lifecycleFailure = func(*contract.Operation) *contract.ErrorDetail {
		if refusals == 0 {
			return nil
		}
		refusals--
		return childFailed(message)
	}
}

func TestMachineCreateWaitsForTheStartLimitAndNeverOffersPaidStarts(t *testing.T) {
	const facts = "You used all 12 sandbox starts included in the last minute.\nNew ones can start again within a minute."
	for name, message := range map[string]string{
		"typed refusal":        "SW_PROVIDER_RATE_LIMITED (create): " + facts,
		"bundle before typing": "SW_PROVIDER_FAILED (create): " + facts + paidOffer,
	} {
		t.Run(name, func(t *testing.T) {
			slept := fakeStartTime(t)
			f := newFakeForged(t)
			limitStarts(f, 2, message)
			stdout, stderr, err := f.run(t, "machine", "create", "web", "--key", "web-key")
			if err != nil || !strings.HasPrefix(stdout, "created web\n") {
				t.Fatalf("stdout=%q err=%v", stdout, err)
			}
			if !slices.Equal(*slept, []time.Duration{startLimitPause, startLimitPause}) {
				t.Fatalf("slept %v", *slept)
			}
			if strings.Count(stderr, "start limit is reached") != 1 || !strings.Contains(stderr, "for up to 5m0s: You used all 12") {
				t.Fatalf("the wait must be said once with its budget:\n%s", stderr)
			}
			if strings.Contains(stderr, "billing") || strings.Contains(stderr, "Pay") {
				t.Fatalf("a paid way round the limit was shown:\n%s", stderr)
			}
			var keys []string
			for _, in := range f.sent {
				keys = append(keys, in.Key)
			}
			if !slices.Equal(keys, []string{"web-key", "web-key.try2", "web-key.try3"}) {
				t.Fatalf("keys %v", keys)
			}

			// The same command again follows the same tries: no new Operation and no wait.
			accepted := f.accepted
			if _, _, err := f.run(t, "machine", "create", "web", "--key", "web-key"); err != nil || f.accepted != accepted || len(*slept) != 2 {
				t.Fatalf("err=%v accepted %d then %d, slept %v", err, accepted, f.accepted, *slept)
			}
		})
	}
}

func TestMachineCreateStopsAtItsStartWait(t *testing.T) {
	minute := "SW_PROVIDER_RATE_LIMITED (create): You used all 12 sandbox starts included in the last minute."
	for name, c := range map[string]struct {
		message string
		args    []string
		tries   int
	}{
		"budget spent":           {minute, []string{"--start-wait", "40s"}, 3},
		"no wait asked for":      {minute, []string{"--start-wait", "0"}, 1},
		"opens after the budget": {"SW_PROVIDER_FAILED (create): You used all 60 sandbox starts included in the last hour.\nNew ones can start again at 13:59 UTC." + paidOffer, nil, 1},
		"long window, no time":   {"SW_PROVIDER_FAILED (create): You used all 300 sandbox starts included in the last day." + paidOffer, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			fakeStartTime(t)
			f := newFakeForged(t)
			limitStarts(f, 100, c.message)
			_, _, err := f.run(t, append([]string{"machine", "create", "web"}, c.args...)...)
			if cliErrorCode(err) != "SW_PROVIDER_RATE_LIMITED" || clierror.ExitCode(err) == 0 {
				t.Fatalf("err=%v", err)
			}
			if strings.Contains(err.Error(), "Pay") {
				t.Fatalf("a paid way round the limit was shown: %v", err)
			}
			if f.accepted != c.tries {
				t.Fatalf("%d tries, want %d", f.accepted, c.tries)
			}
		})
	}
}

// 13:58 is inside the budget, so the wait lasts until then and not a fixed pause.
func TestMachineCreateWaitsUntilTheTimeTheProviderNames(t *testing.T) {
	slept := fakeStartTime(t)
	f := newFakeForged(t)
	limitStarts(f, 1, "SW_PROVIDER_FAILED (create): You used all 60 sandbox starts included in the last hour.\nNew ones can start again at 13:58 UTC."+paidOffer)
	if _, stderr, err := f.run(t, "machine", "create", "web"); err != nil || !strings.Contains(stderr, "trying again at 13:58 UTC") {
		t.Fatalf("stderr=%q err=%v", stderr, err)
	}
	if !slices.Equal(*slept, []time.Duration{5 * time.Minute}) {
		t.Fatalf("slept %v", *slept)
	}
}

func TestMachineCreateDoesNotRetryOtherFailures(t *testing.T) {
	slept := fakeStartTime(t)
	f := newFakeForged(t)
	limitStarts(f, 1, "SW_PROVIDER_RATE_LIMITED (exec): too many commands at once")
	if _, _, err := f.run(t, "machine", "create", "web"); cliErrorCode(err) != "SW_CHILD_FAILED" || f.accepted != 1 || len(*slept) != 0 {
		t.Fatalf("err=%v tries=%d slept=%v", err, f.accepted, *slept)
	}
}

func TestMachineCreateCountMakesEveryMachineAndPacesTheBatch(t *testing.T) {
	fakeStartTime(t)
	f := newFakeForged(t)
	limitStarts(f, 2, "SW_PROVIDER_RATE_LIMITED (create): You used all 12 sandbox starts included in the last minute.")
	stdout, stderr, err := f.run(t, "machine", "create", "sim", "--count", "5")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	slices.Sort(lines)
	if want := []string{"created sim-1", "created sim-2", "created sim-3", "created sim-4", "created sim-5"}; !slices.Equal(lines, want) {
		t.Fatalf("got %q", lines)
	}
	if strings.Count(stderr, "start limit is reached") != 1 {
		t.Fatalf("the batch must say once that it waits:\n%s", stderr)
	}
	if f.accepted != 7 {
		t.Fatalf("%d Operations, want 5 and 2 tried again", f.accepted)
	}
}

// Starts open again for a whole batch at one instant. The creates go out apart, so the first can
// find the limit still shut before every other one has spent a try on it.
func TestAStartLimitLetsWaitingCreatesGoOneAtATime(t *testing.T) {
	fakeStartTime(t)
	pacer := newStartPacer(time.Hour, io.Discard)
	for range 3 { // Nothing is held back before the limit is met.
		if at := startLimitTime.now(); pacer.ready(t.Context()) != nil || !startLimitTime.now().Equal(at) {
			t.Fatal("a create waited with no limit met")
		}
	}
	if err := pacer.limited(childFailedError("SW_PROVIDER_RATE_LIMITED (create): You used all 12 sandbox starts included in the last minute.")); err != nil {
		t.Fatal(err)
	}
	opens := startLimitTime.now().Add(startLimitPause)
	for i := range 3 {
		if err := pacer.ready(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got, want := startLimitTime.now(), opens.Add(time.Duration(i)*startLimitSpacing); !got.Equal(want) {
			t.Fatalf("create %d went at %s, want %s", i, got, want)
		}
	}
}

func childFailedError(message string) error {
	return clierror.New("SW_CHILD_FAILED", childFailed(message).Message)
}

func TestMachineCreateCountNamesTheMachinesThatFailed(t *testing.T) {
	f := newFakeForged(t)
	f.lifecycleFailure = func(op *contract.Operation) *contract.ErrorDetail {
		if name := fmt.Sprint((*op.Arguments)["machine"]); name == "sim-2" {
			return childFailed("SW_MACHINE_EXISTS: sim-2 already exists\n\nmore")
		}
		return nil
	}
	stdout, _, err := f.run(t, "machine", "create", "sim", "--count", "3")
	if cliErrorCode(err) != "SW_MACHINE_CREATE_INCOMPLETE" || !strings.Contains(err.Error(), "1 of 3 machines were not created: sim-2") || clierror.ExitCode(err) == 0 {
		t.Fatalf("err=%v", err)
	}
	if strings.Count(stdout, "\n") != 3 || !strings.Contains(stdout, "failed sim-2: SW_CHILD_FAILED: its machine child ended failed: SW_MACHINE_EXISTS: sim-2 already exists\n") {
		t.Fatalf("stdout=%q", stdout)
	}

	stdout, _, err = f.run(t, "machine", "create", "sim", "--count", "3", "-o", "json")
	var result createManyResult
	if decodeErr := json.Unmarshal([]byte(stdout), &result); decodeErr != nil || err == nil {
		t.Fatalf("stdout=%q decode=%v err=%v", stdout, decodeErr, err)
	}
	if result.Requested != 3 || result.Created != 2 || !slices.Equal(result.Failed, []string{"sim-2"}) || len(result.Machines) != 3 ||
		result.Machines[0].Machine != "sim-1" || result.Machines[1].Error == nil || result.Machines[1].Operation == "" {
		t.Fatalf("result %+v", result)
	}
}

func TestMachineCreateRefusesABadCountOrWait(t *testing.T) {
	f := newFakeForged(t)
	for _, c := range []struct {
		code string
		args []string
	}{
		{"SW_MACHINE_COUNT_INVALID", []string{"--count", "0"}},
		{"SW_MACHINE_COUNT_INVALID", []string{"--count", "101"}},
		{"SW_MACHINE_COUNT_INVALID", []string{"--count", "2", "--plan"}},
		{"SW_MACHINE_START_WAIT_INVALID", []string{"--start-wait", "-1s"}},
	} {
		if _, _, err := f.run(t, append([]string{"machine", "create", "sim"}, c.args...)...); cliErrorCode(err) != c.code {
			t.Errorf("%v: err=%v", c.args, err)
		}
	}
	if len(f.sent) != 0 {
		t.Fatalf("sent %d Intents", len(f.sent))
	}
}

func TestMachineCreateCountDryRunClaimsNoMachine(t *testing.T) {
	f := newFakeForged(t)
	stdout, _, err := f.run(t, "machine", "create", "sim", "--count", "2", "--dry-run", "-o", "json")
	var result createManyResult
	if decodeErr := json.Unmarshal([]byte(stdout), &result); err != nil || decodeErr != nil {
		t.Fatalf("err=%v decode=%v", err, decodeErr)
	}
	if result.Created != 0 || len(result.Failed) != 0 || result.Machines[0].Status != "checked" {
		t.Fatalf("result %+v", result)
	}
}

func TestMachineCreateDoesNotBypassLongStartLimitOnRerun(t *testing.T) {
	fakeStartTime(t)
	f := newFakeForged(t)
	limitStarts(f, 100, "SW_PROVIDER_FAILED (create): You used all 300 sandbox starts included in the last day."+paidOffer)
	if _, _, err := f.run(t, "machine", "create", "web", "--key", "long-key"); cliErrorCode(err) != "SW_PROVIDER_RATE_LIMITED" {
		t.Fatalf("first run err=%v", err)
	}
	if f.accepted != 1 {
		t.Fatalf("first run accepted %d ops, want 1", f.accepted)
	}
	// Re-running with the same --key hits !fresh with limit.long == true and must stop immediately.
	if _, _, err := f.run(t, "machine", "create", "web", "--key", "long-key"); cliErrorCode(err) != "SW_PROVIDER_RATE_LIMITED" {
		t.Fatalf("rerun err=%v", err)
	}
	if f.accepted != 1 {
		t.Fatalf("rerun bypassed long start limit and accepted %d ops, want 1", f.accepted)
	}
}

func TestMachineCreateCountForwardsFromSnapshotAndTTL(t *testing.T) {
	fixedNow := time.Date(2026, 12, 27, 19, 0, 0, 0, time.UTC)
	prevNow := machineCreateNow
	machineCreateNow = func() time.Time { return fixedNow }
	t.Cleanup(func() { machineCreateNow = prevNow })

	f := newFakeForged(t)
	if _, _, err := f.run(t, "machine", "create", "pool", "--count", "2", "--from-snapshot", "snap_pool_1", "--ttl", "1h", "--ttl-fixed"); err != nil {
		t.Fatalf("machine create --count failed: %v", err)
	}
	if len(f.sent) != 2 {
		t.Fatalf("sent %d intents, want 2", len(f.sent))
	}
	for _, in := range f.sent {
		if in.Arguments["from"] != "snap_pool_1" {
			t.Errorf("machine %v: from=%v, want snap_pool_1", in.Arguments["machine"], in.Arguments["from"])
		}
		if in.Arguments["ttl_seconds"] != float64(3600) || in.Arguments["ttl_mode"] != "fixed" || in.Arguments["reap_action"] != "delete" {
			t.Errorf("machine %v: unexpected ttl args %v", in.Arguments["machine"], in.Arguments)
		}
		if _, hasLease := in.Arguments["lease_until"]; hasLease {
			t.Errorf("machine %v: CLI must not compute lease_until: %v", in.Arguments["machine"], in.Arguments)
		}
		if _, hasMeta := in.Arguments["metadata"]; hasMeta {
			t.Errorf("machine %v: CLI must not inject ttl metadata: %v", in.Arguments["machine"], in.Arguments["metadata"])
		}
	}
}

func TestMachineCreateRestoreRateLimitPacingAndBatchJSONError(t *testing.T) {
	t.Run("single from-snapshot create retries restore rate limit", func(t *testing.T) {
		slept := fakeStartTime(t)
		f := newFakeForged(t)
		limitStarts(f, 1, "SW_PROVIDER_RATE_LIMITED (restore): You used all 12 sandbox starts included in the last minute.")
		stdout, _, err := f.run(t, "machine", "create", "restored-1", "--from-snapshot", "snap_1", "--start-wait", "2m")
		if err != nil || !strings.HasPrefix(stdout, "created restored-1\n") {
			t.Fatalf("stdout=%q err=%v", stdout, err)
		}
		if len(*slept) != 1 || (*slept)[0] != startLimitPause {
			t.Fatalf("slept=%v, want [%v]", *slept, startLimitPause)
		}
	})

	t.Run("batch from-snapshot create retries restore rate limit", func(t *testing.T) {
		slept := fakeStartTime(t)
		f := newFakeForged(t)
		limitStarts(f, 1, "SW_PROVIDER_RATE_LIMITED (restore): You used all 12 sandbox starts included in the last minute.")
		if _, _, err := f.run(t, "machine", "create", "restored-pool", "--count", "2", "--from-snapshot", "snap_1", "--start-wait", "2m"); err != nil {
			t.Fatalf("batch restore create failed: %v", err)
		}
		if len(*slept) == 0 {
			t.Fatalf("expected pacer wait on restore rate limit")
		}
	})

	t.Run("typed SW_PROVIDER_RATE_LIMITED without action prefix is recognised", func(t *testing.T) {
		limit, ok := readStartLimit(clierror.New("SW_PROVIDER_RATE_LIMITED", "too many requests"), time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC))
		if !ok || limit.facts != "too many requests" {
			t.Fatalf("readStartLimit = (%+v, %v), want ok=true", limit, ok)
		}
		if _, ok := readStartLimit(clierror.New("SW_PROVIDER_RATE_LIMITED", "SW_PROVIDER_RATE_LIMITED (exec): too many commands"), time.Now()); ok {
			t.Fatal("exec rate limit must not be treated as start limit")
		}
	})

	t.Run("batch partial failure emits single combined JSON error document", func(t *testing.T) {
		fakeStartTime(t)
		f := newFakeForged(t)
		f.lifecycleFailure = func(op *contract.Operation) *contract.ErrorDetail {
			if fmt.Sprint((*op.Arguments)["machine"]) == "part-2" {
				return childFailed("boom on part-2")
			}
			return nil
		}
		stdout, _, err := f.run(t, "machine", "create", "part", "--count", "2", "-o", "json")
		if cliErrorCode(err) != "SW_MACHINE_CREATE_INCOMPLETE" {
			t.Fatalf("err=%v, want SW_MACHINE_CREATE_INCOMPLETE", err)
		}
		dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(stdout)))
		var resp createManyErrorResponse
		if decErr := dec.Decode(&resp); decErr != nil {
			t.Fatalf("invalid combined JSON (%v):\n%s", decErr, stdout)
		}
		var trailing any
		if trailErr := dec.Decode(&trailing); trailErr != io.EOF {
			t.Fatalf("expected single JSON document, trailing err=%v val=%v", trailErr, trailing)
		}
		if len(resp.Machines) != 2 || resp.Created != 1 || len(resp.Failed) != 1 || resp.Failed[0] != "part-2" {
			t.Fatalf("unexpected combined counts/machines: %+v", resp)
		}
		if resp.Error.Reason == nil || *resp.Error.Reason != "SW_MACHINE_CREATE_INCOMPLETE" {
			t.Fatalf("missing structured error.reason: %+v", resp.Error)
		}
		if resp.ContractVersion == 0 || resp.NextCommand == "" {
			t.Fatalf("missing contract_version or next_command: %+v", resp)
		}
	})
}
