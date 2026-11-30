package machined

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The real Unix client must deliver all retained launch data beyond one message
// without probing guests or changing the historical acknowledgement ordering.
func TestLaunchHistoryUnixReadsBeyondMessageLimit(t *testing.T) {
	r, host := launchHistoryFixture(t, 3, 3<<20)
	expected, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(expected)
	if err != nil || len(encoded) <= 8<<20 {
		t.Fatal("fixture does not exceed the actual protocol bound", len(encoded), err)
	}
	probes, starts := host.observations, host.activations
	client := registryTestClient(t, r)
	defer client.Close()
	actual, err := client.Launches(t.Context())
	if err != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatalf("complete launch history was not delivered: records=%d expected=%d error=%v", len(actual), len(expected), err)
	}
	var legacy []LaunchAttempt
	if err := client.request(t.Context(), http.MethodGet, "/v1/launches", nil, &legacy); err == nil || !strings.Contains(err.Error(), "launch-history-too-large") {
		t.Fatal("legacy endpoint returned an oversized partial response", err)
	}
	if host.observations != probes || host.activations != starts {
		t.Fatal("history retrieval probed or woke guests")
	}
}

func launchHistoryFixture(t *testing.T, count, payloadBytes int) (*Registry, *launchHostDouble) {
	t.Helper()
	r, machine, host, _, _ := canaryRegistry(t)
	t.Cleanup(func() { _ = r.Close() })
	source, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), machine.ID, true, 123); err != nil {
		t.Fatal(err)
	}
	source, err = r.launchAttempt(t.Context(), source.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Distinct stored records represent large retained launch plans. This fixture
	// exercises protocol delivery, not preparation or execution of these plans.
	for i := count; i > 0; i-- {
		item := source
		item.ID = fmt.Sprintf("%032x", i)
		item.RequestID = item.ID
		item.Plan = source.Plan
		item.Plan.ReviewID = item.ID
		item.Plan.BootConfig = map[string]any{"retained_fixture": strings.Repeat("x", payloadBytes)}
		if err := r.saveLaunch(t.Context(), item, true); err != nil {
			t.Fatal(err)
		}
	}

	return r, host
}

func TestLaunchHistoryUnixPagesExcludeLaterInsertions(t *testing.T) {
	r, _ := launchHistoryFixture(t, 70, 0)
	expected, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	var first launchHistoryPage
	if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page", nil, &first); err != nil {
		t.Fatal(err)
	}
	if len(first.Attempts) != 64 || first.Next == "" {
		t.Fatal("history did not bound the first page", len(first.Attempts), first.Next)
	}
	late := expected[0]
	late.ID = fmt.Sprintf("%032x", 71)
	late.RequestID = late.ID
	late.Plan.ReviewID = late.ID
	if err := r.saveLaunch(t.Context(), late, true); err != nil {
		t.Fatal(err)
	}
	actual := append([]LaunchAttempt{}, first.Attempts...)
	cursor := first.Next
	for cursor != "" {
		var page launchHistoryPage
		if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?cursor="+url.QueryEscape(cursor), nil, &page); err != nil {
			t.Fatal(err)
		}
		if page.Through != first.Through {
			t.Fatal("membership fence changed between pages")
		}
		actual = append(actual, page.Attempts...)
		cursor = page.Next
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("later random ID entered the existing history read", len(actual), len(expected))
	}
	fresh, err := client.Launches(t.Context())
	if err != nil || len(fresh) != len(expected)+1 {
		t.Fatal("new read omitted the later launch", len(fresh), err)
	}
	for _, query := range []string{"cursor=not-a-cursor", "cursor=x&cursor=y", "unknown=x"} {
		var page launchHistoryPage
		if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?"+query, nil, &page); err == nil || !strings.Contains(err.Error(), "invalid-launch-history-cursor") {
			t.Fatal("malformed history request accepted", query, err)
		}
	}
}

// secondMachineHistory defines a second machine beside the fixture's and keeps
// count stopped launch records for it, whose IDs sort after the fixture's own.
func secondMachineHistory(t *testing.T, r *Registry, count int) string {
	t.Helper()
	first, err := r.Launches(t.Context())
	if err != nil || len(first) == 0 {
		t.Fatal("the fixture holds no launch", err)
	}
	machine, err := r.Machine(t.Context(), first[0].MachineID)
	if err != nil {
		t.Fatal(err)
	}
	spec := machine.Spec
	spec.Name = "second"
	second, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	id := second.Machine.ID
	if _, err := r.PrepareRootDisk(t.Context(), id, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), id, 123); err != nil {
		t.Fatal(err)
	}
	source, err := r.StartBootstrapCanary(t.Context(), id, strings.Repeat("d", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), id, true, 123); err != nil {
		t.Fatal(err)
	}
	if source, err = r.launchAttempt(t.Context(), source.ID); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= count; i++ {
		item := source
		item.ID = fmt.Sprintf("%032x", 0x100+i)
		item.RequestID = item.ID
		item.Plan.ReviewID = item.ID
		if err := r.saveLaunch(t.Context(), item, true); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// One machine's history holds exactly that machine's records from the whole
// history, in the same order, paged by its own records, and a cursor of one
// read cannot continue another.
func TestLaunchHistoryUnixReadsOneMachine(t *testing.T) {
	r, host := launchHistoryFixture(t, 70, 0)
	second := secondMachineHistory(t, r, 70)
	all, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first := all[0].MachineID
	if first == second {
		first = all[len(all)-1].MachineID
	}
	want := map[string][]LaunchAttempt{}
	for _, attempt := range all {
		want[attempt.MachineID] = append(want[attempt.MachineID], attempt)
	}
	if len(want) != 2 || len(want[first]) != 71 || len(want[second]) != 71 {
		t.Fatal("the fixture does not hold two machines' histories", len(want), len(want[first]), len(want[second]))
	}
	probes, starts := host.observations, host.activations
	client := registryTestClient(t, r)
	defer client.Close()
	status, err := client.Status(t.Context())
	if err != nil || !slices.Contains(status.Capabilities, machineLaunchHistoryCapability) {
		t.Fatal("the runtime does not list one machine's history", err)
	}
	for _, machine := range []string{first, second} {
		actual, err := client.MachineLaunches(t.Context(), machine)
		if err != nil || !reflect.DeepEqual(actual, want[machine]) {
			t.Fatal("one machine's history differs from its records in the whole history", machine, len(actual), err)
		}
	}
	// The whole history's first page is the first machine's alone, so the second's
	// first page shows the filter applies before the page is counted.
	var page launchHistoryPage
	if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?machine="+second, nil, &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Attempts) != 64 || page.Next == "" || !reflect.DeepEqual(page.Attempts, want[second][:64]) {
		t.Fatal("one machine's first page is not its first 64 records", len(page.Attempts), page.Next)
	}
	for _, attempt := range page.Attempts {
		if attempt.MachineID != second {
			t.Fatal("one machine's page holds another machine's record", attempt.ID)
		}
	}
	for _, query := range []string{"cursor=" + url.QueryEscape(page.Next), "cursor=" + url.QueryEscape(page.Next) + "&machine=" + first} {
		var other launchHistoryPage
		if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?"+query, nil, &other); err == nil || !strings.Contains(err.Error(), "invalid-launch-history-cursor") {
			t.Fatal("a cursor of one machine's history continued another read", query, err)
		}
	}
	var unknown launchHistoryPage
	if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?machine="+strings.Repeat("f", 32), nil, &unknown); err != nil || len(unknown.Attempts) != 0 || unknown.Next != "" {
		t.Fatal("an unknown machine's history is not empty", len(unknown.Attempts), unknown.Next, err)
	}
	for _, query := range []string{"machine=", "machine=x", "machine=" + strings.ToUpper(first), "machine=" + first + "&machine=" + second} {
		var refused launchHistoryPage
		code := "invalid-launch-history-machine"
		if strings.Count(query, "machine=") > 1 {
			code = "invalid-launch-history-cursor"
		}
		if err := client.request(t.Context(), http.MethodGet, "/v1/launches/page?"+query, nil, &refused); err == nil || !strings.Contains(err.Error(), code) {
			t.Fatal("a malformed machine was accepted", query, err)
		}
	}
	if _, err := client.MachineLaunches(t.Context(), "not-a-machine"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatal("the client sent a malformed machine", err)
	}
	if host.observations != probes || host.activations != starts {
		t.Fatal("one machine's history probed or woke guests")
	}
}

// A runtime without machine-launch-history serves the whole history, which the
// client filters; a runtime that answers another machine's record is refused.
func TestMachineLaunchHistoryClientFallsBackAndRejectsAnotherMachine(t *testing.T) {
	r, _ := launchHistoryFixture(t, 70, 0)
	second := secondMachineHistory(t, r, 3)
	all, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var want []LaunchAttempt
	for _, attempt := range all {
		if attempt.MachineID == second {
			want = append(want, attempt)
		}
	}
	for _, kind := range []string{"older-runtime", "another-machine"} {
		t.Run(kind, func(t *testing.T) {
			client := registryTestClient(t, r)
			defer client.Close()
			filtered := 0
			client.http.Transport = runtimeResponseTransport{base: client.http.Transport, change: func(q *http.Request, response *http.Response) error {
				if q.URL.Path == "/v1/status" && kind == "older-runtime" {
					var status Status
					if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
						return err
					}
					status.Capabilities = slices.DeleteFunc(status.Capabilities, func(c string) bool { return c == machineLaunchHistoryCapability })
					return replaceRuntimeResponse(response, status)
				}
				if q.URL.Path != "/v1/launches/page" || !q.URL.Query().Has("machine") {
					return nil
				}
				filtered++
				var page launchHistoryPage
				if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
					return err
				}
				page.Attempts[0].MachineID = strings.Repeat("e", 32)
				return replaceRuntimeResponse(response, page)
			}}
			actual, err := client.MachineLaunches(t.Context(), second)
			if kind == "older-runtime" {
				if err != nil || filtered != 0 || !reflect.DeepEqual(actual, want) {
					t.Fatal("the fallback differs from the machine's records", len(actual), filtered, err)
				}
			} else if err == nil || actual != nil || filtered != 1 {
				t.Fatal("the client returned another machine's record", len(actual), err)
			}
		})
	}
}

type runtimeResponseTransport struct {
	base   http.RoundTripper
	change func(*http.Request, *http.Response) error
}

func (h runtimeResponseTransport) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := h.base.RoundTrip(q)
	if err != nil {
		return nil, err
	}
	if err := h.change(q, response); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	return response, nil
}
func replaceRuntimeResponse(response *http.Response, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(raw))
	response.ContentLength = int64(len(raw))
	return nil
}
func TestLaunchHistoryClientRejectsChangedFenceAndSupportsLegacyRuntime(t *testing.T) {
	r, _ := launchHistoryFixture(t, 70, 0)
	for _, kind := range []string{"legacy", "changed-fence", "non-advancing-cursor"} {
		t.Run(kind, func(t *testing.T) {
			client := registryTestClient(t, r)
			defer client.Close()
			pages := 0
			client.http.Transport = runtimeResponseTransport{base: client.http.Transport, change: func(q *http.Request, response *http.Response) error {
				if q.URL.Path == "/v1/status" && kind == "legacy" {
					var status Status
					if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
						return err
					}
					status.Capabilities = nil
					return replaceRuntimeResponse(response, status)
				}
				if q.URL.Path != "/v1/launches/page" {
					return nil
				}
				pages++
				if kind == "legacy" {
					t.Error("legacy runtime received a paging request")
				}
				if pages == 2 {
					var page launchHistoryPage
					if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
						return err
					}
					if kind == "changed-fence" {
						page.Through++
					} else {
						page.Next = q.URL.Query().Get("cursor")
					}
					return replaceRuntimeResponse(response, page)
				}
				return nil
			}}
			actual, err := client.Launches(t.Context())
			if kind == "legacy" {
				if err != nil || len(actual) != 71 || pages != 0 {
					t.Fatal("legacy history compatibility lost", len(actual), pages, err)
				}
			} else if err == nil || actual != nil {
				t.Fatal("client returned partial or inconsistent history", len(actual), err)
			}
		})
	}
}

func TestLaunchHistoryRejectsOneOversizedRecord(t *testing.T) {
	r, _ := launchHistoryFixture(t, 1, 0)
	attempt, err := r.launchAttempt(t.Context(), fmt.Sprintf("%032x", 1))
	if err != nil {
		t.Fatal(err)
	}
	// JSON escaping makes encoded bytes larger than the source string.
	attempt.Plan.BootConfig = map[string]any{"escaped": strings.Repeat(">", 2<<20)}
	if err := r.saveLaunch(t.Context(), attempt, false); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	if items, err := client.Launches(t.Context()); err == nil || items != nil || !strings.Contains(err.Error(), "launch-history-record-too-large") {
		t.Fatal("single oversized record returned partial history", len(items), err)
	}
}

// The same retained row reaches lifecycle decisions, private file reads and
// passive observations through different entry points. Each must bind the
// payload to SQL before filtering by owner, acknowledging or probing a unit.
func TestLaunchIdentityDriftCannotReachReadersOrLifecycleEffects(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"id", "actor", "request", "stage", "root", "unexpected-network", "removed-network", "changed-network"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			network := field == "removed-network" || field == "changed-network"
			var r *Registry
			var machine Machine
			var host *launchHostDouble
			if network {
				r, machine, host, _, _, _, _ = networkedCanaryRegistry(t)
			} else {
				r, machine, host, _, _ = canaryRegistry(t)
			}
			defer func() { _ = r.Close() }()
			source, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, network)
			if err != nil {
				t.Fatal(err)
			}
			changed := source
			switch field {
			case "id":
				changed.ID = strings.Repeat("e", 32)
			case "actor":
				changed.ActorUID++
			case "request":
				changed.RequestID = strings.Repeat("e", 32)
			case "stage":
				changed.Stage = "stopped"
			case "root":
				changed.Plan.Root.ID = strings.Repeat("e", 32)
			case "unexpected-network":
				changed.Plan.Network = &LaunchNetwork{Lease: NetworkLease{ID: strings.Repeat("e", 32)}}
			case "removed-network":
				changed.Plan.Network = nil
			case "changed-network":
				attachment := *source.Plan.Network
				attachment.Lease.ID = strings.Repeat("e", 32)
				changed.Plan.Network = &attachment
			}
			raw, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=? WHERE id=?", raw, source.ID); err != nil {
				t.Fatal(err)
			}
			probes, starts := host.observations, host.activations
			client := registryTestClient(t, r)
			defer client.Close()
			if _, err := client.Launches(t.Context()); err == nil {
				t.Fatal("Unix history accepted inconsistent retained ownership")
			}
			if _, err := r.launchAttempt(t.Context(), source.ID); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("direct lifecycle read accepted inconsistent ownership", err)
			}
			if _, err := client.BootLog(t.Context(), source.ID); err == nil {
				t.Fatal("private boot log contacted a generation from an inconsistent row")
			}
			if _, err := client.ObserveMachines(t.Context()); err == nil {
				t.Fatal("observations probed a generation from an inconsistent row")
			}
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, source.RequestID, 123, network); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("start replay acknowledged or repaired an inconsistent row", err)
			}
			if probes != host.observations || starts != host.activations {
				t.Fatal("rejected ownership drift reached native probes or activations")
			}
			var after []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM launch_attempts WHERE id=?", source.ID).Scan(&after); err != nil || !bytes.Equal(after, raw) {
				t.Fatal("rejected reads or replay rewrote retained evidence", err)
			}
		})
	}
}
