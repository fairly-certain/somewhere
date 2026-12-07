package fleetview

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type contextCaptureActor struct {
	gotContext string
	gotHost    string
	gotMachine string
	gotAction  string
	gotPID     int
}

func (a *contextCaptureActor) ActOn(ctx context.Context, host, machine, action string, pid int) (ActionResult, error) {
	a.gotContext = ActionContextFrom(ctx)
	a.gotHost = host
	a.gotMachine = machine
	a.gotAction = action
	a.gotPID = pid
	return ActionResult{Host: host, Machine: machine, Action: action, PID: pid, State: "running", Changed: true}, nil
}

type staticFleetSnapshotter struct {
	snap Snapshot
}

func (s staticFleetSnapshotter) Snapshot(context.Context) (Snapshot, error) {
	return s.snap, nil
}

func TestMultiWorkspaceDashboardRendersFilterBadgesAndForwardsActionContext(t *testing.T) {
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	snap := Snapshot{
		GeneratedAt: now,
		Hosts: []Host{
			{
				Name:   "dev-linux",
				Local:  true,
				Status: StatusOK,
				Machines: []Machine{
					{Name: "int-9709", Provider: "firecracker", Context: "default", State: "stopped"},
					{Name: "int-9758", Provider: "firecracker", Context: "vsware", State: "running", Stuck: true, StuckFor: "2m"},
				},
			},
		},
	}
	snap.Issues = DeriveIssues(snap, nil)
	if len(snap.Issues) != 1 || snap.Issues[0].Context != "vsware" {
		t.Fatalf("expected stuck issue to carry vsware context, got %+v", snap.Issues)
	}

	actor := &contextCaptureActor{}
	srv, err := New(Options{
		Fleet:   staticFleetSnapshotter{snap: snap},
		Actions: actor,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	// Render fragment and verify workspace filter pills, context badges, and data-context attributes.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/fragment/fleet?refresh=1", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fragment status = %d, body = %s", rec.Code, rec.Body.String())
	}
	html := rec.Body.String()
	for _, want := range []string{
		`class="workspace-filter"`,
		`data-workspace-filter=""`,
		`data-workspace-filter="default"`,
		`data-workspace-filter="vsware"`,
		`<tr data-context="vsware">`,
		`data-context="vsware" data-action="sleep"`,
		`<li data-context="vsware">`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("fragment HTML missing %q\n%s", want, html)
		}
	}

	// Action POST forwards X-Sw-Context through ActionContextFrom.
	post := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/hosts/dev-linux/machines/firecracker%2Fint-9758/sleep", nil)
	post.Header.Set("X-Sw-Action", "1")
	post.Header.Set("X-Sw-Context", "vsware")
	postRec := httptest.NewRecorder()
	srv.ServeHTTP(postRec, post)
	if postRec.Code != http.StatusOK {
		t.Fatalf("action status = %d, body = %s", postRec.Code, postRec.Body.String())
	}
	if actor.gotContext != "vsware" {
		t.Fatalf("actor received context %q, want %q", actor.gotContext, "vsware")
	}
	if actor.gotMachine != "firecracker/int-9758" || actor.gotAction != "sleep" {
		t.Fatalf("unexpected actor args: %+v", actor)
	}

	// SnapshotRevision changes when a machine's context changes.
	rev1 := SnapshotRevision(snap)
	snap.Hosts[0].Machines[0].Context = "personal"
	rev2 := SnapshotRevision(snap)
	if rev1 == rev2 {
		t.Fatalf("SnapshotRevision did not change when Machine.Context changed: %s", rev1)
	}
}
