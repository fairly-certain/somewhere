package cli

import (
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOperationListReadsTheNewestFirstAndSaysHowToReadOn(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	var asked url.Values
	f.viewPage = func(name string, r *http.Request) map[string]any {
		if name != "operations" {
			return nil
		}
		asked = r.URL.Query()
		return map[string]any{
			"view": name, "cursor": f.authority + ":1:900", "omissions": map[string]any{"rows": 0},
			"coverage":  []any{map[string]any{"source": "kernel:x", "status": "checked", "freshness": "current", "complete": false, "detail": "scanned back to seq 812"}},
			"arguments": map[string]any{"order": "newest", "scan_seq": 812, "has_more": true},
			"rows": []any{
				map[string]any{"id": "op_01MAPSPAPA5B1EMFPM0GEG9W8G", "seq": 900, "state": "running", "capability": "machine.exec.v1", "principal": "me@here", "result": nil},
				map[string]any{"id": "op_01MAPSPAPA5B1EMFPM0GEG9W8H", "seq": 812, "state": "failed", "capability": "machine.create.v1", "principal": "me@here", "result": map[string]any{"error": map[string]any{"reason": "SW_X", "message": "no\nroom"}}},
			},
		}
	}

	out, _, err := f.run(nil, "operation", "list", "--state", "running,failed", "--limit", "2", "--before", "901")
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"order": "newest", "limit": "2", "states": "running,failed", "before_seq": "901"} {
		if asked.Get(key) != want {
			t.Errorf("%s = %q, want %q", key, asked.Get(key), want)
		}
	}
	for _, want := range []string{"SW_X: no room", "further back: sw operation list --state running,failed --limit 2 --before 812\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "machine.exec.v1") > strings.Index(out, "machine.create.v1") {
		t.Errorf("the View's order must be kept:\n%s", out)
	}
	if strings.Contains(out, "kernel:x") {
		t.Errorf("the coverage line repeats the last line:\n%s", out)
	}

	if _, _, err = f.run(nil, "operation", "list", "--running"); err != nil {
		t.Fatal(err)
	}
	if got := asked.Get("states"); got != "accepted,running,completing" {
		t.Errorf("--running asked for %q", got)
	}
}

// An swd from before order=newest names only the parameter, which reads as a mistake of the user.
func TestOperationListTellsAnOlderDaemonFromABadCommand(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	message := "unknown query arguments for the operations View: before_seq, order"
	f.viewPage = func(name string, _ *http.Request) map[string]any {
		if name != "operations" {
			return nil
		}
		return map[string]any{"error": providerFault("SW_REQUEST_QUERY", message)}
	}
	_, _, err := f.run(nil, "operation", "list")
	if cliErrorCode(err) != "SW_DAEMON_OUTDATED" || !strings.Contains(err.Error(), "sw update") || !strings.Contains(err.Error(), swdRestartCommand(runtime.GOOS, os.Getuid())) {
		t.Fatalf("err=%v", err)
	}
	message = `limit "0" must be 1 to 512`
	if _, _, err := f.run(nil, "operation", "list"); cliErrorCode(err) != "SW_REQUEST_QUERY" {
		t.Fatalf("err=%v", err)
	}
}

func TestOperationStartedReadsTheTimeInTheID(t *testing.T) {
	at, ok := operationStarted("op_01MAPPAPA5B1EMFPM0GEG9W8G1")
	if want := time.Date(2026, 12, 25, 13, 30, 30, 85_000_000, time.UTC); !ok || !at.Equal(want) {
		t.Fatalf("got %v, %v, want %v", at, ok, want)
	}
	if _, ok := operationStarted("not an ID"); ok {
		t.Fatal("no ID, no time")
	}
}

func TestClippedHandlesSmallLimits(t *testing.T) {
	cases := []struct {
		text  string
		limit int
		want  string
	}{
		{"abcdef", -1, ""},
		{"abcdef", 0, ""},
		{"abcdef", 1, "a"},
		{"abcdef", 2, "ab"},
		{"abcdef", 3, "..."},
		{"abcdef", 5, "ab..."},
		{"abc", 3, "abc"},
		{"abcdef", 10, "abcdef"},
		{"αβγδε", 2, "αβ"},
		{"αβγδε", 4, "α..."},
	}
	for _, tc := range cases {
		if got := clipped(tc.text, tc.limit); got != tc.want {
			t.Errorf("clipped(%q, %d) = %q, want %q", tc.text, tc.limit, got, tc.want)
		}
	}
}
