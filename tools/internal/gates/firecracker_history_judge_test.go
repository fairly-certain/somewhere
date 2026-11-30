package gates_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// historyStandIn serves a launch history of rows two to a page over a Unix socket, filtered
// by machine when filtered, and lists machine-launch-history when filtered. It counts the
// rows it sends.
func historyStandIn(t *testing.T, rows []map[string]string, filtered bool, sent *atomic.Int64) fcRuntime {
	t.Helper()
	socket := filepath.Join(gates.ShortDir(t, "fh"), "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		capabilities := []string{"paged-launch-history"}
		if filtered {
			capabilities = append(capabilities, machineHistoryCapability)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"capabilities": capabilities})
	})
	mux.HandleFunc("GET /v1/launches/page", func(w http.ResponseWriter, q *http.Request) {
		machine := q.URL.Query().Get("machine")
		if machine != "" && !filtered {
			http.Error(w, "unknown parameter", http.StatusBadRequest)
			return
		}
		from, _ := strconv.Atoi(q.URL.Query().Get("cursor"))
		var page []map[string]string
		next := ""
		for i := from; i < len(rows); i++ {
			if machine != "" && rows[i]["machine_id"] != machine {
				continue
			}
			if len(page) == 2 {
				next = strconv.Itoa(i)
				break
			}
			page = append(page, rows[i])
		}
		sent.Add(int64(len(page)))
		_ = json.NewEncoder(w).Encode(map[string]any{"attempts": page, "through": len(rows), "next": next})
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return fcRuntime{client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}, history: &historyMode{}}
}

// A kill reads the same rows of its own machine from a runtime that filters the history as
// from one that does not, and a filtering runtime sends only that machine's rows.
func TestAKillReadsTheSameOwnRowsWithOrWithoutTheMachineFilter(t *testing.T) {
	mine, other := "aa", "bb"
	var rows []map[string]string
	for i := range 9 {
		machine := other
		if i%3 == 1 {
			machine = mine
		}
		rows = append(rows, map[string]string{"id": strconv.Itoa(i), "machine_id": machine, "request_id": "r" + strconv.Itoa(i)})
	}
	var wholeSent, filteredSent atomic.Int64
	whole := historyStandIn(t, rows, false, &wholeSent).mine(t, mine)
	filtered := historyStandIn(t, rows, true, &filteredSent).mine(t, mine)
	ids := func(attempts []launchAttempt) []string {
		var out []string
		for _, a := range attempts {
			if a.MachineID != mine {
				t.Errorf("row %s of machine %s", a.ID, a.MachineID)
			}
			out = append(out, a.ID+"/"+a.RequestID)
		}
		return out
	}
	if want := []string{"1/r1", "4/r4", "7/r7"}; !reflect.DeepEqual(ids(whole), want) || !reflect.DeepEqual(ids(filtered), want) {
		t.Fatalf("the whole history gave %v and the filtered one %v, not %v", ids(whole), ids(filtered), want)
	}
	if wholeSent.Load() != int64(len(rows)) || filteredSent.Load() != 3 {
		t.Fatalf("the whole read sent %d rows and the filtered one %d", wholeSent.Load(), filteredSent.Load())
	}
}

// A reset starts from the last row's observation only when the machine was at rest in the
// state it was asked to be in, its standing was not unknown, and no Intent went out since.
func TestAResetReusesOnlyASettledObservationNothingActedOnSince(t *testing.T) {
	at := func(state, desired string) machineObservation {
		var now machineObservation
		now.State, now.Desired = state, desired
		return now
	}
	cases := []struct {
		name      string
		now       machineObservation
		ownership string
		sends     int
		kept      bool
	}{
		{"stopped at rest", at("stopped", "stopped"), "confirmed owner op_1", 0, true},
		{"running at rest", at("running", "running"), "confirmed owner op_1", 0, true},
		{"on its way", at("starting", "running"), "confirmed owner op_1", 0, false},
		{"stopping", at("stopping", "stopped"), "confirmed owner op_1", 0, false},
		{"observed unknown", at("unknown", "running"), "confirmed owner op_1", 0, false},
		{"asked otherwise", at("stopped", "running"), "confirmed owner op_1", 0, false},
		{"not listed", at("", ""), "confirmed owner op_1", 0, false},
		{"resolved unknown", at("stopped", "stopped"), "unknown owner op_1", 0, false},
		{"an Intent since", at("stopped", "stopped"), "confirmed owner op_1", 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &fcDriver{killDriver: &killDriver{t: t}}
			d.keep(c.now, c.ownership)
			for range c.sends {
				d.sent = append(d.sent, "op_2")
			}
			now, ok := d.kept()
			if ok != c.kept || ok && (now.State != c.now.State || now.Desired != c.now.Desired) {
				t.Fatalf("kept %v %s/%s, want %v", ok, now.State, now.Desired, c.kept)
			}
			if _, again := d.kept(); again {
				t.Fatal("an observation was reused twice")
			}
		})
	}
}
