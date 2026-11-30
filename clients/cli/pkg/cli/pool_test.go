package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPoolRowsShowEachPoolAndEachMembersState(t *testing.T) {
	var rows []poolRow
	for _, raw := range []string{
		`{"key":"pool:eval","kind":"pool","pool":"eval","instance":"docker","size":2,"members":2,"free":1,"leased":1,"resetting":0,"broken":0}`,
		`{"key":"member:eval/docker/eval-1","kind":"member","pool":"eval","machine":"docker/eval-1","state":"free","resets":3}`,
		`{"key":"member:eval/docker/eval-2","kind":"member","pool":"eval","machine":"docker/eval-2","state":"leased","run":"agent:claude/r1","borrow":"op_1","resets":0}`,
	} {
		var row poolRow
		if err := json.Unmarshal([]byte(raw), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	var out bytes.Buffer
	if err := poolRows(&out, rows); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"eval on docker: 2 of 2 members, 1 free, 1 leased, 0 resetting, 0 broken",
		"docker/eval-1  free    -",
		"docker/eval-2  leased  agent:claude/r1  op_1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the table lacks %q:\n%s", want, text)
		}
	}
}

func TestABorrowIsLentOnlyWhileItsTaskWaits(t *testing.T) {
	for _, c := range []struct {
		result map[string]any
		lent   bool
	}{
		{map[string]any{"status": "working", "statusMessage": "op_1 waits on operation:op_2:read, time:2026-11-14T10:00:00Z."}, true},
		{map[string]any{"status": "working", "statusMessage": "op_1 is running."}, false},
		{map[string]any{"status": "completed"}, false},
	} {
		if got := lentNow(c.result); got != c.lent {
			t.Errorf("%v: lent %v, want %v", c.result, got, c.lent)
		}
	}
}
