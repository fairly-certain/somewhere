package main

import (
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
)

const maxConnectionLogLines = 400

// connectionLog keeps each profile's most recent redacted driver log lines in memory, so its owner
// can see what a connection attempt did. It is never written to disk.
type connectionLog struct {
	mu    sync.Mutex
	lines map[string][]openvpn.LogLine
}

func newConnectionLog() *connectionLog {
	return &connectionLog{lines: make(map[string][]openvpn.LogLine)}
}

func (l *connectionLog) add(line openvpn.LogLine) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.lines[line.ProfileID]
	if len(kept) >= maxConnectionLogLines {
		kept = slices.Clone(kept[len(kept)-maxConnectionLogLines+1:])
	}
	l.lines[line.ProfileID] = append(kept, line)
}

func (l *connectionLog) snapshot(profileID string) []openvpn.LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]openvpn.LogLine{}, l.lines[profileID]...)
}

func connectionLogProfileID(method, path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/v1/profiles/")
	if !ok || method != http.MethodGet {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, "/log")
	return id, ok && id != "" && !strings.Contains(id, "/")
}

// wrap serves GET /v1/profiles/{id}/log in front of next.
func (l *connectionLog) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := connectionLogProfileID(r.Method, r.URL.Path); ok {
			writeJSON(w, http.StatusOK, map[string]any{"profile_id": id, "lines": l.snapshot(id)})
			return
		}
		next.ServeHTTP(w, r)
	})
}
