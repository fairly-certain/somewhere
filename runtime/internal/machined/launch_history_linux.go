package machined

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Leave room for the envelope, separators and a bounded cursor. The normal
// protocol message limit remains authoritative for every response.
const launchHistoryEnvelopeBytes = 512

var errLaunchHistoryRecord = errors.New("one launch record exceeds the bounded history response")

func encodeLaunchHistoryCursor(cursor launchHistoryCursor) (string, error) {
	raw, err := json.Marshal(cursor)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// History membership is append-only. A rowid fence excludes later launches,
// even if a new random ID sorts before an existing ID. Live records may still
// change between pages; this is an observational read, not a frozen VM state.
// A machine that is not empty limits the read to that machine's records. Its
// boundary is still the whole history's, so a later launch of any machine stays
// out of a read already begun.
func (r *Registry) readLaunchHistory(ctx context.Context, value, machine string, maximum int) (launchHistoryPage, error) {
	page := launchHistoryPage{Attempts: []LaunchAttempt{}}
	cursor, err := decodeLaunchHistoryCursor(value)
	if err != nil {
		return page, err
	}
	if value != "" && cursor.Machine != machine {
		return page, errLaunchHistoryCursor
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, err
	}
	defer func() { _ = tx.Rollback() }()
	if value == "" {
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(rowid),0) FROM launch_attempts").Scan(&cursor.Through); err != nil {
			return page, err
		}
	}
	page.Through = cursor.Through
	limit := -1
	if maximum > 0 {
		limit = maximum + 1
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE rowid<=? AND id>? AND (?='' OR machine_id=?) ORDER BY id LIMIT ?", cursor.Through, cursor.After, machine, machine, limit)
	if err != nil {
		return page, err
	}
	defer func() { _ = rows.Close() }()
	used := launchHistoryEnvelopeBytes
	for rows.Next() {
		attempt, err := scanLaunch(rows)
		if err != nil {
			return page, err
		}
		encoded, err := json.Marshal(attempt)
		if err != nil {
			return page, err
		}
		if maximum > 0 && len(page.Attempts) == maximum || len(encoded)+used+1 > maxMessageSize {
			if len(page.Attempts) == 0 {
				return page, errLaunchHistoryRecord
			}
			page.Next, err = encodeLaunchHistoryCursor(launchHistoryCursor{After: page.Attempts[len(page.Attempts)-1].ID, Through: cursor.Through, Machine: machine})
			if err != nil {
				return page, err
			}
			break
		}
		used += len(encoded) + 1
		page.Attempts = append(page.Attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if err := rows.Close(); err != nil {
		return page, err
	}
	return page, tx.Commit()
}

func writeLaunchHistoryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errLaunchHistoryCursor):
		writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-launch-history-cursor", Message: errLaunchHistoryCursor.Error()})
	case errors.Is(err, errLaunchHistoryMachine):
		writeJSON(w, http.StatusBadRequest, apiError{Code: "invalid-launch-history-machine", Message: "machine must be one 32-character lowercase hexadecimal machine ID"})
	case errors.Is(err, errLaunchHistoryRecord):
		writeJSON(w, http.StatusRequestEntityTooLarge, apiError{Code: "launch-history-record-too-large", Message: "a retained launch record exceeds the message limit; inspect the runtime before retrying"})
	default:
		writeLifecycleError(w, err)
	}
}

// launchHistoryQuery accepts at most one cursor and at most one machine, and
// nothing else.
func launchHistoryQuery(raw string) (string, string, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return "", "", errLaunchHistoryCursor
	}
	for key, values := range query {
		if key != "cursor" && key != "machine" || len(values) != 1 {
			return "", "", errLaunchHistoryCursor
		}
	}
	machine, filtered := query["machine"]
	if filtered && !importIDPattern.MatchString(machine[0]) {
		return "", "", errLaunchHistoryMachine
	}
	return query.Get("cursor"), query.Get("machine"), nil
}

func registerLaunchHistoryRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/launches/page", func(w http.ResponseWriter, q *http.Request) {
		cursor, machine, err := launchHistoryQuery(q.URL.RawQuery)
		if err != nil {
			writeLaunchHistoryError(w, err)
			return
		}
		page, err := r.readLaunchHistory(q.Context(), cursor, machine, launchHistoryPageItems)
		if err != nil {
			writeLaunchHistoryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	})
	mux.HandleFunc("GET /v1/launches", func(w http.ResponseWriter, q *http.Request) {
		page, err := r.readLaunchHistory(q.Context(), "", "", 0)
		if err != nil {
			writeLaunchHistoryError(w, err)
			return
		}
		if page.Next != "" {
			writeJSON(w, http.StatusRequestEntityTooLarge, apiError{Code: "launch-history-too-large", Message: "install a CLI supporting paged launch history to read every retained launch"})
			return
		}
		writeJSON(w, http.StatusOK, page.Attempts)
	})
}
