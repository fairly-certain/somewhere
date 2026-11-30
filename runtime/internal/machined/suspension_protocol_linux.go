package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerSuspensionRoutes(mux *http.ServeMux, r *Registry) {
	registerSuspensionAbandonRoute(mux, r)
	mux.HandleFunc("GET /v1/machine-suspensions", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.Suspensions(q.Context())
		if err != nil {
			writeSuspensionError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/suspend", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(suspensionTimeout)); err != nil {
			writeSuspensionError(w)
			return
		}
		var body MachineSuspensionRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeSuspensionError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.SuspendMachine(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeSuspensionRefusal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func registerSuspensionAbandonRoute(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("POST /v1/machine-suspensions/{id}/abandon", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(launchTimeout)); err != nil {
			writeSuspensionError(w)
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		var body struct{}
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeSuspensionError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.AbandonSuspension(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writeSuspensionError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func writeSuspensionError(w http.ResponseWriter) {
	writeSuspensionRefusal(w, nil)
}

// writeSuspensionRefusal appends the refused step and its cause to the generic
// text, so `forge fleet sleep` and the runtime CLI show why a suspension stopped.
func writeSuspensionRefusal(w http.ResponseWriter, err error) {
	message := ErrSuspension.Error()
	if detail := refusalDetail(err); detail != "" {
		message += ": " + detail
	}
	writeJSON(w, http.StatusConflict, apiError{Code: "machine-suspension-incomplete", Message: message})
}
