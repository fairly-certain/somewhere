package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerResumeRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/machine-resumes", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.Resumes(q.Context())
		if err != nil {
			writeResumeError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/resume", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(suspensionTimeout)); err != nil {
			writeResumeError(w)
			return
		}
		var body MachineSuspensionRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			writeResumeError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.ResumeMachine(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeResumeRefusal(w, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}

func writeResumeError(w http.ResponseWriter) {
	writeResumeRefusal(w, nil)
}

// writeResumeRefusal appends the refused step and its cause to the generic
// text, so `forge fleet wake` and the runtime CLI show why a resume stopped.
func writeResumeRefusal(w http.ResponseWriter, err error) {
	message := ErrResume.Error()
	if detail := refusalDetail(err); detail != "" {
		message += ": " + detail
	}
	writeJSON(w, http.StatusConflict, apiError{Code: "machine-resume-incomplete", Message: message})
}
