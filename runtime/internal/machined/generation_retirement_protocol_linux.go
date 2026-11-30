package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func writeGenerationRetirementError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "disk-generation-retained", Message: ErrGenerationRetirement.Error()})
}

func registerGenerationRetirementRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/generation-retirements", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.GenerationRetirements(q.Context())
		if err != nil {
			writeGenerationRetirementError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/disk-generations/{id}/retirement-review", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeGenerationRetirementError(w)
			return
		}
		item, err := r.ReviewGenerationRetirement(q.Context(), q.PathValue("id"))
		if err != nil {
			writeGenerationRetirementError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/disk-generations/{id}/retirement", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeGenerationRetirementError(w)
			return
		}
		var body GenerationRetirementRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeGenerationRetirementError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.RetireDiskGeneration(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeGenerationRetirementError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("POST /v1/generation-retirements/{id}/cancel", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeGenerationRetirementError(w)
			return
		}
		var body struct {
			RequestID string `json:"request_id"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeGenerationRetirementError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		item, err := r.CancelGenerationRetirement(q.Context(), q.PathValue("id"), body.RequestID, actor)
		if err != nil {
			writeGenerationRetirementError(w)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
}
