package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func writeDiskGenerationError(w http.ResponseWriter) {
	writeJSON(w, http.StatusConflict, apiError{Code: "disk-generation-incomplete", Message: ErrDiskGeneration.Error()})
}

func registerDiskGenerationRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/disk-generations", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.DiskGenerations(q.Context())
		if err != nil {
			writeDiskGenerationError(w)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("GET /v1/disk-generation-liveness", func(w http.ResponseWriter, q *http.Request) {
		items, err := r.GenerationLiveness(q.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError{Code: "generation-liveness-unavailable", Message: "cannot observe disk-generation storage", Detail: flattenRefusal(err, ErrDiskGeneration)})
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/machines/{id}/disk-generations", func(w http.ResponseWriter, q *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(checkpointTimeout)); err != nil {
			writeDiskGenerationError(w)
			return
		}
		var body DiskGenerationRequest
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeDiskGenerationError(w)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		p, err := r.CheckpointStorage(q.Context(), q.PathValue("id"), body, actor)
		if err != nil {
			writeDiskGenerationError(w)
			return
		}
		writeJSON(w, http.StatusOK, p)
	})
}
